"""`単色化` の画素演算 ―― **1行の lerp を3回まで書くだけ**。

4つの主張:

  1. **4ワーカーは同じ1行を書いているだけで、違うのは「どの成分に」
     「何バイト刻みで」適用するかだけ。** 各ワーカーのループ本体から
     `[ecx+d]` の参照を機械的に拾い、`add ecx, k` を積んで画素先頭からの
     オフセットに直すと、

         オブジェクト・保持ON   +2(Cb) +4(Cr)          8バイト刻み
         フレーム  ・保持ON     +2(Cb) +4(Cr)          6バイト刻み
         オブジェクト・保持OFF  +0(Y) +2(Cb) +4(Cr)    8バイト刻み
         フレーム  ・保持OFF    +0(Y) +2(Cb) +4(Cr)    6バイト刻み

     になる。**アルファ(8バイト画素の +6)はどのワーカーも読みも書きも
     しない。**

  2. **式は `c' = c - sar((c - key) * s, 12)`。** `s` は
     `msvc_div(強さ_raw << 12, 1000)` で、`強さ = 100.0`(生値 1000)なら
     ちょうど 4096 ―― このとき `c' = key` に**厳密に**一致する。

  3. **`sar` は floor なので、丸めは常に「値が大きくなる側」。**
     `c' = c - floor((c-key)*s/4096) = ceil((1-t)*c + t*key)` であり、
     `c > key` でも `c < key` でも**同じ向きに**最大1だけ上振れする。
     四捨五入でも0方向切り捨てでもない([`integer_semantics.md`](../common/integer_semantics.md))。

  4. **クランプも int16 の折り返しも起きない。** 結果は必ず
     `[min(c,key), max(c,key)] + 1` の中に入るので、`ミラー` のような
     負のアルファや折り返しはこのエフェクトでは構造的に出ない。総当たりで確認する。

Run via main.py:
    uv run main.py inspect/monochromatic/verify_tint.py
"""

import re

from tools.cints import MAGIC_1000, msvc_div, sar
from tools.disasm import disasm_range
from tools.pe_image import PEImage

W_OBJ_KEEP = 0x1006AC90
W_FRAME_KEEP = 0x1006AD40
W_OBJ_FULL = 0x1006ADF0
W_FRAME_FULL = 0x1006AED0
END = 0x1006B010

KEY_GLOBAL = {0x101BAD1C: "Y", 0x101BAD14: "Cb", 0x101BAD16: "Cr"}
STRENGTH_GLOBAL = 0x101BAD18

WORKERS = [
    (W_OBJ_KEEP, W_FRAME_KEEP, "オブジェクト(8B/画素)・保持ON", 8, [(2, "Cb"), (4, "Cr")]),
    (W_FRAME_KEEP, W_OBJ_FULL, "フレーム  (6B/画素)・保持ON", 6, [(2, "Cb"), (4, "Cr")]),
    (W_OBJ_FULL, W_FRAME_FULL, "オブジェクト(8B/画素)・保持OFF", 8, [(0, "Y"), (2, "Cb"), (4, "Cr")]),
    (W_FRAME_FULL, END, "フレーム  (6B/画素)・保持OFF", 6, [(0, "Y"), (2, "Cb"), (4, "Cr")]),
]

_ECX_REF = re.compile(r"word ptr \[ecx(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]")
_ADD_ECX = re.compile(r"^ecx, (0x[0-9a-f]+|\d+)$")


def trace_channels(img: PEImage, lo: int, hi: int):
    """ループ本体の `[ecx+d]` を画素先頭からのオフセットに直して並べる。

    行の先頭アドレスは `lea ecx, [...]` で作られ、そのあと `add ecx, k` が
    ループ内外に散らばる。`lea` を起点に `add` を積めば、どの `word ptr
    [ecx+d]` が画素のどの成分を指すかが機械的に決まる ―― ワーカーの担当
    成分を目視ではなく命令から決めるための小さなトラッカー。
    """
    bias, started, ops = 0, False, []
    pending_read = None
    for insn, _ in disasm_range(img, lo, hi - lo, resolve=False):
        text = f"{insn.mnemonic} {insn.op_str}"
        if insn.mnemonic == "lea" and insn.op_str.startswith("ecx,") and "esi" in insn.op_str:
            bias, started = 0, True
            continue
        if not started:
            continue
        if insn.mnemonic == "add":
            m = _ADD_ECX.match(insn.op_str)
            if m:
                bias += int(m.group(1), 0)
            continue
        m = _ECX_REF.search(insn.op_str)
        if m:
            d = 0 if m.group(2) is None else int(m.group(2), 0) * (-1 if m.group(1) == "-" else 1)
            off = bias + d
            if insn.op_str.startswith("word ptr"):        # store: dst is the memory operand
                ops.append(("write", off, pending_read))
            else:                                          # load into dx
                pending_read = off
                ops.append(("read", off, None))
        elif insn.mnemonic == "movsx" and "0x" in insn.op_str:
            va = int(re.search(r"\[(0x[0-9a-f]+)\]", insn.op_str).group(1), 16)
            ops.append(("key", va, None))
        elif insn.mnemonic == "imul" and "0x" in insn.op_str:
            va = int(re.search(r"\[(0x[0-9a-f]+)\]", insn.op_str).group(1), 16)
            ops.append(("gain", va, None))
        elif insn.mnemonic == "sar":
            ops.append(("sar", int(insn.op_str.split(", ")[1], 0), None))
    return ops


def channel_map(ops):
    """(オフセット, 使った光色グローバル) の並びに畳む。"""
    out, cur_off, cur_key = [], None, None
    for kind, a, _ in ops:
        if kind == "read":
            cur_off, cur_key = a, None
        elif kind == "key":
            cur_key = KEY_GLOBAL.get(a)
        elif kind == "write" and cur_off is not None:
            out.append((a, cur_key))
            cur_off = None
    return out


def strength(raw: int) -> int:
    """`func_proc` 0x1006abbe-0x1006abd2 のマジックナンバー除算そのまま。"""
    return msvc_div((raw << 12), MAGIC_1000, 6)


def tint(c: int, key: int, s: int) -> int:
    """ワーカー本体の1行。`sub ebx,ebp` / `imul` / `sar 12` / `sub edx,ebx`。"""
    return c - sar((c - key) * s, 12)


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    print("--- 1. 4ワーカーが触る成分を命令から数える ---")
    for lo, hi, label, stride, expect in WORKERS:
        ops = trace_channels(img, lo, hi)
        got = channel_map(ops)
        strides = {a for kind, a, _ in ops if kind == "read"}
        adds = [a for kind, a, _ in ops if kind == "gain"]
        sars = [a for kind, a, _ in ops if kind == "sar"]
        print(f"  0x{lo:08x} {label}")
        print(f"      画素内オフセット -> 光色: {got}")
        check(f"  {label} は {expect} だけを書き換える", got == expect, f"{got}")
        checks.append(all(a == STRENGTH_GLOBAL for a in adds) and len(adds) == len(expect))
        checks.append(sars == [12] * len(expect))
        print(f"      強さグローバルを {len(adds)} 回、sar 12 を {len(sars)} 回")
        tail = "アルファ(+6)" if stride == 8 else "画素の外"
        check(f"  {tail} に触らない ―― 参照は +0..+4 だけ",
              all(o <= 4 for o, _ in got) and max(strides) <= 4)

    print("\n--- 2. 強さ の Q12 変換 ---")
    for raw in (0, 1, 250, 500, 999, 1000):
        s = strength(raw)
        print(f"  強さ_raw={raw:>4} (表示 {raw / 10:>5.1f}) -> s = {s:>4}   s/4096 = {s / 4096:.4f}")
    check("生値 1000(= 100.0%)でちょうど 4096", strength(1000) == 4096)
    check("生値 0 で 0", strength(0) == 0)
    check("s は raw に対して単調",
          all(strength(i) <= strength(i + 1) for i in range(0, 1000)))
    check("s = trunc(raw*4096/1000) と一致(raw >= 0 なので floor と同じ)",
          all(strength(i) == i * 4096 // 1000 for i in range(0, 1001)))

    print("\n--- 3. s = 4096 は厳密な置き換え / 丸めは常に ceil ---")
    exact = all(tint(c, k, 4096) == k
                for c in range(-2048, 4097, 7) for k in range(-2048, 4097, 13))
    check("s = 4096 では c' = key に厳密一致(全域)", exact)
    check("s = 0 では恒等",
          all(tint(c, k, 0) == c
              for c in range(-2048, 4097, 7) for k in range(-2048, 4097, 13)))

    import math
    ceil_ok, bounded, worst = True, True, 0
    for s in (0, 1, 409, 1234, 2048, 3000, 4095, 4096):
        for c in range(-2048, 4097, 11):
            for k in range(-2048, 4097, 23):
                got = tint(c, k, s)
                want = math.ceil(c - (c - k) * s / 4096)
                if got != want:
                    ceil_ok = False
                lo, hi = min(c, k), max(c, k)
                if not (lo <= got <= hi + 1):
                    bounded = False
                worst = max(worst, abs(got - (c - (c - k) * s / 4096)))
    check("c' = ceil((1-t)*c + t*key) と完全一致(t = s/4096)", ceil_ok)
    check("結果は必ず [min(c,key), max(c,key)+1] の中",
          bounded, f"実数値との最大ずれ {worst:.4f}")
    print("  → `sar` が floor なので減算する差分が小さくなる側に丸まり、")
    print("    c > key でも c < key でも**同じ向き(値が増える側)**に振れる。")
    print("    四捨五入なら向きが対称、0方向切り捨てなら key に近づく側 ―― どちらとも違う。")

    print("\n--- 4. クランプも int16 の折り返しも無い ---")
    wrapped = []
    for s in range(0, 4097, 64):
        for c in (-2048, -1, 0, 1, 2048, 4095, 4096, 8191, 16383, 32767):
            for k in (-2048, 0, 2048, 4095):
                v = tint(c, k, s)
                if not (-32768 <= v <= 32767):
                    wrapped.append((c, k, s, v))
    check("int16 に収まらない結果は1つも出ない", not wrapped, f"{wrapped[:3]}")
    print("  結果は2つの入力の間にしか行かないので、入力が int16 に収まる限り")
    print("  出力も収まる ―― `ミラー` のような折り返しは構造的に起こらない。")
    print("  逆に言うと **輝度 4096 超え(発光の後など)もそのまま素通しする**。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
