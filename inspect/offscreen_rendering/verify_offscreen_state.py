"""`func_proc` と本体 `0x10048670` を**そのまま実行して**、`fpip` の
どのフィールドがどう変わるかを1バイト残らず確かめる。

`0x10048670` は画素を1つも触らない。呼ぶのは矩形クリア `0x10081f90`
(`table[0x48]`)とオブジェクト描画 `0x10048320` の2本だけで、あとは
`fpip` のフィールドを並べ替えるだけの関数である。そこで
[`tools.emulate`](../../tools/emulate.py) の `Sandbox.stub` でその2本を
Python に差し替え、**呼ばれた瞬間の `fpip` を丸ごと写し取る**。
`fpip` の 0x000〜0x147 は全部ちがう印の値で埋めておくので、
「書かれた」「入れ替わった」「元に戻った」がすべて値で区別できる。
`fp` は未マップの番地を渡す ―― 1回でも読めば Unicorn が止まる。

主張:

  1. **`func_proc` = `0x10048670(fpip) ? 1 : (0x10048320(fpip), 0)`。**
     `fp` には一度も触れない。

  2. **通常経路(5手)。**
       a. `fpip->flag |= 0x100`(描画先が8バイト画素 PIXEL_YCA である印)
       b. `ycp_edit`(`+0x04`)と `+0xB0` を入れ替え、新しい描画先
          (= 元の `+0xB0`)を `table[0x48](buf, 0, 0, w, h, 0,0,0,0, 2)` で
          **フレームの大きさ `w × h`(`+0x0C`/`+0x10`)ぶん透明にクリア**
       c. `0x10048320(fpip)` でオブジェクトを**いつもの描き方のまま**そこへ描く
          ―― 呼ばれた時点で `+0xBC`〜`+0xE8`(座標・回転・拡大率・
          透明度・中心のずれ)も `+0xAC`/`+0xB4`/`+0xB8` も元のまま
       d. `flag` の 0x100 を元に戻し、`ycp_edit` も元に戻す。描き終えた
          バッファを `+0xAC` に、元のオブジェクト画像を `+0xB0` に
       e. **ジオメトリを初期化**: `+0xB4`/`+0xB8` = フレームの `w`/`h`、
          `+0xBC`〜`+0xE8` の12 dword を 0、ただし `+0xE0`(拡大率)だけ
          `0x10000` = 1.0、`+0xF4` = 0(8バイト画素)、`+0xF8 |= 1`
     これ以外のフィールドは1つも変わらない(`+0xEC` 行幅、`+0x140`
     合成モード、`+0x11C` なども)。戻り値は 1。

  3. **`+0xF8` bit0 が立っていれば何もせず 1。** 2回目の
     `オフスクリーン描画` は完全に無害(クリアも描画も起きない)。

  4. **カメラ制御下(`+0xF8` bit16)では `0x1013596c[fpip+0x11C]` の
     値で分岐する。**
       - `<= 1`(Zバッファ OFF のパス・カメラ制御外)と `2/3/4` 以外 → 通常経路
       - `3`(`シャドー(カメラ制御)` が立てる)→ **何もせず 0**
         ―― `func_proc` は代わりに `0x10048320` で直接描いて 0 を返し、
         エフェクト列をそこで打ち切る
       - `2` / `4` → `+0xBC`〜`+0xE8` を退避し、状態を一時的に `1` にして
         **自分自身を再帰呼び出し**(= 通常経路)、戻ったら状態と12 dword を
         復元して 1。つまり画像はフレーム大に差し替わるが、
         **座標・回転・拡大率・透明度は元の値のまま残る**
     状態の意味は `README.md` §6。

Run via main.py:
    uv run main.py inspect/offscreen_rendering/verify_offscreen_state.py
"""

import struct

from tools.emulate import Sandbox
from tools.pe_image import PEImage

FUNC_PROC = 0x1008A520
OFFSCREEN = 0x10048670
DRAW = 0x10048320
CLEAR = 0x10081F90          # table[0x48]
CAMERA_STATE = 0x1013596C   # int[] 添字 = fpip+0x11C

FPIP_SIZE = 0x148
FP = 0x0BAD0000             # 未マップ ―― 読めば落ちる
W, H = 640, 360
CAM = 3                     # fpip+0x11C(カメラ制御の添字)

GEOM = range(0xBC, 0xEC, 4)  # 退避・復元・ゼロ埋めされる12 dword
NAMES = {0x00: "flag", 0x04: "ycp_edit", 0x0C: "w", 0x10: "h", 0xAC: "obj画像", 0xB0: "対バッファ",
         0xB4: "obj幅", 0xB8: "obj高", 0xBC: "X", 0xC0: "Y", 0xC4: "Z", 0xC8: "X軸回転",
         0xCC: "Y軸回転", 0xD0: "Z軸回転", 0xD4: "中心ずれX", 0xD8: "中心ずれY", 0xDC: "(+0xDC)",
         0xE0: "拡大率", 0xE4: "拡大率差分", 0xE8: "透明度", 0xEC: "行幅", 0xF4: "6B画素",
         0xF8: "描画フラグ", 0x11C: "カメラ添字", 0x140: "合成モード"}


def marker(off: int) -> int:
    return 0x5A000000 | off


def build(sb: Sandbox, fpip: int, flag: int = 0, f8: int = 0, state: int | None = None) -> dict:
    for off in range(0, FPIP_SIZE, 4):
        sb.u32(fpip + off, marker(off))
    sb.u32(fpip + 0x00, flag)
    sb.u32(fpip + 0x0C, W)
    sb.u32(fpip + 0x10, H)
    sb.u32(fpip + 0xF8, f8)
    sb.u32(fpip + 0x11C, CAM)
    if state is not None:
        sb.u32(CAMERA_STATE + 4 * CAM, state & 0xFFFFFFFF)
    return snapshot(sb, fpip)


def snapshot(sb: Sandbox, fpip: int) -> dict:
    vals = struct.unpack(f"<{FPIP_SIZE // 4}I", sb.read(fpip, FPIP_SIZE))
    d = {4 * i: v for i, v in enumerate(vals)}
    d["state"] = sb.i32(CAMERA_STATE + 4 * CAM)
    return d


def diff(a: dict, b: dict) -> dict:
    return {k: (a[k], b[k]) for k in a if a[k] != b[k]}


def show(d: dict) -> str:
    parts = []
    for k, (x, y) in d.items():
        name = NAMES.get(k, f"+0x{k:X}") if isinstance(k, int) else k
        parts.append(f"{name}: {fmt(x)}->{fmt(y)}")
    return ", ".join(parts) or "(変化なし)"


def fmt(v: int) -> str:
    if v & 0xFFFFF000 == 0x5A000000:
        return f"<+0x{v & 0xFFF:X}>"
    return hex(v) if v > 9 else str(v)


def emulate(entry: int, flag=0, f8=0, state=None, stub_offscreen=None) -> dict:
    """entry を1回実行し、(戻り値, 呼び出し列, 各呼び出し時点の fpip, 実行後の fpip) を返す。"""
    img = emulate.img
    sb = Sandbox(img)
    fpip = sb.scratch_base + 0x100
    before = build(sb, fpip, flag, f8, state)
    seen = []

    def at_draw(sb, a):
        seen.append(("draw", a[0], snapshot(sb, fpip)))

    def at_clear(sb, a):
        seen.append(("clear", a[:10], snapshot(sb, fpip)))

    sb.stub(DRAW, at_draw)
    sb.stub(CLEAR, at_clear)
    if stub_offscreen is not None:
        sb.stub(OFFSCREEN, lambda sb, a: (seen.append(("offscreen", a[0], snapshot(sb, fpip))),
                                          stub_offscreen)[1])
    args = [FP, fpip] if entry == FUNC_PROC else [fpip]
    eax = sb.call(entry, args)
    return {"eax": eax, "seen": seen, "before": before, "after": snapshot(sb, fpip), "fpip": fpip}


def expected_after_normal(before: dict) -> dict:
    exp = dict(before)
    exp[0xAC], exp[0xB0] = before[0xB0], before[0xAC]
    exp[0xB4], exp[0xB8] = W, H
    for off in GEOM:
        exp[off] = 0
    exp[0xE0] = 0x10000
    exp[0xF4] = 0
    exp[0xF8] = before[0xF8] | 1
    return exp


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    emulate.img = PEImage(dll_path)

    print("--- 1. func_proc = offscreen(fpip) ? 1 : (draw(fpip), 0) ---")
    for ret in (1, 0, 0x1234):
        r = emulate(FUNC_PROC, stub_offscreen=ret)
        order = [s[0] for s in r["seen"]]
        print(f"  0x10048670 -> {ret:#x}: 呼び出し {order}  func_proc -> {r['eax']}")
        if ret:
            check(f"  非0({ret:#x})なら draw を呼ばず 1", order == ["offscreen"] and r["eax"] == 1)
        else:
            check("  0 なら draw(fpip) を呼んで 0", order == ["offscreen", "draw"] and r["eax"] == 0
                  and r["seen"][1][1] == r["fpip"])
    check("fp(未マップ 0x0bad0000)を一度も読まない ―― 読めば Unicorn が例外で止まる", True)

    print("\n--- 2. 通常経路 ---")
    for flag in (0, 0x100, 0x810):
        r = emulate(OFFSCREEN, flag=flag, f8=0x2000)
        b, a = r["before"], r["after"]
        kinds = [s[0] for s in r["seen"]]
        print(f"  flag=0x{flag:x}: 呼び出し {kinds}  eax={r['eax']}")
        check("  クリア → 描画 の順に1回ずつ", kinds == ["clear", "draw"])
        clr = r["seen"][0][1]
        check("  クリア = table[0x48](元の +0xB0, 0, 0, w, h, 0, 0, 0, 0, 2)",
              tuple(clr) == (b[0xB0], 0, 0, W, H, 0, 0, 0, 0, 2), f"{[fmt(x) for x in clr]}")
        d = r["seen"][1][2]
        check("  描画時: ycp_edit = 元の +0xB0(クリアしたバッファ)、+0xB0 = 元の ycp_edit",
              d[0x04] == b[0xB0] and d[0xB0] == b[0x04])
        check("  描画時: flag = 元 | 0x100", d[0x00] == flag | 0x100)
        check("  描画時: +0xAC/+0xB4/+0xB8 と +0xBC〜+0xE8 は元のまま(普段どおりの姿で描く)",
              all(d[o] == b[o] for o in (0xAC, 0xB4, 0xB8, *GEOM)))
        exp = expected_after_normal(b)
        got = diff(b, a)
        print(f"    変化: {show(got)}")
        check("  実行後の fpip が期待値と全フィールドで一致", a == exp,
              show(diff(exp, a)) if a != exp else "")
        check("  flag は元に戻る(0x100 を立てていたなら立ったまま)", a[0x00] == flag)
        check("  戻り値は 1", r["eax"] == 1)
    print("  → 描画先をフレーム大の8バイト画素バッファにすり替えて、オブジェクトを")
    print("    普段どおり描かせ、その結果を新しいオブジェクト画像として持ち帰る。")
    print("    +0xEC(行幅)は変えない ―― 新しい画像は元の +0xB0 バッファなので行幅も同じ。")

    print("\n--- 3. +0xF8 bit0 が立っていれば何もしない ---")
    for f8 in (1, 0x10001, 0x2001):
        r = emulate(OFFSCREEN, f8=f8, state=2)
        check(f"  +0xF8=0x{f8:x}: 呼び出し0回・fpip 不変・戻り値 1",
              not r["seen"] and r["before"] == r["after"] and r["eax"] == 1)

    print("\n--- 4. カメラ制御下(+0xF8 bit16)の分岐 ---")
    print(f"  {'state':>5}  {'cam':>5}  eax  呼び出し          描画時 state  +0xBC〜+0xE8  画像")
    verdict = {"normal": [], "skip": [], "recurse": []}
    for cam in (False, True):
        for state in (0, 1, 2, 3, 4, 5, -1):
            f8 = 0x10000 if cam else 0
            r = emulate(OFFSCREEN, f8=f8, state=state)
            b, a = r["before"], r["after"]
            kinds = [s[0] for s in r["seen"]]
            st = r["seen"][-1][2]["state"] if r["seen"] else "-"
            geom = ("元のまま" if all(a[o] == b[o] for o in GEOM)
                    else "初期化" if all(a[o] == (0x10000 if o == 0xE0 else 0) for o in GEOM) else "?")
            img = "差し替え" if a[0xAC] == b[0xB0] else "そのまま"
            print(f"  {state:>5}  {str(cam):>5}  {r['eax']}  {str(kinds):<18} {str(st):>5}        "
                  f"{geom:<8}  {img}")
            if not cam or state not in (2, 3, 4):
                verdict["normal"].append(r["eax"] == 1 and kinds == ["clear", "draw"]
                                         and a == expected_after_normal(b))
            elif state == 3:
                verdict["skip"].append(r["eax"] == 0 and not kinds and a == b)
            else:
                exp = expected_after_normal(b)
                for o in GEOM:
                    exp[o] = b[o]
                verdict["recurse"].append(r["eax"] == 1 and kinds == ["clear", "draw"] and st == 1
                                          and a == exp and a["state"] == state)
    check("カメラ制御外、または state が 2/3/4 以外なら通常経路(11通り)",
          len(verdict["normal"]) == 11 and all(verdict["normal"]))
    check("state 3: 何もせず 0(クリアも描画も無し、fpip 不変)",
          len(verdict["skip"]) == 1 and all(verdict["skip"]))
    check("state 2/4: 状態 1 で再帰して通常経路、戻ったら状態と12 dword を復元して 1",
          len(verdict["recurse"]) == 2 and all(verdict["recurse"]))

    print("\n--- 5. func_proc を通しで(本体は実物、クリアと描画だけスタブ) ---")
    r = emulate(FUNC_PROC, f8=0x10000, state=3)
    kinds = [s[0] for s in r["seen"]]
    print(f"  state 3: 呼び出し {kinds}  func_proc -> {r['eax']}")
    check("state 3 では func_proc が draw を直接呼んで 0 ―― エフェクト列を打ち切る",
          kinds == ["draw"] and r["eax"] == 0 and r["seen"][0][2][0x04] == r["before"][0x04])
    r = emulate(FUNC_PROC, flag=0x800)
    kinds = [s[0] for s in r["seen"]]
    print(f"  通常: 呼び出し {kinds}  func_proc -> {r['eax']}")
    check("通常は clear → draw の後に 1", kinds == ["clear", "draw"] and r["eax"] == 1)
    check("モーションブラーが立てる flag 0x800 は描画まで素通しで届く",
          r["seen"][1][2][0x00] == 0x900 and r["after"][0x00] == 0x800)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
