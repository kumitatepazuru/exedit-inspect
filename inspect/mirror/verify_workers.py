"""ワーカー4本 ―― 縦2本と横2本、対になる2本の差は「どちらが元でどちらが先か」だけ。

`ミラー` は `ex_data.type` ごとに別のワーカーを起動するが、中身は2種類しか
無い:

  * 縦(`上側` `0x1006a680` / `下側` `0x1006a790`)―― 行を丸ごと逆順に写す
  * 横(`左側` `0x1006a8a0` / `右側` `0x1006a990`)―― 行の中で列を逆順に写す

対になる2本(上/下、左/右)は**同じ長さ・同じ命令列**で、`src` と `dst` の
役割を入れ替える数命令と、ポインタを進める向き(`add` / `sub`)だけが違う。
§1 はそれを機械的な差分で示す。

§3 はスレッド分割。4本とも [`thread_split.md`](../common/thread_split.md) の
(B)「行で割って `y0 >= y1` なら即 return」だけの形で、**横のワーカーも
列ではなく行で割る**(`クロマキー` や `カラーキー` の垂直パスが列で割るのと
対照的)。

§4 は「色は一切いじらない」。`y`/`cb`/`cr` は 16bit のまま素通りで、
`減衰` も `透明度` もアルファにしか掛からない。

Run via main.py:
    uv run main.py inspect/mirror/verify_workers.py
"""

from tools.disasm import disasm_range, function_body
from tools.pe_image import PEImage

WORKERS = {
    "上側": 0x1006A680,
    "下側": 0x1006A790,
    "左側": 0x1006A8A0,
    "右側": 0x1006A990,
}
PAIRS = (("上側", "下側"), ("左側", "右側"))


def normalized(img: PEImage, addr: int) -> list:
    """`(mnemonic, op_str)` の列。

    分岐先は `<target>` に潰す。対の2本は片方が1バイト短い命令を持つせいで
    分岐オフセットが軒並み1ずれるので、そこを残すと本当の違いが埋もれる
    ―― 潰しても制御フローの形は命令の並びのほうで担保される。
    """
    out = []
    for insn in function_body(img, addr, limit=0x400):
        ops = insn.op_str
        if insn.mnemonic.startswith("j") and ops.startswith("0x"):
            ops = "<target>"
        out.append((insn.mnemonic, ops))
    return out


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    code = {k: normalized(img, v) for k, v in WORKERS.items()}

    print("--- 1. 対になる2本の差 ---")
    for a, b in PAIRS:
        ca, cb = code[a], code[b]
        print(f"\n  {a} 0x{WORKERS[a]:08x} ({len(ca)} 命令)  vs  "
              f"{b} 0x{WORKERS[b]:08x} ({len(cb)} 命令)")
        n = min(len(ca), len(cb))
        diffs = [(i, ca[i], cb[i]) for i in range(n) if ca[i] != cb[i]]
        for i, x, y in diffs:
            print(f"    [{i:>3}]  {x[0]:<6}{x[1]:<28}|  {y[0]:<6}{y[1]}")
        print(f"    命令数の差 {abs(len(ca) - len(cb))}、"
              f"違う命令 {len(diffs)} 個 / {n}")
        checks.append(len(diffs) <= 5)
    check("2組とも、違うのは5命令以内(分岐先は正規化して除く)",
          all(checks[-2:]))
    print("\n  違いはどれも `src` と `dst` の入れ替えとポインタの進む向きで、")
    print("  減衰の計算も画素の書き方も完全に共通である。")
    print("  縦は 268 バイトずつ、横は 228 / 223 バイト。")

    print("\n--- 2. 縦と横の違い ---")
    for name, addr in WORKERS.items():
        body = function_body(img, addr, limit=0x400)
        row_step = [i for i in body if i.mnemonic in ("add", "sub")
                    and i.op_str in ("ecx, 8", "eax, 8", "edx, 8")]
        stride = [i for i in body if "+ 0xec]" in i.op_str]
        print(f"  {name}: 画素単位(±8バイト)の歩き {len(row_step)}箇所、"
              f"行幅 fpip+0xEC の読み {len(stride)}箇所")
        checks.append(len(stride) == 1)
    check("4本とも行幅は fpip+0xEC(画素数)から取る", all(checks[-4:]))
    print("  縦は「行ポインタを ±行幅 で動かし、行の中は +8 で舐める」、")
    print("  横は「行の中で src を +8、dst を -8 で寄せていく」。")

    print("\n--- 3. スレッド分割は4本とも行で割る ---")
    for name, addr in WORKERS.items():
        body = function_body(img, addr, limit=0x400)
        idivs = [i for i in body if i.mnemonic == "idiv"]
        guard = [i for i in body if i.mnemonic == "jge"]
        height = [i for i in body if "+ 0xb8]" in i.op_str]
        width = [i for i in body if "+ 0xb4]" in i.op_str]
        print(f"  {name}: idiv {len(idivs)}個(y0 と y1)、`jge` の空き番ガード "
              f"{len(guard)}個、fpip+0xB8 の読み {len(height)}、"
              f"fpip+0xB4 の読み {len(width)}")
        checks.append(len(idivs) == 2 and len(guard) == 1)
    check("4本とも thread_split.md (B) の形(y0/y1 と jge ガードだけ)",
          all(checks[-4:]))
    print("  縦のワーカーは分割対象の寸法が **fpip+0xB8(= 新しい高さ h')** で、")
    print("  これは func_proc が `h + 境目調整` に書き換えたあとの値。")
    print("  横のワーカーは fpip+0xB8(高さ)で割り、fpip+0xB4(= 新しい幅)を")
    print("  行の中のループ回数に使う ―― **横向きでも列分割にはならない**。")

    print("\n--- 4. 触るのはアルファだけ、色は素通り ---")
    for name, addr in WORKERS.items():
        body = function_body(img, addr, limit=0x400)
        muls = [i for i in body if i.mnemonic == "imul"]
        sx = [i for i in body if i.mnemonic == "movsx"]
        stores = [i for i in body if i.mnemonic == "mov" and i.op_str.startswith("word ptr")]
        print(f"  {name}: imul {len(muls)}個、movsx {len(sx)}個、"
              f"16bit ストア {len(stores)}個")
        checks.append(len(sx) == 1)
    check("4本とも `movsx` は1つだけ = 符号付きで読むのは +6 のアルファのみ",
          all(checks[-4:]))
    reads = [i.op_str for i, _ in disasm_range(img, WORKERS["上側"], 0x110, resolve=False)
             if i.mnemonic in ("mov", "movsx") and "word ptr [edx" in i.op_str]
    print(f"  上側 が src から読む 16bit: {reads}")
    check("読むのは +0 / +2 / +4 / +6 の4チャンネルだけ", len(reads) == 4)
    print("  `+0`/`+2`/`+4`(y/cb/cr)は `mov bp, ...` → `mov ..., bp` で")
    print("  そのまま横流し、`+6`(a)だけが `movsx` → `imul` → `sar 12`。")
    print("  → 鏡像の**色は元画像と完全に同じ**で、薄くなるのはアルファだけ。")
    print("    プリマルチプライされていないバッファなので、これで正しく")
    print("    半透明になる(box_blur.md §1 の逆で、割り戻しが要らない)。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
