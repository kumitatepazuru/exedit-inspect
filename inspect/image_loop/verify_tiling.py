"""敷き詰め ―― オブジェクト版は**広げて**、フレーム版は**縮めて**並べる。

同じ「`横回数 × 縦回数` に並べる」でも、2つの `func_proc` はやることが逆である:

  * オブジェクト版(`0x1005a9c2`〜)は `fpip+0xB4` / `+0xB8` を
    `w × 横回数` / `h × 縦回数` に**広げて**から敷き詰める。
    広げきれないときだけ、先に `table[0x58]`(縮小)で元画像を小さくし、
    縮めた分を `fpip+0xE0`(拡大率の分数)で埋め合わせる。
  * フレーム版(`0x1005ac70`)はフレームの寸法を変えられないので、
    最初から `table[0x58]` で `1/横回数 × 1/縦回数` に**縮めて**から敷き詰める。

どちらも敷き詰め自体は `table[0x44]`(矩形転送、モード `0x13000003` =
単純コピー)の繰り返しで、**画素ループも補間も持たない**。

Run via main.py:
    uv run main.py inspect/image_loop/verify_tiling.py
"""

from tools.cints import c_div
from tools.disasm import disasm_range
from tools.pe_image import PEImage

PROC_OBJ = 0x1005A570
PROC_FRAME = 0x1005AC70
END = 0x1005B047
MAX_W = 0x10196748
MAX_H = 0x101920E0


def fit(w: int, h: int, nx: int, ny: int, max_w: int, max_h: int):
    """`0x1005a9c2`〜`0x1005aa42`。縮小後の1タイルの寸法を返す。"""
    tw = min(c_div(max_w, nx), w)                    # 0x1005a9ce / 0x1005a9ee
    th = min(c_div(max_h, ny), h)                    # 0x1005a9de / 0x1005a9f8
    if tw == w and th == h:
        return w, h, False                           # 縮小不要
    if h * tw > w * th:                              # 縦のほうが厳しい
        tw = max(c_div(w * th, h), 1)
    else:
        th = max(c_div(h * tw, w), 1)
    return tw, th, True


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    obj = {i.address: i for i, _
           in disasm_range(img, PROC_OBJ, PROC_FRAME - PROC_OBJ, resolve=False)}
    frame = {i.address: i for i, _
             in disasm_range(img, PROC_FRAME, END - PROC_FRAME, resolve=False)}

    print("--- 1. 回数は 1 以上にクランプされる ---")
    seq = [(0x1005a58e, "cmp", "edx, esi"),
           (0x1005a59a, "mov", "dword ptr [esp + 0x14], esi"),
           (0x1005a5a0, "jge", "0x1005a5a8"),
           (0x1005a5a2, "mov", "dword ptr [esp + 0x20], esi")]
    for va, mnem, ops in seq:
        insn = obj.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("4命令が読み通り(esi = 1)", all(checks[-4:]))
    print("  トラックバーの下限が 1 なので UI からは踏めない保険。")

    print("\n--- 2. オブジェクト版: 広げる、無理なら縮める ---")
    seq2 = [(0x1005a9c2, "mov", f"eax, dword ptr [0x{MAX_W:08x}]"),
            (0x1005a9ce, "idiv", "dword ptr [esp + 0x14]"),
            (0x1005a9d8, "mov", f"eax, dword ptr [0x{MAX_H:08x}]"),
            (0x1005aa02, "je", "0x1005ab2c"),
            (0x1005aaf5, "call", "dword ptr [edx + 0x58]"),
            (0x1005ab11, "fimul", "dword ptr [ebx + 0xe0]"),
            (0x1005ab26, "mov", "dword ptr [ebx + 0xe0], eax"),
            (0x1005ac40, "mov", "dword ptr [ebx + 0xb4], ebp"),
            (0x1005ac53, "mov", "dword ptr [ebx + 0xb8], ecx")]
    for va, mnem, ops in seq2:
        insn = obj.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("9命令が読み通り", all(checks[-9:]))
    print("  縮小が要るかどうかは `min(最大幅/横回数, w)` が `w` のままかで決める。")
    print("  縮めたときは `fpip+0xE0`(拡大率の分数、inspect/base §4)に")
    print("  `× 元の幅 / 縮めた幅` を掛けて、**見かけの大きさを保つ**。")

    print(f"\n  {'w':>6}{'h':>6}{'横回数':>8}{'縦回数':>8}"
          f"{'タイル寸法':>14}{'縮小':>6}{'最終キャンバス':>18}")
    for w, h, nx, ny in ((640, 480, 1, 1), (640, 480, 2, 2), (640, 480, 8, 8),
                         (640, 480, 40, 1), (100, 400, 20, 20)):
        tw, th, shrunk = fit(w, h, nx, ny, 4000, 4000)
        print(f"  {w:>6}{h:>6}{nx:>8}{ny:>8}{f'{tw}x{th}':>14}"
              f"{'あり' if shrunk else '―':>6}{f'{tw * nx}x{th * ny}':>18}")
        checks.append(tw * nx <= 4000 and th * ny <= 4000)
    check("縮小後のキャンバスは必ず上限以内", all(checks[-5:]))
    check("収まるときは元の寸法のまま", fit(640, 480, 2, 2, 4000, 4000)[2] is False)
    check("縦横比を保つ(厳しい側に合わせる)",
          fit(640, 480, 8, 8, 4000, 4000)[:2] == (500, 375))
    print("  → `横回数 × 縦回数` を上げていくと、あるところから**タイル自体が")
    print("    小さくなる**。キャンバス上限(AviUtl の `最大画像サイズ`)次第で")
    print("    どこから縮むかが変わる。")

    print("\n--- 3. フレーム版: 最初から縮める ---")
    seq3 = [(0x1005ac8e, "lea", "edx, [ebx + ebx*4]"),
            (0x1005aca9, "cmp", "dword ptr [edx], 1"),
            (0x1005acd3, "idiv", "edi"),
            (0x1005ad15, "mov", "edx, 0x3e8"),
            (0x1005adb7, "call", "dword ptr [eax + 0x58]"),
            (0x1005b03a, "mov", "eax, 1")]
    for va, mnem, ops in seq3:
        insn = frame.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("6命令が読み通り", all(checks[-6:]))
    print("  `lea` の連鎖 `x*5*5*5*8` は `x*1000` ―― 1/1000 単位の縮小率を作る。")
    print("  `0x3e8 = 1000` が下限クランプで、**1.0 倍より拡大はしない**。")
    print("  タイル寸法は切り上げ除算 `(w + 横回数 - 1)/横回数` で、")
    print("  端のタイルが欠けないようにしてある。")
    grows = [i for i in frame.values() if i.mnemonic == "mov"
             and i.op_str.startswith(("dword ptr [ebp + 0xc], ",
                                      "dword ptr [ebp + 0x10], "))]
    check("フレーム版はフレームの寸法(fpip+0xC/+0x10)を書き換えない",
          not grows, f"{[hex(i.address) for i in grows]}")
    limits = [i for i in frame.values()
              if f"0x{MAX_W:08x}" in i.op_str or f"0x{MAX_H:08x}" in i.op_str]
    check("最大キャンバスも見ない(そもそも広げないので不要)", not limits)

    print("\n--- 4. 敷き詰めは table[0x44] の繰り返し ---")
    for label, code in (("オブジェクト版", obj), ("フレーム版", frame)):
        blits = [i for i in code.values() if i.mnemonic == "call" and "0x44]" in i.op_str]
        clears = [i for i in code.values() if i.mnemonic == "call" and "0x48]" in i.op_str]
        modes = sorted({i.op_str for i in code.values() if i.mnemonic == "push"
                        and i.op_str.startswith("0x13")})
        resize = [i for i in code.values() if i.mnemonic == "call" and "0x58]" in i.op_str]
        print(f"  {label:<14} table[0x44] {len(blits)}箇所、"
              f"table[0x48] {len(clears)}箇所、table[0x58] {len(resize)}箇所、"
              f"モード語 {modes}")
        checks.append(len(blits) >= 1 and len(modes) == 1)
    check("2つとも転送はすべて単純コピー(モード語の上位バイトが 0x13)",
          all(checks[-2:]))
    print("  下位バイトが違うのは画素サイズの申告 ―― オブジェクト版は")
    print("  `0x13000003`(転送元・先とも8バイト画素)、フレーム版は")
    print("  `0x13000000`(どちらも6バイト画素)。blend_modes.md §2 の通り。")
    print("  オブジェクト版の `table[0x44]` が2箇所あるのは、"
          "スクロールの巻き戻し(verify_scroll.py §5)と敷き詰めで別々だから。")
    print("  **どちらの版も画素を1つも直接触らない** ―― 拡張編集の")
    print("  矩形転送・縮小ルーチンだけで組み立てられている。")

    print("\n--- 5. 最終的なキャンバス ---")
    print("  オブジェクト版: fpip+0xB4 = タイル幅 × 横回数、"
          "fpip+0xB8 = タイル高 × 縦回数")
    print("  フレーム版:     寸法は変えない(縮めた絵をフレーム一杯に敷く)")
    print("  → **オブジェクト版は `横回数` を上げると外接矩形がそのまま伸びる**。")
    print("    `サイズ固定` に相当するチェックは無いので、避ける手段は無い。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
