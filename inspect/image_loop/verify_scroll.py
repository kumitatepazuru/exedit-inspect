"""`速度X` / `速度Y` ―― **キーフレームを積分する**唯一のエフェクト。

スクロール量は「速度 × 経過フレーム」だが、`速度X`/`速度Y` 自体が
中間点でアニメーションしていることがある。`func_proc` はそれを見て2つの
経路に分かれる(`0x1005a5b7`):

    if (fp[0xFC][8] == 0 && fp[0xFC][0xC] == 0)      // 速度X/速度Y が両方とも静止
        総移動量 = 速度 × frame                       // 掛け算1回
    else
        区間を頭からたどって Σ(その区間の速度 × その区間のフレーム数)

後者は `table[0x10]`(区間の列挙を開始)/ `table[0x04]`(区間の情報を取る)/
`table[0x08]`(次の区間へ)の3つを回す。**トラックバーのアニメーションを
自分で読むエフェクトは解析済みでこれだけ**である。

そのあと `/10`(表示スケール)して画素単位にし、`w`/`h` で正の剰余を取って
「巻き戻しの量」にする。実際のスクロールは**画像を巻き戻して敷き直す**
(`table[0x44]` を4回)ことで実現される ―― 画素ループも補間も無い。

Run via main.py:
    uv run main.py inspect/image_loop/verify_scroll.py
"""

from tools.cints import c_div, c_mod, msvc_div
from tools.disasm import disasm_range
from tools.pe_image import PEImage

PROC_OBJ = 0x1005A570
MAGIC_10 = 0x66666667      # 0x1005a664 / 0x1005a678


def positive_mod(v: int, m: int) -> int:
    """`0x1005a6be`〜`0x1005a6e2`。`idiv` を2回で非負の剰余にする。"""
    r = c_mod(v, m)
    return c_mod(r + m, m)


def scroll_offset(speed_raw: int, frame: int) -> int:
    """静止している速度トラックでの総移動量[画素]。"""
    return msvc_div(speed_raw * frame, MAGIC_10, 2)


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    body = {i.address: i for i, _
            in disasm_range(img, PROC_OBJ, 0x2A0, resolve=False)}

    print("--- 1. 静止しているかどうかの判定 ---")
    seq = [(0x1005a5a8, "mov", "edx, dword ptr [ecx + 0xfc]"),
           (0x1005a5b7, "cmp", "dword ptr [edx + 8], edi"),
           (0x1005a5bd, "jne", "0x1005a5d9"),
           (0x1005a5bf, "cmp", "dword ptr [edx + 0xc], edi"),
           (0x1005a5c2, "jne", "0x1005a5d9"),
           (0x1005a5ca, "imul", "edi, esi"),
           (0x1005a5cd, "imul", "eax, esi")]
    for va, mnem, ops in seq:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("7命令が読み通り", all(checks[-7:]))
    print("  `fp+0xFC` はトラックバーごとの配列で、添字 2/3 が 速度X/速度Y。")
    print("  0 なら「区間内で値が変わらない」と読める ―― 変わらないなら")
    print("  `速度 × frame` の掛け算1回で済む。")
    print("  (`fp+0xFC` は filter_registration.md に無いフィールド。")
    print("   トラックバーの補間方法を指す配列だと読めるが、中身は未追跡。)")

    print("\n--- 2. 区間をたどる経路 ---")
    seq2 = [(0x1005a5e7, "call", "dword ptr [eax + 0x10]"),
            (0x1005a609, "call", "dword ptr [eax + 4]"),
            (0x1005a61b, "call", "dword ptr [ecx + 8]"),
            (0x1005a62b, "sub", "eax, edx"),
            (0x1005a631, "cmp", "eax, esi"),
            (0x1005a647, "imul", "edx, eax"),
            (0x1005a64a, "imul", "ecx, eax"),
            (0x1005a65b, "jg", "0x1005a5f5")]
    for va, mnem, ops in seq2:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("8命令が読み通り", all(checks[-8:]))
    print("  `table[0x10](fp+0xE4)` で列挙を開始し、`table[0x04](ハンドル, &buf)` で")
    print("  区間の情報を取り、`table[0x08](ハンドル)` で次へ進む。")
    print("  `buf` から取り出すのは区間の開始/終了フレーム(差がフレーム数)と、")
    print("  その区間の 速度X/速度Y(`buf+8` / `buf+0xC`)。")
    print("  残りフレーム数を超えないよう頭打ちしながら、Σ(速度 × 期間)を積む。")
    print("  → **`速度` に中間点を打つと、加速する / 途中で止まる といった")
    print("    スクロールが正しく積分される。** 位置が飛ばないのはこのため。")

    print("\n--- 3. /10 はマジックナンバー除算 ---")
    seq3 = [(0x1005a664, "mov", "eax, 0x66666667"),
            (0x1005a66c, "imul", "edi"),
            (0x1005a66e, "sar", "edx, 2")]
    for va, mnem, ops in seq3:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("3命令が読み通り(0x66666667 + sar 2 = /10)", all(checks[-3:]))
    check("実際に /10 と一致する",
          all(msvc_div(x, MAGIC_10, 2) == c_div(x, 10)
              for x in range(-100000, 100000, 997)))
    print("  `速度` の表示スケールが 10 なので、`速度 × frame` を 10 で割ると")
    print("  **画素単位**になる。したがって `速度X = 1.0` は「1フレームで1画素」。")
    print(f"  {'速度(表示)':>12}{'30フレーム後の移動量[px]':>26}")
    for shown, raw in ((1.0, 10), (10.0, 100), (100.0, 1000), (-25.0, -250)):
        print(f"  {shown:>12.1f}{scroll_offset(raw, 30):>26}")
        checks.append(scroll_offset(raw, 30) == int(shown * 30))
    check("移動量 = 速度(表示値) × フレーム数", all(checks[-4:]))
    print("  フレームレートには依らない ―― `ラスター` の `周期` が秒基準なのと")
    print("  対照的で、**fps を変えるとスクロールの速さが変わる**。")

    print("\n--- 4. 巻き戻し量は非負の剰余 ---")
    print(f"  {'総移動量':>10}{'w':>6}{'剰余':>8}")
    for v, m in ((0, 100), (30, 100), (100, 100), (250, 100),
                 (-30, 100), (-250, 100)):
        print(f"  {v:>10}{m:>6}{positive_mod(v, m):>8}")
        checks.append(0 <= positive_mod(v, m) < m)
    check("`idiv` 2回で必ず 0 <= 剰余 < w になる", all(checks[-6:]))
    check("負の速度でも正の剰余", positive_mod(-30, 100) == 70)
    print("  C の `%` は符号が被除数に従うので、`(v % w + w) % w` と2回割って")
    print("  非負にしている(integer_semantics.md §1)。")

    print("\n--- 5. スクロールは「巻き戻して敷き直す」 ---")
    seq4 = [(0x1005a6e4, "test", "ecx, ecx"),
            (0x1005a6ee, "je", "0x1005a7ee"),
            (0x1005a715, "call", "dword ptr [eax + 0x48]"),
            (0x1005a786, "push", "0x13000003"),
            (0x1005a7ac, "call", "dword ptr [edx + 0x44]"),
            (0x1005a7e2, "mov", "dword ptr [ebx + 0xb0], ecx")]
    for va, mnem, ops in seq4:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("6命令が読み通り", all(checks[-6:]))
    print("  剰余が両方 0 なら何もしない。そうでなければ")
    print("    1) `table[0x48]` で対バッファを透明に消す")
    print("    2) `table[0x44]` を最大4回、モード `0x13000003`(単純コピー)で")
    print("       4つの矩形に分けて写す ―― `dst(x,y) = src((x+ox) mod w, (y+oy) mod h)`")
    print("    3) `fpip+0xAC` と `+0xB0` を入れ替える")
    print("  **画素ループも補間も無い**。だからスクロールは常に整数画素で、")
    print("  小数の位置には止まらない。")

    print("\n  4つの矩形(w=100, h=60, ox=30, oy=20 のとき):")
    w, h, ox, oy = 100, 60, 30, 20
    rects = []
    for band, (dy, sy, bh) in enumerate(((0, oy, h - oy), (h - oy, 0, oy))):
        for col, (dx, sx, bw) in enumerate(((0, ox, w - ox), (w - ox, 0, ox))):
            rects.append((dx, dy, sx, sy, bw, bh))
            print(f"    dst({dx:>3},{dy:>3}) <- src({sx:>3},{sy:>3})  "
                  f"{bw}x{bh}")
    check("4矩形の面積の合計が w*h", sum(r[4] * r[5] for r in rects) == w * h)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
