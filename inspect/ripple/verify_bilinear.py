"""標本の取り方 ―― 1/256 画素の固定小数と、アルファ加重の双一次補間。

`波紋` は解析済みで初めて**双一次補間を最後まで読めた**エフェクトである
(`レンズブラー` の拡大側は未読のまま)。標本位置は 1/256 画素:

    sx = x·256 + trunc(dx2 · amp)          // 0x1008305a〜0x10083092
    sy = y·256 + trunc(dy2 · amp)
    fx = sx & 0xff,  fy = sy & 0xff        // 端数
    ix = sx >> 8,    iy = sy >> 8          // sar なので負でも floor

4つの標本 `(ix,iy) (ix+1,iy) (ix,iy+1) (ix+1,iy+1)` それぞれについて

    w = (a · wx · wy) >> 16                // wx,wy は 256-f または f
    if (w != 0) { Σc += c·w ; }  Σw += w

を足し、最後に

    出力.a = Σw                            // 割らずにそのまま
    出力.c = Σ(c·w) / Σw                   // Σw == 0 なら画素ごと 0

とする。`Σw` を割らずにアルファへ書けるのは、4つの重みの和が
`a·65536 >> 16 = a` になるからで、**アルファ自体が双一次補間された値**に
なっている。色は `box_blur.md` §1 と同じアルファ加重平均である。

Run via main.py:
    uv run main.py inspect/ripple/verify_bilinear.py
"""

from tools.cints import c_div
from tools.disasm import disasm_range
from tools.pe_image import PEImage

WORKER = 0x10082EB0


def sar(x: int, n: int) -> int:
    return x >> n


def taps(sx: int, sy: int) -> list:
    """(ix, iy, wx, wy) の4つ組。重みはまだアルファを掛けていない。"""
    fx, fy = sx & 0xFF, sy & 0xFF
    ix, iy = sar(sx, 8), sar(sy, 8)
    return [(ix, iy, 0x100 - fx, 0x100 - fy),
            (ix + 1, iy, fx, 0x100 - fy),
            (ix, iy + 1, 0x100 - fx, fy),
            (ix + 1, iy + 1, fx, fy)]


def sample(img_rows, w, h, sx, sy):
    """ワーカーの1画素ぶん。`img_rows[y][x] = (y, cb, cr, a)`。"""
    acc, total = [0, 0, 0], 0
    for ix, iy, wx, wy in taps(sx, sy):
        if not (0 <= ix < w and 0 <= iy < h):
            continue
        px = img_rows[iy][ix]
        weight = (px[3] * wy * wx) >> 16
        if weight:
            for i in range(3):
                acc[i] += px[i] * weight
        total += weight
    if total == 0:
        return (0, 0, 0, 0)
    # 0x100832a3 の idiv は0方向切り捨て。cb/cr は符号付きなのでここが効く
    return tuple(c_div(acc[i], total) for i in range(3)) + (total,)


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    body = {i.address: i for i, _ in disasm_range(img, WORKER, 0x480, resolve=False)}

    print("--- 1. 1/256 画素の固定小数 ---")
    seq = [(0x10083075, "shl", "edx, 7"),
           (0x10083089, "and", "edi, 0xff"),
           (0x10083094, "mov", "ecx, 0x100"),
           (0x10083099, "sub", "ecx, edi"),
           (0x100830bd, "sar", "eax, 8"),
           (0x100830d1, "sar", "esi, 8")]
    for va, mnem, ops in seq:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("6命令が読み通り", all(checks[-6:]))
    print("  `shl edx, 7` は `2x << 7 = x << 8` ―― 座標が既に2倍なので")
    print("  シフト量が1つ少ない。§2 の `dx2` が2倍座標である裏返し。")
    print("  整数部は `sar`(算術シフト)なので**負でも floor**、")
    print("  端数は `and 0xff` なので常に 0..255 の非負。組にして正しい補間になる。")

    print("\n--- 2. 4つの標本と重み ---")
    print(f"  {'sx':>8}{'sy':>8}  4標本 (ix, iy, wx, wy)")
    for sx, sy in ((10 * 256, 20 * 256), (10 * 256 + 64, 20 * 256 + 192),
                   (-3 * 256 - 64, 5 * 256)):
        print(f"  {sx:>8}{sy:>8}  {taps(sx, sy)}")
    check("端数 0 のときは第1標本の重みが 256×256 = 全部",
          taps(2560, 5120)[0][2:] == (0x100, 0x100))
    check("4つの重み(wx·wy)の和は常に 65536",
          all(sum(wx * wy for _, _, wx, wy in taps(sx, sy)) == 0x10000
              for sx in range(0, 1000, 37) for sy in range(0, 1000, 53)))
    check("負の座標でも `sar` が floor なので端数は正しく 0..255",
          taps(-3 * 256 - 64, 0)[0][0] == -4
          and taps(-3 * 256 - 64, 0)[0][2] == 0x100 - 0xC0)

    print("\n--- 3. 重みはアルファ込み、枠外は数えない ---")
    seq2 = [(0x100830e6, "jl", "0x10083131"),
            (0x100830ec, "jge", "0x10083131"),
            (0x100830f8, "movsx", "ebx, word ptr [ecx + 6]"),
            (0x100830fc, "imul", "ebx, edx"),
            (0x100830ff, "imul", "ebx, dword ptr [esp + 0x3c]"),
            (0x10083104, "sar", "ebx, 0x10"),
            (0x10083107, "je", "0x10083129")]
    for va, mnem, ops in seq2:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("7命令が読み通り(範囲判定 → アルファ × wx × wy >> 16 → 0 なら色を飛ばす)",
          all(checks[-7:]))
    bounds = [i for a, i in body.items()
              if i.mnemonic in ("jl", "jge") and 0x100830E0 <= a < 0x10083250]
    print(f"  4標本ぶんの範囲判定: {len(bounds)} 本 "
          f"(1標本につき x<0 / x>=w / y<0 / y>=h の4本)")
    check("16本ある = 4標本 × 4条件", len(bounds) == 16, f"{len(bounds)}")
    print("  → 枠外の標本は重みごと落ちるので、**画像の外は黒ではなく")
    print("    「無かったこと」になる**。端では残った標本だけで色が決まり、")
    print("    アルファ(= Σw)だけが落ちて透明にフェードする。")

    print("\n--- 4. 出力 ---")
    seq3 = [(0x10083296, "cmp", "ecx, eax"),
            (0x10083298, "je", "0x100832bd"),
            (0x1008329e, "mov", "word ptr [ebp + 6], cx"),
            (0x100832a3, "idiv", "ecx"),
            (0x100832a5, "mov", "word ptr [ebp], ax")]
    for va, mnem, ops in seq3:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("5命令が読み通り(Σw をそのままアルファへ、色は Σ(c·w)/Σw)",
          all(checks[-5:]))

    flat = [[(3000, -100, 200, 4096)] * 8 for _ in range(8)]
    got = sample(flat, 8, 8, 4 * 256 + 128, 4 * 256 + 128)
    print(f"  一様な不透明画像を中央でサンプル -> {got}")
    check("一様な領域では色がそのまま返る", got[:3] == (3000, -100, 200))
    check("アルファは 4096 を割り込まない(丸めで最大1)",
          4095 <= got[3] <= 4096, f"{got[3]}")
    worst = 0
    for fx in range(0, 256, 7):
        for fy in range(0, 256, 11):
            a = sample(flat, 8, 8, 4 * 256 + fx, 4 * 256 + fy)[3]
            worst = max(worst, 4096 - a)
    check("端数を振っても Σw の欠けは最大 3(4回の >>16 の切り捨て)",
          worst <= 3, f"最大の欠け {worst}")
    print("  → 4つの重みを個別に `>>16` するので、和は `a` にわずかに足りない。")
    print(f"    不透明な画像でも `波紋` を通すとアルファが 4096 から "
          f"{4096 - worst} まで")
    print("    落ちうる ―― 見た目にはまず分からない量だが、**完全な不透明は")
    print("    保存されない**。")
    print("  色の割り算は `idiv`(0方向切り捨て)なので、負の色差 cb/cr は")
    print("  0 側へ寄る ―― integer_semantics.md §1 の食い違いがここにも出る。")

    print("\n--- 5. 枠の外へ出たとき ---")
    print(f"  {'標本位置':>16}{'出力':>28}")
    for sx, sy in ((0, 0), (-1 * 256, 4 * 256), (-2 * 256, 4 * 256),
                   (7 * 256 + 128, 4 * 256)):
        print(f"  {f'({sx},{sy})':>16}{str(sample(flat, 8, 8, sx, sy)):>28}")
    check("完全に外なら (0,0,0,0) = 透明",
          sample(flat, 8, 8, -2 * 256, 4 * 256) == (0, 0, 0, 0))
    check("半分だけ外ならアルファが半分になる",
          1900 < sample(flat, 8, 8, -1 * 256 + 128, 4 * 256)[3] < 2200,
          f"{sample(flat, 8, 8, -1 * 256 + 128, 4 * 256)[3]}")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
