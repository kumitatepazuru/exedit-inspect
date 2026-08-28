"""**適応的スーパーサンプリング** ―― 中心へ寄るほど標本数を増やす。

極座標写像は中心に近いほど「元画像の1行ぶんが数画素に潰れる」ので、
1点だけ拾うと激しくエイリアスする。ワーカーはそれを画素ごとに数えて対処する
(`0x10074b91`〜`0x10074c66`):

    r >= 1 : 標本数 = trunc( 1.414 × w×256 / (2π r) + 渦巻ぶん )
    r <  1 : 標本数 = trunc( 1.414 × w×256 / (2π)  + 渦巻ぶん )   // r で割らない
    渦巻ぶん = min( |渦巻係数| × w × 1.414×256/π , w×256 )

    標本数 <= 257 : 双一次補間で1点だけ拾う                // 0x10074c6c
    標本数 >  257 : 元の行に沿って 標本数/256 画素ぶんを平均  // 0x10074e3a

`1.414` は √2 の近似で、出力1画素の対角線ぶんを見込む安全率。
`w×256/(2π r)` は「出力1画素の弧に対応する元画像の列数(1/256 単位)」なので、
**標本数 = その弧が元画像で何画素ぶんか** ということになる。

`257`(= `0x101`)というしきい値は 1 画素と 1/256 画素ぶんの余裕で、
「元画像1画素より広い弧を1点で代表しない」という判定である。

Run via main.py:
    uv run main.py inspect/polar_coordinate_transform/verify_supersampling.py
"""

import math

from tools.disasm import disasm_range
from tools.pe_image import PEImage

WORKER = 0x10074AC0
SQRT2 = 0x1009A808        # 1.414
C1414_2PI = 0x1009A810    # 1.414/(2π)
C1414_PI_256 = 0x1009A7F0  # 1.414×256/π
THRESHOLD = 0x101


def sample_count(w: int, r: float, spiral_extra: float) -> int:
    """`0x10074b91`〜`0x10074bdd`。"""
    if r < 1.0:
        base = (w << 8) * (1.414 / (2 * math.pi))
    else:
        base = (w << 8) / (r * 2 * math.pi) * 1.414
    return int(base + spiral_extra)


def spiral_extra(w: int, spiral_k: float) -> float:
    """`0x10074a02`〜`0x10074a58`。`w×256` で頭打ち。"""
    v = abs(spiral_k * w * (1.414 * 256 / math.pi))
    return min(v, float(w * 256))


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    body = {i.address: i for i, _ in disasm_range(img, WORKER, 0x7DA, resolve=False)}
    proc = {i.address: i for i, _
            in disasm_range(img, 0x100748A0, 0x212, resolve=False)}

    print("--- 1. 定数 ---")
    for va, want, what in ((SQRT2, 1.414, "√2 の近似 ―― 出力1画素の対角線"),
                           (C1414_2PI, 1.414 / (2 * math.pi), "1.414/(2π)"),
                           (C1414_PI_256, 1.414 * 256 / math.pi, "1.414×256/π")):
        got = img.f64(va)
        print(f"  0x{va:08x} = {got!r:<22} {what}")
        checks.append(abs(got - want) < 1e-10)
    check("3つの定数が読み通り", all(checks[-3:]))
    print("  `1.414` は `sqrt(2)` = 1.41421356... の**小数第3位までの近似**で、")
    print("  イメージ中でこの定数を使うのは極座標変換だけ。")

    print("\n--- 2. 標本数の作り方 ---")
    seq = [(0x10074b8f, "fsqrt", ""),
           (0x10074b91, "fcom", "qword ptr [0x1009a428]"),
           (0x10074b99, "test", "ah, 5"),
           (0x10074ba3, "shl", "eax, 8"),
           (0x10074bae, "fmul", f"qword ptr [0x{C1414_2PI:08x}]"),
           (0x10074bc9, "fmul", "qword ptr [0x1009a738]"),
           (0x10074bcf, "fdivp", "st(1)"),
           (0x10074bd1, "fmul", f"qword ptr [0x{SQRT2:08x}]"),
           (0x10074bd7, "fadd", "qword ptr [0x101e48d8]"),
           (0x10074bdd, "call", "0x10091ad8")]
    for va, mnem, ops in seq:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}".strip() if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("10命令が読み通り", all(checks[-10:]))
    print("  `r < 1` のときは `r` で割らずに `1.414/(2π)` を直接掛ける ――")
    print("  **中心の1画素でゼロ除算にならないための分岐**である。")

    print("\n--- 3. 渦巻ぶんの上乗せ ---")
    seq2 = [(0x10074a0e, "fmul", "st(1)"),
            (0x10074a10, "fmul", f"qword ptr [0x{C1414_PI_256:08x}]"),
            (0x10074a1c, "fcomp", "qword ptr [0x1009a3c0]"),
            (0x10074a2f, "fchs", ""),
            (0x10074a37, "fmul", "qword ptr [0x1009a4a0]"),
            (0x10074a43, "fcomp", "st(1)"),
            (0x10074a47, "and", "eax, 0x4100")]
    for va, mnem, ops in seq2:
        insn = proc.get(va)
        got = f"{insn.mnemonic} {insn.op_str}".strip() if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("7命令が読み通り(絶対値を取って w×256 で頭打ち)", all(checks[-7:]))
    print(f"  {'渦巻(表示)':>12}{'渦巻係数':>14}{'上乗せ':>12}{'頭打ち':>8}")
    for shown, k in ((0.00, 0.0), (1.00, 2 * math.pi / 100),
                     (8.00, 8 * 2 * math.pi / 100), (-8.00, -8 * 2 * math.pi / 100)):
        raw = spiral_extra(64, k)
        capped = abs(k * 64 * (1.414 * 256 / math.pi)) > 64 * 256
        print(f"  {shown:>12.2f}{k:>14.5f}{raw:>12.1f}"
              f"{'あり' if capped else '―':>8}")
        checks.append(raw <= 64 * 256)
    check("上乗せは w×256 を超えない", all(checks[-4:]))
    print("  渦巻は元画像の列を半径方向へ引きずるので、その分も標本に含める。")
    print("  絶対値を取るのは、**渦巻の向き(符号)で標本数を変えないため**。")

    print("\n--- 4. しきい値 257 ---")
    seq3 = [(0x10074c5a, "cmp", "ecx, 0x101"),
            (0x10074c66, "jg", "0x10074e3a")]
    for va, mnem, ops in seq3:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("2命令が読み通り", all(checks[-2:]))
    print("  `0x101 = 257` は「元画像1画素(256)+1」。これを超えたら平均へ。")

    w = 640
    print(f"\n  w = {w}、渦巻なしのとき(標本数と、平均に入るかどうか):")
    print(f"  {'中心からの距離 r':>18}{'標本数':>10}{'元画像で何画素':>16}{'経路':>10}")
    for r in (0.0, 0.5, 1, 10, 100, 200, 361, 362, 1000):
        n = sample_count(w, r, 0.0)
        route = "平均" if n > THRESHOLD else "双一次"
        print(f"  {r:>18}{n:>10}{n / 256:>16.2f}{route:>10}")
    boundary = next(r for r in range(1, 5000)
                    if sample_count(w, r, 0.0) <= THRESHOLD)
    print(f"  → 切り替わるのは r = {boundary} 付近。"
          f"それより内側は必ず平均経路に入る。")
    check("十分内側では平均、外側では双一次",
          sample_count(w, 1, 0.0) > THRESHOLD
          and sample_count(w, 2000, 0.0) <= THRESHOLD)
    check("切り替わり半径 ≒ 1.414·w/(2π) ―― 出力の外周が元画像の幅と釣り合う点",
          abs(boundary - 1.414 * w / (2 * math.pi)) < 3,
          f"{boundary} vs {1.414 * w / (2 * math.pi):.1f}")

    print("\n--- 5. 平均経路の中身 ---")
    avg = [i for a, i in body.items() if 0x10074E3A <= a < 0x10075240]
    sar12 = [i for i in avg if i.mnemonic == "sar" and i.op_str.endswith(", 0xc")]
    idiv_w = [i for i in avg if i.mnemonic == "idiv"
              and "0x101e48c8" in i.op_str]
    bounds = [i for i in avg if i.mnemonic in ("jl", "jge")]
    print(f"  `sar ..., 0xc`(重みを Q12 に正規化): {len(sar12)} 箇所")
    print(f"  `idiv w`(列を w で巻き付ける): {len(idiv_w)} 箇所")
    print(f"  範囲判定の分岐: {len(bounds)} 箇所")
    check("平均経路にも列の巻き付けがある", len(idiv_w) >= 1)
    check("重みの正規化に sar 12 を使う(Q12)", len(sar12) >= 3)
    print("  平均は元画像の**行に沿って**(= 角度方向に)取る。半径方向には")
    print("  取らないので、`渦巻` で斜めに引きずられた成分は完全には")
    print("  均されない ―― `渦巻ぶん` の上乗せはその埋め合わせに見える。")

    print("\n--- 6. 双一次補間側 ---")
    bil = [i for a, i in body.items() if 0x10074C6C <= a < 0x10074E3A]
    movsx = [i for i in bil if i.mnemonic == "movsx"]
    sar16 = [i for i in bil if i.mnemonic == "sar" and i.op_str.endswith(", 0x10")]
    print(f"  `movsx`(16bit の読み出し): {len(movsx)} 箇所")
    print(f"  `sar ..., 0x10`(重み >> 16): {len(sar16)} 箇所")
    check("4標本 × 4チャンネルぶんの読み出しがある", len(movsx) >= 8)
    check("重みは 256×256 を >>16 で正規化(波紋 と同じ形)", len(sar16) >= 2)
    print("  `波紋`(inspect/ripple)の双一次補間とまったく同じ形 ――")
    print("  端数は `and 0xff`、整数部は `sar 8`、重みは `(256-f)` と `f` の積を")
    print("  `>>16`。**アルファ加重**である点も同じ。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
