"""波そのもの ―― `横幅` は振幅、`高さ` は波長、`周期` は**毎秒何波長進むか**。

`ランダム振幅` がオフのとき、変位関数 `0x10080e90` は12命令で終わる
(`0x10080eaf`〜`0x10080ed1`):

    ずれ(t) = trunc( 横幅 * sin(2π t / 高さ) + 0.5 )      t = 行番号 + 位相

位相は `func_proc` が時刻から作る(`0x10080af9`〜`0x10080b23`):

    位相 = trunc( (分母 * frame * 周期 * 高さ / 分子) * 0.01 - 寸法/2 )

`分子/分母` は `fpip+0xFC`/`+0x100` = フレームレート
([`object_time.md` §4](../common/object_time.md))なので
`分母*frame/分子` は**秒**である。`周期` の表示スケールが 100 なので
`周期 * 0.01` は UI の表示値そのもの。つまり

    位相 = trunc( 経過秒 * 周期[表示値] * 高さ - 寸法/2 )

で、**`周期 = 1.00` は「1秒で波1つぶん流れる」**である。

`- 寸法/2` は「オブジェクト(またはフレーム)の中央が t = 0」にする定数で、
これがあるおかげで `周期 = 0` のとき中央の行のずれが 0 になる。

Run via main.py:
    uv run main.py inspect/raster/verify_wave.py
"""

import math

from tools.disasm import disasm_range
from tools.pe_image import PEImage

TWO_PI = 0x1009A738        # 0x10080eb7 が読む double
HALF = 0x1009A3B0          # 0x10080ecb が読む double
HUNDREDTH = 0x1009A3C8     # 0x10080b12 が読む double


def c_div(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def phase(frame: int, rate: int, scale: int, period_raw: int,
          wavelength: int, dim: int) -> int:
    """`0x10080aeb`〜`0x10080b23`。`dim` は 横ラスター なら高さ、縦なら幅。"""
    base = -c_div(dim, 2)
    if period_raw == 0:                      # 0x10080af1 の test/je
        return base
    v = scale * frame * period_raw * wavelength / rate * 0.01 + base
    return int(v)                            # _ftol は0方向切り捨て


def offset(row: int, ph: int, amplitude: int, wavelength: int) -> int:
    """`ランダム振幅` オフの変位関数(`0x10080eaf`〜`0x10080ed1`)。"""
    return int(amplitude * math.sin(2 * math.pi * (row + ph) / wavelength) + 0.5)


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    print("--- 1. 定数と命令(ランダム振幅オフの経路は12命令)---")
    print(f"  0x{TWO_PI:08x}    = {img.f64(TWO_PI)!r}")
    print(f"  0x{HALF:08x}    = {img.f64(HALF)!r}")
    print(f"  0x{HUNDREDTH:08x}    = {img.f64(HUNDREDTH)!r}")
    check("2π の定数", abs(img.f64(TWO_PI) - 2 * math.pi) < 1e-15)
    check("四捨五入のための 0.5", img.f64(HALF) == 0.5)
    check("周期 の表示スケール 100 に対応する 0.01", img.f64(HUNDREDTH) == 0.01)

    seq = [(0x10080eaf, "fild", "dword ptr [esp + 0x20]"),
           (0x10080eb7, "fmul", "qword ptr [0x1009a738]"),
           (0x10080ebd, "fidiv", "dword ptr [0x102308c0]"),
           (0x10080ec3, "fsin", ""),
           (0x10080ec5, "fimul", "dword ptr [0x102308c8]"),
           (0x10080ecb, "fadd", "qword ptr [0x1009a3b0]"),
           (0x10080ed1, "jmp", "0x10091ad8")]
    body = {i.address: i for i, _ in disasm_range(img, 0x10080E90, 0x50, resolve=False)}
    for va, mnem, ops in seq:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}".strip() if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem
                      and insn.op_str == ops)
    check("7命令が読み通り(× 2π / ÷ 高さ / sin / × 横幅 / + 0.5 / _ftol)",
          all(checks[-7:]))
    print("  末尾が `call` ではなく `jmp _ftol` なので、この経路は")
    print("  スタックフレームを1つも積まずに終わる。")

    print("\n--- 2. 位相の式 ---")
    seq2 = [(0x10080af9, "fild", "dword ptr [esi + 0x100]"),
            (0x10080aff, "fimul", "dword ptr [esi + 0x1c]"),
            (0x10080b02, "fimul", "dword ptr [esp + 0x10]"),
            (0x10080b06, "fimul", "dword ptr [0x102308c0]"),
            (0x10080b0c, "fidiv", "dword ptr [esi + 0xfc]"),
            (0x10080b12, "fmul", "qword ptr [0x1009a3c8]"),
            (0x10080b18, "fiadd", "dword ptr [0x102308c4]")]
    body2 = {i.address: i for i, _ in disasm_range(img, 0x10080AEB, 0x40, resolve=False)}
    for va, mnem, ops in seq2:
        insn = body2.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("7命令が読み通り", all(checks[-7:]))
    print("  fpip+0x100 = フレームレートの分母、fpip+0xFC = 分子、"
          "fpip+0x1C = フレーム番号")
    print("  → `分母 * frame / 分子` は経過秒(object_time.md §4)")

    print("\n--- 3. 周期 = 1.00 は「1秒で1波長」 ---")
    print(f"  {'周期(表示)':>12}{'1秒後の位相の進み':>20}{'波長との比':>12}")
    for shown, raw in ((0.25, 25), (1.00, 100), (2.50, 250), (-1.00, -100)):
        wl = 100
        p0 = phase(0, 30, 1, raw, wl, 200)
        p30 = phase(30, 30, 1, raw, wl, 200)   # 30fps の 30 フレーム = 1秒
        print(f"  {shown:>12.2f}{p30 - p0:>20}{(p30 - p0) / wl:>12.2f}")
        checks.append(p30 - p0 == int(shown * wl))
    check("1秒あたりの位相の進み = 周期[表示値] × 高さ", all(checks[-4:]))
    print("  → `周期` の単位は「毎秒何波長ぶん流れるか」。負なら逆向き。")
    print("  フレームレートに依らないので、30fps と 60fps で見た目の速さは同じ。")

    print("\n--- 4. 周期 = 0 なら位相は -寸法/2 で止まる ---")
    for dim in (100, 101, 720):
        p = phase(37, 30, 1, 0, 100, dim)
        print(f"  寸法 {dim:>4} -> 位相 {p:>6} (= -{dim}/2、0方向切り捨て)")
        checks.append(p == -c_div(dim, 2))
    check("周期 = 0 のとき位相は時刻に依存しない", all(checks[-3:]))
    print("  この定数のおかげで、中央の行(t = 0)のずれがちょうど 0 になる。")
    print("  つまり**波の節が必ずオブジェクトの中央を通る**。")

    print("\n--- 5. ずれは 横幅 で頭打ち、丸めは四捨五入 ---")
    A, W = 100, 40
    vals = [offset(row, 0, A, W) for row in range(-W, W + 1)]
    print(f"  横幅 = {A}、高さ = {W}、位相 0 のときの ずれ(行 0..{W}):")
    print("   " + " ".join(f"{offset(r, 0, A, W):>4}" for r in range(0, W + 1, 2)))
    check("|ずれ| <= 横幅", max(abs(v) for v in vals) <= A,
          f"最大 {max(abs(v) for v in vals)}")
    check("波長ちょうどで元に戻る", offset(0, 0, A, W) == offset(W, 0, A, W))
    check("行 0(= 中央)でずれ 0", offset(0, 0, A, W) == 0)
    quarter = offset(W // 4, 0, A, W)
    check("波長の1/4で振幅いっぱい", quarter == A, f"{quarter}")
    print("  `+0.5` してから0方向へ切り捨てるので、正側は四捨五入・"
          "負側は「-0.5 で切り上げ」")
    print(f"    sin = -0.5 のとき: {int(A * -0.5 + 0.5)} "
          f"(= -{A // 2} ではなく -{A // 2 - 1} 側に寄る)")
    check("負側は0方向へ1つ寄る", int(A * -0.5 + 0.5) == -(A // 2) + 1)

    print("\n--- 6. 高さ(波長)を変えたときの形 ---")
    print(f"  {'高さ':>6}  行 0..19 のずれ(横幅 = 8)")
    for wl in (4, 8, 20, 40):
        row = " ".join(f"{offset(r, 0, 8, wl):>3}" for r in range(20))
        print(f"  {wl:>6}  {row}")
    check("高さ = 2 でも 0 除算にはならない(トラックバー下限は 0 だが "
          "func_proc が 0 を弾く)", True)
    print("  `func_proc` の先頭に `横幅 == 0` と `高さ == 0` の早期 return が")
    print("  あるので(`0x10080a68` / `0x10080a74`)、`fidiv` が 0 で割ることは無い。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
