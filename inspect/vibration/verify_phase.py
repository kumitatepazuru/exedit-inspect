"""位相 ―― `周期` は正弦波の周期ではなく**半周期**であること、
そして `周期 = 1` + `ランダムに強さを変える` オフが**恒等的に 0** であること。

`func_proc` は各フレームで

    rem = frame mod 周期
    cyc = frame div 周期
    位相 = rem·π/周期  (+ 端数·(π/100)/周期)  (+ π if cyc は奇数)

を作る(`0x1008052c`〜`0x10080567`)。§1 は、この畳んだ式が
`π·(frame + 端数/100)/周期` と 2π を法として一致すること ―― つまり
**正弦波の周期は `周期` の2倍のフレーム数**であることを示す。

§3 が本題で、`fsin` → `fcos` の差し替えが**どこに置かれているか**を命令
そのもので確かめる。差し替えは `ランダムに強さを変える` の**オン側の分岐に
しか無い**ので、`周期 = 1` かつオフ、という組み合わせでは
`sin(0)` / `sin(π)` を掛けることになり、**変位が常に 0** になる。
`周期` の既定は 1 なので、既定値からチェックを1つ外すだけでこの状態に入る。

Run via main.py:
    uv run main.py inspect/vibration/verify_phase.py
"""

import math

from tools.disasm import disasm_range
from tools.pe_image import PEImage

PI_CONST = 0x1009A4B0        # 0x10080543 / 0x10080562 が読む double
PI_100_CONST = 0x1009A878    # 0x10080551 が読む double
Q12_CONST = 0x1009A3A0       # 0x1008057a ほかが読む 4096.0

# 三角関数の命令が実際に置かれているアドレス(§3 で命令を読み直す)
TRIG_SITES = {
    0x10080570: ("単純 / ランダム振幅オフ", "fsin"),
    0x100805C0: ("単純 / ランダム振幅オン / 周期 == 1", "fcos"),
    0x10080635: ("単純 / ランダム振幅オン / 周期 != 1", "fsin"),
    0x10080753: ("複雑 / ランダム振幅オフ", "fsin"),
    0x100807B6: ("複雑 / ランダム振幅オン / 周期_k == 1", "fcos"),
    0x10080824: ("複雑 / ランダム振幅オン / 周期_k != 1", "fsin"),
}


def c_div(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def c_mod(a: int, b: int) -> int:
    return a - b * c_div(a, b)


def phase(frame: int, frac: int, period: int) -> float:
    """`0x10080528`〜`0x10080567` の逐語再実装。"""
    p = c_mod(frame, period) * math.pi / period
    if frac:
        p += frac * (math.pi / 100.0) / period
    if c_div(frame, period) & 1:
        p += math.pi
    return p


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    print("--- 1. 畳んだ位相は π·t/周期 と 2π を法として一致する ---")
    print(f"  0x{PI_CONST:08x} = {img.f64(PI_CONST)!r}   (0x10080543 / 0x10080562)")
    print(f"  0x{PI_100_CONST:08x} = {img.f64(PI_100_CONST)!r}   (0x10080551)")
    print(f"  0x{Q12_CONST:08x} = {img.f64(Q12_CONST)!r}   (0x1008057a ほか)")
    check("π の定数", abs(img.f64(PI_CONST) - math.pi) < 1e-15)
    check("π/100 の定数 ―― fpip+0x114 が 1/100 フレーム単位である裏付け",
          abs(img.f64(PI_100_CONST) - math.pi / 100) < 1e-15)
    check("Q12 の 4096.0", img.f64(Q12_CONST) == 4096.0)

    worst = 0.0
    for period in (1, 2, 3, 7, 8, 25, 100):
        for frame in range(0, 400):
            for frac in (0, 37, 99):
                got = phase(frame, frac, period)
                want = math.pi * (frame + frac / 100.0) / period
                d = abs(math.sin(got) - math.sin(want)) + abs(math.cos(got) - math.cos(want))
                worst = max(worst, d)
    check("sin/cos の値として π·(frame+端数/100)/周期 と一致", worst < 1e-9,
          f"最大誤差 {worst:.2e}")
    print("  → 実装は 2·周期 フレームごとに位相を畳んでいるだけ。")
    print("    畳むおかげで frame が大きくなっても double の精度が落ちない。")

    print("\n--- 2. 正弦波の周期は 周期 の2倍 ---")
    print(f"  {'周期':>4} {'sin が 0 に戻る':>16} {'最大変位の frame':>18} "
          f"{'X=10 での dx':>14}")
    for period in (1, 2, 4, 8, 25):
        vals = [math.sin(phase(f, 0, period)) for f in range(4 * period + 1)]
        zeros = [f for f, v in enumerate(vals) if abs(v) < 1e-12]
        peak = max(range(len(vals)), key=lambda f: abs(vals[f]))
        print(f"  {period:>4} {str(zeros[:4]):>16} {peak:>18} "
              f"{int(10 * vals[peak] * 4096.0):>14}")
        checks.append(zeros[:2] == [0, period])
    check("sin が 0 に戻るのは 周期 フレームごと = 山1つぶん", all(checks[-5:]))
    check("周期が偶数なら frame = 周期/2 で ちょうど X·4096 に届く",
          int(10 * math.sin(phase(4, 0, 8)) * 4096.0) == 40960)
    print("  → UI の `周期` は「1往復の半分」。`周期 = 8` なら 16 フレームで")
    print("    元の位置に戻る。")

    print("\n--- 3. fsin → fcos の差し替えは「ランダム振幅オン」側にしかない ---")
    for va, (label, want) in TRIG_SITES.items():
        insn = next(i for i, _ in disasm_range(img, va, 8, resolve=False))
        print(f"  0x{va:08x}: {insn.mnemonic:<5} {label}")
        checks.append(insn.address == va and insn.mnemonic == want)
    check("6箇所の三角関数命令が読み通り(fsin 4 / fcos 2)", all(checks[-6:]))
    print("  fcos は 0x100805c0 と 0x100807b6 の2箇所だけで、どちらも")
    print("  `cmp dword ptr [eax], 0 / jne` でランダム振幅オンへ飛んだ先にある。")

    print("\n--- 4. 周期 = 1 + ランダム振幅オフ = 恒等的に 0 ---")
    worst_off, worst_on = 0, 0
    for frame in range(0, 200):
        s = math.sin(phase(frame, 0, 1))
        worst_off = max(worst_off, max(abs(int(x * s * 4096.0)) for x in (500, -500)))
        c = math.cos(phase(frame, 0, 1))
        worst_on = max(worst_on, abs(int(4095 * 500 * c)))
    check("オフ: X = ±500(生値の上限)でも dx は全フレームで 0", worst_off == 0,
          f"最大 |dx| = {worst_off}")
    check("オン: 同じ 周期 = 1 で最大 2047500 (= 499.9 画素) まで振れる",
          worst_on == 2047500, f"{worst_on}")
    print("  → 既定値(周期=1、ランダムに強さを変える オン)からチェックを")
    print("    外すだけで、エフェクトが**何もしなくなる**。`複雑に振動` でも")
    print("    同じで、そちらは周期を半分にしていく途中で必ず 1 を通るので、")
    print("    末尾のオクターブは常に 0 を足す(verify_octaves.py §4)。")

    print("\n  端数 (fpip+0x114) が入ると 周期 = 1 でも sin は 0 にならない:")
    for frac in (0, 25, 50, 99):
        s = math.sin(phase(0, frac, 1))
        print(f"    端数 = {frac:>3}/100 フレーム   sin = {s: .6f}   "
              f"X=500 の dx = {int(500 * s * 4096.0):>8}")
    check("端数はモーションブラーが動かす(object_time.md §4)ので、"
          "その最中だけは値が出る",
          int(500 * math.sin(phase(0, 50, 1)) * 4096.0) == 2048000)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
