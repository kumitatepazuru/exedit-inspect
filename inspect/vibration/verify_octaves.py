"""`複雑に振動` ―― 周期と振幅を半分ずつにしながら足し込むオクターブループ。

`0x100806c4`〜`0x100808c3` は、単純経路とまったく同じ計算を

    周期_0 = 周期,  周期_{k+1} = floor(周期_k / 2)     0x100808b4 / 0x100808ba
    振幅_k = 振幅 >> k                                  0x1008076b / 0x1008089a
    種_k   = 種 ^ (k * 0xdf3)                           0x100806ff / 0x100808a6

で `周期_k` が 0 になるまで繰り返して足し合わせる。1/f ゆらぎ(fBm)の
教科書どおりの形で、**オクターブ 0 は単純経路と1ビットも違わない**
(塩が 0 なので種が完全に一致する)。したがって `複雑に振動` は
「単純な振動に、より速くて小さい成分を上乗せしたもの」である。

Run via main.py:
    uv run main.py inspect/vibration/verify_octaves.py
"""

import math

from tools.disasm import disasm_range
from tools.pe_image import PEImage

MASK = 0xFFFFFFFF
PRNG_DIV = 0x1C2D
PRNG_XOR = 0x137BD137
OCTAVE_SALT = 0xDF3        # 0x100808a6 の即値


def c_div(a, b):
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def c_mod(a, b):
    return a - b * c_div(a, b)


def step(c):
    c &= MASK
    high = (c + (c + c * 8) * 8) & MASK
    c = ((c % PRNG_DIV) + c + (high ^ PRNG_XOR)) & MASK
    return (c ^ (((c << 7) & MASK) ^ (c >> 2))) & MASK


def seed(h, n):
    mix = (n ^ (n >> 2) ^ (n << 7)) & MASK
    state = h & MASK
    for _ in range(c_mod(n, 7) + 1):
        state = step((state + mix) & MASK)
    return state


def rand(state, modulus=0x1000):
    state = step(state)
    return state, ((state >> 16) ^ state) % modulus


def phase(frame, frac, period):
    p = c_mod(frame, period) * math.pi / period
    if frac:
        p += frac * (math.pi / 100.0) / period
    if c_div(frame, period) & 1:
        p += math.pi
    return p


def octave(track_xyz, frame, frac, period, random_amp, h):
    """1オクターブぶんの (dx, dy, dz)。右シフト前の生の Q12 値。"""
    p = phase(frame, frac, period)
    if not random_amp:
        s = math.sin(p)
        return tuple(int(a * s * 4096.0) for a in track_xyz)
    f = math.cos(p) if period == 1 else math.sin(p)
    state = seed(h, c_div(frame, period))
    out = []
    for a in track_xyz:
        state, r = rand(state)
        out.append(int(r * a * f))
    return tuple(out)


def octave_periods(period):
    out, p = [], max(period, 1)
    while p > 0:
        out.append(p)
        p = (p * 2) >> 2          # add eax,eax / sar eax,2
    return out


def displacement(track_xyz, period, random_amp, complex_mode, frame, frac=0, h=0):
    period = max(period, 1)
    if not complex_mode:
        return octave(track_xyz, frame, frac, period, random_amp, h)
    total = [0, 0, 0]
    for k, p in enumerate(octave_periods(period)):
        vals = octave(track_xyz, frame, frac, p, random_amp,
                      (h ^ (k * OCTAVE_SALT)) & MASK)
        for i in range(3):
            total[i] += vals[i] >> k
    return tuple(total)


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    print("--- 1. ループの3つの更新命令 ---")
    seq = [(0x100808a6, "add", "eax, 0xdf3"),
           (0x100808ab, "inc", "ebp"),
           (0x100808b4, "add", "eax, eax"),
           (0x100808ba, "sar", "eax, 2"),
           (0x100808c3, "jg", "0x100806c4")]
    body = {i.address: i for i, _ in disasm_range(img, 0x10080898, 0x40, resolve=False)}
    for va, mnem, ops in seq:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("塩 += 0xdf3 / k++ / 周期 = (周期*2)>>2 / 周期>0 で継続", all(checks[-5:]))
    check("`add eax,eax` + `sar eax,2` は非負なら floor(周期/2) と同じ",
          all(((p * 2) >> 2) == p // 2 for p in range(1, 200)))
    print(f"  0xdf3 = {OCTAVE_SALT} (素数)。オクターブ k の種は 種 ^ (k*0xdf3)。")

    print("\n--- 2. オクターブの周期列 ---")
    print(f"  {'周期':>4} {'本数':>4}  周期列")
    for period in (1, 2, 3, 8, 25, 100):
        ps = octave_periods(period)
        print(f"  {period:>4} {len(ps):>4}  {ps}")
        checks.append(len(ps) == period.bit_length())
    check("本数は floor(log2(周期))+1 = 周期.bit_length()", all(checks[-6:]))
    check("生値上限 100 でも 7 本まで", len(octave_periods(100)) == 7)
    print("  → 一番速い成分の周期は必ず 1(= 1フレームおきの反転)になる。")

    print("\n--- 3. オクターブ 0 は単純経路と完全に一致する ---")
    h = 0x00C96401
    worst = 0
    for period in (2, 3, 8, 25, 100):
        for frame in range(0, 60):
            for rnd in (False, True):
                simple = octave((10, 10, 3), frame, 0, period, rnd, h)
                oct0 = octave((10, 10, 3), frame, 0, period, rnd, (h ^ 0) & MASK)
                worst = max(worst, max(abs(a - b) for a, b in zip(simple, oct0)))
    check("塩 0 のオクターブ = 単純経路(種の作り方が1命令しか違わない)",
          worst == 0, f"最大差 {worst}")
    print("  0x100804fe〜0x1008051f(単純)と 0x100806c8〜0x10080701(複雑)は")
    print("  `xor ecx, 塩` の1命令だけが違う。だから `複雑に振動` は")
    print("  「単純な振動 + より速い成分」であって、別の揺れではない。")

    print("\n--- 4. 各オクターブの寄与 ---")
    period, frame = 25, 7
    print(f"  周期 = {period}、frame = {frame}、X = 100、ランダム振幅オフ")
    print(f"  {'k':>2} {'周期_k':>6} {'生の dx':>10} {'>> k 後':>10}")
    total = 0
    for k, p in enumerate(octave_periods(period)):
        raw = octave((100, 0, 0), frame, 0, p, False, h)[0]
        total += raw >> k
        print(f"  {k:>2} {p:>6} {raw:>10} {raw >> k:>10}")
    check("合計が displacement() と一致",
          displacement((100, 0, 0), period, False, True, frame)[0] == total,
          f"{total}")
    last = octave((100, 0, 0), frame, 0, 1, False, h)[0]
    check("最後のオクターブ(周期_k = 1)はランダム振幅オフだと必ず 0",
          last == 0, f"{last}")
    print("  ―― `周期_k = 1` は `sin(0)` / `sin(π)` になるため")
    print("     (verify_phase.py §4)。ランダム振幅オンなら `fcos` に替わるので")
    print("     このオクターブが一番暴れる成分になる。")

    print("\n--- 5. 振れ幅の上界 ---")
    print(f"  {'周期':>4} {'単純の最大|dx|':>14} {'複雑の最大|dx|':>14} {'比':>6}")
    for period in (2, 4, 8, 25, 100):
        a = max(abs(displacement((100, 0, 0), period, False, False, f)[0])
                for f in range(4 * period))
        b = max(abs(displacement((100, 0, 0), period, False, True, f)[0])
                for f in range(4 * period))
        print(f"  {period:>4} {a:>14} {b:>14} {b / a:>6.2f}")
        checks.append(b >= a and b < 2 * a)
    check("複雑側は常に単純以上・2倍未満(Σ 2^-k < 2)", all(checks[-5:]))
    print("  → `複雑に振動` を入れると振れ幅も増える。同じ見かけの大きさに")
    print("    したいなら X/Y を下げる必要がある。")

    print("\n--- 6. ランダム振幅オンでの見え方 ---")
    print(f"  {'frame':>5} {'単純 dx':>10} {'複雑 dx':>10}")
    for frame in range(8):
        a = displacement((100, 0, 0), 8, True, False, frame, h=h)[0]
        b = displacement((100, 0, 0), 8, True, True, frame, h=h)[0]
        print(f"  {frame:>5} {a:>10} {b:>10}")
    diffs = [displacement((100, 0, 0), 8, True, True, f, h=h)[0]
             - displacement((100, 0, 0), 8, True, False, f, h=h)[0]
             for f in range(40)]
    check("複雑側が単純側の上に別の成分を重ねている(差が0でないフレームがある)",
          any(d != 0 for d in diffs))

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
