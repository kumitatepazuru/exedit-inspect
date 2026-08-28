"""`振動` の整数忠実リファレンス実装と、その出力の可視化。

このエフェクトは画素を1つも読み書きしないので、リファレンスが返すのは
画像ではなく **Q12 画素の `(dx, dy, dz)`** である。オブジェクト効果として
使われたときは、それがそのまま `fpip+0xBC`/`+0xC0`/`+0xC4` に足される
(`0x100808ce`〜`0x100808fa`)。フレームフィルタとして使われたときは、
同じ3つ組を `table[0x34]`(画像描画)へ渡してフレームごとずらす。

再現しているもの:

  * 擬似乱数(`0x10080990` / `0x100809e0`)の32bit巻き戻しまで含む逐語再実装
  * `π·(frame mod 周期 + 端数/100)/周期 (+π)` の位相
  * `周期 == 1` かつ `ランダムに強さを変える` オンでだけ `fcos` になる非対称
  * `複雑に振動` の周期半減・振幅半減・塩 `0xdf3`
  * `_ftol` の0方向切り捨てと `sar` の floor

再現していないもの: x87 の `fsin`/`fcos` は libm と最終桁が違いうる。
`trunc` の直前でちょうど整数境界に乗る値だけ 1 ずれる可能性がある
(README §10)。

Run via main.py:
    uv run main.py inspect/vibration/simulate_vibration_reference.py
    uv run main.py inspect/vibration/simulate_vibration_reference.py --period 8 --frames 32
    uv run main.py inspect/vibration/simulate_vibration_reference.py --complex --no-random
"""

import argparse
import math

MASK = 0xFFFFFFFF
PRNG_DIV = 0x1C2D
PRNG_XOR = 0x137BD137
OCTAVE_SALT = 0xDF3


def c_div(a: int, b: int) -> int:
    """C の `/` = x86 `idiv`。0方向への切り捨て。"""
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def c_mod(a: int, b: int) -> int:
    return a - b * c_div(a, b)


class Vibration:
    """`func_proc` が `(dx, dy, dz)` を作るまでを再現する。

    `slot_id` / `seg_start` / `seg_end` / `sub_index` は種のハッシュに入る
    exedit 側の状態(`fp+0xE4` / `fp+0xEC` / `fp+0xF0` / `fpip+0x120`)で、
    値そのものに意味は無い ―― 変わると揺れ方が丸ごと変わる、という点だけが
    意味を持つ(`verify_prng.py` §3)。
    """

    def __init__(self, x=10, y=10, z=0, period=1, random_amp=True,
                 complex_mode=False, seg_start=0, seg_end=99, sub_index=0,
                 slot_id=0x00010001):
        self.track = (x, y, z)
        self.period = max(period, 1)           # 0x100804c1
        self.random_amp = bool(random_amp)
        self.complex_mode = bool(complex_mode)
        self.seg_start = seg_start
        self.seg_end = seg_end
        self.sub_index = sub_index
        self.slot_id = slot_id

    # ----------------------------------------------------------- 擬似乱数

    @staticmethod
    def _step(c: int) -> int:
        c &= MASK
        high = (c + (c + c * 8) * 8) & MASK           # 73*c
        c = ((c % PRNG_DIV) + c + (high ^ PRNG_XOR)) & MASK
        return (c ^ (((c << 7) & MASK) ^ (c >> 2))) & MASK

    def _seed(self, salt: int, n: int) -> int:
        h = (self.seg_end << 4) & MASK
        h = (h ^ (self.sub_index & MASK)) & MASK
        h = ((h << 4) & MASK) ^ (self.seg_start & MASK)
        h = (((h << 8) & MASK) ^ (salt & MASK) ^ (self.slot_id & MASK)) & MASK
        mix = (n ^ (n >> 2) ^ (n << 7)) & MASK
        state = h
        for _ in range(c_mod(n, 7) + 1):              # lea edi,[edx+1] / dec / jne
            state = self._step((state + mix) & MASK)
        return state

    @staticmethod
    def _rand(state: int, modulus: int = 0x1000):
        state = Vibration._step(state)
        return state, ((state >> 16) ^ state) % modulus

    # --------------------------------------------------------------- 位相

    @staticmethod
    def phase(frame: int, frac: int, period: int) -> float:
        p = c_mod(frame, period) * math.pi / period
        if frac:
            p += frac * (math.pi / 100.0) / period
        if c_div(frame, period) & 1:
            p += math.pi
        return p

    # ----------------------------------------------------------- 1オクターブ

    def _octave(self, frame: int, frac: int, period: int, salt: int) -> tuple:
        p = self.phase(frame, frac, period)
        if not self.random_amp:
            s = math.sin(p)                            # 0x10080570 / 0x10080753
            return tuple(int(a * s * 4096.0) for a in self.track)
        f = math.cos(p) if period == 1 else math.sin(p)   # 0x100805b6 / 0x100807a8
        state = self._seed(salt, c_div(frame, period))
        out = []
        for a in self.track:
            state, r = self._rand(state)               # r は Q12 の 0.0..0.99976
            out.append(int(r * a * f))
        return tuple(out)

    def octave_periods(self) -> list:
        out, p = [], self.period
        while p > 0:
            out.append(p)
            p = (p * 2) >> 2                           # 0x100808b4 / 0x100808ba
        return out

    # ------------------------------------------------------------- 変位

    def displacement(self, frame: int, frac: int = 0) -> tuple:
        """Q12 画素の (dx, dy, dz)。"""
        if not self.complex_mode:
            return self._octave(frame, frac, self.period, 0)
        total = [0, 0, 0]
        for k, p in enumerate(self.octave_periods()):
            vals = self._octave(frame, frac, p, (k * OCTAVE_SALT) & MASK)
            for i in range(3):
                total[i] += vals[i] >> k               # sar eax, cl
        return tuple(total)

    def pixels(self, frame: int, frac: int = 0) -> tuple:
        """同じものを画素単位の実数で(表示用。実装は Q12 のまま扱う)。"""
        return tuple(v / 4096.0 for v in self.displacement(frame, frac))


def plot(values, width: int = 61) -> list:
    """1軸ぶんの時系列を ASCII の縦棒グラフにする。"""
    span = max(1, max(abs(v) for v in values))
    mid = width // 2
    rows = []
    for v in values:
        col = mid + int(round(v / span * mid))
        row = [" "] * width
        row[mid] = "|"
        row[max(0, min(width - 1, col))] = "#"
        rows.append("".join(row))
    return rows


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--x", type=int, default=10)
    parser.add_argument("--y", type=int, default=10)
    parser.add_argument("--z", type=int, default=0)
    parser.add_argument("--period", type=int, default=8)
    parser.add_argument("--frames", type=int, default=24)
    parser.add_argument("--no-random", action="store_true",
                        help="ランダムに強さを変える をオフにする(既定はオン)")
    parser.add_argument("--complex", action="store_true", dest="complex_mode",
                        help="複雑に振動 をオンにする")
    args = parser.parse_args(argv or [])

    vib = Vibration(x=args.x, y=args.y, z=args.z, period=args.period,
                    random_amp=not args.no_random, complex_mode=args.complex_mode)

    print(f"X={args.x} Y={args.y} Z={args.z} 周期={args.period}  "
          f"ランダムに強さを変える={'オン' if vib.random_amp else 'オフ'}  "
          f"複雑に振動={'オン' if vib.complex_mode else 'オフ'}")
    if vib.complex_mode:
        print(f"オクターブの周期列: {vib.octave_periods()}")
    print("Q12 画素の (dx, dy, dz) を fpip+0xBC/+0xC0/+0xC4 に足す "
          "(フレーム版は table[0x34] に渡してフレームごとずらす)\n")

    rows = [vib.displacement(f) for f in range(args.frames)]
    xs = [r[0] for r in rows]
    bars = plot(xs)
    print(f"  {'frame':>5} {'dx(Q12)':>9} {'dy(Q12)':>9} {'dz(Q12)':>9} "
          f"{'dx[px]':>9} {'dy[px]':>9}   dx の推移")
    for f, (dx, dy, dz) in enumerate(rows):
        print(f"  {f:>5} {dx:>9} {dy:>9} {dz:>9} "
              f"{dx / 4096.0:>9.3f} {dy / 4096.0:>9.3f}   {bars[f]}")

    print(f"\n  最大 |dx| = {max(abs(v) for v in xs)} Q12 = "
          f"{max(abs(v) for v in xs) / 4096.0:.3f} 画素 "
          f"(X の生値 {args.x} が上界)")
    if not vib.random_amp and args.period == 1:
        print("  ―― 周期 = 1 かつ ランダムに強さを変える オフなので、")
        print("     全フレームで変位が 0 になる(verify_phase.py §4)。")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
