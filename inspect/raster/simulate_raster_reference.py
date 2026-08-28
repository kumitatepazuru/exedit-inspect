"""`ラスター` の整数忠実リファレンス実装と、その出力の可視化。

再現しているもの:

  * 位相 `trunc(経過秒 × 周期 × 高さ - 寸法/2)`(`verify_wave.py`)
  * `ランダム振幅` オフの `trunc(横幅·sin(2π t/高さ) + 0.5)`
  * `ランダム振幅` オンの 3オクターブ × 3タップ + 擬似乱数 + `/200704`
    (`verify_random_amplitude.py`)
  * 隣の行とのずれの差ぶんだけ平均するアンチエイリアスと、
    アルファ加重(オブジェクト版)/ 素の平均(フレーム版)
  * オブジェクト版のキャンバス拡張(`2*横幅`)と `横幅` のクランプ、
    フレーム版が寸法を変えないこと

再現していないもの: x87 の `fsin` は libm と最終桁が違いうる
([`angle_vector.md` §5](../common/angle_vector.md))。`+0.5` の直後で
ちょうど整数境界に乗ったずれだけが 1 ずれる可能性がある。

Run via main.py:
    uv run main.py inspect/raster/simulate_raster_reference.py
    uv run main.py inspect/raster/simulate_raster_reference.py --random
    uv run main.py inspect/raster/simulate_raster_reference.py --frame --frames 3
"""

import argparse
import math

from tools.cints import c_div, msvc_div

MASK = 0xFFFFFFFF
PRNG_DIV = 0x1C2D
PRNG_XOR = 0x137BD137
NORMALISER_MAGIC = 0x5397829D


class Raster:
    """`func_proc` + 変位関数 + ワーカーを1つにまとめた参照実装。

    画像は `rows[y][x] = (y, cb, cr, a)`(オブジェクト版)または
    `(y, cb, cr)`(フレーム版)の二次元リスト。
    """

    def __init__(self, amplitude=100, wavelength=100, period_raw=100,
                 vertical=False, random_amp=False, frame_filter=False,
                 slot_id=0x00010001, max_w=4000, max_h=4000,
                 rate=30, scale=1):
        self.amplitude = amplitude
        self.wavelength = wavelength
        self.period_raw = period_raw
        self.vertical = vertical
        self.random_amp = random_amp
        self.frame_filter = frame_filter
        self.slot_id = slot_id
        self.max_w, self.max_h = max_w, max_h
        self.rate, self.scale = rate, scale

    # ----------------------------------------------------------- 擬似乱数

    @staticmethod
    def _step(c: int) -> int:
        c &= MASK
        high = (c + (c + c * 8) * 8) & MASK
        c = ((c % PRNG_DIV) + c + (high ^ PRNG_XOR)) & MASK
        return (c ^ (((c << 7) & MASK) ^ (c >> 2))) & MASK

    @staticmethod
    def _mix(k: int) -> int:
        k &= MASK
        return (k ^ ((k << 7) & MASK) ^ (k >> 2)) & MASK

    # --------------------------------------------------------------- 位相

    def phase(self, frame: int, dim: int) -> int:
        base = -c_div(dim, 2)
        if self.period_raw == 0:
            return base
        v = (self.scale * frame * self.period_raw * self.wavelength
             / self.rate * 0.01 + base)
        return int(v)

    # --------------------------------------------------------------- 変位

    def offset(self, row: int, ph: int, amp: int) -> int:
        t = row + ph
        W = self.wavelength
        if not self.random_amp:
            return int(amp * math.sin(2 * math.pi * t / W) + 0.5)
        ts = [t, row + (ph >> 1), row + (ph >> 2)]
        base, acc = 0x10000, 0
        for i in range(3):
            for j, (tv, extra) in enumerate(zip(ts, (0, 7, 13))):
                k = int(tv / W)
                state = self._step((self._mix(k) + self.slot_id + i + extra) & MASK)
                r = ((state >> 16) ^ (state & 0xFFFF)) & MASK
                a = (r * ((base >> j) + 1)) >> 16
                acc += int(a * math.sin(2 * math.pi * tv / W) + 0.5)
            ts = [v * 2 for v in ts]
            base >>= 1
        return msvc_div(amp * acc, NORMALISER_MAGIC, 16)

    # ------------------------------------------------------------- 本体

    def apply(self, rows, frame=0, frame_w=None, frame_h=None):
        if self.amplitude == 0 or self.wavelength == 0:      # 早期 return
            return [r[:] for r in rows]
        if self.vertical:                                     # 縦は転置で扱う
            flipped = Raster(**{**self.__dict__, "vertical": False})
            out = flipped.apply([list(c) for c in zip(*rows)], frame,
                                frame_w=frame_h, frame_h=frame_w)
            return [list(c) for c in zip(*out)]

        h, w = len(rows), len(rows[0])
        frame_h = frame_h if frame_h is not None else h
        amp = self.amplitude
        if not self.frame_filter:                             # クランプ + 拡張
            if w + 2 * amp > self.max_w:
                amp = (self.max_w - w) >> 1
            out_w, shift = w + 2 * amp, amp
        else:
            out_w, shift = w, 0
        ph = self.phase(frame, frame_h if self.frame_filter else h)

        out = []
        for y in range(h):
            o0 = self.offset(y, ph, amp) - shift
            o1 = self.offset(y + 1, ph, amp) - shift
            lo, hi = min(o0, o1), max(o0, o1)
            n = hi - lo + 1
            out.append(self._average_row(rows[y], lo, hi, n, w, out_w))
        return out

    def _average_row(self, src, lo, hi, n, width, out_width):
        weighted = not self.frame_filter
        line = []
        for x in range(out_width):
            acc, sum_a = [0, 0, 0], 0
            for sx in range(lo + x, hi + x + 1):
                if not 0 <= sx < width:
                    continue
                px = src[sx]
                if weighted:
                    a = px[3]
                    if a == 0:
                        continue
                    for i in range(3):
                        acc[i] += px[i] if a >= 0x1000 else (px[i] * a) >> 12
                    sum_a += a
                else:
                    for i in range(3):
                        acc[i] += px[i]
            if weighted:
                if sum_a:
                    line.append(tuple(int(acc[i] * 4096.0 / sum_a) for i in range(3))
                                + (c_div(sum_a, n),))
                else:
                    line.append((0, 0, 0, 0))
            else:
                line.append(tuple(c_div(acc[i], n) for i in range(3)))
        return line


def sample(w: int, h: int, alpha: bool) -> list:
    """縦縞のテスト画像。ずれが目で読めるようにする。"""
    out = []
    for y in range(h):
        row = []
        for x in range(w):
            lum = 4096 if (x // 4) % 2 == 0 else 1024
            row.append((lum, 0, 0, 4096) if alpha else (lum, 0, 0))
        out.append(row)
    return out


def render(rows: list, alpha: bool) -> list:
    ramp = " .:-=+*#"
    out = []
    for row in rows:
        line = []
        for px in row:
            v = px[3] if alpha else px[0]
            line.append(ramp[max(0, min(7, v * 8 // 4097))])
        out.append("".join(line))
    return out


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--amplitude", type=int, default=4, help="横幅 の生値")
    parser.add_argument("--wavelength", type=int, default=12, help="高さ の生値")
    parser.add_argument("--period", type=int, default=100,
                        help="周期 の生値(表示値 ×100)")
    parser.add_argument("--vertical", action="store_true", help="縦ラスター")
    parser.add_argument("--random", action="store_true", help="ランダム振幅")
    parser.add_argument("--frame", action="store_true", help="フレームフィルタ版")
    parser.add_argument("--width", type=int, default=32)
    parser.add_argument("--height", type=int, default=18)
    parser.add_argument("--frames", type=int, default=1)
    parser.add_argument("--rate", type=int, default=30)
    args = parser.parse_args(argv or [])

    r = Raster(amplitude=args.amplitude, wavelength=args.wavelength,
               period_raw=args.period, vertical=args.vertical,
               random_amp=args.random, frame_filter=args.frame, rate=args.rate)
    alpha = not args.frame
    src = sample(args.width, args.height, alpha)

    print(f"横幅={args.amplitude} 高さ={args.wavelength} "
          f"周期={args.period / 100:.2f}  "
          f"{'縦' if args.vertical else '横'}ラスター  "
          f"ランダム振幅={'オン' if args.random else 'オフ'}  "
          f"{'フレームフィルタ' if args.frame else 'オブジェクト効果'}")
    print(f"入力 {args.width}x{args.height}、{args.rate}fps\n")
    print("入力(" + ("アルファ" if alpha else "輝度") + "):")
    for line in render(src, alpha):
        print("  |" + line + "|")

    for f in range(args.frames):
        out = r.apply(src, frame=f)
        ph = r.phase(f, args.height if not args.vertical else args.width)
        print(f"\nframe {f}  位相 {ph}  出力 {len(out[0])}x{len(out)}:")
        for y, line in enumerate(render(out, alpha)):
            o = r.offset(y, ph, r.amplitude)
            print(f"  |{line}|  ずれ {o:>4}")

    if not args.frame:
        print(f"\n{'横' if not args.vertical else '縦'}方向に "
              f"2*{args.amplitude} = {2 * args.amplitude} 画素ぶん広がっている。")
    else:
        print("\nフレーム版なので寸法は変わらず、振れた分は画面外へ出る。")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
