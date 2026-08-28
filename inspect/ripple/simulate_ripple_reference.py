"""`波紋` の整数忠実リファレンス実装と、その出力の可視化。

再現しているもの:

  * 半画素座標 `dx2 = 2x - (w + 2*中心X + 1)` と `r2 = 距離 × 2`
  * 波の式 `(cos(2π·frac(u)) - 1) × 高さ×12.8 / r2`
    (`u = (波面 - r2)/(幅×0.4)`、`波面 = 速度×経過秒×0.2`)
  * 輪の番号 `n = floor(u)` と、`波紋数` / `波紋間隔` / `増幅減衰回数` の
    3つのマスク(負の `増幅減衰回数` で符号が反転するところまで)
  * 振幅 0 のときの「元画素を丸ごとコピー」
  * 1/256 画素の固定小数と、アルファ加重の双一次補間(枠外は重みごと除外)

再現していないもの: x87 の `fcos`/`fsqrt` は libm と最終桁が違いうる。
`_ftol` の直前でちょうど整数境界に乗った標本位置だけが 1/256 画素ずれる。
中心で `r2 = 0` になる場合(幅・高さがともに奇数)の NaN 経路は、
「その画素だけ透明」として近似してある(README §10)。

Run via main.py:
    uv run main.py inspect/ripple/simulate_ripple_reference.py
    uv run main.py inspect/ripple/simulate_ripple_reference.py --height 400 --frame 15
    uv run main.py inspect/ripple/simulate_ripple_reference.py --num 2 --add -3
"""

import argparse
import math

from tools.cints import c_div, c_mod


class Ripple:
    """`func_proc` + ワーカーを1つにまとめた参照実装。"""

    def __init__(self, centre_x=0, centre_y=0, width=300, height=150,
                 speed=1500, num=0, interval=0, add=0, rate=30, scale=1):
        self.track = (centre_x, centre_y, width, height, speed)
        step = interval + 1
        if step >= 1:
            num, add = num * step, add * step
        else:
            step = 0
        self.num = max(num, 0) if num >= 0 else 0
        self.step = step
        self.add = add
        self.rate, self.scale = rate, scale

    # ----------------------------------------------------------- 前処理

    def globals_for(self, w, h, frame):
        cx_raw, cy_raw, width, height, speed = self.track
        self.cx = w + 2 * cx_raw + 1
        self.cy = h + 2 * cy_raw + 1
        self.inv_width = 1.0 / (width * 0.4)
        self.height_k = height * 12.8
        self.front = speed * (self.scale * frame) * 0.2 / self.rate

    # ------------------------------------------------------------- 波

    def _amplitude(self, dx2, dy2):
        """`None` は「元画素をそのままコピー」。"""
        r2 = math.sqrt(dx2 * dx2 + dy2 * dy2)
        if r2 == 0.0:
            return "nan"                                   # 中心の特異点
        u = (self.front - r2) * self.inv_width
        n = int(u) - 1 if u < 0 else int(u)                # floor 相当
        amp = (math.cos(2 * math.pi * (u - n)) - 1) * self.height_k / r2
        if self.num != 0 and (n < 0 or n >= self.num):
            amp = 0.0
        if self.step != 0 and c_mod(n, self.step) != 0:
            amp = 0.0
        if self.add > 0:
            if n < self.add:
                amp = amp * n / self.add
        elif self.add < 0:
            if n >= -self.add:
                return None
            amp = amp * (-(self.add + n)) / self.add
        return None if amp == 0.0 else amp

    # --------------------------------------------------------- 双一次補間

    @staticmethod
    def _sample(rows, w, h, sx, sy):
        fx, fy = sx & 0xFF, sy & 0xFF
        ix, iy = sx >> 8, sy >> 8
        acc, total = [0, 0, 0], 0
        for tx, ty, wx, wy in ((ix, iy, 0x100 - fx, 0x100 - fy),
                               (ix + 1, iy, fx, 0x100 - fy),
                               (ix, iy + 1, 0x100 - fx, fy),
                               (ix + 1, iy + 1, fx, fy)):
            if not (0 <= tx < w and 0 <= ty < h):
                continue
            px = rows[ty][tx]
            weight = (px[3] * wy * wx) >> 16
            if weight:
                for i in range(3):
                    acc[i] += px[i] * weight
            total += weight
        if total == 0:
            return (0, 0, 0, 0)
        return tuple(c_div(acc[i], total) for i in range(3)) + (total,)

    # ------------------------------------------------------------- 本体

    def apply(self, rows, frame=0):
        h, w = len(rows), len(rows[0])
        if self.track[2] == 0:
            return [r[:] for r in rows]
        self.globals_for(w, h, frame)
        out = []
        for y in range(h):
            dy2 = 2 * y - self.cy
            line = []
            for x in range(w):
                dx2 = 2 * x - self.cx
                amp = self._amplitude(dx2, dy2)
                if amp is None:
                    line.append(rows[y][x])
                elif amp == "nan":
                    line.append((0, 0, 0, 0))
                else:
                    sx = x * 256 + int(dx2 * amp)
                    sy = y * 256 + int(dy2 * amp)
                    line.append(self._sample(rows, w, h, sx, sy))
            out.append(line)
        return out


def sample_image(w: int, h: int) -> list:
    """市松模様。変位が目で読めるようにする。"""
    return [[(4096 if ((x // 4) + (y // 4)) % 2 == 0 else 1024, 0, 0, 4096)
             for x in range(w)] for y in range(h)]


def render(rows) -> list:
    ramp = " .:-=+*#"
    out = []
    for row in rows:
        out.append("".join(ramp[max(0, min(7, p[0] * 8 // 4097))]
                           if p[3] else " " for p in row))
    return out


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--centre-x", type=int, default=0)
    parser.add_argument("--centre-y", type=int, default=0)
    parser.add_argument("--width", type=int, default=300, help="幅 の生値(既定はエフェクトの初期値)")
    parser.add_argument("--height", type=int, default=60,
                        help="高さ の生値(見やすさのため初期値 150 より小さめ)")
    parser.add_argument("--speed", type=int, default=1500, help="速度 の生値")
    parser.add_argument("--num", type=int, default=0, help="波紋数")
    parser.add_argument("--interval", type=int, default=0, help="波紋間隔")
    parser.add_argument("--add", type=int, default=0, help="増幅減衰回数")
    parser.add_argument("--frame", type=int, default=0)
    parser.add_argument("--rate", type=int, default=30)
    parser.add_argument("--size", type=int, default=44)
    args = parser.parse_args(argv or [])

    r = Ripple(centre_x=args.centre_x, centre_y=args.centre_y,
               width=args.width, height=args.height, speed=args.speed,
               num=args.num, interval=args.interval, add=args.add,
               rate=args.rate)
    src = sample_image(args.size, args.size)
    out = r.apply(src, frame=args.frame)

    print(f"中心=({args.centre_x},{args.centre_y})  幅={args.width / 10:.1f}  "
          f"高さ={args.height / 10:.1f}  速度={args.speed / 10:.1f}  "
          f"波紋数={args.num} 波紋間隔={args.interval} 増幅減衰回数={args.add}")
    print(f"{args.size}x{args.size}、frame {args.frame} / {args.rate}fps")
    print(f"波面 r2 = {r.front:.2f}(距離 {r.front / 2:.2f} 画素)、"
          f"波長 {args.width * 0.2:.1f} 画素、最大変位 {args.height / 10:.1f} 画素")
    print(f"畳んだ設定: num={r.num} step={r.step} add={r.add}\n")

    a, b = render(src), render(out)
    print(f"  {'入力':<{args.size}}   出力")
    for i in range(len(a)):
        print(f"  {a[i]}   {b[i]}")

    mid = args.size // 2
    print(f"\n  中央の行(y = {mid})の輪の番号 n と振幅:")
    print(f"  {'x':>4}{'距離[px]':>10}{'n':>6}{'変位[px]':>12}")
    for x in range(mid, args.size, max(1, args.size // 12)):
        dx2, dy2 = 2 * x - r.cx, 2 * mid - r.cy
        r2 = math.sqrt(dx2 * dx2 + dy2 * dy2)
        if r2 == 0:
            continue
        u = (r.front - r2) * r.inv_width
        n = int(u) - 1 if u < 0 else int(u)
        amp = r._amplitude(dx2, dy2)
        shift = "―" if amp in (None, "nan") else f"{amp * r2 / 256:.3f}"
        print(f"  {x:>4}{r2 / 2:>10.1f}{n:>6}{shift:>12}")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
