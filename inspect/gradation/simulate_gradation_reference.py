"""`グラデーション` の整数忠実リファレンス実装と、その出力の可視化。

再現しているもの:

  * `強さ` の `/1000`(word で保存されるので上限は 4096)
  * `指定なし` の扱い(色を反対側からコピーしてアルファを 0 にする)と、
    両方 `指定なし` のときの早期 return
  * `角度` → Q16 ベクトル(`(+sinθ, -cosθ)`、`_ftol` は0方向切り捨て)
  * 4形状の距離関数と、`線` だけ `幅` に 1 を足すこと
  * イージング表 `trunc(2048·(1 - cos(i·π/4096)))` による混合
  * 出力は「その画素の色 (y, cb, cr, a) を合成関数へ渡す」ところまで
    ―― 合成そのもの(13モード)は `0x1009fc30` の実装なので、
    ここでは `通常` 合成(`blend_modes.md` の src-over-dst)だけを再現する

再現していないもの: x87 の `fsin`/`fcos`/`fsqrt` は libm と最終桁が違いうる。
13種の合成モードのうち `通常` 以外は未実装(§ README の未確定事項)。

Run via main.py:
    uv run main.py inspect/gradation/simulate_gradation_reference.py
    uv run main.py inspect/gradation/simulate_gradation_reference.py --shape 1 --width 6
    uv run main.py inspect/gradation/simulate_gradation_reference.py --angle 450 --strength 500
"""

import argparse
import math

from tools.cints import MAGIC_1000, c_div, msvc_div, sar
from tools.pe_image import PEImage

FULL = 4096
DEG10 = 0x1009A410
Q16 = 0x1009A3E8
Q16_NEG = 0x1009A408
EASE_C1 = 0x1009A758
EASE_C2 = 0x1009A4F8
SHAPES = ["線", "円", "四角形", "凸形"]


def rgb_to_ycbcr(rgb: str):
    r, g, b = (int(rgb[i:i + 2], 16) for i in (0, 2, 4))
    return (int((0.299 * r + 0.587 * g + 0.114 * b) * FULL / 255),
            int((-0.168736 * r - 0.331264 * g + 0.5 * b) * FULL / 255),
            int((0.5 * r - 0.418688 * g - 0.081312 * b) * FULL / 255))


class Gradation:
    """`func_proc` + 形状ワーカーを1つにまとめた参照実装。"""

    def __init__(self, img: PEImage, strength=1000, centre=(0, 0), angle=0,
                 width=100, shape=0, colour="ffffff", colour2="000000",
                 no_colour=False, no_colour2=False):
        c1, c2 = img.f64(EASE_C1), img.f64(EASE_C2)
        self.table = [math.trunc(c2 * (1 - math.cos(i * c1))) for i in range(4097)]
        self.k, self.q16, self.q16n = img.f64(DEG10), img.f64(Q16), img.f64(Q16_NEG)

        self.strength = msvc_div(strength << 12, MAGIC_1000, 6) & 0xFFFF   # word で保存
        self.dead = (self.strength & 0x8000 or self.strength == 0)
        y1, cb1, cr1 = rgb_to_ycbcr(colour)
        y2, cb2, cr2 = rgb_to_ycbcr(colour2)
        a1 = a2 = self.strength
        if no_colour:                                   # 0x100590c4
            y1, cb1, cr1, a1 = y2, cb2, cr2, 0
        if no_colour2:                                  # 0x100590f5
            y2, cb2, cr2, a2 = y1, cb1, cr1, 0
        self.start = (y1, cb1, cr1, a1)
        self.end = (y2, cb2, cr2, a2)
        self.silent = self.dead or (a1 == 0 and a2 == 0)

        t = angle * self.k
        self.vx = math.trunc(math.sin(t) * self.q16)
        self.vy = math.trunc(math.cos(t) * self.q16n)
        self.shape = shape
        self.width = width + 1 if shape not in (1, 2, 3) else width
        self.centre = centre

    # ------------------------------------------------------------- 幾何

    def _u(self, x, y, cx, cy, w):
        par = self.vx * (x - cx) + self.vy * (y - cy)
        perp = self.vy * (x - cx) - self.vx * (y - cy)
        if self.shape == 1:
            return w - int(math.sqrt((x - cx) ** 2 + (y - cy) ** 2) * 65536.0)
        if self.shape == 2:
            return w - abs(par) - abs(perp)
        if self.shape == 3:
            return w - abs(par)
        return sar(w, 1) + par

    def colour_at(self, x, y, cx, cy):
        w = self.width << 16
        u = self._u(x, y, cx, cy, w)
        if u <= 0:
            return self.end
        if u >= w:
            return self.start
        div = sar(w + 0xFF, 8)
        e = self.table[c_div(u << 4, div)]
        return tuple(b + sar((a - b) * e, 12) for a, b in zip(self.start, self.end))

    # --------------------------------------------------------- 通常合成

    @staticmethod
    def blend_normal(dst, src):
        """`0x10007df0` 相当(blend_modes.md §「通常合成」)の簡略再現。"""
        (dy, dcb, dcr, da), (sy, scb, scr, sa) = dst, src
        out_a = sa + sar(da * (FULL - sa), 12)
        if out_a == 0:
            return (0, 0, 0, 0)
        f = lambda s, d: c_div(s * sa + d * sar(da * (FULL - sa), 12), out_a)
        return (f(sy, dy), f(scb, dcb), f(scr, dcr), out_a)

    def apply(self, img):
        if self.silent:
            return [row[:] for row in img]
        h, w = len(img), len(img[0])
        cx = c_div(w, 2) + self.centre[0]
        cy = c_div(h, 2) + self.centre[1]
        return [[self.blend_normal(img[y][x], self.colour_at(x, y, cx, cy))
                 for x in range(w)] for y in range(h)]


RAMP = " .:-=+*#%@"


def render(im, ch, lo, hi):
    return ["".join(RAMP[min(max((p[ch] - lo) * 9 // (hi - lo), 0), 9)] for p in row)
            for row in im]


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="simulate_gradation_reference")
    parser.add_argument("--strength", type=int, default=1000, help="強さ 0..1000")
    parser.add_argument("--centre-x", type=int, default=0)
    parser.add_argument("--centre-y", type=int, default=0)
    parser.add_argument("--angle", type=int, default=0, help="角度 の生値(1/10度)")
    parser.add_argument("--width", type=int, default=8, help="幅[画素]")
    parser.add_argument("--shape", type=int, default=0, help="0=線 1=円 2=四角形 3=凸形")
    parser.add_argument("--colour", default="ffffff", help="開始色 RRGGBB")
    parser.add_argument("--colour2", default="000000", help="終了色 RRGGBB")
    parser.add_argument("--no-colour", action="store_true", help="開始色を「指定なし」に")
    parser.add_argument("--no-colour2", action="store_true", help="終了色を「指定なし」に")
    parser.add_argument("--size", type=int, default=24)
    args = parser.parse_args(argv or [])

    img = PEImage(dll_path)
    g = Gradation(img, args.strength, (args.centre_x, args.centre_y), args.angle,
                  args.width, args.shape, args.colour, args.colour2,
                  args.no_colour, args.no_colour2)
    n = args.size
    src = [[(2048, 0, 0, FULL) for _ in range(n)] for _ in range(n)]
    out = g.apply(src)

    print(f"形状={SHAPES[args.shape] if 0 <= args.shape < 4 else args.shape}  "
          f"強さ={args.strength / 10:.1f}% (Q12 {g.strength})  幅={g.width}"
          f"{'(線 なので +1 済み)' if args.shape not in (1, 2, 3) else ''}  "
          f"角度={args.angle / 10:.1f}")
    print(f"ずれベクトル (vx, vy) = ({g.vx}, {g.vy})")
    print(f"開始色 {g.start}   終了色 {g.end}"
          f"{'   ←「指定なし」でアルファ 0' if args.no_colour or args.no_colour2 else ''}")
    if g.silent:
        print("→ 何もせず return 1(強さ 0 か、両方が指定なし)")
        return
    print()
    for ch, name, lo, hi in ((0, "輝度 Y", 0, FULL), (3, "アルファ", 0, FULL)):
        print(f"  {name}(灰色 2048 の板に合成した結果):")
        for r in render(out, ch, lo, hi):
            print(f"    {r}")
        print()

    mid = n // 2
    cx, cy = c_div(n, 2) + args.centre_x, c_div(n, 2) + args.centre_y
    print(f"  中央の行(y = {mid})のグラデーション色:")
    print(f"  {'x':>4}{'u (Q16)':>14}{'u [画素]':>12}{'色 (y,cb,cr,a)':>26}")
    for x in range(0, n, max(1, n // 12)):
        u = g._u(x, mid, cx, cy, g.width << 16)
        print(f"  {x:>4}{u:>14}{u / 65536:>12.2f}{str(g.colour_at(x, mid, cx, cy)):>26}")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
