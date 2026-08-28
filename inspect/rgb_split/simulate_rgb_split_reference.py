"""`色ずれ` の整数忠実リファレンス実装と、その出力の可視化。

再現しているもの:

  * `角度`/`ずれ幅` → 整数ベクトル(`±0.5` を足してから `_ftol` = 四捨五入)
  * `type % 3` の3分岐と、`type / 3` による A 系 / B 系
  * キャンバス拡張(左右 `|dx|`、上下 `|dy|`)
  * パス1 の YCbCr → RGB(Q14、`sar 14` は floor)
  * パス2 の「クリアしてから3チャンネル + 元画像を足し込む」形と、
    重み `alpha × 強さ / 4096` / `alpha × (4096 - 強さ) / 4096`
  * アルファが3回足されること、行末の正規化(A / B)

再現していないもの: x87 の `fsin`/`fcos` は libm と最終桁が違いうるので、
`±0.5` を足した値がちょうど整数境界に落ちる角度ではずれが1画素変わりうる
([`angle_vector.md` §5](../common/angle_vector.md))。キャンバスが
最大サイズに当たったときのクランプループは省いてある。

Run via main.py:
    uv run main.py inspect/rgb_split/simulate_rgb_split_reference.py
    uv run main.py inspect/rgb_split/simulate_rgb_split_reference.py --type 3 --width 6
    uv run main.py inspect/rgb_split/simulate_rgb_split_reference.py --angle 900 --strength 50
"""

import argparse
import math

from tools.cints import c_div, msvc_div, sar

FULL = 4096
MAGIC_100 = 0x51EB851F
MAGIC_3 = 0x55555556

YCC_TO_RGB = ((16384, 0, 22970), (16384, -5636, -11698), (16384, 29032, 0))
RGB_TO_YCC = {"R": (4898, -2768, 8192),
              "G": (9617, -5423, -6864),
              "B": (1867, 8192, -1327)}
NAMES = ["赤緑", "赤青", "緑青"]


class RgbSplit:
    """`func_proc` + 2ワーカーを1つにまとめた参照実装(オブジェクト側)。"""

    def __init__(self, width=5, angle=0, strength=100, type_=0):
        th = angle * (math.pi / 1800.0)
        rnd = lambda v: int(v + 0.5) if v > 0 else int(v - 0.5)
        self.dx = rnd(-math.sin(th) * width)          # sin 側が x
        self.dy = rnd(math.cos(th) * width)           # cos 側が y
        self.s = msvc_div(strength << 12, MAGIC_100, 5)
        self.variant_b = (type_ // 3) != 0
        m = type_ % 3
        v, nv = (self.dy, self.dx), (-self.dy, -self.dx)
        self.off = ({"B": (0, 0), "G": nv, "R": v} if m == 0 else
                    {"B": nv, "G": (0, 0), "R": v} if m == 1 else
                    {"B": nv, "G": v, "R": (0, 0)})
        self.label = NAMES[m] + ("B" if self.variant_b else "A")
        self.width, self.angle, self.strength = width, angle, strength

    # -------------------------------------------------------- パス1

    @staticmethod
    def to_rgb(px):
        y, cb, cr, a = px
        return tuple(sar(k[0] * y + k[1] * cb + k[2] * cr, 14) for k in YCC_TO_RGB) + (a,)

    # -------------------------------------------------------- パス2

    def apply(self, img):
        h, w = len(img), len(img[0])
        rgb = [[self.to_rgb(px) for px in row] for row in img]
        x0, y0 = -abs(self.dx), -abs(self.dy)
        x1, y1 = w + abs(self.dx), h + abs(self.dy)
        out = [[[0, 0, 0, 0] for _ in range(x1 - x0)] for _ in range(y1 - y0)]

        def add(dst, src_px, weight, cols):
            for i, k in enumerate(cols):
                dst[i] += sar(sar(k * src_px, 14) * weight, 12)

        for y in range(y0, y1):
            for x in range(x0, x1):
                d = out[y - y0][x - x0]
                for ch, idx in (("R", 0), ("G", 1), ("B", 2)):
                    dy, dx = self.off[ch]
                    sy, sx = y + dy, x + dx
                    if not (0 <= sy < h and 0 <= sx < w):
                        continue
                    p = rgb[sy][sx]
                    wgt = sar(p[3] * self.s, 12)
                    if wgt == 0:
                        continue
                    add(d, p[idx], wgt, RGB_TO_YCC[ch])
                    d[3] += wgt
                if self.s != FULL and 0 <= y < h and 0 <= x < w:
                    p = rgb[y][x]
                    wgt = sar(p[3] * (FULL - self.s), 12)
                    if wgt:
                        for ch, idx in (("R", 0), ("G", 1), ("B", 2)):
                            add(d, p[idx], wgt, RGB_TO_YCC[ch])
                        d[3] += 3 * wgt
                out[y - y0][x - x0] = self.normalize(d)
        return out

    def normalize(self, d):
        y, cb, cr, a = d
        if self.variant_b:
            e = msvc_div(a, MAGIC_3, 0)
            if e > 0:
                y, cb, cr = (c_div(v << 12, e) for v in (y, cb, cr))
            return (y, cb, cr, e)
        if a <= 0:
            return (y, cb, cr, a)
        if a < FULL:
            y, cb, cr = (c_div(v << 12, a) for v in (y, cb, cr))
        return (y, cb, cr, msvc_div(a, MAGIC_3, 0))


def sample_image(w, h):
    """中央に白い正方形、周りは透明。"""
    out = []
    for y in range(h):
        row = []
        for x in range(w):
            inside = w // 4 <= x < w - w // 4 and h // 4 <= y < h - h // 4
            row.append((FULL, 0, 0, FULL) if inside else (0, 0, 0, 0))
        out.append(row)
    return out


RAMP = " .:-=+*#%@"


def render(img, ch, lo, hi):
    return ["".join(RAMP[min(max((px[ch] - lo) * 9 // (hi - lo), 0), 9)] for px in row)
            for row in img]


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="simulate_rgb_split_reference")
    parser.add_argument("--width", type=int, default=4, help="ずれ幅[画素]")
    parser.add_argument("--angle", type=int, default=0, help="角度 の生値(1/10度)")
    parser.add_argument("--strength", type=int, default=100, help="強さ 0..100")
    parser.add_argument("--type", type=int, default=0, help="コンボの選択値 0..5")
    parser.add_argument("--size", type=int, default=20)
    args = parser.parse_args(argv or [])

    r = RgbSplit(args.width, args.angle, args.strength, args.type)
    src = sample_image(args.size, args.size)
    out = r.apply(src)

    print(f"type={args.type}({r.label})  ずれ幅={args.width}  角度={args.angle / 10:.1f}  "
          f"強さ={args.strength}(s={r.s})")
    print(f"ずれベクトル (dx, dy) = ({r.dx}, {r.dy})   チャンネル別 (dy,dx): {r.off}")
    print(f"キャンバス {args.size}x{args.size} -> "
          f"{len(out[0])}x{len(out)}(左右 +{abs(r.dx)}、上下 +{abs(r.dy)})\n")

    print(f"  アルファ:  {'入力':<{args.size}}   出力")
    a, b = render(src, 3, 0, FULL), render(out, 3, 0, FULL)
    for i in range(max(len(a), len(b))):
        left = a[i] if i < len(a) else " " * args.size
        print(f"            {left}   {b[i] if i < len(b) else ''}")
    print()
    print(f"  色差 Cr:   {'入力':<{args.size}}   出力")
    a, b = render(src, 2, -2048, 2048), render(out, 2, -2048, 2048)
    for i in range(max(len(a), len(b))):
        left = a[i] if i < len(a) else " " * args.size
        print(f"            {left}   {b[i] if i < len(b) else ''}")

    mid = len(out) // 2
    print(f"\n  中央の行(出力 y = {mid}):")
    print(f"  {'x':>4}{'出力 (y,cb,cr,a)':>30}")
    for x in range(0, len(out[0]), max(1, len(out[0]) // 14)):
        print(f"  {x:>4}{str(out[mid][x]):>30}")
    print("\n  内部は元の色に戻り、縁だけに単チャンネルの色が残る。")
    print(f"  A 系は縁の色をそのまま、B 系は 3 倍にして出す(verify_split.py §5)。")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
