"""`特定色域変換` の整数忠実リファレンス実装と、その出力の可視化。

再現しているもの:

  * `func_proc` の `status != 1` ガードと `境界補正` の2分岐
  * キー距離 `d`(`クロマキー` とバイト単位で同じコード)
    ―― `atan2` の2進角、`int16` 折り返し、チェビシェフ彩度、8倍の重み
  * `key_sat = max(key_sat, 1)` のクランプ
  * 色差の lerp と、輝度だけ違う重み `t = max(d, (key_sat-sat)*4096/key_sat)`
  * 輝度の行き先が「暗ければ `dst_y * y / src_y`」に縮むこと
  * `境界補正` の3パス ―― 距離マップ、垂直/水平ボックス平均(除数は常に
    `2r+1`、枠外はゼロ)、伸張 `A`/`B`、**画素アルファとの積**
  * `sar`(floor)と `idiv`(0方向切り捨て)の使い分け

再現していないもの: x87 の `fpatan` は libm と最終桁が違いうるので、
`_ftol` の直前でちょうど整数境界に落ちる色差の組では 2進角が 1 ずれる。
`2r+1` より短い辺での枠外読み書きは、枠外を 0 として近似している
([`verify_border_chain.py`](verify_border_chain.py) §6)。

Run via main.py:
    uv run main.py inspect/convert_gamut/simulate_convert_gamut_reference.py
    uv run main.py inspect/convert_gamut/simulate_convert_gamut_reference.py --border 3
    uv run main.py inspect/convert_gamut/simulate_convert_gamut_reference.py --hue-range 64 --sat-range 128
"""

import argparse
import math

from tools.cints import c_div, sar

FULL = 4096
BIN = 65536.0 / (2 * math.pi)


def to_i16(x):
    x &= 0xFFFF
    return x - 0x10000 if x >= 0x8000 else x


def rgb_to_ycbcr(rgb: str):
    """スポイトで取れる色を作るためだけの近似(rgb_ycbcr.md の Q14 BT.601)。"""
    r, g, b = (int(rgb[i:i + 2], 16) for i in (0, 2, 4))
    return (int((0.299 * r + 0.587 * g + 0.114 * b) * FULL / 255),
            int((-0.168736 * r - 0.331264 * g + 0.5 * b) * FULL / 255),
            int((0.5 * r - 0.418688 * g - 0.081312 * b) * FULL / 255))


class ConvertGamut:
    """`func_proc` + 4ワーカーを1つにまとめた参照実装。"""

    def __init__(self, src, dst, hue_range=8, sat_range=8, border=2, status=1):
        self.src_y, self.src_cb, self.src_cr = src
        self.dst_y, self.dst_cb, self.dst_cr = dst
        self.status = status
        self.r = border
        self.key_hue = int(math.atan2(self.src_cr, self.src_cb) * BIN)
        ks = max(abs(self.src_cb), abs(self.src_cr))
        self.key_sat = ks if ks > 0 else 1
        self.hue_range = hue_range << 7
        self.sat_range = sar(sat_range * self.key_sat, 8)

    # --------------------------------------------------------- キー距離

    def distance(self, cb, cr):
        hue = int(math.atan2(cr, cb) * BIN)
        sat = max(abs(cb), abs(cr))
        dh = abs(to_i16(hue - self.key_hue))
        ds = abs(sat - self.key_sat)
        d = 0
        if dh > self.hue_range:
            d = dh - self.hue_range
        if ds > self.sat_range:
            d += 8 * (ds - self.sat_range)
        return d, sat

    # ----------------------------------------------------------- 変換

    def blend(self, px, t):
        y, cb, cr, a = px
        if t >= FULL:
            return (y, cb, cr, a)
        _, sat = self.distance(cb, cr)
        w = FULL - t
        cb2 = sar(self.dst_cb * w + cb * t, 12)
        cr2 = sar(self.dst_cr * w + cr * t, 12)
        ty = max(t, c_div((self.key_sat - sat) << 12, self.key_sat))
        target = self.dst_y if y >= self.src_y else c_div(self.dst_y * y, self.src_y)
        y2 = sar(target * (FULL - ty) + y * ty, 12)
        return (y2, cb2, cr2, a)

    # ------------------------------------------------- 境界補正のボックス

    @staticmethod
    def _box(src, r):
        n, kw = len(src), 2 * r + 1
        at = lambda i: src[i] if 0 <= i < n else 0
        out, s, lead, trail = [], 0, 0, 0
        for _ in range(r):
            s += at(lead); lead += 1
        for _ in range(kw - r):
            s += at(lead); lead += 1
            out.append(c_div(s, kw))
        for _ in range(max(0, n - kw)):
            s += at(lead) - at(trail); lead += 1; trail += 1
            out.append(c_div(s, kw))
        for _ in range(r):
            s -= at(trail); trail += 1
            out.append(c_div(s, kw))
        return out[:n]

    def _stretch(self):
        q = c_div(FULL, self.r)
        return FULL - q, FULL - q * self.r

    # ----------------------------------------------------------- 本体

    def apply(self, img):
        if self.status != 1:                       # 0x10015488
            return [row[:] for row in img]
        h, w = len(img), len(img[0])
        if self.r == 0:
            return [[self.blend(px, self.distance(px[1], px[2])[0]) for px in row]
                    for row in img]

        # パス1: 距離マップ min(d, 4096)
        map_b = [[min(self.distance(px[1], px[2])[0], FULL) for px in row] for row in img]
        # パス2: 垂直ボックス平均(列分割)
        cols = [self._box([map_b[y][x] for y in range(h)], self.r) for x in range(w)]
        map_a = [[cols[x][y] for x in range(w)] for y in range(h)]
        # パス3: 水平ボックス平均 → 元マップとの積 → 伸張 → アルファ倍 → 変換
        a_const, b_const = self._stretch()
        out = []
        for y in range(h):
            blur = self._box(map_a[y], self.r)
            row = []
            for x in range(w):
                v = sar(blur[x] * map_b[y][x], 12)
                if v == 0:
                    t = 0
                else:
                    t = (v - a_const) * self.r + b_const
                    t = 0 if t <= 0 else sar(img[y][x][3] * t, 12)
                row.append(self.blend(img[y][x], t))
            out.append(row)
        return out


def sample_image(w, h, key, alpha_ramp=False):
    """中央に「変換対象の色」の円、周りは色相が一周する板。"""
    ky, kcb, kcr = key
    out = []
    for y in range(h):
        row = []
        for x in range(w):
            dx, dy = x - w / 2, y - h / 2
            if dx * dx + dy * dy < (min(w, h) / 4) ** 2:
                px = [ky, kcb, kcr]
            else:
                ang = math.atan2(dy, dx)
                px = [2048, int(900 * math.cos(ang)), int(900 * math.sin(ang))]
            a = FULL if not alpha_ramp else FULL * x // max(w - 1, 1)
            row.append((px[0], px[1], px[2], a))
        out.append(row)
    return out


RAMP = " .:-=+*#%@"


def render(img, ch):
    lo, hi = (0, FULL) if ch == 0 else (-2048, 2048)
    return ["".join(RAMP[min(max((px[ch] - lo) * 9 // (hi - lo), 0), 9)] for px in row)
            for row in img]


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="simulate_convert_gamut_reference")
    parser.add_argument("--from-colour", default="ff0000", help="変換前の色 RRGGBB")
    parser.add_argument("--to-colour", default="0040ff", help="変換後の色 RRGGBB")
    parser.add_argument("--hue-range", type=int, default=8, help="色相範囲 0..256")
    parser.add_argument("--sat-range", type=int, default=8, help="彩度範囲 0..256")
    parser.add_argument("--border", type=int, default=0, help="境界補正 0..8")
    parser.add_argument("--alpha-ramp", action="store_true",
                        help="左右にアルファの勾配を付ける(境界補正の副作用を見る)")
    parser.add_argument("--size", type=int, default=28)
    args = parser.parse_args(argv or [])

    src = rgb_to_ycbcr(args.from_colour)
    dst = rgb_to_ycbcr(args.to_colour)
    g = ConvertGamut(src, dst, args.hue_range, args.sat_range, args.border)
    img = sample_image(args.size, args.size, src, args.alpha_ramp)
    out = g.apply(img)

    print(f"変換前 #{args.from_colour} -> YCbCr {src}   key_hue={g.key_hue} key_sat={g.key_sat}")
    print(f"変換後 #{args.to_colour} -> YCbCr {dst}")
    print(f"色相範囲={args.hue_range} -> hue_range={g.hue_range}   "
          f"彩度範囲={args.sat_range} -> sat_range={g.sat_range}   境界補正={args.border}")
    if args.border:
        a_const, b_const = g._stretch()
        print(f"伸張定数 A={a_const} B={b_const}(カーネル {2 * args.border + 1})")
    print()

    for ch, name in ((1, "色差 Cb"), (0, "輝度 Y")):
        a, b = render(img, ch), render(out, ch)
        print(f"  {name}: {'入力':<{args.size}}   出力")
        for i in range(len(a)):
            print(f"          {a[i]}   {b[i]}")
        print()

    mid = args.size // 2
    print(f"  中央の行(y = {mid})の距離と出力:")
    print(f"  {'x':>4}{'入力 (y,cb,cr,a)':>26}{'d':>8}{'出力 (y,cb,cr)':>24}")
    for x in range(0, args.size, max(1, args.size // 10)):
        px = img[mid][x]
        d, _ = g.distance(px[1], px[2])
        print(f"  {x:>4}{str(px):>26}{d:>8}{str(out[mid][x][:3]):>24}")

    if args.border and args.alpha_ramp:
        print("\n  アルファ勾配つき: 色域外の画素でも左(alpha 小)ほど変換されている ――")
        print("  境界補正 が混合率に画素アルファを掛けるため(verify_border_chain.py §4)。")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
