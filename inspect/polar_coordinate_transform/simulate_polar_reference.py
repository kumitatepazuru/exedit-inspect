"""`極座標変換` の整数忠実リファレンス実装と、その出力の可視化。

再現しているもの:

  * 外半径 `R = trunc((w+h)/π × 拡大率/1000) + 中心幅` と2段のクランプ、
    出力が `2R` の正方形になること、`return 0` の2つの出口
  * `回転` の `[0, 3600)` 正規化と `+3.5π` の下駄
  * `元の行 = trunc(r × (中心幅+h)×256/R)/256 - 中心幅`(クリップ)
  * `元の列 = (trunc(角度 × w×256/(2π)) - 標本数/2)/256` を `w` で巻き付け
  * 標本数の数え方(`1.414 × w×256/(2πr) + 渦巻ぶん`)と、257 での経路分け
  * 1/256 画素の固定小数によるアルファ加重の双一次補間

再現していないもの: `標本数 > 257` の平均経路は、ここでは**窓の中央1点の
双一次補間**で代用している ―― 配置と歪みを見るためのもので、中心付近の
色は実機と一致しない(README §10)。

Run via main.py:
    uv run main.py inspect/polar_coordinate_transform/simulate_polar_reference.py
    uv run main.py inspect/polar_coordinate_transform/simulate_polar_reference.py --spiral 200
    uv run main.py inspect/polar_coordinate_transform/simulate_polar_reference.py --hole 12 --rotation 900
"""

import argparse
import math

from tools.cints import c_div, msvc_div


def normalise_rotation(raw: int) -> int:
    if raw >= 0:
        return raw
    q = ((0xFFFFFFFF - raw) & 0xFFFFFFFF) // 3600
    return raw + 3600 * (q + 1)


class Polar:
    """`func_proc` + ワーカーを1つにまとめた参照実装。"""

    def __init__(self, hole=0, zoom=1000, rotation=0, spiral=0,
                 max_w=4000, max_h=4000):
        self.track = (hole, zoom, rotation, spiral)
        self.max_w, self.max_h = max_w, max_h

    def prepare(self, w, h):
        hole, zoom, rot, spiral = self.track
        self.w, self.h, self.hole = w, h, hole
        r_base = msvc_div(int((w + h) / math.pi) * zoom)      # /1000
        R = r_base + hole
        if 2 * R > self.max_w:
            R = c_div(self.max_w, 2)
        if 2 * R > self.max_h:
            R = c_div(self.max_h, 2)
        if hole >= R or 2 * R == 0:
            return False                                      # return 0
        self.R, self.S = R, 2 * R
        self.base = normalise_rotation(rot) * (math.pi / 1800) + 3.5 * math.pi
        if spiral < 0:
            # 0xae147ae1 + sar 5 は /(-100)。負の 渦巻 には**正の**回転数が足される
            self.base += msvc_div(spiral, 0xAE147AE1, 5) * 2 * math.pi
        self.spiral_k = spiral * 2 * math.pi / (100 * (R - hole))
        self.A = w * 256 / (2 * math.pi)
        self.B = (hole + h) * 256 / R
        self.extra = min(abs(self.spiral_k * w * (1.414 * 256 / math.pi)),
                         float(w * 256))
        return True

    def sample_count(self, r):
        if r < 1.0:
            base = (self.w << 8) * (1.414 / (2 * math.pi))
        else:
            base = (self.w << 8) / (r * 2 * math.pi) * 1.414
        return int(base + self.extra)

    def source_of(self, x, y):
        """`(列256, 行256, 標本数)`。列は巻き付け済み、行はまだクリップ前。"""
        dx, dy = x - self.R, y - self.R
        r = math.sqrt(dx * dx + dy * dy)
        n = self.sample_count(r)
        row256 = int(r * self.B) - (self.hole << 8)
        angle = self.base + (self.R - r) * self.spiral_k - math.atan2(dx, dy)
        col256 = int(angle * self.A) - (n >> 1)
        return col256, row256, n

    def bilinear(self, rows, col256, row256):
        fx, fy = col256 & 0xFF, row256 & 0xFF
        ix, iy = col256 >> 8, row256 >> 8
        acc, total = [0, 0, 0], 0
        for tx, ty, wx, wy in ((ix, iy, 0x100 - fx, 0x100 - fy),
                               (ix + 1, iy, fx, 0x100 - fy),
                               (ix, iy + 1, 0x100 - fx, fy),
                               (ix + 1, iy + 1, fx, fy)):
            if not 0 <= ty < self.h:            # 行はクリップ
                continue
            px = rows[ty][tx % self.w]          # 列は巻き付け
            weight = (px[3] * wy * wx) >> 16
            if weight:
                for i in range(3):
                    acc[i] += px[i] * weight
            total += weight
        if total == 0:
            return (0, 0, 0, 0)
        return tuple(c_div(acc[i], total) for i in range(3)) + (total,)

    def apply(self, rows):
        h, w = len(rows), len(rows[0])
        if not self.prepare(w, h):
            return None
        out = []
        for y in range(self.S):
            line = []
            for x in range(self.S):
                col256, row256, _ = self.source_of(x, y)
                line.append(self.bilinear(rows, col256, row256))
            out.append(line)
        return out


def sample_image(w, h):
    """行ごとに濃さが変わり、左端に印がある画像。輪と放射が読めるようにする。"""
    out = []
    for y in range(h):
        row = []
        for x in range(w):
            lum = 512 + (3584 * y) // max(h - 1, 1)
            if x < max(1, w // 16):
                lum = 4096
            elif (x * 8) // w % 2 == 0:
                lum = max(512, lum - 1200)
            row.append((lum, 0, 0, 4096))
        out.append(row)
    return out


def render(rows):
    ramp = " .:-=+*#"
    return ["".join(ramp[max(0, min(7, p[0] * 8 // 4097))] if p[3] else " "
                    for p in row) for row in rows]


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--hole", type=int, default=0, help="中心幅 の生値")
    parser.add_argument("--zoom", type=int, default=1000, help="拡大率 の生値")
    parser.add_argument("--rotation", type=int, default=0, help="回転 の生値")
    parser.add_argument("--spiral", type=int, default=0, help="渦巻 の生値")
    parser.add_argument("--width", type=int, default=48)
    parser.add_argument("--height", type=int, default=16)
    args = parser.parse_args(argv or [])

    p = Polar(hole=args.hole, zoom=args.zoom, rotation=args.rotation,
              spiral=args.spiral)
    src = sample_image(args.width, args.height)
    out = p.apply(src)

    print(f"中心幅={args.hole} 拡大率={args.zoom / 10:.1f}% "
          f"回転={args.rotation / 10:.1f}° 渦巻={args.spiral / 100:.2f}")
    print(f"入力 {args.width}x{args.height}")
    if out is None:
        print("\n出力: func_proc が return 0 ―― オブジェクトごと描画されない")
        return
    print(f"外半径 R = {p.R}、出力 {p.S}x{p.S}(必ず正方形)")
    print(f"外周 = {2 * math.pi * p.R:.0f} 画素 ≒ 2(w+h) = {2 * (args.width + args.height)}")
    print(f"渦巻係数 = {p.spiral_k:.5f} rad/画素、渦巻ぶんの標本 = {p.extra:.1f}\n")

    print("入力(上の行ほど暗い / 左端に印):")
    for line in render(src):
        print("  |" + line + "|")

    print(f"\n出力:")
    for line in render(out):
        print("  |" + line + "|")

    print(f"\n  {'中心からの距離':>14}{'元の行':>10}{'標本数':>10}{'経路':>10}")
    for d in (0, p.R // 4, p.R // 2, 3 * p.R // 4, p.R - 1):
        col256, row256, n = p.source_of(p.R + d, p.R)
        print(f"  {d:>14}{row256 / 256:>10.2f}{n:>10}"
              f"{'平均' if n > 0x101 else '双一次':>10}")
    print("  ※ このリファレンスは平均経路も双一次で代用している(README §10)")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
