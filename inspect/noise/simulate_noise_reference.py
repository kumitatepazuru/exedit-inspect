"""`ノイズ` の整数忠実リファレンス実装(標本器A を使う5つの型)と可視化。

再現しているもの:

  * `func_init` の乱数場 ―― 固定種 `0x12345678` の擬似乱数 65536 個、
    3×3 二項フィルタ、`[-2048, +2048]` への正規化
  * 余弦補間の重み表 `trunc(2048·(cos(2πi/512)+1))`
  * 標本器A ―― 256×256 格子の 3D 値ノイズ。**x と z は余弦、y は線形**
  * 6オクターブの fBm(座標を半分にしながら `+7 / +17 / +31` ずらす)
  * `Type1` / `Type2` / `Type3` / `Type5` / `Type6` の畳み方
  * `しきい値` のコントラスト伸張と 4096 での頭打ち
  * `強さ` の2分岐(0..100% は lerp、100..200% は 0 へ)
  * `周期X`/`周期Y` の `×256/100` と、ノイズ場の中心合わせ

再現していないもの:

  * `Type4`(標本器B、`0x1006cee0`)―― 乱数表を引かない解析的な標本器で、
    855バイトの中身は未読(README §8)。
  * `速度X`/`速度Y`/`変化速度` の時間積分(共有ルーチン `0x1004d870`)。
    ここでは「区間内で動かない」場合の近道 `track[i] × frame` だけを使う。
  * x87 の `fsin` は libm と最終桁が違いうる(`Type5` / `Type6`)。

初回の表の生成に数秒かかる。

Run via main.py:
    uv run main.py inspect/noise/simulate_noise_reference.py
    uv run main.py inspect/noise/simulate_noise_reference.py --type 2 --threshold 300
    uv run main.py inspect/noise/simulate_noise_reference.py --period-x 400 --strength 1500
"""

import argparse
import math

from tools.cints import MAGIC_1000, c_div, c_mod, msvc_div, sar, to_i32
from tools.pe_image import PEImage

MAGIC_100 = 0x51EB851F
SEED0 = 0x12345678
COS512 = 0x1009A760
K2048 = 0x1009A4F8
ONE = 0x1009A428
V25_6 = 0x1009A770
V2_56 = 0x1009A768

TYPE_NAMES = ["Type1", "Type2", "Type3", "Type4", "Type5", "Type6"]


def build_field():
    """`func_init` 0x1006c746-0x1006c8ec。乱数 → 平滑化 → 正規化。"""
    s, a = SEED0, [0] * 0x10000
    for i in range(0x10000):
        b = to_i32(to_i32(s * 73) ^ 0x137BD137)
        d = c_mod(s, 0x1C2D)
        s = to_i32(to_i32(d + s) + b)
        s = to_i32(s ^ to_i32(to_i32(s << 7) ^ sar(s, 2)))
        a[i] = s & 0xFFFFFF
    sm = [0] * 0x10000
    for r in range(256):
        rm, rp = ((r - 1) & 0xFF) * 256, ((r + 1) & 0xFF) * 256
        base = r * 256
        for c in range(256):
            cm, cp = (c - 1) & 0xFF, (c + 1) & 0xFF
            e = a[base + cm] + a[base + cp] + 2 * a[base + c] + a[rm + c] + a[rp + c]
            sm[base + c] = (a[rp + cm] + 2 * e + a[rm + cm] + a[rp + cp] + a[rm + cp])
    lo, hi = min(sm), max(sm)
    return [-2048 - math.trunc((v - lo) * -4096.0 / (hi - lo)) for v in sm]


class Noise:
    """`func_proc` + ノイズ関数 + ワーカーを1つにまとめた参照実装。"""

    def __init__(self, img: PEImage, strength=1000, speed=(0, 0), change=0,
                 period=(100, 100), threshold=0, type_=0, mode=0, seed=0):
        self.field = build_field()
        c2, cw, one = img.f64(K2048), img.f64(COS512), img.f64(ONE)
        self.weight = [math.trunc(c2 * (math.cos(i * cw) + one)) for i in range(256)]
        self.s = msvc_div(strength << 12, MAGIC_1000, 6)
        t = msvc_div(threshold << 12, MAGIC_1000, 6)
        self.t = 0xFFF if t == 0x1000 else t
        self.gain = c_div(0x1000000, 4096 - self.t)
        self.px = msvc_div(period[0] << 8, MAGIC_100, 5)
        self.py = msvc_div(period[1] << 8, MAGIC_100, 5)
        self.type = type_
        self.mode = mode
        self.speed, self.change, self.seed = speed, change, seed
        self.k256, self.k2_56 = img.f64(V25_6), img.f64(V2_56)

    # ------------------------------------------------------ オフセット

    def offsets(self, w, h, frame):
        """`func_proc` 0x1006c977-0x1006cb35。時間積分は「静止」の近道のみ。"""
        ox = math.trunc(self.speed[0] * frame * self.k256)
        oy = math.trunc(self.speed[1] * frame * self.k256)
        oz = math.trunc(self.change * frame * self.k2_56)
        if self.seed:
            ox += self.field[self.seed & 0xFFFF] << 8
            oy += self.field[(self.seed + 1) & 0xFFFF] << 8
            oz += self.field[(self.seed + 2) & 0xFFFF] << 8
        ox -= c_div(w * self.px, 2)
        oy -= c_div(h * self.py, 2)
        return ox, oy, oz

    # ---------------------------------------------------------- 標本器A

    def sample(self, x, y, z):
        """`0x1006cc20`。x と z は余弦補間、y は線形。"""
        xi, xf = x >> 8, x & 0xFF
        yi, yf = y >> 8, y & 0xFF
        zi, zf = z >> 8, z & 0xFF
        wx = self.weight[xf]
        vals = []
        for k in (0, 1):
            off = 79 * (zi + k)
            xc = (xi + off) & 0xFF
            x1 = (xc + 1) & 0xFF
            yr = ((yi + off) << 8) & 0xFF00
            y1 = (yr + 0x100) & 0xFF00
            top = self.field[yr + x1] + sar((self.field[yr + xc] - self.field[yr + x1]) * wx, 12)
            bot = self.field[y1 + x1] + sar((self.field[y1 + xc] - self.field[y1 + x1]) * wx, 12)
            vals.append(top + sar((bot - top) * yf, 8))
        wz = self.weight[zf]
        return vals[1] + sar((vals[0] - vals[1]) * wz, 12)

    # ------------------------------------------------------ 6オクターブ

    def fbm(self, x, y, z, absolute):
        acc = 0
        for _ in range(6):
            v = self.sample(x, y, z)
            acc = sar(acc, 1) + (abs(v) if absolute else v)
            x, y, z = sar(x, 1) + 7, sar(y, 1) + 0x11, sar(z, 1) + 0x1F
        return acc

    # ---------------------------------------------------------- 6つの型

    def value(self, x, y, z):
        if self.type == 1:
            v = 0x1000 - 2 * self.fbm(x, y, z, True)
        elif self.type == 2:
            v = 2 * self.fbm(x, y, z, True)
        elif self.type == 4:
            acc = self.fbm(x, y, z, True)
            v = 0x800 - math.trunc(math.sin((0x800 - acc + x * 0.0625)
                                            * (2 * math.pi / 2048)) * -2048.0)
        elif self.type == 5:
            acc = self.fbm(x, y, z, False)
            v = 0x800 - math.trunc(math.sin(math.sin(acc / 1024.0 * 2 * math.pi)
                                            * 2 * math.pi) * -2048.0)
        else:                                   # Type1(既定)
            v = self.fbm(x, y, z, False) + 0x800
        v -= self.t
        if v < 0:
            v = 0
        n = sar(self.gain * v, 12)
        return 4096 if n > 4096 else n

    # ------------------------------------------------------------ 適用

    def blend(self, target, n):
        if self.s > 4096:
            return sar(sar(target * n, 12) * (8192 - self.s), 12)
        return target + sar(sar((n - 4096) * target, 12) * self.s, 12)

    def apply(self, img, frame=0):
        h, w = len(img), len(img[0])
        ox, oy, oz = self.offsets(w, h, frame)
        ch = 3 if self.mode == 0 else 0
        out = []
        for y in range(h):
            row = []
            for x in range(w):
                px = list(img[y][x])
                n = self.value(ox + self.px * x, oy + self.py * y, oz)
                px[ch] = self.blend(px[ch], n)
                row.append(tuple(px))
            out.append(row)
        return out


RAMP = " .:-=+*#%@"


def render(im, ch):
    return ["".join(RAMP[min(max(p[ch] * 9 // 4096, 0), 9)] for p in row) for row in im]


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="simulate_noise_reference")
    parser.add_argument("--strength", type=int, default=1000, help="強さ 0..2000")
    parser.add_argument("--speed-x", type=int, default=0)
    parser.add_argument("--speed-y", type=int, default=0)
    parser.add_argument("--change", type=int, default=0, help="変化速度")
    parser.add_argument("--period-x", type=int, default=100, help="周期X 生値")
    parser.add_argument("--period-y", type=int, default=100, help="周期Y 生値")
    parser.add_argument("--threshold", type=int, default=0, help="しきい値 0..1000")
    parser.add_argument("--type", type=int, default=0, help="0..5(3 = Type4 は未実装)")
    parser.add_argument("--mode", type=int, default=0, help="0=アルファ 1=輝度")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--frame", type=int, default=0)
    parser.add_argument("--size", type=int, default=40)
    args = parser.parse_args(argv or [])

    if args.type == 3:
        print("Type4 は標本器B(0x1006cee0)を使うため未実装 ―― README §8。")
        return

    img = PEImage(dll_path)
    print("乱数場を生成中(65536個 + 3×3 平滑化)…")
    n = Noise(img, args.strength, (args.speed_x, args.speed_y), args.change,
              (args.period_x, args.period_y), args.threshold, args.type,
              args.mode, args.seed)
    sz = args.size
    src = [[(4096, 0, 0, 4096) for _ in range(sz)] for _ in range(sz)]
    out = n.apply(src, args.frame)

    print(f"{TYPE_NAMES[args.type]}  強さ={args.strength / 10:.1f}%(Q12 {n.s})  "
          f"しきい値={args.threshold / 10:.1f}%(Q12 {n.t}、利得 {n.gain})")
    print(f"周期X={args.period_x / 100:.2f} -> {n.px}   周期Y={args.period_y / 100:.2f} -> {n.py}"
          f"   シード={args.seed}")
    ox, oy, oz = n.offsets(sz, sz, args.frame)
    print(f"ノイズ座標のオフセット (x, y, z) = ({ox}, {oy}, {oz})")
    print(f"掛ける先: {'アルファ(画素 +6)' if args.mode == 0 else '輝度(画素 +0)'}\n")

    ch = 3 if args.mode == 0 else 0
    for r in render(out, ch):
        print(f"  {r}")

    print(f"\n  中央の行(y = {sz // 2})のノイズ値:")
    print(f"  {'x':>4}{'ノイズ座標':>14}{'n':>8}{'出力':>8}")
    for x in range(0, sz, max(1, sz // 12)):
        v = n.value(ox + n.px * x, oy + n.py * (sz // 2), oz)
        print(f"  {x:>4}{ox + n.px * x:>14}{v:>8}{n.blend(4096, v):>8}")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
