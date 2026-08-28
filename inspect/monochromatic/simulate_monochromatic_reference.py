"""`単色化` の整数忠実リファレンス実装と、その出力の可視化。

再現しているもの:

  * `s = trunc(強さ_raw * 4096 / 1000)`(MSVC のマジックナンバー除算)
  * 成分ごとの `c' = c - sar((c - key) * s, 12)` ―― `sar` は floor
  * `輝度を保持する` で Y を除外するかどうか
  * オブジェクト(8バイト画素、アルファは素通し)/ フレーム(6バイト画素)
  * クランプが**無い**こと(4096超えの輝度も負の色差もそのまま通る)

再現していないもの: 光色 RGB → YCbCr は exedit 側の MMX/SSE ルーチン
(`0x1006f520`)で、係数は Q14 の BT.601
([`rgb_ycbcr.md`](../common/rgb_ycbcr.md))。ここでは同じ係数を浮動小数点で
掛けているだけなので、境界の1単位が実機とずれることがある。判定に効くのは
「Y を使うかどうか」であって値そのものではないので、この近似で困らない。

Run via main.py:
    uv run main.py inspect/monochromatic/simulate_monochromatic_reference.py
    uv run main.py inspect/monochromatic/simulate_monochromatic_reference.py --colour ff0000 --strength 500
    uv run main.py inspect/monochromatic/simulate_monochromatic_reference.py --no-keep-luma
"""

import argparse

from tools.cints import MAGIC_1000, msvc_div, sar

FULL = 4096


def rgb_to_ycbcr(rgb: str):
    """`0x1006fed0` → `0x1006f520` の共有変換。Q14 BT.601 フルレンジの近似。"""
    r, g, b = (int(rgb[i:i + 2], 16) for i in (0, 2, 4))
    y = int((0.299 * r + 0.587 * g + 0.114 * b) * FULL / 255)
    cb = int((-0.168736 * r - 0.331264 * g + 0.500000 * b) * FULL / 255)
    cr = int((0.500000 * r - 0.418688 * g - 0.081312 * b) * FULL / 255)
    return y, cb, cr


class Monochromatic:
    """`func_proc` + 4ワーカーを1つにまとめた参照実装。"""

    def __init__(self, colour="ffffff", strength=1000, keep_luma=True):
        self.key = rgb_to_ycbcr(colour)
        self.s = msvc_div(strength << 12, MAGIC_1000, 6)   # 0x1006abbe-0x1006abd2
        self.keep_luma = keep_luma
        self.colour, self.strength = colour, strength

    def blend(self, c: int, key: int) -> int:
        """ワーカー本体の4命令。`movsx` / `sub` / `imul` / `sar 12` / `sub`。"""
        return c - sar((c - key) * self.s, 12)

    def pixel(self, px):
        """px は (y, cb, cr, a) か (y, cb, cr)。返りは同じ形。"""
        y, cb, cr = px[0], px[1], px[2]
        ky, kcb, kcr = self.key
        if not self.keep_luma:
            y = self.blend(y, ky)
        cb = self.blend(cb, kcb)
        cr = self.blend(cr, kcr)
        return (y, cb, cr) + tuple(px[3:])

    def apply(self, img):
        return [[self.pixel(px) for px in row] for row in img]


def sample_image(w, h):
    """左右で輝度、上下で彩度が変わる 8バイト画素の板。アルファは市松。"""
    out = []
    for y in range(h):
        row = []
        for x in range(w):
            luma = FULL * x // max(w - 1, 1)
            sat = 2048 * y // max(h - 1, 1) - 1024
            row.append((luma, sat, -sat, FULL if (x // 4 + y // 4) % 2 == 0 else 1024))
        out.append(row)
    return out


RAMP = " .:-=+*#%@"


def render(img, ch=0):
    lo, hi = (0, FULL) if ch == 0 else (-2048, 2048)
    rows = []
    for row in img:
        rows.append("".join(
            RAMP[min(max((px[ch] - lo) * (len(RAMP) - 1) // (hi - lo), 0), len(RAMP) - 1)]
            for px in row))
    return rows


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="simulate_monochromatic_reference")
    parser.add_argument("--colour", default="ffffff", help="光色 RRGGBB(既定 ffffff)")
    parser.add_argument("--strength", type=int, default=1000, help="強さ の生値 0..1000")
    parser.add_argument("--no-keep-luma", action="store_true",
                        help="輝度を保持する をオフにする(既定はオン)")
    parser.add_argument("--size", type=int, default=32)
    args = parser.parse_args(argv or [])

    m = Monochromatic(args.colour, args.strength, not args.no_keep_luma)
    src = sample_image(args.size, args.size)
    out = m.apply(src)

    ky, kcb, kcr = m.key
    print(f"光色 #{args.colour} -> Y={ky} Cb={kcb} Cr={kcr}")
    print(f"強さ {args.strength / 10:.1f}% -> s = {m.s} / 4096 = {m.s / 4096:.4f}")
    print(f"輝度を保持する = {'ON(既定)' if m.keep_luma else 'OFF'}\n")

    for ch, name in ((0, "輝度 Y"), (1, "色差 Cb")):
        a, b = render(src, ch), render(out, ch)
        print(f"  {name}: {'入力':<{args.size}}   出力")
        for i in range(len(a)):
            print(f"          {a[i]}   {b[i]}")
        print()

    print("  代表画素(入力 -> 出力):")
    print(f"  {'画素':<24}{'Y':>18}{'Cb':>18}{'Cr':>18}{'A':>16}")
    for label, px in (("暗い青緑 (0,-800,800)", (0, -800, 800, FULL)),
                      ("中間灰   (2048,0,0)", (2048, 0, 0, FULL)),
                      ("白       (4096,0,0)", (4096, 0, 0, FULL)),
                      ("超白     (6000,0,0)", (6000, 0, 0, 1024)),
                      ("透明     (2048,0,0)", (2048, 0, 0, 0))):
        o = m.pixel(px)
        cells = "".join(f"{f'{px[i]} -> {o[i]}':>18}" for i in range(4))
        print(f"  {label:<24}{cells}")
    print("  → アルファは読まれも書かれもしないので、完全に透明な画素も")
    print("    (見えないまま)塗り替えられる。輝度 4096 超えもクランプされない。")

    if m.s == FULL:
        rep = all(o[1] == kcb and o[2] == kcr for row in out for o in row)
        print(f"\n  強さ 100.0% なので Cb/Cr は全画素が光色そのもの: {rep}")
    else:
        print(f"\n  丸めは常に ceil ―― 実数の lerp より最大1だけ大きい側に出る。")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
