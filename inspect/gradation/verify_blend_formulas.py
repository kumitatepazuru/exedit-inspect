"""合成関数2枚のテーブル(`0x1009fbb0` と `グラデーション` が引く
`0x1009fc30`)、13モード×2枚=26関数すべての式を検算する。

`check[0]` コンボ(通常/加算/減算/乗算/スクリーン/オーバーレイ/比較(明)/
比較(暗)/輝度/色差/陰影/明暗/差分)がそのままテーブル添字になることは
`verify_registration.py` が確定させた。ここでは26関数それぞれの中身を
Python で再実装し、`tools.emulate` で実バイト列を Unicorn 上で直接実行した
結果と突き合わせる。

`tools.decompile`(angr)はこのうち幾つか(`減算` の `0x100081e0` など)で
ポインタと値のエイリアシングを取り違える ―― 引数ポインタを保持していた
レジスタが `*ptr` の値へ再代入された後も、angr は同じ変数を `ptr[1]` の
ように添字アクセスし続けてしまい、出力の擬似Cが構文的に壊れる。手で
逆アセンブルを追うことはできるが、26関数分だと誤読のリスクが積み上がる。
そこで実バイト列を直接実行して「正」とし、Python 再実装をそれに合わせて
検算する方式を取った(`tools/emulate.py`)。

4つの発見:

  1. **各テーブルの13関数はそれぞれ1つの末尾を共有する。** どちらの
     テーブルも、各関数がやるのは「(dst, src) から1つの色を計算する」
     ことだけで、モードごとに違うのは「色の計算」(`blend_*`)だけ。
     末尾(色の使い方)はテーブルごとに違う ―― 発見3参照。

  2. **RGB空間を経由する8モードのうち4つ(乗算/陰影/明暗/差分)は、
     `0x1009fbb0`(以下 表A)では YCbCr⇔RGB変換に shift=12 を使う。**
     `色ずれ` やスクリーン/オーバーレイ/比較(明)/比較(暗)が使う shift=14
     (`R = (Y*16384+Cr*22970)>>14`)と2ビット違う。forward(src)・
     forward(dst)・backward の3箇所すべてに同じ2ビットのずれが乗るため、
     素朴な式(shift=14で書いたときの式)の**64倍**(2^6)の値になる。
     表Aの `乗算` の白×白(Y=4096, 不透明)が `Y=32764`(≈800%相当)という
     16bit格納の上限近くまで振り切れることで気づける ―― 「1.0を保存する」
     はずの乗算が保存しない。

  3. **`0x1009fc30`(以下 表B、`グラデーション` が引くほう)は
     この4モードも含めて全13関数が shift=14 で統一されている。**
     表Aの「2ビットのずれ」バグが無く、`乗算` の白×白はちゃんと白のまま
     ―― [`未確定事項`](README.md)にあった「2枚の表の違い」の答えがこれで、
     ブレンド関数としては別実装(同じモードでも表Aと表Bで値が異なる)。
     さらに表Bは **`通常合成`(Porter-Duff のアルファ合成)ではなく、
     dst のアルファに一切触れない単純な線形補間**
     (`out_c = c_d + (a_s*(c_blend-c_d)>>12)`、`out_a = a_d` 固定)。
     「既に確定した形(オブジェクトのアルファ)の上に色だけを塗る」という
     `グラデーション` の用途に合わせた作りだと分かる。

  4. **輝度/色差は両方の表にあり、互いに鏡像でRGB変換を一切しない。**
     輝度はYだけを合成し Cb/Cr は dst のまま、色差は Cb/Cr だけを合成し
     Y は dst のまま。[`blend_modes.md`](../common/blend_modes.md) の
     「輝度/色差はRGB空間を経由しない」という予想を裏付ける。

Run via main.py:
    uv run main.py inspect/gradation/verify_blend_formulas.py
"""

from tools.cints import c_div
from tools.emulate import call_cdecl
from tools.pe_image import PEImage

BLEND_A = 0x1009FBB0   # table[0x44] などが使う内部用。Porter-Duff のアルファ合成
BLEND_B = 0x1009FC30   # グラデーション が使うほう。dst アルファ不変の単純補間
NAMES = ["通常", "加算", "減算", "乗算", "スクリーン", "オーバーレイ",
         "比較(明)", "比較(暗)", "輝度", "色差", "陰影", "明暗", "差分"]


def i16(x: int) -> int:
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


def to_rgb(y: int, cb: int, cr: int, shift: int):
    """YCbCr(BT.601) -> RGB。係数は `色ずれ` と同一([rgb_ycbcr.md])。"""
    r = (y * 16384 + cr * 22970) >> shift
    g = (y * 16384 - cb * 5636 - cr * 11698) >> shift
    b = (y * 16384 + cb * 29032) >> shift
    return max(r, 0), max(g, 0), max(b, 0)


def from_rgb(r: int, g: int, b: int, shift: int):
    y = (r * 4898 + g * 9617 + b * 1867) >> shift
    cb = (b * 8192 - r * 2768 - g * 5423) >> shift
    cr = (r * 8192 - g * 6864 - b * 1327) >> shift
    return y, cb, cr


# -- モードごとの「色の計算」。表A・表Bで共通(違うのは RGB モードの shift だけ) --

def blend_normal(dst, src_ycc):
    return src_ycc


def blend_add(dst, src_ycc):
    yd, cbd, crd, _ = dst
    ys, cbs, crs = src_ycc
    y, cb, cr = yd + ys, cbd + cbs, crd + crs
    if y > 0x2000:
        if y < 0x3000:
            fade = 0x3000 - y
            cb, cr = (cb * fade) >> 12, (cr * fade) >> 12
        else:
            cb = cr = 0
        y = 0x2000
    return y, cb, cr


def blend_sub(dst, src_ycc):
    yd, cbd, crd, _ = dst
    ys, cbs, crs = src_ycc
    y, cb, cr = yd - ys, cbd - cbs, crd - crs
    if y < 0:
        if y > -0x400:
            fade = y + 0x400
            cb, cr = (cb * fade) >> 10, (cr * fade) >> 10
        else:
            cb = cr = 0
        y = 0
    return y, cb, cr


def op_multiply(d, s):
    return min((s * d) >> 12, 0x2000)


def op_screen(d, s):
    return d + s - ((d * s) >> 12)


def op_overlay(d, s):
    if d < 0x800:
        return (s * d) >> 11
    return (d + s) * 2 - 0x1000 - ((s * d) >> 11)


def op_lighten(d, s):
    return max(d, s)


def op_darken(d, s):
    return min(d, s)


def op_linear_burn(d, s):
    return max(d + s - 0x1000, 0)


def op_linear_light(d, s):
    return max(0, min(d + 2 * s - 0x1000, 0x2000))


def op_difference(d, s):
    return abs(d - s)


def blend_rgb(shift: int, op):
    """RGB空間で per-channel の `op(dst, src)` を適用してから YCbCr へ戻す。"""

    def blend(dst, src_ycc):
        yd, cbd, crd, _ = dst
        ys, cbs, crs = src_ycc
        rd, gd, bd = to_rgb(yd, cbd, crd, shift)
        rs, gs, bs = to_rgb(ys, cbs, crs, shift)
        return from_rgb(op(rd, rs), op(gd, gs), op(bd, bs), shift)

    return blend


def blend_funcs(rgb_shift: int):
    """モード添字 -> `blend_*`(輝度/色差は None ―― simulate 側で特別扱い)。
    `rgb_shift` だけが表A/表Bで違う(表Aは4モードだけ12、表Bは全部14)。"""
    return [
        blend_normal,
        blend_add,
        blend_sub,
        blend_rgb(rgb_shift[0], op_multiply),
        blend_rgb(14, op_screen),
        blend_rgb(14, op_overlay),
        blend_rgb(14, op_lighten),
        blend_rgb(14, op_darken),
        None,  # 輝度
        None,  # 色差
        blend_rgb(rgb_shift[1], op_linear_burn),
        blend_rgb(rgb_shift[2], op_linear_light),
        blend_rgb(rgb_shift[3], op_difference),
    ]


FUNCS_A = blend_funcs(rgb_shift=(12, 12, 12, 12))   # 乗算/陰影/明暗/差分だけ shift=12
FUNCS_B = blend_funcs(rgb_shift=(14, 14, 14, 14))   # 表Bは全部 shift=14


# -- 表Aの末尾: 通常合成(Porter-Duff、dst のアルファも動く) --

def compose_over(dst, blend_ycc, a_s: int):
    yd, cbd, crd, ad = dst
    yb, cbb, crb = blend_ycc
    if a_s >= 0x1000:
        return (i16(yb), i16(cbb), i16(crb), 0x1000)
    if ad >= 0x1000:
        return (
            i16(yd + ((a_s * (yb - yd)) >> 12)),
            i16(cbd + ((a_s * (cbb - cbd)) >> 12)),
            i16(crd + ((a_s * (crb - crd)) >> 12)),
            0x1000,
        )
    if ad <= 0:
        return (i16(yb), i16(cbb), i16(crb), a_s)
    v20 = 0x1000 - a_s
    out_a = (0x1000800 - v20 * (0x1000 - ad)) >> 12
    wd = c_div(ad * v20, out_a)
    ws = c_div(a_s * 0x1000, out_a)
    return (
        i16((wd * yd + ws * yb) >> 12),
        i16((wd * cbd + ws * cbb) >> 12),
        i16((wd * crd + ws * crb) >> 12),
        out_a,
    )


def simulate_single_plane_a(dst, args, dst_plane: int, src_plane: int):
    """表Aの輝度(8)/色差(9)専用 ―― 1面だけを通常合成し、残りは dst のまま
    **一切書き換えない**。3面共通の `compose_over` を通すと、書かれない
    はずの面まで `wd+ws` の丸め誤差(重みの和が 0x1000 に厳密には一致しない)
    を拾ってしまうので、ここだけ切り離して実装する。重みは `wd`/`ws` を
    先に割り算で確定させてから面の値に掛ける2段の形(共通末尾と同じ)。
    """
    y, cb, cr, ad = dst
    plane = [y, cb, cr]
    v = plane[dst_plane]
    s = args[src_plane]
    a_s = args[3]
    if a_s >= 0x1000:
        plane[dst_plane] = s
        ad = 0x1000
    elif ad >= 0x1000:
        plane[dst_plane] = v + ((a_s * (s - v)) >> 12)
        ad = 0x1000
    elif ad <= 0:
        plane[dst_plane] = s
        ad = a_s
    else:
        v20 = 0x1000 - a_s
        out_a = (0x1000800 - v20 * (0x1000 - ad)) >> 12
        wd = c_div(ad * v20, out_a)
        ws = c_div(a_s * 0x1000, out_a)
        plane[dst_plane] = (wd * v + ws * s) >> 12
        ad = out_a
    return (i16(plane[0]), i16(plane[1]), i16(plane[2]), ad)


def simulate_a(mode_idx: int, dst, args):
    if mode_idx == 8:    # 輝度: Y だけを通常合成、Cb/Cr は dst のまま不変
        return simulate_single_plane_a(dst, args, dst_plane=0, src_plane=0)
    if mode_idx == 9:    # 色差: Cb/Cr だけを通常合成、Y は dst のまま不変
        cb = simulate_single_plane_a(dst, args, dst_plane=1, src_plane=1)
        cr = simulate_single_plane_a((dst[0], cb[1], dst[2], dst[3]), args, dst_plane=2, src_plane=2)
        return (dst[0], cb[1], cr[2], cr[3])
    ys, cbs, crs, a_s = args
    blend_ycc = FUNCS_A[mode_idx](dst, (ys, cbs, crs))
    return compose_over(dst, blend_ycc, a_s)


# -- 表Bの末尾: dst のアルファに一切触れない単純な線形補間 --

def compose_paint(dst, blend_ycc, a_s: int, planes=(0, 1, 2)):
    y, cb, cr, ad = dst
    out = [y, cb, cr]
    blend = list(blend_ycc)
    for p in planes:
        out[p] = i16(out[p] + ((a_s * (blend[p] - out[p])) >> 12))
    return (out[0], out[1], out[2], ad)


def simulate_b(mode_idx: int, dst, args):
    ys, cbs, crs, a_s = args
    if mode_idx == 8:    # 輝度: Y だけ塗る
        return compose_paint(dst, (ys, 0, 0), a_s, planes=(0,))
    if mode_idx == 9:    # 色差: Cb/Cr だけ塗る
        return compose_paint(dst, (0, cbs, crs), a_s, planes=(1, 2))
    blend_ycc = FUNCS_B[mode_idx](dst, (ys, cbs, crs))
    return compose_paint(dst, blend_ycc, a_s)


# (dst: y,cb,cr,a) と (src: y,cb,cr,a) の組。白黒・中間調・彩色・半透明・
# 完全透明のそれぞれを1回以上踏む。
TEST_PIXELS = [
    ((0, 0, 0, 0x1000), (0x1000, 0, 0, 0x1000)),
    ((0x1000, 0, 0, 0x1000), (0, 0, 0, 0x1000)),
    ((0x1000, 0, 0, 0x1000), (0x1000, 0, 0, 0x1000)),
    ((0x400, 0, 0, 0x1000), (0x400, 0, 0, 0x1000)),
    ((0xC00, 0, 0, 0x1000), (0x800, 0, 0, 0x1000)),
    ((0x800, 0x258, -0x190, 0x1000), (0xC00, -0x12C, 0x1F4, 0x1000)),
    ((0x800, 0x258, -0x190, 0xBB8), (0xC00, -0x12C, 0x1F4, 0x800)),
    ((0x800, 0x258, -0x190, 0), (0xC00, -0x12C, 0x1F4, 0x800)),
    ((0x800, 0x258, -0x190, 0x1000), (0xC00, -0x12C, 0x1F4, 0)),
]


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    img = PEImage(dll_path)
    checks = []

    for table_va, simulate, label in ((BLEND_A, simulate_a, "表A 0x1009fbb0(内部用/Porter-Duff)"),
                                       (BLEND_B, simulate_b, "表B 0x1009fc30(グラデーション用/単純補間)")):
        print(f"\n=== {label} ===")
        for mode_idx, name in enumerate(NAMES):
            addr = img.u32(table_va + 4 * mode_idx)
            print(f"\n--- [{mode_idx:2d}] {name}  (0x{addr:08x}) ---")
            ok_count = 0
            for dst, args in TEST_PIXELS:
                real = call_cdecl(img, addr, list(args), pixel_in=dst)["pixel"]
                mine = simulate(mode_idx, dst, args)
                ok = real == mine
                ok_count += ok
                checks.append(ok)
                mark = "ok" if ok else "FAIL"
                print(f"  [{mark}] dst={dst} src={args} -> real={real} mine={mine}")
            print(f"  {ok_count}/{len(TEST_PIXELS)} 一致")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
