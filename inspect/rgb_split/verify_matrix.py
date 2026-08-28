"""`色ずれ` の色空間往復 ―― **exedit の中に YCbCr→RGB があった**。

[`rgb_ycbcr.md` §3](../common/rgb_ycbcr.md) は「最終的な YCbCr→RGB 変換は
`aviutl.exe` 側にあるので、逆変換も BT.601 だというのは順変換からの推定に
とどまる」としていた。`色ずれ` はチャンネルごとに別の場所から拾うために
**自前で RGB へ展開してから戻す**ので、その両方向が exedit.auf の中に
即値として書かれている。

5つの主張:

  1. **パス1 は YCbCr → RGB。** 3本の式が `lea`/`shl`/`sub` に畳まれていて
     即値が見えないので、命令列を追って係数を復元すると
     `(22970, 5636, 11698, 29032) / 16384` になる ―― BT.601 の
     `1.402 / 0.344136 / 0.714136 / 1.772` と 0.06% 以内で一致する。

  2. **パス2 は RGB → YCbCr を「列ごと」に持つ。** チャンネルを別々の
     位置から拾うので行列を分解する必要があり、R/G/B それぞれの
     3成分ぶんの係数が別々に畳まれている。**素の BT.601 × 16384** で、
     最大 5(= 0.03%)しかずれない。

  2b. **`.rdata` の Q14 表(`0x100a989c` ほか)との差は丸め誤差ではない。**
     [`verify_ycbcr_matrix.py`](../luminous/verify_ycbcr_matrix.py) が
     「BT.601 と 0.3% 以内」としていた表は、**BT.601 × 16384 × 256/255** に
     9成分すべてが**四捨五入で厳密に一致する**。つまりあの表は
     `RGB(0..255) × 16` を `YC(0..4096)` に写すぶんの `256/255` を
     畳み込んであり、`色ずれ` の側は両辺とも 0..4096 なのでその係数が要らない。

  3. **その2つは互いの逆行列になっている。** 実数で掛け合わせると
     単位行列との差が最大 0.0005。

  4. **往復には量子化誤差がある。** Q14 で2回丸めるので、`強さ = 0`
     (= ずらさない)でも画素は完全には保存されない。総当たりで最大誤差を出す。

  5. **同じ YCbCr→RGB を、ブレンド関数テーブルも使っている。**
     `imul r32, r32, 0x7168`(= `1.772 × 16384`)を全画像から拾うと 34 箇所
     あり、2箇所が `色ずれ`(オブジェクト版とフレーム版のパス1)、残り 32 箇所は
     `0x1009fbb0` の **`[0x03]`〜`[0x07]` と `[0x0a]`〜`[0x0c]` の
     ブレンド関数の中**である([`blend_modes.md`](../common/blend_modes.md) が
     「未読」としていた28エントリのうちの8個)。**RGB 空間で計算する合成モードが
     ある**ということで、そのために exedit が持つ YCbCr→RGB は `色ずれ` のものと
     係数まで同一である。逆に `0x74b`(RGB→YCbCr 側)は `色ずれ` の外に
     1箇所も無い。

Run via main.py:
    uv run main.py inspect/rgb_split/verify_matrix.py
"""

import struct

from tools.cints import sar
from tools.pe_image import PEImage
from tools.xrefs import function_owners, nearest_owner

Q = 16384

# パス1(0x10017409-0x10017472 / フレーム版 0x10017bba-)で lea/shl/sub に
# 畳まれている係数。命令列からの復元は disasm_params.py の注釈を参照。
YCC_TO_RGB = {
    "R": (Q, 0, 22970),      # y*16384 + 22970*cr           0x10017415-0x10017430
    "G": (Q, -5636, -11698),  # y*16384 - 5636*cb - 11698*cr 0x10017437-0x10017468
    "B": (Q, 29032, 0),      # y*16384 + 29032*cb           0x10017459-0x1001746b
}

# パス2 の3ブロック。各チャンネルが (Y, Cb, Cr) に足す量の係数。
RGB_TO_YCC = {
    "R": (4898, -2768, 8192),    # 0x100175fd-0x1001764e
    "G": (9617, -5423, -6864),   # 0x1001771c-0x1001777a
    "B": (1867, 8192, -1327),    # 0x10017847-0x10017889
}

BT601_FWD = {                     # RGB -> YCbCr、単位 RGB あたり
    "R": (0.299, -0.168736, 0.5),
    "G": (0.587, -0.331264, -0.418688),
    "B": (0.114, 0.5, -0.081312),
}
BT601_INV = {                     # YCbCr -> RGB
    "R": (1.0, 0.0, 1.402),
    "G": (1.0, -0.344136, -0.714136),
    "B": (1.0, 1.772, 0.0),
}

ROW_B, ROW_G, ROW_R = 0x100A989C, 0x100A98A4, 0x100A98AC   # luminous/verify_ycbcr_matrix.py
BLEND_TABLE = 0x1009FBB0                                   # common/blend_modes.md


def ycc_to_rgb(y, cb, cr):
    """パス1。`sar 14` は floor。"""
    return tuple(sar(a * y + b * cb + c * cr, 14) for a, b, c in YCC_TO_RGB.values())


def rgb_to_ycc(r, g, b, w=4096):
    """パス2。各チャンネルの列を `w`(= alpha × 強さ)で重み付けして足す。"""
    out = [0, 0, 0]
    for val, col in zip((r, g, b), RGB_TO_YCC.values()):
        for i, k in enumerate(col):
            out[i] += sar(sar(k * val, 14) * w, 12)
    return tuple(out)


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    owners = function_owners(img)

    print("--- 1. パス1 の係数 = BT.601 の逆行列 ---")
    print(f"  {'':<4}{'Y':>8}{'Cb':>10}{'Cr':>10}   {'/16384':>26}   {'BT.601':>26}")
    for ch, row in YCC_TO_RGB.items():
        dec = tuple(round(v / Q, 6) for v in row)
        exp = BT601_INV[ch]
        diff = max(abs(a - b) for a, b in zip(dec, exp))
        print(f"  {ch:<4}{row[0]:>8}{row[1]:>10}{row[2]:>10}   {str(dec):>26}   {str(exp):>26}")
        checks.append(diff < 0.001)
    check("3行とも BT.601 の逆行列と 0.001 以内", all(checks[-3:]))

    print("\n--- 2. パス2 の係数 = 素の BT.601 × 16384 ---")
    print(f"  {'':<4}{'コード内(畳まれた即値)':<26}{'BT.601 × 16384':<30}{'差'}")
    for ch in ("R", "G", "B"):
        code = RGB_TO_YCC[ch]
        exact = tuple(round(v * Q, 1) for v in BT601_FWD[ch])
        d = max(abs(a - b) for a, b in zip(code, exact))
        print(f"  {ch:<4}{str(code):<26}{str(exact):<30}{d:.1f}")
        checks.append(d <= 5.5)
    check("9成分とも BT.601 × 16384 から 5.5 以内(= 0.034%)", all(checks[-3:]))
    print("  短い `lea`/`shl` の連鎖で書ける値へ寄せた結果の差である。")

    print("\n--- 2b. .rdata の Q14 表との差は 256/255 ---")
    rows = {}
    for label, va in (("B", ROW_B), ("G", ROW_G), ("R", ROW_R)):
        rows[label] = struct.unpack_from("<3h", img.code(va, 6))
    print(f"  {'':<4}{'.rdata の表':<24}{'round(BT.601×16384×256/255)':<32}{'一致'}")
    for ch in ("R", "G", "B"):
        table = rows[ch]
        want = tuple(int(round(v * Q * 256 / 255)) for v in BT601_FWD[ch])
        print(f"  {ch:<4}{str(table):<24}{str(want):<32}{table == want}")
        checks.append(table == want)
    check("9成分すべてが四捨五入で厳密一致", all(checks[-3:]))
    print("  → 表のほうは `RGB(0..255) × 16` → `YC(0..4096)` の 256/255 を")
    print("    畳み込んである。`色ずれ` は両辺とも 0..4096 なのでその係数が要らない。")
    print("  luminous/verify_ycbcr_matrix.py が「0.3% 以内」としていた残差の正体。")

    print("\n--- 3. 2つは互いの逆行列 ---")
    fwd = [[RGB_TO_YCC[ch][i] / Q for ch in ("R", "G", "B")] for i in range(3)]
    inv = [[YCC_TO_RGB[ch][i] / Q for i in range(3)] for ch in ("R", "G", "B")]
    worst = 0.0
    for i in range(3):
        row = []
        for j in range(3):
            v = sum(inv[i][k] * fwd[k][j] for k in range(3))
            worst = max(worst, abs(v - (1.0 if i == j else 0.0)))
            row.append(round(v, 5))
        print(f"  {row}")
    check("積は単位行列に 0.001 以内", worst < 0.001, f"最大差 {worst:.6f}")

    print("\n--- 4. 往復の量子化誤差 ---")
    print("  `強さ = 0`(ずらさない)でも RGB を経由するので画素は保存されない。")
    print(f"  {'入力 (y,cb,cr)':<24}{'RGB':<22}{'戻り値':<24}{'誤差'}")
    worst_rt = 0
    samples = [(0, 0, 0), (4096, 0, 0), (2048, 0, 0), (2048, 2047, -2048),
               (1224, -691, 2048), (3629, -1044, 585), (100, 7, -13)]
    for y, cb, cr in samples:
        rgb = ycc_to_rgb(y, cb, cr)
        back = rgb_to_ycc(*rgb)
        err = max(abs(a - b) for a, b in zip((y, cb, cr), back))
        worst_rt = max(worst_rt, err)
        print(f"  {str((y, cb, cr)):<24}{str(rgb):<22}{str(back):<24}{err}")
    for y in range(0, 4097, 97):
        for cb in range(-2048, 2049, 257):
            for cr in range(-2048, 2049, 257):
                rgb = ycc_to_rgb(y, cb, cr)
                back = rgb_to_ycc(*rgb)
                worst_rt = max(worst_rt, max(abs(a - b) for a, b in zip((y, cb, cr), back)))
    check("往復誤差は小さいがゼロではない", 0 < worst_rt <= 8, f"最大 {worst_rt}")
    print("  → `色ずれ` は `ずれ幅 = 0` を早期 return で逃がしているので、")
    print("    この誤差が見えるのは「ずらしはするが 強さ が小さい」ときだけ。")

    print("\n--- 5. 同じ YCbCr→RGB をブレンド関数も使っている ---")
    print("  `imul r32, r32, imm32`(オペコード 0x69、mod = 11)に絞って走査する。")
    blend = [img.u32(BLEND_TABLE + 4 * i) for i in range(32)]
    order = sorted(set(blend))

    def blend_slot(va):
        """VA がどのブレンド関数の中に落ちるか(表に無ければ None)。"""
        cand = [a for a in order if a <= va]
        if not cand:
            return None
        entry = cand[-1]
        nxt = next((a for a in order if a > entry), entry + 0x400)
        if not (entry <= va < nxt):
            return None
        return [i for i, a in enumerate(blend) if a == entry]

    found = {}
    for imm, what in ((0x7168, "29032 = 1.772 × 16384(Cb→B)"),
                      (0x074B, "1867 = 0.114 × 16384(B→Y)")):
        pat = struct.pack("<I", imm)
        pos, sites = 0, []
        while True:
            i = img.data.find(pat, pos)
            if i < 0:
                break
            if i >= 2 and img.data[i - 2] == 0x69 and (img.data[i - 1] >> 6) == 3:
                sites.append(i - 2 + img.image_base)
            pos = i + 1
        mine = [v for v in sites if 0x100170A0 <= v < 0x10018121]
        others = [v for v in sites if v not in mine]
        slots = sorted({s for v in others for s in (blend_slot(v) or [])})
        print(f"  0x{imm:04x}  {what}: 全 {len(sites)} 箇所")
        print(f"      色ずれ の中: {[hex(v) for v in mine]}")
        print(f"      それ以外 {len(others)} 箇所 -> ブレンド関数テーブルの添字 "
              f"{[hex(s) for s in slots]}")
        found[imm] = (mine, others, slots)

    check("0x7168(YCbCr→RGB)は 色ずれ に2箇所 ―― オブジェクト版とフレーム版のパス1",
          len(found[0x7168][0]) == 2)
    check("0x74b(RGB→YCbCr)は 色ずれ に4箇所 ―― 2登録 × (B ブロック + 3成分まとめブロック)",
          len(found[0x074B][0]) == 4)
    check("0x74b は 色ずれ の外に1つも無い", not found[0x074B][1])
    check("0x7168 の残り32箇所はすべて 0x1009fbb0 のブレンド関数の中",
          len(found[0x7168][1]) == 32
          and all(blend_slot(v) for v in found[0x7168][1]))
    check("そのブレンド関数の添字は [0x03]-[0x07] と [0x0a]-[0x0c]",
          found[0x7168][2] == [3, 4, 5, 6, 7, 0xA, 0xB, 0xC],
          f"{[hex(s) for s in found[0x7168][2]]}")
    print("  → blend_modes.md が「32エントリ中28個は未読」としていたうち、")
    print("    [0x03]-[0x07] と [0x0a]-[0x0c] の8つは **RGB 空間へ変換してから")
    print("    合成する**。使っている逆行列は 色ずれ のものと係数まで同じ。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
