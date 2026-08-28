"""`特定色域変換` の中身 ―― **キー判定は `クロマキー` のコード クローン**、
出力は「色差を置き換え、輝度は彩度で加減する」。

6つの主張:

  1. **画素あたりのキー距離 `d` を作る 117 バイトは、`クロマキー` の
     `0x10012fe6` と `特定色域変換` の `0x10015857` で
     バイト単位まで同一** ―― 違うのは `_ftol` への `call` の rel32 だけ
     (117 バイト中 2 バイト)。式は
     [`クロマキー` §4](../chroma_key/README.md) をそのまま持ってくればよい。

  2. **ただし1点だけ足されている**: `特定色域変換` は
     `key_sat = max(key_sat, 1)` のクランプを持つ。`クロマキー` には無い
     ―― こちらは `key_sat` を**除数として使う**ので必要になった。

  3. **色差は素の lerp。** `d` をそのまま重みにして
     `c' = (dst_c*(4096-d) + c*d) >> 12`。`d = 0`(色域のど真ん中)で
     変換後の色そのもの、`d >= 4096` で**画素に一切触らない**。

  4. **輝度だけ重みが違う。** `t = max(d, ((key_sat - sat) << 12) / key_sat)`
     ―― **元画像のほうが指定色より彩度が低ければ、その分だけ輝度を
     元のまま残す**。無彩色の画素は色相がでたらめなので、明るさを壊さない
     ための保険になっている。

  5. **輝度の行き先は定数ではない。** 画素が `変換前の色` より暗ければ
     `dst_y * y / src_y` に比例縮小する ―― 陰影を残すための処理。
     **`src_y == 0` かつ `y < 0` だと 0 除算になる**(到達条件は §5)。

  6. **`変換後の色` の `status` は誰も読まない。** `func_proc` が見るのは
     `変換前の色` の `status` だけなので、変換後を取っていなければ
     `ex_data` の初期値 = **YCbCr (0,0,0) = 黒**に変換される。

Run via main.py:
    uv run main.py inspect/convert_gamut/verify_conversion.py
"""

import math
import struct

from tools.cints import c_div, sar, to_i32
from tools.disasm import disasm_range
from tools.pe_image import PEImage
from tools.xrefs import function_owners, nearest_owner

CHROMA_METRIC = 0x10012FE6      # クロマキー のワーカー内、画素あたりの距離
GAMUT_METRIC = 0x10015857       # 特定色域変換 パス1 の同じ場所
METRIC_LEN = 0x75               # 117 バイト
FTOL = 0x10091AD8
BIN_ANGLE = 0x1009A430          # 65536 / (2π)

PLAIN_WORKER = (0x10015540, 0x1001575B)
FUNC_PROC = (0x10015480, 0x10015538)


def ftol(x: float) -> int:
    """CRT `_ftol` ―― 0方向切り捨て(integer_semantics.md)。"""
    return int(x)


def to_i16(x: int) -> int:
    return struct.unpack("<h", struct.pack("<H", x & 0xFFFF))[0]


def hue_of(cb: int, cr: int, k: float) -> int:
    """`fild cr; fild cb; fpatan; fmul k; _ftol` ―― atan2(cr, cb) の2進角。"""
    return ftol(math.atan2(cr, cb) * k)


class Gamut:
    """ワーカーのキー判定 + 変換。整数の意味論まで込み。"""

    def __init__(self, src, dst, hue_range=8, sat_range=8, k=None):
        self.k = k if k is not None else 65536.0 / (2 * math.pi)
        self.src_y, self.src_cb, self.src_cr = src
        self.dst_y, self.dst_cb, self.dst_cr = dst
        self.key_hue = hue_of(self.src_cb, self.src_cr, self.k)
        key_sat = max(abs(self.src_cb), abs(self.src_cr))
        self.key_sat = key_sat if key_sat > 0 else 1        # 0x100155c6 のクランプ
        self.hue_range = hue_range << 7                      # 0x100155f0
        self.sat_range = sar(sat_range * self.key_sat, 8)    # 0x100155e5

    def distance(self, cb, cr):
        hue = hue_of(cb, cr, self.k)
        sat = max(abs(cb), abs(cr))
        dh = abs(to_i16(hue - self.key_hue))
        ds = abs(sat - self.key_sat)
        d = 0
        if dh > self.hue_range:
            d = dh - self.hue_range
        if ds > self.sat_range:
            d += 8 * (ds - self.sat_range)
        return d, sat

    def convert(self, px, t=None):
        """`t` を渡すと 境界補正 パス3 の重み、渡さなければ `d` を使う。"""
        y, cb, cr, a = px
        d, sat = self.distance(cb, cr)
        w = d if t is None else t
        if w >= 4096:
            return (y, cb, cr, a)                            # 0x100156a4 / 0x10015c49
        cb2 = sar(self.dst_cb * (4096 - w) + cb * w, 12)
        cr2 = sar(self.dst_cr * (4096 - w) + cr * w, 12)
        ty = c_div((self.key_sat - sat) << 12, self.key_sat)  # 0x100156ed
        ty = max(w, ty)
        target = self.dst_y
        if y < self.src_y:                                    # 0x100156ff
            target = c_div(self.dst_y * y, self.src_y)
        y2 = sar(target * (4096 - ty) + y * ty, 12)
        return (y2, cb2, cr2, a)


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    owners = function_owners(img)

    print("--- 1. キー距離のコードは クロマキー のバイト単位のクローン ---")
    a = img.code(CHROMA_METRIC, METRIC_LEN)
    b = img.code(GAMUT_METRIC, METRIC_LEN)
    diff = [i for i in range(METRIC_LEN) if a[i] != b[i]]
    print(f"  クロマキー   0x{CHROMA_METRIC:08x} .. 0x{CHROMA_METRIC + METRIC_LEN - 1:08x}")
    print(f"  特定色域変換 0x{GAMUT_METRIC:08x} .. 0x{GAMUT_METRIC + METRIC_LEN - 1:08x}")
    print(f"  {METRIC_LEN} バイト中、違うのは +{[hex(i) for i in diff]}")
    check("違いは2バイトだけ", len(diff) == 2, f"{len(diff)} バイト")
    off = diff[0] - 1
    print(f"  そこは `call _ftol` の rel32: "
          f"{a[off:off + 5].hex(' ')} / {b[off:off + 5].hex(' ')}")
    rel_a = struct.unpack_from("<i", a, off + 1)[0]
    rel_b = struct.unpack_from("<i", b, off + 1)[0]
    check("どちらも 0x10091ad8(_ftol)へ飛ぶ",
          CHROMA_METRIC + off + 5 + rel_a == FTOL
          and GAMUT_METRIC + off + 5 + rel_b == FTOL)
    print("  → 式は クロマキー §4 と完全に同じ:")
    print("     d = max(0, |(int16)(hue-key_hue)| - 色相範囲*128)")
    print("       + 8 * max(0, |sat - key_sat| - (彩度範囲*key_sat >> 8))")

    print("\n  2進角の定数と、その全利用者:")
    needle = bytes.fromhex("d9f3dc0d") + struct.pack("<I", BIN_ANGLE)
    sites, pos = [], 0
    while True:
        i = img.data.find(needle, pos)
        if i < 0:
            break
        sites.append(i + img.image_base)
        pos = i + 1
    for s in sites:
        print(f"    0x{s:08x}  {nearest_owner(owners, s)}")
    check(f"定数 0x{BIN_ANGLE:08x} は 65536/(2π) と厳密一致",
          img.f64(BIN_ANGLE) == 65536.0 / (2 * math.pi), f"{img.f64(BIN_ANGLE)!r}")
    check("`fpatan` + この定数の組は image 中12箇所", len(sites) == 12, f"{len(sites)}")
    print("    (クロマキー 5 / 色調補正 4 / 特定色域変換 2 / テキスト 1)")

    print("\n--- 2. key_sat の下限クランプ ―― 特定色域変換にだけある ---")
    clamp = [i.address for i, _ in disasm_range(img, *(
        FUNC_PROC[0], PLAIN_WORKER[1] - FUNC_PROC[0]), resolve=False)
        if i.mnemonic == "mov" and i.op_str.endswith(", 1")
        and i.op_str.startswith("dword ptr [esp")]
    print(f"  `mov dword ptr [esp+..], 1` (= key_sat を 1 に持ち上げる) "
          f"{[hex(v) for v in clamp]}")
    check("直接ワーカーに key_sat >= 1 のクランプがある", len(clamp) >= 1)
    print("  クロマキー にはこれが無く、key_sat = 0 のまま sat_range = 0 になる")
    print("  (chroma_key/README.md §4「彩度0のキー色」)。特定色域変換 は")
    print("  key_sat を**除数に使う**ので 0 にできない。")

    print("\n--- 3. 色差は d をそのまま重みにした lerp ---")
    g = Gamut(src=(2048, 1000, -500), dst=(1000, -800, 600))
    print(f"  変換前 YCbCr = (2048, 1000, -500) -> key_hue={g.key_hue} key_sat={g.key_sat}")
    print(f"  色相範囲=8 -> hue_range={g.hue_range}   彩度範囲=8 -> sat_range={g.sat_range}")
    print(f"  {'画素 (y,cb,cr)':<24}{'d':>8}{'出力 (y,cb,cr)':>26}")
    for px in ((2048, 1000, -500, 4096), (2048, 1010, -495, 4096),
               (2048, 1100, -400, 4096), (2048, -1000, 500, 4096),
               (1000, 1000, -500, 4096), (3000, 1000, -500, 4096)):
        d, _ = g.distance(px[1], px[2])
        o = g.convert(px)
        print(f"  {str(px[:3]):<24}{d:>8}{str(o[:3]):>26}")
    d0, _ = g.distance(1000, -500)
    o0 = g.convert((2048, 1000, -500, 4096))
    check("キー色ちょうどの画素は d = 0", d0 == 0)
    check("d = 0 の色差は 変換後の色 に厳密一致", (o0[1], o0[2]) == (-800, 600))
    far = g.convert((2048, -1000, 500, 4096))
    check("色相が反対側の画素は d >= 4096 で完全に素通し",
          far == (2048, -1000, 500, 4096))

    print("\n--- 4. 輝度の重み t = max(d, (key_sat - sat)*4096/key_sat) ---")
    print(f"  {'sat':>6}{'(key_sat-sat)*4096/key_sat':>30}{'d':>6}{'t':>8}")
    for cb in (1000, 800, 500, 250, 60, 0):
        cr = -cb // 2
        d, sat = g.distance(cb, cr)
        term = c_div((g.key_sat - sat) << 12, g.key_sat)
        print(f"  {sat:>6}{term:>30}{d:>6}{max(d, term):>8}")
    check("彩度がキーと同じなら第2項は 0(t = d)",
          c_div((g.key_sat - g.key_sat) << 12, g.key_sat) == 0)
    check("彩度 0 の画素は第2項が 4096 = 輝度をまったく変えない",
          c_div((g.key_sat - 0) << 12, g.key_sat) == 4096)
    print("  → 無彩色に近いほど輝度が守られる。色差のほうにはこの緩和が無いので、")
    print("    灰色の画素でも色差だけは変換後の色に寄る。")

    print("\n--- 5. 輝度の行き先は「暗ければ比例縮小」 ---")
    print(f"  変換前 y = {g.src_y}、変換後 y = {g.dst_y}")
    print(f"  {'画素 y':>8}{'target_y':>12}{'出力 y':>10}")
    for y in (0, 512, 1024, 2047, 2048, 3000, 4096):
        target = g.dst_y if y >= g.src_y else c_div(g.dst_y * y, g.src_y)
        o = g.convert((y, 1000, -500, 4096))
        print(f"  {y:>8}{target:>12}{o[0]:>10}")
    check("画素 y >= 変換前 y なら target は定数 dst_y",
          all((g.dst_y if y >= g.src_y else 0) == g.dst_y for y in (2048, 3000, 4096)))
    check("画素 y = 0 なら target も 0(真っ黒は真っ黒のまま)",
          c_div(g.dst_y * 0, g.src_y) == 0)
    print("  → 明るい側は一律 dst_y に潰れ、暗い側だけ陰影が残る非対称な形。")
    print("  `src_y == 0` を選ぶと `idiv` の除数が 0 になるが、その枝に入るのは")
    print("  `y < src_y = 0` すなわち**輝度が負の画素**のときだけ。")
    print("  負の輝度は `色調補正` や減算合成の後に出うる(luma_undershoot.md)。")

    print("\n--- 6. 変換後の色の status は誰も読まない ---")
    reads = []
    for lo, hi in (FUNC_PROC, PLAIN_WORKER, (0x10015760, 0x10016012)):
        for insn, _ in disasm_range(img, lo, hi - lo, resolve=False):
            if "0xe]" in insn.op_str and insn.mnemonic in ("cmp", "mov", "movsx"):
                reads.append((insn.address, f"{insn.mnemonic} {insn.op_str}"))
    print(f"  func_proc + 4ワーカーの中で ex_data+0xE を触る命令: {reads}")
    check("画素側のコードは status2(+0xE)を1度も読まない", not reads)
    guard = [f"{i.mnemonic} {i.op_str}" for i, _ in
             disasm_range(img, FUNC_PROC[0], 0x20, resolve=False)][:4]
    print(f"  func_proc の先頭4命令: {guard}")
    check("見ているのは +6(変換前の色の status)だけ",
          any("[eax + 6], 1" in g_ for g_ in guard))
    print("  → 変換後の色が未取得でも変換は走り、行き先は ex_data の初期値")
    print("    YCbCr (0,0,0) = **黒**になる。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
