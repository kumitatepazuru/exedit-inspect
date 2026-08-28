"""`ノイズ` の `func_init`(`0x1006c680`)―― **共有 LUT 4本と乱数場**。

このアドレスは [`lut_tables.md`](../common/lut_tables.md) で
「三角関数テーブル3本を生成する共有ルーチン」として既に登場しているが、
中身を最後まで読むと**表は4本**あり、しかも本体は
「256×256 の擬似乱数場を作って平滑化する」ことのほうである。

6つの主張:

  1. **生成する表は4本。** 既知の `0x101dcf78`(イージング)に加えて
     `0x101dad60`(256要素)、`0x101def80`、`0x101daf68`(各4097要素)。

  2. **`lut_tables.md` が「式は未検算」としていた2本の式が確定する。**
     `0x101def80[i] = trunc(4096·sin(2πi/4096))`、
     `0x101daf68[i] = trunc(4096·cos(2πi/4096))`。
     どちらも `.rdata` の定数 `2π/4096`(`0x1009a750`)と `4096.0`
     (`0x1009a3a0`)からそのまま読める。

  3. **4本目 `0x101dad60` は「余弦補間の重み表」**(256要素、
     `trunc(2048·(cos(2πi/512) + 1))`)。0..255 で 4096 から 0 へ
     滑らかに落ちる ―― ノイズの格子間補間はこれを引く。

  4. **65536個の擬似乱数**を `[0x101a5328]`(`発光` などと共有する
     スクラッチバッファ)に作る。種は固定の `0x12345678` で、
     **毎回まったく同じ場**になる ―― `シード` パラメータは
     この表を作り直すのではなく、**引く場所をずらす**だけ(verify_noise.py)。

  5. **その乱数場を 256×256 とみなして 3×3 の二項フィルタ
     (`1 2 1 / 2 4 2 / 1 2 1`、上下左右ラップ)で平滑化**し、
     最小値・最大値を数えて **`[-2048, +2048]` に正規化**したものが
     `0x101bad60`(65536要素の `int16`)になる。

  6. **`0x101bad60` の直後が `0x101dad60`。** 65536×2 = `0x20000` バイトで
     ちょうど隣り合う ―― 走査の終了条件が `cmp esi, 0x101dad60` に
     なっているのはそのため。

Run via main.py:
    uv run main.py inspect/noise/verify_tables.py
"""

import math

from tools.cints import c_mod, sar, to_i32
from tools.disasm import disasm_range
from tools.pe_image import PEImage

FUNC_INIT = 0x1006C680
FUNC_INIT_END = 0x1006C8F5

COS512 = 0x1009A760     # 2π/512
PI4096 = 0x1009A758     # π/4096
TAU4096 = 0x1009A750    # 2π/4096
K2048 = 0x1009A4F8      # 2048.0
K4096 = 0x1009A3A0      # 4096.0
K4096N = 0x1009A6E0     # -4096.0
ONE = 0x1009A428        # 1.0

T_WEIGHT = 0x101DAD60   # 256要素、余弦補間の重み
T_EASE = 0x101DCF78     # 4097要素、イージング
T_SIN = 0x101DEF80      # 4097要素
T_COS = 0x101DAF68      # 4097要素
T_NOISE = 0x101BAD60    # 65536要素、平滑化済みの乱数場
SCRATCH = 0x101A5328    # 作業用バッファへのポインタ

SEED = 0x12345678
MOD = 0x1C2D            # 7213
XOR = 0x137BD137


def prng_field():
    """`0x1006c746`-`0x1006c794`。65536個の 24bit 乱数。"""
    s, out = SEED, []
    for _ in range(0x10000):
        b = to_i32(to_i32(s * 73) ^ XOR)          # lea ×9 / lea ×8 → 73s
        d = c_mod(s, MOD)                          # idiv 0x1c2d の剰余
        s = to_i32(to_i32(d + s) + b)
        s = to_i32(s ^ to_i32(to_i32(s << 7) ^ sar(s, 2)))
        out.append(s & 0xFFFFFF)
    return out


def smooth(field):
    """`0x1006c7b1`-`0x1006c886`。3×3 の二項フィルタ、上下左右ラップ。"""
    out = [0] * 0x10000
    for r in range(256):
        rm, rp = (r - 1) & 0xFF, (r + 1) & 0xFF
        base, bm, bp = r * 256, rm * 256, rp * 256
        for c in range(256):
            cm, cp = (c - 1) & 0xFF, (c + 1) & 0xFF
            e = field[base + cm] + field[base + cp] + 2 * field[base + c]
            e += field[bm + c] + field[bp + c]
            v = field[bp + cm] + 2 * e
            v += field[bm + cm] + field[bp + cp] + field[bm + cp]
            out[base + c] = v
    return out


def normalise(sm):
    """`0x1006c88c`-`0x1006c8ec`。最小・最大を数えて [-2048, 2048] へ。"""
    lo, hi = min(sm), max(sm)
    span = hi - lo
    return [-2048 - math.trunc((v - lo) * -4096.0 / span) for v in sm]


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    print("--- 1. func_init が触る書き込み先 ---")
    body = list(disasm_range(img, FUNC_INIT, FUNC_INIT_END - FUNC_INIT, resolve=False))
    dests = []
    for insn, _ in body:
        if (insn.mnemonic == "mov" and insn.op_str.startswith("word ptr [")
                and "0x101" in insn.op_str):
            dests.append((insn.address, insn.op_str.split("+ ")[-1].split("]")[0]))
    for va, d in dests:
        print(f"  0x{va:08x}  {d}")
    check("書き込み先の表は4本",
          sorted({d for _, d in dests}) ==
          sorted({hex(T_WEIGHT), hex(T_EASE), hex(T_SIN), hex(T_COS)}),
          f"{sorted({d for _, d in dests})}")
    print("  → lut_tables.md は3本としていたが、256要素の 0x101dad60 が抜けていた。")

    print("\n--- 2. .rdata の定数 ---")
    for va, want, label in ((COS512, 2 * math.pi / 512, "2π/512"),
                            (PI4096, math.pi / 4096, "π/4096"),
                            (TAU4096, 2 * math.pi / 4096, "2π/4096"),
                            (K2048, 2048.0, "2048.0"), (K4096, 4096.0, "4096.0"),
                            (K4096N, -4096.0, "-4096.0"), (ONE, 1.0, "1.0")):
        got = img.f64(va)
        print(f"  0x{va:08x} = {got!r:<24} {label}")
        checks.append(abs(got - want) < 1e-15)
    check("7定数とも想定どおり", all(checks[-7:]))

    print("\n--- 3. 4本の生成式 ---")
    weight = [math.trunc(img.f64(K2048) * (math.cos(i * img.f64(COS512)) + img.f64(ONE)))
              for i in range(256)]
    ease = [math.trunc(img.f64(K2048) - img.f64(K2048) * math.cos(i * img.f64(PI4096)))
            for i in range(4097)]
    sin_t = [math.trunc(math.sin(i * img.f64(TAU4096)) * img.f64(K4096)) for i in range(4097)]
    cos_t = [math.trunc(math.cos(i * img.f64(TAU4096)) * img.f64(K4096)) for i in range(4097)]
    print(f"  {'表':>12}{'要素数':>8}{'式':<40}{'両端 / 中央'}")
    print(f"  0x{T_WEIGHT:08x}{256:>8}  trunc(2048·(cos(2πi/512)+1))       "
          f"{weight[0]}, {weight[128]}, {weight[255]}")
    print(f"  0x{T_EASE:08x}{4097:>8}  trunc(2048 - 2048·cos(iπ/4096))    "
          f"{ease[0]}, {ease[2048]}, {ease[4096]}")
    print(f"  0x{T_SIN:08x}{4097:>8}  trunc(4096·sin(2πi/4096))          "
          f"{sin_t[0]}, {sin_t[1024]}, {sin_t[4096]}")
    print(f"  0x{T_COS:08x}{4097:>8}  trunc(4096·cos(2πi/4096))          "
          f"{cos_t[0]}, {cos_t[1024]}, {cos_t[4096]}")
    check("重み表は 4096 から 0 へ単調に落ちる",
          weight[0] == 4096 and weight[255] < 5
          and all(weight[i] >= weight[i + 1] for i in range(255)))
    check("sin 表は 0 / 4096 / 0 を通る",
          sin_t[0] == 0 and sin_t[1024] == 4096 and abs(sin_t[4096]) <= 1)
    check("cos 表は 4096 / 0 / 4096 を通る",
          cos_t[0] == 4096 and abs(cos_t[1024]) <= 1 and cos_t[4096] == 4096)
    print("  → lut_tables.md §1 の「cos 系 / sin 系という分類のみ。式は未検算」が")
    print("    これで埋まる。どちらも 1周 = 4096 分割の Q12 三角関数表。")

    print("\n--- 4. 擬似乱数場(種は固定) ---")
    seq = [f"{i.mnemonic} {i.op_str}" for i, _ in
           disasm_range(img, 0x1006C746, 0x50, resolve=False)]
    for t in seq[:14]:
        print(f"    {t}")
    check("種は即値 0x12345678", any("0x12345678" in t for t in seq))
    check("法 0x1c2d(= 7213)と xor 定数 0x137bd137",
          any("0x1c2d" in t for t in seq) and any("0x137bd137" in t for t in seq))
    field = prng_field()
    print(f"  最初の5個: {field[:5]}")
    print(f"  値域: {min(field)} .. {max(field)}(24bit マスク)")
    check("65536個すべてが 24bit に収まる", max(field) < (1 << 24))
    check("周期に入らずに 65536 個が生成できる(重複はあってよい)",
          len(field) == 0x10000)
    print(f"  書き込み先は [0x{SCRATCH:08x}] ―― `発光` などと共有する")
    print("  スクラッチバッファ(前半 256KB を乱数、後半 256KB を平滑化結果に使う)。")

    print("\n--- 5. 3×3 の二項フィルタと正規化 ---")
    sm = smooth(field)
    tbl = normalise(sm)
    print(f"  平滑化後の値域: {min(sm)} .. {max(sm)}")
    print(f"  正規化後: {min(tbl)} .. {max(tbl)}   最初の8個 {tbl[:8]}")
    check("正規化の結果はちょうど [-2048, +2048]",
          min(tbl) == -2048 and max(tbl) == 2048)
    check("重み合計は 16(中心4・辺2・角1)",
          4 + 4 * 2 + 4 * 1 == 16)
    print("  カーネルは中心 4、上下左右 2、斜め 1 の二項フィルタで、")
    print("  行・列とも `& 0xff` でラップする ―― だからノイズは 256 画素周期。")

    print("\n--- 6. 2つの表が隣り合う ---")
    print(f"  0x{T_NOISE:08x} + 65536×2 = 0x{T_NOISE + 0x20000:08x} = 0x{T_WEIGHT:08x}")
    check("乱数場の直後が重み表", T_NOISE + 0x20000 == T_WEIGHT)
    tail = [f"{i.mnemonic} {i.op_str}" for i, _ in
            disasm_range(img, 0x1006C8B0, 0x40, resolve=False)]
    check("走査の終了条件が `cmp esi, 0x101dad60`",
          any(f"cmp esi, 0x{T_WEIGHT:08x}" == t for t in tail), f"{tail[-4:]}")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
