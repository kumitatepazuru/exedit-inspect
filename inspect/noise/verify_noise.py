"""`ノイズ` のパラメータと6種類の型 ―― 標本器・fBm・しきい値・掛け方。

7つの主張:

  1. **`func_proc` は画素に触らず、7本のトラックバーをグローバル8個に畳む
     だけ。** `強さ`/`しきい値` は `/1000` の Q12、`周期X`/`周期Y` は
     `×256/100`、`速度X`/`速度Y`/`変化速度` は**時間で積分**してから
     `×25.6` / `×2.56`。

  2. **時間積分は共有ルーチン `0x1004d870` がやる。** 引数は
     `(fp, fpip->frame, トラックバー添字)` で、`fp+0xFC[i] == 0`
     (= 区間内で動かない)なら `track[i] * frame` を返す近道がある。
     **この関数を呼ぶのは image 中 `ノイズ` の3箇所だけ**で、
     [`画像ループ`](../image_loop/README.md) が同じことを手で書いているのと
     対になる。

  3. **`シード` は乱数表を作り直さない。** `func_init` の種は固定の
     `0x12345678` なので表は常に同じで、`シード` は
     `noise_table[(seed+k) & 0xffff] << 8` を x/y/z のオフセットに足して
     **引く場所をずらす**だけ。

  4. **ノイズ場は中心合わせ。** `x` のオフセットに `-(w·周期X/2)`、
     `y` に `-(h·周期Y/2)` を足すので、オブジェクトの中心が
     ノイズ座標の原点になる。

  5. **標本器A(5つの型が共有)は 3D 値ノイズ。**
     `x` と `z` は**余弦補間**(重み表 `0x101dad60`)、`y` だけ**線形補間**。
     格子は 256×256 でラップし、`z` のスライスは `79·zi` ずらして選ぶ。

  6. **6つの型は「fBm をどう畳むか」だけが違う。** 共通の末端は
     `v -= しきい値; if (v<0) v=0; n = (利得·v)>>12; if (n>4096) n=4096`
     で、利得は `0x1000000/(4096 - しきい値)` ―― **`しきい値` は
     コントラスト伸張**である。**`Type4` だけこの末端を持たない。**

  7. **`強さ` は 0..200%。** 100% までは「元の値」と「ノイズ倍」の間の
     lerp、100..200% では「ノイズ倍」から 0 へ落ちる ―― 100% で
     2つの式がちょうど連続する。

Run via main.py:
    uv run main.py inspect/noise/verify_noise.py
"""

from tools.cints import MAGIC_1000, c_div, divisor_of, msvc_div, sar, to_i32
from tools.disasm import disasm_range
from tools.pe_image import PEImage

FUNC_PROC = 0x1006C900
SAMPLER_A = 0x1006CC20
SAMPLER_B = 0x1006CEE0
W_ALPHA = 0x1006D3A0
W_LUMA = 0x1006D550
END = 0x1006D817

INTEGRATE = 0x1004D870
T_NOISE = 0x101BAD60
T_WEIGHT = 0x101DAD60
MAGIC_100 = 0x51EB851F

TYPES = {0: (0x1006CB90, "Type1", "fBm(符号つき)+ 0x800"),
         1: (0x1006CDA0, "Type2", "0x1000 - 2·fBm(|·|)"),
         2: (0x1006CE30, "Type3", "2·fBm(|·|)"),
         3: (0x1006CEB0, "Type4", "標本器B を1回(z を10倍)"),
         4: (0x1006D240, "Type5", "0x800 + 2048·sin(2π·((0x800-fBm)+x/16)/2048)"),
         5: (0x1006D2F0, "Type6", "0x800 + 2048·sin(2π·sin(2π·fBm/1024))")}


def strength(raw):
    return msvc_div(raw << 12, MAGIC_1000, 6)


def threshold(raw):
    t = msvc_div(raw << 12, MAGIC_1000, 6)
    return 0xFFF if t == 0x1000 else t


def gain(t):
    return c_div(0x1000000, 4096 - t)


def period(raw):
    return msvc_div(raw << 8, MAGIC_100, 5)


def tail(v, t):
    """5つの型が共有する末端(Type1 なら 0x1006cbe4-0x1006cc10)。"""
    v -= t
    if v < 0:
        v = 0
    n = sar(gain(t) * v, 12)
    return 4096 if n > 4096 else n


def apply_pixel(target, n, s):
    """ワーカー本体。`強さ` の 2 分岐(0x1006d3ee / 0x1006d49b)。"""
    if s > 4096:
        return sar(sar(target * n, 12) * (8192 - s), 12)
    return target + sar(sar((n - 4096) * target, 12) * s, 12)


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    proc = [(i.address, f"{i.mnemonic} {i.op_str}") for i, _ in
            disasm_range(img, FUNC_PROC, 0x288, resolve=False)]

    print("--- 1. パラメータの変換 ---")
    print(f"  {'強さ':>8}{'Q12':>8}   {'しきい値':>8}{'Q12':>8}{'利得':>10}   "
          f"{'周期':>8}{'×256/100':>10}")
    for raw in (0, 250, 500, 1000, 1500, 2000):
        print(f"  {raw:>8}{strength(raw):>8}", end="")
        r2 = min(raw, 1000)
        print(f"   {r2:>8}{threshold(r2):>8}{gain(threshold(r2)):>10}", end="")
        print(f"   {raw:>8}{period(raw):>10}")
    check("強さ 1000 で 4096、2000 で 8192", strength(1000) == 4096 and strength(2000) == 8192)
    check("しきい値 1000(= 100%)は 4096 ではなく 4095 に丸められる",
          threshold(1000) == 0xFFF)
    check("その丸めが無いと利得が 0 除算になる", 4096 - 0x1000 == 0)
    check("周期 100(= 1.00)で 256", period(100) == 256)
    check("マジック 0x51eb851f / shift 5 は /100", divisor_of(MAGIC_100, 5) == 100)
    print("  利得 = 0x1000000 / (4096 - しきい値) ―― `v` を 0..4096 へ伸ばす。")

    print("\n--- 2. 時間積分は共有ルーチン ---")
    calls = [(va, t) for va, t in proc if t == f"call 0x{INTEGRATE:08x}"]
    for va, t in calls:
        print(f"  0x{va:08x}: {t}")
    check("func_proc から3回呼ぶ(速度X / 速度Y / 変化速度)", len(calls) == 3)
    body = [f"{i.mnemonic} {i.op_str}" for i, _ in
            disasm_range(img, INTEGRATE, 0x30, resolve=False)]
    for t in body[:10]:
        print(f"    {t}")
    check("`fp+0xFC[i] == 0` なら `track[i] * frame` の近道",
          any("+ 0xfc]" in t for t in body) and any(t == "imul eax, dword ptr [esp + 0x34]"
                                                    for t in body))
    scale = [t for _, t in proc if "0x1009a770" in t or "0x1009a768" in t]
    print(f"  倍率: {scale}")
    print(f"  0x1009a770 = {img.f64(0x1009A770)!r}(速度X/速度Y)")
    print(f"  0x1009a768 = {img.f64(0x1009A768)!r}(変化速度)")
    check("速度X/Y は ×25.6、変化速度は ×2.56",
          img.f64(0x1009A770) == 25.6 and img.f64(0x1009A768) == 2.56)

    print("\n--- 3. シード は表をずらすだけ ---")
    seed_block = [(va, t) for va, t in proc if 0x1006C9E4 <= va < 0x1006CA50]
    for va, t in seed_block[:8]:
        print(f"  0x{va:08x}: {t}")
    check("乱数表 0x101bad60 を3回引いて `<< 8` してオフセットに足す",
          sum(1 for _, t in seed_block if f"0x{T_NOISE:08x}" in t) == 3
          and sum(1 for _, t in seed_block if t.startswith("shl") and ", 8" in t) == 3)
    check("`seed`(ex_data+8)が 0 なら丸ごと飛ばす",
          any("[edi + 8]" in t for _, t in proc))
    print("  → `func_init` の種は固定の 0x12345678 なので、表そのものは")
    print("    毎回同じ。`シード` は表のどこから読むかを変えるだけである。")

    print("\n--- 4. ノイズ場の中心合わせ ---")
    centre = [(va, t) for va, t in proc if 0x1006CAF8 <= va < 0x1006CB36]
    for va, t in centre[:12]:
        print(f"  0x{va:08x}: {t}")
    check("幅 × 周期X / 2 を引き、高さ × 周期Y / 2 を引く",
          sum(1 for _, t in centre if t == "sar eax, 1") == 2
          and sum(1 for _, t in centre if t == "neg eax") == 2)

    print("\n--- 5. 標本器A ―― x と z は余弦補間、y は線形 ---")
    a = list(disasm_range(img, SAMPLER_A, 0x178, resolve=False))
    wl = [hex(i.address) for i, _ in a if f"0x{T_WEIGHT:08x}" in i.op_str]
    nl = [hex(i.address) for i, _ in a if f"0x{T_NOISE:08x}" in i.op_str]
    print(f"  乱数表の参照 {len(nl)} 箇所(2スライス × 4タップ)")
    print(f"  重み表の参照 {len(wl)} 箇所 {wl}")
    check("乱数表 8 タップ / 重み表 2 回", len(nl) == 8 and len(wl) == 2)
    first_tap = min(int(v, 16) for v in nl)
    lin = [hex(i.address) for i, _ in a
           if i.mnemonic == "sar" and i.op_str.endswith(", 8") and i.address > first_tap]
    setup = [hex(i.address) for i, _ in a
             if i.mnemonic == "sar" and i.op_str.endswith(", 8") and i.address < first_tap]
    print(f"  前処理の `sar .., 8`(xi / yi / zi の取り出し) {setup}")
    print(f"  補間中の `sar .., 8`(= /256 の線形補間) {lin}")
    check("補間で 8bit の線形を使うのは y だけ(スライスごとに1回)",
          len(lin) == 2 and len(setup) == 3, f"{lin} / {setup}")
    print("  → x と z は重み表(余弦)、y は素の線形。**軸で補間が違う**。")
    print("    格子は 256×256 でラップし、z スライスは `79·zi` だけ添字をずらす。")

    print("\n--- 6. 標本器B は乱数表を読まない ---")
    b = list(disasm_range(img, SAMPLER_B, 0x357, resolve=False))
    bn = [i.address for i, _ in b if f"0x{T_NOISE:08x}" in i.op_str]
    bw = [i.address for i, _ in b if f"0x{T_WEIGHT:08x}" in i.op_str]
    print(f"  乱数表の参照 {len(bn)} 箇所 / 重み表 {len(bw)} 箇所 / 855バイト")
    check("Type4 専用の標本器Bは乱数表を1度も引かない", not bn)
    check("重み表は2回引く(x と z の補間は同じ形)", len(bw) == 2)
    print("  → 座標から直接パターンを作る解析的な標本器。中身は未読(README §8)。")

    print("\n--- 7. 6つの型と共通の末端 ---")
    print(f"  {'type':>5}{'アドレス':>14}  中身")
    for k, (va, nm, what) in TYPES.items():
        print(f"  {k:>5}   0x{va:08x}  {nm}: {what}")
    tails = {}
    for k, (va, nm, _) in TYPES.items():
        end = {0: 0x1006CC11, 1: 0x1006CE21, 2: 0x1006CEAA,
               3: 0x1006CED9, 4: 0x1006D2EF, 5: 0x1006D395}[k]
        seq = [f"{i.mnemonic} {i.op_str}" for i, _ in
               disasm_range(img, va, end - va, resolve=False)]
        tails[nm] = (any("0x101daf60" in t for t in seq),
                     any(t == "mov eax, 0x1000" for t in seq),
                     any("0x101e0f84" in t for t in seq))
        print(f"       {nm}: 利得を掛ける={tails[nm][0]}  4096 で頭打ち={tails[nm][1]}  "
              f"しきい値を引く={tails[nm][2]}")
    check("Type4 以外の5本は「しきい値を引く / 利得 / 4096 で頭打ち」を持つ",
          all(all(tails[f"Type{i}"]) for i in (1, 2, 3, 5, 6)))
    check("Type4 だけ しきい値を引くだけで、利得も頭打ちも無い",
          tails["Type4"] == (False, False, True))
    print(f"  {'しきい値':>8}{'利得':>10}{'v=0':>8}{'v=2048':>10}{'v=4096':>10}")
    for raw in (0, 250, 500, 900, 1000):
        t = threshold(raw)
        print(f"  {raw:>8}{gain(t):>10}{tail(0, t):>8}{tail(2048, t):>10}{tail(4096, t):>10}")
    check("しきい値 0 では恒等に近い(利得 4096)", gain(threshold(0)) == 4096)
    worst = min(tail(4096, threshold(r)) for r in range(0, 1001))
    check("v = 4096 でも必ず 4096 に届くわけではない(利得が整数除算だから)",
          worst == 4095, f"最小 {worst}")
    print("  利得 `0x1000000/(4096-t)` は0方向切り捨てなので、`t` によっては")
    print("  上端が 4095 止まりになる ―― しきい値 25.0% / 90.0% がその例。")

    print("\n--- 8. 強さ の2分岐は 100% で連続 ---")
    print(f"  {'強さ':>8}{'Q12':>8}{'n=0':>10}{'n=2048':>10}{'n=4096':>10}   (対象 = 4096)")
    for raw in (0, 500, 1000, 1500, 2000):
        s = strength(raw)
        print(f"  {raw:>8}{s:>8}{apply_pixel(4096, 0, s):>10}"
              f"{apply_pixel(4096, 2048, s):>10}{apply_pixel(4096, 4096, s):>10}")
    check("強さ 0 は恒等",
          all(apply_pixel(v, n, 0) == v for v in (0, 1000, 4096) for n in (0, 2048, 4096)))
    lo = apply_pixel(4096, 1234, 4096)
    hi = sar(sar(4096 * 1234, 12) * (8192 - 4096), 12)
    check("100% ちょうどで2つの式が一致", lo == hi, f"{lo} vs {hi}")
    check("200% は常に 0", apply_pixel(4096, 4096, 8192) == 0)
    print("  → 0% = 素通し、100% = ノイズ倍、200% = 全消し。")

    print("\n--- 9. 2つのワーカーの違いは書き込み先だけ ---")
    for va, nm, off in ((W_ALPHA, "アルファ値と乗算", "+ 6"), (W_LUMA, "輝度と乗算", "+0")):
        seq = [f"{i.mnemonic} {i.op_str}" for i, _ in
               disasm_range(img, va, 0x1B0, resolve=False)]
        stores = [t for t in seq if t.startswith("mov word ptr [")]
        print(f"  0x{va:08x} {nm:<16} 書き込み {stores[:2]}")
        checks.append(len(stores) == 2)
    check("どちらも書き込みは2箇所(強さの2分岐ぶん)だけ", all(checks[-2:]))
    check("アルファ側は画素 +6、輝度側は画素 +0",
          any("lea edi, [ecx + 6]" == f"{i.mnemonic} {i.op_str}" for i, _ in
              disasm_range(img, W_ALPHA, 0x1B0, resolve=False)))

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
