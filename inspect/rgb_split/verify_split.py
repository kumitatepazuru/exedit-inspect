"""`色ずれ` のずらし方 ―― ベクトル、A/B の正規化、キャンバス拡張、`強さ`。

6つの主張:

  1. **`角度` → ずれベクトルは `_ftol(±0.5)` の四捨五入。** 他の `角度`
     エフェクトが `_ftol`(0方向切り捨て)で Q16 を作るのに対し、
     `色ずれ` は `fcom 0.0` で符号を見てから `±0.5` を足し引きする
     ―― **0から遠い側への四捨五入**。得られるのは Q16 ではなく
     **画素単位の整数**である([`angle_vector.md` §2](../common/angle_vector.md))。

  2. **`sin` 側が x、`cos` 側が y。** ワーカーが行に足すのが `cos` 由来、
     列に足すのが `sin` 由来で、キャンバスも `|sin| 側で横`・`|cos| 側で縦`に
     広がる。`凸エッジ` / `斜めクリッピング` / `方向ブラー` に続く**4例目**。

  3. **3チャンネルの割り当ては `type % 3` で決まる。** 動かないチャンネルが
     1つあり、残り2つが `+v` と `-v` に分かれる ―― `赤緑` なら B が
     動かず R が `+v`、G が `-v`。グローバルは6個で、**R だけ
     `(dx, dy)` の順、G と B は `(dy, dx)` の順**に置かれている。

  4. **`強さ` は「ずらした3枚」と「ずらさない元画像」のクロスフェード。**
     3チャンネルの重みが `a·強さ/4096`、元画像の重みが `a·(4096-強さ)/4096`
     で、後者は**アルファを3回足す**。だから `強さ = 0` は恒等になる
     (色空間往復の量子化誤差を除く)。

  5. **A 系と B 系の違いは最後の正規化だけ。**
     A は `合計 < 4096 のときだけ合計で割り`、B は**常に `合計/3` で割る**。
     どちらも出力アルファは `合計/3`。結果として **B のほうが
     縁の色が3倍濃く出る**。

  6. **キャンバスは左右に `|dx|`、上下に `|dy|` 広がる。** 最大サイズを
     超える場合は「広い側から1画素ずつ削る」ループで詰め、
     削って非対称になったぶんを `fpip+0xD4`/`+0xD8` に**半画素単位**で戻す。

Run via main.py:
    uv run main.py inspect/rgb_split/verify_split.py
"""

import math

from tools.cints import c_div, divisor_of, msvc_div
from tools.disasm import disasm_range
from tools.pe_image import PEImage

MAGIC_100 = 0x51EB851F   # func_proc 0x10017111。shift 5 で /100
MAGIC_3 = 0x55555556     # 正規化ループ 0x10017a65 / 0x10017af8。shift 0 で /3

FUNC_PROC = 0x100170A0
W_OBJ_SPLIT = 0x100174B0
W_FRAME_SPLIT = 0x10017C60
END = 0x10018072

PI_1800 = 0x1009A410
HALF = 0x1009A3B0
ZERO = 0x1009A3C0

# 3チャンネル分のずれ。値は (dy のグローバル, dx のグローバル)。
CH_GLOBALS = {"B": (0x1011ED90, 0x1011ED94),
              "G": (0x1011ED98, 0x1011ED9C),
              "R": (0x1011EDA4, 0x1011EDA0)}


def offset(width: int, angle_raw: int):
    """`func_proc` 0x100170ae-0x10017109。返りは (dy, dx) = (cos側, sin側)。"""
    th = angle_raw * (math.pi / 1800.0)
    dx = math.sin(th) * width * -1.0
    dy = math.cos(th) * width
    rnd = lambda v: int(v + 0.5) if v > 0 else int(v - 0.5)
    return rnd(dy), rnd(dx)


def channel_offsets(type_raw: int, width: int, angle_raw: int):
    """`type % 3` の3分岐(0x1001712d-0x100171a3)。"""
    dy, dx = offset(width, angle_raw)
    m = type_raw % 3
    if m == 0:      # 赤緑
        return {"B": (0, 0), "G": (-dy, -dx), "R": (dy, dx)}
    if m == 1:      # 赤青
        return {"B": (-dy, -dx), "G": (0, 0), "R": (dy, dx)}
    return {"B": (-dy, -dx), "G": (dy, dx), "R": (0, 0)}   # 緑青


def normalize(y, cb, cr, a, variant_b: bool):
    """行末の正規化ループ(A: 0x10017aba / B: 0x10017a61)。"""
    if variant_b:
        e = msvc_div(a, MAGIC_3, 0)
        if e > 0:
            y, cb, cr = (c_div(v << 12, e) for v in (y, cb, cr))
        return y, cb, cr, e
    if a <= 0:
        return y, cb, cr, a
    if a < 4096:
        y, cb, cr = (c_div(v << 12, a) for v in (y, cb, cr))
    return y, cb, cr, msvc_div(a, MAGIC_3, 0)


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    print("--- 1. 角度 → ずれベクトルは 0方向ではなく四捨五入 ---")
    seq = [(i.address, f"{i.mnemonic} {i.op_str}")
           for i, _ in disasm_range(img, FUNC_PROC, 0x70, resolve=False)]
    for va, txt in seq[:24]:
        print(f"  0x{va:08x}: {txt}")
    check("π/1800 を掛ける(他の角度エフェクトと同じ定数)",
          any(hex(PI_1800) in t for _, t in seq))
    check("±65536 ではなく ±0.5(0x1009a3b0)を足し引きしてから _ftol",
          sum(1 for _, t in seq if hex(HALF) in t) == 4
          and not any("0x1009a3e8" in t or "0x1009a408" in t for _, t in seq))
    check("符号の判定は fcom 0.0(0x1009a3c0)",
          sum(1 for _, t in seq if hex(ZERO) in t) == 2)
    print(f"  0x{PI_1800:08x} = {img.f64(PI_1800)!r}  (π/1800)")
    print(f"  0x{HALF:08x} = {img.f64(HALF)!r}   0x{ZERO:08x} = {img.f64(ZERO)!r}")
    print("  → `x > 0 ? _ftol(x+0.5) : _ftol(x-0.5)` = 0から遠い側への四捨五入。")
    print(f"\n  {'角度':>8}{'sin側 dx':>10}{'cos側 dy':>10}   ずれ幅 = 20")
    for a in (0, 300, 450, 900, 1350, 1800, 2700, -450):
        dy, dx = offset(20, a)
        print(f"  {a / 10:>8.1f}{dx:>10}{dy:>10}")
    check("角度 0 で (dx, dy) = (0, +幅)", offset(20, 0) == (20, 0))
    check("角度 90 で (dx, dy) = (-幅, 0)", offset(20, 900) == (0, -20))
    print("  標本を (x+dx, y+dy) から拾うので、**画面上は逆向きに動く** ――")
    print("  角度 0 で上、90 で右、つまり時計回り(斜めクリッピング と同じ)。")

    print("\n--- 2. sin 側が x、cos 側が y ---")
    body = list(disasm_range(img, W_OBJ_SPLIT, END - W_OBJ_SPLIT, resolve=False))
    rows, cols = [], []
    for insn, _ in body:
        for ch, (gy, gx) in CH_GLOBALS.items():
            if f"[{hex(gy)}]" in insn.op_str:
                rows.append((ch, insn.address))
            if f"[{hex(gx)}]" in insn.op_str:
                cols.append((ch, insn.address))
    print(f"  行(y)に足されるグローバルを読む命令: {[(c, hex(a)) for c, a in rows]}")
    print(f"  列(x)に足されるグローバルを読む命令: {[(c, hex(a)) for c, a in cols]}")
    check("3チャンネルとも「行用」「列用」が、オブジェクト版とフレーム版に1つずつ",
          sorted(c for c, _ in rows) == ["B", "B", "G", "G", "R", "R"]
          and sorted(c for c, _ in cols) == ["B", "B", "G", "G", "R", "R"])
    guard = []
    for ch, a in rows:
        nxt = [f"{i.mnemonic} {i.op_str}" for i, _ in
               disasm_range(img, a, 0x20, resolve=False)][:6]
        guard.append(any(i.startswith(("jl", "jge")) for i in nxt))
    check("行用のグローバルは読んだ直後に「画像の外か」で分岐する(= 行番号)",
          all(guard), f"{guard}")
    print("  (列側は分岐せず、行頭からのオフセットとして足される ――")
    print("   命令ごとの対応は disasm_params.py の worker_split 注釈)")
    grow = [f"{i.mnemonic} {i.op_str}" for i, _ in
            disasm_range(img, 0x100171B6, 0x40, resolve=False)]
    print("  キャンバス拡張(0x100171b6-):")
    for t in grow[:14]:
        print(f"    {t}")
    check("|sin側| が幅(+0xB4)に、|cos側| が高さ(+0xB8)に足される",
          any("0xb4]" in t for t in grow) and any("0xb8]" in t for t in grow))
    print("  → `凸エッジ` / `斜めクリッピング` / `方向ブラー` に続く")
    print("    「sin 側が x」の4例目(angle_vector.md §3)。")

    print("\n--- 3. type % 3 の3分岐 ---")
    names = ["赤緑", "赤青", "緑青"]
    print(f"  {'type':>6}{'名前':>8}{'R (dy,dx)':>14}{'G (dy,dx)':>14}{'B (dy,dx)':>14}")
    for t in range(6):
        o = channel_offsets(t, 20, 300)
        tag = names[t % 3] + ("A" if t < 3 else "B")
        print(f"  {t:>6}{tag:>8}{str(o['R']):>14}{str(o['G']):>14}{str(o['B']):>14}")
    for t, still in ((0, "B"), (1, "G"), (2, "R")):
        o = channel_offsets(t, 20, 300)
        checks.append(o[still] == (0, 0))
    check("名前に出てこないチャンネルが動かない", all(checks[-3:]))
    for t in range(3):
        o = channel_offsets(t, 20, 300)
        moving = [v for k, v in o.items() if v != (0, 0)]
        checks.append(len(moving) == 2 and moving[0] == tuple(-x for x in moving[1]))
    check("動く2つはちょうど逆向き", all(checks[-3:]))

    print("\n--- 4. 強さ は「ずらした3枚」と「元画像」のクロスフェード ---")
    print(f"  {'強さ':>6}{'s = raw*4096/100':>20}{'4096 - s':>12}")
    for raw in (0, 25, 50, 75, 100):
        s = msvc_div(raw << 12, MAGIC_100, 5)
        print(f"  {raw:>6}{s:>20}{4096 - s:>12}")
    check("マジック 0x51eb851f / shift 5 は本当に /100",
          divisor_of(MAGIC_100, 5) == 100, f"{divisor_of(MAGIC_100, 5)}")
    check("マジック 0x55555556 / shift 0 は本当に /3",
          divisor_of(MAGIC_3, 0) == 3, f"{divisor_of(MAGIC_3, 0)}")
    check("強さ = 100 で s = 4096(元画像ブロックが走らない)",
          msvc_div(100 << 12, MAGIC_100, 5) == 4096)
    check("強さ = 0 で s = 0(ずらしたブロックが1つも走らない)",
          msvc_div(0 << 12, MAGIC_100, 5) == 0)
    tail = [f"{i.mnemonic} {i.op_str}" for i, _ in
            disasm_range(img, 0x10017A09, 0x10, resolve=False)]
    print(f"  元画像ブロックのアルファ加算: {tail[:2]}")
    check("元画像ブロックはアルファを3倍して足す(3チャンネル分の代わり)",
          any("ebx + ebx*2" in t for t in tail))
    print("  → 出力アルファは常に「実効被覆率 × 3」。そこが最後の /3 と対応する。")

    print("\n--- 5. A 系と B 系の正規化 ---")
    print("  白(y=4096, cb=cr=0)の不透明オブジェクト、強さ = 100 で:")
    print(f"  {'状況':<28}{'合計 a':>8}{'A の出力':>26}{'B の出力':>26}")
    cases = {
        "3チャンネルとも重なる": (4096, 0, 0, 12288),
        "2チャンネルだけ(黄)": (3629, -1044, 585, 8192),
        "R だけ(赤い縁)": (1224, -691, 2048, 4096),
        "R だけ・半透明 a=2048": (612, -345, 1024, 2048),
    }
    for label, (y, cb, cr, a) in cases.items():
        va_ = normalize(y, cb, cr, a, False)
        vb = normalize(y, cb, cr, a, True)
        print(f"  {label:<28}{a:>8}{str(va_):>26}{str(vb):>26}")
    ya, *_ = normalize(4096, 0, 0, 12288, False)
    yb, *_ = normalize(4096, 0, 0, 12288, True)
    check("重なった内側は A と B で同じ", normalize(4096, 0, 0, 12288, False)
          == normalize(4096, 0, 0, 12288, True))
    ca = normalize(1224, -691, 2048, 4096, False)
    cb_ = normalize(1224, -691, 2048, 4096, True)
    check("縁は B のほうが色が3倍濃い(アルファは同じ)",
          cb_[0] == 3 * ca[0] and cb_[3] == ca[3], f"A={ca} B={cb_}")
    check("B は色差が 2048 を超えて振り切れうる", abs(cb_[2]) > 2048, f"{cb_}")
    check("A は 合計 >= 4096 のとき色をそのまま残す",
          normalize(1224, -691, 2048, 4096, False)[:3] == (1224, -691, 2048))
    check("A は 合計 < 4096 のとき合計で割って明るさを戻す",
          normalize(612, -345, 1024, 2048, False)[:3] == (1224, -690, 2048),
          f"{normalize(612, -345, 1024, 2048, False)}")

    print("\n--- 6. キャンバス拡張と中心の補正 ---")
    print(f"  {'幅':>6}{'角度':>8}{'dx':>6}{'dy':>6}{'新しい幅':>12}{'新しい高さ':>12}   (元 320x240)")
    for width, ang in ((5, 0), (20, 450), (40, 900), (100, 1800)):
        dy, dx = offset(width, ang)
        print(f"  {width:>6}{ang / 10:>8.1f}{dx:>6}{dy:>6}"
              f"{320 + 2 * abs(dx):>12}{240 + 2 * abs(dy):>12}")
    check("拡張量は左右 |dx|、上下 |dy|(対称)",
          offset(40, 900) == (0, -40))
    shift = [f"{i.mnemonic} {i.op_str}" for i, _ in
             disasm_range(img, 0x100172B5, 0x50, resolve=False)]
    print("  クランプ後の中心補正(0x100172b5-):")
    for t in shift[:12]:
        print(f"    {t}")
    check("fpip+0xD4 / +0xD8 に << 11(= 半画素・1/4096単位)で足す",
          any("0xd4]" in t for t in shift) and any("0xd8]" in t for t in shift)
          and any(t == "shl eax, 0xb" for t in shift))
    print("  → 左右対称に広げているうちは 0。最大キャンバスに当たって")
    print("    片側だけ削られたときだけ中心がずれるので、その分を戻す。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
