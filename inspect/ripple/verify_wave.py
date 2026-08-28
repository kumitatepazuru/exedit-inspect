"""波の幾何 ―― 半画素座標、`幅` = 波長の半分、`速度` = 画素/秒、
`高さ` = 最大変位[画素]。

`func_proc` はトラックバー5本を8個のグローバルに畳む。中心だけが整数で、
残り3つは x87 の double である:

    cx = w + 2*中心X + 1                       // 0x10082dc3
    cy = h + 2*中心Y + 1                       // 0x10082dd9
    1/(幅 × 0.4)                               // 0x10082de6〜0x10082df5
    高さ × 12.8                                // 0x10082dfe〜0x10082e07
    速度 × (分母·frame/分子) × 0.2             // 0x10082e64〜0x10082e7c

ワーカーは各画素で

    dx2 = 2x - cx,  dy2 = 2y - cy,  r2 = sqrt(dx2² + dy2²)
    u   = (波面 - r2) / (幅 × 0.4)
    amp = (cos(2π·frac(u)) - 1) × 高さ×12.8 / r2
    標本位置 = (x·256 + trunc(dx2·amp),  y·256 + trunc(dy2·amp))

を計算する。`dx2` は**2倍した座標**なので `r2` は距離の2倍であり、
`dx2 · amp` の中で `2/r2 = 1/距離` に畳まれて**単位半径ベクトル**になる。
だから変位は純粋に放射方向で、大きさは距離に依らない。

この節で確かめるのは4つ:

  1. 半画素座標(`cx` が `+1` されている意味)
  2. 波長 = `幅`(表示値)× 2 画素
  3. 波面の速さ = `速度`(表示値)画素/秒
  4. 放射変位の最大値 = `高さ`(表示値)画素

Run via main.py:
    uv run main.py inspect/ripple/verify_wave.py
"""

import math

from tools.disasm import disasm_range
from tools.pe_image import PEImage

C_04 = 0x1009A580      # 0x10082de9
C_10 = 0x1009A428      # 0x10082def
C_128 = 0x1009A880     # 0x10082e01
C_02 = 0x1009A5B8      # 0x10082e70
TWO_PI = 0x1009A738    # 0x10082fc0
ZERO = 0x1009A3C0      # 0x10082f8c


def globals_for(track, w, h, frame, rate=30, scale=1):
    """`func_proc` が書く8個のうち、波の形を決める5個。"""
    cx_raw, cy_raw, width, height, speed = track
    return {
        "cx": w + 2 * cx_raw + 1,
        "cy": h + 2 * cy_raw + 1,
        "inv_width": 1.0 / (width * 0.4),
        "height_k": height * 12.8,
        "front": speed * (scale * frame) * 0.2 / rate,
    }


def amplitude(dist2: float, g: dict) -> float:
    """`0x10082f7e`〜`0x10082fd8`。`dist2` は距離の2倍(= r2)。"""
    u = (g["front"] - dist2) * g["inv_width"]
    n = math.floor(u)
    return (math.cos(2 * math.pi * (u - n)) - 1) * g["height_k"] / dist2


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    print("--- 1. 定数 ---")
    for va, want, what in ((C_04, 0.4, "幅 に掛ける"), (C_10, 1.0, "逆数を取るための 1.0"),
                           (C_128, 12.8, "高さ に掛ける"),
                           (C_02, 0.2, "速度 に掛ける"),
                           (TWO_PI, 2 * math.pi, "2π"), (ZERO, 0.0, "比較用の 0.0")):
        got = img.f64(va)
        print(f"  0x{va:08x} = {got!r:<20} {what}")
        checks.append(abs(got - want) < 1e-12)
    check("6つの定数が読み通り", all(checks[-6:]))

    print("\n--- 2. 中心は半画素単位 ---")
    seq = [(0x10082dc3, "lea", "ecx, [edi + ecx*2 + 1]"),
           (0x10082dd9, "lea", "ecx, [edi + ecx*2 + 1]"),
           (0x10082f67, "sub", "edi, eax"),
           (0x10082f16, "sub", "ebx, ebp"),
           (0x100832d5, "add", "edi, 2"),
           (0x10083306, "add", "edx, 2")]
    body = {}
    for lo, size in ((0x10082DA0, 0x10C), (0x10082EB0, 0x480)):
        body.update({i.address: i for i, _ in disasm_range(img, lo, size, resolve=False)})
    for va, mnem, ops in seq:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("6命令が読み通り(座標も中心も2倍、列/行の歩幅も 2)", all(checks[-6:]))
    print("  `dx2 = 2x - (w + 2*中心X + 1)` なので `dx2/2 = x - w/2 - 中心X - 0.5`")
    print("  ―― **画素の中央**からの符号付き距離になる。`+1` はそのための半画素。")

    print("\n  中心がちょうど画素に乗るのは寸法が奇数のときだけ:")
    for w in (100, 101):
        zero = [x for x in range(w) if 2 * x - (w + 1) == 0]
        print(f"    w = {w:>4}: dx2 == 0 になる列 {zero}")
        checks.append(bool(zero) == (w % 2 == 1))
    check("w が奇数のときだけ dx2 = 0 の列がある", all(checks[-2:]))
    print("  幅と高さが**両方とも奇数**だと中心で `r2 = 0` になり、")
    print("  `高さ×12.8 / r2` が無限大になる(§6)。")

    print("\n--- 3. 波長は 幅(表示値)の2倍 ---")
    print(f"  {'幅(表示)':>10}{'幅の生値':>10}{'r2 の周期':>12}{'距離の周期[px]':>16}")
    for shown, raw in ((10.0, 100), (30.0, 300), (100.0, 1000)):
        period_r2 = raw * 0.4
        print(f"  {shown:>10.1f}{raw:>10}{period_r2:>12.1f}{period_r2 / 2:>16.1f}")
        checks.append(abs(period_r2 / 2 - 2 * shown) < 1e-9)
    check("距離方向の周期 = 幅(表示値) × 2 画素", all(checks[-3:]))
    print("  `u` が 1 増える = 1つ外の輪。`r2` は距離の2倍なので、")
    print("  実際のリング間隔は `幅 × 0.4 / 2 = 幅 × 0.2` 生値画素 = 表示値×2 画素。")

    print("\n--- 4. 波面の速さは 速度(表示値)画素/秒 ---")
    print(f"  {'速度(表示)':>12}{'1秒後の r2':>14}{'1秒後の距離[px]':>18}")
    for shown, raw in ((15.0, 150), (150.0, 1500), (-50.0, -500)):
        g0 = globals_for((0, 0, 300, 150, raw), 100, 100, 0)
        g1 = globals_for((0, 0, 300, 150, raw), 100, 100, 30, rate=30)
        d = g1["front"] - g0["front"]
        print(f"  {shown:>12.1f}{d:>14.1f}{d / 2:>18.1f}")
        checks.append(abs(d / 2 - shown) < 1e-9)
    check("波面は毎秒 速度(表示値)画素だけ外へ進む", all(checks[-3:]))
    print("  フレームレートで割ってから掛けるので、fps を変えても速さは同じ。")
    print("  負の `速度` は波が中心へ吸い込まれる向きになる。")

    print("\n--- 5. 放射変位の最大値は 高さ(表示値)画素 ---")
    print(f"  {'高さ(表示)':>12}{'高さ×12.8':>12}{'最大変位[px]':>16}")
    for shown, raw in ((5.0, 50), (15.0, 150), (40.0, 400)):
        peak = 2 * raw * 12.8 / 256          # |cos-1| の最大 2、1/256 画素単位
        print(f"  {shown:>12.1f}{raw * 12.8:>12.1f}{peak:>16.2f}")
        checks.append(abs(peak - shown) < 1e-9)
    check("最大変位 = 高さ(表示値)画素", all(checks[-3:]))
    print("  `cos(θ) - 1` は `[-2, 0]` なので、変位は片側にしか出ない ――")
    print("  **標本位置は中心へ寄る方向にしか動かない**(高さ が正のとき)。")
    print("  したがって輪の断面は正弦波ではなく、0 を底にした山の連なりになる。")

    print("\n  同じ位相なら距離が違っても変位は同じ(高さ=150、幅=300、波面 0、")
    print("  波長 = 300×0.2 = 60 画素):")
    g = globals_for((0, 0, 300, 150, 0), 400, 400, 0)
    print(f"    {'距離[px]':>10}{'r2':>8}{'位相 frac(u)':>14}{'放射変位[px]':>16}")
    for d in (20, 80, 140, 35, 95):
        a = amplitude(2 * d, g)
        u = (g["front"] - 2 * d) * g["inv_width"]
        print(f"    {d:>10}{2 * d:>8}{u - math.floor(u):>14.4f}"
              f"{a * 2 * d / 256:>16.4f}")
    same = [amplitude(2 * d, g) * 2 * d / 256 for d in (20, 80, 140)]
    check("波長ぶん離れた3点の変位が一致 = 減衰しない放射変位",
          max(same) - min(same) < 1e-9, f"{same}")
    peak = max(abs(amplitude(2 * d, g) * 2 * d / 256)
               for d in range(1, 400))
    check("最大値はやはり 高さ(表示値) = 15 画素", abs(peak - 15.0) < 0.01,
          f"{peak:.4f}")
    print("  → 距離が離れても波が弱まらない。`amp` の中の `1/r2` は")
    print("    `dx2` の `2×距離` と打ち消し合うためで、**減衰は `増幅減衰回数` を")
    print("    使わないと起きない**(verify_ring_mask.py §4)。")

    print("\n--- 6. 中心の特異点 ---")
    print("  幅・高さがともに奇数のとき、中心の1画素で `r2 = 0`。")
    print("  `fdiv` は例外がマスクされているので結果は ±inf、")
    print("  `dx2 · amp` は `0 × inf = NaN`、`_ftol(NaN)` は 0x80000000。")
    print("  標本位置が INT_MIN 近辺になるので4標本とも枠外と判定され、")
    print("  **その1画素だけが完全に透明になる**と読める(実機未確認、§10)。")
    check("その条件は「幅と高さがともに奇数」だけ ―― 中心X/中心Y には依らない",
          all((2 * x - (w + 2 * cx + 1) == 0) == (w % 2 == 1 and x == (w + 1) // 2 + cx)
              for w in (100, 101) for cx in (-3, 0, 5)
              for x in range(max(0, (w + 1) // 2 + cx - 1),
                             min(w, (w + 1) // 2 + cx + 2))))

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
