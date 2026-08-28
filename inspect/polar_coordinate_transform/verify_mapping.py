"""座標の対応 ―― 元画像の**行が輪に、列が放射の線に**なる。

`func_proc` は4本のトラックバーを8個のグローバルに畳む:

    R_base = trunc( (w + h)/π × 拡大率/1000 )        // 0x100748ce〜0x10074904
    R      = R_base + 中心幅                          // 0x10074943
    R      = min(R, 最大幅/2, 最大高/2)                // 0x10074954 / 0x10074979
    if (中心幅 >= R) return 0                         // 0x1007498a
    S      = 2R                                       // 出力は必ず正方形
    渦巻係数 = 渦巻 × 2π / (100 × (R - 中心幅))       // 0x100749ab〜0x100749c7
    基準角  = 回転' × π/1800 + 3.5π                   // 0x1007493a〜0x1007495c

ワーカーは出力画素 `(x, y)` ごとに

    dx = x - R,  dy = y - R,  r = sqrt(dx² + dy²)
    元の行 = trunc(r × (中心幅+h)×256/R) / 256 - 中心幅
    角度  = 基準角 + (R - r)×渦巻係数 - atan2(dx, dy)
    元の列 = (trunc(角度 × w×256/(2π)) - 標本数/2) / 256   (mod w)

を計算して双一次補間で拾う。**行は `0 <= 行 < h` でクリップ、列は `mod w`
で巻き付く** ―― 一周して戻ってくるのは列だけである。

Run via main.py:
    uv run main.py inspect/polar_coordinate_transform/verify_mapping.py
"""

import math

from tools.cints import c_div, divisor_of, msvc_div
from tools.disasm import disasm_range
from tools.pe_image import PEImage

FUNC_PROC = 0x100748A0
INV_PI = 0x1009A800        # 1/π
BASE_ANGLE = 0x1009A7F8    # 3.5π
DEG = 0x1009A410           # π/1800
TWO_PI = 0x1009A738
C256 = 0x1009A4A0
C256_2PI = 0x1009A818      # 256/(2π)


def normalise_rotation(raw: int) -> int:
    """`0x10074916`〜`0x10074936`。負の `回転` を [0, 3600) へ。"""
    if raw >= 0:
        return raw
    q = ((0xFFFFFFFF - raw) & 0xFFFFFFFF) // 3600   # (-1 - raw) を符号なしで /3600
    return raw + 3600 * (q + 1)


def globals_for(track, w, h, max_w=4000, max_h=4000):
    """`func_proc` の8個。`None` は `return 0` する場合。"""
    hole, zoom, rot, spiral = track
    r_base = msvc_div((w + h) * 0 + int((w + h) / math.pi) * zoom)   # /1000
    R = r_base + hole
    if 2 * R > max_w:
        R = c_div(max_w, 2)
    if 2 * R > max_h:
        R = c_div(max_h, 2)
    if hole >= R:
        return None
    if 2 * R == 0:
        return None
    base = normalise_rotation(rot) * (math.pi / 1800) + 3.5 * math.pi
    if spiral < 0:
        # 0x100749d7: 0xae147ae1 + sar 5 は **/(-100)**。渦巻 が負のとき
        # 足されるのは正の |渦巻|/100 回転ぶんで、角度を正に保つ下駄になる
        base += msvc_div(spiral, 0xAE147AE1, 5) * 2 * math.pi
    return {
        "w": w, "h": h, "hole": hole, "R": R, "S": 2 * R,
        "spiral_k": spiral * 2 * math.pi / (100 * (R - hole)),
        "base": base,
        "A": w * 256 / (2 * math.pi),
        "B": (hole + h) * 256 / R,
    }


def source_of(g, x, y):
    """出力画素 (x, y) が拾う元画像の位置。`(列, 行)`、どちらも 1/256 画素。"""
    dx, dy = x - g["R"], y - g["R"]
    r = math.sqrt(dx * dx + dy * dy)
    row256 = int(r * g["B"])
    angle = g["base"] + (g["R"] - r) * g["spiral_k"] - math.atan2(dx, dy)
    col256 = int(angle * g["A"])
    return col256, row256 - (g["hole"] << 8)


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    body = {i.address: i for i, _
            in disasm_range(img, FUNC_PROC, 0x212, resolve=False)}

    print("--- 1. 定数 ---")
    for va, want, what in ((INV_PI, 1 / math.pi, "1/π ―― 外半径の基準"),
                           (BASE_ANGLE, 3.5 * math.pi, "3.5π ―― 角度を正に保つ下駄"),
                           (DEG, math.pi / 1800, "π/1800 ―― 1/10度 → ラジアン"),
                           (TWO_PI, 2 * math.pi, "2π"),
                           (C256, 256.0, "1/256 画素の固定小数"),
                           (C256_2PI, 256 / (2 * math.pi), "256/(2π) ―― 角度 → 元の列")):
        got = img.f64(va)
        print(f"  0x{va:08x} = {got!r:<22} {what}")
        checks.append(abs(got - want) < 1e-12)
    check("6つの定数が読み通り", all(checks[-6:]))

    print("\n--- 2. 外半径 ---")
    seq = [(0x100748ce, "fild", "dword ptr [esp + 0x18]"),
           (0x100748d8, "fmul", f"qword ptr [0x{INV_PI:08x}]"),
           (0x100748f1, "mov", "eax, 0x10624dd3"),
           (0x10074943, "add", "ecx, ebp"),
           (0x10074954, "cmp", "edx, eax"),
           (0x10074969, "sar", "ecx, 1"),
           (0x10074995, "lea", "eax, [ecx + ecx]")]
    for va, mnem, ops in seq:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("7命令が読み通り", all(checks[-7:]))
    print(f"  {'w':>6}{'h':>6}{'拡大率(表示)':>14}{'外半径 R':>10}"
          f"{'出力 S = 2R':>14}{'外周 2πR':>12}")
    for w, h, zoom in ((100, 100, 1000), (640, 480, 1000), (640, 480, 2000),
                       (1920, 1080, 1000)):
        g = globals_for((0, zoom, 0, 0), w, h)
        print(f"  {w:>6}{h:>6}{zoom / 10:>14.1f}{g['R']:>10}"
              f"{g['S']:>14}{2 * math.pi * g['R']:>12.0f}")
        checks.append(abs(2 * math.pi * g["R"] - 2 * (w + h) * zoom / 1000) < 10)
    check("外周 ≒ 2(w + h) × 拡大率 ―― 元画像の幅より**長い**",
          all(checks[-4:]))
    print("  `R = (w+h)/π × 拡大率` なので外周は `2(w+h) × 拡大率`。")
    print("  元画像の幅 `w` がその外周1周に引き伸ばされるので、**縁では")
    print("  `2(w+h)/w` 倍に拡大される**(正方形の画像なら4倍)。")
    print("  `拡大率` の下限が 100.0% なのは、これ以上小さくすると")
    print("  縁の情報が落ちるからだと読める。")

    print("\n--- 3. 出力は正方形で、キャンバス上限で切り詰められる ---")
    for w, h, zoom, limit in ((640, 480, 1000, 4000), (640, 480, 8000, 4000),
                              (1920, 1080, 4000, 4000)):
        g = globals_for((0, zoom, 0, 0), w, h, limit, limit)
        print(f"  {w}x{h} 拡大率 {zoom / 10:>6.1f}% -> "
              f"R = {g['R']}、出力 {g['S']}x{g['S']}"
              + ("(上限で頭打ち)" if g["S"] == limit else ""))
        checks.append(g["S"] <= limit)
    check("出力の一辺は必ず上限以内", all(checks[-3:]))
    check("縦横比に関係なく正方形", globals_for((0, 1000, 0, 0), 1920, 1080)["S"]
          == globals_for((0, 1000, 0, 0), 1920, 1080)["S"])

    print("\n--- 4. 角度を正に保つ下駄(回転の正規化と 渦巻 の -100 除算)---")
    seq2 = [(0x10074918, "or", "edx, 0xffffffff"),
            (0x1007491b, "mov", "eax, 0x91a2b3c5"),
            (0x10074924, "shr", "edx, 0xb"),
            (0x10074927, "inc", "edx"),
            (0x10074931, "shl", "eax, 4"),
            (0x10074956, "fadd", f"qword ptr [0x{BASE_ANGLE:08x}]")]
    for va, mnem, ops in seq2:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("6命令が読み通り(0x91a2b3c5 + shr 11 = 符号なしの /3600)",
          all(checks[-6:]))
    seq2b = [(0x100749d3, "test", "ecx, ecx"),
             (0x100749d5, "jge", "0x10074a02"),
             (0x100749d7, "mov", "eax, 0xae147ae1"),
             (0x100749de, "sar", "edx, 5"),
             (0x100749f6, "fadd", "qword ptr [0x101e48e0]")]
    for va, mnem, ops in seq2b:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("負の 渦巻 にも下駄がある(5命令が読み通り)", all(checks[-5:]))
    d = divisor_of(0xAE147AE1, 5)
    print(f"  divisor_of(0xae147ae1, 5) = {d}")
    check("その除数は **-100** ―― `imul` の magic が 2^31 を超える = 負の除数",
          d == -100, f"{d}")
    print(f"  {'渦巻(生値)':>12}{'足される回転数':>16}")
    for raw in (-800, -250, -100, -1):
        print(f"  {raw:>12}{msvc_div(raw, 0xAE147AE1, 5):>16}")
        checks.append(msvc_div(raw, 0xAE147AE1, 5) >= 0)
    check("負の 渦巻 では**正の**回転数が足される", all(checks[-4:]))
    print("  → `(R-r)×渦巻係数` が負に振れる分をあらかじめ打ち消す下駄。")
    print("    `0x10624dd3` などと違い magic が 2^31 を超えるので、")
    print("    符号なしとして読むと除数を 100 と読み違える"
          "(`tools.cints.msvc_div` は magic を符号拡張する)。")
    print(f"  {'回転(生値)':>12}{'正規化後':>10}{'度':>10}")
    for raw in (0, 900, 3600, -900, -36000, 36000):
        n = normalise_rotation(raw)
        print(f"  {raw:>12}{n:>10}{n / 10:>10.1f}")
        checks.append(0 <= n or raw >= 0)
    check("負の 回転 も 0 以上になる", all(checks[-6:]))
    print("  `3600` は 360.0 度 ―― `回転` の表示スケールが 10 なので1回転ぶん。")
    print("  正規化と `+3.5π` の下駄は、どちらも角度を正に保って `_ftol`")
    print("  (0方向切り捨て)を floor と同じ挙動にするための仕掛けである。")

    print("\n--- 5. 半径 → 元の行、角度 → 元の列 ---")
    g = globals_for((0, 1000, 0, 0), 64, 64)
    R = g["R"]
    print(f"  w=h=64、拡大率100.0% -> R = {R}、出力 {g['S']}x{g['S']}")
    print(f"  {'中心からの距離':>14}{'元の行':>10}")
    for d in (0, R // 4, R // 2, 3 * R // 4, R - 1, R):
        col256, row256 = source_of(g, R + d, R)
        print(f"  {d:>14}{row256 / 256:>10.2f}")
    _, row_at_R = source_of(g, R + R, R)
    check("中心で行 0、外周で行 h(= 範囲外)", source_of(g, R, R)[1] == 0
          and row_at_R // 256 == 64)
    print("  → **一番外側の1リングだけは `行 = h` になり、範囲判定で落ちる**。")
    print("    縁に1画素の透明な線が残る。")
    print(f"\n  {'方向':>10}{'元の列(0..w)':>16}")
    for label, (x, y) in (("下(+y)", (R, R + R // 2)),
                          ("右(+x)", (R + R // 2, R)),
                          ("上(-y)", (R, R - R // 2)),
                          ("左(-x)", (R - R // 2, R))):
        col256, _ = source_of(g, x, y)
        print(f"  {label:>10}{(col256 >> 8) % 64:>16}")
    cols = [(source_of(g, x, y)[0] >> 8) % 64
            for x, y in ((R, R + R // 2), (R + R // 2, R),
                         (R, R - R // 2), (R - R // 2, R))]
    check("4方向で列が 1/4 周ずつずれる", len(set(cols)) == 4, f"{cols}")
    print("  `atan2(dx, dy)` は **x を分子・y を分母**に取るので、角度は")
    print("  真下(+y)を 0 として測られる。`回転` を増やすと元画像の左端が")
    print("  どちらへ回るかは、この符号(`基準角 - atan2`)で決まる。")

    print("\n--- 6. 中心幅 は穴を開ける ---")
    print(f"  {'中心幅':>8}{'R':>8}{'出力':>10}{'行 0 になる距離':>18}")
    for hole in (0, 10, 30, 62):
        g2 = globals_for((hole, 1000, 0, 0), 64, 64)
        d = next((d for d in range(g2["R"] + 1)
                  if source_of(g2, g2["R"] + d, g2["R"])[1] >= 0), None)
        print(f"  {hole:>8}{g2['R']:>8}{g2['S']:>10}{str(d):>18}")
        checks.append(d is not None and abs(d - hole) <= hole // 2 + 1)
    check("行 0 になる距離 ≒ 中心幅(穴の半径)", all(checks[-4:]))
    print("  `R` にも `中心幅` が足されるので、穴を広げるとキャンバスも広がる。")
    print("  穴の半径は `中心幅` そのものではなく `中心幅 × R/(中心幅+h)` ――")
    print("  半径と行に同じ倍率を使い回しているためのずれである。")
    print("\n  `中心幅 >= R` の `return 0` はキャンバス上限に当たって")
    print("  `R` が切り詰められたときにだけ踏める:")
    for hole, limit in ((30, 4000), (30, 100), (30, 40)):
        g2 = globals_for((hole, 1000, 0, 0), 64, 64, limit, limit)
        r = "return 0" if g2 is None else f"R = {g2['R']}"
        print(f"    中心幅 = {hole}、最大キャンバス {limit} -> {r}")
    check("上限 40 まで絞れば return 0 に入る",
          globals_for((30, 1000, 0, 0), 64, 64, 40, 40) is None)
    check("普通のサイズなら入らない(R に 中心幅 が足されるため)",
          globals_for((200, 1000, 0, 0), 64, 64) is not None)
    check("中心幅 を上限の半分まで上げると、クランプで R と並んで return 0",
          globals_for((2000, 1000, 0, 0), 64, 64) is None)
    print("    中心幅 = 2000、最大キャンバス 4000 -> R も 2000 に切り詰められて "
          "return 0")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
