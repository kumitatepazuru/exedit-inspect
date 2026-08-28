"""`グラデーション` の形 ―― 4つの距離関数と、**コサインのイージング**。

6つの主張:

  1. **4ワーカーは距離関数だけが違う。** どれも「距離 `u` を Q16 で作り、
     `u <= 0` なら終了色、`u >= W` なら開始色、間はイージング表で混ぜて
     合成関数を呼ぶ」という同じ形で、違うのは `u` の作り方:

         s_par  = vx·(x-cx) + vy·(y-cy)      ―― 線の向きに沿った符号付き距離
         s_perp = vy·(x-cx) - vx·(y-cy)      ―― それに直交する成分

         線     u = W/2 + s_par
         円     u = W - trunc(sqrt((x-cx)² + (y-cy)²) · 65536)
         四角形 u = W - |s_par| - |s_perp|     (回転した L1 距離 = 菱形)
         凸形   u = W - |s_par|                (線の対称版 = 山形)

  2. **ランプは線形ではなくコサイン。** イージング表 `0x101dcf78`
     (= `trunc(2048·(1 - cos(i·π/4096)))`、4097要素)を引く。
     [`境界ぼかし`](../boundary_blur/README.md) /
     [`斜めクリッピング`](../diagonal_clipping/README.md) と同じ表で、
     この3エフェクトが読み手のすべて(`ノイズ.func_init` が書く)。

  3. **添字は `t = (u·16) / ceil(W/256)`。** `W = 幅 << 16` なので
     `t = u / (幅·16)` になり、`u = W` でちょうど 4096 = 表の最終要素に届く。

  4. **`線` だけ `幅` に 1 を足す。** 他の3形状は生値のまま。
     `幅 = 0` の `線` は `W = 65536` の1画素幅のランプになり、
     他の3形状は `W = 0` で **`u <= 0` にしかならない = 全面が終了色**。

  5. **`指定なし` は「その側を透明にする」。** 色は反対側からコピーし、
     アルファだけ 0 にする。両方 `指定なし` なら `func_proc` が
     何もせず `return 1`。

  6. **`sin` 側が x、`cos` 側が y。** 行ごとに `vy·y` を足し、列を1つ
     進めるたびに `vx` を足す ―― `凸エッジ` / `斜めクリッピング` /
     `方向ブラー` / `色ずれ` に続く**5例目**で、
     [`angle_vector.md` §6](../common/angle_vector.md) が
     「`グラデーション` はワーカーを読んでいない」としていた宿題が埋まる。

Run via main.py:
    uv run main.py inspect/gradation/verify_shape.py
"""

import math

from tools.cints import c_div, sar
from tools.disasm import disasm_range
from tools.pe_image import PEImage

FUNC_PROC = 0x10059040
WORKERS = {"線": (0x10059240, 0x10059460), "円": (0x10059460, 0x10059670),
           "四角形": (0x10059670, 0x10059900), "凸形": (0x10059900, 0x10059B30)}
EASE_TABLE = 0x101DCF78
EASE_C1 = 0x1009A758     # pi/4096
EASE_C2 = 0x1009A4F8     # 2048.0
BLEND_PTR = 0x101B2078


def make_table(img: PEImage):
    """`0x101dcf78` は `.bss` にあり、`ノイズ` の `func_init` が実行時に埋める。

    ファイル上は全部ゼロなので読めない ―― `.rdata` の実定数から
    [`lut_tables.md`](../common/lut_tables.md) の式で作り直す
    (`斜めクリッピング` のリファレンス実装と同じ手)。
    """
    c1, c2 = img.f64(EASE_C1), img.f64(EASE_C2)
    return [math.trunc(c2 * (1 - math.cos(i * c1))) for i in range(4097)]


def scaled_width(w_q16: int) -> int:
    """`lea eax,[W+0xff]; cdq; and edx,0xff; add eax,edx; sar eax,8` = ceil(W/256)。"""
    x = w_q16 + 0xFF
    if x < 0:
        x += 0xFF
    return sar(x, 8)


def ramp(table, u: int, w_q16: int):
    """3分岐の共通末端。返りは (どちらの色か, 混合率)。"""
    if u <= 0:
        return "終了色", 0
    if u >= w_q16:
        return "開始色", 4096
    return "混合", table[c_div(u << 4, scaled_width(w_q16))]


def distances(shape, x, y, cx, cy, vx, vy, w_q16):
    """4ワーカーの距離関数。すべて Q16(|v| = 65536 が1画素)。

    どのワーカーも中心からの回転座標
        s_par  = vx*(x-cx) + vy*(y-cy)     ―― 線の向きに沿った符号付き距離
        s_perp = vy*(x-cx) - vx*(y-cy)     ―― それに直交する成分
    を作り、そこから `u` を組み立てる。命令の対応は disasm_params.py 参照。
    """
    par = vx * (x - cx) + vy * (y - cy)
    perp = vy * (x - cx) - vx * (y - cy)
    if shape == "線":
        return sar(w_q16, 1) + par
    if shape == "円":
        return w_q16 - int(math.sqrt((x - cx) ** 2 + (y - cy) ** 2) * 65536.0)
    if shape == "四角形":
        return w_q16 - abs(par) - abs(perp)
    return w_q16 - abs(par)                 # 凸形


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    table = make_table(img)

    print("--- 1. 4ワーカーの骨格は同じ ---")
    for nm, (lo, hi) in WORKERS.items():
        body = list(disasm_range(img, lo, hi - lo, resolve=False))
        blend = [i.address for i, _ in body
                 if i.mnemonic == "call" and f"[0x{BLEND_PTR:08x}]" in i.op_str]
        eases = [i.address for i, _ in body if f"0x{EASE_TABLE:08x}" in i.op_str]
        sqrt_ = [i.address for i, _ in body if i.mnemonic == "fsqrt"]
        abs_ = sum(1 for i, _ in body if i.mnemonic == "cdq")
        print(f"  {nm:<6} 0x{lo:08x}  合成呼び出し {len(blend)}  "
              f"イージング参照 {len(eases)}  fsqrt {len(sqrt_)}")
        checks.append(len(blend) == 3 and len(eases) == 1)
    check("4ワーカーとも「終了色 / 開始色 / 混合」の3分岐 + イージング1箇所",
          all(checks[-4:]))
    check("fsqrt を持つのは 円 だけ",
          [nm for nm, (lo, hi) in WORKERS.items()
           if any(i.mnemonic == "fsqrt" for i, _ in
                  disasm_range(img, lo, hi - lo, resolve=False))] == ["円"])

    print("\n--- 2. イージング表は 境界ぼかし / 斜めクリッピング と同じもの ---")
    print(f"  0x{EASE_TABLE:08x} は .bss にあり、ファイル上は全ゼロ:")
    print(f"    生バイト {[img.i16(EASE_TABLE + 2 * i) for i in range(5)]}")
    check("ファイル上のバイトは全ゼロ(ノイズ の func_init が実行時に埋める)",
          all(img.i16(EASE_TABLE + 2 * i) == 0 for i in range(0, 4097, 97)))
    print(f"  .rdata の定数から作り直す: 0x{EASE_C1:08x} = {img.f64(EASE_C1)!r}(π/4096)、"
          f"0x{EASE_C2:08x} = {img.f64(EASE_C2)!r}")
    check("π/4096 と 2048.0 がそのまま .rdata にある",
          abs(img.f64(EASE_C1) - math.pi / 4096) < 1e-18 and img.f64(EASE_C2) == 2048.0)
    print(f"  {'i':>6}{'表の値':>10}{'線形なら':>10}")
    for i in (0, 512, 1024, 2048, 3072, 4096):
        print(f"  {i:>6}{table[i]:>10}{i:>10}")
    check("両端は 0 と 4096", table[0] == 0 and table[4096] == 4096)
    check("中央は 2047(線形の 2048 とは1違う)", table[2048] == 2047)
    check("単調非減少", all(table[i] <= table[i + 1] for i in range(4096)))
    print("  → ランプは線形ではなく **S字**。両端の傾きが 0 なので、")
    print("    グラデーションの継ぎ目にマッハバンドが出にくい。")

    print("\n--- 3. 添字のスケーリング ---")
    print(f"  {'幅':>6}{'W = 幅<<16':>14}{'ceil(W/256)':>14}{'u=W での t':>12}")
    for width in (1, 2, 100, 1000, 2000):
        w = width << 16
        print(f"  {width:>6}{w:>14}{scaled_width(w):>14}"
              f"{c_div(w << 4, scaled_width(w)):>12}")
        checks.append(c_div(w << 4, scaled_width(w)) == 4096)
    check("u = W でちょうど 4096(= 表の最終要素)", all(checks[-5:]))
    check("ceil(W/256) は 幅*256 に等しい",
          all(scaled_width(width << 16) == width * 256 for width in range(1, 2001)))

    print("\n--- 4. 線 だけ 幅 に +1 する ---")
    tail = [f"{i.mnemonic} {i.op_str}" for i, _ in
            disasm_range(img, 0x10059211, 0x14, resolve=False)]
    for t in tail:
        print(f"    {t}")
    check("形状が 線(既定)の枝だけ g_width を inc してからワーカーを起動",
          any(t == "inc eax" for t in tail)
          and any("0x10059240" in t for t in tail))
    for shape in ("円", "四角形", "凸形"):
        u = distances(shape, 10, 10, 0, 0, 0, -65536, 0)
        checks.append(u <= 0)
    check("幅 = 0 だと 線 以外は全面が終了色(u <= 0)", all(checks[-3:]))

    print("\n--- 5. 指定なし = その側を透明にする ---")
    seq = [f"{i.mnemonic} {i.op_str}" for i, _ in
           disasm_range(img, 0x100590A9, 0x90, resolve=False)]
    for t in seq[:22]:
        print(f"    {t}")
    check("0x1000000(bit24)を test する枝が2つ",
          sum(1 for t in seq if "0x1000000" in t or t == "test edx, edi"
              or t == "test dword ptr [ebx + 8], edx") >= 2)
    check("どちらの枝も対応するアルファ(0x101b205a / 0x101b205c)を 0 にする",
          "mov word ptr [0x101b205a], ax" in seq
          and "mov word ptr [0x101b205c], cx" in seq
          and seq.count("xor ax, ax") + seq.count("xor cx, cx") == 2, f"{seq[-6:]}")
    tail = [f"{i.mnemonic} {i.op_str}" for i, _ in
            disasm_range(img, 0x1005912E, 0x10, resolve=False)]
    print(f"    ... {tail}")
    check("両方 0 なら func_proc は何もせず出口(0x1005922d)へ",
          any("je 0x1005922d" in t for t in tail))

    print("\n--- 6. sin 側が x、cos 側が y ---")
    line = [(i.address, f"{i.mnemonic} {i.op_str}") for i, _ in
            disasm_range(img, 0x10059307, 0x120, resolve=False)]
    row = [t for _, t in line if "0x101b2070" in t]
    col = [(va, t) for va, t in line if va >= 0x10059405 and t.startswith("add esi")]
    print(f"  行の項(g_vy = cos 側)を作る命令: {row}")
    for va, t in col:
        print(f"  列を1つ進める命令: 0x{va:08x}: {t}")
    print("  その直前に読み直している値: "
          f"{[t for va, t in line if va == 0x10059405]}")
    check("行ごとに vy(cos 側)を掛け、列ごとに保存した vx(sin 側)を足す",
          any("imul esi, eax" in t for _, t in line)
          and any(t == "add esi, edx" for _, t in col or [(0, "")]))
    print("  → angle_vector.md §6 の「`グラデーション` の軸の割り当ては未確認」が")
    print("    これで埋まる。符号系は `(+sinθ, -cosθ)`(斜めクリッピング と同じ)。")

    print("\n--- 7. 参考: 各形状の u を並べる ---")
    cx, cy, width = 8, 6, 4
    w = width << 16
    vx, vy = 0, -65536           # 角度 = 0 -> (0, -65536)
    for shape in WORKERS:
        wq = (width + 1) << 16 if shape == "線" else w
        print(f"  {shape}(W = {wq >> 16} 画素):")
        for yy in (0, 3, 6, 9, 12):
            cells = []
            for xx in range(0, 17, 2):
                u = distances(shape, xx, yy, cx, cy, vx, vy, wq)
                kind, mix = ramp(table, u, wq)
                cells.append("." if kind == "終了色" else
                             "@" if kind == "開始色" else str(mix * 9 // 4096))
            print(f"    y={yy:>2}  {' '.join(cells)}")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
