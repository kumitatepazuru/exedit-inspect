"""`三角形`/`五角形`/`六角形`/`星型` のワーカー `0x10074000` ―― 多角形は
「画素の方位角で辺を1本選び、その辺の半平面からの符号付き距離をランプにする」。

ローダが頂点数 N をグローバル `0x101e4798` に置く(`三角形` 3 / `五角形` 5 /
`六角形` 6 / `星型` **10**)。座標は `円` と同じ2倍画素
`X = 2x - w + 1`、`Y = 2y - h + 1` で、**縦横の縮尺は掛けない**(多角形の
画像は常に S×S。縦横比は描画側の `fpip+0xE4` で後から付く ―― `verify_loader.py`)。

前計算(x87、各値は `_ftol` = 0方向切り捨て):

    正多角形 (N = 3, 5, 6):
        φ_i = 2π·i/N,  θ_i = φ_i + π/N                     ; 頂点の方位 / 辺の法線の方位
        A_i = ftol(65536·sin θ_i),  B_i = ftol(-65536·cos θ_i)
        C_i = ftol(sin φ_i·A_i·S) - ftol(cos φ_i·B_i·S) + 0x20000
        Δ   = ftol((L<<18)·(cos(π/N)·0.5)) + 0x20000        (L != 0 のとき)
    星型 (N = 10、i は偶数 0,2,..,8):
        A_i, B_i ← θ = 2π/5 + iπ/5,   C_i は φ = iπ/5 の頂点を通る
        A_i+1, B_i+1 ← θ = iπ/5,      C_i+1 は φ = (i+2)π/5 の頂点を通る
        Δ   = 0x20000 - ftol((L<<18)·(-0.15503875968992248))    ; 定数 = -1/6.45

画素ごと:

    k = ftol((atan2(-X, Y) + π)·(N/2π)) mod N             ; 方位角の扇形
    v = C_k - A_k·X - B_k·Y                                ; int32
    a = 4096 (v >= 0x40000) / 0 (v <= 0) / ftol(v/64)
    if Δ != 0 and v > Δ:  v' = v - Δ
        a = 0 (v' >= 0x40000) / (ftol((0x40000 - v')/64)·a) >> 12

主張:

  1. **上の式が実バイト列と1ワードも違わない**(N = 3/5/6/10、L あり/なし、
     寸法・スレッド数を変えて全画素)。x87 の fsin/fcos/fpatan はエミュレータ
     (QEMU = ホストの libm)と Python の `math` が同じ値を返す前提で、実機の
     x87 とは最下位ビットで食い違いうる([`angle_vector.md`](../common/angle_vector.md))。
  2. **v は辺までの距離 × 65536 + 2画素ぶん(2倍単位で 2)**。(A, B) は辺の
     単位法線の Q16 で、C は「中心から辺までの距離 S·cos(π/N)」の Q16。
     ランプ幅 0x40000 = 2倍単位で4 = **2画素**で、辺の**外側と内側に1画素ずつ**
     またがる(`円` のランプは内側だけ)。
  3. **頂点0は真上**(方位 0 = `(0, -1)`)。`三角形` は上向き、`五角形` も
     上に頂点、`六角形` は上下が頂点(左右が縦の辺)。外接円の直径が `サイズ`
     で、**外接円の中心 = 画像の中心**。だから `三角形` の底辺は y ≈ 3S/4 に
     あり、画像の下 1/4 は空(`五角形` も下端に 0.095·S の空きがある)。
     オブジェクトの回転中心・座標の基準も外接円の中心になる。
  4. **`星型` は五芒星(ペンタグラム)の外形**。扇形10個のうち偶数番は
     「頂点 j から頂点 j+2 への弦」、奇数番は「頂点 j-1 から j+1 への弦」を
     辺に使う ―― どちらも中心からの距離は S·cos(2π/5)。凹んだ頂点は弦の
     交点で、内側の半径 / 外側の半径 = cos(2π/5)/cos(π/5) = 0.381966。
  5. **`ライン幅` は外接円の半径から引く量**。正多角形の Δ は `2L·cos(π/N)`
     (2倍単位)= 外接半径を L 画素縮めたときに辺が動く距離。`星型` だけ
     cos(2π/5) = 0.309017 ではなく手書き定数 **2/6.45 = 0.310078**
     (`-0.15503875968992248 = -1/6.45`)を使うので、線が 0.34% 太い。
     L が大きすぎても**穴の判定が負に回るだけで、塗りつぶしになる**
     (`円` のような明示的なクランプは無い)。
  6. **`L << 18` は L >= 8192 で int32 を溢れる**(トラックバーの範囲 0〜4000
     では起きない。Lua の `obj.load("figure")` のライン幅でだけ届く)。

Run via main.py:
    uv run main.py inspect/figure/verify_polygon.py
"""

import math

from tools.cints import to_i32
from tools.filter_sandbox import FilterSandbox
from tools.pe_image import PEImage

W_POLY = 0x10074000
G_N = 0x101E4798
G_SIZE = 0x101E48BC
G_LINE = 0x101E48AC
G_Y, G_CB, G_CR = 0x101E48B8, 0x101E48A8, 0x101E48B0
COLOR = (2500, 300, -900)

C_PI = 0x1009A4B0
C_2PI = 0x1009A738
C_PI5 = 0x1009A7E8          # 0.6283185307179586 = π/5
C_2PI5 = 0x1009A7E0         # 1.2566370614359172 = 2π/5
C_INV2PI = 0x1009A7D0       # 0.15915494309189535 = 1/2π
C_STAR = 0x1009A7D8         # -0.15503875968992248
C_64TH = 0x1009A7C8         # 0.015625
C_HALF = 0x1009A3B0         # 0.5


def ftol(x: float) -> int:
    return int(x)           # 0方向切り捨て(_ftol)


def tables(img, S: int, N: int, L: int):
    k = {name: img.f64(va) for name, va in (("pi", C_PI), ("2pi", C_2PI), ("pi5", C_PI5), ("2pi5", C_2PI5),
                                             ("star", C_STAR), ("half", C_HALF))}
    A, B, C = [0] * 10, [0] * 10, [0] * 10
    delta = 0
    if N == 10:
        for i in range(0, 10, 2):
            ipi5 = i * k["pi5"]
            th_a = k["2pi5"] + ipi5
            sa, ca = ftol(math.sin(th_a) * 65536.0), ftol(math.cos(th_a) * -65536.0)
            th_b = (i + 1) * k["pi5"] - k["pi5"]
            sb, cb = ftol(math.sin(th_b) * 65536.0), ftol(math.cos(th_b) * -65536.0)
            A[i], B[i] = sa, ca
            A[i + 1], B[i + 1] = sb, cb
            C[i] = to_i32(ftol(math.sin(ipi5) * sa * S) - ftol(math.cos(ipi5) * ca * S) + 0x20000)
            p2 = (i + 2) * k["pi5"]
            C[i + 1] = to_i32(ftol(math.sin(p2) * sb * S) - ftol(math.cos(p2) * cb * S) + 0x20000)
        if L:
            delta = to_i32(0x20000 - ftol(to_i32(L << 18) * k["star"]))
    elif N > 0:
        pin = k["pi"] / N
        for i in range(N):
            phi = i * k["2pi"] / N
            th = pin + phi
            sa, ca = ftol(math.sin(th) * 65536.0), ftol(math.cos(th) * -65536.0)
            A[i], B[i] = sa, ca
            C[i] = to_i32(ftol(math.sin(phi) * sa * S) - ftol(math.cos(phi) * ca * S) + 0x20000)
        if L:
            delta = to_i32(ftol(to_i32(L << 18) * (math.cos(k["pi"] / N) * k["half"])) + 0x20000)
    return A, B, C, delta


def poly_ref(img, S: int, N: int, L: int, w: int, h: int) -> dict:
    A, B, C, delta = tables(img, S, N, L)
    kk = N * img.f64(C_INV2PI)
    pi = img.f64(C_PI)
    out = {}
    for y in range(h):
        Y = 2 * y - h + 1
        for x in range(w):
            X = 2 * x - w + 1
            raw = ftol((math.atan2(-X, Y) + pi) * kk)
            s = raw - N * int(raw / N)          # idiv の剰余(raw >= 0)
            v = to_i32(C[s] - to_i32(A[s] * X) - to_i32(B[s] * Y))
            if v >= 0x40000:
                a = 0x1000
            elif v <= 0:
                a = 0
            else:
                a = ftol(v * img.f64(C_64TH))
            if delta and v > delta:
                v2 = to_i32(v - delta)
                a = 0 if v2 >= 0x40000 else to_i32(ftol((0x40000 - v2) * img.f64(C_64TH)) * a) >> 12
            out[(x, y)] = a
    return out


def run_case(img, S, N, L, w, h, threads):
    fs = FilterSandbox(img, w, h, scratch_size=0x400000)
    fs.set32(G_N, N)
    fs.set32(G_SIZE, S)
    fs.set32(G_LINE, L)
    for g, v in zip((G_Y, G_CB, G_CR), COLOR):
        fs.sb.put_words(g, [v])
    fs.run_threads(W_POLY, threads)
    return {(x, y): fs.cv.pixel(x, y) for y in range(h) for x in range(w)}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    print("定数: π/5 =", img.f64(C_PI5), " 2π/5 =", img.f64(C_2PI5), " 1/2π =", img.f64(C_INV2PI),
          " 星型 =", img.f64(C_STAR), " = -1/6.45 ?", img.f64(C_STAR) == -1 / 6.45)

    print("\n--- 1. 実バイト列 vs 式(全画素・全ワード) ---")
    cases = [  # (S, N, L, w, h, threads)  w = h = S(ローダが多角形では縦横比を寸法に入れない)
        (48, 3, 0, 48, 48, 1), (48, 5, 0, 48, 48, 4), (48, 6, 0, 48, 48, 8), (48, 10, 0, 48, 48, 3),
        (61, 3, 6, 61, 61, 2), (61, 5, 4, 61, 61, 4), (61, 6, 9, 61, 61, 1), (61, 10, 3, 61, 61, 5),
        (40, 3, 4000, 40, 40, 1), (40, 10, 4000, 40, 40, 1),
        (90, 6, 20, 64, 64, 4),           # S > 画像(最大キャンバスでクランプされたとき)
        (30, 5, 2, 30, 30, 40),           # h < thread_num
    ]
    for S, N, L, w, h, th in cases:
        got = run_case(img, S, N, L, w, h, th)
        ref = poly_ref(img, S, N, L, w, h)
        bad = [(p, got[p][3], ref[p]) for p in ref if got[p] != [*COLOR, ref[p]]]
        check(f"S={S:<3} N={N:<2} L={L:<4} {w}x{h} threads={th:<2}: y/cb/cr = 色、a = 式", not bad,
              "" if not bad else f"{len(bad)} 画素ずれ 例 {bad[:3]}")

    print("\n--- 2. v = 辺までの距離·65536 + 2(2倍単位)、ランプは辺をまたいで±1画素 ---")
    for N in (3, 5, 6):
        A, B, C, _ = tables(img, 100, N, 0)
        nrm = [math.hypot(A[i], B[i]) / 65536 for i in range(N)]
        dist = [(C[i] - 0x20000) / 65536 for i in range(N)]
        check(f"N={N}: |(A,B)| = 65536(単位法線の Q16)、C-0x20000 = S·cos(π/N)·65536",
              all(abs(n - 1) < 1e-4 for n in nrm) and all(abs(d - 100 * math.cos(math.pi / N)) < 1e-2 for d in dist),
              f"距離 {dist[0]:.4f} vs {100 * math.cos(math.pi / N):.4f}")
    # 三角形の底辺(扇形 1 = 真下を向く法線)で列を縦に見る
    S = 60
    got = run_case(img, S, 3, 0, S, S, 1)
    col = [got[(S // 2, y)][3] for y in range(S)]
    edge_y = S / 2 + S / 2 * math.cos(math.pi / 3) - 0.5          # 底辺の位置(画素中心の座標)
    part = [y for y, a in enumerate(col) if 0 < a < 0x1000 and y > S // 2]
    print(f"  三角形 S={S}: 中央列 y={part[0] - 1}..{part[-1] + 1} の a = {col[part[0] - 1:part[-1] + 2]}  "
          f"底辺 y ≈ {edge_y}")
    check("底辺のランプは辺の両側にまたがる(部分被覆が辺の位置の前後1画素以内、50% の境が辺の上)",
          part and all(abs(y - edge_y) <= 1.0 for y in part)
          and col[int(edge_y)] >= 0x800 >= col[int(edge_y) + 1], f"part={part}")

    print("\n--- 3. 頂点0は真上、中心は外接円の中心 ---")
    S = 64
    for N in (3, 5, 6):
        got = run_case(img, S, N, 0, S, S, 1)
        rows = [y for y in range(S) if any(got[(x, y)][3] >= 0x800 for x in range(S))]
        cols = [x for x in range(S) if any(got[(x, y)][3] >= 0x800 for y in range(S))]
        width = lambda y: sum(got[(x, y)][3] >= 0x800 for x in range(S))
        height = lambda x: sum(got[(x, y)][3] >= 0x800 for y in range(S))
        top, bottom = rows[0], rows[-1]
        print(f"  N={N}: 被覆(a >= 2048)の行 {top}..{bottom}・列 {cols[0]}..{cols[-1]}  "
              f"最上行の幅 {width(top)}、最下行の幅 {width(bottom)}、最左列の高さ {height(cols[0])}")
        exp_bottom = S / 2 + S / 2 * math.cos(math.pi / N) if N % 2 else S - 1
        if N == 3:
            check("N=3: 上向き ―― 最上行は頂点(幅 <= 2)、最下行は底辺(幅が広い)。底辺は y ≈ S/2 + S/4 で、"
                  "**下の4分の1は空**(図形の中心 = 外接円の中心 = 画像の中心)",
                  width(top) <= 2 and width(bottom) > S // 2 and abs(bottom - (exp_bottom - 0.5)) <= 1,
                  f"底辺 {bottom} ≈ {exp_bottom - 0.5}")
        elif N == 5:
            check("N=5: 上に頂点(最上行が狭い)、下は辺(最下行が広い)、底辺は y ≈ S/2 + S/2·cos36°",
                  width(top) <= 2 and width(bottom) > S // 4 and abs(bottom - (exp_bottom - 0.5)) <= 1,
                  f"底辺 {bottom} ≈ {exp_bottom - 0.5}")
        else:
            check("N=6: 上下が頂点(最上行・最下行が狭い)、左右が縦の辺(最左列が長い)",
                  width(top) <= 2 and width(bottom) <= 2 and height(cols[0]) > S // 3)

    print("\n--- 4. 星型 = 五芒星の外形 ---")
    S = 100
    A, B, C, _ = tables(img, S, 10, 0)
    th = [math.atan2(A[i], -B[i]) % (2 * math.pi) for i in range(10)]     # 法線の方位(0 = 真上、時計回り)
    exp_th = [((i // 2) * 2 * math.pi / 5 + (2 * math.pi / 5 if i % 2 == 0 else 0)) % (2 * math.pi)
              for i in range(10)]
    check("偶数扇形の法線 = 2πj/5 + 2π/5、奇数扇形 = 2πj/5(j = i//2) ―― 弦 V_j→V_j+2 / V_j-1→V_j+1",
          all(abs(a - b) < 1e-3 or abs(abs(a - b) - 2 * math.pi) < 1e-3 for a, b in zip(th, exp_th)))
    dist = [(C[i] - 0x20000) / 65536 for i in range(10)]
    check("全扇形とも辺までの距離 = S·cos(2π/5)", all(abs(d - S * math.cos(2 * math.pi / 5)) < 1e-2 for d in dist),
          f"{dist[0]:.4f} vs {S * math.cos(2 * math.pi / 5):.4f}")
    ratio = math.cos(2 * math.pi / 5) / math.cos(math.pi / 5)
    got = run_case(img, S, 10, 0, S, S, 1)
    # 真下(方位 π)は凹んだ頂点(φ = 5π/5)。中心から下へ何画素まで被覆があるか
    col = [got[(S // 2, y)][3] for y in range(S // 2, S)]
    reach = max(i for i, a in enumerate(col) if a >= 0x800) + 0.5
    check(f"真下は凹み: 中心から {reach} 画素で抜ける ≈ 内半径 = (S/2)·{ratio:.6f} = {S / 2 * ratio:.2f}",
          abs(reach - S / 2 * ratio) <= 1.5)
    col_up = [got[(S // 2, y)][3] for y in range(S // 2, -1, -1)]
    reach_up = max(i for i, a in enumerate(col_up) if a >= 0x800)
    # 列 x = S/2 は2倍単位で X = 1。先端の角は 36° なので、X = 1 が内側に入るのは
    # 先端から 1/tan(18°) = 3.08(2倍単位)= 1.5 画素下から
    check(f"真上は頂点: 中心から {reach_up} 画素まで被覆 ≈ S/2 - 1.5(鋭角 36° の先端を X=1 の列で見るため)",
          abs(reach_up - (S / 2 - 1 / math.tan(math.radians(18)) / 2)) <= 1.0)

    print("\n--- 5. ライン幅 ---")
    for N in (3, 5, 6):
        _, _, _, d = tables(img, 100, N, 7)
        check(f"N={N}: Δ - 0x20000 = 2L·cos(π/N)·65536(L=7)",
              abs((d - 0x20000) / 65536 - 2 * 7 * math.cos(math.pi / N)) < 1e-3)
    _, _, _, d = tables(img, 100, 10, 7)
    eff = (d - 0x20000) / 65536 / (2 * 7)
    check(f"N=10: Δ の係数 = {eff:.6f} = 2/6.45(cos(2π/5) = {math.cos(2 * math.pi / 5):.6f} ではない)",
          abs(eff - 2 / 6.45) < 1e-5 and abs(eff - math.cos(2 * math.pi / 5)) > 1e-3,
          f"比 {eff / math.cos(2 * math.pi / 5):.5f}")
    for N in (3, 10):
        filled = run_case(img, 50, N, 0, 50, 50, 1)
        for L in (25, 40, 4000):
            got = run_case(img, 50, N, L, 50, 50, 1)
            check(f"N={N} S=50 L={L} (>= S/2): 穴の判定は負側に外れ、L=0 と画素単位で同一",
                  all(got[p] == filled[p] for p in filled))
        got = run_case(img, 50, N, 6, 50, 50, 1)
        check(f"N={N} S=50 L=6: 中心は透明(穴がある)", got[(25, 25)][3] == 0)

    print("\n--- 6. L << 18 の溢れ ---")
    for L in (8191, 8192, 12000):
        _, _, _, d = tables(img, 200, 6, L)
        print(f"  L={L}: L<<18 = {L << 18} → int32 {to_i32(L << 18)}   Δ = {d}")
    got = run_case(img, 40, 6, 8192, 40, 40, 1)
    ref = poly_ref(img, 40, 6, 8192, 40, 40)
    check("L=8192(六角形): L<<18 が負に折り返し Δ < 0 ―― 実バイト列も同じ値で描く(式と一致)",
          tables(img, 40, 6, 8192)[3] < 0 and all(got[p][3] == ref[p] for p in ref))

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
