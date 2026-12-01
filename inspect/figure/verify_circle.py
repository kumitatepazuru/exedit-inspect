"""`円` のワーカー `0x10073d20` ―― 楕円の被覆率を式まで確定させる。

`図形` の `円` は画素ループの中に浮動小数点が1命令も無い。座標を**2倍画素**
(画素中心が奇数になる単位)で取り、`サイズ` S を「直径 2S」に合わせて縦横を
それぞれ `S/w`・`S/h` で引き伸ばしてから、半径の2乗の残り `t = S² - X² - Y²` を
そのまま被覆率のランプにする:

    X = trunc((2x - w + 1) * S / w)        Y = trunc((2y - h + 1) * S / h)
    K = trunc(trunc(8*S*S / w) * S / h)                  ; ランプの幅(半径²の単位)
    t = S*S - Y*Y - X*X
    a = 0                     (t <= 0)
      = trunc(t * 4096 / K)   (0 < t < K)
      = 4096                  (t >= K)

`ライン幅` L(グローバル `0x101e48ac`)が 0 でなければ内側の円を抜く:

    r  = max(S - 2L - 1, 0)               ; 内径(同じ2倍単位)。0 なら穴なし
    Ki = trunc(trunc(8*S*r / w) * S / h)
    u  = X*X + Y*Y - r*r + Ki
    a = 0                     (u < 0)
      = trunc(a * u / Ki)     (0 <= u < Ki)
      (それ以外は a のまま)

整数はすべて int32 で、`/` は `idiv`(0方向切り捨て)。

主張:

  1. **上の式が実バイト列と1ワードも違わない。** 寸法・縦横比・ライン幅・
     スレッド数を変えた全ケースで、画素の y/cb/cr/a すべて(行幅の余白や
     画像外の行は書かないことも含めて)一致する。
  2. **アンチエイリアスのランプは円の内側にある。** `t` が K 未満の帯 =
     半径 √(S²-K) から S まで。w = h = S なら K ≈ 8S で、2倍単位で約4 =
     **約2画素**。穴の側も `u` が `[0, Ki)` の帯 = 内径 r の**内側**へ約2画素。
  3. **ライン幅は半径から引く量**。外径 S/2 画素、内径 (S-2L-1)/2 画素なので、
     リングの太さは L + 0.5 画素(+ ランプ)。`2L + 1 >= S` で穴が消えて塗り
     つぶしになる ―― トラックバー既定値 4000 はこれ。
  4. **縦横比は画像の寸法そのものに焼き込まれる**(`X`・`Y` の縮尺が別々)。
     楕円は常に w×h の箱に内接する。
  5. **K は int32 で溢れうる。** 途中の `trunc(8*S*S/w)*S` は S が大きく w が
     小さいと 2³¹ を超える。トラックバーの範囲(S <= 4000)でも `縦横比` を
     極端にすると起きる(S = 4000 では w <= 238、つまり `縦横比` >= 94.1)。
     式を int32 の折り返し込みで書けば実バイト列と一致し、K が負に化けた
     ときは `t < K` が成り立たないので**縁のアンチエイリアスが消えて2値**になる。
  6. **行のスレッド分割は `thread_split.md` の定型そのまま**
     (`h < thread_num` なら tid 0 だけが1スレッドとして全行を描く)。

Run via main.py:
    uv run main.py inspect/figure/verify_circle.py
"""

from tools.cints import c_div, to_i32
from tools.filter_sandbox import FilterSandbox
from tools.pe_image import PEImage

W_CIRCLE = 0x10073D20
G_SIZE = 0x101E48BC
G_LINE = 0x101E48AC
G_Y, G_CB, G_CR = 0x101E48B8, 0x101E48A8, 0x101E48B0
COLOR = (3000, -700, 1200)       # 適当な YCbCr。ワーカーはこれを全画素にそのまま書く
SENTINEL = [0x1111, 0x2222, 0x3333, 0x4444]


def mul(a: int, b: int) -> int:
    return to_i32(a * b)


def circle_ref(S: int, w: int, h: int, L: int) -> dict:
    """{(x, y): alpha} ―― 0x10073d20 の式(int32 の折り返し込み)。"""
    K = c_div(mul(c_div(mul(mul(S, S), 8), w), S), h)
    r = 0
    if L:
        r = max(S - 2 * L - 1, 0)
    Ki = c_div(mul(c_div(mul(mul(S, r), 8), w), S), h) if r else 0
    out = {}
    for y in range(h):
        Y = c_div(mul(2 * y - h + 1, S), h)
        outer = mul(S, S) - mul(Y, Y)
        inner = mul(r, r) - mul(Y, Y)
        for x in range(w):
            X = c_div(mul(2 * x - w + 1, S), w)
            t = to_i32(outer - mul(X, X))
            if t <= 0:
                a = 0
            elif t < K:
                a = c_div(to_i32(t << 12), K)
            else:
                a = 0x1000
            if r:
                u = to_i32(mul(X, X) - inner + Ki)
                if u < 0:
                    a = 0
                elif u < Ki:
                    a = c_div(mul(a, u), Ki)
            out[(x, y)] = to_i32(a) & 0xFFFF
    return out


def s16(v: int) -> int:
    v &= 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


def run_case(img, S, w, h, L, threads):
    fs = FilterSandbox(img, w, h, pitch=w + (w & 1) + 2, scratch_size=0x400000)
    cv = fs.cv
    for yy in range(-cv.slack, h + cv.slack):           # 番兵: 書かれなかった画素が分かるように
        for xx in range(cv.pitch):
            fs.sb.put_words(cv.addr(cv.index(xx, yy)), SENTINEL)
    fs.set32(G_SIZE, S)
    fs.set32(G_LINE, L)
    for g, v in zip((G_Y, G_CB, G_CR), COLOR):
        fs.sb.put_words(g, [v])
    fs.run_threads(W_CIRCLE, threads)
    got = {}
    untouched_ok = True
    for yy in range(-cv.slack, h + cv.slack):
        for xx in range(cv.pitch):
            px = cv.pixel(xx, yy)
            if 0 <= xx < w and 0 <= yy < h:
                got[(xx, yy)] = px
            elif px != SENTINEL:
                untouched_ok = False
    return got, untouched_ok


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    print("--- 1. 実バイト列 vs 式(全画素・全ワード) ---")
    # (S, w, h, L, threads)。w/h はローダが縦横比から作る値をそのまま与える
    cases = [
        (40, 40, 40, 4000, 1), (41, 41, 41, 4000, 3), (64, 64, 64, 4000, 8),
        (60, 60, 60, 6, 4), (60, 60, 60, 1, 1), (60, 60, 60, 29, 2), (60, 60, 60, 30, 2),
        (80, 48, 80, 4000, 4), (80, 80, 32, 10, 4), (100, 100, 60, 8, 8),
        (33, 33, 5, 4000, 8), (25, 25, 25, 3, 30),
        (4000, 8, 30, 4000, 2),                     # 主張5: K が溢れる
        (2000, 3, 40, 4000, 1),
    ]
    all_ok = True
    for S, w, h, L, th in cases:
        got, untouched = run_case(img, S, w, h, L, th)
        ref = circle_ref(S, w, h, L)
        bad = [(p, got[p], ref[p]) for p in ref
               if [s16(v) for v in got[p]] != [*COLOR, s16(ref[p])]]
        ok = not bad and untouched
        all_ok &= ok
        check(f"S={S:<4} w={w:<3} h={h:<3} L={L:<4} threads={th:<2}: y/cb/cr = 色、a = 式",
              ok, "" if ok else f"{len(bad)} 画素ずれ 例 {bad[:2]}  余白無傷={untouched}")

    print("\n--- 2. アンチエイリアスのランプは内側に約2画素 ---")
    S = 120
    got, _ = run_case(img, S, S, S, 4000, 4)
    row = [got[(x, S // 2)][3] for x in range(S)]           # 中央の行
    first_full = next(x for x, a in enumerate(row) if a == 0x1000)
    first_any = next(x for x, a in enumerate(row) if a > 0)
    print(f"  S={S}: 中央行の a = {row[:first_full + 1]}")
    check("左端から: 部分被覆は2画素、3画素目で 4096(ランプは外接円 = 画像の縁の内側に収まる)",
          first_any == 0 and first_full == 2, f"first_any={first_any} first_full={first_full}")
    K = c_div(c_div(8 * S * S, S) * S, S)
    check(f"K = trunc(trunc(8S²/w)·S/h) = {K} = 8S(w = h = S のとき)", K == 8 * S)

    print("\n--- 3. ライン幅 = 半径から引く量 ---")
    S, L = 100, 10
    got, _ = run_case(img, S, S, S, L, 2)
    row = [got[(x, S // 2)][3] for x in range(S // 2)]
    full = [x for x, a in enumerate(row) if a == 0x1000]
    part = [x for x, a in enumerate(row) if 0 < a < 0x1000]
    print(f"  S={S} L={L}: 中央行 x=0..49 の a = {row[:16]} …")
    check(f"不透明の帯 x = {full[0]}..{full[-1]}(外の縁 2画素のランプの内側から、内径 (S-2L-1)/2 = "
          f"{(S - 2 * L - 1) / 2} 画素の位置まで)",
          full[0] == 2 and full[-1] == S // 2 - (S - 2 * L - 1) // 2 - 1, f"part={part}")
    for S in (60, 61):
        filled, _ = run_case(img, S, S, S, 4000, 1)
        for L in (S // 2, S // 2 + 1, 25):
            got, _ = run_case(img, S, S, S, L, 1)
            r = max(S - 2 * L - 1, 0)
            same = all(got[p] == filled[p] for p in filled)
            if r == 0:
                check(f"S={S} L={L}: S-2L-1 = {S - 2 * L - 1} <= 0 → r = 0、L=4000 と画素単位で同一(塗りつぶし)", same)
            else:
                check(f"S={S} L={L}: r = {r} → 中心が透明", got[(S // 2, S // 2)][3] == 0)

    print("\n--- 4. 縦横比は寸法に焼き込まれ、楕円は箱に内接する ---")
    got, _ = run_case(img, 80, 80, 32, 4000, 1)
    top = [got[(x, 0)][3] for x in range(80)]
    left = [got[(0, y)][3] for y in range(32)]
    check("w=80 h=32: 上端の行は中央付近だけ、左端の列は中央付近だけ被覆がある(四隅は 0)",
          top[40] > 0 and top[0] == 0 and left[16] > 0 and left[0] == 0 and got[(79, 31)][3] == 0)

    print("\n--- 5. K の int32 溢れ ---")
    for S, w, h in ((4000, 8, 30), (2000, 3, 40), (100, 100, 100)):
        exact = (8 * S * S // w) * S // h
        K = c_div(mul(c_div(mul(mul(S, S), 8), w), S), h)
        print(f"  S={S} w={w} h={h}: 数学的な K = {exact}   int32 で = {K}")
    check("S=4000, w=8: K は数学的には 2³¹ を超え、実バイト列は折り返した値で描く(§1 で一致済み)",
          c_div(mul(c_div(mul(mul(4000, 4000), 8), 8), 4000), 30) != (8 * 4000 * 4000 // 8) * 4000 // 30)
    got, _ = run_case(img, 4000, 8, 30, 4000, 1)
    alphas = sorted({px[3] for px in got.values()})
    check("K < 0 だと `t < K` が成り立たず、t > 0 は全部 4096 ―― 縁のアンチエイリアスが消えて2値になる",
          alphas == [0, 0x1000], f"出現する a = {alphas}")
    for w in (238, 239):        # 溢れるのは途中の trunc(8S²/w)·S。S=4000 では w <= 238 が境目
        inter = (8 * 4000 * 4000 // w) * 4000
        got, _ = run_case(img, 4000, w, 12, 4000, 1)
        alphas = sorted({px[3] for px in got.values()})
        if inter >= 1 << 31:
            check(f"S=4000 w={w}: trunc(8S²/w)·S = {inter} >= 2³¹ → 溢れて a は 0/4096 の2値",
                  alphas == [0, 0x1000], f"{len(alphas)} 種類")
        else:
            check(f"S=4000 w={w}: trunc(8S²/w)·S = {inter} < 2³¹ → 溢れず、ランプの中間値が出る",
                  len(alphas) > 2, f"{len(alphas)} 種類")

    print("\n--- 6. スレッド分割 ---")
    check("h=5 に 8 スレッド・h=25 に 30 スレッドでも全行が1回ずつ描かれる(§1 の 33×5 / 25×25 ケース)", all_ok)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
