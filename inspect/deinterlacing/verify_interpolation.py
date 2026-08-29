"""`奇数解除` / `偶数解除` の中身 ―― **6候補のエッジ適応補間**を式まで確定させる。

`worker_field`(`0x1005b0d0`)の画素ループは86命令の SSE2 で、angr は
`/* unsupported instruction */` しか出さない。そこで
[`tools.emulate`](../../tools/emulate.py) の `ObjectCanvas` で**実バイト列を
そのまま実行**し、Python の再実装と**ワード単位で完全一致**することを
確かめる方式を取った(`グラデーション` の合成関数13種と同じやり方)。

確定した式は、置き換える行 `y` の画素 `i = y * pitch + x` について

    avg  = (up + down) >> 1                       ; up = i-pitch, down = i+pitch
    d0   = f(cur - avg)                           ; cur = 元の(捨てる)標本
    pick(c) = f(cur - c) > d0 ? avg : c
    out  = ( (pick(ul) + pick(dl) + pick(ur) + pick(dr)) >> 1
             + pick(up) + pick(down) ) >> 2

    f(x) = x >= 0 ? x : -x-1                      ; psraw 15 → pxor の絶対値もどき

で、`>>` はすべて `psraw`(= floor)、`+` / `-` はすべて飽和演算。

7つの主張:

  1. **上の式が実バイト列と完全に一致する。** 幅・高さ・行幅・スレッド数・
     フィールドの偶奇を変えた15通りで、パディング列や画像外の行まで含めて
     1ワードも違わない。

  2. **重みは斜め 1/8 ×4 + 上下 1/4 ×2 = 1。** 候補が全部そのまま採用される
     配置を作って摂動を測ると、斜めの候補を +8 すると出力が +1、上下を
     +4 すると出力が +2 動く。

  3. **櫛(comb)は厳密に消える。** 2フィールドが別々の一様色になっている
     入力では、置き換えた行はもう片方のフィールドの色に**ぴったり**なる
     ―― ただし例外が2つある。左右端の1列(主張7)と、**上下端の行**。
     画像の外に複製されるのは行 0 と行 h-1 そのものなので、その行自身を
     置き換えるとき「外から取る」候補が**自分のコピー**になり、捨てる
     はずのフィールドが重み 1/2 で残る。`偶数解除` では必ず行 0 が、
     `奇数解除` では `h` が偶数のとき行 `h-1` がこれに当たる。

  4. **絶対値が `|x|` ではなく `x >= 0 ? x : -x-1`。** 負側だけ1小さいので、
     「同じだけ離れているが下側」の候補が優先される。真の `abs()` で書いた
     リファレンスはランダム画像で実際にずれる ―― この1ビットの差が出力に
     出ることを、差分の個数と最小の反例で示す。

  5. **判定は成分ごとに独立。** Y / Cb / Cr / アルファはそれぞれ別々に
     「どの方向から取るか」を決める。近傍の1成分だけを動かすと、出力も
     その成分だけが動く ―― 画素単位のエッジ方向という概念が無い。

  6. **アルファも普通の成分。** プリマルチプライも `a` による重み付けも無く、
     完全に透明な画素も(見えないまま)補間される。`ボックス平均`系が必ず
     持っている `* a >> 12` がここには1つも無い。

  7. **±1画素の窓はメモリ上で平坦。** 行の端では隣の行に食い込む ――
     `x = 0` の「左上」は**2行上の行末**、「左下」は**その行自身の行末**
     から来る。どちらもオブジェクトの幅の外(行幅までの余白)なので、
     **置き換えた行の左端1列だけが、幅の外の古い画素を重み 1/4 で拾う**。
     前者は既に書き換えられた行、後者はまだ書き換えていない行の値で、
     しかも別スレッドの担当と重なりうる。

Run via main.py:
    uv run main.py inspect/deinterlacing/verify_interpolation.py
"""

import random

from tools.emulate import ObjectCanvas
from tools.pe_image import PEImage

W_FIELD = 0x1005B0D0
G_ODD = 0x101B20A4

# (w, h, pitch, thread_num, g_odd)
CASES = [
    (12, 8, 16, 1, 1), (12, 8, 16, 1, 0), (12, 8, 16, 3, 1), (12, 8, 16, 8, 0),
    (11, 7, 12, 1, 1), (11, 7, 12, 1, 0), (13, 9, 14, 4, 0), (13, 9, 14, 4, 1),
    (16, 16, 16, 1, 1), (16, 16, 16, 4, 0), (7, 5, 8, 2, 1), (5, 3, 6, 8, 1),
    (8, 4, 8, 7, 0), (6, 6, 6, 1, 1), (4, 3, 4, 1, 0),
]


def sat(v: int) -> int:
    """paddsw / psubsw ―― 符号付き16bit飽和。"""
    return -32768 if v < -32768 else (32767 if v > 32767 else v)


def f_abs(x: int) -> int:
    """`psraw xmm,15` → `pxor` が作る絶対値もどき。負側だけ1小さい。"""
    return x if x >= 0 else -x - 1


def true_abs(x: int) -> int:
    return abs(x)


def worker_field_reference(px: dict, pitch: int, w: int, h: int, g: int,
                           thread_num: int = 1, absf=f_abs) -> dict:
    """`worker_field` の逐語再実装。`px` は {平坦な画素添字: [y,cb,cr,a]}。

    **in-place** で、行は上から順・行内はブロック(2画素)単位で左から順に
    進む。実物が同じバッファを読み書きしているので、この順序まで真似ないと
    行端の1画素が合わない(主張7)。
    """
    m = {k: list(v) for k, v in px.items()}
    rows = (h + 1) // 2                       # ceil(h/2) ―― 置き換える行の本数
    if rows < 2:
        return m                              # h <= 2 は素通し
    n = 1 if rows < thread_num else thread_num   # ガード (A) + thread_num 差し替え

    for x in range(w):                        # tid 0 が行 -1 を、
        m[-pitch + x] = list(m[x])            # 最後のスレッドが行 h を用意する。
    for x in range(w):                        # コピーは w 画素ぶんだけ。
        m[h * pitch + x] = list(m[(h - 1) * pitch + x])

    blocks = (w + 1) // 2                     # 16バイト = 2画素
    for tid in range(n):
        for k in range(rows * tid // n, rows * (tid + 1) // n):
            y = g + 2 * k
            for j in range(blocks * 2):
                i = y * pitch + j
                cur = list(m[i])
                up, down = list(m[i - pitch]), list(m[i + pitch])
                diag = [list(m[i - pitch - 1]), list(m[i + pitch - 1]),
                        list(m[i - pitch + 1]), list(m[i + pitch + 1])]
                out = []
                for c in range(4):
                    avg = sat(up[c] + down[c]) >> 1
                    d0 = absf(sat(cur[c] - avg))

                    def pick(v, _c=c, _cur=cur, _avg=avg, _d0=d0):
                        return _avg if absf(sat(_cur[_c] - v[_c])) > _d0 else v[_c]

                    acc = 0
                    for d in diag:
                        acc = sat(acc + pick(d))
                    acc >>= 1                 # 斜め4本の重みは 1/8 ずつ
                    for v in (up, down):
                        acc = sat(acc + pick(v))
                    out.append(acc >> 2)      # 上下の重みは 1/4 ずつ
                m[i] = out
    return m


def emulate(img: PEImage, w, h, pitch, thread_num, g, pixels=None, seed=0):
    cv = ObjectCanvas(img, w=w, h=h, pitch=pitch)
    before = cv.fill_random(seed=seed) if pixels is None else None
    if pixels is not None:
        cv.load(pixels)
        before = {k: list(v) for k, v in pixels.items()}
    cv.sb.u32(G_ODD, g)
    cv.run(W_FIELD, thread_num=thread_num)
    return cv, before, cv.dump()


def neighbourhood(pitch: int, h: int, slack: int, fill: int = 0) -> dict:
    return {y * pitch + x: [fill] * 4
            for y in range(-slack, h + slack) for x in range(pitch)}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    print("--- 1. 実バイト列と逐語再実装がワード単位で一致する ---")
    print(f"  {'w':>3}{'h':>4}{'pitch':>7}{'N':>3}{'g':>3}   一致ワード数")
    for (w, h, pitch, n, g) in CASES:
        cv, before, after = emulate(img, w, h, pitch, n, g, seed=w * 1000 + h * 10 + g)
        exp = worker_field_reference(before, pitch, w, h, g, n)
        keys = sorted(k for k in after if k in exp)
        bad = [k for k in keys if after[k] != exp[k]]
        total = 4 * len(keys)
        print(f"  {w:>3}{h:>4}{pitch:>7}{n:>3}{g:>3}   {total - 4 * len(bad)}/{total}"
              + ("" if not bad else f"   ずれた画素 {bad[:4]}"))
        checks.append(not bad)
    check("15通りすべてで完全一致", all(checks[-len(CASES):]))

    print("\n--- 2. 重みは 斜め 1/8 ×4 + 上下 1/4 ×2 ---")
    # 6候補すべてが「そのまま採用」される配置を作る。上下を同じ値にすると
    # avg = up = down になり、f(cur-up) == f(cur-avg) なので > にならない。
    W, H, P = 4, 3, 4
    X, Y = 1, 1                      # 置き換えるのは行1、注目する画素は x=1
    V, CUR = 2000, 2600
    DIAG = [2400, 2408, 2416, 2424]  # ul, dl, ur, dr ―― すべて cur から 600 以内

    def craft(v=V, diag=None, cur=CUR):
        d = list(DIAG if diag is None else diag)
        px = neighbourhood(P, H, 4)
        for c in range(4):
            px[0 * P + (X - 1)][c] = d[0]      # ul
            px[2 * P + (X - 1)][c] = d[1]      # dl
            px[0 * P + (X + 1)][c] = d[2]      # ur
            px[2 * P + (X + 1)][c] = d[3]      # dr
            px[0 * P + X][c] = v               # up
            px[2 * P + X][c] = v               # down
            px[1 * P + X][c] = cur
        return px

    _, _, base = emulate(img, W, H, P, 1, 1, pixels=craft())
    out0 = base[Y * P + X][0]
    expected = ((sum(DIAG) >> 1) + 2 * V) >> 2
    print(f"  基準: up = down = {V}, 斜め = {DIAG}, cur = {CUR}  ->  出力 {out0}")
    check("出力は ((斜め4本の和 >> 1) + up + down) >> 2", out0 == expected, f"予想 {expected}")
    deltas = []
    for k in range(4):
        d = list(DIAG)
        d[k] += 8
        _, _, o = emulate(img, W, H, P, 1, 1, pixels=craft(diag=d))
        deltas.append(o[Y * P + X][0] - out0)
    print(f"  斜め候補を1つずつ +8 したときの出力の変化: {deltas}")
    check("斜めは +8 で +1 = 重み 1/8 が4本", deltas == [1, 1, 1, 1])
    _, _, o = emulate(img, W, H, P, 1, 1, pixels=craft(v=V + 4))
    dv = o[Y * P + X][0] - out0
    print(f"  上下を同時に +4 したときの変化: {dv}")
    check("上下は2本あわせて +4 で +2 = 重み 1/4 が2本", dv == 2)
    check("重みの合計は 4*(1/8) + 2*(1/4) = 1", sum(deltas) / 8 + dv / 4 == 1.0)

    print("\n--- 3. 一様な2フィールドの櫛は厳密に消える(端を除く)---")
    print("  ※ 左右端の1列は §7 の行またぎ、上下端の行は下の「端の行」の話で別扱い。")
    P3, W3, H3 = 10, 10, 6
    for a_val, b_val in ((300, 3000), (3000, 300), (0, 1), (-2048, 4095)):
        px = neighbourhood(P3, H3, 4)
        for y in range(-4, H3 + 4):
            for x in range(P3):
                px[y * P3 + x] = [a_val if y % 2 == 0 else b_val] * 4
        _, _, o = emulate(img, W3, H3, P3, 1, 1, pixels=px)
        # 上下の隣が両方とも画像の中にある行だけを見る(= 端の行 h-1 を外す)
        inner = {tuple(o[y * P3 + x]) for y in range(H3 - 1) for x in range(1, W3 - 1)}
        edge = o[(H3 - 1) * P3 + 2][0]
        print(f"  偶数行={a_val:>6} 奇数行={b_val:>6} -> 内側 {sorted(inner)}"
              f"   端の行 {edge}")
        checks.append(inner == {(a_val,) * 4})
    check("捨てる側の色が1も残らない", all(checks[-4:]))
    print("  6候補すべてが「残す側」の値になるので、選択がどう転んでも結果は同じ ――")
    print("  平坦な櫛はちょうど消える(1:2:1 の 二重化 は逆に半分ずつ混ぜる)。")

    print("\n  端の行だけは違う ―― 複製した行は「自分自身のコピー」だから")
    # 複製されるのは行 0 / 行 h-1、つまり**置き換える行と同じ偶奇**でありうる。
    # その場合、端の行は「捨てるはずのフィールド」を重み 1/2 で取り込む。
    for h, g in ((6, 1), (6, 0), (7, 1), (7, 0)):
        px = neighbourhood(P3, h, 4)
        for y in range(-4, h + 4):
            for x in range(P3):
                px[y * P3 + x] = [300 if y % 2 == 0 else 3000] * 4
        _, _, o = emulate(img, W3, h, P3, 1, g, pixels=px)
        rows = [o[y * P3 + 2][0] for y in range(h)]
        keep = 300 if g else 3000
        dirty = [y for y in range(h) if y % 2 == g and rows[y] != keep]
        # 複製されるのは行 0(上へ)と行 h-1(下へ)。その行自身が
        # 「置き換える行」でもあるときだけ、自分のコピーと混ざる。
        expect = sorted(({0} if g == 0 else set())
                        | ({h - 1} if (h - 1) % 2 == g else set()))
        print(f"  h={h} {'奇数解除' if g else '偶数解除'}: 各行 {rows}"
              f"   残った行 {dirty}  (予想 {expect})")
        checks.append(dirty == expect)
    check("複製行と偶奇が一致する端の行だけが、捨てるフィールドを 1/2 残す",
          all(checks[-4:]))
    print("  行 -1 は行 0 の、行 h は行 h-1 のコピーなので、その行を置き換えるときは")
    print("  「上(または下)から取る」候補が自分自身になる ―― 半分しか解除されない。")

    print("\n--- 4. 絶対値は |x| ではなく x >= 0 ? x : -x-1 ---")
    diff_total, example = 0, None
    for (w, h, pitch, n, g) in CASES[:6]:
        cv, before, after = emulate(img, w, h, pitch, n, g, seed=w * 1000 + h * 10 + g)
        naive = worker_field_reference(before, pitch, w, h, g, n, absf=true_abs)
        for k in sorted(after):
            if k in naive and after[k] != naive[k]:
                diff_total += 1
                if example is None:
                    example = (w, h, pitch, g, k, after[k], naive[k])
    print(f"  真の abs() で書いたリファレンスがずれた画素: {diff_total} 個")
    check("1ビットの違いが実際に出力に出る", diff_total > 0)
    if example:
        w, h, pitch, g, k, got, naive = example
        print(f"  最初の反例: w={w} h={h} pitch={pitch} g={g} "
              f"画素 (x={k % pitch}, y={k // pitch})")
        print(f"    実物 {got}   真の abs() 版 {naive}")
    print("  効くのは「候補が cur より下にあるとき」で、距離が同じなら下側が勝つ。")

    print("\n--- 5. 判定も補間も成分ごとに独立 ---")
    rnd = random.Random(3)
    indep = True
    for trial in range(6):
        px = {k: [rnd.randint(-2000, 4000) for _ in range(4)]
              for k in neighbourhood(8, 6, 4)}
        _, _, base_out = emulate(img, 8, 6, 8, 1, 1, pixels=px)
        comp = trial % 4
        moved = {k: list(v) for k, v in px.items()}
        moved[2 * 8 + 3][comp] += 700              # 近傍の1成分だけ動かす
        _, _, out = emulate(img, 8, 6, 8, 1, 1, pixels=moved)
        changed = {c for k in out if out[k] != base_out[k]
                   for c in range(4) if out[k][c] != base_out[k][c]}
        print(f"  近傍(3,2) の成分 {comp} を +700 -> 出力で動いた成分 {sorted(changed)}")
        indep &= changed <= {comp}
    check("動くのは同じ成分だけ ―― 画素単位のエッジ方向という概念が無い", indep)

    print("\n--- 6. アルファも普通の成分(プリマルチプライ無し)---")
    px = neighbourhood(10, 6, 4)
    for y in range(-4, 10):
        for x in range(10):
            px[y * 10 + x] = [1000 + 100 * (y % 2), 0, 0, 0]   # 全画素 完全透明
    _, _, o = emulate(img, 10, 6, 10, 1, 1, pixels=px)
    check("完全に透明(a=0)でも輝度は補間される(内側の列)",
          all(o[1 * 10 + x][0] == 1000 for x in range(1, 9)),
          f"{[o[10 + x][0] for x in range(10)]}")
    px2 = {k: list(v) for k, v in px.items()}
    for k in px2:
        px2[k][3] = 4096                                       # 全画素 不透明
    _, _, o2 = emulate(img, 10, 6, 10, 1, 1, pixels=px2)
    check("アルファを 0 -> 4096 にしても Y/Cb/Cr の結果は1も変わらない",
          all(o[k][:3] == o2[k][:3] for k in o))
    print("  ボックス平均系が必ず持っている `* a >> 12` は1つも無い。")

    print("\n--- 7. ±1画素の窓はメモリ上で平坦(行の端で隣の行に食い込む)---")
    # 幅 6・行幅 8。x=0 の左2候補は行をまたいで「幅の外の余白」に落ちる ――
    # 余白はこのエフェクトが一度も書かない場所なので、そこを動かして観測する。
    W2, H2, P2 = 6, 6, 8
    Y2 = 3                                     # 置き換える行(奇数)
    UL = Y2 * P2 - P2 - 1                      # = (Y2-2) 行の x = pitch-1
    DL = Y2 * P2 + P2 - 1                      # = Y2 行自身の x = pitch-1

    def combed(pad=1000):
        px = {}
        for y in range(-4, H2 + 4):
            for x in range(P2):
                v = 2000 if y % 2 else 1000
                px[y * P2 + x] = [pad if x >= W2 else v] * 4   # 余白列だけ差し替え
        return px

    _, _, ref = emulate(img, W2, H2, P2, 1, 1, pixels=combed(1000))
    print(f"  余白 = 1000(周りと同じ)のとき 行{Y2} x=0 の出力 = {ref[Y2 * P2][0]}"
          f"   内側 x=2 は {ref[Y2 * P2 + 2][0]}")
    for label, idx in (("左上 = 2行上の行末", UL), ("左下 = その行自身の行末", DL)):
        moved = combed(1000)
        moved[idx] = [2000] * 4
        _, _, o = emulate(img, W2, H2, P2, 1, 1, pixels=moved)
        print(f"  {label:<22} (添字 {idx}) だけ 1000 -> 2000 : "
              f"行{Y2} x=0 の出力 {ref[Y2 * P2][0]} -> {o[Y2 * P2][0]}"
              f"   (x=2 は {o[Y2 * P2 + 2][0]} のまま)")
        checks.append(o[Y2 * P2][0] != ref[Y2 * P2][0]
                      and o[Y2 * P2 + 2][0] == ref[Y2 * P2 + 2][0])
    check("x = 0 の左側2候補は、行をまたいだ「幅の外」の画素から来ている",
          all(checks[-2:]))
    print("  → 置き換えた行の**左端1列だけ**が、オブジェクトの幅の外にある")
    print("     古い画素を重み 1/8 ×2 = 1/4 で拾う。右端も同様に x = w の列を読む。")
    print("  「2行上」は同じ偶奇なので**既に書き換えられた**行、")
    print("  「その行自身の行末」は**まだ書き換えていない**古い値である。")
    print("  どちらもスレッドの担当範囲をまたぎうるので、この2列だけは")
    print("  スレッド数で結果が変わる余地がある(§1 の一致は逐次実行での話)。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
