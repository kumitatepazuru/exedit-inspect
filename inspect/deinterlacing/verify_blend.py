"""`二重化` の中身 ―― **1:2:1 の縦フィルタ**を式まで確定させる。

`worker_blend`(`0x1005b3a0`)の画素ループは SSE2 8命令しかなく、
angr のデコンパイルですら形が残る:

    SarNV(QAddV(QAddV(mid, mid), QAddV(up, down)), 2)

つまり `out[y] = (up + 2*mid + down) >> 2` である。ここでは
[`tools.emulate`](../../tools/emulate.py) で実バイト列を回し、
再実装と**ワード単位で完全一致**することと、この係数が何を意味するかを
確かめる。

6つの主張:

  1. **式は `(行y-1 + 2*行y + 行y+1) >> 2`**、飽和加算と算術シフト。
     幅・高さ・行幅・スレッド数を変えた14通りで完全一致する。

  2. **`worker_field` と違い、書き先は対バッファ `fpip+0xB0`。**
     画像 `fpip+0xAC` は端2行の複製以外いっさい書き換えない。
     `func_proc` が最後にポインタを入れ替えるので、
     **`二重化` だけが in-place でない**([`verify_field_select.py`](verify_field_select.py))。

  3. **全行が対象**(`worker_field` は `ceil(h/2)` 行だけ)。分割も
     `h` を等分するだけで、偶奇の概念が無い。

  4. **1:2:1 は「2つのフィールドを 50:50 で混ぜる」ことと同じ。** 行 `y` の
     重みは自分のフィールドが `2/4`、相手のフィールドが `1/4 + 1/4`。
     一様な2フィールドの櫛は、両方の色のちょうど中間になる ――
     `奇数解除` が片方を消すのに対し、こちらは**両方を残す**。

  5. **櫛の周波数(ナイキスト)はきっちり 0 になる。** `1,-1,1,-1,...` の
     縦パターンを入れると出力は一律 0 になる ―― `(1 + 2*(-1) + 1)/4 = 0`。
     これが「解除」として成立する理由で、同時に**縦解像度が落ちる**理由。

  6. **端の行は 3/4 : 1/4 の非対称な混合になる。** 行 0 は行 -1 に自分の
     コピーを持つので `(self + 2*self + 行1) >> 2`。
     `worker_field` と同じ「複製した行は自分自身」の副作用だが、
     こちらは**元の色から遠ざかる向きには動かない**ので目立たない。

Run via main.py:
    uv run main.py inspect/deinterlacing/verify_blend.py
"""

from tools.emulate import ObjectCanvas
from tools.pe_image import PEImage

W_BLEND = 0x1005B3A0

# (w, h, pitch, thread_num)
CASES = [
    (12, 8, 16, 1), (12, 8, 16, 3), (12, 8, 16, 8), (12, 8, 16, 16),
    (11, 7, 12, 1), (11, 7, 12, 4), (13, 9, 14, 4), (16, 16, 16, 1),
    (16, 16, 16, 4), (7, 5, 8, 2), (5, 3, 6, 8), (8, 4, 8, 7),
    (6, 6, 6, 1), (2, 2, 4, 1),
]


def sat(v: int) -> int:
    return -32768 if v < -32768 else (32767 if v > 32767 else v)


def worker_blend_reference(px: dict, pitch: int, w: int, h: int,
                           thread_num: int = 1):
    """`worker_blend` の逐語再実装。(画像, 対バッファ) を返す。

    読むのは画像だけ、書くのは対バッファだけなので `worker_field` のような
    順序依存は無い ―― 行の端でメモリ上の隣の行を読むこともしない
    (窓が縦3タップだけで、横には広がらないため)。
    """
    src = {k: list(v) for k, v in px.items()}
    dst = {k: [0, 0, 0, 0] for k in px}
    if h < 2:
        return src, dst
    n = 1 if h < thread_num else thread_num

    for x in range(w):                        # 端2行の複製は画像側に書く
        src[-pitch + x] = list(src[x])
    for x in range(w):
        src[h * pitch + x] = list(src[(h - 1) * pitch + x])

    blocks = (w + 1) // 2
    for tid in range(n):
        for y in range(h * tid // n, h * (tid + 1) // n):
            for j in range(blocks * 2):
                i = y * pitch + j
                for c in range(4):
                    mid = sat(src[i][c] + src[i][c])
                    ends = sat(src[i - pitch][c] + src[i + pitch][c])
                    dst[i][c] = sat(mid + ends) >> 2
    return src, dst


def emulate(img: PEImage, w, h, pitch, thread_num, pixels=None, seed=0):
    cv = ObjectCanvas(img, w=w, h=h, pitch=pitch)
    if pixels is None:
        before = cv.fill_random(seed=seed)
    else:
        before = {k: list(v) for k, v in pixels.items()}
        cv.load(before)
    for k in before:                          # 対バッファは 0 で始める
        cv.sb.put_words(cv.addr(k, "temp"), [0, 0, 0, 0])
    cv.run(W_BLEND, thread_num=thread_num)
    return cv, before, cv.dump("image"), cv.dump("temp")


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    print("--- 1-2. 式と書き先 ---")
    print(f"  {'w':>3}{'h':>4}{'pitch':>7}{'N':>3}   画像側      対バッファ側")
    for (w, h, pitch, n) in CASES:
        cv, before, after_img, after_tmp = emulate(img, w, h, pitch, n,
                                                   seed=w * 1000 + h * 10 + n)
        exp_img, exp_tmp = worker_blend_reference(before, pitch, w, h, n)
        keys = sorted(k for k in after_img if k in exp_img)
        bad_i = [k for k in keys if after_img[k] != exp_img[k]]
        bad_t = [k for k in keys if after_tmp[k] != exp_tmp[k]]
        tot = 4 * len(keys)
        print(f"  {w:>3}{h:>4}{pitch:>7}{n:>3}   {tot - 4 * len(bad_i):>5}/{tot:<6}"
              f"{tot - 4 * len(bad_t):>5}/{tot}")
        checks.append(not bad_i and not bad_t)
    check("14通りすべてで完全一致", all(checks[-len(CASES):]))

    cv, before, after_img, _ = emulate(img, 12, 8, 16, 1, seed=1)
    touched = sorted({k // 16 for k in after_img if after_img[k] != before[k]})
    print(f"  画像側で値が変わった行: {touched}")
    check("画像側に書くのは端2行の複製だけ(行 -1 と行 h)", touched == [-1, 8])

    print("\n--- 3. 全行が対象、偶奇の概念が無い ---")
    _, before, _, after_tmp = emulate(img, 12, 8, 16, 1, seed=2)
    written = sorted({k // 16 for k in after_tmp
                      if after_tmp[k] != [0, 0, 0, 0]})
    print(f"  対バッファで書かれた行: {written}")
    check("0..h-1 の全行", written == list(range(8)))
    for n in (1, 3, 8, 16):
        _, _, _, t = emulate(img, 12, 8, 16, n, seed=2)
        checks.append(t == after_tmp)
    check("スレッド数 1/3/8/16 で結果が完全に一致(競合が無い)", all(checks[-4:]))

    print("\n--- 4. 1:2:1 は 2フィールドを 50:50 で混ぜること ---")
    P, W, H = 10, 10, 8
    for a_val, b_val in ((300, 3000), (0, 4096), (-2048, 2047)):
        px = {}
        for y in range(-4, H + 4):
            for x in range(P):
                px[y * P + x] = [a_val if y % 2 == 0 else b_val] * 4
        _, _, _, t = emulate(img, W, H, P, 1, pixels=px)
        mid = {t[y * P + x][0] for y in range(1, H - 1) for x in range(W)}
        print(f"  偶数行={a_val:>6} 奇数行={b_val:>6} -> 二重化後(端の行を除く) {sorted(mid)}"
              f"   ((a+b)>>1 = {(a_val + b_val) >> 1})")
        checks.append(mid == {((a_val + b_val) >> 1) if (a_val + b_val) % 2 == 0
                              else (a_val + b_val) >> 1})
    check("どの行も 2フィールドの中間になる ―― 片方を捨てない", all(checks[-3:]))
    print("  自分のフィールドが 2/4、相手が 1/4 + 1/4。名前の「二重化」は")
    print("  「2枚が重なって見える」ほうの意味で、動きのある絵ではゴーストになる。")

    print("\n--- 5. ナイキスト(櫛の周波数)はきっちり 0 ---")
    px = {}
    for y in range(-4, H + 4):
        for x in range(P):
            px[y * P + x] = [1000 + (400 if y % 2 == 0 else -400)] * 4
    _, _, _, t = emulate(img, W, H, P, 1, pixels=px)
    mid = {t[y * P + x][0] for y in range(1, H - 1) for x in range(W)}
    print(f"  1000 ± 400 の縦縞 -> {sorted(mid)}")
    check("振幅 400 の櫛が振幅 0 になる(1 - 2 + 1 = 0)", mid == {1000})
    px2 = {k: list(v) for k, v in px.items()}
    for y in range(-4, H + 4):
        for x in range(P):
            px2[y * P + x] = [1000] * 4              # 直流だけ
    _, _, _, t2 = emulate(img, W, H, P, 1, pixels=px2)
    check("一様な絵は完全にそのまま(直流の利得はちょうど 1)",
          all(t2[y * P + x] == [1000] * 4 for y in range(H) for x in range(W)))
    print("  縦のナイキストだけを完全に殺し、直流は保つ ―― だから「解除」になり、")
    print("  同時に縦の細部(1ライン幅の線)も一緒に潰れる。")

    print("\n--- 6. 端の行は 3:1 の非対称な混合 ---")
    px = {}
    for y in range(-4, H + 4):
        for x in range(P):
            px[y * P + x] = [300 if y % 2 == 0 else 3000] * 4
    _, _, _, t = emulate(img, W, H, P, 1, pixels=px)
    rows = [t[y * P + 2][0] for y in range(H)]
    print(f"  各行: {rows}")
    check("行 0 = (3*300 + 3000) >> 2", rows[0] == (3 * 300 + 3000) >> 2,
          f"{(3 * 300 + 3000) >> 2}")
    check("行 h-1 = (300 + 3*3000) >> 2", rows[H - 1] == (300 + 3 * 3000) >> 2,
          f"{(300 + 3 * 3000) >> 2}")
    check("内側は全部 (300+3000)>>1", set(rows[1:H - 1]) == {(300 + 3000) >> 1})
    print("  行 -1 は行 0 のコピーなので、行 0 の重みが 2/4 ではなく 3/4 になる。")
    print("  `worker_field` の端の行と同じ原因だが、こちらは重みが偏るだけで")
    print("  「捨てるはずの色が残る」という壊れ方はしない。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
