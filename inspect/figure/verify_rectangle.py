"""`背景` と `四角形` ―― 塗りつぶしは矩形クリア1回、枠だけワーカー `0x10073ef0`。

ローダ `0x10073470` の組み込み図形の分岐のうち、番号が `1`(円)でも `3..6`
(多角形)でもないものは全部ここに来る(`背景` = 0、`四角形` = 2、それ以外の
範囲外の番号も)。違いは寸法だけ:

    番号 != 2:  w, h = fpip->w, fpip->h   (+0x0C / +0x10、フレームの大きさ)
    番号 == 2:  w, h = 縦横比を掛けた S    (共通の前処理で置いた値のまま)

その後は `背景` も `四角形` も同じ:

    if L > 0 and S > 2L:      枠 → ワーカー 0x10073ef0(S < 64 なら直接1スレッド)
    elif fpip->flag & 0x40 and w <= fpip->max_w and h <= fpip->max_h:
        table[0x48](obj, 0,0,w,h, Y,Cb,Cr, 4096, 0);  fpip+0xF4 = 1   ; 6バイト画素
    else:
        table[0x48](obj, 0,0,w,h, Y,Cb,Cr, 4096, 2);  fpip+0xF4 = 0   ; 8バイト画素

主張:

  1. **枠のワーカーは2値**。`[L, w-L) × [L, h-L)` の内側だけ a = 0、残りは
     a = 4096。アンチエイリアスは無い(円・多角形と違って座標が画素の格子に
     揃うので要らない)。実バイト列と全画素一致。
  2. **枠になる条件は `S > 2L` で、寸法 w/h ではなく `サイズ` と比べる。**
     縦横比で短くなった辺では `2L >= h` でも枠の判定は通り、そのとき内側の
     範囲が空になって全面が塗られる(= 結果として塗りつぶしと同じ画素)。
  3. **`背景` もこの判定を受ける。** `ライン幅` を `サイズ/2` 未満にすると、
     フレーム全体の大きさの**額縁**になる。`サイズ` は寸法に使われないのに
     この判定と、共通の前処理の「`サイズ` か縦横比で寸法が 0 になったら
     描かない」(`縦横比` ±100 で消える)には効く。
  4. **塗りつぶしは `table[0x48]` の矩形クリア1回で、ワーカーを使わない。**
     `fpip->flag & 0x40`(パイプラインが「次の枠が `標準描画`/`拡張描画`/
     `パーティクル出力`」= 間にフィルタ効果が無いときに立てる、
     [`layer_scan.md` §3](../common/layer_scan.md))で、かつフレームの最大
     サイズに収まるなら**アルファの無い6バイト画素**で作る(`+0xF4 = 1`)。
     不透明な矩形なのでアルファは要らない、という最適化。ただし最大サイズと
     比べるのはレジスタに残った**`サイズ`×縦横比の寸法**で、`背景` が実際に塗る
     フレームの寸法ではない(`背景` は `サイズ` が最大フレームより大きいだけで
     8バイト画素になる)。
  5. **範囲外の番号(負、7 以上)は `背景` と同じ**(番号 != 2 の側)。

Run via main.py:
    uv run main.py inspect/figure/verify_rectangle.py
"""

from tools.filter_sandbox import FilterSandbox
from tools.pe_image import PEImage

LOADER = 0x10073470
W_FRAME = 0x10073EF0
W_CIRCLE = 0x10073D20
W_POLY = 0x10074000
G_SIZE = 0x101E48BC
G_LINE = 0x101E48AC
G_Y, G_CB, G_CR = 0x101E48B8, 0x101E48A8, 0x101E48B0
G_MAXW, G_MAXH = 0x10196748, 0x101920E0
COLOR = (1500, -400, 900)
COLORREF = 0x00336699


def frame_ref(w, h, L):
    return {(x, y): 0 if (L <= x < w - L and L <= y < h - L) else 0x1000 for y in range(h) for x in range(w)}


def loader_case(img, kind, S, L, aspect, frame=(320, 180), flag=0, maxwh=(1920, 1080), cap=(200, 200)):
    fs = FilterSandbox(img, cap[0], cap[1], scratch_size=0x200000)
    fs.set32(G_MAXW, cap[0])
    fs.set32(G_MAXH, cap[1])
    fs.fpip_set(0x00, flag)
    fs.fpip_set(0x0C, frame[0])
    fs.fpip_set(0x10, frame[1])
    fs.fpip_set(0x14, maxwh[0])
    fs.fpip_set(0x18, maxwh[1])
    fs.fpip_set(0xF4, 0x77)
    for va in (W_FRAME, W_CIRCLE, W_POLY):
        fs.stub(va, nargs=4)
    name = fs.put_str("")
    ret = fs.call(LOADER, [name, kind & 0xFFFFFFFF, COLORREF, S, L, aspect & 0xFFFFFFFF, 1, fs.fp, fs.fpip])
    return fs, ret


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    print("--- 1. 枠のワーカー 0x10073ef0(全画素) ---")
    for w, h, L, th in ((40, 30, 5, 1), (40, 30, 1, 4), (33, 17, 8, 8), (20, 20, 10, 2), (64, 9, 3, 16)):
        fs = FilterSandbox(img, w, h)
        fs.set32(G_LINE, L)
        for g, v in zip((G_Y, G_CB, G_CR), COLOR):
            fs.sb.put_words(g, [v])
        fs.cv.fill_random(seed=w * h + L)
        fs.run_threads(W_FRAME, th)
        ref = frame_ref(w, h, L)
        bad = [p for p in ref if fs.cv.pixel(*p) != [*COLOR, ref[p]]]
        alphas = {fs.cv.pixel(*p)[3] for p in ref}
        check(f"{w}x{h} L={L} threads={th}: 内側 [L,w-L)x[L,h-L) だけ a=0、他は 4096。中間値なし",
              not bad and alphas <= {0, 0x1000}, f"{len(bad)} 画素ずれ" if bad else "")

    print("\n--- 2./3./5. ローダの分岐(背景 = 0 / 四角形 = 2 / 範囲外) ---")
    rows = []
    for kind, S, L, aspect in ((2, 100, 4000, 0), (2, 100, 10, 0), (2, 100, 50, 0), (2, 100, 49, 0),
                               (2, 100, 10, 500), (2, 100, 30, -800),
                               (0, 100, 4000, 0), (0, 100, 10, 0), (0, 100, 50, 0), (0, 4000, 10, 0),
                               (0, 100, 4000, 1000), (0, 0, 4000, 0),
                               (7, 100, 4000, 0), (-1, 100, 10, 0)):
        fs, ret = loader_case(img, kind, S, L, aspect)
        frame = fs.multi_thread_calls() + [("direct",) + a[:3] for a in fs.calls_to(W_FRAME)]
        clear = fs.table_calls(0x48)
        wh = (fs.fpip_get(0xB4), fs.fpip_get(0xB8))
        rows.append((kind, S, L, aspect, ret, wh, frame, clear, fs.fpip_get(0xF4)))
        what = "枠" if frame else ("塗り" if clear else "なし")
        print(f"  番号={kind:<2} S={S:<4} L={L:<4} 縦横比={aspect:<5}: ret={ret} w×h={wh}  {what}"
              + (f"  clear(flag={clear[0][9]}, a={clear[0][8]:#x})" if clear else ""))

    def row(kind, S, L, aspect):
        return next(r for r in rows if r[:4] == (kind, S, L, aspect))

    r = row(2, 100, 4000, 0)
    check("四角形 S=100 L=4000: 寸法 100×100、矩形クリア1回(フラグ 2 = 8バイト、塗り a = 4096)、+0xF4 = 0",
          r[4] == 1 and r[5] == (100, 100) and len(r[7]) == 1 and r[7][0][9] == 2 and r[7][0][8] == 0x1000
          and r[7][0][:5] == (fs.cv.image, 0, 0, 100, 100) and r[8] == 0 and not r[6])
    y, cb, cr = (r[7][0][i] for i in (5, 6, 7))
    check("  塗り色は 0x1006fed0 で変換した (Y, Cb, Cr)(グローバル 0x101e48b8/a8/b0 の値)",
          [y & 0xFFFF, cb & 0xFFFF, cr & 0xFFFF] == [v & 0xFFFF for v in fs.sb.words(G_Y, 1) + fs.sb.words(G_CB, 1)
                                                     + fs.sb.words(G_CR, 1)])
    r = row(2, 100, 10, 0)
    check("四角形 S=100 L=10: S > 2L → 枠のワーカーを exec_multi_thread_func で(S >= 64)",
          r[6] and r[6][0][0] == W_FRAME and not r[7])
    check("四角形 S=100 L=50: S > 2L が偽 → 塗りつぶし", not row(2, 100, 50, 0)[6] and row(2, 100, 50, 0)[7])
    check("四角形 S=100 L=49: 枠", bool(row(2, 100, 49, 0)[6]))
    r = row(2, 100, 10, 500)
    check("四角形 縦横比=+50.0: w = 50, h = 100(寸法に焼き込む)", r[5] == (50, 100) and r[6])
    r = row(2, 100, 30, -800)
    check("四角形 縦横比=-80.0 L=30: h = 20 < 2L でも S=100 > 60 なので枠の側へ(内側が空 → 全面 a=4096)",
          r[5] == (100, 20) and r[6])
    if r[6]:
        ref = frame_ref(100, 20, 30)
        check("  frame_ref(100, 20, 30) は全画素 4096 ―― 塗りつぶしと同じ見た目", set(ref.values()) == {0x1000})
    r = row(0, 100, 4000, 0)
    check("背景: 寸法 = フレーム(fpip+0x0C/+0x10 = 320×180)、塗りつぶし", r[5] == (320, 180) and r[7] and not r[6])
    r = row(0, 100, 10, 0)
    check("背景 S=100 L=10: **枠になる**(フレーム大の額縁)", r[5] == (320, 180) and bool(r[6]))
    check("背景 S=4000 L=10: S は寸法に効かない(やはり 320×180)", row(0, 4000, 10, 0)[5] == (320, 180))
    check("背景 縦横比=+100.0: 共通の前処理で w = 0 → 描かずに 0 を返す", row(0, 100, 4000, 1000)[4] == 0)
    check("背景 S=0: 0 を返す", row(0, 0, 4000, 0)[4] == 0)
    check("番号 7 / -1: 背景と同じ(フレーム大)", row(7, 100, 4000, 0)[5] == (320, 180)
          and row(-1, 100, 10, 0)[5] == (320, 180) and row(-1, 100, 10, 0)[6])

    small = [r for r in rows if r[:4] == (2, 100, 10, 0)]
    fs, _ = loader_case(img, 2, 40, 5, 0)
    check("S < 64 なら枠のワーカーを直接 (0, 1, fp, fpip) で呼ぶ(マルチスレッドを使わない)",
          [tuple(a[:4]) for a in fs.calls_to(W_FRAME)] == [(0, 1, fs.fp, fs.fpip)] and not fs.multi_thread_calls()
          and small)

    print("\n--- 4. 6バイト画素の塗りつぶし(fpip->flag & 0x40) ---")
    for flag, maxwh, kind, exp in ((0x40, (1920, 1080), 2, (0, 1)), (0x40, (1920, 1080), 0, (0, 1)),
                                   (0x00, (1920, 1080), 2, (2, 0)), (0x40, (99, 1080), 2, (2, 0)),
                                   (0x40, (1920, 99), 2, (2, 0)), (0x40, (100, 100), 2, (0, 1))):
        fs, ret = loader_case(img, kind, 100, 4000, 0, flag=flag, maxwh=maxwh)
        c = fs.table_calls(0x48)
        check(f"flag={flag:#04x} max={maxwh} 番号={kind}: table[0x48] のフラグ {exp[0]}、+0xF4 = {exp[1]}",
              len(c) == 1 and c[0][9] == exp[0] and fs.fpip_get(0xF4) == exp[1])
    fs, _ = loader_case(img, 2, 100, 10, 0, flag=0x40)
    check("枠(ワーカー)のときは flag & 0x40 でも 6バイトにしない(+0xF4 は書かない = 呼ぶ前の値のまま)",
          not fs.table_calls(0x48) and fs.fpip_get(0xF4) == 0x77)
    for S, exp in ((150, 2), (50, 0)):
        fs, _ = loader_case(img, 0, S, 4000, 0, frame=(64, 36), flag=0x40, maxwh=(100, 100))
        c = fs.table_calls(0x48)
        check(f"背景 フレーム 64×36・最大 100×100・S={S}: 比べるのは `サイズ` 由来の寸法 → フラグ {exp}"
              f"(塗る矩形はフレーム大 64×36)",
              len(c) == 1 and c[0][9] == exp and c[0][3:5] == (64, 36))

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
