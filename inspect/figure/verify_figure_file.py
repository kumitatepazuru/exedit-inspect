"""画像の図形 ―― `figure` フォルダの PNG / `*パス` / `*tempbuffer` / `:N`(シーン)。

ローダ `0x10073470` は第1引数(図形名)が空でなければ組み込み図形を使わず、
画像を1枚オブジェクトバッファへ読み込んでから**色を塗り直す**:

    名前               パス                                    読み込み
    ---------------    -------------------------------------   ---------------------------
    ":N" (1<=N<50)     ―                                       シーン N を描いて写す(下記)
    "*"                ―                                       return 0
    "*xxx"             wsprintfA("%s", "xxx")                  "tempbuffer" なら 0x1005e0e0、
    それ以外           wsprintfA("%s%s.png", <figure>, 名前)   それ以外は table[0x38]

`lstrcmpiA(path, "tempbuffer")` なので大小文字は無視、`*` の無い `tempbuffer`
はフォルダの `tempbuffer.png` になる。画像が w×h(どちらも非0)で取れたら、
`色を塗るか`(第7引数。`図形` は常に 1)が立っていれば:

    四隅の y の和 < 0x2000(平均が 50% 未満 = 背景が暗い):
        0x10073bc0:  (y, cb, cr, a) ← (色Y, 色Cb, 色Cr, y)          ; 輝度がアルファ
    それ以外(背景が明るい):
        0x10073c70:  (y, cb, cr, a) ← (色Y, 色Cb, 色Cr, 4096 - y)   ; 反転した輝度がアルファ

**元のアルファも色差も捨てる** ―― PNG の透明度ではなく**明るさ**が形になる。
シーン `:N` だけは別のワーカー `0x10073b00` で `a ← (y * a) >> 12`(輝度 × 元の
アルファ)。最後に描画側の拡大率と縦横比を書く:

    fpip+0xE0 = min(trunc((S<<16)/w), trunc((S<<16)/h))     ; 長い辺が S 画素になる拡大率
    fpip+0xE4 = trunc((縦横比<<16)/1000)                     ; 縦横比(Q16)
    fpip+0xF4 = 0

主張:

  1. 名前 → パス/読み込み先の表(上)。`"*"` と `":0"`/`":50"`/`":abc"` は 0 を返す。
     失敗して 0 を返すとき、オブジェクトの寸法 `+0xB4`/`+0xB8` は共通の前処理が
     書いた「`サイズ` × 縦横比」の値のまま残る(0 に戻すのは前処理で
     弾かれたときだけ)。
  2. 色の塗り直しワーカー3本の式(全画素・ランダム入力で実バイト列と一致)。
     書くのは常に4ワード全部で、`y`/`cb`/`cr` は図形の色に**置き換わる**。
  3. 四隅の規則: `0x2000` ちょうどで明るい側。四隅以外の画素は判定に効かない。
  4. **組み込み図形と違い、画像はオブジェクトの寸法を `サイズ` にしない。**
     画像は元の画素数のまま置かれ、`サイズ` は `fpip+0xE0` の拡大率で
     描画時に効く。縦横比も `+0xE4` へ渡すだけ。ただし共通の前処理
     (`サイズ`・縦横比で寸法が 0 なら 0 を返す)は画像でも先に走る。
  5. `色を塗るか` = 0 なら画像はそのまま(ワーカーを呼ばない)。
  6. `:N` は `0x1002b980(N, &w, &h, fpip)` で寸法を取り、`0x1002ba00(N)` が
     真なら8バイト画素(`0x1002a830` + 転送 `0x13000003`)、偽なら6バイト画素
     (`0x1002a770` + `0x13000002`)で写す。`:N` を書くのは `マスク` と
     `ディスプレイスメントマップ` の UI だけで、`図形` の UI は書かない
     (`verify_ui.py`)。

Run via main.py:
    uv run main.py inspect/figure/verify_figure_file.py
"""

import random

from tools.cints import msvc_div
from tools.filter_sandbox import FilterSandbox
from tools.pe_image import PEImage

LOADER = 0x10073470
W_SCENE, W_DARK, W_LIGHT = 0x10073B00, 0x10073BC0, 0x10073C70
W_FRAME, W_CIRCLE, W_POLY = 0x10073EF0, 0x10073D20, 0x10074000
TEMPBUF_TO_OBJ = 0x1005E0E0
ATOI = 0x100918AB
SCENE_SIZE, SCENE_ALPHA = 0x1002B980, 0x1002BA00
SCENE_RENDER8, SCENE_RENDER6 = 0x1002A830, 0x1002A770
BLIT = 0x10081B40
G_FOLDER = 0x101E47A0
G_Y, G_CB, G_CR = 0x101E48B8, 0x101E48A8, 0x101E48B0
G_MAXW, G_MAXH = 0x10196748, 0x101920E0
FOLDER = "C:\\aviutl\\figure\\"
COLOR = (1234, -321, 456)
SCENE_BUF = 0x00ABC000


def s16(v):
    v &= 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


def setup(img, cap=(96, 96)):
    fs = FilterSandbox(img, cap[0], cap[1], scratch_size=0x200000)
    fs.set32(G_MAXW, cap[0])
    fs.set32(G_MAXH, cap[1])
    fs.sb.write(G_FOLDER, FOLDER.encode("cp932") + b"\x00")
    for va in (W_FRAME, W_CIRCLE, W_POLY):
        fs.stub(va, nargs=4)
    return fs


def load_case(img, name, image=None, S=100, aspect=0, recolor=1, tmp=None, scene=None):
    """image = (w, h, {(x,y): px}) を table[0x38] が返す画像。"""
    fs = setup(img)
    log = {}

    def table38(sb, a):
        log.setdefault("load", []).append(sb.cstr(a[1]))
        if image is None:
            return 0
        w, h, px = image
        sb.u32(a[2], w)
        sb.u32(a[3], h)
        for (x, y), v in px.items():
            sb.put_words(fs.cv.addr(fs.cv.index(x, y)), v)
        return 1
    fs.table_stub(0x38, table38)

    def tb(sb, a):
        log.setdefault("tmp", []).append(a[0])
        sb.u32(a[1], tmp[0] if tmp else 0)
        sb.u32(a[2], tmp[1] if tmp else 0)
        return 1
    fs.stub(TEMPBUF_TO_OBJ, tb, nargs=3)
    fs.stub(ATOI, lambda sb, a: _atoi(sb.cstr(a[0])), nargs=1)

    def ssize(sb, a):
        log.setdefault("scene", []).append(a[0])
        sb.u32(a[1], scene[0] if scene else 0)
        sb.u32(a[2], scene[1] if scene else 0)
    fs.stub(SCENE_SIZE, ssize, nargs=4)
    fs.stub(SCENE_ALPHA, lambda sb, a: scene[2] if scene else 0, nargs=1)
    fs.stub(SCENE_RENDER8, lambda sb, a: SCENE_BUF, nargs=5)
    fs.stub(SCENE_RENDER6, lambda sb, a: SCENE_BUF, nargs=5)
    fs.stub(BLIT, nargs=10)
    fs.fpip_set(0x11C, 5)
    nva = fs.put_str(name)
    ret = fs.call(LOADER, [nva, 0, 0x00FFFFFF, S, 4000, aspect & 0xFFFFFFFF, recolor, fs.fp, fs.fpip])
    return fs, ret, log


def _atoi(s):
    import re
    m = re.match(r"\s*([+-]?\d+)", s)
    return int(m.group(1)) & 0xFFFFFFFF if m else 0


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    print(f"文字列: 0x100adc68 = {img.cstr(0x100ADC68)!r}  0x1009d880 = {img.cstr(0x1009D880)!r}  "
          f"0x100a7784 = {img.cstr(0x100A7784)!r}")
    flat = (8, 6, {(x, y): [0, 0, 0, 4096] for x in range(8) for y in range(6)})

    print("\n--- 1. 名前 → パス ---")
    for name, exp_path, exp_kind in (("ハート", FOLDER + "ハート.png", "load"), ("*D:\\pic\\a.png", "D:\\pic\\a.png", "load"),
                                     ("*tempbuffer", "tempbuffer", "tmp"), ("*TempBuffer", "TempBuffer", "tmp"),
                                     ("tempbuffer", FOLDER + "tempbuffer.png", "load")):
        fs, ret, log = load_case(img, name, image=flat, tmp=(10, 10))
        check(f"{name!r:<18} → wsprintfA {fs.printed[-1:]!r}、{'tempbuffer(0x1005e0e0)' if exp_kind == 'tmp' else 'table[0x38]'}",
              fs.printed[-1:] == [exp_path] and (exp_kind in log) and (("load" in log) == (exp_kind == "load")) and ret == 1)
    fs, ret, log = load_case(img, "*tempbuffer", tmp=(12, 10))
    check("'*tempbuffer' も画像ファイルと同じ後始末: 塗り直し(四隅が 0 なので暗い背景 0x10073bc0)と拡大率",
          ret == 1 and [c[0] for c in fs.multi_thread_calls()] == [W_DARK]
          and fs.fpip_get(0xE0) == min((100 << 16) // 12, (100 << 16) // 10))
    fs, ret, log = load_case(img, "*", image=flat)
    check("'*' だけ: 何も読まずに 0", ret == 0 and not log and not fs.printed)
    for name in (":0", ":50", ":abc", ":-3"):
        fs, ret, log = load_case(img, name, scene=(40, 30, 1))
        check(f"{name!r}: atoi が [1, 50) の外 → シーンを見ずに 0", ret == 0 and "scene" not in log)
    for name, kw in (("*nothing.png", dict(image=None)), ("*", dict(image=flat)), (":0", dict(scene=(40, 30, 1)))):
        fs, ret, log = load_case(img, name, S=90, aspect=300, **kw)
        wh = (fs.fpip_get(0xB4), fs.fpip_get(0xB8))
        check(f"{name!r} で失敗(0 を返す)しても +0xB4/+0xB8 は前処理の寸法 (63, 90) のまま ―― 0 に戻さない",
              ret == 0 and wh == (63, 90), f"{wh}")
    fs, ret, log = load_case(img, "*tempbuffer", tmp=(0, 0))
    check("tempbuffer が 0×0 → 0", ret == 0)

    print("\n--- 2. 色の塗り直しワーカー(全画素・ランダム) ---")
    for worker, label, fn in ((W_DARK, "暗い背景 0x10073bc0: a ← y", lambda p: p[0]),
                              (W_LIGHT, "明るい背景 0x10073c70: a ← 4096 - y", lambda p: 0x1000 - p[0]),
                              (W_SCENE, "シーン 0x10073b00: a ← (y*a) >> 12", lambda p: (p[0] * p[3]) >> 12)):
        for w, h, th in ((17, 9, 1), (16, 16, 5), (7, 3, 8)):
            fs = setup(img, cap=(w, h))
            for g, v in zip((G_Y, G_CB, G_CR), COLOR):
                fs.sb.put_words(g, [v])
            src = fs.cv.fill_random(seed=w * 31 + h + worker, lo=-6000, hi=9000)
            fs.run_threads(worker, th)
            bad = []
            for y in range(-fs.cv.slack, h + fs.cv.slack):
                for x in range(fs.cv.pitch):
                    p = src[fs.cv.index(x, y)]
                    exp = [*COLOR, s16(fn(p))] if (0 <= y < h and x < w) else p
                    if fs.cv.pixel(x, y) != exp:
                        bad.append((x, y))
            check(f"{label}  {w}x{h} threads={th}(y/cb/cr = 色、画像の外は無傷)", not bad, f"{len(bad)} 画素ずれ" if bad else "")

    print("\n--- 3. 四隅の規則 ---")
    def corners(vals, inner=0):
        w, h = 8, 6
        px = {(x, y): [inner, 100, -100, 4096] for x in range(w) for y in range(h)}
        for (x, y), v in zip(((0, 0), (w - 1, 0), (0, h - 1), (w - 1, h - 1)), vals):
            px[(x, y)] = [v, 0, 0, 4096]
        return (w, h, px)
    for vals, inner, exp in (((0, 0, 0, 0), 4096, W_DARK), ((2048, 2048, 2048, 2047), 0, W_DARK),
                             ((2048, 2048, 2048, 2048), 0, W_LIGHT), ((4096, 4096, 0, 0), 0, W_LIGHT),
                             ((8191, 0, 0, 0), 4096, W_DARK), ((4096, 4096, 4096, 4096), 0, W_LIGHT)):
        fs, ret, _ = load_case(img, "x", image=corners(vals, inner))
        got = [c[0] for c in fs.multi_thread_calls()]
        check(f"四隅 y = {vals}(和 {sum(vals)})、内側 y = {inner} → {'暗い背景' if exp == W_DARK else '明るい背景'}",
              got == [exp], f"{[hex(g) for g in got]}")

    print("\n--- 4. 寸法・拡大率・縦横比 ---")
    for S, aspect, (w, h) in ((100, 0, (8, 6)), (100, 300, (8, 6)), (37, -450, (25, 40)), (4000, 0, (3, 2)),
                              (100, 999, (8, 6)), (100, 1000, (8, 6)), (20000, 0, (9, 9))):
        px = {(x, y): [0, 0, 0, 4096] for x in range(w) for y in range(h)}
        fs, ret, _ = load_case(img, "x", image=(w, h, px), S=S, aspect=aspect)
        Sc = min(S, 0x4000)
        ww = Sc if aspect <= 0 else msvc_div((1000 - aspect) * Sc)
        hh = Sc if aspect >= 0 else msvc_div((aspect + 1000) * Sc)
        if ww == 0 or hh == 0:
            check(f"S={S} 縦横比={aspect}: 前処理で寸法 0 → 画像があっても 0", ret == 0)
            continue
        zoom = min((Sc << 16) // w, (Sc << 16) // h)
        e4 = msvc_div(aspect << 16)
        got = (fs.fpip_get(0xB4), fs.fpip_get(0xB8), fs.fpip_get(0xE0), fs.fpip_get(0xE4, signed=True), fs.fpip_get(0xF4))
        check(f"S={S} 縦横比={aspect} 画像 {w}×{h}: 寸法 = 画像のまま、+0xE0 = {zoom:#x}、+0xE4 = {e4}、+0xF4 = 0",
              ret == 1 and got == (w, h, zoom, e4, 0), f"{got}")

    print("\n--- 5. 色を塗るか = 0 ---")
    fs, ret, _ = load_case(img, "x", image=corners((0, 0, 0, 0)), recolor=0)
    check("ワーカーを呼ばない(画像の色とアルファがそのまま残る)、拡大率は書く",
          ret == 1 and not fs.multi_thread_calls() and fs.cv.pixel(3, 3) == [0, 100, -100, 4096]
          and fs.fpip_get(0xE0) == (100 << 16) // 8)

    print("\n--- 6. シーン :N ---")
    for alpha, render, mode in ((2, SCENE_RENDER8, 0x13000003), (0, SCENE_RENDER6, 0x13000002)):
        fs, ret, log = load_case(img, ":7", scene=(40, 30, alpha))
        r = fs.calls_to(render)
        b = fs.calls_to(BLIT)
        check(f"':7' アルファ {'あり' if alpha else 'なし'}: 0x1002b980(7, &w, &h, fpip) → "
              f"0x{render:08x}(fp+0xE4, 40, 30, fpip+0x11C+1, 0) → 転送 {mode:#x} → ワーカー 0x10073b00",
              ret == 1 and log["scene"] == [7] and r and tuple(r[0][1:5]) == (40, 30, 6, 0)
              and b and tuple(b[0][:10]) == (fs.cv.image, 0, 0, SCENE_BUF, 0, 0, 40, 30, 0, mode)
              and [c[0] for c in fs.multi_thread_calls()] == [W_SCENE]
              and (fs.fpip_get(0xB4), fs.fpip_get(0xB8)) == (40, 30))
    fs, ret, log = load_case(img, ":7", scene=(0, 30, 2))
    check("シーンの寸法が 0 → 0", ret == 0)
    from tools.find_insn import search, function_start
    writers = sorted({function_start(img, i.address) for i in search(img, r"^mov byte ptr \[\w+\], 0x3a$")})
    check(f"':' を図形名に書くのは 0x10020010(ディスプレイスメントマップ.WndProc)と 0x10069d70(マスク.WndProc)だけ",
          writers == [0x10020010, 0x10069D70], f"{[hex(w) for w in writers]}")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
