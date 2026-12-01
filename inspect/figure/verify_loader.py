"""`図形` の `func_proc` `0x100743e0` と図形ローダ `0x10073470` の前処理・分岐。

`func_proc` は24命令の中継だけで、ローダを1回呼んでその戻り値を返す:

    return 0x10073470(ex_data+8 /*名前*/, ex_data[0] /*番号*/, ex_data[1] /*色*/,
                      track[0] /*サイズ*/, track[2] /*ライン幅*/, track[1] /*縦横比*/,
                      1 /*色を塗るか*/, fp, fpip);

ローダの共通の前処理(図形の種類によらず最初に走る):

    fpip+0xB4 = fpip+0xB8 = 0
    if (S <= 0 || L <= 0) return 0;
    S = min(S, 0x4000);  if (L > 0x4000) L = 0;          → グローバル 0x101e48bc / 0x101e48ac
    w = h = S;
    if (縦横比 < 0) h = trunc((縦横比 + 1000) * S / 1000);
    if (縦横比 > 0) w = trunc((1000 - 縦横比) * S / 1000);
    if (w == 0 || h == 0) return 0;
    w = min(w, 最大キャンバス幅 [0x10196748]);  h = min(h, 最大キャンバス高 [0x101920e0]);
    fpip+0xB4 = w;  fpip+0xB8 = h;
    0x1006fed0(&Y, &Cb, &Cr, 色)                             → 0x101e48b8 / a8 / b0

組み込み図形(名前が空)の分岐:

    番号 1(円)       : 寸法そのまま。ワーカー 0x10073d20。+0xF4 = 0。+0xE0/+0xE4 は書かない
    番号 3..6(多角形): w = h = min(S, 最大)(縦横比を寸法に入れない)。頂点数
                        0x101e4798 = 3 / 5 / 6 / 10。ワーカー 0x10074000。
                        +0xE4 = trunc((縦横比<<16)/1000)、+0xF4 = 0。+0xE0 は書かない
    それ以外          : verify_rectangle.py
    ワーカーは S < 64 なら直接 (0, 1, fp, fpip)、それ以外は exec_multi_thread_func

主張:

  1. `func_proc` の引数の並び(上)。**トラックバーの順は サイズ / 縦横比 /
     ライン幅 だが、ローダへは サイズ / ライン幅 / 縦横比 の順で渡す。**
  2. 前処理の式。縦横比 -1000..1000 の全 2001 通り × 複数のサイズで、寸法が
     `msvc_div`(= 0方向切り捨ての /1000)と一致する。`縦横比` は**短くなる側の
     辺だけ**を縮め、長い側は常に S。
  3. `ライン幅 > 0x4000` は 0 = 「穴なし」に読み替える。`部分フィルタ`・
     `マスク`/`ディスプレイスメントマップ` がローダへ `0x10000` を渡しているのは
     これを使って塗りつぶしを指定するため。一方 `ライン幅 = 0`(トラックバーの
     下限)は**図形そのものが消える**(0 を返す)。
  4. `色` は COLORREF(`0x00BBGGRR`、R が下位バイト)。
  5. 組み込み図形の分岐(上)。多角形だけ縦横比を描画側(`+0xE4`)に任せる。

Run via main.py:
    uv run main.py inspect/figure/verify_loader.py
"""

from tools.cints import c_div, msvc_div
from tools.disasm import disasm_range
from tools.filter_sandbox import FilterSandbox
from tools.pe_image import PEImage

FUNC_PROC = 0x100743E0
LOADER = 0x10073470
W_CIRCLE, W_POLY, W_FRAME = 0x10073D20, 0x10074000, 0x10073EF0
COLOR_SPLIT = 0x1006FED0
G_SIZE, G_LINE, G_N = 0x101E48BC, 0x101E48AC, 0x101E4798
G_Y, G_CB, G_CR = 0x101E48B8, 0x101E48A8, 0x101E48B0
G_MAXW, G_MAXH = 0x10196748, 0x101920E0


class Loader:
    """1つの FilterSandbox でローダを何度も呼ぶ(呼ぶたびに記録と fpip を戻す)。"""

    def __init__(self, img, maxwh=(1920, 1080)):
        self.fs = fs = FilterSandbox(img, 16, 16)
        fs.set32(G_MAXW, maxwh[0])
        fs.set32(G_MAXH, maxwh[1])
        fs.fpip_set(0x0C, 640)
        fs.fpip_set(0x10, 360)
        for va in (W_CIRCLE, W_POLY, W_FRAME):
            fs.stub(va, nargs=4)
        self.empty = fs.put_str("")

    def __call__(self, kind, S, L, aspect, color=0xFFFFFF, recolor=1):
        fs = self.fs
        fs.sb.calls.clear()
        for off, v in ((0xB4, 0x5555), (0xB8, 0x5555), (0xE0, 0xE0E0), (0xE4, 0xE4E4), (0xF4, 0xF4F4)):
            fs.fpip_set(off, v)
        for g in (G_SIZE, G_LINE, G_N):
            fs.set32(g, 0xDEAD)
        ret = fs.call(LOADER, [self.empty, kind & 0xFFFFFFFF, color, S & 0xFFFFFFFF, L & 0xFFFFFFFF,
                               aspect & 0xFFFFFFFF, recolor, fs.fp, fs.fpip])
        return ret

    def get(self, off, signed=False):
        return self.fs.fpip_get(off, signed)


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    print("--- 1. func_proc 0x100743e0 ---")
    fs = FilterSandbox(img, 8, 8)
    fs.track_set([123, -456, 789])
    fs.ex_u32(0, 4)
    fs.ex_u32(4, 0x00C0FFEE)
    fs.ex_write(8, "ハート".encode("cp932") + b"\x00")
    fs.stub(LOADER, lambda sb, a: 0x5A, nargs=9)
    ret = fs.call(FUNC_PROC, [fs.fp, fs.fpip])
    args = fs.calls_to(LOADER)
    exp = (fs.ex_data + 8, 4, 0x00C0FFEE, 123, 789, (-456) & 0xFFFFFFFF, 1, fs.fp, fs.fpip)
    check("0x10073470(ex+8, ex[0], ex[1], track[0], track[2], track[1], 1, fp, fpip) を1回",
          len(args) == 1 and tuple(args[0][:9]) == exp, f"{[hex(v) for v in args[0][:9]]}")
    check("戻り値はローダの戻り値そのまま", ret == 0x5A)
    body = [i for i, _ in disasm_range(img, FUNC_PROC, 0x33, resolve=False)]
    check(f"func_proc は {len(body)} 命令(call 1回 + ret)", body[-1].mnemonic == "ret"
          and sum(i.mnemonic == "call" for i in body) == 1, f"{len(body)}")

    L = Loader(img)
    print("\n--- 2. 前処理: サイズ/ライン幅の早期 return とクランプ ---")
    for S, Lw in ((0, 4000), (-5, 4000), (100, 0), (100, -1)):
        ret = L(2, S, Lw, 0)
        check(f"S={S} L={Lw}: 0 を返し、寸法 0×0、色変換も呼ばない",
              ret == 0 and L.get(0xB4) == 0 and L.get(0xB8) == 0 and not L.fs.sb.calls)
    for S, Lw, gS, gL in ((0x4000, 0x4000, 0x4000, 0x4000), (0x4001, 0x4001, 0x4000, 0), (99999, 0x10000, 0x4000, 0),
                          (100, 4000, 100, 4000)):
        L(1, S, Lw, 0)
        check(f"S={S:#x} L={Lw:#x} → グローバル S={L.fs.get32(G_SIZE):#x}、L={L.fs.get32(G_LINE):#x}",
              L.fs.get32(G_SIZE) == gS and L.fs.get32(G_LINE) == gL)

    print("\n--- 2. 前処理: 縦横比 → 寸法(全 2001 通り) ---")
    for S in (1, 7, 100, 999, 4000):
        bad = []
        for a in range(-1000, 1001):
            ret = L(2, S, 4000, a)
            w = S if a <= 0 else msvc_div((1000 - a) * S)
            h = S if a >= 0 else msvc_div((a + 1000) * S)
            assert w == (S if a <= 0 else c_div((1000 - a) * S, 1000))
            assert h == (S if a >= 0 else c_div((a + 1000) * S, 1000))
            if w == 0 or h == 0:
                ok = ret == 0 and (L.get(0xB4), L.get(0xB8)) == (0, 0)
            else:       # 最大キャンバス(このテストでは 1920×1080)で各辺をクランプ
                ok = ret == 1 and (L.get(0xB4), L.get(0xB8)) == (min(w, 1920), min(h, 1080))
            if not ok:
                bad.append((a, ret, L.get(0xB4), L.get(0xB8), w, h))
        zero = [a for a in range(-1000, 1001) if (msvc_div((1000 - a) * S) if a > 0 else S) == 0
                or (msvc_div((a + 1000) * S) if a < 0 else S) == 0]
        check(f"S={S:<4}: 四角形の寸法 = (縦横比>0 なら trunc((1000-a)S/1000), S) / (縦横比<0 なら S, trunc((a+1000)S/1000))。"
              f"寸法 0 で 0 を返すのは {len(zero)} 通り", not bad, f"{bad[:3]}")
    Lm = Loader(img, maxwh=(300, 200))
    Lm(2, 500, 4000, 0)
    check("最大キャンバス 300×200 で S=500: 寸法 300×200(各辺を独立にクランプ ―― 正方形が長方形になる)",
          (Lm.get(0xB4), Lm.get(0xB8)) == (300, 200))

    print("\n--- 3. ライン幅の読み替えと呼び手の 0x10000 ---")
    for va, who in ((0x1006DB59, "部分フィルタ"), (0x10068AC7, "マスク/ディスプレイスメントマップ(0x10068a50)")):
        insn = next(disasm_range(img, va, 8, resolve=False))[0]
        check(f"{who}: {insn.address:#x} `{insn.mnemonic} {insn.op_str}` = ローダの第5引数(ライン幅)",
              insn.mnemonic == "push" and insn.op_str == "0x10000")

    print("\n--- 4. 色は COLORREF ---")
    Lc = Loader(img)
    ys = {}
    for name, c in (("R", 0x0000FF), ("G", 0x00FF00), ("B", 0xFF0000)):
        Lc(2, 50, 4000, 0, color=c)
        ys[name] = Lc.fs.sb.words(G_Y, 1)[0]
    print(f"  色 0x0000ff / 0x00ff00 / 0xff0000 の Y = {ys['R']} / {ys['G']} / {ys['B']}  "
          f"(BT.601: 0.299 / 0.587 / 0.114 × 4096 = {0.299 * 4096:.0f} / {0.587 * 4096:.0f} / {0.114 * 4096:.0f})")
    check("下位バイトが R、上位バイトが B(0x00BBGGRR)",
          abs(ys["R"] - 0.299 * 4096) < 4 and abs(ys["G"] - 0.587 * 4096) < 4 and abs(ys["B"] - 0.114 * 4096) < 4)
    Lc.fs.stub(COLOR_SPLIT, nargs=4)
    Lc(2, 50, 4000, 0, color=0x123456)
    check("0x1006fed0(0x101e48b8, 0x101e48a8, 0x101e48b0, 色) ―― (Y*, Cb*, Cr*, 色)",
          [tuple(a[:4]) for a in Lc.fs.calls_to(COLOR_SPLIT)] == [(G_Y, G_CB, G_CR, 0x123456)])

    print("\n--- 5. 組み込み図形の分岐 ---")
    fs = L.fs
    for S, direct in ((63, True), (64, False)):
        L(1, S, 4000, 300)
        w, h = msvc_div(700 * S), S
        call = [tuple(a[:4]) for a in fs.calls_to(W_CIRCLE)]
        mt = fs.multi_thread_calls()
        check(f"円 S={S} 縦横比=+30.0: 寸法 {w}×{h}(縦横比を焼き込む)、"
              + ("直接 (0, 1, fp, fpip)" if direct else "exec_multi_thread_func(0x10073d20, fp, fpip)")
              + "、+0xF4 = 0、+0xE0/+0xE4 は書かない",
              (L.get(0xB4), L.get(0xB8)) == (w, h) and L.get(0xF4) == 0
              and L.get(0xE0) == 0xE0E0 and L.get(0xE4) == 0xE4E4
              and (call == [(0, 1, fs.fp, fs.fpip)] and not mt if direct else not call and mt == [(W_CIRCLE, fs.fp, fs.fpip)]))
    for kind, N, name in ((3, 3, "三角形"), (4, 5, "五角形"), (5, 6, "六角形"), (6, 10, "星型")):
        for S, aspect in ((100, -300), (50, 600), (2000, 0)):
            ret = L(kind, S, 4000, aspect)
            e4 = msvc_div(aspect << 16)
            side = min(S, 1080)
            direct = S < 64
            call = [tuple(a[:4]) for a in fs.calls_to(W_POLY)]
            mt = fs.multi_thread_calls()
            ok = (ret == 1 and fs.get32(G_N) == N and (L.get(0xB4), L.get(0xB8)) == (min(S, 1920), side)
                  and L.get(0xE4, signed=True) == e4 and L.get(0xE0) == 0xE0E0 and L.get(0xF4) == 0
                  and (call == [(0, 1, fs.fp, fs.fpip)] and not mt if direct else not call and mt == [(W_POLY, fs.fp, fs.fpip)]))
            check(f"{name}(番号 {kind}) S={S} 縦横比={aspect}: 頂点数 {N}、寸法 {min(S, 1920)}×{side}(縦横比なし)、"
                  f"+0xE4 = {e4}", ok, f"{(L.get(0xB4), L.get(0xB8), L.get(0xE4, True), fs.get32(G_N))}")
    ret = L(6, 100, 4000, 1000)
    check("星型 縦横比=+100.0: 多角形でも前処理の寸法 0 で 0 を返す(+0xE4 に任せる前に弾かれる)", ret == 0)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
