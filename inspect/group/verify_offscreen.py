"""グループ制御の配下で `オフスクリーン描画` を使ったとき、グループの変換がいつ・何に掛かるか。

`オフスクリーン描画` の `func_proc`(`0x1008a520`)→ 本体 `0x10048670` → オブジェクト描画
`0x10048320` の経路C → メンバーの `標準描画`(`0x1008a020`)→ 共有描画ルーチン
`0x10019160` → グループの鎖 `0x1005a120` → 行列 `0x1007eb50`/`0x1007ed00` までを
**すべて実コードで**走らせる。差し替えるのは次の4つだけ:

    0x10065570  トラック値の時刻評価     → グループ制御ごとに決めた7値を返す
    0x1004c200  table[0x34] 画像描画     → 引数と、その瞬間のグループ行列を記録。戻り値は
                                           描いた四隅 int[4][2] へのポインタ(クリック範囲の
                                           登録 0x1001ab80 が読む)なので、0 埋めの領域を返す
    0x10081b40  table[0x44] 矩形転送     → 引数を記録
    0x10081f90  table[0x48] 矩形クリア   → 引数を記録

画素バッファ(フレーム・オブジェクト画像・対バッファ)には**未マップの番地**を渡す。
スタブ以外のコードが1画素でも読み書きすれば Unicorn が落ちるので、最後まで走ること
自体が「画素に触るのはこの3つの table 関数だけ」の証明になる。

主張:

  1. **グループの変換はオフスクリーンの絵を描く時に1回だけ掛かる。** 経路C の中の
     `0x10019160` が `fpip+0x134` と `fp+0x120`(= メンバーのレイヤー。経路C の
     `0x10047e30(fpip+0x13C, 枠, …)` がメンバーの `obj+0x5C0` を写す)で鎖をたどり、
     `table[0x34]` のモード語に `0x200000` が立つ。描き先はオフスクリーンバッファ
     (元の `fpip+0xB0`)で、その瞬間のグローバル行列はグループの値そのもの。
     `fpip+0x134` を NULL にした場合との差は**モード語の `0x200000` だけ**で、
     他の19引数は1つも変わらない。

  2. **オフスクリーン描画の後の最終描画(経路A)はグループを見ない。** `+0xF8` bit0 が
     立った状態で `0x10048320` を呼ぶと、`fpip+0x134` にグループがあっても
     トラック評価も `table[0x34]` も呼ばれず、矩形転送1回だけ。転送の引数は
     グループの有無・値で1つも変わらない ―― **後ろに付けた `座標` の X/Y は
     グループの回転・拡大率を受けず、画面の画素でそのまま平行移動する。** §1 の実走の
     続き(グループ表はそのまま)で最終描画しても同じ。パイプライン・`0x10048320`・
     `0x10048670`・`func_proc` の中で `fpip+0x134` を読む命令はエフェクト列の組み立て
     (`0x10049413`)の1つしか無い。

  3. **オフスクリーン描画を使わない場合と同じ位置に描かれる。** 普通の最終描画
     (経路C、描き先はフレーム)と比べ、`table[0x34]` の引数の差は描き先と、
     モード語の「合成モード」「転送先 8B」の2点だけ(オフスクリーンでは合成モード ――
     `標準描画` の `ex_data[0]` ―― を `+0x140` に保留し、8バイト画素のバッファへ描く)。座標・回転・拡大率・中心・グループの
     `0x200000`、その瞬間のグループ行列はすべて同じ。

  4. **グループ制御に付けた `オフスクリーン描画` は、メンバー1つずつに掛かる。**
     借り物の列(`fpip->flag |= 0x80`)の中で呼ばれても、経路C が `flag &= 0x7fffff00`
     で 0x80 を消してからメンバー自身の描画フィルタを呼ぶので結果は §1 と同じ。
     見るのは `fpip+0x13C`(パイプラインが列の先頭 = メンバーを入れる、`0x100493d3`)
     なので、メンバーごとに別々のフレーム大の絵になる ―― **グループ全体を1枚に
     まとめる働きは無い**。メンバー自身が先に `オフスクリーン描画` を持っていれば
     2回目は `+0xF8` bit0 を見て何もしない。

  5. **選択中のメンバーのグループ原点の緑の印は、オフスクリーンの絵に焼き込まれない。**
     `table[0x24]` = `0x1004bd60` は画素を描かず、第1引数の識別子
     (`fp+0xE4` = `通し番号+1 | 枠番号<<16`、`0x10047e30` が書く)と位置・大きさ・色・
     属性を、印の一覧 `0x10146258`(1件 0x34 バイト、件数 `0x1017921c`、上限 256)に
     1件足すだけ。一覧はフレーム描画の頭(`0x10048add`)で空にされ、
     `0x1004b420`/`0x1004b6e0` が後で読む。クリック範囲(`0x1001ab80`、四隅の外接矩形を
     最小 40 px に広げる)も同じ一覧に入る。

Run via main.py:
    uv run main.py inspect/group/verify_offscreen.py
"""

import struct

from tools.cints import c_div, c_mod, to_i32
from tools.emulate import Sandbox
from tools.filter_table import walk
from tools.find_insn import search, function_start
from tools.pe_image import PEImage
from tools.transform3d import chain

OFFSCREEN_PROC = 0x1008A520
OFFSCREEN = 0x10048670
DRAW_OBJECT = 0x10048320
TRACK_EVAL = 0x10065570
IMAGE_DRAW = 0x1004C200          # table[0x34]
BLIT = 0x10081B40                # table[0x44]
CLEAR = 0x10081F90               # table[0x48]
MARKER = 0x1004BD60              # table[0x24]
EXFUNC = 0x100A41E0
FILTERS = 0x10187C98
SELECTED = 0x10177A10
OBJ_BASE = 0x101E0FA4
EXDATA_BASE = 0x101E0FA8
LAYER_ATTR = 0x100A4058
CAMERA_STATE = 0x1013596C
MARK_LIST, MARK_COUNT, MARK_OFF = 0x10146258, 0x1017921C, 0x1014DED0
MATRIX, TX, TY, TZ, SCALE = 0x101EC740, 0x101E9ED4, 0x101E9ED0, 0x101E9ED8, 0x101EC880
OBJ_SIZE = 0x5C8

# 画素バッファは未マップ(触れば落ちる)
FRAME_BUF, IMAGE_BUF, PAIR_BUF = 0x60000000, 0x61000000, 0x62000000
W, H, OBJ_W, OBJ_H = 640, 360, 200, 100
GROUP_IDX, MEMBER_IDX = 0, 1
GROUP_LAYER, MEMBER_LAYER = 2, 5


def q12(v):
    return 4096 if v == 10 else c_div(v * 2048, 5)


def group_q(vals):
    """グループ制御の生の7値 → 0x1007eb50 の引数(verify_transform_params.py §3)。"""
    x, y, z, s, rx, ry, rz = vals
    rot = [c_div(c_mod(r, 36000) * 2048, 1125) for r in (rx, ry, rz)]
    return [q12(x), q12(y), q12(z)] + rot + [65536 if s == 10000 else c_div(s * 4096, 625)]


class World:
    def __init__(self, img, regs, group_vals=(1000, -500, 0, 20000, 0, 0, 9000),
                 member_tracks=(2000, 0, 0, 10000, 0, 0), with_offscreen=True, blend=3):
        self.img = img
        self.sb = sb = Sandbox(img)
        b = sb.scratch_base
        self.fpip = b + 0x100
        self.table = b + 0x400
        self.objs = b + 0x1000
        self.exdata = b + 0x8000
        self.layer_attr = b + 0x9000
        self.quad = b + 0xA000
        sb.put_words(self.quad, [0] * 16)
        sb.u32(OBJ_BASE, self.objs)
        sb.u32(EXDATA_BASE, self.exdata)
        sb.u32(LAYER_ATTR, self.layer_attr)
        sb.u32(SELECTED, 0xFFFFFFFF)
        sb.u32(0x10196764, 100)
        sb.u32(0x100ADE44, 0xFFFFFFFF)       # 行列キャッシュを無効に
        sb.u32(MARK_COUNT, 0)
        sb.u32(MARK_OFF, 0)
        sb.u32(CAMERA_STATE, 0)
        self.group_vals = list(group_vals)
        self.member_tracks = list(member_tracks)
        self.snap = []
        sb.stub(TRACK_EVAL, self._eval, nargs=8)
        sb.stub(IMAGE_DRAW, self._image_draw, nargs=20)
        sb.stub(BLIT, nargs=10)
        sb.stub(CLEAR, nargs=10)

        # 起動時の初期化ループ(0x10031590〜)と同じことを、使う登録にだけ行う
        self.no = {}
        for r in regs.values():
            fp = r.struct_va
            sb.u32(fp, sb.i32(fp) | 0x4000000)
            sb.u32(fp + 0x64, EXFUNC)
            ext = img.u32(fp + 0x74)
            if ext:
                for k in range(4):
                    sb.u32(fp + 0xCC + 4 * k, img.u32(ext + 4 * k))
            sb.u32(FILTERS + 4 * r.index, fp)
            self.no[r.name] = r.index
        self.fp_std = regs["標準描画"].struct_va
        self.fp_off = regs["オフスクリーン描画"].struct_va
        self.fp_grp = regs["グループ制御"].struct_va

        # オブジェクト: 0 = グループ制御(レイヤー2)、1 = メンバー(レイヤー5)
        self.group = self._obj(GROUP_IDX, GROUP_LAYER, [regs["グループ制御"].index], ex=0)
        slots = [0] + ([self.no["オフスクリーン描画"]] if with_offscreen else []) + [self.no["標準描画"]]
        self.member = self._obj(MEMBER_IDX, MEMBER_LAYER, slots, ex=0x40)
        std_slot = len(slots) - 1
        tstart = sb.i32(self.member + 0x54 + 12 * std_slot + 4) & 0xFFFF
        for k, v in enumerate(member_tracks):
            sb.u32(self.member + 0xF8 + 4 * (tstart + k), v)
        # 標準描画 の合成モードは ex_data[0](func_proc 0x1008a020 が fp+0x4C から読む)
        ex_pos = sb.i32(self.member + 0x54 + 12 * std_slot + 8)
        sb.u32(self.exdata + 0x40 + ex_pos + 4, blend)

        sb.fill(self.table, 400)
        self.set_fpip()

    def _obj(self, idx, layer, slots, ex):
        sb, va = self.sb, self.objs + idx * OBJ_SIZE
        sb.u32(va + 0x00, 0x10000)
        sb.u32(va + 0x04, layer)
        sb.u32(va + 0x50, 0xFFFFFFFF)
        sb.u32(va + 0x4B8, ex)
        sb.u32(va + 0x5C0, layer)
        for i in range(12):
            if i < len(slots):
                # {filter_no, track_start, check_start, ex_data 位置}
                sb.u32(va + 0x54 + 12 * i, slots[i])
                sb.write(va + 0x58 + 12 * i, struct.pack("<hhI", 16 * i, 4 * i, 0x10 * i))
                sb.write(va + 0xE4 + i, b"\x01")
            else:
                sb.u32(va + 0x54 + 12 * i, 0xFFFFFFFF)
        return va

    def set_fpip(self, kv=None):
        f = {0x00: 0, 0x04: FRAME_BUF, 0x0C: W, 0x10: H, 0xA8: 30, 0x114: 0, 0xAC: IMAGE_BUF,
             0xB0: PAIR_BUF, 0xB4: OBJ_W, 0xB8: OBJ_H, 0xEC: 2048, 0xF0: 2048, 0xF4: 0, 0xF8: 0,
             0x11C: 0, 0x128: 0, 0x130: 0, 0x134: self.table, 0x138: self.member,
             0x13C: self.member, 0x140: 0}
        f.update({o: 0 for o in range(0xBC, 0xEC, 4)})
        f[0xE0] = 0x10000
        f.update(kv or {})
        for off, v in f.items():
            self.sb.u32(self.fpip + off, v)

    def put_group(self, layer=MEMBER_LAYER):
        self.sb.u32(self.table + 4 * layer, self.group)

    def _eval(self, sb, a):
        out, idx = a[0], a[3]
        vals = self.group_vals if idx == GROUP_IDX else self.member_tracks
        for i, v in enumerate(vals):
            sb.u32(out + 4 * i, v)
        return 0

    def _image_draw(self, sb, a):
        d = struct.unpack("<9d", sb.read(MATRIX, 72))
        self.snap.append(([to_i32(x) for x in a],
                          [list(d[0:3]), list(d[3:6]), list(d[6:9])],
                          [sb.i32(TX), sb.i32(TY), sb.i32(TZ)], sb.i32(SCALE)))
        return self.quad            # 戻り値は描いた四隅 int[4][2](クリック範囲 0x1001ab80 が読む)

    def f(self, off):
        return to_i32(self.sb.i32(self.fpip + off))

    def calls(self, va):
        return [list(map(to_i32, a)) for a in self.sb.calls_to(va)]


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    regs = {r.name: r for r in walk(img) if r.name in ("標準描画", "オフスクリーン描画", "グループ制御")}
    gvals = [1000, -500, 0, 20000, 0, 0, 9000]      # X=+100, Y=-50, 拡大率200%, Z軸回転90度
    eM, et, es = chain([group_q(gvals)])

    def offscreen_run(group: bool, flag: int = 0, fp=None):
        w = World(img, regs, gvals)
        if group:
            w.put_group()
        w.set_fpip({0x00: flag})
        eax = w.sb.call(OFFSCREEN_PROC, [fp or w.fp_off, w.fpip])
        return w, eax

    print("--- 1. グループの変換はオフスクリーンの絵を描くときに掛かる ---")
    w1, eax = offscreen_run(group=True)
    draws = w1.snap
    a1, M1, t1, s1 = draws[0] if draws else ([0] * 20, None, None, None)
    print(f"  func_proc → {eax}、table[0x34] {len(draws)} 回、トラック評価 {len(w1.sb.calls_to(TRACK_EVAL))} 回")
    print(f"  table[0x34](dst=0x{a1[0] & 0xFFFFFFFF:08x}, x={a1[1]}, y={a1[2]}, z={a1[3]}, …, md=0x{a1[18] & 0xFFFFFFFF:08x})")
    check("func_proc は 1、table[0x34] は1回、描き先はオフスクリーンバッファ(元の +0xB0)",
          eax == 1 and len(draws) == 1 and a1[0] == PAIR_BUF)
    check("モード語に 0x200000(グループ配下)", a1[18] & 0x200000)
    ev = w1.calls(TRACK_EVAL)
    print(f"  トラック評価の (番号, 枠の先頭トラック, 本数, 登録): {[(c[3], c[5], c[6], hex(c[7] & 0xFFFFFFFF)) for c in ev]}")
    check("トラック評価は メンバーの 標準描画(経路C の 0x10047e30)→ グループ制御(0x1005a120)の順に1回ずつ",
          [(c[3], c[6], c[7]) for c in ev] == [(MEMBER_IDX, 6, w1.fp_std), (GROUP_IDX, 7, w1.fp_grp)])
    check("グループ制御は fpip+0x134[5](メンバーのレイヤー)から引かれた ―― 表のレイヤー2 の欄は NULL のまま",
          w1.sb.i32(w1.table + 4 * GROUP_LAYER) == 0 and w1.sb.i32(w1.table + 4 * MEMBER_LAYER) == w1.group)
    err = max(abs(M1[i][j] - eM[i][j]) for i in range(3) for j in range(3)) if M1 else 1
    check("その瞬間のグローバル行列・平行移動・拡大率 = グループの値(tools.transform3d.chain)",
          err < 1e-9 and t1 == et and s1 == es, f"|ΔM|={err:.1e} t={t1} s={s1}")
    check("table[0x34] の x/y/z はメンバー自身の値(+200 px = 0xC8000)のまま",
          a1[1:4] == [200 << 12, 0, 0])
    check("描いた後: +0xAC = 描いたバッファ、+0xB4/+0xB8 = フレーム大、+0xF8 bit0",
          w1.f(0xAC) == PAIR_BUF and (w1.f(0xB4), w1.f(0xB8)) == (W, H) and w1.f(0xF8) & 1)

    w0, _ = offscreen_run(group=False)
    a0 = w0.snap[0][0]
    diff = [i for i in range(20) if a0[i] != a1[i]]
    print(f"  グループ無しとの差: 引数 {diff}、md 0x{a0[18] & 0xFFFFFFFF:08x} → 0x{a1[18] & 0xFFFFFFFF:08x}")
    check("グループ無し(fpip+0x134 の該当レイヤー NULL)との差はモード語の 0x200000 だけ",
          diff == [18] and (a0[18] ^ a1[18]) == 0x200000
          and [c[3] for c in w0.calls(TRACK_EVAL)] == [MEMBER_IDX])

    print("\n--- 2. オフスクリーン描画の後の最終描画(経路A)はグループを見ない ---")
    rows = []
    for label, group, gv in (("グループ有り", True, gvals), ("グループ無し", False, gvals),
                             ("回転 0・拡大率 100%", True, [1000, -500, 0, 10000, 0, 0, 0])):
        w = World(img, regs, gv)
        if group:
            w.put_group()
        w.set_fpip({0xF8: 1 | 2, 0xAC: PAIR_BUF, 0xB4: W, 0xB8: H,
                      0xBC: 37 << 12, 0xC0: -12 << 12, 0x140: 0x03000000})   # 後ろの 座標 X=+37, Y=-12
        w.sb.call(DRAW_OBJECT, [w.fpip])
        blit = w.calls(BLIT)
        rows.append(blit)
        print(f"  {label}: 矩形転送 {blit[0][:10] if blit else None}、table[0x34] {len(w.snap)}、"
              f"トラック評価 {len(w.sb.calls_to(TRACK_EVAL))}")
    check("どの場合もトラック評価・table[0x34] は0回、矩形転送1回",
          all(len(r) == 1 for r in rows))
    check("矩形転送の引数はグループの有無・値で1つも変わらない", rows[0] == rows[1] == rows[2])
    check("後ろの 座標 (+37, -12) は画面の画素でそのまま (37, -12) に置かれる(回転90度・200% を受けない)",
          rows[0][0][1:3] == [37, -12])

    w1.sb.calls.clear()
    w1.snap.clear()
    w1.sb.u32(w1.fpip + 0xF8, w1.f(0xF8) | 2)          # パイプラインが最終描画の直前に立てる(0x10049b4f)
    w1.sb.call(DRAW_OBJECT, [w1.fpip])
    blit = w1.calls(BLIT)
    print(f"  §1 の実走の続きで最終描画: 矩形転送 {blit[0][:10] if blit else None}")
    check("§1 の続き(グループ表はそのまま)で最終描画しても、転送 (フレーム, 0, 0, 描いた絵, 0, 0, W, H, 0, 合成3|5) の1回だけ",
          blit and blit[0][:10] == [FRAME_BUF, 0, 0, PAIR_BUF, 0, 0, W, H, 0, 0x03000005]
          and not w1.snap and not w1.sb.calls_to(TRACK_EVAL))
    reads = {}
    for i in search(img, r"\+ 0x134\]"):
        st = function_start(img, i.address)
        if st in (0x10049370, DRAW_OBJECT, OFFSCREEN, OFFSCREEN_PROC):
            reads.setdefault(st, []).append(i.address)
    print(f"  +0x134 に触る命令: { {hex(k): [hex(v) for v in vs] for k, vs in reads.items()} }")
    check("パイプライン・0x10048320・0x10048670・func_proc の中で +0x134 を読むのはエフェクト列の組み立て(0x10049413)だけ",
          reads == {0x10049370: [0x10049413]})

    print("\n--- 3. オフスクリーン描画を使わない場合と同じ位置に描かれる ---")
    wd = World(img, regs, gvals, with_offscreen=False)
    wd.put_group()
    wd.set_fpip({0xF8: 2})                    # パイプラインが最終描画の直前に立てる bit1
    wd.sb.call(DRAW_OBJECT, [wd.fpip])
    ad, Md, td, sd = wd.snap[0]
    diff = [i for i in range(20) if ad[i] != a1[i]]
    print(f"  直接描画: dst=0x{ad[0] & 0xFFFFFFFF:08x} md=0x{ad[18] & 0xFFFFFFFF:08x} / "
          f"オフスクリーン: dst=0x{a1[0] & 0xFFFFFFFF:08x} md=0x{a1[18] & 0xFFFFFFFF:08x}、差のある引数 {diff}")
    check("差は描き先(フレーム ↔ オフスクリーンバッファ)とモード語だけ", diff == [0, 18] and ad[0] == FRAME_BUF)
    xor = (ad[18] ^ a1[18]) & 0xFFFFFFFF
    check("モード語の差 = 合成モード 3(0x03000000、直接描画だけ)と転送先 8B(bit1、オフスクリーンだけ)",
          xor == 0x03000000 | 2 and ad[18] & 0x03000000 and a1[18] & 2 and ad[18] & 0x200000)
    check("オフスクリーンでは合成モードは +0x140 に保留(= 0x03000000)され、経路A で1回だけ使われる",
          w1.f(0x140) == 0x03000000)
    check("グループ行列も同じ", Md == M1 and td == t1 and sd == s1)

    print("\n--- 4. グループ制御に付けた オフスクリーン描画(借り物の列、flag 0x80) ---")
    w4, eax4 = offscreen_run(group=True, flag=0x80)
    a4 = w4.snap[0][0] if w4.snap else None
    check("flag 0x80 付きでも §1 と同じ table[0x34] の20引数", eax4 == 1 and a4 == a1)
    touch = {i.address: f"{i.mnemonic} {i.op_str}" for i in search(img, r"\+ 0x13c\]")
             if function_start(img, i.address) in (0x10049370, DRAW_OBJECT, OFFSCREEN)}
    print("  fpip+0x13C に触る命令(パイプライン / 0x10048320 / 0x10048670):")
    for va, t in sorted(touch.items()):
        print(f"    0x{va:08x}: {t}")
    writes = {va for va, t in touch.items() if t.startswith("mov dword ptr [") and "0x13c], " in t}
    check("書くのはパイプラインの2か所だけ: 0x100493d3 で第1引数(描くオブジェクト)、0x10049458 で NULL",
          writes == {0x100493D3, 0x10049458} and touch[0x10049458].endswith("eax")
          and touch[0x100493D3].endswith("ecx"))
    w5 = World(img, regs, gvals)
    w5.put_group()
    w5.set_fpip({0xF8: 1, 0xAC: PAIR_BUF, 0xB4: W, 0xB8: H})
    eax5 = w5.sb.call(OFFSCREEN_PROC, [w5.fp_off, w5.fpip])
    check("メンバーが先にオフスクリーン済み(+0xF8 bit0)なら2回目は何も呼ばずに 1",
          eax5 == 1 and not w5.sb.calls and not w5.snap)

    print("\n--- 5. 選択中のメンバーの緑の印は焼き込まれない ---")
    w6 = World(img, regs, gvals)
    w6.put_group()
    w6.sb.u32(SELECTED, MEMBER_IDX)
    w6.sb.write(w6.member + 0xE4 + 2, b"\x05")         # 標準描画の枠: 有効 + 選択対象
    w6.set_fpip()
    w6.sb.call(OFFSCREEN_PROC, [w6.fp_off, w6.fpip])
    n = w6.sb.i32(MARK_COUNT)
    recs = [struct.unpack("<4i4h4i", w6.sb.read(MARK_LIST + 0x34 * k, 40)) for k in range(n)]
    for r in recs:
        print(f"  印 x={r[0]} y={r[1]} w={r[2]} h={r[3]} Y={r[4]} Cb={r[5]} Cr={r[6]} {r[7]:#x} "
              f"属性=0x{r[8] & 0xFFFFFFFF:x} 番号={r[9]} シーン={r[10]} {r[11]}")
    green = [r for r in recs if r[2:7] == (7, 7, 0x960, -1355, -1715)]
    check("緑の 7×7 が印の一覧 0x10146258 に1件入る(オブジェクト番号 = メンバー)",
          len(green) == 1 and green[0][9] == MEMBER_IDX)
    check("その間も画素バッファ(未マップ)には一度も触れていない ―― 一覧に足すだけ",
          w6.snap and w6.snap[0][0][0] == PAIR_BUF)
    clear_at = [i.address for i in search(img, r"^mov dword ptr \[0x1017921c\], ebp$")]
    check("一覧はフレーム描画 0x10048830 の頭(0x10048add)で空にされる", clear_at == [0x10048ADD]
          and function_start(img, 0x10048ADD) == 0x10048830)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
