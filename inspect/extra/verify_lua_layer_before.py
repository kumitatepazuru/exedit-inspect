"""`obj.load("layer", n[, b])` と `obj.load("before")` を実走で確かめる。

主張:

  1. **`layer` の引数。** `n` は 1〜100(`n-1` が 0〜99)。範囲外なら探しもせず
     0×0(後処理あり)。探すのは `0x1004ade0(fpip+0xA8 = 現在の絶対フレーム,
     n-1, fp+0x124 = シーン, 名前なし, 0x10008)`。第3引数 `b` は
     `lua_toboolean` で、真なら描き方のマスク `0x28`、偽・省略なら `8` を
     `0x1005f6e0(handle, fpip, mask)` に渡す。見つからない / 描けなければ
     **後処理も Lua の `obj` 更新もせず**に戻る(画像はそのまま)。
  2. **`0x1005f6e0` は対象オブジェクトの枠を「メディアの枠から」順に回し、
     `fp->flag & mask` に合う間だけ `func_proc` を呼ぶ(合わない枠が来たら
     そこで終わる)。** `flag & 8` = メディアオブジェクト(動画・画像・テキスト・
     図形・カスタムオブジェクト…)、`flag & 0x20` = オブジェクト用のフィルタ効果。
     描画フィルタ(`標準描画`/`拡張描画` = `0x10`)はどちらにも入らず、必ず最後の
     枠にあるのでそこで止まる。つまり **b = 偽なら素材だけ、真なら素材 + 付いて
     いるフィルタ効果すべて**で、描画フィルタ(X/Y/Z・拡大率・透明度・回転・
     合成モード)は掛からない。`func_proc` が 0 を返したら w = h = 0 で打ち切る。
     **枠の有効/無効(チェックボックス)は見ない**。最初の枠のフィルタから退避した
     欄を、終わったときに**止まった枠のフィルタへ**書き戻す(描画フィルタの
     構造体に書かれる)。
  3. **b = 真のとき、`座標`/`回転`/`拡大率`/`透明度` などの値は fpip に残り、
     Lua の `obj.ox` などに出てくる**(`obj.load` は描く**前**に `+0xBC`〜を
     初期化し、描いた後は初期化しないため)。
  4. **`before` は `0x1004d900(fpip)` を呼ぶだけで、これは `直前オブジェクト`
     メディアの `func_proc`(`0x10007a70`)と同じ関数。** 記録
     `[0x10158d48]`(w)/`[0x10158d18]`(h)/`[0x10167d80]`(+0xF4)/
     `0x10178e3c`(+0xBC〜+0xE8 の12 dword)を fpip に戻し、**画素は写さない**
     (オブジェクト用バッファ `fpip+0xAC` にまだ残っている絵をそのまま使う)。
     +0xF4 = 1(6バイト画素)なら AC/B0 を入れ替えて `table[0x44]` のモード 2 で
     8バイトに直す。記録の w か h が 0 なら何もせず 0。
  5. **`obj.load("before")` は成功すると Lua の `obj` テーブルを更新しない**
     (`0x1004d900` が 1 を返すと後処理を飛ばして戻る)。失敗(記録なし)だと
     いまの画像のまま後処理(`obj` 更新)を通る。
  6. **記録はパイプライン `0x10049370` の最終描画の直後に書かれ、** 画像を
     持たないオブジェクトの処理開始・メディアの枠が無効・`func_proc` が 1 以外
     (エフェクト列の打ち切り)・`mode == 0xfffff` で 0 に消される(命令照合)。

Run via main.py:
    uv run main.py inspect/extra/verify_lua_layer_before.py
"""

import re
import struct

from tools.disasm import disasm_range
from tools.lua_api import LuaSandbox, lua_api_globals
from tools.pe_image import PEImage

OBJ_LOAD = 0x1005EF50
FIND_OBJ = 0x1004ADE0
RENDER = 0x1005F6E0
BEFORE = 0x1004D900
OBJ_REFRESH = 0x1005D5E0
FILL_FP = 0x10047BE0
RECT = 0x10081B40
G_FILTERS = 0x10187C98
OBJ_ARRAY = 0x101E0FA4
REC_W, REC_H, REC_F4, REC_PARAMS = 0x10158D48, 0x10158D18, 0x10167D80, 0x10178E3C

OBJIMG, OBJTMP = 0x0E000000, 0x0E800000
U = 0xFFFFFFFF


def insn(img, va):
    for i, _ in disasm_range(img, va, 16, resolve=False):
        return f"{i.mnemonic} {i.op_str}"
    return ""


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    def expect(va, pat, note):
        got = insn(img, va)
        check(f"0x{va:08x}: {note}", re.fullmatch(pat, got), got)

    img = PEImage(dll_path)
    api = lua_api_globals(img)

    def base(args, on_refresh=None):
        lua = LuaSandbox(img, args, api=api)
        for off in range(0, 0x148, 4):
            lua.fpip_set(off, 0x5A000000 | off)
        lua.fpip_set(0x00, 0)
        lua.fpip_set(0xA8, 1234)
        lua.fpip_set(0xAC, OBJIMG)
        lua.fpip_set(0xB0, OBJTMP)
        lua.fpip_set(0xB4, 120)
        lua.fpip_set(0xB8, 80)
        lua.sb.u32(lua.fp + 0x124, 3)
        lua.stub(OBJ_REFRESH, (lambda sb, a: on_refresh(lua)) if on_refresh else None, nargs=4)
        return lua

    print("--- 1. obj.load(\"layer\", n[, b]) の引数 ---")
    for args, exp_find, exp_mask in ((["layer", 3], (1234, 2, 3, 0, 0x10008), 8),
                                     (["layer", 3, True], (1234, 2, 3, 0, 0x10008), 0x28),
                                     (["layer", 3, False], (1234, 2, 3, 0, 0x10008), 8),
                                     (["layer", 100, 1], (1234, 99, 3, 0, 0x10008), 0x28),
                                     (["layer", 0], None, None), (["layer", 101, True], None, None)):
        lua = base(args)
        lua.stub(FIND_OBJ, lambda sb, a: 0x00000005, nargs=5)
        lua.stub(RENDER, lambda sb, a: (lua.fpip_set(0xB4, 64), lua.fpip_set(0xB8, 32), 1)[2], nargs=3)
        lua.call(OBJ_LOAD)
        f = [tuple(a[:5]) for a in lua.calls_to(FIND_OBJ)]
        r = [tuple(a[:3]) for a in lua.calls_to(RENDER)]
        if exp_find:
            check(f"{args}: 0x1004ade0{exp_find} → 0x1005f6e0(handle, fpip, 0x{exp_mask:x})",
                  f == [exp_find] and r == [(5, lua.fpip, exp_mask)], f"{f} {r}")
            check("    成功: w,h = 描かれた大きさ、Lua の obj を更新", (lua.fpip_get(0xB4), lua.fpip_get(0xB8)) == (64, 32)
                  and len(lua.calls_to(OBJ_REFRESH)) == 1)
        else:
            check(f"{args}: 範囲外 → 探さずに 0×0、obj は更新", not f and not r
                  and (lua.fpip_get(0xB4), lua.fpip_get(0xB8)) == (0, 0) and len(lua.calls_to(OBJ_REFRESH)) == 1)
    for find_ret, render_ret, label in ((0, 1, "見つからない"), (5, 0, "描けない")):
        lua = base(["layer", 2])
        lua.stub(FIND_OBJ, lambda sb, a: find_ret, nargs=5)
        lua.stub(RENDER, lambda sb, a: render_ret, nargs=3)
        lua.call(OBJ_LOAD)
        check(f"{label}: 画像(120×80)はそのまま、Lua の obj 更新なし",
              (lua.fpip_get(0xB4), lua.fpip_get(0xB8)) == (120, 80) and not lua.calls_to(OBJ_REFRESH))

    print("\n--- 2. 0x1005f6e0: マスクに合う枠を頭から順に走らせる ---")
    # 実際のオブジェクトの並び: メディア → フィルタ効果… → 描画フィルタ(必ず最後)
    REAL = [("メディア(動画/画像/テキスト…)", 0x08), ("効果(座標)", 0x20), ("効果(ぼかし)", 0x20),
            ("効果(発光)", 0x20), ("描画(標準描画)", 0x10)]

    def build(lua, slots, fail_at=None):
        """通し番号 0 のオブジェクトと、その枠が指す FILTER を lua の中に作る。"""
        sb = lua.sb
        obj = lua.free + 0x1000
        sb.u32(OBJ_ARRAY, obj)
        sb.fill(obj, 0x5C8, 0)            # 枠の有効フラグ obj+0xE4+i もすべて 0(無効)
        for i in range(12):
            sb.u32(obj + 0x54 + 12 * i, (100 + i) if i < len(slots) else U)
        sb.u32(G_FILTERS - 4, 0)          # g_filters[-1](参照の無い番地 = 0)
        ran = []
        for i, (name, flag) in enumerate(slots):
            fp = lua.free + 0x8000 + i * 0x200
            sb.fill(fp, 0x200, 0)
            sb.u32(fp, flag)

            def proc(sb, a, i=i):
                ran.append(i)
                if i == 0:
                    lua.fpip_set(0xB4, 64)
                    lua.fpip_set(0xB8, 32)
                if i == 1:
                    lua.fpip_set(0xBC, (lua.fpip_get(0xBC) + 0x5000) & U)
                return 0 if i == fail_at else 1
            sb.u32(fp + 0x30, sb.new_stub(proc, nargs=2))
            sb.u32(G_FILTERS + (100 + i) * 4, fp)
        lua.stub(FILL_FP, nargs=6)
        return ran

    def world(mask, slots=REAL, fail_at=None):
        lua = base([])
        ran = build(lua, slots, fail_at)
        ret = lua.sb.call(RENDER, [1, lua.fpip, mask])
        return lua, ret, ran

    names = lambda ran, slots=REAL: [slots[i][0] for i in ran]
    lua, ret, ran = world(8)
    check("mask 8(b = 偽): メディアの枠だけ(次の効果の枠で止まる)", ret == 1 and ran == [0], f"{names(ran)}")
    lua, ret, ran = world(0x28)
    check("mask 0x28(b = 真): メディア + 効果すべて。最後の描画フィルタ(0x10)で止まる",
          ret == 1 and ran == [0, 1, 2, 3], f"{names(ran)}")
    check("  各 func_proc の前に 0x10047be0(obj, 枠, 0x101bab80, …) で fp を埋める",
          [a[1] for a in lua.calls_to(FILL_FP)] == [0, 1, 2, 3] and all(a[2] == 0x101BAB80 for a in lua.calls_to(FILL_FP)))
    check("  枠の有効フラグ(obj+0xE4+i)は全部 0(無効)にしてあるが、それでも走る", ran == [0, 1, 2, 3])
    media_fp, draw_fp = lua.free + 0x8000, lua.free + 0x8000 + 4 * 0x200
    lua = base([])
    build(lua, REAL)
    lua.sb.u32(media_fp + 0x44, 0xAAAA0044)
    lua.sb.u32(media_fp + 0xE0, 0xAAAA00E0)
    lua.sb.call(RENDER, [1, lua.fpip, 0x28])
    check("  最初(メディア)のフィルタから退避した欄 +0x44/+0xE0… は、止まった枠(描画フィルタ)の構造体へ書き戻される",
          lua.g(draw_fp + 0x44) == 0xAAAA0044 and lua.g(draw_fp + 0xE0) == 0xAAAA00E0)
    odd = [("メディア", 0x08), ("効果", 0x20), ("描画", 0x10), ("効果(描画の後ろ)", 0x20)]
    lua, ret, ran = world(0x28, odd)
    check("  マスクに合わない枠は「飛ばす」のではなく**そこで終わる**(描画の後ろの枠は走らない)",
          ran == [0, 1], f"{names(ran, odd)}")
    lua, ret, ran = world(0x28, fail_at=2)
    check("func_proc が 0 を返したら w = h = 0 にして打ち切る(後ろの枠は走らない)",
          ran == [0, 1, 2] and (lua.fpip_get(0xB4), lua.fpip_get(0xB8)) == (0, 0) and ret == 1)

    print("\n--- 3. b = 真のとき、効果が積んだ座標は obj に出る ---")
    seen = []
    lua = base(["layer", 2, True], on_refresh=lambda l: seen.append((l.fpip_get(0xBC), l.fpip_get(0xB4), l.fpip_get(0xB8))))
    build(lua, REAL)
    lua.stub(FIND_OBJ, lambda sb, a: 1, nargs=5)
    lua.call(OBJ_LOAD)
    check("obj.load(\"layer\", 2, true): 描く前に +0xBC = 0、効果が +0x5000 → obj 更新時 +0xBC = 0x5000(obj.ox = 5)",
          seen == [(0x5000, 64, 32)], f"{seen}")

    print("\n--- 4. obj.load(\"before\") の戻り方 ---")
    for ret, label in ((1, "成功"), (0, "記録なし")):
        lua = base(["before"])
        lua.stub(BEFORE, lambda sb, a: ret, nargs=1)
        lua.call(OBJ_LOAD)
        refreshed = len(lua.calls_to(OBJ_REFRESH))
        if ret:
            check("成功(0x1004d900 → 1): 0x1004d900(fpip) の後、Lua の obj を**更新しない**、+0xF8 も触らない",
                  [a[0] for a in lua.calls_to(BEFORE)] == [lua.fpip] and refreshed == 0
                  and lua.fpip_get(0xF8) == 0x5A0000F8)
        else:
            check("記録なし(→ 0): いまの画像のまま後処理(obj 更新あり)", refreshed == 1
                  and (lua.fpip_get(0xB4), lua.fpip_get(0xB8)) == (120, 80))
    lua = base(["before"])
    lua.stub(BEFORE, lambda sb, a: 1, nargs=1)
    lua.call(OBJ_LOAD)
    check("  どちらでも +0xBC〜+0xE8 は種別に関係ない頭の初期化で 0(拡大率 0x10000)にされている",
          all(lua.fpip_get(o) == (0x10000 if o == 0xE0 else 0) for o in range(0xBC, 0xEC, 4)))

    print("\n--- 5. 0x1004d900(直前オブジェクト)本体 ---")

    def before_case(rec_w, rec_h, f4, flag):
        lua = base([])
        lua.fpip_set(0x00, flag)
        for o in range(0xBC, 0xEC, 4):
            lua.fpip_set(o, 0)
        sb = lua.sb
        sb.u32(REC_W, rec_w)
        sb.u32(REC_H, rec_h)
        sb.u32(REC_F4, f4)
        for k in range(12):
            sb.u32(REC_PARAMS + 4 * k, 0x100 + k)
        lua.stub(RECT, nargs=10)
        ret = sb.call(BEFORE, [lua.fpip])
        return lua, ret

    lua, ret = before_case(150, 90, 0, 0)
    check("記録 150×90 / +0xF4=0: return 1、w,h,+0xF4,+0xBC〜 を記録から戻す。画素は写さない",
          ret == 1 and (lua.fpip_get(0xB4), lua.fpip_get(0xB8), lua.fpip_get(0xF4)) == (150, 90, 0)
          and [lua.fpip_get(o) for o in range(0xBC, 0xEC, 4)] == [0x100 + k for k in range(12)]
          and not lua.calls_to(RECT) and lua.fpip_get(0xAC) == OBJIMG)
    lua, ret = before_case(150, 90, 1, 0)
    r = [tuple(a[:10]) for a in lua.calls_to(RECT)]
    check("+0xF4 = 1(6バイト画素): AC/B0 を入れ替え table[0x44](旧B0, 0,0, 旧AC, 0,0, w,h, 0, 2) で 8B 化、+0xF4 = 0",
          r == [(OBJTMP, 0, 0, OBJIMG, 0, 0, 150, 90, 0, 2)] and lua.fpip_get(0xAC) == OBJTMP
          and lua.fpip_get(0xB0) == OBJIMG and lua.fpip_get(0xF4) == 0, f"{r}")
    lua, ret = before_case(150, 90, 1, 0x40)
    check("  ただし fpip->flag & 0x40 なら変換せず +0xF4 = 1 のまま", not lua.calls_to(RECT) and lua.fpip_get(0xF4) == 1)
    lua, ret = before_case(0, 90, 0, 0)
    check("記録の w = 0: return 0、fpip は1つも変えない", ret == 0 and lua.fpip_get(0xB8) == 80)
    expect(0x10007A75, r"call 0x1004d900", "直前オブジェクト(メディア)の func_proc 0x10007a70 は 0x1004d900(fpip) そのもの")
    expect(0x1005F6A0, r"call 0x1004d900", "obj.load の before 分岐")
    expect(0x1005F6AA, r"je 0x1005f673", "  0(失敗)のときだけ後処理 0x1005f673 へ、1 なら 0x1005f6ac で return")

    print("\n--- 6. 記録の書き手と消し手(パイプライン 0x10049370) ---")
    for va, pat, note in ((0x10049B58, r"call 0x10048320", "最終描画の直後に"),
                          (0x10049B66, r"mov dword ptr \[0x10158d48\], eax", "  w を記録"),
                          (0x10049B71, r"mov dword ptr \[0x10158d18\], ecx", "  h"),
                          (0x10049B8D, r"mov dword ptr \[0x10167d80\], edx", "  +0xF4(画素形式)"),
                          (0x10049B7D, r"add esi, 0xbc", "  fpip+0xBC から"),
                          (0x10049B88, r"mov edi, 0x10178e3c", "  0x10178e3c へ"),
                          (0x10049B83, r"mov ecx, 0xc", "  12 dword"),
                          (0x100493C6, r"test eax, 0x10000", "画像を持たないオブジェクト(obj->flag & 0x10000 なし)は"),
                          (0x1004944E, r"mov dword ptr \[0x10158d48\], eax", "  処理開始で記録を 0 に(eax = 0)"),
                          (0x1004977D, r"test cl, 8", "メディアの枠が無効なら"),
                          (0x100497A7, r"mov dword ptr \[0x10158d48\], 0", "  記録を 0 にして描かない"),
                          (0x1004997C, r"jne 0x100499ea", "func_proc が 1 以外(エフェクト列の打ち切り)なら"),
                          (0x10049A09, r"mov dword ptr \[0x10158d48\], ecx", "  記録を 0 に(ecx = 0)"),
                          (0x100499D8, r"mov dword ptr \[0x10158d48\], 0", "mode == 0xfffff の呼び出しも 0 に")):
        expect(va, pat, note)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
