"""`obj.draw` / `obj.drawpoly` で描いたあと、オブジェクト本体はどうなるのか ――
スクリプト実行 `0x10064300` の後始末と `setoption("draw_state")` を実走で確かめる。

[`tools.lua_api.LuaSandbox`](../../tools/lua_api.py) で Lua API を Python に
差し替える(`luaL_checknumber` は ST(0) 返しのトランポリンで実数も渡せる)。

主張:

  1. **`0x1005e620`(`'frm'` 描画の後始末)は「描いた」印と最大寸法を記録する。**
     `[0x101b28d0]` が 0 なら `[0x101b249c] = [0x101b24a0]` にしてから 1 を立て、
     以後 `[0x101b249c] = max(·, obj.w)`、`[0x101b24a0] = max(·, obj.h)`。
     (0 → 1 のとき幅の最大値を**高さの最大値で**初期化するので、外側の値が残って
     いると幅が膨らむ ―― §4 の退避・復元でトップレベルでは両方 0 から始まる。)
  2. **`'frm'` への `obj.draw(ox, oy, oz, zoom, alpha, rx, ry, rz)`** は
     `0x1005ddc0`(Lua の `obj.*` → fpip)の**あとに**引数を fpip へ足し込む:
     座標 `+= trunc(v·4096)`、回転 `+= trunc(v·65536/360)`、拡大率 `= trunc(v·zoom)`、
     透明度 `= 0x1000 - trunc(alpha·(0x1000 - 透明度))`。描くたびに Lua の値から
     取り直すので**引数は描画ごとに独立**(累積しない)。そのまま
     `0x1004b200(fp+0xE4, fpip, 0x10fffff)`(エフェクト無しの最終描画)→ `0x1005e620`。
  3. **`'frm'` への `obj.drawpoly`** は四隅を `fpip+0x144`〜`+0x190`
     (頂点ごとに x, y, z, u, v)に書き、`+0xF8 |= 8` を立てて同じ
     `0x1004b200(…, 0x10fffff)` → bit3 を戻す → `0x1005e620`。座標の倍率は
     4096 を描画フィルタの拡大率 `[0x101b2394]`(Q16)で割り、縦横比
     `[0x101b2398]` が正なら x/z、負なら y を伸ばす ―― 最終描画で描画フィルタが
     掛け直す分の**打ち消し**。u, v を省くと画像の四隅、渡すと `[0, w]`/`[0, h]` に
     クランプ。
  4. **スクリプト実行 `0x10064300` の後始末。** `lua_pcall` 成功後:
       - `fpip+0x13C`(画像を持つオブジェクト)が開始時に 0 → **return 1**(素通し)
       - 「描いた」印 `[0x101b28d0]` あり → fpip を**素のオブジェクト**に戻し
         (`+0xF8 &= 0x40000000` / `+0xBC`〜`+0xE8` = 0 / 拡大率 `0x10000`)、
         寸法を `[0x101b249c]` × `[0x101b24a0]`(描いた最大寸法)、
         `+0xF8 |= 0x100` にして `0x100487f0`(透明度 `0x1000` で最終描画を通す)
         → **return 0**(エフェクト列を打ち切る = 本体の最終描画は無い)
       - 印なしで w か h が 0 → **return 0**
       - それ以外 → **return 1**(普段どおり後続エフェクトと最終描画)
     開始時に印を 0 にし、描画先/合成モード/印/最大寸法などは退避・復元される。
     `スクリプト制御` の `func_proc` はこの戻り値をそのまま返す。
  5. **`setoption("draw_state", b)`** は §4 の印を直接いじる: `true` で
     「描いた」扱い(未設定なら `[0x101b249c] = [0x101b24a0]`、寸法の max は取らない)、
     `false` で印を消す(以前の `obj.draw` があっても本体が普段どおり描かれる)。
  6. **透明度 `0x1000` の最終描画は画素を描かない。** `0x100487f0` は
     `+0xE8 = 0x1000`・`+0xF8 |= 4` で `0x10048320` を呼ぶ。描画ルーチン
     `0x10019160` は不透明度を `(0x1000 - fpip の透明度)·(0x1000 - 描画フィルタの
     透明度) >> 12` で合成するので 0 になり、ラスタライザ `0x10079350` は
     `0x1000 - 透明度 <= 0` で即座に抜ける。変形の無い高速経路(矩形転送
     `table[0x44]`、透明度は第9引数)でも、8バイト画素の転送ワーカーは
     `a = (src.α · (0x1000 - 第9引数)) >> 12` が 0 以下の画素を飛ばす(命令照合)。

Run via main.py:
    uv run main.py inspect/extra/verify_lua_draw.py
"""

import re
import struct

from tools.disasm import disasm_range
from tools.lua_api import LuaSandbox, lua_api_by_name, lua_api_globals
from tools.pe_image import PEImage

DRAW, DRAWPOLY, SETOPTION, RUN = 0x1005E250, 0x1005E680, 0x10060580, 0x10064300
AFTER_DRAW = 0x1005E620
PULL_OBJ = 0x1005DDC0
DRAW_AS_OBJ = 0x1004B200
SUB_FINISH = 0x100487F0
OBJ_REFRESH = 0x1005D5E0
GET_STATE = 0x10064660
SET_PATH = 0x10064550

DRAWN, MAXW, MAXH = 0x101B28D0, 0x101B249C, 0x101B24A0
DRAWTARGET = 0x101B21E4
DF_ZOOM, DF_ASPECT = 0x101B2394, 0x101B2398
TMP, FRM = 0x706D74, 0x6D7266
IAT_ODS = 0x1009A0D0     # OutputDebugStringA

OBJIMG, FRAME, OBJ = 0x0E000000, 0x0F000000, 0x0C001234
OW, OH = 120, 80
U = 0xFFFFFFFF


def s32(v):
    return struct.unpack("<i", struct.pack("<I", v & U))[0]


def ftol(x):
    return int(x)       # _ftol: 0方向切り捨て


def make(img, api, args, target=FRM):
    lua = LuaSandbox(img, args, api=api)
    for off in range(0, 0x1A0, 4):
        lua.fpip_set(off, 0)
    lua.fpip_set(0x04, FRAME)
    lua.fpip_set(0x0C, 640)
    lua.fpip_set(0x10, 360)
    lua.fpip_set(0xAC, OBJIMG)
    lua.fpip_set(0xB4, OW)
    lua.fpip_set(0xB8, OH)
    lua.fpip_set(0x13C, OBJ)
    lua.sb.u32(lua.fp + 0xE4, 0x00030007)
    lua.sb.u32(DRAWTARGET, target)
    lua.sb.u32(DF_ZOOM, 0x10000)
    lua.sb.u32(DF_ASPECT, 0)
    return lua


BASE = {0xBC: 100 << 12, 0xC0: -(50 << 12), 0xC4: 7 << 12, 0xC8: 0x1000, 0xCC: 0, 0xD0: 0x2000,
        0xE0: 0x18000, 0xE4: 0, 0xE8: 0x400}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    api = lua_api_globals(img)
    by_name = lua_api_by_name(img)

    print("--- 1. 0x1005e620: 「描いた」印と最大寸法 ---")
    for pre, wh, exp in (((0, 0, 0), (120, 80), (1, 120, 80)),
                         ((1, 120, 80), (300, 50), (1, 300, 80)),
                         ((1, 300, 80), (10, 10), (1, 300, 80)),
                         ((0, 999, 77), (50, 40), (1, 77, 77))):
        lua = make(img, api, [])
        lua.fpip_set(0xB4, wh[0])
        lua.fpip_set(0xB8, wh[1])
        for g, v in zip((DRAWN, MAXW, MAXH), pre):
            lua.sb.u32(g, v)
        lua.sb.call(AFTER_DRAW, [wh[0], wh[1]])
        got = tuple(lua.g(g) for g in (DRAWN, MAXW, MAXH))
        check(f"印/最大幅/最大高 {pre} に {wh[0]}×{wh[1]} を描く → {exp}", got == exp, f"{got}")
    print("    (最後の行: 印が 0 のとき最大幅は最大高 77 から始まる ―― 0 から始まるのはトップレベルで両方 0 のときだけ)")

    print("\n--- 2. obj.draw(…) 'frm' ---")
    args = [10.5, -3.25, 2.0, 1.5, 0.5, 90.0, -30.0, 45.0]
    lua = make(img, api, args)
    snaps = []
    lua.stub(PULL_OBJ, lambda sb, a: [lua.fpip_set(o, v & U) for o, v in BASE.items()] and 0, nargs=2)
    lua.stub(DRAW_AS_OBJ, lambda sb, a: snaps.append({o: s32(lua.fpip_get(o)) for o in BASE}), nargs=3)
    lua.stub(AFTER_DRAW, nargs=2)
    lua.call(DRAW)
    order = lua.order({PULL_OBJ: "0x1005ddc0", DRAW_AS_OBJ: "0x1004b200", AFTER_DRAW: "0x1005e620"})
    check("順序 0x1005ddc0 → 0x1004b200 → 0x1005e620", order == ["0x1005ddc0", "0x1004b200", "0x1005e620"], f"{order}")
    check("0x1004b200(fp+0xE4, fpip, 0x10fffff)",
          [tuple(a[:3]) for a in lua.calls_to(DRAW_AS_OBJ)] == [(0x00030007, lua.fpip, 0x10FFFFF)])
    exp = {0xBC: BASE[0xBC] + ftol(10.5 * 4096), 0xC0: BASE[0xC0] + ftol(-3.25 * 4096), 0xC4: BASE[0xC4] + ftol(2 * 4096),
           0xC8: BASE[0xC8] + ftol(90 * 65536 / 360), 0xCC: BASE[0xCC] + ftol(-30 * 65536 / 360),
           0xD0: BASE[0xD0] + ftol(45 * 65536 / 360), 0xE0: ftol(1.5 * BASE[0xE0]), 0xE4: BASE[0xE4],
           0xE8: 0x1000 - ftol(0.5 * (0x1000 - BASE[0xE8]))}
    got = snaps[0] if snaps else {}
    for off in sorted(exp):
        print(f"    fpip+0x{off:02X}: Lua 由来 {s32(BASE[off] & U):>9} → 描画時 {got.get(off):>9}  (期待 {exp[off]})")
    check("座標 += v·4096、回転 += v·65536/360、拡大率 = v·拡大率、透明度 = 0x1000 - α·(0x1000 - 透明度)",
          got == exp)
    lua2 = make(img, api, args)
    snaps2 = []
    lua2.stub(PULL_OBJ, lambda sb, a: [lua2.fpip_set(o, v & U) for o, v in BASE.items()] and 0, nargs=2)
    lua2.stub(DRAW_AS_OBJ, lambda sb, a: snaps2.append({o: s32(lua2.fpip_get(o)) for o in BASE}), nargs=3)
    lua2.stub(AFTER_DRAW, nargs=2)
    lua2.call(DRAW)
    lua2.call(DRAW)
    check("2回目も 0x1005ddc0 で Lua の値から取り直す ―― 引数は累積しない", len(snaps2) == 2 and snaps2[0] == snaps2[1])

    print("\n--- 3. obj.drawpoly(…) 'frm' ---")
    quad = [-50, -40, 0, 60, -30, 5, 70, 45, -5, -55, 35, 0]
    for zoom, aspect, uv in ((0x10000, 0, None), (0x20000, 0, None), (0x10000, 0x4000, None), (0x10000, -0x4000, None),
                             (0x10000, 0, [10, 5, 500, -3, 110, 70, 0, 99])):
        lua = make(img, api, quad + (uv or []))
        lua.sb.u32(DF_ZOOM, zoom)
        lua.sb.u32(DF_ASPECT, aspect & U)
        seen = []
        lua.stub(PULL_OBJ, nargs=2)
        lua.stub(DRAW_AS_OBJ, lambda sb, a: seen.append((lua.fpip_get(0xF8) & 8,
                                                         [s32(lua.fpip_get(0x144 + 4 * i)) for i in range(20)])), nargs=3)
        lua.stub(AFTER_DRAW, nargs=2)
        lua.call(DRAWPOLY)
        s = 2 ** 28 / zoom
        sx = s * (65536 / (65536 - aspect) if aspect > 0 else 1)
        sy = s * (65536 / (65536 + aspect) if aspect < 0 else 1)
        verts = []
        for i in range(4):
            x, y, z = quad[3 * i:3 * i + 3]
            if uv:
                u = min(max(ftol(uv[2 * i] * 4096), 0), OW << 12)
                v = min(max(ftol(uv[2 * i + 1] * 4096), 0), OH << 12)
            else:
                u, v = [(0, 0), (OW << 12, 0), (OW << 12, OH << 12), (0, OH << 12)][i]
            verts += [ftol(x * sx), ftol(y * sy), ftol(z * sx), u, v]
        bit, block = seen[0] if seen else (0, [])
        tag = f"拡大率 0x{zoom:x} 縦横比 {aspect:+#x}" + (" uv あり" if uv else "")
        check(f"{tag}: +0x144〜+0x190 = 頂点 (x·sx, y·sy, z·sx, u, v)×4", block == verts,
              "" if block == verts else f"{block} != {verts}")
        if zoom == 0x10000 and aspect == 0 and not uv:
            check("  描画中だけ +0xF8 bit3 が立ち、後で消える", bit == 8 and lua.fpip_get(0xF8) & 8 == 0)
            check("  0x1004b200(…, 0x10fffff) → 0x1005e620(w, h)",
                  [tuple(a[:3]) for a in lua.calls_to(DRAW_AS_OBJ)] == [(0x00030007, lua.fpip, 0x10FFFFF)]
                  and [tuple(a[:2]) for a in lua.calls_to(AFTER_DRAW)] == [(OW, OH)])

    print("\n--- 4. スクリプト実行 0x10064300 の後始末 ---")

    def runner(case):
        lua = make(img, api, [])
        for o, v in BASE.items():
            lua.fpip_set(o, v & U)
        lua.fpip_set(0xF8, 0x40000000 | 0x2000 | 0x800 | 2)
        if case.get("no_obj"):
            lua.fpip_set(0x13C, 0)
        if "w" in case:
            lua.fpip_set(0xB4, case["w"])
        for g, v in ((DRAWN, 0x77), (MAXW, 0x1111), (MAXH, 0x2222), (DRAWTARGET, 0x5555)):
            lua.sb.u32(g, v)
        seen = {}

        def pcall(sb, a):
            seen["drawn_at_start"] = lua.g(DRAWN)
            seen["target_at_start"] = lua.g(DRAWTARGET)
            if case.get("draw"):
                lua.sb.u32(DRAWN, 1)
                lua.sb.u32(MAXW, 300)
                lua.sb.u32(MAXH, 200)
            return case.get("pcall", 0)
        lua.sb.u32(by_name["lua_pcall"], lua.sb.new_stub(pcall, nargs=4))
        lua.stub(GET_STATE, lambda sb, a: 0x0BAD1000, nargs=1)
        lua.stub(SET_PATH, nargs=1)
        lua.stub(OBJ_REFRESH, nargs=4)
        lua.stub(PULL_OBJ, nargs=2)
        lua.sb.stub_import(IAT_ODS, None, 1)
        fin = []
        lua.stub(SUB_FINISH, lambda sb, a: fin.append({o: lua.fpip_get(o) for o in range(0xB4, 0xFC, 4)}), nargs=1)
        script = lua.free
        lua.sb.write(script, b"obj.draw()\x00")
        ret = lua.sb.call(RUN, [script, lua.fp, lua.fpip, 0, 0, 0])
        after = tuple(lua.g(g) for g in (DRAWN, MAXW, MAXH, DRAWTARGET))
        return ret, fin, seen, after

    ret, fin, seen, after = runner({})
    check("A. 描いていない・w,h > 0 → return 1(後続エフェクトと最終描画へ)、0x100487f0 なし", ret == 1 and not fin)
    check("   実行の頭で 印 = 0・描画先 = 'frm'", seen.get("drawn_at_start") == 0 and seen.get("target_at_start") == FRM)
    check("   終わると 印/最大寸法/描画先 は呼ぶ前の値に戻る(退避・復元)", after == (0x77, 0x1111, 0x2222, 0x5555), f"{tuple(hex(v) for v in after)}")
    ret, fin, seen, after = runner({"draw": True})
    f = fin[0] if fin else {}
    print(f"    B: return {ret}  0x100487f0 時点の fpip: w={f.get(0xB4)} h={f.get(0xB8)} +0xF8=0x{f.get(0xF8, 0):x}  "
          f"+0xBC..+0xE8={[hex(f.get(o, 0)) for o in range(0xBC, 0xEC, 4)]}")
    check("B. 描いた → 0x100487f0(fpip) を1回呼んで return 0(本体の最終描画は無い)", ret == 0 and len(fin) == 1)
    check("   寸法 = 描いた最大寸法 300×200", (f.get(0xB4), f.get(0xB8)) == (300, 200))
    check("   +0xBC〜+0xE8 = 0(拡大率 +0xE0 だけ 0x10000)",
          all(f.get(o) == (0x10000 if o == 0xE0 else 0) for o in range(0xBC, 0xEC, 4)))
    check("   +0xF8 = (元 & 0x40000000) | 0x100", f.get(0xF8) == 0x40000000 | 0x100)
    ret, fin, _, _ = runner({"draw": True, "no_obj": True})
    check("C. 開始時 fpip+0x13C = 0(画像を持たないオブジェクト)なら描いても return 1・後始末なし", ret == 1 and not fin)
    ret, fin, _, _ = runner({"w": 0})
    check("D. 描いていない・w = 0 → return 0(何も描かれない)", ret == 0 and not fin)
    ret, fin, _, _ = runner({"draw": True, "pcall": 2})
    check("E. 実行時エラー(lua_pcall ≠ 0)→ return 1、後始末なし(本体は普段どおり描かれる)", ret == 1 and not fin)

    print("\n--- 5. setoption(\"draw_state\", b) ---")
    for b, pre, exp in ((True, (0, 5, 77), (1, 77, 77)), (True, (1, 300, 200), (1, 300, 200)),
                        (False, (1, 300, 200), (0, 300, 200)), (None, (1, 300, 200), (0, 300, 200))):
        lua = make(img, api, ["draw_state", b])
        for g, v in zip((DRAWN, MAXW, MAXH), pre):
            lua.sb.u32(g, v)
        lua.call(SETOPTION)
        got = tuple(lua.g(g) for g in (DRAWN, MAXW, MAXH))
        check(f"draw_state={b!r:<5} 印/最大幅/最大高 {pre} → {exp}", got == exp, f"{got}")

    print("\n--- 6. 透明度 0x1000 の最終描画(命令照合) ---")

    def insn(va):
        for i, _ in disasm_range(img, va, 16, resolve=False):
            return f"{i.mnemonic} {i.op_str}"

    for va, pat, note in ((0x100487FC, r"mov dword ptr \[esi \+ 0xe8\], 0x1000", "0x100487f0: 透明度 = 0x1000"),
                          (0x10048806, r"or al, 4", "  +0xF8 |= 4"),
                          (0x1004880E, r"call 0x10048320", "  オブジェクトの最終描画を呼ぶ"),
                          (0x10019E97, r"mov edx, dword ptr \[esi \+ 0x2c\]", "0x10019160: fpip+0xE8(esi = fpip+0xBC)"),
                          (0x10019E9F, r"sub eax, edx", "  不透明度 a = 0x1000 - fpip の透明度"),
                          (0x10019EA6, r"sub edx, dword ptr \[esp \+ 0x8c\]", "  b = 0x1000 - 描画フィルタの透明度"),
                          (0x10019EAD, r"imul eax, edx", "  a·b(>>12)―― a = 0 なら何を掛けても 0"),
                          (0x10081CD7, r"sub eax, ecx", "table[0x44] 0x10081b40: [0x10230900] = 0x1000 - 第9引数"),
                          (0x1008186A, r"imul eax, dword ptr \[0x10230900\]", "  8B 転送ワーカー: a = src.α · [0x10230900]"),
                          (0x10081876, r"jle 0x1008189b", "  (>>12) a <= 0 の画素はブレンド関数を呼ばずに飛ばす"),
                          (0x10081ADC, r"imul eax, dword ptr \[0x10230900\]", "  もう1つの 8B 転送ワーカーも同じ"),
                          (0x10081AE8, r"jle 0x10081b09", "  a <= 0 は飛ばす"),
                          (0x10079364, r"mov eax, 0x1000", "0x10079350: eax = 0x1000"),
                          (0x1007936E, r"sub eax, edx", "  - 第6引数(透明度)"),
                          (0x1007938C, r"jle 0x10079821", "  <= 0 なら何も塗らずに抜ける"),
                          (0x10087536, r"call 0x10064300", "スクリプト制御 func_proc: 実行"),
                          (0x10087540, r"jne 0x10087545", "  0 以外なら return 1、0 なら return 0")):
        got = insn(va)
        check(f"0x{va:08x}: {note}", re.fullmatch(pat, got or ""), got)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
