"""`obj.load("framebuffer"[,x,y,w,h])` と `obj.load("tempbuffer"[,x,y,w,h])` を
**実バイトのまま実行して**、どのバッファから何をどこへ写すかを確かめる。

`obj.load`(`0x1005ef50`)は Lua の C 関数で、Lua API は関数ポインタの
グローバル経由で呼ぶ。[`tools.lua_api.LuaSandbox`](../../tools/lua_api.py) が
そのポインタを全部 Python のスタブに差し替え、Lua スタックの中身を
こちらで与える。画素を動かすのは矩形転送 `table[0x44]`(`fp+0x64` の関数表)
だけなので、ここは記録するスタブにして**渡された引数**で判定し、§4 で
`table[0x44]` 本体(`0x10081b40`)を別に実走させて画素の写り方を確かめる。

主張:

  1. **framebuffer = `fpip->ycp_edit`(`+0x04`)。** 引数なしなら
     `table[0x44](obj画像, 0, 0, ycp_edit, 0, 0, W, H, 0, mode)`、
     `W`/`H` = `fpip+0x0C`/`+0x10`(フレームの大きさ)。
     `mode = 0x13000002 | ((fpip->flag >> 8) & 1)` ―― 合成関数 0x13 = 単純コピー、
     転送先 8B、転送元は `flag & 0x100`(描画先が8バイト画素のとき)だけ 8B。
  2. **x,y,w,h はフレーム内に完全に収まるときだけ有効。** 条件は
     `x >= 0 && y >= 0 && x + w <= W && y + h <= H`。外れると w = h = 0 で転送
     (= 何も写らない)し、オブジェクトは 0×0 になる。**w, h の符号は見ない。**
  3. **tempbuffer = `0x1005e140(0, 0)` が返すバッファ。** 大きさはグローバル
     `0x101bac98` / `0x101baca0`。どちらかが 0 なら `0x1005e140` も転送も呼ばず
     0×0。返り値が NULL でも 0×0。そうでなければ
     `table[0x44](obj画像, 0, 0, tmp, x, y, w, h, 0, 0x13000003)` で、範囲の
     判定は 2. と同じ式を tempbuffer の大きさで行う。
  4. **どちらの種類でも、読み込み後のオブジェクトは「素の状態」になる。**
     `+0xBC`〜`+0xE8` の12 dword(座標・回転・中心・拡大率・透明度)を 0、
     ただし `+0xE0`(拡大率)= 0x10000、`+0xF4` = 0(8バイト画素)、
     `+0xF8 &= 0x7fffff00`、`flag &= ~0x40`、`+0xB4`/`+0xB8` = 写した w/h。
     最後に `0x1005d5e0(L, fpip, fp, 0)` で Lua の `obj` テーブルを書き直す。
     Lua への戻り値は 0 個。
  5. **`table[0x44]` 本体の画素(実走)。**
       - `0x13000002`(6B フレーム → 8B):ワーカー `0x100819a0` が
         1画素ずつ単純コピー `0x1000afd0` を呼び、**α は常に 4096**(不透明)。
         y/cb/cr はそのまま。
       - `0x13000003`(8B → 8B):`0x1000afd0` すら通らない memcpy 経路で、
         **α も含めて1ビットも変えずに写す**(範囲外の値も)。

Run via main.py:
    uv run main.py inspect/extra/verify_lua_load.py
"""

import random
import struct

from tools.emulate import Sandbox
from tools.lua_api import LuaSandbox, lua_api_globals
from tools.pe_image import PEImage

OBJ_LOAD = 0x1005EF50
TEMPBUF_GET = 0x1005E140     # (w, h) -> tempbuffer の先頭画素
OBJ_REFRESH = 0x1005D5E0     # fpip -> Lua の obj テーブル
GUESS_TYPE = 0x1005F810      # 種別名が無いとき拡張子から推定(ここでは呼ばれないはず)
TMP_W, TMP_H = 0x101BAC98, 0x101BACA0

RECT = 0x10081B40            # table[0x44]
MT_EXEC = 0x1006C650         # マルチスレッド起動 (worker, flag)
WORKER_6TO8 = 0x100819A0
SIMPLE_COPY = 0x1000AFD0

FRAME = 0x0F000000           # ycp_edit(偽ポインタ: 転送はスタブなので読まれない)
OBJIMG = 0x0E000000          # fpip+0xAC
TMPBUF = 0x0D000000          # 0x1005e140 の返り値
W, H = 640, 360
TW, TH = 300, 200

GEOM = range(0xBC, 0xEC, 4)


def marker(off: int) -> int:
    return 0x5A000000 | off


class Case:
    api = None

    def __init__(self, img, args, flag=0x40, tmp=(TW, TH), tmp_ptr=TMPBUF):
        lua = self.lua = LuaSandbox(img, args, api=Case.api)
        for off in range(0, 0x148, 4):
            lua.fpip_set(off, marker(off))
        lua.fpip_set(0x00, flag)
        lua.fpip_set(0x04, FRAME)
        lua.fpip_set(0x0C, W)
        lua.fpip_set(0x10, H)
        lua.fpip_set(0xAC, OBJIMG)
        lua.fpip_set(0xF4, 1)
        lua.fpip_set(0xF8, 0xFFFFFFFF)
        lua.sb.u32(TMP_W, tmp[0])
        lua.sb.u32(TMP_H, tmp[1])
        lua.stub(OBJ_REFRESH, nargs=4)
        lua.stub(TEMPBUF_GET, lambda sb, a: tmp_ptr, nargs=2)
        lua.stub(GUESS_TYPE, nargs=2)
        self.before = self.snap()
        self.eax = lua.call(OBJ_LOAD)
        self.after = self.snap()
        blits = lua.table_calls(0x44)
        self.blit = tuple(blits[0][:10]) if blits else None
        self.nblit = len(blits)
        self.tmpget = [tuple(a[:2]) for a in lua.calls_to(TEMPBUF_GET)]

    def snap(self):
        return {off: self.lua.fpip_get(off) for off in range(0, 0x148, 4)}

    def changed(self):
        return {o for o in self.after if self.after[o] != self.before[o]}


def s32(v):
    return v - (1 << 32) if v & 0x80000000 else v


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    Case.api = lua_api_globals(img)

    print("--- 1. framebuffer(引数なし)---")
    for flag in (0x40, 0x140):
        c = Case(img, ["framebuffer"], flag=flag)
        mode = 0x13000002 | ((flag >> 8) & 1)
        print(f"  flag=0x{flag:x}: table[0x44]{tuple(hex(v) for v in c.blit)}")
        check(f"  (obj画像, 0, 0, ycp_edit, 0, 0, W, H, 0, 0x{mode:08x})",
              c.blit == (OBJIMG, 0, 0, FRAME, 0, 0, W, H, 0, mode))
        check("  オブジェクトの大きさ = フレームの W×H", (c.after[0xB4], c.after[0xB8]) == (W, H))
        check("  tempbuffer には触れない(0x1005e140 を呼ばない)", not c.tmpget)

    print("\n--- 2. framebuffer, x, y, w, h ---")
    cases = [((10, 20, 64, 32), True), ((0, 0, W, H), True), ((W - 64, H - 32, 64, 32), True),
             ((-1, 0, 64, 32), False), ((0, -1, 64, 32), False), ((W - 63, 0, 64, 32), False),
             ((0, H - 31, 64, 32), False)]
    for (x, y, w, h), ok in cases:
        c = Case(img, ["framebuffer", x, y, w, h])
        sw, sh = s32(c.blit[6]), s32(c.blit[7])
        print(f"  ({x:>4},{y:>4},{w:>4},{h:>4}) -> 転送 src=({s32(c.blit[4])},{s32(c.blit[5])}) "
              f"size=({sw},{sh})  obj={s32(c.after[0xB4])}x{s32(c.after[0xB8])}")
        if ok:
            check("    範囲内: そのまま (x, y, w, h) を写し、obj = w×h",
                  c.blit == (OBJIMG, 0, 0, FRAME, x, y, w, h, 0, 0x13000002)
                  and (c.after[0xB4], c.after[0xB8]) == (w, h))
        else:
            check("    範囲外: w = h = 0 で転送(何も写らない)、obj = 0×0",
                  (sw, sh) == (0, 0) and (c.after[0xB4], c.after[0xB8]) == (0, 0))
    c = Case(img, ["framebuffer", 10, 10, -5, -7])
    check("w, h の符号は検査しない: (10, 10, -5, -7) は範囲内扱いで、負の w/h がそのまま渡り obj の幅高にもなる",
          (s32(c.blit[6]), s32(c.blit[7])) == (-5, -7) and (s32(c.after[0xB4]), s32(c.after[0xB8])) == (-5, -7))
    c = Case(img, ["framebuffer", 10])
    checkint = [a[1] for a in c.lua.api_calls("luaL_checkinteger")]
    check("引数が1つでもあれば4つとも luaL_checkinteger で取る(欠けていれば Lua 側でエラー)",
          checkint == [2, 3, 4, 5], f"{checkint}")

    print("\n--- 3. tempbuffer ---")
    c = Case(img, ["tempbuffer"])
    print(f"  引数なし: 0x1005e140{c.tmpget}  table[0x44]{tuple(hex(v) for v in c.blit)}")
    check("0x1005e140(0, 0) で取得 ―― 作り直し・クリアの要求はしない", c.tmpget == [(0, 0)])
    check("(obj画像, 0, 0, tmp, 0, 0, TW, TH, 0, 0x13000003)",
          c.blit == (OBJIMG, 0, 0, TMPBUF, 0, 0, TW, TH, 0, 0x13000003))
    check("オブジェクトの大きさ = tempbuffer の大きさ(0x101bac98 × 0x101baca0)",
          (c.after[0xB4], c.after[0xB8]) == (TW, TH))
    for flag in (0x40, 0x140):
        c = Case(img, ["tempbuffer"], flag=flag)
        check(f"  flag=0x{flag:x} でもモード語は 0x13000003 固定(framebuffer と違い flag を見ない)",
              c.blit[9] == 0x13000003)
    for (x, y, w, h), ok in [((5, 6, 100, 50), True), ((0, 0, TW, TH), True),
                             ((TW - 99, 0, 100, 50), False), ((0, -1, 10, 10), False)]:
        c = Case(img, ["tempbuffer", x, y, w, h])
        good = c.blit == (OBJIMG, 0, 0, TMPBUF, x, y, w, h, 0, 0x13000003)
        zero = (s32(c.blit[6]), s32(c.blit[7])) == (0, 0) and (c.after[0xB4], c.after[0xB8]) == (0, 0)
        check(f"  ({x},{y},{w},{h}): " + ("範囲内 → そのまま写す" if ok else "範囲外 → 0×0"),
              good if ok else zero)
    for tmp in ((0, TH), (TW, 0), (0, 0)):
        c = Case(img, ["tempbuffer"], tmp=tmp)
        check(f"  大きさ {tmp}: 0x1005e140 も table[0x44] も呼ばず obj = 0×0",
              not c.tmpget and c.nblit == 0 and (c.after[0xB4], c.after[0xB8]) == (0, 0))
    c = Case(img, ["tempbuffer"], tmp_ptr=0)
    check("  0x1005e140 が NULL を返したら転送せず obj = 0×0",
          c.tmpget == [(0, 0)] and c.nblit == 0 and (c.after[0xB4], c.after[0xB8]) == (0, 0))

    print("\n--- 4. 共通の後処理 ---")
    for args, tmp in ((["framebuffer"], (TW, TH)), (["framebuffer", 1, 2, 3, 4], (TW, TH)),
                      (["tempbuffer"], (TW, TH)), (["tempbuffer"], (0, 0))):
        c = Case(img, args, flag=0x1C0, tmp=tmp)
        b, a = c.before, c.after
        exp = dict(b)
        for o in GEOM:
            exp[o] = 0
        exp[0xE0] = 0x10000
        exp[0xF4] = 0
        exp[0xF8] = b[0xF8] & 0x7FFFFF00
        exp[0x00] = b[0x00] & ~0x40
        exp[0xB4], exp[0xB8] = a[0xB4], a[0xB8]
        diff = {hex(o): (hex(a[o]), hex(exp[o])) for o in a if a[o] != exp[o]}
        refresh = c.lua.calls_to(OBJ_REFRESH)
        print(f"  {args!s:<32} tmp={tmp}: 変わったフィールド {sorted(hex(o) for o in c.changed())}")
        check("    期待値と全フィールド一致(+0xBC〜+0xE8 / +0xF4 / +0xF8 / flag / +0xB4 / +0xB8 以外は不変)",
              not diff, f"{diff}")
        check("    0x1005d5e0(L, fpip, fp, 0) を1回 ―― Lua の obj テーブルを書き直す",
              len(refresh) == 1 and refresh[0][1:4] == (c.lua.fpip, c.lua.fp, 0))
        check("    Lua への戻り値は 0 個(eax = 0)", c.eax == 0)
        check("    ycp_edit(+0x04)を書き換えない ―― framebuffer は読むだけ", a[0x04] == FRAME)

    print("\n--- 5. table[0x44] 本体の画素(実走) ---")
    rnd = random.Random(7)
    w, h = 13, 5
    stride8 = 24                      # 8B 側の行幅[画素]
    stride6 = 20                      # 6B フレームの行幅[画素]
    sb = Sandbox(img)
    base = sb.scratch_base
    src6 = base + 0x1000
    src8 = base + 0x4000
    dst = base + 0x8000
    sb.u32(0x101539C0, stride8 * 8)
    sb.u32(0x10158D10, stride6 * 6)
    sb.u32(0x10196748, 4000)
    sb.u32(0x101920E0, 4000)
    sb.stub(MT_EXEC, nargs=2)
    frame = [[(rnd.randint(-2048, 6000), rnd.randint(-2048, 2048), rnd.randint(-2048, 2048))
              for _ in range(stride6)] for _ in range(h + 2)]
    for yy, row in enumerate(frame):
        for xx, p in enumerate(row):
            sb.put_words(src6 + (yy * stride6 + xx) * 6, p)
    sb.fill(dst, stride8 * 8 * (h + 2), 0x77)
    sx, sy = 3, 1
    sb.call(RECT, [dst, 0, 0, src6, sx, sy, w, h, 0, 0x13000002])
    mt = sb.calls_to(MT_EXEC)
    check("0x13000002: マルチスレッド起動に渡るワーカーは 0x100819a0(6B → 8B)",
          len(mt) == 1 and mt[0][0] == WORKER_6TO8, f"{[hex(v) for v in mt[0]] if mt else mt}")
    check("  ワーカーが1画素ごとに呼ぶ関数 [0x10230910] = 0x1000afd0(単純コピー、表 0x1009fbb0 の 0x13 番)",
          struct.unpack("<I", sb.read(0x10230910, 4))[0] == SIMPLE_COPY == img.u32(0x1009FBB0 + 0x13 * 4))
    check("  ワーカーに渡る α = [0x10230900] = 0x1000 - 第9引数(0) = 4096",
          struct.unpack("<I", sb.read(0x10230900, 4))[0] == 0x1000)
    sb.call(WORKER_6TO8, [0, 1])
    bad = []
    for yy in range(h):
        for xx in range(w):
            got = tuple(sb.words(dst + (yy * stride8 + xx) * 8, 4))
            exp = (*frame[sy + yy][sx + xx], 4096)
            if got != exp:
                bad.append(((xx, yy), got, exp))
    check(f"  実走: {w}×{h} 全画素が (y, cb, cr) そのまま + α = 4096", not bad, f"{bad[:3]}")
    outside = sb.words(dst + w * 8, 4)
    check("  転送幅の外(行内 x = w)は書かない", outside == [0x7777] * 4, f"{outside}")

    sb2 = Sandbox(img)
    for k, v in ((0x101539C0, stride8 * 8), (0x10158D10, stride6 * 6), (0x10196748, 4000), (0x101920E0, 4000)):
        sb2.u32(k, v)
    sb2.stub(MT_EXEC, nargs=2)
    src = [[(rnd.randint(-30000, 30000), rnd.randint(-30000, 30000), rnd.randint(-30000, 30000),
             rnd.choice([0, 1, 2048, 4095, 4096, 5000, -3])) for _ in range(stride8)] for _ in range(h + 2)]
    for yy, row in enumerate(src):
        for xx, p in enumerate(row):
            sb2.put_words(src8 + (yy * stride8 + xx) * 8, p)
    sb2.fill(dst, stride8 * 8 * (h + 2), 0x77)
    sb2.call(RECT, [dst, 0, 0, src8, sx, sy, w, h, 0, 0x13000003])
    check("0x13000003: マルチスレッド起動を呼ばない(memcpy の特例経路)", not sb2.calls_to(MT_EXEC))
    bad = [((xx, yy)) for yy in range(h) for xx in range(w)
           if tuple(sb2.words(dst + (yy * stride8 + xx) * 8, 4)) != src[sy + yy][sx + xx]]
    check(f"  実走: {w}×{h} 全画素が α も含めてビット単位で同一(α = 0 / 5000 / -3 なども素通し)", not bad)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
