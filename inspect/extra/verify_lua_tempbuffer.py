"""tempbuffer の正体(どこに確保され、いつ作り直され、誰が書くか)と、
`obj.draw` が描画先 `"tmp"` / `"frm"` でまったく別の経路を通ることを、
実バイトのまま実行して確かめる。

[`tools.lua_api.LuaSandbox`](../../tools/lua_api.py) で Lua API を Python に
差し替え、画素を動かす関数(`table[0x44]`/`table[0x48]`/`table[0x34]`)と
キャッシュの2関数はスタブにして**引数**で判定する。

主張:

  1. **tempbuffer の取得 `0x1005e140(w, h)`。**
       a. キー `"*cache_lua_%dx%d@%d"` を `([0x10135c68], [0x10135c64], 64)`
          = (オブジェクトバッファの行幅, 同・行数, 64bpp) で作り、画像キャッシュを
          `0x1000cff0` で引く。無ければ `0x1000cd00(行幅, 行数, 64, キー)` で作る。
          つまり tempbuffer は**オブジェクト用バッファと同じ寸法の8バイト画素
          バッファ1枚**で、置き場所は画像キャッシュ。
       b. 返すのはキャッシュの先頭 + `(行幅 + 1) * 32` バイト ―― 4行 + 4画素の
          余白を空けた位置で、オブジェクトバッファ確保 `0x1002a990` と同じ形。
       c. `w, h` は最大キャンバス(`0x10196748` / `0x101920e0`)で頭打ち。
          `w` と `h` が両方 0 以外なら大きさ `0x101bac98`/`0x101baca0` を書き換え、
          `table[0x48](tmp, 0, 0, w, h, 0,0,0,0, 2)` で**透明にクリア**する。
       d. `(0, 0)` で呼ぶと既存のものを**そのまま**返す(クリアしない)。ただし
          キャッシュから追い出されていて作り直した場合は、**前回の大きさで
          透明にクリアした新しいバッファ**を返す(= 中身は失われる)。
       e. 作れなかったら NULL。このとき `w, h` が両方 0 以外なら大きさだけは書く。
  2. **`obj.setoption("drawtarget", ...)`。** 第1引数 `"drawtarget"`/`"dst"`、
     第2引数 `"tempbuffer"`/`"tmp"` → `[0x101b21e4] = 'tmp'`、
     `"framebuffer"`/`"frm"` → `'frm'`(4バイトの文字列そのものを整数で書く)。
     比較は `lstrcmpiA` なので大文字小文字を区別しない。`tempbuffer` で
     引数が3つ以上なら `0x1005e140(w, h)` = **その大きさで作り直して透明に
     クリア**。`w, h` を渡さなければ中身も大きさもそのまま。framebuffer 側は
     `w, h` を渡しても何もしない。
  3. **`obj.copybuffer(dst, src)`。** コピー先に取れるのは `tmp` / `obj`
     (/ `cache:`)だけで、**`frm` はコピー先にならない**(何もせず false)。
       - `("tmp", "frm")`: tempbuffer の大きさをフレームの W×H にして、
         `table[0x44](tmp, 0,0, ycp_edit, 0,0, W,H, 0, 0x13000002|flag bit8)`
       - `("tmp", "obj")`: 大きさを obj の w×h にして `0x13000003` で写す
       - `("obj", "frm")`: obj の w×h をフレームの W×H にして写す。
         **`obj.load("framebuffer")` と違って座標・拡大率などは初期化しない**
       - `("obj", "tmp")`: obj の w×h を tempbuffer の大きさにして写す
  4. **`obj.draw()` は描画先で別経路。**(引数0個で実行)
       - `'tmp'`: `0x1005e140(0, 0)` → `0x1007e610(TW, TH, 0x400000, 0, 0)`
         (描画ターゲット = tempbuffer の大きさ)→ `table[0x34](tmp, …, obj画像,
         …, w, h, w·4096/2, h·4096/2, …, [0x101b28dc] | 7)`。
         **`obj.ox` などを取り込む `0x1005ddc0` を呼ばず、fpip の座標・回転・
         拡大率(`+0xBC`〜`+0xE8`)も読まない** ―― 位置は tempbuffer の中心が
         原点、効くのは `obj.draw` の引数だけ。
       - `'frm'`: `0x1005ddc0`(Lua の `obj.ox`〜`obj.aspect` → fpip)→
         `0x1004b200(fp+0xE4, fpip, 0x10fffff)`(オブジェクト描画パイプラインで
         フレームへ描く)→ `0x1005e620`。tempbuffer には触れない。
       - オブジェクトの w か h が 0 なら何も呼ばない。
  5. **図形名 `"*tempbuffer"` で tempbuffer を図形として読める。** 図形ローダ
     `0x10073470(名前, ?, 色, サイズ, ライン幅, 縦横比, 色を塗るか, fp, fpip)` は
     名前が `*` で始まれば残りをそのままパスに、そうでなければ
     `"<figure フォルダ>%s.png"` をパスにし、パスが `"tempbuffer"`
     (`lstrcmpiA`)なら画像ファイルの代わりに `0x1005e0e0` で tempbuffer を
     オブジェクト画像へ写す(`0x1005e140(0,0)` → `table[0x44](obj, 0,0, tmp,
     0,0, TW,TH, 0, 0x13000003)`)。そのあと画像ファイルの図形と同じく
     拡大率 `+0xE0 = min(サイズ·65536/TW, サイズ·65536/TH)`、縦横比
     `+0xE4 = 縦横比·65536/1000` を入れる。`*` の無い `"tempbuffer"` は
     `figure` フォルダの `tempbuffer.png` を探しに行くだけで一致しない。
     このローダは `図形`・`部分フィルタ`・`マスク`/`ディスプレイスメントマップ`
     (`0x10068a50`)・`obj.load("figure")`(`0x10074420`)の共有である。
     ただし `obj.load("figure", name)` の入口 `0x10074420` は名前を図形名リスト
     `0x100a9a90`(`背景`〜`星型` + `figure` フォルダの図形)と `lstrcmpA` で
     照合し、**リストに無い名前はローダを呼ばずに 0** を返すので、Lua から
     `"*tempbuffer"` は渡らない。

Run via main.py:
    uv run main.py inspect/extra/verify_lua_tempbuffer.py
"""

import struct

from tools.lua_api import LuaSandbox, lua_api_globals
from tools.pe_image import PEImage

TEMPBUF_GET = 0x1005E140
CACHE_FIND = 0x1000CFF0      # (key, &w, &h, &bpp) -> ptr | NULL
CACHE_NEW = 0x1000CD00       # (w, h, bpp, key) -> ptr | NULL
OBJ_LOAD_ALLOC = 0x1002A990  # オブジェクト大バッファの確保(比較用)
SETOPTION = 0x10060580
COPYBUFFER = 0x1005FEF0
DRAW = 0x1005E250
SET_TARGET = 0x1007E610
PULL_OBJ = 0x1005DDC0        # Lua obj.ox.. -> fpip+0xBC..
DRAW_AS_OBJ = 0x1004B200
AFTER_DRAW = 0x1005E620
OBJ_WH = 0x1005DC60          # Lua obj.w / obj.h を書き直す
PREFIX = 0x100022D0          # "cache:" / "image:" の接頭辞判定

TMP_W, TMP_H = 0x101BAC98, 0x101BACA0
DRAWTARGET = 0x101B21E4
BLEND = 0x101B28DC
STRIDE, ROWS = 0x10135C68, 0x10135C64
MAX_W, MAX_H = 0x10196748, 0x101920E0

TMP, FRM = 0x706D74, 0x6D7266   # b"tmp\0" / b"frm\0" を little endian で読んだ値

CACHE = 0x0C000000           # キャッシュが返す確保の先頭(偽ポインタ)
FRAME, OBJIMG, TMPBUF = 0x0F000000, 0x0E000000, 0x0D000000
W, H = 640, 360
OW, OH = 120, 80
MW, MH = 1920, 1080


def s(v: int) -> str:
    return struct.pack("<I", v).split(b"\x00")[0].decode("ascii", "replace")


def tempbuf_case(img, api, w, h, found, created=True, prior=(300, 200)):
    lua = LuaSandbox(img, [], api=api)
    sb = lua.sb
    for k, v in ((STRIDE, MW + 8), (ROWS, MH + 8), (MAX_W, MW), (MAX_H, MH),
                 (TMP_W, prior[0]), (TMP_H, prior[1])):
        sb.u32(k, v)
    keys = []
    lua.stub(CACHE_FIND, lambda sb, a: (keys.append(sb.cstr(a[0])), CACHE if found else 0)[1], nargs=4)
    lua.stub(CACHE_NEW, lambda sb, a: (keys.append(sb.cstr(a[3])), CACHE if created else 0)[1], nargs=4)
    ret = sb.call(TEMPBUF_GET, [w & 0xFFFFFFFF, h & 0xFFFFFFFF])
    return {"ret": ret, "size": (lua.g(TMP_W), lua.g(TMP_H)), "clear": [tuple(a[:10]) for a in lua.table_calls(0x48)],
            "find": lua.calls_to(CACHE_FIND), "new": [tuple(a[:3]) for a in lua.calls_to(CACHE_NEW)],
            "keys": keys, "printed": lua.printed}


def base_lua(img, api, args, target=FRM, flag=0):
    lua = LuaSandbox(img, args, api=api)
    for off in range(0, 0x148, 4):
        lua.fpip_set(off, 0x5A000000 | off)
    lua.fpip_set(0x00, flag)
    lua.fpip_set(0x04, FRAME)
    lua.fpip_set(0x0C, W)
    lua.fpip_set(0x10, H)
    lua.fpip_set(0xAC, OBJIMG)
    lua.fpip_set(0xB4, OW)
    lua.fpip_set(0xB8, OH)
    lua.sb.u32(lua.fp + 0xE4, 0x00030007)     # エントリのハンドル(枠3 / オブジェクト7)
    lua.sb.u32(TMP_W, 300)
    lua.sb.u32(TMP_H, 200)
    lua.sb.u32(DRAWTARGET, target)
    lua.sb.u32(BLEND, 0x03000000)
    lua.stub(TEMPBUF_GET, lambda sb, a: TMPBUF, nargs=2)
    for va in (OBJ_WH, SET_TARGET, PULL_OBJ, DRAW_AS_OBJ, AFTER_DRAW, PREFIX):
        lua.stub(va, nargs=5)
    return lua


NAMES = {TEMPBUF_GET: "0x1005e140", SET_TARGET: "0x1007e610", PULL_OBJ: "0x1005ddc0",
         DRAW_AS_OBJ: "0x1004b200", AFTER_DRAW: "0x1005e620", OBJ_WH: "0x1005dc60"}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    api = lua_api_globals(img)
    off = (MW + 8 + 1) * 32

    print("--- 1. tempbuffer の取得 0x1005e140(w, h) ---")
    r = tempbuf_case(img, api, 0, 0, found=True)
    print(f"  キー {r['printed']}  ret = 0x{r['ret']:08x} (= 確保先頭 + 0x{r['ret'] - CACHE:x})")
    check("a. キー = \"*cache_lua_<行幅>x<行数>@64\"(行幅/行数 = 0x10135c68/0x10135c64)",
          r["printed"] == [f"*cache_lua_{MW + 8}x{MH + 8}@64"] and r["keys"] == r["printed"])
    check("b. 返り値 = 確保先頭 + (行幅 + 1) * 32 ―― 4行 + 4画素の余白",
          r["ret"] == CACHE + off, f"{(MW + 9) * 32} = 4 * {(MW + 8) * 8} + 32")
    check("d. 見つかって (0, 0): クリアしない・大きさもそのまま", not r["clear"] and r["size"] == (300, 200))
    r = tempbuf_case(img, api, 320, 240, found=True)
    check("c. 見つかって (320, 240): 大きさを書き換え、table[0x48](tmp, 0,0, 320,240, 0,0,0,0, 2) で透明に",
          r["size"] == (320, 240) and r["clear"] == [(CACHE + off, 0, 0, 320, 240, 0, 0, 0, 0, 2)], f"{r['clear']}")
    r = tempbuf_case(img, api, 5000, 9000, found=True)
    check("c. (5000, 9000) は最大キャンバス (1920, 1080) で頭打ち",
          r["size"] == (MW, MH) and r["clear"][0][3:5] == (MW, MH))
    r = tempbuf_case(img, api, 320, 0, found=True)
    check("c. 片方だけ 0 (320, 0): 大きさもクリアもそのまま(既存を返すだけ)",
          not r["clear"] and r["size"] == (300, 200) and r["ret"] == CACHE + off)
    r = tempbuf_case(img, api, 0, 0, found=False, created=True)
    print(f"  追い出し後 (0,0): 0x1000cd00{tuple(hex(v) for v in r['new'][0])}  クリア {r['clear']}")
    check("a. 見つからなければ 0x1000cd00(行幅, 行数, 64, キー) で作る",
          r["new"] == [(MW + 8, MH + 8, 64)])
    check("d. 作り直した場合は (0, 0) でも**前回の大きさで透明にクリア**(中身は失われる)",
          r["clear"] == [(CACHE + off, 0, 0, 300, 200, 0, 0, 0, 0, 2)] and r["size"] == (300, 200))
    r = tempbuf_case(img, api, 0, 0, found=False, created=True, prior=(0, 0))
    check("   一度も大きさが決まっていなければクリアもしない", not r["clear"] and r["ret"] == CACHE + off)
    r = tempbuf_case(img, api, 320, 0, found=False, created=True)
    check("   作り直しでも片方だけ 0 (320, 0) なら前回の大きさを読まず、クリアもしない(中身は不定)",
          not r["clear"] and r["size"] == (300, 200) and r["ret"] == CACHE + off)
    r = tempbuf_case(img, api, 320, 240, found=False, created=False)
    check("e. 作れなければ NULL。ただし大きさ (320, 240) は書く", r["ret"] == 0 and r["size"] == (320, 240))
    r = tempbuf_case(img, api, 0, 0, found=False, created=False)
    check("e. (0, 0) で作れなければ NULL、大きさもそのまま", r["ret"] == 0 and r["size"] == (300, 200))

    print("\n--- 2. obj.setoption(\"drawtarget\", ...) ---")
    cases = [(["drawtarget", "tempbuffer"], TMP, None), (["drawtarget", "tmp"], TMP, None),
             (["dst", "tempbuffer", 320, 240], TMP, (320, 240)), (["DrawTarget", "TEMPBUFFER", 64, 48], TMP, (64, 48)),
             (["drawtarget", "framebuffer"], FRM, None), (["dst", "frm"], FRM, None),
             (["drawtarget", "framebuffer", 320, 240], FRM, None), (["drawtarget", "bogus"], 0x11111111, None)]
    for args, exp_target, exp_make in cases:
        lua = base_lua(img, api, args, target=0x11111111)
        lua.call(SETOPTION)
        got = lua.g(DRAWTARGET)
        made = [tuple(a[:2]) for a in lua.calls_to(TEMPBUF_GET)]
        print(f"  {str(args):<40} -> [0x101b21e4] = {s(got)!r:<8} 0x1005e140{made}")
        check(f"    描画先 {s(exp_target)!r}" + (f"、0x1005e140{exp_make} で作り直し+クリア" if exp_make else "、作り直しなし"),
              got == exp_target and made == ([exp_make] if exp_make else []))
        if exp_target != 0x11111111:
            check("    続けて Lua の obj.w / obj.h を 0x1005dc60(L, fpip) で書き直す",
                  [a[1] for a in lua.calls_to(OBJ_WH)] == [lua.fpip])

    print("\n--- 3. obj.copybuffer(dst, src) ---")
    for flag in (0, 0x100):
        lua = base_lua(img, api, ["tmp", "frm"], flag=flag)
        lua.call(COPYBUFFER)
        b = lua.table_calls(0x44)
        check(f"(\"tmp\", \"frm\") flag=0x{flag:x}: tempbuffer = フレーム全体 W×H、モード 0x{0x13000002 | flag >> 8:08x}",
              [tuple(x[:10]) for x in b] == [(TMPBUF, 0, 0, FRAME, 0, 0, W, H, 0, 0x13000002 | flag >> 8)]
              and (lua.g(TMP_W), lua.g(TMP_H)) == (W, H))
    lua = base_lua(img, api, ["tmp", "obj"])
    lua.call(COPYBUFFER)
    check("(\"tmp\", \"obj\"): tempbuffer = obj の w×h、0x13000003",
          [tuple(x[:10]) for x in lua.table_calls(0x44)] == [(TMPBUF, 0, 0, OBJIMG, 0, 0, OW, OH, 0, 0x13000003)]
          and (lua.g(TMP_W), lua.g(TMP_H)) == (OW, OH))
    lua = base_lua(img, api, ["obj", "frm"])
    lua.call(COPYBUFFER)
    geom = [lua.fpip_get(o) for o in range(0xBC, 0xEC, 4)]
    check("(\"obj\", \"frm\"): obj = フレーム全体 W×H、0x13000002",
          [tuple(x[:10]) for x in lua.table_calls(0x44)] == [(OBJIMG, 0, 0, FRAME, 0, 0, W, H, 0, 0x13000002)]
          and (lua.fpip_get(0xB4), lua.fpip_get(0xB8)) == (W, H))
    check("  obj.load と違い +0xBC〜+0xE8(座標・拡大率…)は初期化しない",
          geom == [0x5A000000 | o for o in range(0xBC, 0xEC, 4)])
    lua = base_lua(img, api, ["obj", "tmp"])
    lua.call(COPYBUFFER)
    check("(\"obj\", \"tmp\"): obj = tempbuffer の大きさ、0x13000003",
          [tuple(x[:10]) for x in lua.table_calls(0x44)] == [(OBJIMG, 0, 0, TMPBUF, 0, 0, 300, 200, 0, 0x13000003)]
          and (lua.fpip_get(0xB4), lua.fpip_get(0xB8)) == (300, 200))
    for args in (["frm", "tmp"], ["frm", "obj"], ["framebuffer", "tmp"]):
        lua = base_lua(img, api, args)
        lua.call(COPYBUFFER)
        pushed = [a[1] for a in lua.api_calls("lua_pushboolean")]
        check(f"{tuple(args)}: frm はコピー先にならない ―― 転送0回で false を返す",
              not lua.table_calls(0x44) and pushed == [0] and lua.fpip_get(0x04) == FRAME)
    lua = base_lua(img, api, ["tmp", "obj"])
    lua.call(COPYBUFFER)
    check("成功時は true を1つ返す", [a[1] for a in lua.api_calls("lua_pushboolean")] == [1])

    print("\n--- 4. obj.draw()(引数0個)の分岐 ---")
    lua = base_lua(img, api, [], target=TMP)
    before = {o: lua.fpip_get(o) for o in range(0, 0x148, 4)}
    lua.call(DRAW)
    order = lua.order(NAMES)
    print(f"  'tmp': {order}")
    check("'tmp': 0x1005e140 → 0x1007e610 → table[0x34] の3手だけ",
          order == ["0x1005e140", "0x1007e610", "table[0x34]"])
    check("  0x1005e140(0, 0) ―― 既存の tempbuffer をそのまま使う", [tuple(a[:2]) for a in lua.calls_to(TEMPBUF_GET)] == [(0, 0)])
    check("  描画ターゲット 0x1007e610(TW, TH, 0x400000, 0, 0) = tempbuffer の大きさ",
          [tuple(a[:5]) for a in lua.calls_to(SET_TARGET)] == [(300, 200, 0x400000, 0, 0)])
    a = lua.table_calls(0x34)[0][:20]
    print(f"  table[0x34]{tuple(hex(v) for v in a)}")
    check("  table[0x34]: 描き先 = tempbuffer、描くもの = obj 画像(第11引数)",
          a[0] == TMPBUF and a[10] == OBJIMG)
    check("  第14〜17引数 = (w, h, w·4096/2, h·4096/2) ―― 中心はオブジェクトの真ん中",
          a[13:17] == (OW, OH, OW * 4096 // 2, OH * 4096 // 2))
    check("  第19引数 = [0x101b28dc](setoption の合成モード)| 7", a[18] == 0x03000000 | 7)
    check("  第2〜10引数 = 引数なしの既定値(拡大率 0x10000 以外は 0)。fpip+0xBC〜+0xE8 の値は1つも渡らない",
          sorted(a[1:10]) == [0] * 8 + [0x10000] and not any((v & 0xFFFFF000) == 0x5A000000 for v in a))
    check("  Lua の obj.ox などを取り込む 0x1005ddc0 も、フレームへ描く 0x1004b200 も呼ばない",
          not lua.calls_to(PULL_OBJ) and not lua.calls_to(DRAW_AS_OBJ))
    check("  fpip は1フィールドも変わらない",
          all(lua.fpip_get(o) == v for o, v in before.items()))

    lua = base_lua(img, api, [], target=FRM)
    lua.call(DRAW)
    order = lua.order(NAMES)
    print(f"  'frm': {order}")
    check("'frm': 0x1005ddc0 → 0x1004b200 → 0x1005e620", order == ["0x1005ddc0", "0x1004b200", "0x1005e620"])
    check("  0x1005ddc0(L, fpip) ―― Lua の obj.* を fpip+0xBC〜 へ取り込む",
          [tuple(x[:2]) for x in lua.calls_to(PULL_OBJ)] == [(0x0BAD1000, lua.fpip)])
    check("  0x1004b200(fp+0xE4, fpip, 0x10fffff) ―― オブジェクト描画パイプラインでフレームへ",
          [tuple(x[:3]) for x in lua.calls_to(DRAW_AS_OBJ)] == [(0x00030007, lua.fpip, 0x10FFFFF)])
    check("  tempbuffer・描画ターゲット設定・table[0x34] には触れない",
          not lua.calls_to(TEMPBUF_GET) and not lua.calls_to(SET_TARGET) and not lua.table_calls(0x34))
    for t in (TMP, FRM):
        for wh in ((0, OH), (OW, 0)):
            lua = base_lua(img, api, [], target=t)
            lua.fpip_set(0xB4, wh[0])
            lua.fpip_set(0xB8, wh[1])
            lua.call(DRAW)
            check(f"{s(t)!r} で obj が {wh[0]}×{wh[1]}: 何も呼ばない", not lua.order(NAMES) and not lua.table_calls(0x34))

    print("\n--- 5. 図形名 \"*tempbuffer\" ---")
    for name, tmp, ratio, expect_hit in (("*tempbuffer", (300, 200), 0, True), ("*TempBuffer", (300, 200), 250, True),
                                         ("*tempbuffer", (0, 0), 0, False), ("tempbuffer", (300, 200), 0, False)):
        r = figure_case(img, api, name, tmp, size=150, ratio=ratio)
        print(f"  {name!r:<14} tmp={tmp} ratio={ratio}: wsprintf {r['printed']}  ret={r['ret']}  "
              f"obj={r['wh']}  +0xE0=0x{r['zoom']:x} +0xE4={r['aspect']}")
        if expect_hit:
            tw, th = tmp
            check(f"  {name!r}: 0x1005e140(0,0) → table[0x44](obj, 0,0, tmp, 0,0, {tw},{th}, 0, 0x13000003)、画像ファイルは読まない",
                  r["tmpget"] == [(0, 0)] and r["blit"] == [(OBJIMG, 0, 0, TMPBUF, 0, 0, tw, th, 0, 0x13000003)]
                  and not r["load"])
            check(f"    obj = {tw}×{th}、拡大率 = min(150·65536/{tw}, 150·65536/{th}) = 0x{min((150 << 16) // tw, (150 << 16) // th):x}、"
                  f"縦横比 = {ratio}·65536/1000、+0xF4 = 0、戻り値 1",
                  r["wh"] == (tw, th) and r["zoom"] == min((150 << 16) // tw, (150 << 16) // th)
                  and r["aspect"] == int(ratio * 65536 / 1000) and r["f4"] == 0 and r["ret"] == 1)
        elif name.startswith("*"):
            check(f"  {name!r} だが tempbuffer の大きさが 0: 写しても 0×0 で失敗(戻り値 0)",
                  r["tmpget"] == [(0, 0)] and r["ret"] == 0)
        else:
            check(f"  {name!r}(* 無し): パスは \"<figure>tempbuffer.png\" になり一致しない → 画像ファイルとして table[0x38] へ",
                  not r["tmpget"] and r["printed"] and r["printed"][-1].endswith("tempbuffer.png") and len(r["load"]) == 1)

    for name, expect in (("*tempbuffer", None), ("tempbuffer", None), ("円", (0x100D4528, 1)), ("星型", (0x100D4528, 6))):
        lua = LuaSandbox(img, [], api=api)
        lua.stub(FIGURE_LOAD, nargs=9)
        nva = lua.free
        lua.sb.write(nva, name.encode("cp932") + b"\x00")
        ret = lua.sb.call(OBJLOAD_FIGURE, [nva, 0xFFFFFF, 100, 4000, 0, 0])
        got = [tuple(a[:2]) for a in lua.calls_to(FIGURE_LOAD)]
        if expect is None:
            check(f"obj.load(\"figure\") の入口 0x10074420({name!r}): 図形名リスト 0x100a9a90 に無いので図形ローダを呼ばず 0",
                  ret == 0 and not got)
        else:
            check(f"0x10074420({name!r}): リストの {expect[1]} 番 → 0x10073470(\"\"(0x100d4528), {expect[1]}, …)",
                  got == [expect] and img.cstr(0x100D4528) == "")

    lua = base_lua(img, api, ["figure", "*tempbuffer"])
    seen = []
    lua.stub(OBJLOAD_FIGURE, lambda sb, a: seen.append(sb.cstr(a[0])) or 0, nargs=7)
    lua.stub(0x1005D5E0, nargs=4)
    lua.call(0x1005EF50)
    check("obj.load(\"figure\", \"*tempbuffer\") は名前をそのまま 0x10074420 の第1引数に渡す ―― 上の通り弾かれる",
          seen == ["*tempbuffer"])

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


OBJLOAD_FIGURE = 0x10074420
FIGURE_LOAD = 0x10073470
COLOR_SPLIT = 0x1006FED0


def figure_case(img, api, name, tmp, size, ratio, recolor=0):
    lua = LuaSandbox(img, [], api=api)
    sb = lua.sb
    sb.u32(TMP_W, tmp[0])
    sb.u32(TMP_H, tmp[1])
    for k, v in ((MAX_W, MW), (MAX_H, MH)):
        sb.u32(k, v)
    lua.fpip_set(0xAC, OBJIMG)
    lua.fpip_set(0xF4, 1)
    lua.stub(TEMPBUF_GET, lambda sb, a: TMPBUF, nargs=2)
    lua.stub(COLOR_SPLIT, nargs=4)
    name_va = lua.free
    sb.write(name_va, name.encode("cp932") + b"\x00")
    ret = sb.call(FIGURE_LOAD, [name_va, 0, 0xFFFFFF, size, 4000, ratio & 0xFFFFFFFF, recolor, lua.fp, lua.fpip])
    to_i = lambda v: v - (1 << 32) if v & 0x80000000 else v
    return {"ret": ret, "printed": lua.printed, "tmpget": [tuple(a[:2]) for a in lua.calls_to(TEMPBUF_GET)],
            "blit": [tuple(a[:10]) for a in lua.table_calls(0x44)], "load": lua.table_calls(0x38),
            "wh": (lua.fpip_get(0xB4), lua.fpip_get(0xB8)), "zoom": lua.fpip_get(0xE0),
            "aspect": to_i(lua.fpip_get(0xE4)), "f4": lua.fpip_get(0xF4)}


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
