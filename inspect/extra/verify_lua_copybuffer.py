"""`obj.copybuffer(dst, src)` の全組み合わせを実走で確かめる。`tmp`/`obj`/`frm` の
基本4方向は `verify_lua_tempbuffer.py` §3 にあり、ここでは `cache:` と `image:` を
含めた表全体と、行コピー `0x100730e0` の中身を見る。

主張:

  1. **受け付ける組み合わせ**(それ以外は何もせず `false`):

     | dst \\ src  | `frm` | `obj` | `tmp` | `cache:名前` | `image:パス` |
     | ----------- | ----- | ----- | ----- | ------------ | ------------ |
     | `tmp`       | ○    | ○    | ×    | ○           | ○           |
     | `obj`       | ○    | ×    | ○    | ○           | ○           |
     | `cache:名前`| ×    | ○    | ○    | ×           | ×           |

     `tmp`/`obj`/`frm` の比較は `lstrcmpiA`(大小無視)、`cache:`/`image:` の
     接頭辞は `0x100022d0`(バイト一致、大小を区別)。戻り値は成功で `true`。
  2. **`cache:名前` は画像キャッシュのキー `"*lua_名前"`**(64bpp)。読むときは
     `0x1000cff0` で引いて bpp = 64 のときだけ、書くときは `0x1000d170(キー, w, h, 64)`
     で同じ名前・同じ寸法のエントリを探し、無ければ `0x1000cd00` で作る。
     **詰めた行(行幅 = w·8 バイト)**で置かれ、コピーは `0x100730e0`。
  3. **`image:パス` は `<exedit のフォルダ>script\\`(サブフォルダのスクリプトなら
     `script\\<サブフォルダ>\\`)にパスを連結**して `table[0x38]`(画像ファイル
     読み込み)で直接読み込む。大きさは読めた画像の w×h。
  4. **転送先の大きさはいつも転送元に合わせて書き換わる**(tempbuffer なら
     `[0x101bac98]`/`[0x101baca0]`、obj なら `+0xB4`/`+0xB8` と Lua の
     `obj.w`/`obj.h`)。obj の座標・拡大率などは触らない。
  5. **`0x100730e0(dst, src, 行バイト数, 行数, dst の行間隔, src の行間隔)` は
     ただの行ごとの memcpy**(実走で全バイト照合)。α も含めてビット単位で写る。

Run via main.py:
    uv run main.py inspect/extra/verify_lua_copybuffer.py
"""

import random

from tools.emulate import Sandbox
from tools.lua_api import LuaSandbox, lua_api_globals
from tools.pe_image import PEImage

COPYBUFFER = 0x1005FEF0
TEMPBUF_GET = 0x1005E140
OBJ_WH = 0x1005DC60
CACHE_FIND = 0x1000CFF0       # (key, &w, &h, &bpp)
CACHE_FIND_EXACT = 0x1000D170  # (key, w, h, bpp)
CACHE_NEW = 0x1000CD00        # (w, h, bpp, key)
ROWCOPY = 0x100730E0
TMP_W, TMP_H = 0x101BAC98, 0x101BACA0
OBJ_STRIDE = 0x101539C0
EXEDIR, SUBDIR = 0x101B2B18, 0x101B2B4C

FRAME, OBJIMG, TMPBUF, CACHE = 0x0F000000, 0x0E000000, 0x0D000000, 0x0C000000
W, H, OW, OH, TW, TH, CW, CH = 640, 360, 120, 80, 300, 200, 50, 40
LW, LH = 77, 33                # image: で読めた大きさ
STRIDE = (1920 + 8) * 8


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    api = lua_api_globals(img)

    def case(dst, src, bpp=64, found=True, subdir=None):
        lua = LuaSandbox(img, [dst, src], api=api)
        sb = lua.sb
        lua.fpip_set(0x04, FRAME)
        lua.fpip_set(0x0C, W)
        lua.fpip_set(0x10, H)
        lua.fpip_set(0xAC, OBJIMG)
        lua.fpip_set(0xB4, OW)
        lua.fpip_set(0xB8, OH)
        for o in range(0xBC, 0xEC, 4):
            lua.fpip_set(o, 0x5A000000 | o)
        sb.u32(TMP_W, TW)
        sb.u32(TMP_H, TH)
        sb.u32(OBJ_STRIDE, STRIDE)
        base = lua.free + 0x2000
        sb.write(base, b"C:\\aviutl\\\x00")
        sb.u32(EXEDIR, base)
        if subdir:
            sb.write(base + 0x40, subdir.encode() + b"\x00")
            sb.u32(SUBDIR, base + 0x40)
        else:
            sb.u32(SUBDIR, 0)
        keys = []

        def find(sb, a):
            keys.append(("find", sb.cstr(a[0])))
            if not found:
                return 0
            sb.u32(a[1], CW)
            sb.u32(a[2], CH)
            sb.u32(a[3], bpp)
            return CACHE

        lua.stub(CACHE_FIND, find, nargs=4)
        lua.stub(CACHE_FIND_EXACT, lambda sb, a: keys.append(("exact", sb.cstr(a[0]), a[1], a[2], a[3])) or 0, nargs=4)
        lua.stub(CACHE_NEW, lambda sb, a: keys.append(("new", sb.cstr(a[3]), a[0], a[1], a[2])) or CACHE, nargs=4)
        lua.stub(TEMPBUF_GET, lambda sb, a: TMPBUF, nargs=2)
        lua.stub(OBJ_WH, nargs=2)
        lua.stub(ROWCOPY, nargs=6)
        loads = []

        def load(sb, a):
            loads.append((a[0], sb.cstr(a[1])))
            sb.u32(a[2], LW)
            sb.u32(a[3], LH)
            return 1
        sb.u32(lua.table + 0x38, sb.new_stub(load, nargs=6))
        lua.call(COPYBUFFER)
        ret = [a[1] for a in lua.api_calls("lua_pushboolean")]
        return {"ret": ret[0] if ret else None, "blit": [tuple(a[:10]) for a in lua.table_calls(0x44)],
                "copy": [tuple(a[:6]) for a in lua.calls_to(ROWCOPY)], "keys": keys, "loads": loads,
                "tmp": (lua.g(TMP_W), lua.g(TMP_H)), "obj": (lua.fpip_get(0xB4), lua.fpip_get(0xB8)),
                "objwh": len(lua.calls_to(OBJ_WH)),
                "geom": [lua.fpip_get(o) for o in range(0xBC, 0xEC, 4)]}

    print("--- 1. 組み合わせ表 ---")
    srcs = ["frm", "obj", "tmp", "cache:abc", "image:a.png"]
    expect_ok = {("tmp", "frm"), ("tmp", "obj"), ("tmp", "cache:abc"), ("tmp", "image:a.png"),
                 ("obj", "frm"), ("obj", "tmp"), ("obj", "cache:abc"), ("obj", "image:a.png"),
                 ("cache:abc", "obj"), ("cache:abc", "tmp")}
    print(f"    {'dst \\ src':<12}" + "".join(f"{s:<13}" for s in srcs))
    table_ok = True
    for dst in ["tmp", "obj", "cache:abc", "frm"]:
        row = []
        for src in srcs:
            r = case(dst, src)
            ok = r["ret"] == 1
            row.append("○" if ok else "×")
            moved = r["blit"] or r["copy"] or r["loads"]
            table_ok &= (ok == ((dst, src) in expect_ok)) and (bool(moved) == ok)
        print(f"    {dst:<12}" + "".join(f"{c:<13}" for c in row))
    check("○ の組み合わせだけ転送して true、× は何も転送せず false", table_ok)
    for dst, src in (("TMP", "OBJ"), ("Obj", "Frm"), ("CACHE:abc", "obj"), ("tmp", "Cache:abc"), ("tmp", "IMAGE:a.png")):
        r = case(dst, src)
        exp = dst.lower() in ("tmp", "obj")and not src.lower().startswith(("cache:", "image:")) or False
        check(f"大小文字: ({dst!r}, {src!r}) → {'true' if exp else 'false'}", (r["ret"] == 1) == exp)

    print("\n--- 2. cache: ---")
    r = case("tmp", "cache:abc")
    check("tmp ← cache:abc: 0x1000cff0(\"*lua_abc\") で引いて 0x100730e0(tmp, cache, w·8, h, obj の行バイト数, w·8)",
          r["keys"] == [("find", "*lua_abc")] and r["copy"] == [(TMPBUF, CACHE, CW * 8, CH, STRIDE, CW * 8)], f"{r['copy']}")
    check("  tempbuffer の大きさ = キャッシュの w×h", r["tmp"] == (CW, CH))
    r = case("obj", "cache:abc")
    check("obj ← cache:abc: 同じコピーを obj 画像へ。obj = w×h、Lua の obj.w/h も更新、座標などは触らない",
          r["copy"] == [(OBJIMG, CACHE, CW * 8, CH, STRIDE, CW * 8)] and r["obj"] == (CW, CH) and r["objwh"] == 1
          and r["geom"] == [0x5A000000 | o for o in range(0xBC, 0xEC, 4)])
    r = case("tmp", "cache:abc", bpp=32)
    check("キャッシュが 64bpp でなければ false(写さない)", r["ret"] == 0 and not r["copy"])
    r = case("tmp", "cache:abc", found=False)
    check("キャッシュに無ければ false", r["ret"] == 0 and not r["copy"])
    for src, size, ptr in (("obj", (OW, OH), OBJIMG), ("tmp", (TW, TH), TMPBUF)):
        r = case("cache:abc", src)
        w, h = size
        check(f"cache:abc ← {src}: 0x1000d170(\"*lua_abc\", {w}, {h}, 64) で探し、無ければ 0x1000cd00({w}, {h}, 64, キー) で作り、"
              f"0x100730e0(cache, {src}, w·8, h, w·8, obj の行バイト数)",
              r["keys"] == [("exact", "*lua_abc", w, h, 64), ("new", "*lua_abc", w, h, 64)]
              and r["copy"] == [(CACHE, ptr, w * 8, h, w * 8, STRIDE)], f"{r['keys']} {r['copy']}")

    print("\n--- 3. image: ---")
    for dst, sub, path in (("tmp", None, "C:\\aviutl\\script\\a.png"), ("obj", None, "C:\\aviutl\\script\\a.png"),
                           ("tmp", "mylib", "C:\\aviutl\\script\\mylib\\a.png")):
        r = case(dst, "image:a.png", subdir=sub)
        target = TMPBUF if dst == "tmp" else OBJIMG
        size = r["tmp"] if dst == "tmp" else r["obj"]
        check(f"{dst} ← image:a.png(サブフォルダ {sub}): table[0x38]({dst}, \"{path}\", &w, &h, 0, 0)、大きさ = 読めた {LW}×{LH}",
              r["loads"] == [(target, path)] and size == (LW, LH), f"{r['loads']} {size}")

    print("\n--- 4. 行コピー 0x100730e0 の中身(実走) ---")
    rnd = random.Random(7)
    ok_all = True
    for rowbytes, rows, dp, sp, da, sa in ((50 * 8, 7, 1928 * 8, 50 * 8, 0, 0), (13 * 8, 5, 13 * 8, 300 * 8, 8, 0),
                                           (64, 3, 128, 64, 4, 12), (7 * 8, 4, 24 * 8, 7 * 8, 2, 6)):
        sb = Sandbox(img)
        src = sb.scratch_base + 0x100 + sa
        dst = sb.scratch_base + 0x40000 + da
        sbytes = bytes(rnd.randrange(256) for _ in range(sp * rows + 64))
        dbytes = bytes(rnd.randrange(256) for _ in range(dp * rows + 64))
        sb.write(src, sbytes)
        sb.write(dst, dbytes)
        sb.call(ROWCOPY, [dst, src, rowbytes, rows, dp, sp])
        out = sb.read(dst, len(dbytes))
        exp = bytearray(dbytes)
        for y in range(rows):
            exp[y * dp:y * dp + rowbytes] = sbytes[y * sp:y * sp + rowbytes]
        ok = out == bytes(exp)
        ok_all &= ok
        print(f"    行 {rowbytes} バイト × {rows} 行、dst 間隔 {dp} / src 間隔 {sp}、ずれ {da}/{sa}: {'一致' if ok else '不一致'}")
    check("各行の先頭 行バイト数 だけを写し、行の残りと範囲外は1バイトも変えない(整列していなくても同じ)", ok_all)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
