"""`obj.setoption` の `culling` / `billboard` / `shadow` / `antialias` /
`focus_mode` / `blend` がどのビットを立て、それを誰が読むか。`camera_param` を
カメラ制御の外で読み書きしたら何が起きるか。

主張:

  1. **`setoption` は `fpip+0xF8` のビットを立てるだけ。**(`0x10060580` を実走)
       - `culling` n: n≠0 で bit11(`0x800`)
       - `billboard` n: bit8〜10 を消してから 1→`0x400` / 2→`0x200` / 3→`0x100`
         (0 やそれ以外は全部消えたまま)
       - `shadow` n: **n=0 で** bit13(`0x2000`)を立てる(1 で消す)
       - `antialias` n: **n=0 で** bit12(`0x1000`)を立て、`'tmp'` 描画用の
         合成モード語 `[0x101b28dc]` にも `|= 8`。n≠0 で両方消す(`[0x101b28dc]` は
         上位バイト = 合成モードだけ残す)
       - `focus_mode` "fixed_size": bit30(`0x40000000`)。消す手段は無い
       - `blend` n / 名前: `fpip+0x140` と `[0x101b28dc]` の上位バイトに合成モード、
         数値指定なら bit14(`0x4000`)、第3引数 "force" で bit24(`0x1000000`)
  2. **描画ルーチン `0x10019160` がそれをモード語へ写す**(命令照合):
     bit3→`0x200`(ポリゴン)、bit8→`0x20000`、bit9→`0x40000`、bit10→`0x80000`
     (ビルボード3種)、bit11→`0x100000`(カリング)、bit12→`|8`(アンチエイリアス無し)。
     bit30 は描画の第3引数に `0x800` を足す。
  3. **ビルボードの3ビットはカメラ経路でしか読まれない。** 頂点変換 `0x1007d430` は
     `mode & 0x10000`(カメラ制御下)でなければ 2D 経路 `0x1007dbb9` へ飛び、
     その先に `0x20000`/`0x40000`/`0x80000` を見る命令は無い。
  4. **`shadow` の受け手はカメラ補助 `0x10024530`。**(実走)カメラ状態
     `[0x1013596c + fpip+0x11C*4]` が 0(カメラ制御の外)なら**何もせず 1**。
     状態 3(シャドウマップを作るパス)で bit13 が立っていれば **0 を返す**
     (= 影を落とさない)、状態 4(影を受けて描くパス)ではモード語の `0x2000` を
     落とす(= 影を受けない)。
  5. **`antialias` の受け手はラスタライザ。** `0x10079350` が
     `[0x101ec700] = (~mode & 8) >> 3` を置き、スパン描画 `0x1007851c` は
     0 なら端の被覆率を掛けない経路へ分岐する。シャドウマップのパス
     (`mode & 0x400`)では強制的に 0。変形の無い高速経路(`mode & 0x610200 == 0`
     かつ回転・拡大なし・整数位置)はラスタライザを通らない。
  6. **`getoption("camera_param")` はカメラ状態が 0 なら固定値を返す:**
     `x=0, y=0, z=-1024, d=4194304, tx=ty=tz=0, rz=0, ux=0, uy=-1, uz=0`(すべて
     `lua_pushinteger`)。**`d` だけ 4096 で割り忘れている**(カメラ制御下では
     `[0x10135914] / 4096` を返すので、同じ既定の 1024 px が 1024 になる)。
     `setoption("camera_param", t)` はカメラ状態が 0 なら何も読まずに戻る。
     `getoption("camera_mode")` は、走っているオブジェクトが `obj->flag & 0x200`
     を持たなければ 0。
  7. **`カメラ制御オプション` の4チェックは同じビットを立てる**(`0x1008d7b0` を実走):
     `カメラの方を向く` = billboard 3、`(縦横方向のみ)` = 2、`(横方向のみ)` = 1、
     `シャドーの対象から外す` = shadow 0。

Run via main.py:
    uv run main.py inspect/extra/verify_lua_options.py
"""

import re
import struct

from tools.disasm import disasm_range
from tools.find_insn import function_start
from tools.lua_api import LuaSandbox, lua_api_globals
from tools.pe_image import PEImage

SETOPTION, GETOPTION = 0x10060580, 0x10060C40
CAM_HELPER = 0x10024530
CAM_STATE = 0x1013596C
BLEND = 0x101B28DC
U = 0xFFFFFFFF


def s32(v):
    return struct.unpack("<i", struct.pack("<I", v & U))[0]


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

    def setopt(args, f8=0, blend=0x00000000):
        lua = LuaSandbox(img, args, api=api)
        lua.fpip_set(0xF8, f8)
        lua.fpip_set(0x140, 0x7F000000)
        lua.sb.u32(BLEND, blend)
        lua.call(SETOPTION)
        return lua.fpip_get(0xF8), lua.g(BLEND), lua.fpip_get(0x140)

    print("--- 1. setoption のビット ---")
    for args, f8, exp in ((["culling", 1], 0, 0x800), (["culling", 0], 0x800, 0),
                          (["billboard", 1], 0x700, 0x400), (["billboard", 2], 0, 0x200), (["billboard", 3], 0, 0x100),
                          (["billboard", 0], 0x700, 0), (["billboard", 4], 0x400, 0),
                          (["shadow", 0], 0, 0x2000), (["shadow", 1], 0x2000, 0),
                          (["focus_mode", "fixed_size"], 0, 0x40000000), (["focus_mode", "other"], 0, 0)):
        got = setopt(args, f8)[0]
        check(f"{str(args):<28} +0xF8 0x{f8:x} → 0x{exp:x}", got == exp, f"0x{got:x}")
    f8, bl, _ = setopt(["antialias", 0], 0, 0x05000000)
    check("[\"antialias\", 0]: +0xF8 |= 0x1000、[0x101b28dc] |= 8", f8 == 0x1000 and bl == 0x05000008, f"0x{f8:x} 0x{bl:x}")
    f8, bl, _ = setopt(["antialias", 1], 0x1000, 0x05000008)
    check("[\"antialias\", 1]: +0xF8 &= ~0x1000、[0x101b28dc] &= 0xff000000", f8 == 0 and bl == 0x05000000, f"0x{f8:x} 0x{bl:x}")
    for args, exp_f8, exp_mode in ((["blend", 3], 0x4000, 3), (["blend", 99], 0x4000, 15), (["blend", -2], 0x4000, 0),
                                   (["blend", "alpha_add"], 0, 0x14), (["blend", "alpha_sub"], 0, 0x16),
                                   (["blend", 1, "force"], 0x1004000, 1)):
        f8, bl, m140 = setopt(args, 0x81000000, 0x00000008)
        check(f"{str(args):<28} +0xF8=0x{exp_f8:x} +0x140=[0x101b28dc]上位={exp_mode:#x}(下位の 8 は残る)",
              f8 == exp_f8 and m140 == exp_mode << 24 and bl == (exp_mode << 24) | 8,
              f"0x{f8:x} 0x{m140:x} 0x{bl:x}")

    print("\n--- 2. 0x10019160 のモード語(命令照合) ---")
    for va, pat, note in ((0x100191B3, r"mov ecx, dword ptr \[ebx \+ 0xf8\]", "ecx = fpip+0xF8"),
                          (0x10019223, r"test cl, 8", "bit3(drawpoly)"), (0x10019228, r"or ah, 2", "  → 0x200"),
                          (0x1001922F, r"test ch, 1", "bit8(billboard 3)"), (0x10019234, r"or eax, 0x20000", "  → 0x20000"),
                          (0x1001923D, r"test ch, 2", "bit9(billboard 2)"), (0x10019242, r"or eax, 0x40000", "  → 0x40000"),
                          (0x1001924B, r"test ch, 4", "bit10(billboard 1)"), (0x10019250, r"or eax, 0x80000", "  → 0x80000"),
                          (0x10019259, r"test ch, 8", "bit11(culling)"), (0x1001925E, r"or eax, 0x100000", "  → 0x100000"),
                          (0x10019267, r"test ch, 0x10", "bit12(antialias 0)"), (0x1001926C, r"or al, 8", "  → |8"),
                          (0x10019272, r"test ecx, 0x40000000", "bit30(focus_mode fixed_size)"),
                          (0x1001927A, r"or dh, 8", "  → 第3引数 |= 0x800")):
        expect(va, pat, note)

    print("\n--- 3. ビルボードはカメラ経路だけ ---")
    expect(0x1007D557, r"and eax, 0x10000", "0x1007d430: mode & 0x10000(カメラ制御下)")
    expect(0x1007D567, r"je 0x1007dbb9", "  でなければ 2D 経路 0x1007dbb9 へ")
    for va, bit in ((0x1007D56D, "0x20000"), (0x1007D62E, "0x40000"), (0x1007D715, "0x80000")):
        expect(va, rf"test ecx, {bit}", f"  カメラ経路の中で {bit} を見る")
    tail = []
    va = 0x1007DBB9
    for i, _ in disasm_range(img, va, 0x7DEB0 + 0x10000000 - va, resolve=False):
        tail.append(f"{i.mnemonic} {i.op_str}")
    hits = [t for t in tail if re.search(r"0x[2468]0000\b|0xe0000\b", t)]
    check("2D 経路(0x1007dbb9〜0x1007deaf)に 0x20000/0x40000/0x80000/0xe0000 を見る命令は無い", not hits, f"{hits}")

    print("\n--- 4. カメラ補助 0x10024530(shadow の受け手) ---")

    def cam(state, f8, mode=0x05000004):
        lua = LuaSandbox(img, [], api=api)
        lua.fpip_set(0x11C, 2)
        lua.fpip_set(0xF8, f8)
        lua.fpip_set(0x0C, 640)
        lua.fpip_set(0x10, 360)
        lua.sb.u32(CAM_STATE + 2 * 4, state)
        for va in (0x1007E610, 0x1004C1B0, 0x1007F030):
            lua.stub(va, nargs=20)
        mp = lua.free
        lua.sb.u32(mp, mode)
        ret = lua.sb.call(CAM_HELPER, [0, lua.fpip, mp])
        return ret, lua.g(mp), len(lua.sb.calls)

    ret, mode, n = cam(0, 0x2000)
    check("状態 0(カメラ制御の外): 何も呼ばず return 1、モード語そのまま", ret == 1 and mode == 0x05000004 and n == 0)
    ret, mode, _ = cam(2, 0)
    check("状態 2: モード語 |= 0x10000(カメラ経路)| 0x400000", ret == 1 and mode == 0x05410004, f"0x{mode:x}")
    ret, mode, _ = cam(2, 1)
    check("  +0xF8 bit0 なら さらに |= 0x8000", mode == 0x05418004, f"0x{mode:x}")
    ret, mode, _ = cam(3, 0)
    check("状態 3(シャドウマップ): |= 0x400、shadow 有効なら return 1", ret == 1 and mode & 0x400, f"0x{mode:x}")
    ret, mode, _ = cam(3, 0x2000)
    check("状態 3 で setoption(\"shadow\",0)(bit13): return 0 ―― シャドウマップに描かない(影を落とさない)", ret == 0)
    ret, mode, _ = cam(4, 0)
    check("状態 4(影を受けるパス): |= 0x2000", ret == 1 and mode & 0x2000, f"0x{mode:x}")
    ret, mode, _ = cam(4, 0x2000)
    check("状態 4 で bit13: 0x2000 を落として描く(影を受けない)", ret == 1 and not mode & 0x2000, f"0x{mode:x}")

    print("\n--- 5. antialias の受け手(命令照合) ---")
    for va, pat, note in ((0x100793A4, r"not dl", "0x10079350: ~mode"), (0x100793A9, r"and eax, 8", "  & 8"),
                          (0x100793AC, r"shr eax, 3", "  >> 3"), (0x100793B8, r"mov dword ptr \[0x101ec700\], eax", "  → [0x101ec700](1 = アンチエイリアス有効)"),
                          (0x1007851C, r"mov edx, dword ptr \[0x101ec700\]", "スパン描画: フラグを読む"),
                          (0x10078524, r"jne 0x10078699", "  1 なら端の被覆率を掛ける経路へ"),
                          (0x10079669, r"test dh, 4", "mode & 0x400(シャドウマップ)なら"),
                          (0x100796CC, r"mov dword ptr \[0x101ec700\], ecx", "  フラグを ecx(= 0)で上書き"),
                          (0x1004C294, r"test edx, 0x610200", "table[0x34] の高速経路の条件にビット 8 は入っていない")):
        expect(va, pat, note)
    def writes_ecx(lo, hi):
        out = []
        for i, _ in disasm_range(img, lo, hi - lo, resolve=False):
            if i.op_str.split(",")[0].strip() in ("ecx", "cx", "cl", "ch") and i.mnemonic not in ("cmp", "test", "push"):
                out.append(f"0x{i.address:x} {i.mnemonic} {i.op_str}")
        return out

    into = []
    for i, _ in disasm_range(img, 0x10079350, 0x10079900 - 0x10079350, resolve=False):
        m = re.fullmatch(r"(0x[0-9a-f]+)", i.op_str)
        if i.mnemonic.startswith("j") and m and 0x1007960B < int(m.group(1), 16) <= 0x100796CC \
                and not 0x1007960B <= i.address < 0x100796CC:
            into.append(i.address)
    # 区間の外から入る分岐は 0x1007955b と 0x1007957e だけで、どちらも 0x1007952c の
    # `xor ecx, ecx` から ecx を書かずに来る。ループを回った経路は 0x10079609 で 0 に戻す。
    ok = (insn(img, 0x1007952C) == "xor ecx, ecx" and insn(img, 0x10079609) == "xor ecx, ecx"
          and sorted(into) == [0x1007955B, 0x1007957E]
          and not writes_ecx(0x1007952E, 0x10079560) and not writes_ecx(0x10079560, 0x10079584)
          and not writes_ecx(0x1007960B, 0x100796CC))
    check("[0x101ec700] に書く ecx はどの経路でも 0(xor ecx,ecx が 0x1007952c と 0x10079609、その間に ecx を書く命令なし)",
          ok, f"外からの分岐 {[hex(a) for a in into]}")
    check("アンチエイリアス有無で標本化関数 [0x101e9ee0] は共通(両経路とも同じポインタを呼ぶ)",
          insn(img, 0x10078565) == insn(img, 0x10078755) == "call dword ptr [0x101e9ee0]")

    print("\n--- 6. camera_param / camera_mode ---")

    def decode_table(lua):
        out, last = {}, None
        for p in lua.pushed():
            if p[0] in ("int", "num"):
                last = p
            elif p[0] == "setfield" and last is not None:
                out[p[1]] = last
                last = None
        return out

    lua = LuaSandbox(img, ["camera_param"], api=api)
    lua.fpip_set(0x11C, 2)
    lua.call(GETOPTION)
    t = decode_table(lua)
    print(f"    状態 0: {t}")
    exp = {"x": ("int", 0), "y": ("int", 0), "z": ("int", -1024), "d": ("int", 4194304), "tx": ("int", 0),
           "ty": ("int", 0), "tz": ("int", 0), "rz": ("int", 0), "ux": ("int", 0), "uy": ("int", -1), "uz": ("int", 0)}
    check("カメラ制御の外: x=0 y=0 z=-1024 d=4194304 tx=ty=tz=0 rz=0 ux=0 uy=-1 uz=0(整数)", t == exp)
    lua = LuaSandbox(img, ["camera_param"], api=api)
    lua.fpip_set(0x11C, 2)
    lua.sb.u32(CAM_STATE + 8, 2)
    for base, v in ((0x101358F0, 0), (0x10135900, 0), (0x101358E0, -1024 << 12), (0x10135914, 1024 << 12),
                    (0x101350F0, 0), (0x101350B0, 0), (0x101350C0, 0), (0x10135100, 0)):
        lua.sb.u32(base + 8, v)
    for base, v in ((0x101350D0, 0.0), (0x10135070, -1.0), (0x10135090, 0.0)):
        lua.sb.write(base + 16, struct.pack("<d", v))
    lua.call(GETOPTION)
    t2 = decode_table(lua)
    print(f"    状態 2(同じ既定のカメラ): {t2}")
    check("カメラ制御下では d = [0x10135914]/4096 = 1024.0(実数)―― 外での 4194304 は 4096 倍",
          t2.get("d") == ("num", 1024.0) and t2.get("z") == ("num", -1024.0) and t2.get("uy") == ("num", -1.0))
    lua = LuaSandbox(img, ["camera_param", {}], api=api)
    lua.fpip_set(0x11C, 2)
    lua.call(SETOPTION)
    check("setoption(\"camera_param\", t) はカメラ状態 0 なら t を1つも読まない(lua_getfield 0回)",
          not lua.api_calls("lua_getfield"))
    lua = LuaSandbox(img, ["camera_mode"], api=api)
    lua.stub(0x10047BA0, nargs=1)
    lua.call(GETOPTION)
    check("getoption(\"camera_mode\"): 画像を持つオブジェクトでなければ 0", [p for p in lua.pushed()] == [("int", 0)])

    print("\n--- 7. カメラ制御オプション(0x1008d7b0)は同じビットを立てる ---")
    names = ["カメラの方を向く", "カメラの方を向く(縦横方向のみ)", "カメラの方を向く(横方向のみ)", "シャドーの対象から外す"]
    lua_eq = ["billboard 3", "billboard 2", "billboard 1", "shadow 0"]
    for i, exp in enumerate((0x100, 0x200, 0x400, 0x2000)):
        lua = LuaSandbox(img, [], api=api)
        chk = lua.free
        for k in range(4):
            lua.sb.u32(chk + 4 * k, int(k == i))
        lua.sb.u32(lua.fp + 0x48, chk)
        lua.fpip_set(0xF8, 0)
        lua.sb.call(0x1008D7B0, [lua.fp, lua.fpip])
        got = lua.fpip_get(0xF8)
        check(f"check[{i}] '{names[i]}' → +0xF8 |= 0x{exp:x}(= setoption の {lua_eq[i]})", got == exp, f"0x{got:x}")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
