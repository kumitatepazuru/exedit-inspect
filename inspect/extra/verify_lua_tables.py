"""framebuffer / tempbuffer まわりの「実走しにくいところ」を、命令を1つずつ
照合して確かめる(実走での検算は `verify_lua_load.py` / `verify_lua_tempbuffer.py`)。

主張:

  1. **`obj` は `luaL_register(L, "obj", 0x1009a5c0)` で登録される23関数の表。**
     `obj.load` = `0x1005ef50`。第1引数を `lstrcmpA` で種別名の表 `0x100a76e8`
     (`movie`/`image`/`text`/`figure`/`framebuffer`/`tempbuffer`/`layer`/`before`
     の8個)と比べ、ジャンプ表 `0x1005f6b8` で分岐する。framebuffer = 添字4、
     tempbuffer = 添字5。**一致すると「次の引数から x,y,w,h」**、一致しなければ
     第1引数をファイル名として `0x1005f810` で種別を推定する。
  2. **2つの分岐が違うのは「転送元」と「範囲判定に使う大きさ」と「モード語」の
     3点だけ。** framebuffer は `fpip+0x04`(ycp_edit)・`fpip+0x0C`/`+0x10`・
     `0x13000002 | (flag>>8 & 1)`、tempbuffer は `0x1005e140(0,0)`・グローバル
     `0x101bac98`/`0x101baca0`・`0x13000003`。転送先(`fpip+0xAC`)と後処理は共通。
     framebuffer の全体 `fpip+0x0C`/`+0x10` は、`0x1005d5e0` が Lua の
     `obj.screen_w`/`obj.screen_h` に書く値そのもの。
  3. **バッファの寸法。** 起動時の `0x10031090` が `0x10135c68 = 最大幅 + 8`、
     `0x10135c64 = 最大高 + 8`、`0x101539c0 = 0x10135c68 * 8`(8バイト画素の
     行バイト数)を書く。オブジェクト大バッファの確保 `0x1002a990` は
     `max(行幅*行数*8 + 16, 2MB)` を確保して先頭 + `(行幅+1)*32` を返し、
     tempbuffer の `0x1005e140` も同じ `(行幅+1)*32` を足す。フレーム描画
     `0x10048830` はオブジェクト画像 `fpip+0xAC` と対バッファ `+0xB0` を
     この `0x1002a990` で確保し(`[0x101a5320]`/`[0x101a5324]`)、行幅
     `fpip+0xEC` に `[0x10135c68]` を入れる ―― **tempbuffer はオブジェクト画像と
     同じ寸法・同じ余白(上下4行・左右4画素)の8バイト画素バッファ**。
  4. **スクリプトを実行するたびに描画先は `'frm'` に、合成モードは 0 に戻る**
     (`0x10064300`)。入れ子の実行のために退避・復元する `0x100641a0` /
     `0x10064250` は `0x101b21e4`(描画先)や `0x101b28dc`(合成モード)を
     含むが、**tempbuffer の大きさ `0x101bac98`/`0x101baca0` は含まない**。
     image 全体で大きさを書くのは `0x1005e140` と `obj.copybuffer` だけで、
     tempbuffer は**スクリプト・オブジェクト・フレームをまたいで残る**
     (キャッシュから追い出されない限り)。
  5. **`obj.draw` / `obj.drawpoly` は `[0x101b21e4] == 'tmp'` の1点で二股に分かれる。**
     `'tmp'` 側は `0x1005e140(0,0)` → `0x1007e610(TW, TH, 0x400000, 0, 0)` →
     `table[0x34]` を直接。`'frm'` 側は `0x1005ddc0` → `0x1004b200` → `0x1005e620`。
     モード語は draw が `[0x101b28dc] | 7`、drawpoly が `| 0x207`。
  6. **`0x1004b200(handle, fpip, 0x10fffff)` = オブジェクト描画パイプライン
     `0x10049370(obj, fpip, 0x10fffff)`。** パイプラインは第3引数が
     `>= 0x1000000` なら描画パラメータの初期化(`+0xBC`〜の12 dword ゼロ埋め)を
     飛ばし、エフェクト枠を `(mode ^ 0x1000000) == (枠<<16 | 通し番号+1)` に
     なるまで飛ばす。`0xfffff` はどの枠とも一致しない(枠は 0〜11)ので
     **エフェクトは1つも走らず、最終描画だけ**が行われる。描く前に
     `+0xF8 |= 0x20000`、`flag |= 0x800`(選択マーカーを描かない)、`+0x12C`
     (時間制御の表)= 0 にし、終わったら戻す。

Run via main.py:
    uv run main.py inspect/extra/verify_lua_tables.py
"""

import re

from tools.disasm import disasm_range, dump_range, function_body
from tools.find_insn import function_start, search
from tools.lua_api import lua_api_globals, obj_functions
from tools.pe_image import PEImage

OBJ_LOAD = 0x1005EF50
TYPE_NAMES = 0x100A76E8
JUMP = 0x1005F6B8
TMP_W, TMP_H = 0x101BAC98, 0x101BACA0


def insn_at(img, va: int) -> str:
    for insn, _ in disasm_range(img, va, 16, resolve=False):
        return f"{insn.mnemonic} {insn.op_str}".strip()
    return ""


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    def expect(va, pattern, note):
        got = insn_at(img, va)
        check(f"0x{va:08x}: {note}", re.fullmatch(pattern, got), got)

    img = PEImage(dll_path)
    api = lua_api_globals(img)
    by_name = {v: k for k, v in api.items()}

    print("--- 1. 登録と種別の表 ---")
    funcs = obj_functions(img)
    table = {n: f for n, f, _ in funcs}
    check("luaL_Reg は23関数、obj.load = 0x1005ef50", len(funcs) == 23 and table.get("load") == OBJ_LOAD)
    expect(0x100646B2, rf"call dword ptr \[{hex(by_name['luaL_register'])}\]", "luaL_register(L, \"obj\", 0x1009a5c0) の前半")
    expect(0x100646B8, r"push 0x1009a5c0", "  push 表")
    expect(0x100646BD, r"push 0x100a784c", f"  push \"{img.cstr(0x100A784C)}\"")
    names = img.str_array(TYPE_NAMES, 8)
    targets = img.u32_array(JUMP, 8)
    for i, (n, t) in enumerate(zip(names, targets)):
        print(f"    [{i}] {n:<12} -> 0x{t:08x}")
    check("種別名の表 = movie/image/text/figure/framebuffer/tempbuffer/layer/before",
          names == ["movie", "image", "text", "figure", "framebuffer", "tempbuffer", "layer", "before"])
    check("framebuffer -> 0x1005f3f4、tempbuffer -> 0x1005f515", targets[4] == 0x1005F3F4 and targets[5] == 0x1005F515)
    dump_range(img, 0x1005EF5B, 0xC5, "obj.load の頭: 種別名の照合", annotations={
        0x1005EF5C: "lua_gettop(L) = 引数の数",
        0x1005EF74: "luaL_checklstring(L, 1, NULL)",
        0x1005EF8D: "names[i](0x100a76e8)",
        0x1005EF96: "lstrcmpA(arg1, names[i]) ―― 大文字小文字を区別する",
        0x1005EFAC: "一致なし: 0x1005f810(arg1, n) でファイル名から種別を推定(esi = 1 のまま)",
        0x1005EFC9: "+0xBC〜+0xE8 の12 dword を 0 に(全種別共通)",
        0x1005EFD0: "+0xE0(拡大率)= 0x10000",
        0x1005EFE6: "flag &= ~0x40",
        0x1005F004: "ジャンプ表 0x1005f6b8[種別]",
        0x1005F014: "一致: esi = 2(x,y,w,h は第2引数から)、n -= 1",
    })
    for va, api_name in ((0x1005EF5C, "lua_gettop"), (0x1005EF74, "luaL_checklstring")):
        expect(va, rf"call dword ptr \[{hex(by_name[api_name])}\]", api_name)
    expect(0x1005EF96, r"call dword ptr \[0x1009a1c0\]", f"{img.import_name(0x1009A1C0)}")

    print("\n--- 2. framebuffer と tempbuffer の分岐 ---")
    dump_range(img, 0x1005F3F4, 0x7F, "framebuffer (0x1005f3f4)", annotations={
        0x1005F3FC: "x = luaL_checkinteger(L, esi)",
        0x1005F409: "y",
        0x1005F416: "w",
        0x1005F425: "h",
        0x1005F43A: "x < 0 → 0×0",
        0x1005F43E: "y < 0 → 0×0",
        0x1005F444: "fpip+0x0C = フレームの幅",
        0x1005F44B: "x + w > 幅 → 0×0",
        0x1005F44D: "fpip+0x10 = フレームの高さ",
        0x1005F455: "y + h <= 高さ → 有効",
        0x1005F463: "引数なし: w = fpip+0x0C, h = fpip+0x10, x = y = 0",
    })
    dump_range(img, 0x1005F473, 0x38, "framebuffer: 転送", annotations={
        0x1005F47B: "flag >> 8",
        0x1005F47E: "& 1 = 描画先が8バイト画素(flag & 0x100)なら転送元 8B",
        0x1005F484: "| 0x13000002: 単純コピー、転送先 8B",
        0x1005F493: "src = fpip+0x04 = ycp_edit(フレームバッファ)",
        0x1005F496: "dst = fpip+0xAC = オブジェクト画像",
        0x1005F4A4: "table[0x44](dst, 0, 0, src, x, y, w, h, 0, mode)",
    })
    expect(0x1005F493, r"mov eax, dword ptr \[ecx \+ 4\]", "framebuffer の転送元は fpip+0x04")
    expect(0x1005F484, r"or esi, 0x13000002", "モード語 0x13000002 | bit0")
    dump_range(img, 0x1005F515, 0xD4, "tempbuffer (0x1005f515)", annotations={
        0x1005F515: "大きさ 0x101bac98 == 0 → 何もせず 0×0",
        0x1005F51D: "大きさ 0x101baca0 == 0 → 同上",
        0x1005F527: "0x1005e140(0, 0) = tempbuffer の先頭画素",
        0x1005F535: "NULL → 0×0",
        0x1005F585: "範囲判定は tempbuffer の幅 0x101bac98 で",
        0x1005F592: "高さ 0x101baca0 で",
        0x1005F5A5: "引数なし: w, h = tempbuffer の大きさ",
        0x1005F5C0: "モード語 0x13000003 固定(8B → 8B の単純コピー)",
        0x1005F5D9: "dst = fpip+0xAC",
        0x1005F5E4: "→ framebuffer と同じ table[0x44] 呼び出しへ合流",
    })
    expect(0x1005F5C0, r"push 0x13000003", "tempbuffer のモード語は flag を見ない")
    expect(0x1005F5E4, r"jmp 0x1005f4a4", "転送は framebuffer 分岐の call へ合流")
    dump_range(img, 0x1005F4B0, 0x56, "共通の後処理", annotations={
        0x1005F4B6: "+0xB4 = w",
        0x1005F4C6: "+0xB8 = h",
        0x1005F4D1: "+0xF4 = 0(8バイト画素)",
        0x1005F4E6: "+0xF8 &= 0x7fffff00",
        0x1005F501: "0x1005d5e0(L, fpip, fp, 0): Lua の obj テーブルを書き直す",
    })

    expect(0x1005D627, r"mov ebx, dword ptr \[ebp \+ 0xc\]", "0x1005d5e0: ebx = 第2引数 = fpip")
    expect(0x1005D892, r"mov eax, dword ptr \[ebx \+ 0xc\]", "  fpip+0x0C を push して")
    expect(0x1005D89D, r"push 0x100a780c", f"  lua_setfield(L, -2, \"{img.cstr(0x100A780C)}\")")
    expect(0x1005D8AB, r"mov ecx, dword ptr \[ebx \+ 0x10\]", "  fpip+0x10 を push して")
    expect(0x1005D8B6, r"push 0x100a7800", f"  lua_setfield(L, -2, \"{img.cstr(0x100A7800)}\")"
           " ―― framebuffer の全体 = obj.screen_w × obj.screen_h")

    print("\n--- 3. バッファの寸法 ---")
    dump_range(img, 0x100312A5, 0x36, "0x10031090(起動時)", annotations={
        0x100312AD: "0x10196748 = 最大キャンバス幅",
        0x100312B3: "0x101920e0 = 最大キャンバス高",
        0x100312B8: "+8",
        0x100312BB: "+8",
        0x100312BE: "0x10135c68 = 行幅[画素] = 最大幅 + 8",
        0x100312C4: "0x10135c64 = 行数 = 最大高 + 8",
        0x100312D5: "0x101539c0 = 行幅 * 8 = 8バイト画素の行バイト数",
    })
    expect(0x100312BE, r"mov dword ptr \[0x10135c68\], ecx", "行幅の書き込み(image 中で唯一)")
    w_writers = [i.address for i in search(img, r"^mov dword ptr \[0x10135c6[48]\], ")]
    check("0x10135c68 / 0x10135c64 を書くのは 0x10031090 の2命令だけ",
          w_writers == [0x100312BE, 0x100312C4], f"{[hex(a) for a in w_writers]}")
    dump_range(img, 0x1002A990, 0x3E, "0x1002a990: オブジェクト大バッファの確保", annotations={
        0x1002A99C: "行幅 * 行数 * 8 + 16",
        0x1002A9AA: "最低 2MB",
        0x1002A9C5: "(行幅 + 1)",
        0x1002A9C8: "* 32 = 4行 + 4画素",
        0x1002A9CB: "確保先頭 + (行幅+1)*32 を返す",
    })
    dump_range(img, 0x100488EF, 0x60, "フレーム描画 0x10048830: fpip(esp+0x34)の画像バッファ", annotations={
        0x100488EF: "未確保なら 0x1002a990",
        0x100488F4: "→ [0x101a5320]",
        0x10048902: "未確保なら 0x1002a990",
        0x10048907: "→ [0x101a5324]",
        0x10048918: "esp+0xE4 = fpip+0xB0 = [0x101a5324](対バッファ)",
        0x10048924: "esp+0x120 = fpip+0xEC(行幅)= [0x10135c68]",
        0x10048932: "esp+0xE0 = fpip+0xAC = [0x101a5320](オブジェクト画像)",
        0x10048948: "esp+0x124 = fpip+0xF0(行数)= [0x101920e0] = 最大高",
    })
    for va, pat, note in ((0x100488EF, r"call 0x1002a990", "fpip+0xAC の元 [0x101a5320] は 0x1002a990 で確保"),
                          (0x10048902, r"call 0x1002a990", "fpip+0xB0 の元 [0x101a5324] も同じ"),
                          (0x10048932, r"mov dword ptr \[esp \+ 0xe0\], edx", "0x34 + 0xAC = 0xE0"),
                          (0x10048918, r"mov dword ptr \[esp \+ 0xe4\], eax", "0x34 + 0xB0 = 0xE4"),
                          (0x10048924, r"mov dword ptr \[esp \+ 0x120\], eax", "0x34 + 0xEC = 0x120 ← [0x10135c68]")):
        expect(va, pat, note)
    dump_range(img, 0x1005E1F8, 0x0C, "0x1005e140 も同じ余白を足す", annotations={
        0x1005E1FE: "(行幅 + 1)", 0x1005E1FF: "* 32", 0x1005E202: "キャッシュの先頭に足す",
    })
    check("0x1002a990 と 0x1005e140 はどちらも `inc; shl 5; add` で (行幅+1)*32 を足す",
          [insn_at(img, a) for a in (0x1002A9C5, 0x1002A9C8)] == ["lea eax, [edx + 1]", "shl eax, 5"]
          and [insn_at(img, a) for a in (0x1005E1FE, 0x1005E1FF)] == ["inc ecx", "shl ecx, 5"])

    print("\n--- 4. スクリプト実行ごとのリセットと、残るもの ---")
    expect(0x100643F3, r"mov dword ptr \[0x101b21e4\], 0x6d7266", "実行の頭で描画先 = 'frm'")
    expect(0x100643FD, r"mov dword ptr \[0x101b28dc\], ebx", "合成モード = 0(ebx = 0)")
    save = function_body(img, 0x100641A0)
    restore = function_body(img, 0x10064250)
    globs = lambda body: {int(m, 16) for i in body for m in re.findall(r"\[(0x101[0-9a-f]{5})\]", i.op_str)}
    gs, gr = globs(save), globs(restore)
    print(f"    0x100641a0 が触るグローバル {len(gs)} 個 / 0x10064250 {len(gr)} 個")
    check("退避・復元の対象に描画先 0x101b21e4 と合成モード 0x101b28dc が入っている",
          {0x101B21E4, 0x101B28DC} <= gs and {0x101B21E4, 0x101B28DC} <= gr)
    check("tempbuffer の大きさ 0x101bac98 / 0x101baca0 は退避・復元の対象に入っていない",
          not ({TMP_W, TMP_H} & (gs | gr)))
    writers = [i.address for i in search(img, r"^mov dword ptr \[0x101bac(98|a0)\], ")]
    owners = sorted({function_start(img, a) for a in writers})
    print(f"    大きさを書く命令 {[hex(a) for a in writers]}")
    print(f"    それを含む関数 {[hex(a) for a in owners]}")
    copybuffer = table["copybuffer"]
    check("大きさを書くのは 0x1005e140(取得・作り直し)と obj.copybuffer だけ",
          set(owners) == {0x1005E140, copybuffer})

    print("\n--- 5. obj.draw / obj.drawpoly の二股 ---")
    for name, cmp_va, tmp_calls, frm_calls, mode_va, mode_imm in (
            ("draw", 0x1005E287, (0x1005E3B7, 0x1005E3E0), (0x1005E46F, 0x1005E5EC, 0x1005E604), 0x1005E3F6, "al, 7"),
            ("drawpoly", 0x1005E6BE, (0x1005E9E2, 0x1005EA0C), (0x1005EA91, 0x1005EF05, 0x1005EF31), 0x1005EA33, "edx, 0x207")):
        check(f"obj.{name} = 0x{table[name]:08x}", table[name] in (0x1005E250, 0x1005E680))
        expect(cmp_va, r"cmp dword ptr \[0x101b21e4\], 0x706d74", f"obj.{name}: 描画先 == 'tmp' か")
        for va, tgt in zip(tmp_calls, (0x1005E140, 0x1007E610)):
            expect(va, rf"call {hex(tgt)}", f"  'tmp' 側")
        for va, tgt in zip(frm_calls, (0x1005DDC0, 0x1004B200, 0x1005E620)):
            expect(va, rf"call {hex(tgt)}", f"  'frm' 側")
        expect(mode_va, rf"or {mode_imm}", f"  'tmp' 側のモード語 = [0x101b28dc] | {mode_imm.split(', ')[1]}")
    expect(0x1005E5DF, r"push 0x10fffff", "draw の 'frm' 側: 0x1004b200 の第3引数")

    print("\n--- 6. 0x1004b200 → パイプライン 0x10049370 ---")
    dump_range(img, 0x1004B253, 0xAB, "0x1004b200", annotations={
        0x1004B281: "+0xF8 |= 0x20000(描く間だけ)",
        0x1004B287: "+0x12C(時間制御の表)= 0(描く間だけ)",
        0x1004B29D: "第3引数が 0 以外なら flag |= 0x800(選択マーカーを描かない)",
        0x1004B2B7: "0x10049370(obj, fpip, 第3引数)",
        0x1004B2D3: "以下、+0x13C/+0x138/+0x140/flag/+0xF8/+0x12C を戻す",
    })
    expect(0x1004B2B7, r"call 0x10049370", "オブジェクト描画パイプラインを呼ぶ")
    dump_range(img, 0x1004948E, 0x11, "パイプライン: 初期化を飛ばす条件", annotations={
        0x1004948E: "第3引数 >= 0x1000000",
        0x10049499: "→ +0xBC〜の12 dword ゼロ埋め(0x1004949f〜)を飛ばす",
    })
    dump_range(img, 0x10049642, 0x55, "パイプライン: エフェクト枠を飛ばす条件", annotations={
        0x10049642: "第3引数 bit24",
        0x10049666: "通し番号 + 1",
        0x1004966D: "枠 << 16",
        0x10049679: "mode ^ 0x1000000",
        0x10049681: "一致しなければこの枠を飛ばす(0x1004997e = 次の枠へ)",
        0x10049687: "一致したら mode = 0 ―― 以降の枠は普通に走る",
    })
    check("0x10fffff ^ 0x1000000 = 0xfffff の上位 = 枠 15 > 11 ―― どの枠とも一致しない",
          (0x10FFFFF ^ 0x1000000) >> 16 == 0xF)
    expect(0x10049B58, r"call 0x10048320", "ループのあと最終描画(オブジェクト描画)")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
