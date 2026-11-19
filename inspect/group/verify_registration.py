"""`グループ制御` の登録構造体と、UI まわりを他の制御オブジェクトと共有していること。

主張:

  1. **登録は1個**(`[94]`、struct `0x100a6ba8`、`flag = 0x41000020`)。
     トラックバー7本(`X`/`Y`/`Z`/`拡大率`/`X軸回転`/`Y軸回転`/`Z軸回転`)、
     チェックボックス2個(`上位グループ制御の影響を受ける` 既定0 /
     `同じグループのオブジェクトを対象にする` 既定1)。`func_init`/`func_exit`/
     `func_update` は NULL、`func_WndProc = 0x1005a4f0`。

  2. **`ex_data` は20バイト = `range`(int)+ 無名16バイト。** `+0x70` の宣言の
     合計が `ex_data_size` に一致し、`ex_data_def`(`0x101b2080`)は20バイトの
     ゼロ ―― 既定の `対象レイヤー数` は 0。

  3. **`+0x78` は空ではない。** `[0,1,2,4,5,6,-1,-1,-1,3,-1,-1]` =
     X/Y/Z・X/Y/Z軸回転・拡大率の6+1枠。中心・縦横比・透明度は持たない。
     `+0x78 + 0x30` が `track_name` 配列の先頭(filter_registration.md の
     規則どおり)。`+0x74` は表示スケール `{10,10,10,100,100,100,100}` と
     グループ化マーカー `{1,1,-2,0,0,0,0}`(X/Y/Z が3成分コントロール)。
     filter_registration.md §5 の表で「―」になっていた `パーティクル出力` /
     `部分フィルタ` / `グループ制御` / `カメラ制御` は**4つとも埋まっている**
     (§3' で10登録すべてを出力)。

  4. **`ex_data` の宣言と UI は `時間制御` / `カメラ制御` と共有。** 3登録の
     `+0x70` は中身が同じ別表で、フィールド名は同じ文字列 `"range"`
     (`0x100a3db4`)を指す。`+0x5C` は3つとも `0x1008cf20`(→ `0x1005a0e0`
     コントロールを隠す)、`+0x58` は `グループ制御`/`カメラ制御` が
     `0x1005a560`(→ `0x10059eb0` 生成・表示)を共有し、`時間制御` も
     自前の前処理のあと同じ `0x10059eb0` を呼ぶ。3つの `func_WndProc` は
     どれも最初に `0x10059e10`(updown の押下処理)を呼ぶ。

  5. **struct への dword 参照は6個**: 配列のスロット1個と、コード5箇所
     (タイムラインの範囲表示 / フレーム描画の層ループ / 3D ドラッグ補助 /
     変換の組み立て `0x1005a120` の2回)。

  6. **`flag` の bit24 は表の末尾7登録([93]〜[99])だけが持つ** ―― 時間制御・
     グループ制御・カメラ制御と、カメラ制御専用の4登録。bit30 は
     filter_registration.md §5 の12登録の1つ。

Run via main.py:
    uv run main.py inspect/group/verify_registration.py
"""

from tools.filter_table import HEAD_VA, find, walk
from tools.find_insn import function_start
from tools.pe_image import PEImage
from tools.xrefs import function_owners, instruction_containing, owner_of, rel_callers, scan

NAME = "グループ制御"
STRUCT = 0x100A6BA8
FUNC_PROC = 0x1005A4C0
WNDPROC = 0x1005A4F0
FIELD_TABLE = 0x100A6A68
SLOT_MAP = 0x100A6A78           # +0x78
EXT = 0x100A6B88                # +0x74
EX_DATA_DEF = 0x101B2080
RANGE_STR = 0x100A3DB4
UI_SHOW = 0x1005A560            # +0x58 -> jmp 0x10059eb0
UI_SHOW_BODY = 0x10059EB0
UI_HIDE = 0x1008CF20            # +0x5C -> jmp 0x1005a0e0
UI_HIDE_BODY = 0x1005A0E0
UI_SPIN = 0x10059E10            # updown の UDN_DELTAPOS 相当を捌く

TRACKS = ["X", "Y", "Z", "拡大率", "X軸回転", "Y軸回転", "Z軸回転"]
CHECKS = ["上位グループ制御の影響を受ける", "同じグループのオブジェクトを対象にする"]


def field_table(img, p, size):
    """+0x70 の {u16 kind, u16 size, char *name} を ex_data_size に達するまで。"""
    out, total = [], 0
    while total < size:
        k, s, n = img.u16(p), img.u16(p + 2), img.u32(p + 4)
        out.append((k, s, n))
        total += s
        p += 8
    return out, total


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    regs = walk(img)
    by_name = {r.name: r for r in regs}

    print("--- 1. 登録は1個 ---")
    hits = find(img, NAME)
    check("登録はちょうど1個", len(hits) == 1)
    r = hits[0]
    print(f"  [{r.index}] struct=0x{r.struct_va:08x} flag=0x{r.flag:08x} "
          f"func_proc=0x{r.func_proc:08x} func_WndProc=0x{r.func_wndproc:08x}")
    check("[94] struct 0x100a6ba8, flag 0x41000020", r.index == 94 and r.struct_va == STRUCT
          and r.flag == 0x41000020)
    check("func_proc 0x1005a4c0 / func_WndProc 0x1005a4f0 / 他のコールバックは NULL",
          r.func_proc == FUNC_PROC and r.func_wndproc == WNDPROC
          and not (r.func_init or r.func_exit or r.func_update))
    for i, n in enumerate(r.track_names):
        print(f"    track[{i}] {n:<8} def={r.track_defaults[i]:>6} range={r.track_s[i]}..{r.track_e[i]}")
    check("トラックバーは X/Y/Z/拡大率/X軸回転/Y軸回転/Z軸回転 の7本", r.track_names == TRACKS)
    check("既定値は 0,0,0,10000,0,0,0", r.track_defaults == [0, 0, 0, 10000, 0, 0, 0])
    check("範囲は X/Y/Z ±999999、拡大率 0..500000、回転 ±360000",
          r.track_s == [-999999] * 3 + [0] + [-360000] * 3
          and r.track_e == [999999] * 3 + [500000] + [360000] * 3)
    check("チェックボックス2個、既定値 0 / 1(どちらも真のチェックボックス)",
          r.check_names == CHECKS and r.check_defaults == [0, 1])

    print("\n--- 2. ex_data = range(int) + 16バイト ---")
    p70 = img.u32(STRUCT + 0x70)
    tbl, total = field_table(img, p70, r.ex_data_size)
    for k, s, n in tbl:
        print(f"    kind={k} size={s:>2} name={img.cstr(n) if n else None!r}")
    check("+0x70 = 0x100a6a68", p70 == FIELD_TABLE)
    check("宣言は {1,4,'range'} + {0,16,無名} で合計 20 = ex_data_size",
          tbl == [(1, 4, RANGE_STR), (0, 16, 0)] and total == r.ex_data_size == 20)
    check("ex_data_def 0x101b2080 は20バイトのゼロ(既定の対象レイヤー数 = 0)",
          r.ex_data_def == EX_DATA_DEF and r.ex_data_def_bytes == bytes(20))

    print("\n--- 3. +0x78 / +0x74 ---")
    slots = img.i32_array(img.u32(STRUCT + 0x78), 12)
    print(f"    +0x78 = 0x{img.u32(STRUCT + 0x78):08x}: {slots}")
    check("+0x78 = 0x100a6a78、[0,1,2,4,5,6,-1,-1,-1,3,-1,-1]",
          img.u32(STRUCT + 0x78) == SLOT_MAP and slots == [0, 1, 2, 4, 5, 6, -1, -1, -1, 3, -1, -1])
    frame = ["X", "Y", "Z", "X軸回転", "Y軸回転", "Z軸回転", "中心X", "中心Y", "中心Z", "拡大率", "縦横比", "透明度"]
    used = {frame[i]: r.track_names[t] for i, t in enumerate(slots) if t >= 0}
    print(f"    枠 → トラック: {used}")
    check("枠の名前とトラック名がすべて一致(中心・縦横比・透明度は無い)",
          all(k == v for k, v in used.items()) and len(used) == 7)
    check("+0x78 + 0x30 = track_name 配列の先頭", SLOT_MAP + 0x30 == img.u32(STRUCT + 0x14))
    check("+0x74 = 0x100a6b88", r.ext_va == EXT)
    print(f"    scale={r.scale} group={r.slot1} drag={r.drag_min}..{r.drag_max}")
    check("表示スケール {10,10,10,100,100,100,100}", r.scale == [10, 10, 10, 100, 100, 100, 100])
    check("グループ化マーカー {1,1,-2,0,0,0,0}(X/Y/Z が3成分コントロール)",
          r.slot1 == [1, 1, -2, 0, 0, 0, 0])
    check("ドラッグ範囲 X/Y/Z ±20000、拡大率 0..80000、回転 ±36000",
          r.drag_min == [-20000] * 3 + [0] + [-36000] * 3
          and r.drag_max == [20000] * 3 + [80000] + [36000] * 3)

    print("\n--- 4. 時間制御 / カメラ制御 と UI を共有 ---")
    peers = [by_name["時間制御"], r, by_name["カメラ制御"]]
    for x in peers:
        p = img.u32(x.struct_va + 0x70)
        t, _ = field_table(img, p, x.ex_data_size)
        print(f"    [{x.index}] {x.name:<8} +0x58=0x{img.u32(x.struct_va + 0x58):08x} "
              f"+0x5C=0x{img.u32(x.struct_va + 0x5C):08x} +0x70=0x{p:08x} {t}")
    check("3登録とも ex_data_size 20、宣言は range(4)+無名(16)、名前は同じ文字列 0x100a3db4",
          all(x.ex_data_size == 20 and field_table(img, img.u32(x.struct_va + 0x70), 20)[0]
              == [(1, 4, RANGE_STR), (0, 16, 0)] for x in peers))
    refs = scan(img, RANGE_STR)
    data_refs = [v for v in refs if img.valid(v) and v >= 0x100A0000]
    check("\"range\" を指す .data のポインタはこの3表だけ",
          sorted(data_refs) == sorted(img.u32(x.struct_va + 0x70) + 4 for x in peers),
          f"{[hex(v) for v in data_refs]}")
    check("+0x5C は3つとも 0x1008cf20、中身は jmp 0x1005a0e0",
          all(img.u32(x.struct_va + 0x5C) == UI_HIDE for x in peers)
          and img.code(UI_HIDE, 1) == b"\xe9"
          and UI_HIDE + 5 + img.i32(UI_HIDE + 1) == UI_HIDE_BODY)
    check("+0x58: グループ制御 / カメラ制御 は 0x1005a560(jmp 0x10059eb0)を共有",
          img.u32(STRUCT + 0x58) == UI_SHOW == img.u32(by_name["カメラ制御"].struct_va + 0x58)
          and UI_SHOW + 5 + img.i32(UI_SHOW + 1) == UI_SHOW_BODY)
    t58 = img.u32(by_name["時間制御"].struct_va + 0x58)
    check("時間制御 の +0x58(0x1008cef0)も 0x10059eb0 を call する",
          0x1008CF15 in rel_callers(img, UI_SHOW_BODY) and function_start(img, 0x1008CF15) == t58)
    spin = sorted(rel_callers(img, UI_SPIN))
    owners = [function_start(img, v) for v in spin]
    print(f"    0x10059e10 の呼び手: {[hex(v) for v in spin]} (関数 {[hex(o) for o in owners]})")
    check("0x10059e10 を呼ぶのは3つの func_WndProc だけ",
          sorted(owners) == sorted(x.func_wndproc for x in peers))

    print("\n--- 5. struct 0x100a6ba8 への dword 参照 ---")
    fo = function_owners(img)
    refs = scan(img, STRUCT)
    seen = []
    for va in refs:
        if va == HEAD_VA + 4 * r.index:
            print(f"    0x{va:08x} [.data] FILTER_DLL 配列のスロット")
            seen.append("slot")
            continue
        st = function_start(img, va)
        insn = instruction_containing(img, va, STRUCT, anchor=st)
        print(f"    0x{insn.address:08x}: {insn.mnemonic} {insn.op_str:<44} (関数 0x{st:08x})")
        seen.append((insn.address, st))
    # 層ループ 0x10048d99 の関数はフレーム描画全体(巨大で前後の境界が曖昧)なので所有者は問わない
    expect = [(0x1001AE5B, 0x1001AE20), (0x10038AB9, 0x10038940), (0x10048D99, None),
              (0x1005A143, 0x1005A120), (0x1005A2F3, 0x1005A120)]
    code = [s for s in seen if s != "slot"]
    ok = len(seen) == 6 and seen.count("slot") == 1 and len(code) == 5
    for got, exp in zip(code, expect):
        ok &= got[0] == exp[0] and (exp[1] is None or got[1] == exp[1])
    check("参照は 配列スロット + 0x1001ae5b(3Dドラッグ補助) / 0x10038ab9(タイムライン) / "
          "0x10048d99(層ループ) / 0x1005a143・0x1005a2f3(変換の組み立て)", ok)

    print("\n--- 3'. +0x78 を持つ10登録すべての枠(filter_registration.md の表の訂正) ---")
    fill = {}
    for x in regs:
        p = img.u32(x.struct_va + 0x78)
        if not (p and img.valid(p)):
            continue
        s = img.i32_array(p, 12)
        fill[(x.index, x.name)] = {frame[i]: x.track_names[t] for i, t in enumerate(s) if t >= 0}
        print(f"    [{x.index:>2}] {x.name:<8} 0x{p:08x} {fill[(x.index, x.name)]}")
    check("+0x78 を持つのは10登録", len(fill) == 10)
    check("パーティクル出力: X, Y, Z, Z軸回転=回転角, 拡大率, 透明度=透過率",
          fill[(13, "パーティクル出力")] == {"X": "X", "Y": "Y", "Z": "Z", "Z軸回転": "回転角", "拡大率": "拡大率",
                                       "透明度": "透過率"})
    check("部分フィルタ: X, Y, Z軸回転=回転",
          fill[(88, "部分フィルタ")] == {"X": "X", "Y": "Y", "Z軸回転": "回転"})
    check("カメラ制御: X, Y, Z", fill[(95, "カメラ制御")] == {"X": "X", "Y": "Y", "Z": "Z"})
    check("空(全部 -1)の登録は1つも無い", all(fill.values()))

    print("\n--- 6. flag の bit24 / bit30 ---")
    b24 = [(x.index, x.name) for x in regs if x.flag & 0x01000000]
    print(f"    bit24: {b24}")
    check("bit24 を持つのは [93]〜[99] の7登録だけ", [i for i, _ in b24] == list(range(93, 100)))
    check("グループ制御 は bit30 も持つ", r.flag & 0x40000000)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
