"""`波紋` が何でできているか ―― 3関数と、**`詳細設定` ダイアログの共有機構**。

5つの主張:

  1. **登録は1個だけ**(`0x100ae830`, `flag = 0x20`)。トラックバー5本
     (`中心X`/`中心Y`/`幅`/`高さ`/`速度`)、`check[0]` は既定値 `-1` の
     **ボタン**(`詳細設定`)、`ex_data` は 12 バイト。

  2. **エフェクト固有コードは `0x10082da0`-`0x1008336c` の 1485 バイト・
     3関数**(`func_proc` / ワーカー / `func_WndProc`)。

  3. **`+0x70` の後ろに「もう1つのリスト」がある。** 前半3つ
     (`num`/`interval`/`add`、各4バイト)がちょうど `ex_data_size = 12` を
     使い切り、その**後ろ**に `{kind=3, フィールド添字, 日本語ラベル}` が
     3つ並ぶ。`func_WndProc` はそのアドレス(`0x100ae758`)を共有ダイアログ
     `0x10022c80` に渡す。

  4. **その共有ダイアログを使うのは3エフェクトだけ** ―― `ノイズ`(`シード`)、
     `波紋`(3項目)、`音声波形表示`(6項目)。どれも `詳細設定` ボタンから
     `table[0x80]` を呼んでから `0x10022c80(fp, 記述子)` へ入る。

  5. **グローバルは8個**(`0x10230940`〜`0x1023096c`)で、参照はすべて
     この 1485 バイトの中。うち3つは double(x87 で作った定数)。

Run via main.py:
    uv run main.py inspect/ripple/verify_registration.py
"""

import struct

from tools.disasm import disasm_range, function_body
from tools.filter_table import find, walk
from tools.pe_image import PEImage
from tools.xrefs import function_owners, nearest_owner, scan

NAME = "波紋"
STRUCT_VA = 0x100AE830
FUNC_PROC = 0x10082DA0
WORKER = 0x10082EB0
WNDPROC = 0x10083330
END = 0x1008336D
FIELD_TABLE = 0x100AE740
DIALOG_DESC = 0x100AE758
SHARED_DIALOG = 0x10022C80

GLOBALS = {
    0x10230940: ("int", "増幅減衰回数 × (波紋間隔+1)"),
    0x10230948: ("double", "1 / (幅 × 0.4) ―― 波長の逆数"),
    0x10230950: ("double", "高さ × 12.8 ―― 振幅"),
    0x10230958: ("double", "速度 × 経過秒 × 0.2 ―― 波面の位置"),
    0x10230960: ("int", "波紋数 × (波紋間隔+1)"),
    0x10230964: ("int", "波紋間隔 + 1"),
    0x10230968: ("int", "w + 2*中心X + 1 ―― 半画素単位の中心 x"),
    0x1023096C: ("int", "h + 2*中心Y + 1 ―― 同 y"),
}
FTOL = 0x10091AD8


def descriptor(img: PEImage, va: int) -> list:
    """`{u16 kind; u16 index; char *label}` の NUL 終端リスト。"""
    out = []
    for i in range(16):
        kind = img.u16(va + 8 * i)
        idx = img.u16(va + 8 * i + 2)
        ptr = img.u32(va + 8 * i + 4)
        if kind == 0 and ptr == 0:
            break
        out.append((kind, idx, img.cstr(ptr) if img.valid(ptr) and ptr else None))
    return out


def rel_callers(img: PEImage, target: int) -> list:
    out = []
    for s in img.pe.sections:
        if s.Name.rstrip(b"\x00") != b".text":
            continue
        base = img.image_base + s.VirtualAddress
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        data = img.data[s.VirtualAddress:s.VirtualAddress + size]
        for i in range(len(data) - 5):
            if data[i] == 0xE8:
                rel = struct.unpack_from("<i", data, i + 1)[0]
                if base + i + 5 + rel == target:
                    out.append(base + i)
    return out


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    owners = function_owners(img)
    regs = find(img, NAME)

    print("--- 1. 登録エントリ ---")
    check("登録は1個だけ", len(regs) == 1, f"{len(regs)} 個")
    r = regs[0]
    print(f"  [{r.index}] struct=0x{r.struct_va:08x} flag=0x{r.flag:08x} -> {r.role}")
    print(f"  func_proc=0x{r.func_proc:08x}  func_WndProc=0x{r.func_wndproc:08x}  "
          f"ex_data_size={r.ex_data_size}")
    check("flag = 0x20(オブジェクト効果のみ)", r.flag == 0x20)
    check("func_init / func_exit / func_update は NULL",
          not (r.func_init or r.func_exit or r.func_update))
    check("FILTER+0x58(設定ウィンドウ更新)も NULL",
          not img.u32(STRUCT_VA + 0x58))

    print(f"\n  {'track':<8}{'raw def':>9}{'raw range':>16}{'scale':>7}"
          f"{'shown def':>12}{'group':>7}")
    for i, nm in enumerate(r.track_names):
        grp = r.slot1[i] if r.slot1 else 0
        print(f"  {nm:<8}{r.track_defaults[i]:>9}"
              f"{f'{r.track_s[i]}..{r.track_e[i]}':>16}{r.track_scale(i):>7}"
              f"{r.shown(i, r.track_defaults[i]):>12}{grp:>7}")
    print(f"  check[0] {r.check_names[0]!r} default={r.check_defaults[0]} "
          f"({'ボタン' if r.check_defaults[0] < 0 else 'チェックボックス'})")
    check("トラックバー5本 / check_n = 1", r.track_n == 5 and r.check_n == 1)
    check("表示スケールは 中心X/中心Y=1、幅/高さ/速度=10",
          [r.track_scale(i) for i in range(5)] == [1, 1, 10, 10, 10])
    check("既定値は 中心X=0 中心Y=0 幅=300 高さ=150 速度=1500",
          list(r.track_defaults) == [0, 0, 300, 150, 1500])
    check("check[0] は既定値が負 = ボタン", r.check_defaults[0] < 0)
    check("中心X/中心Y は2成分コントロールとしてまとめられている",
          r.slot1 and r.slot1[:2] == [1, -1], f"{r.slot1}")
    print("  (斜めクリッピング は同じ 中心X/中心Y を持ちながらマーカーが")
    print("   全ゼロで、独立した2本のスライダーになる ―― param_scaling.md §1)")

    print("\n--- 2. 1485バイト・3関数 ---")
    total = 0
    for addr, label in ((FUNC_PROC, "func_proc"), (WORKER, "ワーカー"),
                        (WNDPROC, "func_WndProc")):
        b = function_body(img, addr, limit=0x600)
        end = b[-1].address + b[-1].size
        total += end - addr
        print(f"  0x{addr:08x}-0x{end - 1:08x}  {end - addr:>5} バイト  "
              f"{len(b):>3} 命令  {label}")
    span = END - FUNC_PROC
    print(f"  連続領域 0x{FUNC_PROC:08x}-0x{END - 1:08x} = {span} バイト "
          f"(命令 {total}、残り {span - total} は nop)")
    check("3関数が隙間なく並んでいる", 0 <= span - total < 3 * 16)
    check("エフェクト固有コードは 1485 バイト", span == 1485, f"{span}")
    print("  ワーカー1本が 1137 バイトで全体の 77% ―― 双一次補間"
          "(verify_bilinear.py)がその大半。")

    print("\n--- 3. +0x70 は2つのリストが背中合わせ ---")
    print(f"  0x{FIELD_TABLE:08x} からの生の並び:")
    for i in range(8):
        kind = img.u16(FIELD_TABLE + 8 * i)
        size = img.u16(FIELD_TABLE + 8 * i + 2)
        ptr = img.u32(FIELD_TABLE + 8 * i + 4)
        label = repr(img.cstr(ptr)) if img.valid(ptr) and ptr else "-"
        mark = ""
        if 8 * i == DIALOG_DESC - FIELD_TABLE:
            mark = "   <- func_WndProc が渡すのはここから"
        print(f"    +0x{8 * i:02x}  kind={kind} size/idx={size} {label}{mark}")
        if kind == 0 and ptr == 0:
            break
    front = [(img.u16(FIELD_TABLE + 8 * i), img.u16(FIELD_TABLE + 8 * i + 2),
              img.cstr(img.u32(FIELD_TABLE + 8 * i + 4))) for i in range(3)]
    check("前半3つは kind=1 の4バイト整数 num / interval / add",
          [f[:2] for f in front] == [(1, 4)] * 3
          and [f[2] for f in front] == ["num", "interval", "add"])
    check("その合計がちょうど ex_data_size = 12", sum(f[1] for f in front) == 12)
    desc = descriptor(img, DIALOG_DESC)
    check("後半は kind=3 の3エントリ(添字 0/1/2 + 日本語ラベル)",
          [(k, i) for k, i, _ in desc] == [(3, 0), (3, 1), (3, 2)],
          f"{desc}")
    check("ラベルは 波紋数 / 波紋間隔 / 増幅減衰回数",
          [n for _, _, n in desc] == ["波紋数", "波紋間隔", "増幅減衰回数"])
    print("  → 添字は前半のフィールド番号。`ex_data.num` を `波紋数` という")
    print("    名前でダイアログに出す、という対応表である。")
    print("  (`ex_data` の中の色フィールドも kind=3 で宣言されるが、そちらは")
    print("   `size` が本当にバイト数(3 か 6)。**この後半リストは")
    print("   `ex_data_size` を使い切った後ろに置かれている**ので、")
    print("   `glint/verify_ex_data_layout.py` の集計には入らない。)")

    print("\n--- 4. 共有ダイアログ 0x10022c80 ---")
    callers = rel_callers(img, SHARED_DIALOG)
    for va in callers:
        print(f"  0x{va:08x}  {nearest_owner(owners, va)}")
    check("呼ぶのは3エフェクトだけ", len(callers) == 3, f"{len(callers)} 箇所")
    check("そのうち1つが 波紋 の func_WndProc",
          any(WNDPROC <= v < END for v in callers))
    for name, va in (("ノイズ", 0x100A8DE0), ("波紋", DIALOG_DESC),
                     ("音声波形表示", 0x100BA240)):
        d = descriptor(img, va)
        print(f"  {name:<12} 0x{va:08x}  "
              + ", ".join(f"[{i}]{n}" for _, i, n in d))
        checks.append(all(k == 3 for k, _, _ in d) and len(d) >= 1)
    check("3つとも {kind=3, 添字, ラベル} のリスト", all(checks[-3:]))

    seq = [(0x10083330, "cmp", "dword ptr [esp + 8], 0x702"),
           (0x1008333a, "cmp", "word ptr [esp + 0xc], 0x1e1b"),
           (0x10083354, "call", "dword ptr [eax + 0x80]"),
           (0x1008335a, "push", "0x100ae758"),
           (0x10083360, "call", "0x10022c80")]
    body = {i.address: i for i, _ in disasm_range(img, WNDPROC, 0x40, resolve=False)}
    print("\n  func_WndProc の全体(19命令):")
    for va, mnem, ops in seq:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"    0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("WM_FILTER_COMMAND(0x702)+ ボタン(0x1e1b)だけを見る", all(checks[-5:]))
    print("    `0x1e1b` はボタン押下の通知 ID(filter_registration.md §7)。")
    print("    `table[0x80]` を先に呼ぶのは 発光/グロー/ライト の色ボタンと同じ作法。")

    print("\n--- 5. グローバル8個 ---")
    outside = []
    for va, (typ, what) in GLOBALS.items():
        hits = scan(img, va)
        out = [v for v in hits if not (FUNC_PROC <= v < END)]
        outside += out
        who = {nearest_owner(owners, v).split(" +")[0] for v in hits}
        print(f"  0x{va:08x} {typ:<7} {what:<38} 参照 {len(hits)} 箇所 {sorted(who)}")
    check("8個とも、参照は 0x10082da0-0x1008336c の中だけ", not outside,
          f"外の参照 {[hex(v) for v in outside]}")
    doubles = [va for va, (t, _) in GLOBALS.items() if t == "double"]
    check("うち3つは double(8バイト境界に並ぶ)",
          all(va % 8 == 0 for va in doubles), f"{[hex(v) for v in doubles]}")
    print(f"  ex_data_def は 0x{r.ex_data_def:08x}(12バイトのゼロ)で、"
          f".data のグローバルの続きに置かれている。")
    check("ex_data_def はグローバルのすぐ後ろ",
          r.ex_data_def == max(GLOBALS) + 4)

    print("\n--- 6. 直接呼び出し先 ---")
    calls = set()
    for addr, size in ((FUNC_PROC, WORKER - FUNC_PROC),
                       (WORKER, WNDPROC - WORKER), (WNDPROC, END - WNDPROC)):
        for insn, _ in disasm_range(img, addr, size, resolve=False):
            if insn.mnemonic == "call" and insn.op_str.startswith("0x"):
                calls.add(int(insn.op_str, 16))
    print(f"  {[hex(t) for t in sorted(calls)]}")
    check("_ftol と共有ダイアログだけ",
          sorted(calls) == sorted([FTOL, SHARED_DIALOG]),
          f"{[hex(t) for t in sorted(calls)]}")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
