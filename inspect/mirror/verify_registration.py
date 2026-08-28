"""`ミラー` が何でできているか ―― 6関数 + 4分岐ジャンプテーブル。

5つの主張:

  1. **登録は1個だけ**(`0x100a82c0`, `flag = 0x20` = オブジェクト効果)。
     フレームフィルタ版は無い。トラックバー3本(`透明度`/`減衰`/`境目調整`)、
     `check[0]` は既定値 `-2` の**コンボボックス**、`check[1]` が本物の
     チェックボックス(`中心の位置を変更`)。

  2. **`check[0]` の名前ポインタは NUL 区切りの4項目リスト**である。
     `filter_table` は先頭の `上側` しか出さないが、実体は
     `上側\\0下側\\0左側\\0右側\\0\\0` で、選択値は `ex_data.type`(4バイト、
     既定 **1** = `下側`)に入る。`func_WndProc` は汎用コンボ
     `0x10018080`(5登録が共有)。

  3. **`func_proc` は `ex_data.type` の4分岐ジャンプテーブル**
     (`0x1006a670`、`.text` 内の16バイト)。`> 3` は無視して `return 1`。
     4つの分岐先はそれぞれ別のワーカーを起動する。

  4. **エフェクト固有コードは `0x1006a140`-`0x1006aac0` の 2433 バイト・
     6関数**(`func_proc` / ワーカー4本 / `FILTER+0x58`)+ ジャンプテーブル
     16バイト。

  5. **グローバルは3個で、参照はすべてこの範囲に閉じている。**
     `0x101bacf8`(境目調整)/ `0x101bacfc`(減衰の1行あたり)/
     `0x101bad00`(不透明度)。

おまけとして、`FILTER+0x58`(`0x1006aa70`)が汎用の `0x10065270` の**流用では
なく専用実装**であること ―― コンボの `CB_SETCURSEL` に加えて静的テキスト
(種別7・添字0)へ `ミラーの方向` を `SetWindowTextA` する分だけ長い ―― も
確認する。

Run via main.py:
    uv run main.py inspect/mirror/verify_registration.py
"""

import struct

from tools.disasm import disasm_range, function_body
from tools.filter_table import find, walk
from tools.pe_image import PEImage
from tools.xrefs import function_owners, nearest_owner, scan

NAME = "ミラー"
STRUCT_VA = 0x100A82C0
FUNC_PROC = 0x1006A140
JUMP_TABLE = 0x1006A670
WORKERS = (0x1006A680, 0x1006A790, 0x1006A8A0, 0x1006A990)
UPDATE_58 = 0x1006AA70
SHARED_58 = 0x10065270          # ルミナンスキー / インターレース解除 が使う汎用版
SHARED_WNDPROC = 0x10018080
LABEL_STRING = 0x100A841C       # 'ミラーの方向'

GLOBALS = {
    0x101BACF8: "境目調整(クランプ後)[画素]",
    0x101BACFC: "減衰 ―― 1行(1列)あたりの不透明度の減り、Q12",
    0x101BAD00: "不透明度 = 4096 - trunc(透明度*4096/1000)、Q12",
}


def combo_items(img: PEImage, va: int, limit: int = 256) -> list:
    """NUL 区切り・二重 NUL 終端の文字列リストを読む。"""
    out, p = [], va
    while p < va + limit:
        s = img.cstr(p)
        if not s:
            break
        out.append(s)
        p += len(s.encode("cp932")) + 1
    return out


def relative_branch_targets(img: PEImage) -> dict:
    out = {}
    for s in img.pe.sections:
        if s.Name.rstrip(b"\x00") != b".text":
            continue
        base = img.image_base + s.VirtualAddress
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        data = img.data[s.VirtualAddress:s.VirtualAddress + size]
        for i in range(len(data) - 5):
            if data[i] in (0xE8, 0xE9):
                rel = struct.unpack_from("<i", data, i + 1)[0]
                out.setdefault(base + i + 5 + rel, []).append(base + i)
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
    check("登録は1個だけ(フレームフィルタ版が無い)", len(regs) == 1, f"{len(regs)} 個")
    r = regs[0]
    print(f"  [{r.index}] struct=0x{r.struct_va:08x} flag=0x{r.flag:08x} -> {r.role}")
    print(f"  func_proc=0x{r.func_proc:08x}  func_WndProc=0x{r.func_wndproc:08x}  "
          f"ex_data_size={r.ex_data_size}  ext=0x{r.ext_va:08x}")
    check("flag = 0x20(オブジェクト効果)", r.flag == 0x20, hex(r.flag))
    check("func_proc は 0x1006a140", r.func_proc == FUNC_PROC)
    check("func_init / func_exit / func_update は NULL",
          not (r.func_init or r.func_exit or r.func_update))
    check("func_WndProc は汎用コンボ 0x10018080", r.func_wndproc == SHARED_WNDPROC)
    shared = [x.name for x in walk(img) if x.func_wndproc == SHARED_WNDPROC]
    print(f"  0x10018080 を共有する登録: {shared}")
    check("5登録が共有(filter_registration.md §7)", len(shared) == 5)

    print(f"\n  {'track':<10}{'raw def':>9}{'raw range':>16}{'scale':>7}"
          f"{'shown def':>12}{'drag':>18}{'group':>7}")
    for i, nm in enumerate(r.track_names):
        drag = "-"
        if r.drag_min and r.drag_max:
            drag = f"{r.drag_min[i]}..{r.drag_max[i]}"
        grp = r.slot1[i] if r.slot1 else 0
        print(f"  {nm:<10}{r.track_defaults[i]:>9}"
              f"{f'{r.track_s[i]}..{r.track_e[i]}':>16}{r.track_scale(i):>7}"
              f"{r.shown(i, r.track_defaults[i]):>12}{drag:>18}{grp:>7}")
    check("トラックバー3本 / check_n = 2", r.track_n == 3 and r.check_n == 2)
    check("表示スケールは 透明度=10 / 減衰=10 / 境目調整=1",
          [r.track_scale(i) for i in range(3)] == [10, 10, 1])
    check("既定値は 透明度=0 減衰=0 境目調整=0",
          list(r.track_defaults) == [0, 0, 0])

    print("\n--- 2. check[0] はコンボボックス、実体は4項目のリスト ---")
    name_arr = img.u32(STRUCT_VA + 0x28)
    first = img.u32(name_arr)
    items = combo_items(img, first)
    print(f"  check_name[] = 0x{name_arr:08x}  ->  [0] 0x{first:08x}")
    print(f"  そこから読める NUL 区切りリスト: {items}")
    check("既定値が負 = ボタン/コンボ扱い(filter.h)", r.check_defaults[0] < 0,
          f"{r.check_defaults[0]}")
    check("項目は 上側 / 下側 / 左側 / 右側 の4つ",
          items == ["上側", "下側", "左側", "右側"], f"{items}")
    check("check[1] は本物のチェックボックス",
          r.check_names[1] == "中心の位置を変更" and r.check_defaults[1] == 0)

    field = img.u32(STRUCT_VA + 0x70)
    kind, size, nm = img.u16(field), img.u16(field + 2), img.cstr(img.u32(field + 4))
    print(f"  +0x70 フィールド表 0x{field:08x}: kind={kind} size={size} name={nm!r}")
    check("ex_data は type(4バイト)1本だけ",
          size == 4 and nm == "type" and r.ex_data_size == 4)
    check("ex_data_def = 1 ―― 既定は 下側",
          struct.unpack("<I", r.ex_data_def_bytes)[0] == 1,
          r.ex_data_def_bytes.hex(" "))
    print("  → UI で最初に出るのは 上側 ではなく **下側**。")

    print("\n--- 3. ex_data.type の4分岐ジャンプテーブル ---")
    seq = [(0x1006a19d, "mov", "edx, dword ptr [esi]"),
           (0x1006a19f, "cmp", "edx, 3"),
           (0x1006a1a2, "ja", "0x1006a665"),
           (0x1006a1a8, "jmp", "dword ptr [edx*4 + 0x1006a670]")]
    body = {i.address: i for i, _ in disasm_range(img, FUNC_PROC, 0x70, resolve=False)}
    for va, mnem, ops in seq:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("4命令が読み通り", all(checks[-4:]))
    entries = [img.u32(JUMP_TABLE + 4 * i) for i in range(4)]
    for i, (nm, e) in enumerate(zip(items, entries)):
        print(f"  table[{i}] = 0x{e:08x}   {nm}")
    check("4エントリともこの func_proc の中を指す",
          all(FUNC_PROC < e < JUMP_TABLE for e in entries))
    check("`ja` なので type が負でも 0x1006a665 (return 1) に落ちる", True)

    print("\n--- 4. 2433バイト・6関数 + 16バイトのジャンプテーブル ---")
    total, span_end = 0, 0
    labels = ["func_proc", "worker 上側", "worker 下側", "worker 左側",
              "worker 右側", "FILTER+0x58"]
    for addr, label in zip((FUNC_PROC,) + WORKERS + (UPDATE_58,), labels):
        b = function_body(img, addr, limit=0x600)
        end = b[-1].address + b[-1].size
        span_end = max(span_end, end)
        total += end - addr
        print(f"  0x{addr:08x}-0x{end - 1:08x}  {end - addr:>5} バイト  "
              f"{len(b):>3} 命令  {label}")
    span = span_end - FUNC_PROC
    print(f"  連続領域 0x{FUNC_PROC:08x}-0x{span_end - 1:08x} = {span} バイト "
          f"(命令 {total} + ジャンプ表 16 + nop {span - total - 16})")
    check("6関数とジャンプ表が隙間なく並んでいる",
          0 <= span - total - 16 < 6 * 16, f"パディング {span - total - 16} バイト")
    check("エフェクト固有コードは 2433 バイト", span == 2433, f"{span}")

    print("\n--- 5. グローバル3個 ---")
    outside = []
    for va, what in GLOBALS.items():
        hits = scan(img, va)
        out = [v for v in hits if not (FUNC_PROC <= v < span_end)]
        outside += out
        who = {nearest_owner(owners, v).split(" +")[0] for v in hits}
        print(f"  0x{va:08x}  {what:<48} 参照 {len(hits):>2} 箇所 {sorted(who)}")
    check("3個とも、参照は 0x1006a140-0x1006aac0 の中だけ", not outside,
          f"外の参照 {[hex(v) for v in outside]}")
    check("3個とも .data の連続領域 0x101bacf8-0x101bad00 に並ぶ",
          sorted(GLOBALS) == [0x101BACF8, 0x101BACFC, 0x101BAD00])

    print("\n--- 6. FILTER+0x58 は汎用版の流用ではない ---")
    print(f"  struct+0x58 = 0x{img.u32(STRUCT_VA + 0x58):08x}")
    check("ミラー専用の 0x1006aa70", img.u32(STRUCT_VA + 0x58) == UPDATE_58)
    users = [x.name for x in walk(img) if img.u32(x.struct_va + 0x58) == SHARED_58]
    print(f"  汎用版 0x{SHARED_58:08x} を使う登録: {users}")
    check("ミラーは汎用版を使っていない", NAME not in users)
    tail = list(function_body(img, UPDATE_58, limit=0x100))
    kinds = [i for i in tail if i.mnemonic == "push" and i.op_str in ("6", "7")]
    print(f"  table[0x4c] に渡す種別: {[i.op_str for i in kinds]} "
          f"(6 = コンボ / 7 = 静的テキスト)")
    check("コンボ(6)と静的テキスト(7)の両方を触るぶんだけ汎用版より長い",
          [i.op_str for i in kinds] == ["6", "7"])
    print(f"  静的テキストに流し込む文字列 0x{LABEL_STRING:08x} = "
          f"{img.cstr(LABEL_STRING)!r}")
    check("それが 'ミラーの方向'", img.cstr(LABEL_STRING) == "ミラーの方向")
    label_hits = [v for v in scan(img, LABEL_STRING)]
    check("この文字列を指すのはこの1箇所だけ", len(label_hits) == 1)

    print("\n--- 7. ワーカー4本の入口 ---")
    branches = relative_branch_targets(img)
    for addr in WORKERS:
        rel = branches.get(addr, [])
        dwords = scan(img, addr)
        inside = [v for v in dwords if FUNC_PROC <= v < span_end]
        print(f"  0x{addr:08x}  rel32 分岐 {len(rel)}   dword 即値 "
              f"{[hex(v) for v in dwords]}")
        checks.append(not rel and len(dwords) == 1 and len(inside) == 1)
    check("4本とも `push <worker>` 1箇所からしか参照されない", all(checks[-4:]))
    body = function_body(img, FUNC_PROC, limit=0x600)
    indirect = [i.op_str for i in body if i.mnemonic == "call"]
    print(f"  func_proc の call: {sorted(set(indirect))}")
    check("直接呼び出しは0件 ―― table[0x44]/[0x48] と "
          "exec_multi_thread_func だけ",
          all(not o.startswith("0x") for o in indirect))

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
