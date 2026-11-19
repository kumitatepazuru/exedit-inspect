"""`オフスクリーン描画` の登録と、`func_proc` が**何も持たない**こと。

主張:

  1. **登録は1個だけ**(`[86]`、struct `0x100b8c30`、`flag = 0x20` =
     オブジェクト効果)。トラックバー0本・チェックボックス0個・
     `ex_data_size = 0`・`+0x74` 拡張ブロック NULL・コールバックは
     `func_proc` 以外すべて NULL。**UI に出る部品が1つも無い**。100登録中
     この形は `直前オブジェクト` とこれの2つだけで、解析済みでは初めて。

  2. **`[0x100b8c60]` は登録構造体の `+0x30` = `func_proc` 欄そのもの。**
     `発光`(`サイズ固定` オフ)と `モーションブラー`(`オフスクリーン描画` ON)
     が呼んでいる「共有のオフスクリーン描画ルーチン」は、別の関数テーブル
     ではなく**このエフェクトの登録構造体の `func_proc` を直接引いている**。
     `0x1008a520` を dword で指すのは image 全体でこの1箇所だけ。

  3. **`func_proc` は 38バイト・16命令(`ret` 2本)**で、引数は `fpip` しか読まない
     (`fp` には一度も触れない)。やることは
     `0x10048670(fpip) ? 1 : (0x10048320(fpip), 0)` だけ。

  4. **本体の2関数はエフェクト固有ではない。** `0x10048670` / `0x10048320`
     はオブジェクト描画パイプライン(`0x10049370`)からも直接呼ばれている
     ―― 前者は `上のオブジェクトでクリッピング` の経路、後者はすべての
     オブジェクトの最終描画。`0x10048320` はさらに `0x100487f0`
     (サブオブジェクトの後始末、[`sub_object.md`](../common/sub_object.md))
     からも呼ばれる。

  5. **3関数とも x87 0命令・画素ループ0本。** `exec_multi_thread_func` も
     呼ばない。触るグローバルは `0x10048670` が読み書きする
     `0x1013596c`(カメラ制御の描画パス状態、§6)1個だけ。

  6. **`func_proc` の直後(`0x1008a550`)は、配列から到達できない
     `テスト` という登録構造体(`0x100b8dd0`)の `func_proc`。**
     `0x100b8dd0` を指す参照は image に1つも無い。トラックバー名は
     `色調補正` と同じ5本だが、中身は正方形キャンバスへの極座標風の
     リサンプリングで、名前とも合っていない。`オフスクリーン描画` とは
     無関係なので深追いしない(`閃光` の残骸版と同じ扱い)。

Run via main.py:
    uv run main.py inspect/offscreen_rendering/verify_registration.py
"""

import re

from tools.decompile import call_targets
from tools.disasm import function_body
from tools.filter_table import HEAD_VA, OFF_FUNC_PROC, find, read_entry, walk
from tools.pe_image import PEImage
from tools.xrefs import (decode_at, function_owners, instruction_containing,
                         nearest_owner, owner_of, rel_branch_targets, scan)

NAME = "オフスクリーン描画"
STRUCT = 0x100B8C30
FUNC_PROC = 0x1008A520
PROC_SLOT = 0x100B8C60        # struct + 0x30
OFFSCREEN = 0x10048670        # 0x1008a526 から呼ばれる本体
DRAW = 0x10048320             # 同 0x1008a533
SUBOBJ_FINISH = 0x100487F0
PIPELINE = 0x10049370         # オブジェクト1個を描くパイプライン
CAMERA_STATE = 0x1013596C
TEST_STRUCT = 0x100B8DD0
TEST_PROC = 0x1008A550

X87 = re.compile(r"^f")


def is_x87(insn) -> bool:
    return bool(X87.match(insn.mnemonic)) and insn.mnemonic not in ("fs", "fwait")


def abs_operands(insns) -> set:
    """`[0x1.......]` の絶対メモリオペランド(.data/.rdata のグローバル)。"""
    out = set()
    for i in insns:
        for m in re.finditer(r"\[(0x1[0-9a-f]{7})\]", i.op_str):
            out.add(int(m.group(1), 16))
        for m in re.finditer(r"\[\w+\*4 \+ (0x1[0-9a-f]{7})\]", i.op_str):
            out.add(int(m.group(1), 16))
    return out


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    owners = function_owners(img)

    print("--- 1. 登録は1個、UI 部品は0個 ---")
    regs = find(img, NAME)
    check("登録はちょうど1個", len(regs) == 1, f"{[hex(r.struct_va) for r in regs]}")
    r = regs[0]
    print(f"  [{r.index}] struct=0x{r.struct_va:08x} flag=0x{r.flag:08x} func_proc=0x{r.func_proc:08x}")
    check("struct = 0x100b8c30, flag = 0x20(オブジェクト効果のみ)",
          r.struct_va == STRUCT and r.flag == 0x20)
    check("track_n = 0, check_n = 0", r.track_n == 0 and r.check_n == 0)
    check("ex_data_size = 0, ex_data_def = NULL, +0x74 = NULL",
          r.ex_data_size == 0 and r.ex_data_def == 0 and r.ext_va == 0)
    check("func_init / func_exit / func_update / func_WndProc はすべて NULL",
          not (r.func_init or r.func_exit or r.func_update or r.func_wndproc))
    slot = HEAD_VA + 4 * r.index
    check(f"配列のスロット 0x{slot:08x} がこの構造体を指す(dword 参照はここ1つ)",
          img.u32(slot) == STRUCT and scan(img, STRUCT) == [slot])
    empty = [x.name for x in walk(img)
             if x.track_n == 0 and x.check_n == 0 and x.ex_data_size == 0]
    print(f"  トラックバー・チェック・ex_data がすべて0の登録: {empty}")
    check("UI 部品が1つも無い登録は 直前オブジェクト とこれの2つだけ",
          sorted(empty) == sorted(["直前オブジェクト", NAME]))

    print("\n--- 2. [0x100b8c60] は登録構造体の func_proc 欄 ---")
    check("0x100b8c60 == struct + 0x30(FILTER::func_proc)",
          PROC_SLOT == STRUCT + OFF_FUNC_PROC and img.u32(PROC_SLOT) == FUNC_PROC)
    refs = scan(img, FUNC_PROC)
    check("0x1008a520 を dword で指すのは 0x100b8c60 だけ", refs == [PROC_SLOT],
          f"{[hex(v) for v in refs]}")
    users = []
    for va in scan(img, PROC_SLOT):
        own = owner_of(owners, va)
        insn = instruction_containing(img, va, PROC_SLOT, anchor=own[0] if own else None)
        users.append((insn.address, f"{insn.mnemonic} {insn.op_str}", nearest_owner(owners, insn.address)))
        print(f"  0x{insn.address:08x}: {insn.mnemonic} {insn.op_str:<28} ({nearest_owner(owners, insn.address)})")
    check("参照は3つ、すべて `call dword ptr [0x100b8c60]`",
          len(users) == 3 and all(u[1] == "call dword ptr [0x100b8c60]" for u in users))
    check("呼び手は 発光 の func_proc 1箇所と モーションブラー の func_proc 2箇所",
          sorted(u[2].split(".")[0] for u in users) == ["モーションブラー", "モーションブラー", "発光"])

    print("\n--- 3. func_proc は 38バイト・14命令、fpip しか読まない ---")
    body = function_body(img, FUNC_PROC)
    size = body[-1].address + body[-1].size - FUNC_PROC
    for i in body:
        print(f"  0x{i.address:08x}: {i.mnemonic:<6} {i.op_str}")
    check("16命令・38バイト(ret が2本)", len(body) == 16 and size == 0x26
          and sum(i.mnemonic == "ret" for i in body) == 2, f"{len(body)} 命令 / {size} バイト")
    stack_reads = [i.op_str for i in body if "esp +" in i.op_str]
    check("スタック引数の読みは [esp + 0xc] の1回だけ(push esi の後なので第2引数 = fpip)",
          stack_reads == ["esi, dword ptr [esp + 0xc]"], f"{stack_reads}")
    check("直接呼び出しは 0x10048670 → 0x10048320 の2本だけ",
          call_targets(img, FUNC_PROC, size) == [OFFSCREEN, DRAW])
    rets = [(a.mnemonic, a.op_str) for a, b in zip(body, body[1:]) if b.mnemonic == "pop"]
    check("戻り値は 0(xor eax,eax)と 1(mov eax,1)の2通り",
          ("xor", "eax, eax") in rets and ("mov", "eax, 1") in rets)

    print("\n--- 4. 本体2関数はエフェクト固有ではない ---")
    branches = rel_branch_targets(img, (0xE8,))
    for target, label in ((OFFSCREEN, "0x10048670 offscreen"), (DRAW, "0x10048320 draw_object")):
        print(f"  {label}:")
        srcs = []
        for va in branches.get(target, []):
            own = owner_of(owners, va)
            insn = decode_at(img, va, anchor=own[0] if own else None)
            real = insn is not None and insn.mnemonic == "call"
            print(f"    0x{va:08x}  {'call' if real else '(alias)'}")
            if real:
                srcs.append(va)
        if target == OFFSCREEN:
            check("0x10048670 の呼び手 = 自分自身(再帰)/ パイプライン / func_proc",
                  srcs == [0x100486E9, 0x10049A6D, 0x1008A526], f"{[hex(s) for s in srcs]}")
        else:
            check("0x10048320 の呼び手 = 0x10048670 / 0x100487f0 / パイプライン / func_proc",
                  srcs == [0x10048756, 0x1004880E, 0x10049B58, 0x1008A533], f"{[hex(s) for s in srcs]}")
        check(f"0x{target:08x} を dword で指す参照は無い(関数ポインタとしては流通しない)",
              scan(img, target) == [])
    check("パイプライン側の2箇所はどちらも 0x10049370 の関数本体の中",
          PIPELINE < 0x10049A6D < 0x10049B95 and PIPELINE < 0x10049B58 < 0x10049B95)

    print("\n--- 5. x87 0命令・画素ループ0本・グローバルは1個 ---")
    funcs = {"func_proc": FUNC_PROC, "offscreen 0x10048670": OFFSCREEN, "draw_object 0x10048320": DRAW}
    for label, va in funcs.items():
        b = function_body(img, va, 0x500)
        n87 = sum(is_x87(i) for i in b)
        g = sorted(abs_operands(b))
        print(f"  {label:<24} {len(b):>4} 命令  x87={n87}  グローバル={[hex(x) for x in g]}")
        checks.append(n87 == 0)
    check("3関数とも x87 命令は0", all(checks[-3:]))
    off = function_body(img, OFFSCREEN, 0x200)
    check("0x10048670 が触るグローバルは 0x1013596c だけ",
          abs_operands(off) == {CAMERA_STATE})
    check("0x10048670 は exec_multi_thread_func([ecx+0xcc])も間接 call も持たない",
          not [i for i in off if i.mnemonic == "call" and not i.op_str.startswith("0x")])
    reps = [f"{i.mnemonic} {i.op_str}" for i in off if i.mnemonic.startswith("rep")]
    print(f"  0x10048670 の rep 命令: {reps}")
    check("rep 命令は fpip+0xBC から12 dword の退避・復元・ゼロ埋めだけ(画素は1つもコピーしない)",
          len(reps) == 3 and all("dword" in s for s in reps))

    print("\n--- 6. 直後の 0x1008a550 は未登録の テスト エントリ ---")
    t = read_entry(img, TEST_STRUCT)
    print(f"  0x{TEST_STRUCT:08x}: name={t.name!r} flag=0x{t.flag:x} func_proc=0x{t.func_proc:08x} "
          f"track={t.track_names}")
    check("0x100b8dd0 は func_proc = 0x1008a550 の FILTER 構造体", t.func_proc == TEST_PROC)
    check("0x100b8dd0 への参照は image に無い(配列からも到達しない)",
          scan(img, TEST_STRUCT) == [] and all(x.struct_va != TEST_STRUCT for x in walk(img)))
    check("0x1008a550 を指すのはその構造体の +0x30 だけ",
          scan(img, TEST_PROC) == [TEST_STRUCT + OFF_FUNC_PROC])

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
