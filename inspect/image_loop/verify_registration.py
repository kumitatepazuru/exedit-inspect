"""`画像ループ` が何でできているか ―― 2登録・別実装・ワーカー0個。

5つの主張:

  1. **登録は2個で `func_proc` は別々**(`0x100a6df8` オブジェクト効果 →
     `0x1005a570`、`0x100a6f20` フレームフィルタ → `0x1005ac70`)。
     `+0x74` 拡張ブロックは共有。**チェックボックス `個別オブジェクト` は
     オブジェクト側にしか無い**(フレーム側は `check_n = 0`)。
     `ぼかし` の `サイズ固定` などと同じ「フレームには概念が無い設定」である。

  2. **エフェクト固有コードは `0x1005a570`-`0x1005b046` の 2775 バイト・
     2関数**。ワーカーも `func_WndProc` も `ex_data` もグローバルも**1つも
     無い**。すべて `table[...]` 経由の矩形転送・縮小・別オブジェクト描画で
     済ませている。

  3. **グローバルを1つも使わない3例目**。`ルミナンスキー` / `音量フェード` に
     続く([`filter_registration.md` §6](../common/filter_registration.md))。
     理由も同じで、`exec_multi_thread_func` を呼ばないから引数を渡す必要が無い。

  4. **`0x1004b200`(別オブジェクトとして描画)と `0x100487f0` を呼ぶ。**
     後者を呼ぶのはイメージ中で `オブジェクト分割` / `テキスト` /
     `画像ループ` の3つだけで、どれも「元のオブジェクトを分身に分けて描き、
     自分は `return 0` で消える」形である([`sub_object.md`](../common/sub_object.md))。

  5. **`fpip+0x120` / `+0x124`(サブオブジェクトの通し番号と総数)を
     読んで書く。** 読み手であり書き手でもあるのは `画像ループ` だけで、
     入れ子にできることを意味する。

Run via main.py:
    uv run main.py inspect/image_loop/verify_registration.py
"""

import struct

from tools.disasm import disasm_range, function_body
from tools.filter_table import find, walk
from tools.pe_image import PEImage
from tools.xrefs import function_owners, nearest_owner, scan

NAME = "画像ループ"
PROC_OBJ = 0x1005A570
PROC_FRAME = 0x1005AC70
END = 0x1005B047
DRAW_AS_OBJECT = 0x1004B200
FINISH_SUB = 0x100487F0
FTOL = 0x10091AD8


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
    check("登録は2個", len(regs) == 2, f"{len(regs)} 個")
    for r in regs:
        print(f"  [{r.index}] struct=0x{r.struct_va:08x} flag=0x{r.flag:08x} "
              f"func_proc=0x{r.func_proc:08x} check_n={r.check_n} "
              f"ext=0x{r.ext_va:08x} -> {r.role}")
    check("func_proc は別々", sorted(r.func_proc for r in regs)
          == [PROC_OBJ, PROC_FRAME])
    check("+0x74 拡張ブロックは共有", len({r.ext_va for r in regs}) == 1)
    check("コールバックは func_proc 以外すべて NULL",
          not any(r.func_init or r.func_exit or r.func_update or r.func_wndproc
                  for r in regs))
    check("ex_data も無い", not any(r.ex_data_size for r in regs))

    obj, frame = (regs[0], regs[1]) if regs[0].flag & 0x20 else (regs[1], regs[0])
    print(f"\n  {'track':<8}{'raw def':>9}{'raw range':>16}{'scale':>7}"
          f"{'shown def':>12}{'group':>7}")
    for i, nm in enumerate(obj.track_names):
        grp = obj.slot1[i] if obj.slot1 else 0
        print(f"  {nm:<8}{obj.track_defaults[i]:>9}"
              f"{f'{obj.track_s[i]}..{obj.track_e[i]}':>16}{obj.track_scale(i):>7}"
              f"{obj.shown(i, obj.track_defaults[i]):>12}{grp:>7}")
    print(f"  オブジェクト側 check: {obj.check_names}")
    print(f"  フレーム側     check: {frame.check_names}")
    check("トラックバー4本は両方同じ",
          obj.track_names == frame.track_names and obj.track_n == 4)
    check("表示スケールは 横回数/縦回数=1、速度X/速度Y=10",
          [obj.track_scale(i) for i in range(4)] == [1, 1, 10, 10])
    check("既定値は 横回数=1 縦回数=1 速度X=0 速度Y=0",
          list(obj.track_defaults) == [1, 1, 0, 0])
    check("チェックボックスはオブジェクト側だけ(個別オブジェクト)",
          obj.check_n == 1 and frame.check_n == 0
          and obj.check_names == ["個別オブジェクト"])
    mismatched = sorted({x.name for x in walk(img)
                         if len([y for y in walk(img) if y.name == x.name]) == 2
                         and len({y.check_n for y in walk(img)
                                  if y.name == x.name}) == 2})
    print(f"  2登録でチェック数が食い違うエフェクト: {mismatched}")
    check("フレーム版にだけ無いチェックを持つのは 画像ループ を含む10エフェクト",
          NAME in mismatched and len(mismatched) == 10, f"{len(mismatched)} 個")
    print("  `ぼかし` などの `サイズ固定` と同じで、**フレームには概念が無い**")
    print("  設定はオブジェクト側にしか出ない。`個別オブジェクト` もその一つ。")
    check("速度X/速度Y は2成分コントロールにまとめられていない",
          not obj.slot1 or not any(obj.slot1), f"{obj.slot1}")

    print("\n--- 2. 2775バイト・2関数、ワーカーもグローバルも無し ---")
    total = 0
    for addr, label in ((PROC_OBJ, "func_proc(オブジェクト)"),
                        (PROC_FRAME, "func_proc(フレーム)")):
        b = function_body(img, addr, limit=0x800)
        end = b[-1].address + b[-1].size
        total += end - addr
        print(f"  0x{addr:08x}-0x{end - 1:08x}  {end - addr:>5} バイト  "
              f"{len(b):>3} 命令  {label}")
    span = END - PROC_OBJ
    print(f"  連続領域 0x{PROC_OBJ:08x}-0x{END - 1:08x} = {span} バイト "
          f"(命令 {total}、残り {span - total} は nop)")
    check("2関数が隙間なく並んでいる", 0 <= span - total < 2 * 16)
    check("エフェクト固有コードは 2775 バイト", span == 2775, f"{span}")

    body = []
    for addr, size in ((PROC_OBJ, PROC_FRAME - PROC_OBJ), (PROC_FRAME, END - PROC_FRAME)):
        body += [i for i, _ in disasm_range(img, addr, size, resolve=False)]
    mt = [i for i in body if i.mnemonic == "call" and "0xcc]" in i.op_str]
    check("exec_multi_thread_func の呼び出しが0件 = ワーカーが無い", not mt)
    absolute = [i for i in body if i.mnemonic in ("mov", "cmp", "add", "imul")
                and "[0x10" in i.op_str]
    who = sorted({i.op_str.split("[")[1].split("]")[0] for i in absolute})
    print(f"  絶対アドレスを読む命令: {len(absolute)} 箇所 -> {who}")
    check("触るのは最大キャンバス寸法の2個だけで、専用グローバルは0個",
          set(who) <= {"0x10196748", "0x101920e0"}, f"{who}")
    print("  → `ルミナンスキー` / `音量フェード` に続く「専用グローバル0個」の")
    print("    3例目。ワーカーを起動しないので値を渡す必要が無い。")

    print("\n--- 3. 呼び出し先 ---")
    calls = sorted({int(i.op_str, 16) for i in body
                    if i.mnemonic == "call" and i.op_str.startswith("0x")})
    for t in calls:
        print(f"  0x{t:08x}  {nearest_owner(owners, t)}")
    check("直接呼ぶのは _ftol / 別オブジェクト描画 / サブオブジェクトの後始末",
          calls == sorted([FTOL, DRAW_AS_OBJECT, FINISH_SUB]),
          f"{[hex(t) for t in calls]}")
    indirect = sorted({i.op_str for i in body if i.mnemonic == "call"
                       and not i.op_str.startswith("0x")})
    print(f"  間接呼び出し(すべて fp+0x64 の table 経由): {indirect}")
    check("table の 0x04/0x08/0x10/0x44/0x48/0x58 だけ",
          all(o.split("+ ")[1].rstrip("]") in ("4", "8", "0x10", "0x44",
                                               "0x48", "0x58")
              for o in indirect), f"{indirect}")

    print("\n--- 4. サブオブジェクトの3人組 ---")
    for target, label in ((DRAW_AS_OBJECT, "0x1004b200 別オブジェクトとして描画"),
                          (FINISH_SUB, "0x100487f0 サブオブジェクトの後始末")):
        callers = rel_callers(img, target)
        names = sorted({nearest_owner(owners, v).split(".")[0] for v in callers})
        print(f"  {label}: {len(callers)} 箇所  {names}")
        checks.append(NAME in names)
    check("2つとも 画像ループ が呼ぶ", all(checks[-2:]))
    fin = rel_callers(img, FINISH_SUB)
    fin_names = sorted({nearest_owner(owners, v).split(".")[0] for v in fin})
    check("0x100487f0 を呼ぶのは オブジェクト分割 / テキスト / 画像ループ "
          "(+ 未登録の1箇所)", len(fin) == 4, f"{fin_names}")

    print("\n--- 5. fpip+0x120 / +0x124 の読み書き ---")
    reads = [i for i in body if i.mnemonic == "mov"
             and ("+ 0x120]" in i.op_str or "+ 0x124]" in i.op_str)]
    for i in reads:
        arrow = "書き" if i.op_str.startswith("dword ptr [") else "読み"
        print(f"  0x{i.address:08x}: {i.mnemonic} {i.op_str}   ({arrow})")
    check("読みが2つ・書きが2つ = 親の番号を読んで子の番号を書く",
          len(reads) == 4
          and sum(1 for i in reads if i.op_str.startswith("dword ptr [")) == 2)
    flag = [i for i in body if i.mnemonic == "or" and "0x2000000" in i.op_str]
    check("fpip+0xF8 に bit25 を立てる(サブオブジェクトの印)", len(flag) == 1)
    print("  → `オブジェクト分割` / `テキスト` と同じ規約。詳細は")
    print("    inspect/common/sub_object.md。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
