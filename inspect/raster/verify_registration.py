"""`ラスター` が何でできているか ―― 2登録・**別実装**・共有の変位関数1本。

5つの主張:

  1. **登録は2個で、`func_proc` は別々**(`0x100ae208` オブジェクト効果 →
     `0x10080a60`、`0x100ae330` フレームフィルタ → `0x10081370`)。
     `+0x74` 拡張ブロックは共有。解析済みで実装が割れているのは
     `放射ブラー`/`方向ブラー`/`ラスター`/`画像ループ` の4つだけで、
     `ぼかし`/`モザイク`/`発光` などは
     1本の `func_proc` が `flag & 0x20` で分岐している
     ([`filter_registration.md` §2](../common/filter_registration.md))。

  2. **エフェクト固有コードは `0x10080a60`-`0x100817fa` の 3483 バイト・
     7関数**(`func_proc` ×2、ワーカー ×4、変位関数 ×1)。

  3. **4つのワーカーが同じ変位関数 `0x10080e90` を呼ぶ。** 直接呼び出しは
     4本のワーカーからの計12箇所(1本につき3箇所)だけで、外からの参照は無い。ここが
     「どの行(列)をどれだけずらすか」を1箇所に集約している。

  4. **グローバルは5個**(`0x102308bc`〜`0x102308cc`)で、参照はすべて
     この 3483 バイトの中。**`振動` の擬似乱数状態
     `0x102308b4`/`0x102308b8` の真隣**に並んでいる。

  5. **`func_WndProc` も `ex_data` も無い。** `凸エッジ` / `斜めクリッピング` と
     同じ「UI 関連のコードが1バイトも無い」形。

Run via main.py:
    uv run main.py inspect/raster/verify_registration.py
"""

import struct

from tools.disasm import disasm_range, function_body
from tools.filter_table import find, walk
from tools.pe_image import PEImage
from tools.xrefs import function_owners, nearest_owner, scan

NAME = "ラスター"
PROC_OBJ = 0x10080A60
PROC_FRAME = 0x10081370
OFFSET_FN = 0x10080E90
WORKERS = {
    "横ラスター(オブジェクト)": 0x10080C30,
    "縦ラスター(オブジェクト)": 0x10081110,
    "横ラスター(フレーム)": 0x10081490,
    "縦ラスター(フレーム)": 0x10081640,
}
FUNCS = [PROC_OBJ, 0x10080C30, OFFSET_FN, 0x10081110, PROC_FRAME,
         0x10081490, 0x10081640]
END = 0x100817FB

GLOBALS = {
    0x102308BC: "check[1] = ランダム振幅",
    0x102308C0: "高さ = 波長 [画素]",
    0x102308C4: "位相 [画素] ―― 時刻から作る",
    0x102308C8: "横幅 = 振幅 [画素](オブジェクト版はクランプ済み)",
    0x102308CC: "fp+0xE4 = エフェクト枠の識別子(乱数の種)",
}
VIBRATION_GLOBALS = (0x102308B4, 0x102308B8)
FTOL = 0x10091AD8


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
    check("登録は2個", len(regs) == 2, f"{len(regs)} 個")
    for r in regs:
        print(f"  [{r.index}] struct=0x{r.struct_va:08x} flag=0x{r.flag:08x} "
              f"func_proc=0x{r.func_proc:08x} ext=0x{r.ext_va:08x} -> {r.role}")
    check("func_proc は別々(0x10080a60 / 0x10081370)",
          sorted(r.func_proc for r in regs) == [PROC_OBJ, PROC_FRAME])
    check("+0x74 拡張ブロックは共有", len({r.ext_va for r in regs}) == 1)
    check("func_init / func_exit / func_update / func_WndProc は全部 NULL",
          not any(r.func_init or r.func_exit or r.func_update or r.func_wndproc
                  for r in regs))
    check("ex_data も無い", not any(r.ex_data_size for r in regs))

    split = [x.name for x in walk(img)
             if len([y for y in walk(img) if y.name == x.name]) == 2
             and len({y.func_proc for y in walk(img) if y.name == x.name}) == 2]
    print(f"  2登録で func_proc が割れているエフェクト: {sorted(set(split))}")
    check("実装が割れているのは4エフェクトだけ",
          sorted(set(split)) == ["ラスター", "放射ブラー", "方向ブラー", "画像ループ"],
          f"{sorted(set(split))}")
    print("  `放射ブラー`/`方向ブラー` はフレーム版が矩形計算を丸ごと省くため、")
    print("  `ラスター`/`画像ループ` は8バイト画素と6バイト画素でワーカーが")
    print("  別になるため ―― 理由は違うが、どれも「同じ式・別の入れ物」である。")

    r = regs[0]
    print(f"\n  {'track':<8}{'raw def':>9}{'raw range':>16}{'scale':>7}"
          f"{'shown def':>12}{'drag':>18}")
    for i, nm in enumerate(r.track_names):
        drag = "-"
        if r.drag_min and r.drag_max:
            drag = f"{r.drag_min[i]}..{r.drag_max[i]}"
        print(f"  {nm:<8}{r.track_defaults[i]:>9}"
              f"{f'{r.track_s[i]}..{r.track_e[i]}':>16}{r.track_scale(i):>7}"
              f"{r.shown(i, r.track_defaults[i]):>12}{drag:>18}")
    for i, nm in enumerate(r.check_names):
        print(f"  check[{i}] {nm!r} default={r.check_defaults[i]}")
    check("トラックバー3本 / チェックボックス2個",
          r.track_n == 3 and r.check_n == 2)
    check("表示スケールは 横幅=1 / 高さ=1 / 周期=100",
          [r.track_scale(i) for i in range(3)] == [1, 1, 100])
    check("既定値は 横幅=100 高さ=100 周期=100(= 1.00)",
          list(r.track_defaults) == [100, 100, 100])
    check("チェックは2個ともただのチェックボックス(既定値が非負)",
          all(d >= 0 for d in r.check_defaults))
    check("2登録でトラックバーもチェックも完全に同じ",
          regs[0].track_names == regs[1].track_names
          and regs[0].check_names == regs[1].check_names)

    print("\n--- 2. 3483バイト・7関数 ---")
    total = 0
    labels = ["func_proc(オブジェクト)", "worker 横(オブジェクト)",
              "変位関数(4ワーカー共有)", "worker 縦(オブジェクト)",
              "func_proc(フレーム)", "worker 横(フレーム)",
              "worker 縦(フレーム)"]
    ends = FUNCS[1:] + [END]
    for addr, end, label in zip(FUNCS, ends, labels):
        body = function_body(img, addr, limit=0x400)
        real_end = body[-1].address + body[-1].size
        real_end = min(real_end, end)
        total += real_end - addr
        print(f"  0x{addr:08x}-0x{real_end - 1:08x}  {real_end - addr:>5} バイト  "
              f"{label}")
    span = END - PROC_OBJ
    print(f"  連続領域 0x{PROC_OBJ:08x}-0x{END - 1:08x} = {span} バイト "
          f"(命令 {total}、残り {span - total} は nop)")
    check("7関数が隙間なく並んでいる", 0 <= span - total < 7 * 16,
          f"パディング {span - total} バイト")
    check("エフェクト固有コードは 3483 バイト", span == 3483, f"{span}")

    print("\n--- 3. 変位関数 0x10080e90 は4ワーカーの共有部品 ---")
    branches = relative_branch_targets(img)
    callers = branches.get(OFFSET_FN, [])
    by_worker = {}
    for va in callers:
        for name, addr in WORKERS.items():
            end = min((a for a in FUNCS if a > addr), default=END)
            if addr <= va < end:
                by_worker[name] = by_worker.get(name, 0) + 1
    for name in WORKERS:
        print(f"  {name:<26} から {by_worker.get(name, 0)} 箇所")
    check("4つのワーカーすべてから呼ばれる", len(by_worker) == 4,
          f"{sorted(by_worker)}")
    check("呼び出しはワーカーの中だけ(func_proc からは呼ばない)",
          sum(by_worker.values()) == len(callers),
          f"{len(callers)} 箇所中 {sum(by_worker.values())}")
    check("dword 即値としての参照は0件(関数ポインタとして置かれていない)",
          not scan(img, OFFSET_FN))
    print("  → 「どの行(列)をどれだけずらすか」は1箇所にまとまっていて、")
    print("    オブジェクト/フレーム・縦/横の4通りは**同じ波**を使う。")

    print("\n--- 4. ワーカー4本の入口 ---")
    for name, addr in WORKERS.items():
        rel = branches.get(addr, [])
        dwords = scan(img, addr)
        inside = [v for v in dwords if PROC_OBJ <= v < END]
        print(f"  0x{addr:08x} {name:<26} rel32 {len(rel)}  dword "
              f"{[hex(v) for v in dwords]}")
        checks.append(not rel and len(dwords) == 1 and len(inside) == 1)
    check("4本とも `push <worker>` 1箇所からしか参照されない", all(checks[-4:]))

    print("\n--- 5. グローバル5個と、振動 の真隣であること ---")
    outside = []
    for va, what in GLOBALS.items():
        hits = scan(img, va)
        out = [v for v in hits if not (PROC_OBJ <= v < END)]
        outside += out
        who = {nearest_owner(owners, v).split(" +")[0] for v in hits}
        print(f"  0x{va:08x}  {what:<44} 参照 {len(hits):>2} 箇所 {sorted(who)}")
    check("5個とも、参照は 0x10080a60-0x100817fa の中だけ", not outside,
          f"外の参照 {[hex(v) for v in outside]}")
    check("5個は 0x102308bc から4バイト刻みで並ぶ",
          sorted(GLOBALS) == list(range(0x102308BC, 0x102308D0, 4)))
    print(f"  そのすぐ手前 0x{VIBRATION_GLOBALS[0]:08x} / "
          f"0x{VIBRATION_GLOBALS[1]:08x} は `振動` の擬似乱数の状態。")
    print("  `ラスター` の `ランダム振幅` は同じ形の擬似乱数を**関数を呼ばずに**")
    print("  変位関数の中へ展開している(verify_random_amplitude.py §1)。")
    check("振動 のグローバルと連続している(間に空きが無い)",
          VIBRATION_GLOBALS[1] + 4 == min(GLOBALS))

    print("\n--- 6. 直接呼び出し先 ---")
    calls = set()
    for addr, end in zip(FUNCS, ends):
        for insn, _ in disasm_range(img, addr, end - addr, resolve=False):
            if insn.mnemonic == "call" and insn.op_str.startswith("0x"):
                calls.add(int(insn.op_str, 16))
            if insn.mnemonic == "jmp" and insn.op_str.startswith("0x"):
                t = int(insn.op_str, 16)
                if not (PROC_OBJ <= t < END):
                    calls.add(t)
    print(f"  {[hex(t) for t in sorted(calls)]}")
    check("_ftol と自前の変位関数だけ",
          sorted(calls) == sorted([OFFSET_FN, FTOL]),
          f"{[hex(t) for t in sorted(calls)]}")
    print("  `0x10091ad8` への `jmp` は変位関数の末尾呼び出し(0x10080ed1)。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
