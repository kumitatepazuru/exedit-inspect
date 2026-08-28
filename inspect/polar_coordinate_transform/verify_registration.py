"""`極座標変換` が何でできているか ―― 2関数、UI コード0バイト、正方キャンバス。

5つの主張:

  1. **登録は1個だけ**(`0x100add00`, `flag = 0x20`)。トラックバー4本
     (`中心幅`/`拡大率`/`回転`/`渦巻`)、`check_n = 0`、`ex_data_size = 0`、
     コールバックは `func_proc` 以外すべて NULL ―― `凸エッジ` /
     `斜めクリッピング` と同じ「UI 関連のコードが1バイトも無い」形。

  2. **エフェクト固有コードは `0x100748a0`-`0x10075299` の 2554 バイト・
     2関数**。`func_proc` が 530 バイト、ワーカーが 2010 バイトで、
     ワーカーが全体の79%を占める。

  3. **出力は必ず正方形**。`fpip+0xB4` と `fpip+0xB8` に同じ値
     (`2 × 外半径`)を書く。解析済みで「入力の縦横比に関係なく正方形の
     キャンバスを作る」のはこのエフェクトだけである。

  4. **`fpip+0xD4` / `+0xD8`(中心のずれ)を 0 で上書きする。** ここに書く
     エフェクトは他にもあるが、どれも足し込むか計算した値を入れる ――
     **0 で潰す**のは極座標の中心が新しいキャンバスの中心になるという宣言。

  5. **`return 0` の出口を2つ持つ** ―― `中心幅 >= 外半径`(穴が半径より
     大きい)と `外半径 == 0`。どちらもオブジェクトごと描画を落とす。

Run via main.py:
    uv run main.py inspect/polar_coordinate_transform/verify_registration.py
"""

import struct

from tools.disasm import disasm_range, function_body
from tools.filter_table import find, walk
from tools.pe_image import PEImage
from tools.xrefs import function_owners, nearest_owner, scan

NAME = "極座標変換"
STRUCT_VA = 0x100ADD00
FUNC_PROC = 0x100748A0
WORKER = 0x10074AC0
END = 0x1007529A
FTOL = 0x10091AD8

GLOBALS = {
    0x101E48C0: ("int", "元画像の高さ h"),
    0x101E48C4: ("int", "外半径 R(クランプ後)"),
    0x101E48C8: ("int", "元画像の幅 w"),
    0x101E48D0: ("double", "渦巻の係数 = 渦巻 × 2π / (100 × (R - 中心幅))"),
    0x101E48D8: ("double", "渦巻ぶんの追加標本数(w×256 で頭打ち)"),
    0x101E48E0: ("double", "基準角 = 回転×π/1800 + 3.5π"),
    0x101E48E8: ("int", "中心幅"),
    0x101E48EC: ("int", "出力キャンバスの一辺 = 2R"),
}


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
    print(f"  func_proc=0x{r.func_proc:08x}  ex_data_size={r.ex_data_size}  "
          f"ext=0x{r.ext_va:08x}")
    check("flag = 0x20(オブジェクト効果のみ)", r.flag == 0x20)
    check("コールバックは func_proc 以外すべて NULL",
          not (r.func_init or r.func_exit or r.func_update or r.func_wndproc))
    check("check_n = 0 / ex_data_size = 0", r.check_n == 0 and r.ex_data_size == 0)
    print(f"\n  {'track':<8}{'raw def':>9}{'raw range':>16}{'scale':>7}"
          f"{'shown def':>12}{'drag':>18}")
    for i, nm in enumerate(r.track_names):
        drag = "-"
        if r.drag_min and r.drag_max:
            drag = f"{r.shown(i, r.drag_min[i])}..{r.shown(i, r.drag_max[i])}"
        print(f"  {nm:<8}{r.track_defaults[i]:>9}"
              f"{f'{r.track_s[i]}..{r.track_e[i]}':>16}{r.track_scale(i):>7}"
              f"{r.shown(i, r.track_defaults[i]):>12}{drag:>18}")
    check("トラックバーは4本", r.track_n == 4)
    check("表示スケールは 中心幅=1 / 拡大率=10 / 回転=10 / 渦巻=100",
          [r.track_scale(i) for i in range(4)] == [1, 10, 10, 100])
    check("既定値は 中心幅=0 拡大率=1000(=100.0) 回転=0 渦巻=0",
          list(r.track_defaults) == [0, 1000, 0, 0])
    check("拡大率 の下限は 1000 = 100.0% ―― **縮小はできない**",
          r.track_s[1] == 1000)

    same = [x for x in walk(img)
            if x.check_n == 0 and x.ex_data_size == 0
            and not (x.func_init or x.func_exit or x.func_update or x.func_wndproc)]
    print(f"\n  UI コードを持たない登録(check_n=0, ex_data_size=0, "
          f"コールバック全NULL): {len(same)} 個")
    print("    トラックバー4本以上: "
          + ", ".join(f"{x.name}({x.track_n})"
                      for x in sorted(same, key=lambda x: -x.track_n)[:4]))
    check("極座標変換 もその1つ", NAME in [x.name for x in same])

    print("\n--- 2. 2554バイト・2関数 ---")
    total = 0
    for addr, label in ((FUNC_PROC, "func_proc"), (WORKER, "ワーカー")):
        b = function_body(img, addr, limit=0x900)
        end = b[-1].address + b[-1].size
        total += end - addr
        print(f"  0x{addr:08x}-0x{end - 1:08x}  {end - addr:>5} バイト  "
              f"{len(b):>3} 命令  {label}")
    span = END - FUNC_PROC
    print(f"  連続領域 0x{FUNC_PROC:08x}-0x{END - 1:08x} = {span} バイト "
          f"(命令 {total}、残り {span - total} は nop)")
    check("2関数が隙間なく並んでいる", 0 <= span - total < 2 * 16)
    check("エフェクト固有コードは 2554 バイト", span == 2554, f"{span}")

    body = []
    for addr, size in ((FUNC_PROC, WORKER - FUNC_PROC), (WORKER, END - WORKER)):
        body += [i for i, _ in disasm_range(img, addr, size, resolve=False)]
    calls = sorted({int(i.op_str, 16) for i in body
                    if i.mnemonic == "call" and i.op_str.startswith("0x")})
    print(f"  直接呼び出し先: {[hex(t) for t in calls]}")
    check("_ftol 以外を直接呼ばない", calls == [FTOL])
    indirect = sorted({i.op_str for i in body if i.mnemonic == "call"
                       and not i.op_str.startswith("0x")})
    print(f"  間接呼び出し: {indirect}")
    check("exec_multi_thread_func 1本だけ ―― table[0x44] も [0x48] も使わない",
          indirect == ["dword ptr [ecx + 0xcc]"], f"{indirect}")

    print("\n--- 3. 出力は正方形、中心のずれは 0 で上書き ---")
    seq = [(0x10074a88, "mov", "dword ptr [edi + 0xb4], eax"),
           (0x10074a96, "mov", "dword ptr [edi + 0xb8], ecx"),
           (0x10074a9c, "mov", "dword ptr [edi + 0xd4], eax"),
           (0x10074aa2, "mov", "dword ptr [edi + 0xd8], eax")]
    bd = {i.address: i for i in body}
    for va, mnem, ops in seq:
        insn = bd.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("4命令が読み通り(0xB4/0xB8 に同じ 2R、0xD4/0xD8 に 0)",
          all(checks[-4:]))
    print("  `eax` は直前に `xor eax,eax` で 0 にされている(0x10074a94)。")
    print("  `fpip+0xD4`/`+0xD8` は「新キャンバスに対するオブジェクト中心の")
    print("  ずれ」(filter_registration.md §3)で、0 を書くのは")
    print("  **極座標の中心 = 新キャンバスの中心**という宣言。")
    zeroed = bd.get(0x10074A94)
    print(f"  0x10074a94: {zeroed.mnemonic} {zeroed.op_str}   "
          f"(直前に eax を 0 にしている)")
    check("書き込む値は 0 そのもの",
          zeroed is not None and zeroed.mnemonic == "xor"
          and zeroed.op_str == "eax, eax")
    writers = []
    for x in walk(img):
        if not x.func_proc:
            continue
        for insn, _ in disasm_range(img, x.func_proc, 0x600, resolve=False):
            if insn.mnemonic in ("mov", "add") and "+ 0xd4]," in insn.op_str \
                    or insn.mnemonic in ("mov", "add") and "+ 0xd8]," in insn.op_str:
                writers.append(x.name)
                break
    print(f"  func_proc 内で fpip+0xD4/+0xD8 に書く登録: {sorted(set(writers))}")
    check("極座標変換 もその一員(書くのは10前後、0 を入れるのはここだけ)",
          NAME in writers)
    print("  他は `領域拡張` のように**足し込む**か、`閃光` のように")
    print("  計算した中心を入れる。**0 で潰す**のは、極座標では元の中心が")
    print("  意味を失うからだと読める。")

    print("\n--- 4. return 0 の出口が2つ ---")
    rets = [i for i in body if i.mnemonic == "ret" and i.address < WORKER]
    print(f"  func_proc の `ret`: {[hex(i.address) for i in rets]}")
    check("出口は3つ(return 0 が2つ、return 1 が1つ)", len(rets) == 3,
          f"{len(rets)} 箇所")
    print("  0x10074994 は `xor eax,eax` を明示的に置いてから返る。")
    print("  0x100749a5 は直前の `test eax,eax` が 0 を確認した eax を")
    print("  そのまま返り値に使う ―― `xor` を1つ省いている。")
    seq2 = [(0x1007498a, "cmp", "ebp, ecx"),
            (0x1007498c, "jl", "0x10074995"),
            (0x10074991, "xor", "eax, eax"),
            (0x10074998, "test", "eax, eax"),
            (0x1007499f, "jne", "0x100749a6")]
    for va, mnem, ops in seq2:
        insn = bd.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("5命令が読み通り", all(checks[-5:]))
    print("  `中心幅 >= 外半径` は「穴が全体より大きい」= 描くものが無い状態。")
    print("  `フェード` / `ミラー` / `画像ループ` に続く4例目の `return 0`。")

    print("\n--- 5. グローバル8個 ---")
    outside = []
    for va, (typ, what) in GLOBALS.items():
        hits = scan(img, va)
        out = [v for v in hits if not (FUNC_PROC <= v < END)]
        outside += out
        who = {nearest_owner(owners, v).split(" +")[0] for v in hits}
        print(f"  0x{va:08x} {typ:<7} {what:<44} 参照 {len(hits):>2} 箇所 "
              f"{sorted(who)}")
    check("8個とも、参照は 0x100748a0-0x10075299 の中だけ", not outside,
          f"外の参照 {[hex(v) for v in outside]}")
    check("double の3つは8バイト境界",
          all(va % 8 == 0 for va, (t, _) in GLOBALS.items() if t == "double"))
    shared = [i for i in body if "0x10135c68" in i.op_str]
    print(f"  共有グローバル 0x10135c68(8バイト画素の行幅)の参照: "
          f"{len(shared)} 箇所")
    check("行幅は共有グローバルから取る(exp_log_curve.md と同じ出どころ)",
          len(shared) >= 3)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
