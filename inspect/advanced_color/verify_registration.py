"""`拡張色設定` が何でできているか ―― **画素に触らないエフェクト**。

6つの主張:

  1. **登録は2個**(`0x100a1890` = `flag 0x220` / `0x100a19b8` = `flag 0x200`)。
     `flag` の bit9(`0x200`)を持つのは image 中この2つと `マスク` /
     `ディスプレイスメントマップ` だけ。

  2. **`ex_data_size = 0`、`ex_data_def = NULL`。** それでいて
     `check[]` を3つ持つ ―― 状態を `ex_data` に置かない色ボタンという、
     ここまでで唯一の形。ボタンが書き換えるのは**トラックバーの値**である。

  3. **エフェクト固有コードは `0x10016a00`-`0x10017093` の 1684 バイト・
     5関数**。`exec_multi_thread_func` を1度も呼ばず、`fpip` の画素にも
     一切触らない。

  4. **専用グローバルは0個。** `ルミナンスキー` / `音量フェード` /
     `画像ループ` に続く4例目。

  5. **`+0x74` のグループ化マーカーが `{+1, +1, -2}`** ―― `R`/`G`/`B` が
     1つの3成分コントロールになる
     ([`param_scaling.md` §1](../common/param_scaling.md))。

  6. **`check_default = 10000`** という値を持つのは image 全体で4つだけで、
     `拡張色設定` の `RGB⇔HSV`(2登録)と `テキスト` の `B` / `I`。
     `func_proc` は素直に `if (check[0])` と読むので実行時は 0/1 のはずで、
     `10000` は「初期状態オフ + 何か別の見せ方」の印だと読める(§6)。

Run via main.py:
    uv run main.py inspect/advanced_color/verify_registration.py
"""

from tools.disasm import disasm_range
from tools.filter_table import find, walk
from tools.pe_image import PEImage

NAME = "拡張色設定"
STRUCT_OBJ = 0x100A1890
STRUCT_FRAME = 0x100A19B8
FUNC_PROC = 0x10016A00
FIND_TARGET = 0x10016A90
WNDPROC = 0x10016B00
RELABEL = 0x10016E90
FILTER58 = 0x10016FF0
END = 0x10017094

FUNCS = [
    (FUNC_PROC, FIND_TARGET, "func_proc ―― 前のエントリの色フィールドへ書く"),
    (FIND_TARGET, WNDPROC, "書き込み先を探す(color / color2)"),
    (WNDPROC, RELABEL, "func_WndProc ―― 通知3種"),
    (RELABEL, FILTER58, "トラックバーのラベルと範囲を張り替える"),
    (FILTER58, END, "FILTER+0x58 ―― 設定ウィンドウのレイアウト"),
]

SHARED = {0x1004AF90: "1つ前のエントリのハンドル(HIWORD を1減らす)",
          0x1004B070: "名前でフィールドを引く",
          0x1004B150: "そのエントリの登録名を返す",
          0x1004D450: "RGB → HSV(共有)",
          0x1004D560: "HSV → RGB(共有)"}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    regs = find(img, NAME)
    everything = walk(img)

    print("--- 1. 登録エントリ ---")
    check("登録は2個", len(regs) == 2, f"{len(regs)} 個")
    for r in regs:
        print(f"  [{r.index}] struct=0x{r.struct_va:08x} flag=0x{r.flag:08x} -> {r.role}")
        print(f"      func_proc=0x{r.func_proc:08x} func_WndProc=0x{r.func_wndproc:08x} "
              f"FILTER+0x58=0x{img.u32(r.struct_va + 0x58):08x}")
    check("flag は 0x220 / 0x200", sorted(r.flag for r in regs) == [0x200, 0x220])
    bit9 = [x.name for x in everything if x.flag & 0x200 and not (x.flag & 0x200000)]
    print(f"  flag bit9(0x200)を持つ登録: {bit9}")
    check("bit9 を持つのは 拡張色設定 / マスク / ディスプレイスメントマップ だけ",
          sorted(set(bit9)) == sorted({"拡張色設定", "マスク", "ディスプレイスメントマップ"}),
          f"{sorted(set(bit9))}")
    check("2登録で func_proc / func_WndProc / +0x58 / +0x74 を共有",
          len({(r.func_proc, r.func_wndproc, img.u32(r.struct_va + 0x58), r.ext_va)
               for r in regs}) == 1)

    r = regs[0]
    print(f"\n  {'track':<6}{'raw def':>9}{'raw range':>12}{'scale':>7}{'group':>7}{'drag':>14}")
    for i, nm in enumerate(r.track_names):
        grp = r.slot1[i] if r.slot1 else 0
        drag = f"{r.drag_min[i]}..{r.drag_max[i]}" if r.drag_min else "-"
        print(f"  {nm:<6}{r.track_defaults[i]:>9}"
              f"{f'{r.track_s[i]}..{r.track_e[i]}':>12}{r.track_scale(i):>7}{grp:>7}{drag:>14}")
    for i in range(r.check_n):
        kind = ("ボタン" if r.check_defaults[i] == -1 else
                "コンボ" if r.check_defaults[i] == -2 else "チェックボックス")
        print(f"  check[{i}] {r.check_names[i]!r} default={r.check_defaults[i]} ({kind})")
    check("トラックバーは R/G/B の3本、0..255、表示スケール1",
          r.track_names == ["R", "G", "B"] and r.track_s == [0] * 3
          and r.track_e == [255] * 3 and all(r.track_scale(i) == 1 for i in range(3)))
    check("グループ化マーカーが {+1, +1, -2} = 3成分コントロール",
          r.slot1 == [1, 1, -2], f"{r.slot1}")

    print("\n--- 2. ex_data を持たない ---")
    print(f"  ex_data_size={r.ex_data_size}  ex_data_def=0x{r.ex_data_def:08x}  "
          f"+0x70=0x{img.u32(r.struct_va + 0x70):08x}")
    check("ex_data_size = 0 かつ ex_data_def も +0x70 も NULL",
          r.ex_data_size == 0 and not r.ex_data_def and not img.u32(r.struct_va + 0x70))
    others = [x.name for x in everything
              if x.ex_data_size == 0 and x.check_n and any(d < 0 for d in x.check_defaults)]
    print(f"  ex_data を持たないのに負の check_default(ボタン/コンボ)を持つ登録: "
          f"{sorted(set(others))}")
    check("そういう登録は 拡張色設定 だけ", set(others) == {NAME}, f"{sorted(set(others))}")
    print("  → 他のエフェクトの色ボタンは必ず ex_data に色を持つ")
    print("    (rgb_ycbcr.md §1)。ここだけ**トラックバーの値そのもの**を書き換える。")

    print("\n--- 3. 1684バイト・5関数 ---")
    total = 0
    for lo, hi, label in FUNCS:
        n = sum(1 for _ in disasm_range(img, lo, hi - lo, resolve=False))
        total += hi - lo
        print(f"  0x{lo:08x}-0x{hi - 1:08x}  {hi - lo:>5} バイト  {n:>3} 命令  {label}")
    span = END - FUNC_PROC
    print(f"  連続領域 = {span} バイト")
    check("エフェクト固有コードは 1684 バイト", span == 1684, f"{span}")

    print("\n--- 4. ワーカーもグローバルも無い ---")
    disp, globals_hit = [], set()
    for lo, hi, _ in FUNCS:
        for insn, _ in disasm_range(img, lo, hi - lo, resolve=False):
            if insn.mnemonic == "call" and "0xcc]" in insn.op_str:
                disp.append(insn.address)
            for tok in insn.op_str.split():
                t = tok.strip("[],")
                if t.startswith("0x101") and len(t) == 10:
                    globals_hit.add(int(t, 16))
    check("exec_multi_thread_func([fp+0x60]+0xCC)の呼び出しが0件", not disp,
          f"{[hex(v) for v in disp]}")
    print(f"  絶対アドレスで触る .data: {[hex(v) for v in sorted(globals_hit)]}")
    check("専用グローバルは0個 ―― .data を絶対アドレスで触る命令が無い",
          not globals_hit, f"{[hex(v) for v in sorted(globals_hit)]}")
    print("  (`+0x74` のドラッグ下限 0x1011ed7c は .data にあるが、読むのは")
    print("   AviUtl 側であって このエフェクトのコードではない)")
    zero_globals = [x.name for x in everything if x.name in
                    ("ルミナンスキー", "音量フェード", "画像ループ", NAME)]
    print(f"  専用グローバル0個のエフェクト(既知): {sorted(set(zero_globals))}")

    print("\n--- 5. 直接呼び出し先 ---")
    calls = set()
    for lo, hi, _ in FUNCS:
        for insn, _ in disasm_range(img, lo, hi - lo, resolve=False):
            if insn.mnemonic == "call" and insn.op_str.startswith("0x"):
                calls.add(int(insn.op_str, 16))
    ours = {a for a, _, _ in FUNCS} | {0x10016C48, 0x10016D11}
    for t in sorted(calls):
        who = SHARED.get(t, "自前" if FUNC_PROC <= t < END else "?")
        print(f"  0x{t:08x}  {who}")
    check("外へ出るのは共有5本(前のエントリ / フィールド / 名前 / HSV 2方向)だけ",
          {t for t in calls if not (FUNC_PROC <= t < END)} == set(SHARED),
          f"{[hex(t) for t in sorted(calls) if not (FUNC_PROC <= t < END)]}")

    print("\n--- 6. check_default = 10000 ---")
    weird = [(x.name, x.check_names[i], x.check_defaults[i])
             for x in everything for i in range(x.check_n)
             if x.check_defaults[i] not in (0, 1, -1, -2)]
    for nm, cn, d in weird:
        print(f"  {nm:<12} {cn!r:<14} default={d}")
    check("0/1/-1/-2 以外の check_default は 10000 の4件だけ",
          {d for _, _, d in weird} == {10000} and len(weird) == 4)
    check("その4件は 拡張色設定(2登録)と テキスト の B / I",
          sorted({nm for nm, _, _ in weird}) == ["テキスト", "拡張色設定"])
    print("  func_proc は `if (fp->check[0])` としか読まないので実行時は 0/1。")
    print("  10000 は「初期状態オフ + 通常のチェックボックスとは違う見せ方」の")
    print("  印だと読めるが、AviUtl 側の描画は未追跡(§ README の未確定事項)。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
