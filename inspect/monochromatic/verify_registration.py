"""`単色化` が何でできているか ―― 8関数と、`ex_data` に色が1つだけ。

5つの主張:

  1. **登録は2個**(`0x100a85c0` = オブジェクト効果 / `0x100a86e8` =
     フレームフィルタ)で、`func_proc` は同じ `0x1006abb0`。トラックバー
     `強さ` 1本、`check[0]` は既定 `-1` の**ボタン**(`色の設定`)、
     `check[1]` は既定 `1` の**チェックボックス**(`輝度を保持する`、
     つまり既定でオン)。

  2. **エフェクト固有コードは `0x1006abb0`-`0x1006b083` の 1236 バイト・
     8関数**。`func_proc` は 76 命令のディスパッチャで、ワーカー4本が
     `flag & 0x20`(8バイト画素 / 6バイト画素)× `輝度を保持する`
     (オン / オフ)の 2×2 になっている。

  3. **`ex_data` は 4 バイトで、中身は色1つだけ。** `+0x70` のフィールド表
     (`0x100a857c`)は `{kind=3, size=3, "color"}` の1本しかなく、残りの
     1バイトは名前の無いパディング。**`no_color`(bit24 = 指定なし)が
     無い**ので `ライト` と同じ「色指定が必須」型で、既定値も
     `0x00ffffff`(白、bit24 クリア)。

  4. **グローバルは4個**(`0x101bad14`〜`0x101bad1c`)。参照はすべて
     この 1236 バイトの中で、**輝度 `0x101bad1c` を読むのは
     `輝度を保持する` オフ側の2ワーカーだけ**(読み出し2箇所)。

  5. **直接呼び出しは3本だけ** ―― 光色の分解 `0x1006fed0`、
     `ex_data` 変更通知 `0x1004a7e0`、ラベル再構築 `0x1006b010`。
     x87 も `_ftol` も1命令も無い(`カラーキー` / `ミラー` に続く3例目)。

Run via main.py:
    uv run main.py inspect/monochromatic/verify_registration.py
"""

from tools.disasm import disasm_range, function_body
from tools.filter_table import find
from tools.pe_image import PEImage
from tools.xrefs import function_owners, nearest_owner, scan

NAME = "単色化"
STRUCT_OBJ = 0x100A85C0
STRUCT_FRAME = 0x100A86E8
FUNC_PROC = 0x1006ABB0
W_OBJ_KEEP = 0x1006AC90
W_FRAME_KEEP = 0x1006AD40
W_OBJ_FULL = 0x1006ADF0
W_FRAME_FULL = 0x1006AED0
WNDPROC = 0x1006AFA0
LABEL = 0x1006B010
FILTER58 = 0x1006B070
END = 0x1006B084
FIELD_TABLE = 0x100A857C

FUNCS = [
    (FUNC_PROC, "func_proc ―― 強さの /1000、光色の分解、2×2 のディスパッチ"),
    (W_OBJ_KEEP, "ワーカー(オブジェクト・輝度を保持する ON)"),
    (W_FRAME_KEEP, "ワーカー(フレーム・輝度を保持する ON)"),
    (W_OBJ_FULL, "ワーカー(オブジェクト・輝度を保持する OFF)"),
    (W_FRAME_FULL, "ワーカー(フレーム・輝度を保持する OFF)"),
    (WNDPROC, "func_WndProc ―― 色ダイアログだけ"),
    (LABEL, "ボタンラベル再構築 'RGB ( %d , %d , %d )'"),
    (FILTER58, "FILTER+0x58 ―― 上を呼ぶだけ"),
]

GLOBALS = {
    0x101BAD14: ("word", "光色の Cb"),
    0x101BAD16: ("word", "光色の Cr"),
    0x101BAD18: ("dword", "強さ Q12 = msvc_div(強さ_raw << 12, 1000)"),
    0x101BAD1C: ("word", "光色の Y ―― 輝度を保持する OFF の2本しか読まない"),
}

COLOR_DECODE = 0x1006FED0      # 光色の分解 (common/rgb_ycbcr.md §2)
EX_DATA_NOTIFY = 0x1004A7E0    # ex_data フィールド変更通知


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
        print(f"  [{r.index}] struct=0x{r.struct_va:08x} flag=0x{r.flag:08x} -> {r.role}")
        print(f"      func_proc=0x{r.func_proc:08x} func_WndProc=0x{r.func_wndproc:08x} "
              f"FILTER+0x58=0x{img.u32(r.struct_va + 0x58):08x} ex_data_size={r.ex_data_size}")
    check("2つの flag は 0x20 / 0x00 だけの違い",
          sorted(r.flag for r in regs) == [0x00, 0x20])
    check("func_proc / func_WndProc / +0x58 / +0x70 / +0x74 をすべて共有",
          len({(r.func_proc, r.func_wndproc, img.u32(r.struct_va + 0x58),
                img.u32(r.struct_va + 0x70), r.ext_va) for r in regs}) == 1)
    check("func_init / func_exit / func_update はどちらも NULL",
          not any(r.func_init or r.func_exit or r.func_update for r in regs))

    r = regs[0]
    print(f"\n  {'track':<8}{'raw def':>9}{'raw range':>12}{'scale':>7}{'shown def':>12}")
    for i, nm in enumerate(r.track_names):
        print(f"  {nm:<8}{r.track_defaults[i]:>9}"
              f"{f'{r.track_s[i]}..{r.track_e[i]}':>12}{r.track_scale(i):>7}"
              f"{r.shown(i, r.track_defaults[i]):>12}")
    for i in range(r.check_n):
        kind = "ボタン" if r.check_defaults[i] < 0 else "チェックボックス"
        print(f"  check[{i}] {r.check_names[i]!r} default={r.check_defaults[i]} ({kind})")
    check("トラックバーは 強さ 1本、既定 1000、表示スケール 10 で 100.0",
          r.track_n == 1 and r.track_defaults == [1000] and r.track_scale(0) == 10)
    check("強さ の生値範囲は 0..1000(= 表示 0.0..100.0)",
          r.track_s == [0] and r.track_e == [1000])
    check("check[0] は負の既定値 = ボタン(色の設定)", r.check_defaults[0] < 0)
    check("check[1] は既定 1 = **最初からオン**のチェックボックス",
          r.check_defaults[1] == 1)
    check("スライダーのドラッグ範囲は未指定(表示範囲そのまま)",
          not r.drag_min and not r.drag_max)

    print("\n--- 2. 1236バイト・8関数 ---")
    total = 0
    for addr, label in FUNCS:
        b = function_body(img, addr, limit=0x400)
        end = b[-1].address + b[-1].size
        total += end - addr
        print(f"  0x{addr:08x}-0x{end - 1:08x}  {end - addr:>4} バイト  "
              f"{len(b):>3} 命令  {label}")
    span = END - FUNC_PROC
    print(f"  連続領域 0x{FUNC_PROC:08x}-0x{END - 1:08x} = {span} バイト "
          f"(命令 {total}、残り {span - total} は nop パディング)")
    check("8関数が隙間なく並んでいる", 0 <= span - total < 8 * 16)
    check("エフェクト固有コードは 1236 バイト", span == 1236, f"{span}")

    print("\n--- 3. ex_data は色1つだけ ---")
    print(f"  +0x70 フィールド表 = 0x{FIELD_TABLE:08x}")
    fields = []
    for i in range(8):
        kind = img.u16(FIELD_TABLE + 8 * i)
        size = img.u16(FIELD_TABLE + 8 * i + 2)
        ptr = img.u32(FIELD_TABLE + 8 * i + 4)
        name = img.cstr(ptr) if img.valid(ptr) and ptr else None
        print(f"    +0x{8 * i:02x}  kind={kind} size={size} {name!r}")
        if kind == 0 and ptr == 0:
            break
        fields.append((kind, size, name))
    check("宣言されているフィールドは color(3バイト)1本だけ",
          fields == [(3, 3, "color")], f"{fields}")
    check("ex_data_size は 4 ―― 残り1バイトは名前の無いパディング",
          r.ex_data_size == 4 and sum(f[1] for f in fields) == 3)
    print(f"  ex_data_def = 0x{r.ex_data_def:08x} -> "
          f"{r.ex_data_def_bytes.hex(' ')}  = 0x{int.from_bytes(r.ex_data_def_bytes, 'little'):08x}")
    check("既定値は白(0x00ffffff)で bit24 はクリア",
          int.from_bytes(r.ex_data_def_bytes, "little") == 0x00FFFFFF)
    print("  → bit24(指定なし)を持たない = 色指定が必須。同じ形は `ライト`")
    print("    と `エッジ抽出` だけ(common/rgb_ycbcr.md §1)。")

    print("\n--- 4. グローバル4個 ---")
    outside = []
    y_readers = []
    for va, (typ, what) in GLOBALS.items():
        hits = scan(img, va)
        outside += [v for v in hits if not (FUNC_PROC <= v < END)]
        who = {nearest_owner(owners, v).split(" +")[0] for v in hits}
        print(f"  0x{va:08x} {typ:<5} {what:<48} 参照 {len(hits):>2} 箇所 {sorted(who)}")
        if va == 0x101BAD1C:
            y_readers = [v for v in hits if v > FUNC_PROC + 0x100]
    check("4個とも参照は 0x1006abb0-0x1006b083 の中だけ", not outside,
          f"外の参照 {[hex(v) for v in outside]}")
    print(f"  光色 Y を読むワーカー内の命令: {[hex(v) for v in y_readers]}")
    check("光色の Y を読むのは 輝度を保持する OFF の2ワーカーだけ",
          len(y_readers) == 2
          and any(W_OBJ_FULL <= v < W_FRAME_FULL for v in y_readers)
          and any(W_FRAME_FULL <= v < WNDPROC for v in y_readers))

    print("\n--- 5. 直接呼び出し先と浮動小数点 ---")
    calls, fp_insns = set(), []
    bounds = [a for a, _ in FUNCS] + [END]
    for lo, hi in zip(bounds, bounds[1:]):
        for insn, _ in disasm_range(img, lo, hi - lo, resolve=False):
            if insn.mnemonic == "call" and insn.op_str.startswith("0x"):
                calls.add(int(insn.op_str, 16))
            if insn.mnemonic.startswith(("f", "cvt", "movs")) and insn.mnemonic != "movsx":
                fp_insns.append((insn.address, insn.mnemonic))
    print(f"  call(直接): {[hex(t) for t in sorted(calls)]}")
    check("光色の分解 / ex_data 変更通知 / ラベル再構築 の3本だけ",
          sorted(calls) == sorted([COLOR_DECODE, EX_DATA_NOTIFY, LABEL]),
          f"{[hex(t) for t in sorted(calls)]}")
    check("x87 / SSE 命令は0個", not fp_insns, f"{fp_insns}")
    print("  → `カラーキー` `ミラー` に続く「浮動小数点0命令」3例目。")
    print("    `強さ` の /1000 は MSVC のマジックナンバー除算 0x10624dd3。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
