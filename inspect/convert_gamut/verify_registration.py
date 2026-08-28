"""`特定色域変換` が何でできているか ―― 8関数と、**色を2つ持つ `ex_data`**。

6つの主張:

  1. **登録は1個だけ**(`0x100a1530`、`flag = 0x20`)。トラックバー3本
     (`色相範囲` / `彩度範囲` / `境界補正`)、`check[0]`/`check[1]` はどちらも
     既定 `-1` の**ボタン**(スポイト2つ)、`ex_data` は 16 バイト。

  2. **`+0x74` 拡張ブロックが NULL。** 表示スケールもドラッグ範囲も持たない。
     同じ形は `クロマキー` / `カラーキー` / `モノラル化` だけで、
     **色をスポイトで取る3エフェクトが揃って `+0x74` を持たない**。

  3. **`ex_data` は 16 バイトで、色が2つ入る。**
     `color_yc`(6) + `status`(2) + `color_yc2`(6) + `status`(2) が
     ちょうど使い切る。`クロマキー` / `カラーキー` の
     `color_yc`(6) + 無名パディング(2) + `status`(4) とは**詰め方が違う**。

  4. **エフェクト固有コードは `0x10015480`-`0x100162b3` の 3636 バイト・
     8関数**(`func_proc` / 直接ワーカー / `境界補正` の3パス /
     `func_WndProc` / ラベル再構築 / `FILTER+0x58`)。

  5. **グローバルは4個**(`0x1011ecfc`〜`0x1011ed08`)。参照はすべて
     この 3636 バイトの中。`ex_data_def`(`0x1011ed0c`)は
     **誰も書かない16バイトのゼロ**で、`クロマキー`/`カラーキー` と同じ形。

  6. **ボタンラベルの3文字列は `クロマキー`/`カラーキー` と共有**。
     `< 未取得 >` / `マウスをクリックして色を取得してください` /
     `YCbCr ( %d , %d , %d )` の3本を**3エフェクトが**使う
     (`common/README.md` の「2エフェクトで共有」を更新するもの)。

Run via main.py:
    uv run main.py inspect/convert_gamut/verify_registration.py
"""

from tools.disasm import disasm_range
from tools.filter_table import find, walk
from tools.pe_image import PEImage
from tools.xrefs import function_owners, nearest_owner, scan

NAME = "特定色域変換"
STRUCT_VA = 0x100A1530
FUNC_PROC = 0x10015480
W_PLAIN = 0x10015540
P1 = 0x10015760
P2 = 0x10015930
P3 = 0x10015AD0
WNDPROC = 0x10016020
LABEL = 0x10016180
FILTER58 = 0x100162A0
END = 0x100162B4
FIELD_TABLE = 0x100A14D8

# (先頭, 末尾+1, 説明)。パス3だけは `ret` の後ろに「t = 0 にして本体へ
# 戻る」3本のスタブが続くので、`ret` + `nop` では切れない ―― 末尾を明示する。
FUNCS = [
    (FUNC_PROC, 0x10015538, "func_proc ―― status ガード、境界補正の2分岐"),
    (W_PLAIN, 0x1001575B, "ワーカー(境界補正 = 0)―― 距離と変換をその場で"),
    (P1, 0x1001592C, "境界補正 パス1 ―― 距離マップ min(d,4096) を書く"),
    (P2, 0x10015AC2, "境界補正 パス2 ―― 垂直ボックス平均(列分割)"),
    (P3, 0x10016012, "境界補正 パス3 ―― 水平ボックス平均 + 伸張 + 変換(末尾に t=0 スタブ3本)"),
    (WNDPROC, 0x1001617A, "func_WndProc ―― スポイト2つの起動と受け取り"),
    (LABEL, 0x10016291, "ボタンラベル再構築(2ボタン分)"),
    (FILTER58, END, "FILTER+0x58 ―― 上を呼ぶだけ"),
]

GLOBALS = {
    0x1011ECFC: "map A = *(fpip+0xB0) の前半(ぼかし結果)",
    0x1011ED00: "map B = *(fpip+0xB0) + stride*h*2(元の距離マップ)",
    0x1011ED04: "カーネル幅 2r+1",
    0x1011ED08: "境界補正 の半径 r",
}

LABEL_STRINGS = {
    0x100A0FBC: "status = 0",
    0x100A0FC8: "status = 2(取得待ち)",
    0x100A0FF4: "status = 1(取得済み)",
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
    print(f"  func_proc=0x{r.func_proc:08x} func_WndProc=0x{r.func_wndproc:08x} "
          f"FILTER+0x58=0x{img.u32(STRUCT_VA + 0x58):08x} ex_data_size={r.ex_data_size}")
    check("flag = 0x20(オブジェクト効果のみ、フレーム版が無い)", r.flag == 0x20)
    check("func_init / func_exit / func_update は NULL",
          not (r.func_init or r.func_exit or r.func_update))

    print(f"\n  {'track':<10}{'raw def':>9}{'raw range':>12}{'scale':>7}")
    for i, nm in enumerate(r.track_names):
        print(f"  {nm:<10}{r.track_defaults[i]:>9}"
              f"{f'{r.track_s[i]}..{r.track_e[i]}':>12}{r.track_scale(i):>7}")
    for i in range(r.check_n):
        kind = "ボタン" if r.check_defaults[i] < 0 else "チェックボックス"
        print(f"  check[{i}] {r.check_names[i]!r} default={r.check_defaults[i]} ({kind})")
    check("トラックバー3本、既定 8 / 8 / 2", r.track_defaults == [8, 8, 2])
    check("色相範囲・彩度範囲は 0..256(クロマキー と同じ)",
          r.track_s[:2] == [0, 0] and r.track_e[:2] == [256, 256])
    check("境界補正 は 0..8 ―― **クロマキー/カラーキーの 0..5 より広い**",
          r.track_s[2] == 0 and r.track_e[2] == 8)
    check("check は2つともボタン(スポイト)",
          r.check_n == 2 and all(d < 0 for d in r.check_defaults))

    print("\n--- 2. +0x74 が NULL のグループ ---")
    no_ext = [x for x in walk(img) if not x.ext_va and x.track_n]
    for x in no_ext:
        print(f"  [{x.index:3}] {x.name}  track_n={x.track_n}")
    check("トラックバーを持ちながら +0x74 が NULL なのは4登録だけ",
          len(no_ext) == 4, f"{[x.name for x in no_ext]}")
    check("そのうち3つが「色をスポイトで取る」エフェクト",
          {x.name for x in no_ext} == {"クロマキー", "カラーキー", "特定色域変換", "モノラル化"})
    print("  → 表示スケールが無い = トラックバーの生値がそのまま UI の数字。")

    print("\n--- 3. ex_data は色2つ ---")
    print(f"  +0x70 フィールド表 = 0x{FIELD_TABLE:08x}")
    fields, total = [], 0
    for i in range(6):
        kind = img.u16(FIELD_TABLE + 8 * i)
        size = img.u16(FIELD_TABLE + 8 * i + 2)
        ptr = img.u32(FIELD_TABLE + 8 * i + 4)
        name = img.cstr(ptr) if img.valid(ptr) and ptr else None
        print(f"    +0x{total:02x}  kind={kind} size={size} {name!r}")
        fields.append((kind, size, name))
        total += size
        if total >= r.ex_data_size:
            break
    check("color_yc(6) + status(2) + color_yc2(6) + status(2) = 16",
          [(k, s) for k, s, _ in fields] == [(3, 6), (1, 2), (3, 6), (1, 2)]
          and total == r.ex_data_size == 16, f"{fields}")
    check("2本目の色の名前は color_yc2、status は同じ文字列を2回指す",
          fields[2][2] == "color_yc2" and fields[1][2] == fields[3][2] == "status")
    print("  クロマキー / カラーキー は color_yc(6) + 無名(2) + status(**4**)。")
    print("  同じ「スポイトした色 + 取得状態」でも詰め方が違う。")
    print(f"  ex_data_def = 0x{r.ex_data_def:08x}(16バイトのゼロ)")
    check("ex_data_def はグローバルの直後(.data 側、全ゼロ)",
          r.ex_data_def == max(GLOBALS) + 4
          and set(r.ex_data_def_bytes) == {0})

    print("\n--- 4. 3636バイト・8関数 ---")
    total_bytes = 0
    for addr, end, label in FUNCS:
        n = sum(1 for _ in disasm_range(img, addr, end - addr, resolve=False))
        total_bytes += end - addr
        print(f"  0x{addr:08x}-0x{end - 1:08x}  {end - addr:>4} バイト  "
              f"{n:>3} 命令  {label}")
    span = END - FUNC_PROC
    print(f"  連続領域 0x{FUNC_PROC:08x}-0x{END - 1:08x} = {span} バイト "
          f"(本体 {total_bytes}、残り {span - total_bytes} は nop パディング)")
    check("エフェクト固有コードは 3636 バイト", span == 3636, f"{span}")
    check("8関数が隙間なく並んでいる", 0 <= span - total_bytes < 8 * 16,
          f"{span - total_bytes} バイトの隙間")
    print("  ※ パス3 は `ret` の後ろに「t = 0 にして本体へ戻る」スタブが3本続くので、")
    print("    `ret` + `nop` の自動判定(function_body)では切れない。末尾は明示している。")

    print("\n--- 5. グローバル4個 ---")
    outside = []
    for va, what in GLOBALS.items():
        hits = scan(img, va)
        outside += [v for v in hits if not (FUNC_PROC <= v < END)]
        who = {nearest_owner(owners, v).split(" +")[0] for v in hits}
        print(f"  0x{va:08x}  {what:<48} 参照 {len(hits):>2} 箇所 {sorted(who)}")
    check("4個とも参照は 0x10015480-0x100162b3 の中だけ", not outside,
          f"外の参照 {[hex(v) for v in outside]}")
    print("  マップ2枚はどちらも *(fpip+0xB0)(対バッファ)の中に置かれる ――")
    print("  クロマキー が map A/B を同じ場所に置くのと同じ作法。")

    print("\n--- 6. ボタンラベルの3文字列は3エフェクトで共有 ---")
    for va, meaning in LABEL_STRINGS.items():
        hits = scan(img, va)
        who = sorted({nearest_owner(owners, v).split(" +")[0] for v in hits})
        print(f"  0x{va:08x} {img.cstr(va)!r:<44} {meaning:<22} {who}")
        checks.append(len(who) >= 3)
    check("3本とも クロマキー / カラーキー / 特定色域変換 の3エフェクトが参照",
          all(checks[-3:]))
    print("  → common/README.md の『同上、2エフェクトで共有』は3エフェクトが正しい。")

    print("\n--- 7. 直接呼び出し先 ---")
    calls = set()
    bounds = [(a, e) for a, e, _ in FUNCS]
    for lo, hi in bounds:
        for insn, _ in disasm_range(img, lo, hi - lo, resolve=False):
            if insn.mnemonic == "call" and insn.op_str.startswith("0x"):
                calls.add(int(insn.op_str, 16))
    print(f"  {[hex(t) for t in sorted(calls)]}")
    check("_ftol(0x10091ad8)と自前のラベル再構築だけ",
          sorted(calls) == sorted([0x10091AD8, LABEL]), f"{[hex(t) for t in sorted(calls)]}")
    print("  スポイトは `[fp+0x64]+0x68`、ボタンの HWND は `+0x4c`、")
    print("  前置きの `table[0x80]` は `+0x80` ―― すべて間接呼び出し。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
