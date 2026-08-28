"""`画像ファイル合成` が何でできているか ―― **オブジェクトと `func_proc` を共有**。

6つの主張:

  1. **`画像ファイル`(オブジェクト、`flag = 0x08`)と `画像ファイル合成`
     (エフェクト、`flag = 0x20`)は同じ `func_proc` `0x1000d5e0` を持つ。**
     関数の先頭が `fp->flag & 8` で2つの経路に割れる ―― `ぼかし` などの
     「オブジェクト効果 / フレームフィルタ」の分岐(`& 0x20`)とは別軸で、
     **オブジェクト本体とエフェクトが1本の関数を共有する初の例**。

  2. **`ex_data` も `func_WndProc` も `FILTER+0x58` も共有。**
     `ex_data_size = 260` で `mode`(4) + `file`(256)。オブジェクト側は
     `mode` を使わない。

  3. **エフェクト固有コードは `0x1000d5e0`-`0x1000e2e2` の 3331 バイト・
     7関数**(`func_proc` / ワーカー3本 / `func_WndProc` / ラベル再構築 /
     `FILTER+0x58`)。

  4. **`check[2]` のコンボは5択で、前2つは `table[0x44]` の合成モード語に
     そのまま落ちる。** `前方から合成` = `0x00000003`(通常合成)、
     `後方から合成` = `0x12000003`(dst over src)――
     [`blend_modes.md`](../common/blend_modes.md) が
     「`0x12` は `table[0x44]` 経由ではなく1画素ずつ呼ばれる」と
     していたが、**ここでは `table[0x44]` 経由で使われる**。

  5. **残り3つは自前のワーカー**(`色情報を上書き` /
     `輝度をアルファ値として上書き` / `輝度をアルファ値として乗算`)。

  6. **グローバルは4個**(`0x1011ec24`〜`0x1011ec30`)。合成先の矩形
     `(left, top, right, bottom)` を置くだけで、参照はこの 3331 バイトの中。

Run via main.py:
    uv run main.py inspect/composite_image/verify_registration.py
"""

from tools.disasm import disasm_range
from tools.filter_table import find
from tools.pe_image import PEImage
from tools.xrefs import scan

STRUCT_OBJ = 0x100A0380      # 画像ファイル(オブジェクト)
STRUCT_FX = 0x100A04A8       # 画像ファイル合成(エフェクト)
FUNC_PROC = 0x1000D5E0
JUMP_TABLE = 0x1000DC78
W_COLOR = 0x1000DC90
W_ALPHA_SET = 0x1000DDD0
W_ALPHA_MUL = 0x1000DF00
WNDPROC = 0x1000E040
LABEL = 0x1000E220
FILTER58 = 0x1000E2A0
END = 0x1000E2E3
FIELD_TABLE = 0x100A0300

FUNCS = [
    (FUNC_PROC, 0x1000DC8C, "func_proc ―― flag&8 の2経路、読み込み・拡縮・敷き詰め・合成"),
    (W_COLOR, 0x1000DDD0, "ワーカー 色情報を上書き"),
    (W_ALPHA_SET, 0x1000DF00, "ワーカー 輝度をアルファ値として上書き"),
    (W_ALPHA_MUL, 0x1000E03C, "ワーカー 輝度をアルファ値として乗算"),
    (WNDPROC, 0x1000E218, "func_WndProc ―― ファイル選択とコンボ"),
    (LABEL, 0x1000E292, "ボタンラベル再構築"),
    (FILTER58, END, "FILTER+0x58"),
]

GLOBALS = {
    0x1011EC24: "合成先の矩形 right(= X + 拡縮後の幅)",
    0x1011EC28: "同 bottom",
    0x1011EC2C: "同 left(= track[0] = X)",
    0x1011EC30: "同 top(= track[1] = Y)",
}

IMG_LOAD = 0x1004C8D0        # table[0x38] 画像ファイル読み込み
RECT_BLT = 0x10081B40        # table[0x44] 矩形転送
RESIZE = 0x1004C750          # table[0x58] 画像の縮小


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    obj = find(img, "画像ファイル")[0]
    fx = find(img, "画像ファイル合成")[0]

    print("--- 1. オブジェクトとエフェクトが func_proc を共有 ---")
    for r in (obj, fx):
        print(f"  [{r.index}] {r.name:<16} struct=0x{r.struct_va:08x} flag=0x{r.flag:08x} "
              f"track_n={r.track_n} check_n={r.check_n}")
        print(f"      func_proc=0x{r.func_proc:08x} func_WndProc=0x{r.func_wndproc:08x} "
              f"FILTER+0x58=0x{img.u32(r.struct_va + 0x58):08x} ex_data_size={r.ex_data_size}")
    check("func_proc / func_WndProc / +0x58 / ex_data_def / ex_data_size を共有",
          (obj.func_proc, obj.func_wndproc, img.u32(STRUCT_OBJ + 0x58),
           obj.ex_data_def, obj.ex_data_size) ==
          (fx.func_proc, fx.func_wndproc, img.u32(STRUCT_FX + 0x58),
           fx.ex_data_def, fx.ex_data_size))
    t_obj, t_fx = img.u32(STRUCT_OBJ + 0x70), img.u32(STRUCT_FX + 0x70)
    print(f"  +0x70 だけ別: オブジェクト 0x{t_obj:08x} / エフェクト 0x{t_fx:08x}")
    for lbl, tv in (("オブジェクト", t_obj), ("エフェクト", t_fx)):
        row = (img.u16(tv), img.u16(tv + 2), img.u32(tv + 4))
        print(f"    {lbl:<8} [0] kind={row[0]} size={row[1]} "
              f"{img.cstr(row[2]) if row[2] else None!r}")
    check("先頭のフィールドだけ違う ―― オブジェクト側は `mode` を名前無しにしてある",
          img.u16(t_obj) == 0 and img.u16(t_fx) == 1
          and img.u32(t_obj + 8) == img.u32(t_fx + 8))
    check("flag はオブジェクトが 0x08、エフェクトが 0x20",
          obj.flag == 0x08 and fx.flag == 0x20)
    head = [f"{i.mnemonic} {i.op_str}" for i, _ in
            disasm_range(img, FUNC_PROC, 0x20, resolve=False)]
    for t in head[:8]:
        print(f"    {t}")
    check("関数の先頭で `test cl, 8`(= fp->flag & 8)で経路が割れる",
          any(t == "test cl, 8" for t in head))
    print("  → `ぼかし` 系の `flag & 0x20`(オブジェクト効果 / フレームフィルタ)とは")
    print("    別の軸。同じ画像読み込みコードを、オブジェクト本体と")
    print("    「他のオブジェクトに重ねるエフェクト」で使い回している。")

    print("\n--- 2. パラメータ ---")
    print(f"  {'track':<8}{'raw def':>9}{'raw range':>14}{'scale':>7}")
    for i, nm in enumerate(fx.track_names):
        print(f"  {nm:<8}{fx.track_defaults[i]:>9}"
              f"{f'{fx.track_s[i]}..{fx.track_e[i]}':>14}{fx.track_scale(i):>7}")
    for i in range(fx.check_n):
        kind = ("ボタン" if fx.check_defaults[i] == -1 else
                "コンボ" if fx.check_defaults[i] == -2 else "チェックボックス")
        print(f"  check[{i}] {fx.check_names[i]!r} default={fx.check_defaults[i]} ({kind})")
    check("エフェクト側は X / Y / 拡大率 の3本", fx.track_names == ["X", "Y", "拡大率"])
    check("オブジェクト側はトラックバー0本、check は 参照ファイル だけ",
          obj.track_n == 0 and obj.check_n == 1)

    print("\n--- 3. ex_data ---")
    fields, tot = [], 0
    for i in range(4):
        kind = img.u16(FIELD_TABLE + 8 * i)
        size = img.u16(FIELD_TABLE + 8 * i + 2)
        ptr = img.u32(FIELD_TABLE + 8 * i + 4)
        nm = img.cstr(ptr) if img.valid(ptr) and ptr else None
        print(f"    +0x{tot:03x}  kind={kind} size={size} {nm!r}")
        fields.append((kind, size, nm))
        tot += size
        if tot >= fx.ex_data_size:
            break
    check("mode(4) + file(256) = 260",
          [(k, s, n) for k, s, n in fields] == [(1, 4, "mode"), (2, 256, "file")]
          and fx.ex_data_size == 260)
    print("  `kind=2` は**ファイルパス**の印(`シャドー` / `縁取り` の `file` と同じ)。")

    print("\n--- 4. 3331バイト・7関数 ---")
    total = 0
    for lo, hi, label in FUNCS:
        n = sum(1 for _ in disasm_range(img, lo, hi - lo, resolve=False))
        total += hi - lo
        print(f"  0x{lo:08x}-0x{hi - 1:08x}  {hi - lo:>5} バイト  {n:>3} 命令  {label}")
    span = END - FUNC_PROC
    print(f"  連続領域 = {span} バイト(本体 {total}、残り {span - total} は nop)")
    check("エフェクト固有コードは 3331 バイト", span == 3331, f"{span}")

    print("\n--- 5. モードの5分岐 ---")
    tbl = [img.u32(JUMP_TABLE + 4 * i) for i in range(5)]
    items = []
    va = img.u32(img.u32(STRUCT_FX + 0x28) + 8)
    while True:
        s = img.cstr(va)
        if not s:
            break
        items.append(s)
        va += len(s.encode("cp932")) + 1
    modes = [f"{i.mnemonic} {i.op_str}" for i, _ in
             disasm_range(img, 0x1000DBD2, 0x10, resolve=False)]
    HOW = ["table[0x44] mode=0x00000003(通常合成)",
           "table[0x44] mode=0x12000003(dst over src)",
           "ワーカー 0x1000dc90", "ワーカー 0x1000ddd0", "ワーカー 0x1000df00"]
    for k, (nm, dest) in enumerate(zip(items, tbl)):
        print(f"  [{k}] {nm:<28} -> 0x{dest:08x}  {HOW[k]}")
    check("コンボは5項目", len(items) == 5 and items[0] == "前方から合成")
    check("前2つは table[0x44] の合成モード語(3 / 0x12000003)",
          any(t == "push 3" for t in modes)
          and any(t == "push 0x12000003" for t in modes))
    check("残り3つは exec_multi_thread_func でワーカーへ",
          {tbl[2], tbl[3], tbl[4]} == {0x1000DC0C, 0x1000DC2F, 0x1000DC52})
    print("  → blend_modes.md は `0x12`(dst over src)を「`table[0x44]` 経由ではなく")
    print("    1画素ずつ直接呼ぶ」としていたが、`後方から合成` はここを通る。")

    print("\n--- 6. グローバル4個 ---")
    outside = []
    for va, what in GLOBALS.items():
        h = scan(img, va)
        outside += [v for v in h if not (FUNC_PROC <= v < END)]
        print(f"  0x{va:08x}  {what:<44} 参照 {len(h):>2} 箇所")
    check("4個とも参照はエフェクト内だけ", not outside,
          f"外の参照 {[hex(v) for v in outside]}")

    print("\n--- 7. 使う共有ルーチン ---")
    used = set()
    for lo, hi, _ in FUNCS:
        for insn, _ in disasm_range(img, lo, hi - lo, resolve=False):
            if insn.mnemonic == "call" and insn.op_str.startswith("dword ptr ["):
                used.add(insn.op_str)
    for u in sorted(used):
        print(f"  {u}")
    check("table[0x38](画像読み込み)/ [0x44](矩形転送)/ [0x48](矩形クリア)/ "
          "[0x58](縮小)を使う",
          all(f"dword ptr [e{r} + 0x{o:02x}]" in " ".join(sorted(used))
              or any(f"+ 0x{o:02x}]" in u for u in used)
              for r, o in (("ax", 0x38), ("ax", 0x44), ("ax", 0x48), ("ax", 0x58))))
    print("  `table[0x38]` は `画像ファイル` / `シャドー` / `縁取り` と共有")
    print("  (common/README.md 第1表)。`table[0x58]` は `画像ループ` と共有。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
