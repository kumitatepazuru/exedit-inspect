"""`ノイズ` が何でできているか ―― 14関数、**`func_init` が共有 LUT を作る**。

6つの主張:

  1. **登録は1個だけ**(`0x100a8ee0`、`flag = 0x20`)。トラックバー7本、
     `check[0]`/`check[1]` がコンボ、`check[2]` は `詳細設定` ボタン、
     `ex_data` は 16 バイト。

  2. **`func_init` を持つ数少ない登録の1つで、しかも中身が共有 LUT の
     生成そのもの。** `0x1006c680` は
     [`lut_tables.md`](../common/lut_tables.md) で「共有 LUT 初期化」として
     参照されているアドレスで、`境界ぼかし` / `斜めクリッピング` /
     `グラデーション` が引く表はこれが埋める。

  3. **エフェクト固有コードは `0x1006c680`-`0x1006d816` の 4503 バイト・
     14関数**(`func_init` / `func_proc` / ノイズ関数6本 / 標本器2本 /
     ワーカー2本 / `func_WndProc` / `FILTER+0x58`)。

  4. **`ex_data` は `type` / `mode` / `seed` + 無名の4バイト。**
     `+0x70` の宣言のあとに `詳細設定` ダイアログの記述子
     (`{kind=3, 添字2, "シード"}`)が続く ―― `波紋` / `音声波形表示` と
     同じ共有ダイアログ `0x10022c80` の3例目
     ([`波紋` §3](../ripple/README.md))。

  5. **ノイズ関数は6本、標本器は2本。** `Type1`〜`Type6` のうち
     `Type4` だけが別の標本器 `0x1006cee0` を1回だけ呼ぶ形で、
     残り5本は共有標本器 `0x1006cc20` を6オクターブ回す。

  6. **専用グローバルは10個。** うち `0x101e0f88` は
     「選ばれたノイズ関数へのポインタ」で、ワーカーが画素ごとに
     間接呼び出しする(`グラデーション` の合成関数と同じ作法)。

Run via main.py:
    uv run main.py inspect/noise/verify_registration.py
"""

from tools.disasm import disasm_range
from tools.filter_table import find, walk
from tools.pe_image import PEImage
from tools.xrefs import scan

NAME = "ノイズ"
STRUCT_VA = 0x100A8EE0
FUNC_INIT = 0x1006C680
FUNC_PROC = 0x1006C900
END = 0x1006D817
FIELD_TABLE = 0x100A8DC0
DIALOG_DESC = 0x100A8DE0
SHARED_DIALOG = 0x10022C80

FUNCS = [
    (FUNC_INIT, 0x1006C8FD, "func_init ―― 共有 LUT 4本 + 65536個の乱数場"),
    (FUNC_PROC, 0x1006CB88, "func_proc ―― パラメータ、時間積分、6分岐(末尾にジャンプ表)"),
    (0x1006CB90, 0x1006CC11, "ノイズ関数 Type1(fBm、符号つき)"),
    (0x1006CC20, 0x1006CD98, "標本器A ―― 3D 値ノイズ + 余弦補間"),
    (0x1006CDA0, 0x1006CE21, "ノイズ関数 Type2(fBm、絶対値、反転)"),
    (0x1006CE30, 0x1006CEAA, "ノイズ関数 Type3(fBm、絶対値)"),
    (0x1006CEB0, 0x1006CED9, "ノイズ関数 Type4 ―― 標本器B を1回だけ"),
    (0x1006CEE0, 0x1006D237, "標本器B ―― Type4 専用"),
    (0x1006D240, 0x1006D2EF, "ノイズ関数 Type5(fBm + sin)"),
    (0x1006D2F0, 0x1006D395, "ノイズ関数 Type6(fBm + sin(sin))"),
    (0x1006D3A0, 0x1006D54E, "ワーカー ―― アルファ値と乗算"),
    (0x1006D550, 0x1006D6EF, "ワーカー ―― 輝度と乗算"),
    (0x1006D6F0, 0x1006D77D, "func_WndProc ―― コンボ2つ + 詳細設定ボタン"),
    (0x1006D780, END, "FILTER+0x58 ―― コンボの選択反映"),
]

GLOBALS = {
    0x101DEF7C: "強さ Q12(0..8192)",
    0x101E0F84: "しきい値 Q12(4096 は 4095 に丸める)",
    0x101DAF60: "伸張利得 = 0x1000000 / (4096 - しきい値)",
    0x101DCF6C: "ノイズ座標の x オフセット",
    0x101DCF70: "同 y",
    0x101DCF74: "同 z(時間軸)",
    0x101BAD50: "周期X × 256 / 100",
    0x101BAD54: "周期Y × 256 / 100",
    0x101BAD58: "オクターブ数 ―― **定数 6**",
    0x101E0F88: "選ばれたノイズ関数へのポインタ",
}


def descriptor(img: PEImage, va: int):
    out = []
    for i in range(8):
        kind = img.u16(va + 8 * i)
        idx = img.u16(va + 8 * i + 2)
        ptr = img.u32(va + 8 * i + 4)
        if kind == 0 and ptr == 0:
            break
        out.append((kind, idx, img.cstr(ptr) if img.valid(ptr) and ptr else None))
    return out


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    regs = find(img, NAME)

    print("--- 1. 登録エントリ ---")
    check("登録は1個だけ", len(regs) == 1, f"{len(regs)} 個")
    r = regs[0]
    print(f"  [{r.index}] struct=0x{r.struct_va:08x} flag=0x{r.flag:08x} -> {r.role}")
    print(f"  func_proc=0x{r.func_proc:08x} func_init=0x{r.func_init:08x} "
          f"func_WndProc=0x{r.func_wndproc:08x} FILTER+0x58=0x{img.u32(STRUCT_VA + 0x58):08x}")
    print(f"\n  {'track':<10}{'raw def':>9}{'raw range':>16}{'scale':>7}{'drag(表示)':>20}")
    for i, nm in enumerate(r.track_names):
        drag = f"{r.shown(i, r.drag_min[i])}..{r.shown(i, r.drag_max[i])}" if r.drag_min else "-"
        print(f"  {nm:<10}{r.track_defaults[i]:>9}"
              f"{f'{r.track_s[i]}..{r.track_e[i]}':>16}{r.track_scale(i):>7}{drag:>20}")
    for i in range(r.check_n):
        kind = ("ボタン" if r.check_defaults[i] == -1 else
                "コンボ" if r.check_defaults[i] == -2 else "チェックボックス")
        print(f"  check[{i}] {r.check_names[i]!r} default={r.check_defaults[i]} ({kind})")
    check("トラックバー7本(強さ / 速度X / 速度Y / 変化速度 / 周期X / 周期Y / しきい値)",
          r.track_names == ["強さ", "速度X", "速度Y", "変化速度", "周期X", "周期Y", "しきい値"])
    check("強さ は 0..2000(= 0.0..200.0%)", r.track_s[0] == 0 and r.track_e[0] == 2000)
    check("check は コンボ2つ + ボタン1つ", r.check_defaults == [-2, -2, -1])

    print("\n--- 2. func_init を持つ登録 ---")
    inits = [(x.name, hex(x.func_init)) for x in walk(img) if x.func_init]
    for nm, va in inits:
        print(f"  {nm:<20} {va}")
    check("func_init を持つのは8登録だけ", len(inits) == 8, f"{len(inits)} 個")
    check("ノイズ の func_init は共有 LUT 初期化 0x1006c680",
          r.func_init == FUNC_INIT)
    print("  → lut_tables.md の「共有 LUT 初期化」はこの登録の func_init。")
    print("    exedit 自身の初期化ループが全エントリの func_init を呼ぶので、")
    print("    `ノイズ` を一度も使わなくても表は埋まる。")

    print("\n--- 3. 4503バイト・14関数 ---")
    total = 0
    for lo, hi, label in FUNCS:
        n = sum(1 for _ in disasm_range(img, lo, hi - lo, resolve=False))
        total += hi - lo
        print(f"  0x{lo:08x}-0x{hi - 1:08x}  {hi - lo:>5} バイト  {n:>3} 命令  {label}")
    span = END - FUNC_INIT
    print(f"  連続領域 = {span} バイト(本体 {total}、残り {span - total} は nop)")
    check("エフェクト固有コードは 4503 バイト", span == 4503, f"{span}")
    check("14関数が隙間なく並んでいる", 0 <= span - total < 14 * 16)
    print("  ※ func_proc の末尾 0x1006cb74-0x1006cb87 は 5エントリのジャンプ表")
    print("    (`.text` の中)なので、命令として数えると意味の無い並びになる。")

    print("\n--- 4. ex_data と 詳細設定 ---")
    fields, total_b = [], 0
    for i in range(6):
        kind = img.u16(FIELD_TABLE + 8 * i)
        size = img.u16(FIELD_TABLE + 8 * i + 2)
        ptr = img.u32(FIELD_TABLE + 8 * i + 4)
        nm = img.cstr(ptr) if img.valid(ptr) and ptr else None
        mark = "   <- 詳細設定の記述子はここから" if FIELD_TABLE + 8 * i == DIALOG_DESC else ""
        print(f"    +0x{8 * i:02x}  kind={kind} size/idx={size} {nm!r}{mark}")
        fields.append((kind, size, nm))
        total_b += size if kind != 3 else 0
        if total_b >= r.ex_data_size and FIELD_TABLE + 8 * i >= DIALOG_DESC:
            break
    check("宣言は type(4) + mode(4) + seed(4) + 無名(4) = 16",
          [(k, s) for k, s, _ in fields[:4]] == [(1, 4), (1, 4), (1, 4), (0, 4)]
          and r.ex_data_size == 16, f"{fields[:4]}")
    desc = descriptor(img, DIALOG_DESC)
    print(f"  詳細設定の項目: {desc}")
    check("`{kind=3, 添字2, 'シード'}` の1項目だけ", desc == [(3, 2, "シード")])
    check("共有ダイアログ 0x10022c80 を使う3エフェクトの1つ",
          any(i.op_str == f"0x{SHARED_DIALOG:08x}" for i, _ in
              disasm_range(img, 0x1006D6F0, 0x90, resolve=False) if i.mnemonic == "call"))

    print("\n--- 5. コンボの項目 ---")
    cn = img.u32(STRUCT_VA + 0x28)
    for i, label in ((0, "mode"), (1, "type")):
        va = img.u32(cn + 4 * i)
        items = []
        while True:
            s = img.cstr(va)
            if not s:
                break
            items.append(s)
            va += len(s.encode("cp932")) + 1
        print(f"  check[{i}] -> ex_data.{label}: {items}")
        checks.append(len(items) in (2, 6))
    check("mode は2択(アルファ値と乗算 / 輝度と乗算)、type は6択(Type1..6)",
          all(checks[-2:]))

    print("\n--- 6. グローバル ---")
    outside = []
    for va, what in GLOBALS.items():
        h = scan(img, va)
        outside += [v for v in h if not (FUNC_INIT <= v < END)]
        print(f"  0x{va:08x}  {what:<44} 参照 {len(h):>2} 箇所")
    check("10個とも参照はエフェクト内だけ", not outside,
          f"外の参照 {[hex(v) for v in outside]}")
    calls = [i.address for i, _ in disasm_range(img, 0x1006D3A0, 0x1006D6F0 - 0x1006D3A0,
                                                resolve=False)
             if i.mnemonic == "call" and "0x101e0f88" in i.op_str]
    print(f"  ノイズ関数の間接呼び出し: {len(calls)} 箇所(ワーカー2本 × 強さの2分岐)")
    check("ワーカーが 0x101e0f88 を4回呼ぶ", len(calls) == 4, f"{len(calls)}")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
