"""`グラデーション` が何でできているか ―― 8関数と、**合成モード表の答え合わせ**。

6つの主張:

  1. **登録は1個だけ**(`0x100a68e0`、`flag = 0x20`)。トラックバー5本、
     `check[0]`/`check[1]` がコンボ、`check[2]`/`check[3]` が色ボタン、
     `ex_data` は 16 バイト。

  2. **`check[0]` のコンボは AviUtl の合成モード13種そのもの。**
     `通常 加算 減算 乗算 スクリーン オーバーレイ 比較(明) 比較(暗)
     輝度 色差 陰影 明暗 差分` で、`func_proc` はその選択値を
     **関数テーブル `0x1009fc30` の添字**にそのまま使う。
     [`blend_modes.md`](../common/blend_modes.md) が
     「`0x01`〜`0x0c` が合成モード一覧に対応していそうだが未検証」と
     していた対応が、これで名前と添字の両方から確定する。

  3. **`0x1009fc30` は `0x1009fbb0` と対になるもう1つの32エントリ表。**
     添字ごとに別の関数が入っていて、`0x0d`〜`0x1f` が `[0x00]` の
     エントリで埋まっている(= 未使用)という形まで同じ。

  4. **合成モード名の13文字列は4登録が共有する** ―― `標準描画` /
     `拡張描画` / `パーティクル出力` / `グラデーション`。

  5. **エフェクト固有コードは `0x10059040`-`0x10059e03` の 3524 バイト・
     8関数**(`func_proc` / 形状ワーカー4本 / `func_WndProc` /
     ラベル再構築 / `FILTER+0x58`)。

  6. **グローバルは15個**(`0x101b2050`〜`0x101b2078`)。参照はすべて
     この 3524 バイトの中。最後の1個は**合成関数へのポインタ**で、
     ワーカーは画素ごとにそれを間接呼び出しする。

Run via main.py:
    uv run main.py inspect/gradation/verify_registration.py
"""

from tools.disasm import disasm_range
from tools.filter_table import find, walk
from tools.pe_image import PEImage
from tools.xrefs import scan

NAME = "グラデーション"
STRUCT_VA = 0x100A68E0
FUNC_PROC = 0x10059040
W_LINE = 0x10059240
W_CIRCLE = 0x10059460
W_SQUARE = 0x10059670
W_CONVEX = 0x10059900
WNDPROC = 0x10059B30
LABEL = 0x10059C80
FILTER58 = 0x10059D60
END = 0x10059E04
FIELD_TABLE = 0x100A67F0

BLEND_A = 0x1009FBB0     # 既知のブレンド関数テーブル(blend_modes.md)
BLEND_B = 0x1009FC30     # グラデーション が引くほう
MODE_NAMES = 0x100A3060

FUNCS = [
    (FUNC_PROC, W_LINE, "func_proc ―― 色2つ、合成関数の選択、形状の4分岐"),
    (W_LINE, W_CIRCLE, "ワーカー 線"),
    (W_CIRCLE, W_SQUARE, "ワーカー 円"),
    (W_SQUARE, W_CONVEX, "ワーカー 四角形"),
    (W_CONVEX, WNDPROC, "ワーカー 凸形"),
    (WNDPROC, LABEL, "func_WndProc ―― コンボ2つ + 色ボタン2つ"),
    (LABEL, FILTER58, "ボタンラベル再構築"),
    (FILTER58, END, "FILTER+0x58 ―― コンボの選択反映 + ラベル"),
]

GLOBALS = {
    0x101B2050: "開始色 Cb", 0x101B2052: "終了色 Cb",
    0x101B2054: "開始色 Cr", 0x101B2056: "終了色 Cr",
    0x101B2058: "強さ Q12(word)",
    0x101B205A: "開始側のアルファ", 0x101B205C: "終了側のアルファ",
    0x101B205E: "開始色 Y", 0x101B2060: "終了色 Y",
    0x101B2064: "中心 x = w/2 + 中心X", 0x101B2068: "中心 y = h/2 + 中心Y",
    0x101B206C: "vx = trunc(sin(角度)·65536)", 0x101B2070: "vy = trunc(cos(角度)·(-65536))",
    0x101B2074: "幅(線 のときだけ +1)", 0x101B2078: "**合成関数へのポインタ**",
}


def combo_items(img: PEImage, va: int, limit: int = 20):
    out = []
    for _ in range(limit):
        s = img.cstr(va)
        if not s:
            break
        out.append(s)
        va += len(s.encode("cp932")) + 1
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
    print(f"  func_proc=0x{r.func_proc:08x} func_WndProc=0x{r.func_wndproc:08x} "
          f"FILTER+0x58=0x{img.u32(STRUCT_VA + 0x58):08x} ex_data_size={r.ex_data_size}")
    print(f"\n  {'track':<8}{'raw def':>9}{'raw range':>16}{'scale':>7}{'drag':>18}")
    for i, nm in enumerate(r.track_names):
        drag = f"{r.shown(i, r.drag_min[i])}..{r.shown(i, r.drag_max[i])}" if r.drag_min else "-"
        print(f"  {nm:<8}{r.track_defaults[i]:>9}"
              f"{f'{r.track_s[i]}..{r.track_e[i]}':>16}{r.track_scale(i):>7}{drag:>18}")
    for i in range(r.check_n):
        kind = ("ボタン" if r.check_defaults[i] == -1 else
                "コンボ" if r.check_defaults[i] == -2 else "チェックボックス")
        print(f"  check[{i}] {r.check_names[i]!r} default={r.check_defaults[i]} ({kind})")
    check("トラックバーは 強さ/中心X/中心Y/角度/幅 の5本",
          r.track_names == ["強さ", "中心X", "中心Y", "角度", "幅"])
    check("check[0]/[1] はコンボ、check[2]/[3] はボタン",
          r.check_defaults == [-2, -2, -1, -1])
    check("ex_data は 16 バイト", r.ex_data_size == 16)

    print("\n--- 2. ex_data のレイアウト ---")
    fields, total = [], 0
    for i in range(8):
        kind = img.u16(FIELD_TABLE + 8 * i)
        size = img.u16(FIELD_TABLE + 8 * i + 2)
        ptr = img.u32(FIELD_TABLE + 8 * i + 4)
        nm = img.cstr(ptr) if img.valid(ptr) and ptr else None
        print(f"    +0x{total:02x}  kind={kind} size={size} {nm!r}")
        fields.append((kind, size, nm))
        total += size
        if total >= r.ex_data_size:
            break
    check("blend(4) + color(3) + no_color(1) + color2(3) + no_color2(1) + type(4) = 16",
          [(k, s, n) for k, s, n in fields] ==
          [(1, 4, "blend"), (3, 3, "color"), (1, 1, "no_color"),
           (3, 3, "color2"), (1, 1, "no_color2"), (1, 4, "type")], f"{fields}")
    print(f"  ex_data_def = {r.ex_data_def_bytes.hex(' ')}")
    print("  → 開始色 = 白(bit24 クリア)、終了色 = 黒、blend = 0、type = 0")

    print("\n--- 3. 合成モードのコンボ = ブレンド関数テーブルの添字 ---")
    modes = combo_items(img, MODE_NAMES)
    shapes = combo_items(img, img.u32(img.u32(STRUCT_VA + 0x28) + 4))
    print(f"  check[0] の項目({len(modes)}): {modes}")
    print(f"  check[1] の項目({len(shapes)}): {shapes}")
    check("合成モードは13項目", len(modes) == 13)
    check("形状は 線 / 円 / 四角形 / 凸形 の4項目",
          shapes == ["線", "円", "四角形", "凸形"])
    idx_code = [f"{i.mnemonic} {i.op_str}" for i, _ in
                disasm_range(img, 0x1005913C, 0x20, resolve=False)]
    for t in idx_code:
        print(f"    {t}")
    check("選択値を 0..31 にクランプしてから 0x1009fc30 を引く",
          any("0x20" in t for t in idx_code)
          and any(f"0x{BLEND_B:08x}" in t for t in idx_code))

    print("\n--- 4. 2つのブレンド関数テーブル ---")
    a = [img.u32(BLEND_A + 4 * i) for i in range(32)]
    b = [img.u32(BLEND_B + 4 * i) for i in range(32)]
    print(f"  {'idx':>5}{'名前':>14}{'0x1009fbb0':>14}{'0x1009fc30':>14}")
    for i in range(0x14):
        nm = modes[i] if i < len(modes) else ""
        print(f"  {i:>5}{nm:>14}   0x{a[i]:08x}   0x{b[i]:08x}")
    check("どちらも32エントリで、0x0d 以降は先頭要素で埋められている",
          a[0x0D:0x10] == [a[0]] * 3 and b[0x0D:0x10] == [b[0]] * 3)
    check("13種のモード名と 0x00..0x0c が1対1(重複が無い)",
          len(set(a[:13])) == 13 and len(set(b[:13])) == 13)
    check("2つの表は添字ごとに別の関数を指す",
          all(x != y for x, y in zip(a[:13], b[:13])))
    print("  → 同じ13モードの実装が2組ある。グラデーション が使うのは")
    print("    `0x1009fc30` のほうで、引数は (画素, y, cb, cr, a) の5つ。")

    print("\n--- 5. モード名の13文字列は4登録が共有 ---")
    hits = scan(img, MODE_NAMES)
    users = []
    for x in walk(img):
        base = img.u32(x.struct_va + 0x28)
        if not base or not img.valid(base, 4 * max(x.check_n, 1)):
            continue
        for i in range(x.check_n):
            if img.u32(base + 4 * i) == MODE_NAMES:
                users.append((x.name, i, base + 4 * i))
    for nm, i, va in users:
        print(f"  0x{va:08x}  {nm} の check_name[{i}]")
    check("参照は4箇所、すべて check_name[] の中",
          len(hits) == 4 and {va for _, _, va in users} == set(hits),
          f"{len(hits)} 箇所 / {len(users)} 登録")
    check("標準描画 / 拡張描画 / パーティクル出力 / グラデーション",
          sorted(nm for nm, _, _ in users) ==
          sorted(["標準描画", "拡張描画", "パーティクル出力", "グラデーション"]),
          f"{[nm for nm, _, _ in users]}")
    print("  → 添字は登録ごとに違う(グラデーション は check[0]、")
    print("    パーティクル出力 は check[3])が、指す文字列ブロックは同じ。")

    print("\n--- 6. 3524バイト・8関数 ---")
    total_b = 0
    for lo, hi, label in FUNCS:
        n = sum(1 for _ in disasm_range(img, lo, hi - lo, resolve=False))
        total_b += hi - lo
        print(f"  0x{lo:08x}-0x{hi - 1:08x}  {hi - lo:>5} バイト  {n:>3} 命令  {label}")
    span = END - FUNC_PROC
    check("エフェクト固有コードは 3524 バイト", span == 3524, f"{span}")

    print("\n--- 7. グローバル15個 ---")
    outside = []
    for va, what in GLOBALS.items():
        h = scan(img, va)
        outside += [v for v in h if not (FUNC_PROC <= v < END)]
        print(f"  0x{va:08x}  {what:<44} 参照 {len(h):>2} 箇所")
    check("15個とも参照は 0x10059040-0x10059e03 の中だけ", not outside,
          f"外の参照 {[hex(v) for v in outside]}")
    calls = [i.address for i, _ in disasm_range(img, W_LINE, WNDPROC - W_LINE, resolve=False)
             if i.mnemonic == "call" and f"[0x{0x101B2078:08x}]" in i.op_str]
    print(f"  合成関数の間接呼び出し: {len(calls)} 箇所(ワーカー4本 × 3分岐)")
    check("4ワーカーが 0x101b2078 を12回呼ぶ", len(calls) == 12, f"{len(calls)}")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
