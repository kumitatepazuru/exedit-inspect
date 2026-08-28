"""`色ずれ` が何でできているか ―― 7関数と、**RGB へ往復する唯一のエフェクト**。

6つの主張:

  1. **登録は2個**(`0x100a1ba0` = オブジェクト効果 / `0x100a1cc8` =
     フレームフィルタ)で `func_proc` は同じ `0x100170a0`。トラックバー3本
     (`ずれ幅` / `角度` / `強さ`)、`check[0]` は既定 `-2` = **コンボボックス**。

  2. **コンボの項目数が登録ごとに違う。** `check_name[0]` の指す先から
     連続する cp932 文字列を読むと、オブジェクト側は
     `赤緑A 赤青A 緑青A 赤緑B 赤青B 緑青B` の**6項目**、フレーム側は
     `赤緑 赤青 緑青` の**3項目**。2つの配列は `.rdata` 上で背中合わせに
     並んでいて、フレーム側の終端 NUL の直後からオブジェクト側が始まる。

  3. **`func_WndProc` は5登録が共有する汎用ハンドラ `0x10018080`** ――
     そしてその**汎用ハンドラは `色ずれ` のコードブロックの中に置かれている**。
     `ルミナンスキー` の `func_WndProc` が `func_proc` から300KB離れている
     ([`filter_registration.md`](../common/filter_registration.md))のは、
     実体がここにあるからである。

  4. **エフェクト固有コードは `0x100170a0`-`0x10018120` の 4225 バイト・
     7関数**(共有 `func_WndProc` の67バイトを含む)。

  5. **グローバルは12個**(`0x1011ed88`〜`0x1011edb4`)。参照はすべて
     この 4225 バイトの中。うち6個が3チャンネル分の `(dy, dx)`、
     4個が拡張後の矩形、`強さ` の Q12 と A/B の別が1個ずつ。

  6. **`ex_data` はコンボの選択値 `type` 1本だけ**(4バイト)。
     `+0x70` フィールド表 `0x100a1b28` は `{kind=1, size=4, "type"}` のみで、
     18個の登録が共有する文字列 `0x1009d6c4` を指す。

Run via main.py:
    uv run main.py inspect/rgb_split/verify_registration.py
"""

from tools.disasm import disasm_range
from tools.filter_table import find, walk
from tools.pe_image import PEImage
from tools.xrefs import function_owners, nearest_owner, scan

NAME = "色ずれ"
STRUCT_OBJ = 0x100A1BA0
STRUCT_FRAME = 0x100A1CC8
FUNC_PROC = 0x100170A0
W_OBJ_RGB = 0x10017390
W_OBJ_SPLIT = 0x100174B0
W_FRAME_RGB = 0x10017B50
W_FRAME_SPLIT = 0x10017C60
SHARED_WNDPROC = 0x10018080
FILTER58 = 0x100180D0
END = 0x10018121
FIELD_TABLE = 0x100A1B28
COMBO_FRAME = 0x100A1DF8
COMBO_OBJ = 0x100A1E08
STATIC_TEXT = 0x100A1E40

FUNCS = [
    (FUNC_PROC, W_OBJ_RGB, "func_proc ―― 角度→ずれベクトル、6グローバル、キャンバス拡張"),
    (W_OBJ_RGB, W_OBJ_SPLIT, "ワーカー(オブジェクト)パス1 ―― YCbCr → RGB"),
    (W_OBJ_SPLIT, W_FRAME_RGB, "ワーカー(オブジェクト)パス2 ―― ずらして RGB → YCbCr、正規化"),
    (W_FRAME_RGB, W_FRAME_SPLIT, "ワーカー(フレーム)パス1 ―― 同・6バイト画素"),
    (W_FRAME_SPLIT, 0x10018072, "ワーカー(フレーム)パス2 ―― 同・正規化なし"),
    (SHARED_WNDPROC, 0x100180C3, "**共有** func_WndProc(5登録が使う汎用コンボ処理)"),
    (FILTER58, END, "FILTER+0x58 ―― コンボの選択反映 + 静的テキスト"),
]

GLOBALS = {
    0x1011ED88: "強さ の Q12 = msvc_div(強さ_raw << 12, 100)",
    0x1011ED8C: "type / 3 ―― 0 = A 系、1 = B 系(正規化の仕方が変わる)",
    0x1011ED90: "B チャンネルの dy",
    0x1011ED94: "B チャンネルの dx",
    0x1011ED98: "G チャンネルの dy",
    0x1011ED9C: "G チャンネルの dx",
    0x1011EDA0: "R チャンネルの dx ―― **ここだけ dx が先**",
    0x1011EDA4: "R チャンネルの dy",
    0x1011EDA8: "拡張後の右端 x1 = w + |dx|",
    0x1011EDAC: "拡張後の下端 y1 = h + |dy|",
    0x1011EDB0: "拡張後の左端 x0 = -|dx|",
    0x1011EDB4: "拡張後の上端 y0 = -|dy|",
}

SHARERS = ["ルミナンスキー", "ミラー", "色ずれ", "インターレース解除"]


def combo_items(img: PEImage, va: int, limit: int = 12):
    """`check_name[i]` の先から連続する cp932 文字列(空文字列で終端)。"""
    out = []
    for _ in range(limit):
        s = img.cstr(va)
        if not s:
            break
        out.append(s)
        va += len(s.encode("cp932")) + 1
    return out, va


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
    check("flag は 0x20 / 0x00", sorted(r.flag for r in regs) == [0x00, 0x20])
    check("func_proc / func_WndProc / +0x58 / +0x70 / +0x74 を共有",
          len({(r.func_proc, r.func_wndproc, img.u32(r.struct_va + 0x58),
                img.u32(r.struct_va + 0x70), r.ext_va) for r in regs}) == 1)
    r = regs[0]
    print(f"\n  {'track':<8}{'raw def':>9}{'raw range':>16}{'scale':>7}{'shown def':>11}")
    for i, nm in enumerate(r.track_names):
        print(f"  {nm:<8}{r.track_defaults[i]:>9}"
              f"{f'{r.track_s[i]}..{r.track_e[i]}':>16}{r.track_scale(i):>7}"
              f"{r.shown(i, r.track_defaults[i]):>11}")
    check("ずれ幅 0..2000(既定5、スケール1)/ 角度 ±36000(スケール10)/ 強さ 0..100",
          r.track_s == [0, -36000, 0] and r.track_e == [2000, 36000, 100]
          and r.track_defaults == [5, 0, 100]
          and [r.track_scale(i) for i in range(3)] == [1, 10, 1])
    check("check[0] は既定 -2 = コンボボックス", r.check_defaults[0] == -2)

    print("\n--- 2. コンボの項目は登録ごとに違う ---")
    for reg, base in ((regs[0], COMBO_OBJ), (regs[1], COMBO_FRAME)):
        p = img.u32(img.u32(reg.struct_va + 0x28))
        items, end = combo_items(img, p)
        print(f"  {reg.role:<22} check_name[0]=0x{p:08x}  {items}")
        checks.append(p == base)
    check("check_name[0] はオブジェクト 0x100a1e08 / フレーム 0x100a1df8",
          all(checks[-2:]))
    obj_items, obj_end = combo_items(img, COMBO_OBJ)
    frame_items, frame_end = combo_items(img, COMBO_FRAME)
    check("オブジェクトは6項目、フレームは3項目",
          len(obj_items) == 6 and len(frame_items) == 3)
    check("フレーム側の並びの直後(終端NULの次)からオブジェクト側が始まる",
          frame_end + 1 == COMBO_OBJ, f"0x{frame_end + 1:08x}")
    check("A 系 / B 系はフレーム側の3項目に A / B を付けたもの",
          obj_items == [s + "A" for s in frame_items] + [s + "B" for s in frame_items],
          f"{obj_items}")
    print(f"  静的テキスト 0x{STATIC_TEXT:08x} = {img.cstr(STATIC_TEXT)!r}")

    print("\n--- 3. func_WndProc は共有、しかも実体がここにある ---")
    users = [x for x in walk(img) if x.func_wndproc == SHARED_WNDPROC]
    print(f"  0x{SHARED_WNDPROC:08x} を func_WndProc に持つ登録: "
          f"{[x.name for x in users]}")
    check("5登録が共有(色ずれ は2登録)", len(users) == 5
          and sorted({x.name for x in users}) == sorted(SHARERS))
    check("その 0x10018080 は 色ずれ のコードブロック(0x100170a0-0x10018120)の中",
          FUNC_PROC < SHARED_WNDPROC < END)
    print("  → 共有ハンドラの実体が 色ずれ の隣に置かれているので、")
    print("    ルミナンスキー(0x10064ee0)からは 300KB 離れて見える。")

    print("\n--- 4. 4225バイト・7関数 ---")
    total = 0
    for lo, hi, label in FUNCS:
        n = sum(1 for _ in disasm_range(img, lo, hi - lo, resolve=False))
        total += hi - lo
        print(f"  0x{lo:08x}-0x{hi - 1:08x}  {hi - lo:>5} バイト  {n:>3} 命令  {label}")
    span = END - FUNC_PROC
    print(f"  連続領域 0x{FUNC_PROC:08x}-0x{END - 1:08x} = {span} バイト "
          f"(本体 {total}、残り {span - total} は nop パディング)")
    check("エフェクト固有コードは 4225 バイト", span == 4225, f"{span}")
    check("7関数が隙間なく並んでいる", 0 <= span - total < 7 * 16)

    print("\n--- 5. グローバル12個 ---")
    outside = []
    for va, what in GLOBALS.items():
        h = scan(img, va)
        outside += [v for v in h if not (FUNC_PROC <= v < END)]
        owner = {nearest_owner(owners, v).split(" +")[0] for v in h}
        print(f"  0x{va:08x}  {what:<46} 参照 {len(h):>2} 箇所 {sorted(owner)}")
    check("12個とも参照は 0x100170a0-0x10018120 の中だけ", not outside,
          f"外の参照 {[hex(v) for v in outside]}")
    print(f"  ex_data_def = 0x{r.ex_data_def:08x}(4バイトのゼロ)―― グローバルの直後")
    check("ex_data_def はグローバル列の直後", r.ex_data_def == max(GLOBALS) + 4)

    print("\n--- 6. ex_data は type 1本だけ ---")
    fields = []
    for i in range(4):
        kind = img.u16(FIELD_TABLE + 8 * i)
        size = img.u16(FIELD_TABLE + 8 * i + 2)
        ptr = img.u32(FIELD_TABLE + 8 * i + 4)
        name = img.cstr(ptr) if img.valid(ptr) and ptr else None
        if kind == 0 and not ptr:
            break
        fields.append((kind, size, name, ptr))
        print(f"    +0x{8 * i:02x}  kind={kind} size={size} {name!r} @0x{ptr:08x}")
        if sum(f[1] for f in fields) >= r.ex_data_size:
            break
    check("宣言は type(4バイト)1本だけで ex_data_size を使い切る",
          [(f[0], f[1], f[2]) for f in fields] == [(1, 4, "type")]
          and r.ex_data_size == 4)
    check("文字列は 18個の表が共有する 0x1009d6c4",
          fields[0][3] == 0x1009D6C4, f"0x{fields[0][3]:08x}")

    print("\n--- 7. 直接呼び出し先 ---")
    calls = set()
    for lo, hi, _ in FUNCS:
        for insn, _ in disasm_range(img, lo, hi - lo, resolve=False):
            if insn.mnemonic == "call" and insn.op_str.startswith("0x"):
                calls.add(int(insn.op_str, 16))
    print(f"  {[hex(t) for t in sorted(calls)]}")
    check("_ftol だけ", sorted(calls) == [0x10091AD8], f"{[hex(t) for t in sorted(calls)]}")
    print("  x87 は `角度` の sin/cos と ±0.5 の丸め補正だけで、")
    print("  画素ループは完全な整数演算(シフトと加算に畳まれた Q14 の行列)。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
