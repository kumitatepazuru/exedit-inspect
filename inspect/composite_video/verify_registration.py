"""`動画ファイル合成` が何でできているか ―― **`画像ファイル合成` と同じ作り**。

6つの主張:

  1. **`動画ファイル`(オブジェクト、`flag = 0x48`)と `動画ファイル合成`
     (エフェクト、`flag = 0x20`)が `func_proc` `0x100053a0` を共有**する。
     `画像ファイル` / `画像ファイル合成` とまったく同じ構図で、
     **オブジェクト本体とエフェクトが1本の関数を共有する2例目**。

  2. **分岐の仕方だけが違う。** `画像ファイル` 側は関数の先頭で
     `fp->flag & 8` を見るが、こちらは**動画を開く共有ルーチン
     `sub_10004ea0` に渡すフラグ**に `flag & 8` を混ぜ、
     失敗したときの戻り値を `!(flag & 8) & 1` で作る ――
     つまり**オブジェクト側だけが `return 0` になる**。

  3. **エフェクト固有コードは `0x100053a0`-`0x10006079` の 3290 バイト・
     5関数**(`func_proc` / ワーカー3本 / フレーム番号の計算)。
     `func_WndProc`(`0x10006080`)と `FILTER+0x58`(`0x10006bc0`)は
     さらに後ろにあり、2登録が共有する。

  4. **`ex_data` は 284 バイト**で `file`(260) + **名前無し20バイト** +
     `mode`(4)。名前無しの20バイトは共有ルーチン `sub_10004ea0` が使う
     ファイルハンドルのキャッシュで、`ex_data` にキャッシュを置く唯一の例。

  5. **合成モードは3つだけ。** `画像ファイル合成` の5択から
     `前方から合成` / `後方から合成` が落ちていて、
     `色情報を上書き` / `輝度をアルファ値として上書き` /
     `輝度をアルファ値として乗算` しか無い。

  6. **グローバルは4個**(`0x100d7494`〜`0x100d74a0`)で、
     `画像ファイル合成` の `0x1011ec24`〜 と同じ「合成先の矩形」。
     並び順まで同じ(right / bottom は逆)。

Run via main.py:
    uv run main.py inspect/composite_video/verify_registration.py
"""

from tools.disasm import disasm_range
from tools.filter_table import find
from tools.pe_image import PEImage
from tools.xrefs import scan

STRUCT_OBJ = 0x1009DD08      # 動画ファイル
STRUCT_FX = 0x1009DE30       # 動画ファイル合成
FUNC_PROC = 0x100053A0
W_COLOR = 0x10005B20
W_ALPHA_SET = 0x10005C90
W_ALPHA_MUL = 0x10005DF0
FRAME_NO = 0x10005F50
END = 0x1000607A
WNDPROC = 0x10006080
FILTER58 = 0x10006BC0
FIELD_TABLE = 0x1009DBC8
OPEN_VIDEO = 0x10004EA0

FUNCS = [
    (FUNC_PROC, 0x10005B20, "func_proc ―― 動画を開く、フレーム番号、拡縮、敷き詰め、3分岐"),
    (W_COLOR, 0x10005C82, "ワーカー 色情報を上書き"),
    (W_ALPHA_SET, 0x10005DE3, "ワーカー 輝度をアルファ値として上書き"),
    (W_ALPHA_MUL, 0x10005F4D, "ワーカー 輝度をアルファ値として乗算"),
    (FRAME_NO, END, "フレーム番号の計算 ―― 区間・再生位置・再生速度・ループ"),
]

GLOBALS = {
    0x100D7494: "合成先の矩形 right",
    0x100D7498: "同 bottom",
    0x100D749C: "同 left(= track[2] = X)",
    0x100D74A0: "同 top(= track[3] = Y)",
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    obj = find(img, "動画ファイル")[0]
    fx = find(img, "動画ファイル合成")[0]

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
    check("flag はオブジェクトが 0x48、エフェクトが 0x20",
          obj.flag == 0x48 and fx.flag == 0x20)
    print("  → `画像ファイル` / `画像ファイル合成` と同じ構図(2例目)。")

    print("\n--- 2. flag & 8 は「動画を開く」フラグに混ぜられる ---")
    head = [(i.address, f"{i.mnemonic} {i.op_str}") for i, _ in
            disasm_range(img, FUNC_PROC, 0x68, resolve=False)]
    for va, t in head[:20]:
        print(f"  0x{va:08x}: {t}")
    check("`test cl, 8` で 0x40000 を立てるかどうかを決める",
          any(t == "test cl, 8" for _, t in head)
          and any("0x40000" in t for _, t in head))
    check("その値に 0x10 を足して sub_10004ea0 へ渡す",
          any(t == "or ecx, 0x10" for _, t in head)
          and any(t == f"call 0x{OPEN_VIDEO:08x}" for _, t in head))
    fail = [t for _, t in head if t in ("not eax", "shr eax, 3", "and eax, 1")]
    print(f"  失敗時の戻り値: {fail}")
    check("失敗時は `!(fp->flag >> 3) & 1` ―― オブジェクトだけ 0 を返す",
          fail == ["not eax", "shr eax, 3", "and eax, 1"])
    print("  → `画像ファイル` 側は `if (path == \"\") return 0` を明示的に書くが、")
    print("    こちらは flag のビットを戻り値に畳んでいる。")

    print("\n--- 3. パラメータ ---")
    print(f"  {'track':<10}{'raw def':>9}{'raw range':>16}{'scale':>7}")
    for i, nm in enumerate(fx.track_names):
        print(f"  {nm:<10}{fx.track_defaults[i]:>9}"
              f"{f'{fx.track_s[i]}..{fx.track_e[i]}':>16}{fx.track_scale(i):>7}")
    for i in range(fx.check_n):
        kind = ("ボタン" if fx.check_defaults[i] == -1 else
                "コンボ" if fx.check_defaults[i] == -2 else "チェックボックス")
        print(f"  check[{i}] {fx.check_names[i]!r} default={fx.check_defaults[i]} ({kind})")
    check("エフェクト側は 再生位置 / 再生速度 / X / Y / 拡大率 の5本",
          fx.track_names == ["再生位置", "再生速度", "X", "Y", "拡大率"])
    check("オブジェクト側は 再生位置 / 再生速度 の2本だけ",
          obj.track_names == ["再生位置", "再生速度"])
    print("  → 先頭2本が共通で、あとの3本が合成側の追加。トラックバー配列の")
    print("    先頭を共有する `filter_registration.md` §2 の手口。")

    print("\n--- 4. ex_data ---")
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
    check("file(260) + 名前無し(20) + mode(4) = 284",
          [(k, s, n) for k, s, n in fields] ==
          [(2, 260, "file"), (0, 20, None), (1, 4, "mode")]
          and fx.ex_data_size == 284)
    print("  名前無しの20バイトは `sub_10004ea0`(動画を開く共有ルーチン)が")
    print("  `ex_data+0x104` / `+0x108` として読む ―― プロジェクトに保存されない")
    print("  作業領域を `ex_data` の中に確保している唯一の例。")

    print("\n--- 5. 3290バイト・5関数 ---")
    total = 0
    for lo, hi, label in FUNCS:
        n = sum(1 for _ in disasm_range(img, lo, hi - lo, resolve=False))
        total += hi - lo
        print(f"  0x{lo:08x}-0x{hi - 1:08x}  {hi - lo:>5} バイト  {n:>3} 命令  {label}")
    span = END - FUNC_PROC
    print(f"  連続領域 = {span} バイト(本体 {total}、残り {span - total} は nop)")
    check("エフェクト固有コードは 3290 バイト", span == 3290, f"{span}")
    print(f"  func_WndProc 0x{WNDPROC:08x} / FILTER+0x58 0x{FILTER58:08x} は")
    print("  この連続領域の外にあり、2登録が共有する。")

    print("\n--- 6. 合成モードは3つ ---")
    items = []
    va = img.u32(img.u32(STRUCT_FX + 0x28) + 16)
    while True:
        s = img.cstr(va)
        if not s:
            break
        items.append(s)
        va += len(s.encode("cp932")) + 1
    for k, nm in enumerate(items):
        print(f"  [{k}] {nm}")
    check("3項目だけ(前方/後方から合成が無い)",
          items == ["色情報を上書き", "輝度をアルファ値として上書き",
                    "輝度をアルファ値として乗算"])
    disp = [(i.address, f"{i.mnemonic} {i.op_str}") for i, _ in
            disasm_range(img, 0x10005AAB, 0x70, resolve=False)]
    workers = [int(t.split()[1], 16) for _, t in disp
               if t.startswith("push 0x1000")]
    print(f"  ディスパッチ先: {[hex(v) for v in workers]}")
    check("3本のワーカーへ exec_multi_thread_func で分岐",
          sorted(workers) == [W_COLOR, W_ALPHA_SET, W_ALPHA_MUL])
    check("`ex_data + 0x118` が mode(= 260 + 20 の直後)",
          any("+ 0x118]" in t for _, t in disp))

    print("\n--- 7. グローバル4個 ---")
    outside = []
    for va, what in GLOBALS.items():
        h = scan(img, va)
        outside += [v for v in h if not (FUNC_PROC <= v < END)]
        print(f"  0x{va:08x}  {what:<40} 参照 {len(h):>2} 箇所")
    check("4個とも参照はエフェクト内だけ", not outside,
          f"外の参照 {[hex(v) for v in outside]}")
    print("  `画像ファイル合成` の 0x1011ec24〜0x1011ec30 とまったく同じ役割で、")
    print("  番地だけが違う ―― コードは共有せず、形だけ共有している。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
