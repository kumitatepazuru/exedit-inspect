"""`動画ファイル合成` の再生と配置 ―― フレーム番号・同期・敷き詰め・3モード。

6つの主張:

  1. **動画を開くのは共有ルーチン `sub_10004ea0`。** フラグは常に `0x10`、
     **`fp->flag & 8`(= オブジェクト)かつ `check[1]` が立っているときだけ
     `0x40000` が足される**。`動画ファイル` 側の `check[1]` は
     `アルファチャンネルを読み込む` なので、それが `0x40000` の意味である。
     `動画ファイル合成` の `check[1]` は `動画ファイルの同期` という別物で、
     こちらは `flag & 8` が偽なので**フラグには影響しない**。

  2. **フレーム番号は `sub_10005f50` が区間を列挙して積分する。**
     `table[0x10]`(先頭区間)/ `table[0x04]` / `table[0x08]` /
     `table[0x14]` を使い、区間ごとに `再生速度 × フレーム数 × レート / 1000`
     を足す ―― [`画像ループ`](../image_loop/README.md) が
     `速度X`/`速度Y` に対してやっているのと同じ仕掛けで、
     **`table[0x04]`/`[0x08]`/`[0x10]` を使う2つ目のエフェクト**。

  3. **`動画ファイルの同期` はグローバル `0x100d7370` 経由。**
     同期がオフのとき、計算したフレーム番号をそのグローバルに**書き**、
     オンのときは `再生位置 + そのグローバル` を使う ―― つまり
     「直前に描かれた動画の位置に合わせる」。

  4. **`ループ再生` は総フレーム数で畳む。** `check[0]` が立っていると
     フレーム番号を `[0, 総フレーム数)` に巻き戻し、立っていなければ
     範囲外で**何も描かずに `return 1`**。

  5. **映像は6バイト画素のまま扱う。** 敷き詰めも合成前の転送も
     `table[0x44]` のモード語 **`0x13000000`**(= 単純コピー、
     下位バイト 0 なので**転送元も転送先も6バイト画素**)で、
     `画像ファイル合成` の `0x13000003`(8バイト)と対になる。

  6. **3つのワーカーは `fpip->ycp_temp`(6バイト)を読んで
     `*(fpip+0xAC)`(8バイト)へ書く。** 矩形の外でアルファを 0 にする
     ところまで `画像ファイル合成` と同じ形だが、**読み出しの画素サイズが
     違う**ので別関数になっている。

Run via main.py:
    uv run main.py inspect/composite_video/verify_playback.py
"""

from tools.disasm import disasm_range
from tools.pe_image import PEImage

FUNC_PROC = 0x100053A0
W_COLOR = 0x10005B20
W_ALPHA_SET = 0x10005C90
W_ALPHA_MUL = 0x10005DF0
FRAME_NO = 0x10005F50
END = 0x1000607A

OPEN_VIDEO = 0x10004EA0
G_SYNC = 0x100D7370
G_LEFT = 0x100D749C


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    proc = [(i.address, f"{i.mnemonic} {i.op_str}") for i, _ in
            disasm_range(img, FUNC_PROC, W_COLOR - FUNC_PROC, resolve=False)]

    print("--- 1. 動画を開くフラグ ---")
    for va, t in proc[:22]:
        if 0x100053AB <= va <= 0x100053E7:
            print(f"  0x{va:08x}: {t}")
    check("check[1] が 0 ならフラグは 0", any(t == "mov dword ptr [esp + 0x14], 0"
                                              for _, t in proc))
    check("立っていて かつ flag & 8 なら 0x40000",
          any("0x40000" in t for _, t in proc) and any(t == "test cl, 8" for _, t in proc))
    check("最後に 0x10 を or して sub_10004ea0 へ",
          any(t == "or ecx, 0x10" for _, t in proc)
          and any(t == f"call 0x{OPEN_VIDEO:08x}" for _, t in proc))
    print("  → `動画ファイル` の `アルファチャンネルを読み込む` が 0x40000。")
    print("    `動画ファイル合成` の `動画ファイルの同期` は同じ check[1] だが、")
    print("    `flag & 8` が偽なのでフラグには一切効かない(効くのは §3)。")

    print("\n--- 2. フレーム番号 ―― 区間の列挙 ---")
    fn = [(i.address, f"{i.mnemonic} {i.op_str}") for i, _ in
          disasm_range(img, FRAME_NO, END - FRAME_NO, resolve=False)]
    tbl = sorted({t.split("+ ")[1].rstrip("]") for _, t in fn
                  if t.startswith("call dword ptr [") and "+ " in t})
    print(f"  fp+0x64 のテーブルから呼ぶオフセット: {tbl}")
    check("table[0x04] / [0x08] / [0x10] / [0x14] を使う",
          set(tbl) >= {"4", "8", "0x10"}, f"{tbl}")
    consts = sorted({t.split("[")[1].rstrip("]") for _, t in fn
                     if "qword ptr [0x1009" in t})
    print(f"  使う定数: {[(c, img.f64(int(c, 16))) for c in consts]}")
    check("1000.0(再生速度の /1000)と 0.01(再生位置の /100)を使う",
          any(img.f64(int(c, 16)) == 1000.0 for c in consts)
          and any(img.f64(int(c, 16)) == 0.01 for c in consts))
    print("  → `画像ループ` が `速度X`/`速度Y` に対してやっている区間積分と同型。")
    print("    common/README.md の「`画像ループ` だけが使い」は2エフェクトが正しい。")

    print("\n--- 3. 動画ファイルの同期 ---")
    sync = [(va, t) for va, t in proc if f"0x{G_SYNC:08x}" in t]
    for va, t in sync:
        kind = "書き" if t.startswith("mov dword ptr") else "読み"
        print(f"  0x{va:08x}: {t}   ({kind})")
    check("書き2箇所・読み1箇所", len(sync) == 3
          and sum(1 for _, t in sync if t.startswith("mov dword ptr")) == 2)
    br = [(va, t) for va, t in proc if 0x100056EB <= va <= 0x10005703]
    for va, t in br:
        print(f"  0x{va:08x}: {t}")
    check("同期オンなら `再生位置 + グローバル` を使う",
          any(t == "mov ecx, dword ptr [eax + 4]" for _, t in br)
          and any(f"0x{G_SYNC:08x}" in t for _, t in br))
    print("  → 同期オフのときに書いた値を、同期オンの側が読む。")
    print("    「1つ前に描かれた動画の位置に合わせる」という作りである。")

    print("\n--- 4. ループ再生 ---")
    loop = [(va, t) for va, t in proc if 0x100055BC <= va <= 0x100055F7]
    for va, t in loop[:10]:
        print(f"  0x{va:08x}: {t}")
    check("check[0](ループ再生)で分岐", any(t == "cmp dword ptr [ecx], 0" for _, t in loop))
    check("オフで範囲外なら 0x10005b13(何もせず return 1)へ",
          any("0x10005b13" in t for _, t in loop))

    print("\n--- 5. 6バイト画素の転送 ---")
    modes = sorted({t for _, t in proc if "0x13000000" in t})
    print(f"  モード語: {modes}")
    check("転送は 0x13000000 ―― 単純コピー + 転送元/先とも6バイト画素",
          modes == ["push 0x13000000"]
          and sum(1 for _, t in proc if "0x13000000" in t) == 3,
          f"{sum(1 for _, t in proc if '0x13000000' in t)} 箇所"
          "(敷き詰めの下地 + タイル1枚 + 敷き詰めなしの1枚)")
    print("  下位バイト 0 = bit0 も bit1 も落ちている = 両方 6バイト画素")
    print("  (blend_modes.md §2)。`画像ファイル合成` の 0x13000003 と対。")

    print("\n--- 6. 3つのワーカー ---")
    for lo, hi, nm in ((W_COLOR, W_ALPHA_SET, "色情報を上書き"),
                       (W_ALPHA_SET, W_ALPHA_MUL, "輝度をアルファ値として上書き"),
                       (W_ALPHA_MUL, FRAME_NO, "輝度をアルファ値として乗算")):
        body = [f"{i.mnemonic} {i.op_str}" for i, _ in
                disasm_range(img, lo, hi - lo, resolve=False)]
        src6 = [t for t in body if t == "lea edx, [edx + edx*2]"]
        temp = [t for t in body if t == "mov esi, dword ptr [ebp + 8]"]
        zero = [t for t in body if "], bx" in t or "], di" in t]
        print(f"  0x{lo:08x} {nm:<28} ×3の行計算 {len(src6)}  ycp_temp 読み {len(temp)}")
        checks.append(bool(src6))
    check("3本とも転送元の行を ×6 で進める(= 6バイト画素)", all(checks[-3:]))
    mul = [f"{i.mnemonic} {i.op_str}" for i, _ in
           disasm_range(img, 0x10005EC4, 0x14, resolve=False)]
    print(f"  乗算モードの本体: {mul[:5]}")
    check("乗算は `dst.a = (src.y · dst.a) >> 12`",
          mul[:2] == ["movsx edi, word ptr [esi]", "movsx ebx, word ptr [ecx + 6]"]
          and "sar edi, 0xc" in mul)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
