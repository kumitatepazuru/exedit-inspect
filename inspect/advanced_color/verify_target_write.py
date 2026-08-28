"""`拡張色設定` は**隣のエフェクトの `ex_data` を書き換える** ―― その仕組み。

5つの主張:

  1. **`func_proc` は `fpip->flag & 0x400` でしか動かない。** 画素にも
     `fp->track` 以外にも触らず、やることは
     「1つ前のエントリの色フィールドに `R,G,B` の3バイトを書く」だけ。

  2. **書き込み先は「1つ前のエントリ」。** `fp+0xE4` は
     `HIWORD = このエフェクトの通し番号 / LOWORD = オブジェクトの番号` の
     パックされたハンドルで、共有ルーチン `0x1004af90` は**HIWORD を1減らす**
     だけの14命令。つまり設定ウィンドウで**すぐ上に並んでいる項目**を指す。

  3. **1つ上がまた `拡張色設定` なら、もう1つ上の `color2` に書く。**
     `0x1004b150` でその項目の登録名を取り、`lstrcmpA` で `"拡張色設定"` と
     比べている。だから `[図形][拡張色設定][拡張色設定]` と並べると
     1つ目が `color`(開始色)、2つ目が `color2`(終了色)を埋める。

  4. **`開始色` / `終了色` ボタンが書くのは `ex_data` ではなくトラックバー。**
     `fp+0xF4` が区間開始側の `int[3]`、`fp+0xF8` が区間終了側の `int[3]` で、
     色ダイアログ `table[0x6c]` にそのポインタをそのまま渡す。
     フラグは `0x202`、`RGB⇔HSV` がオンだと `0x602`
     ―― [`common/README.md`](../common/README.md) が「`0x202`/`0x402`」と
     書いていたのは `0x602` が正しい。

  5. **`終了色` ボタンには添字のずれがある。** 有効/無効の判定が
     `fp+0xFC` の `[0]` `[1]` `[3]` を見ており、**3本目のトラックバー(B)の
     添字 `[2]` を飛ばして、存在しない4本目 `[3]` を読んでいる**。

Run via main.py:
    uv run main.py inspect/advanced_color/verify_target_write.py
"""

from tools.disasm import disasm_range
from tools.pe_image import PEImage

FUNC_PROC = 0x10016A00
FIND_TARGET = 0x10016A90
WNDPROC = 0x10016B00
END = 0x10017094

PREV_ENTRY = 0x1004AF90       # 1つ前のエントリ
FIELD_BY_NAME = 0x1004B070    # 名前でフィールドを引く
ENTRY_NAME = 0x1004B150       # 登録名
HSV_TO_RGB = 0x1004D560
RGB_TO_HSV = 0x1004D450

NAME_PTR = 0x100A189C         # -> "拡張色設定"
COLOR = 0x1009D7C0            # "color"
COLOR2 = 0x100A1B14           # "color2"


def prev_entry(handle: int) -> int:
    """共有ルーチン 0x1004af90 の逐語再現(14命令)。"""
    if handle == 0:
        return 0
    hi = handle >> 16 if handle < 0x80000000 else (handle - (1 << 32)) >> 16
    lo = handle & 0xFFFF
    if hi == 0:
        return 0
    if lo - 1 < 0:
        return 0
    return (((hi - 1) << 16) | lo) & 0xFFFFFFFF


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    proc = [(i.address, f"{i.mnemonic} {i.op_str}")
            for i, _ in disasm_range(img, FUNC_PROC, FIND_TARGET - FUNC_PROC, resolve=False)]

    print("--- 1. func_proc は fpip->flag & 0x400 でしか動かない ---")
    for va, t in proc[:8]:
        print(f"  0x{va:08x}: {t}")
    check("第2引数(fpip)の flag を読み、bit10(0x400)を test する",
          proc[0][1] == "mov eax, dword ptr [esp + 8]"
          and any(t == "test ch, 4" for _, t in proc))
    check("クリアなら即 return 1",
          any(t.startswith("je 0x10016a80") for _, t in proc))
    stores = [t for _, t in proc if t.startswith("mov byte ptr [edi")]
    print(f"  書き込み命令: {stores}")
    check("書くのは 3 バイトだけ(edi+0 / +1 / +2)", len(stores) == 3)
    check("画素バッファ(fpip+0xAC / +0xB0)には一切触れない",
          not any("0xac]" in t or "0xb0]" in t for _, t in proc))
    print("  → fpip->flag bit10 は `拡張色設定` だけが見るビット。")
    print("    通常の描画では立たないと読める(README §7 の未確定事項)。")

    print("\n--- 2. 書き込み先は「1つ前のエントリ」 ---")
    body = [(i.address, f"{i.mnemonic} {i.op_str}") for i, _ in
            disasm_range(img, PREV_ENTRY, 0x30, resolve=False)]
    for va, t in body[:14]:
        print(f"  0x{va:08x}: {t}")
    check("HIWORD を1減らして LOWORD をそのまま返す形",
          any(t == "sar eax, 0x10" for _, t in body)
          and any(t == "sub eax, 0x10000" for _, t in body)
          and any(t == "shl eax, 0x10" for _, t in body))
    print(f"\n  {'ハンドル':>12}{'HIWORD':>9}{'LOWORD':>9}{'1つ前':>12}")
    for h in (0x00030005, 0x00010005, 0x00000005, 0x00050001, 0x00050000):
        p = prev_entry(h)
        print(f"  0x{h:08x}{h >> 16:>9}{h & 0xFFFF:>9}   0x{p:08x}")
    check("HIWORD が 0 なら 0(それ以上さかのぼれない)", prev_entry(0x00000005) == 0)
    check("LOWORD が 0 なら 0", prev_entry(0x00050000) == 0)
    check("それ以外は HIWORD だけ 1 減る",
          prev_entry(0x00030005) == 0x00020005)

    print("\n--- 3. 1つ上がまた 拡張色設定 なら color2 ---")
    find = [(i.address, f"{i.mnemonic} {i.op_str}") for i, _ in
            disasm_range(img, FIND_TARGET, WNDPROC - FIND_TARGET, resolve=False)]
    for va, t in find:
        if any(k in t for k in ("call", "0x100a189c", "0x1009d7c0", "0x100a1b14", "push 3")):
            print(f"  0x{va:08x}: {t}")
    print(f"  [0x{NAME_PTR:08x}] -> {img.cstr(img.u32(NAME_PTR))!r}")
    print(f"  0x{COLOR:08x} = {img.cstr(COLOR)!r}   0x{COLOR2:08x} = {img.cstr(COLOR2)!r}")
    check("比較相手は自分自身の登録名 '拡張色設定'",
          img.cstr(img.u32(NAME_PTR)) == "拡張色設定")
    check("フィールド名は color / color2",
          img.cstr(COLOR) == "color" and img.cstr(COLOR2) == "color2")
    check("フィールドサイズは 3(= RGB の3バイト)",
          any(t == "push 3" for _, t in find))
    check("`拡張色設定` だったときだけ もう一度 1つ前へ",
          sum(1 for _, t in find if t == f"call 0x{PREV_ENTRY:08x}") == 2)
    print("  → [図形][拡張色設定][拡張色設定] の並びで、")
    print("    1つ目が color(開始色)、2つ目が color2(終了色)を埋める。")

    print("\n--- 4. 色ボタンが書くのはトラックバーの区間値 ---")
    wnd = [(i.address, f"{i.mnemonic} {i.op_str}") for i, _ in
           disasm_range(img, WNDPROC, 0x140, resolve=False)]
    for va, t in wnd:
        if any(k in t for k in ("0xf4]", "0xf8]", "0xfc]", "0x400", "0x202", "0x6c]", "0x1e14")):
            print(f"  0x{va:08x}: {t}")
    check("開始色ボタンは *(fp+0xF4)、終了色ボタンは *(fp+0xF8) を渡す",
          any("0xf4]" in t for _, t in wnd) and any("0xf8]" in t for _, t in wnd))
    check("色ダイアログのフラグは 0x202、RGB⇔HSV オンで +0x400 = 0x602",
          any(t == "and ecx, 0x400" for _, t in wnd)
          and any(t == "or ecx, 0x202" for _, t in wnd))
    print("  → common/README.md の「`拡張色設定` が使う `0x202`/`0x402`」は")
    print("    `0x202` / **`0x602`** が正しい(bit10 が RGB⇔HSV)。")
    print("  `table[0x6c]` は 3バイトの RGB を書き換えるので、区間値の int[3] の")
    print("  **下位バイトだけ**が更新されることになる ―― R/G/B が 0..255 に")
    print("  収まっている限り値としては正しい。")

    print("\n--- 5. 終了色ボタンの添字のずれ ---")
    idx = [(i.address, f"{i.mnemonic} {i.op_str}") for i, _ in
           disasm_range(img, 0x10016B93, 0x10016BD0 - 0x10016B93, resolve=False)
           if "[eax" in i.op_str]
    for va, t in idx:
        print(f"  0x{va:08x}: {t}")
    used = {t.split("[eax")[1].split("]")[0].strip(" +") or "0" for _, t in idx}
    print(f"  fp+0xFC から読んでいるオフセット: {sorted(used)}")
    check("読むのは +0 / +4 / +0xc ―― **+8(3本目 = B)を飛ばしている**",
          used == {"0", "4", "0xc"}, f"{sorted(used)}")
    print("  `fp+0xFC` はトラックバーごとの int 配列で、`画像ループ` は")
    print("  添字 2/3 を `速度X`/`速度Y` として使う(image_loop/README.md §4)。")
    print("  `拡張色設定` のトラックバーは3本しか無いので、添字 3 は**範囲外**。")
    print("  結果として `終了色` の有効判定は B の設定を見ておらず、")
    print("  代わりに存在しない4本目を読む。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
