"""`画像ファイル合成` の置き方 ―― 拡縮・敷き詰め・5つの合成モード。

6つの主張:

  1. **`拡大率 = 100.0`(生値 1000)はまったく別の経路。** そのときだけ
     画像を `*(fpip+0xB0)` へ**直接読み込み**、それ以外は共有スクラッチ
     `[0x101a5328]` へ読んでから `table[0x58]`(画像の縮小)で拡縮する。
     等倍のときリサンプリングを通らないので、劣化がまったく無い。

  2. **拡縮後の寸法は Q12 で持つ。**
     `dw = ftol(w·4096 · 拡大率 · 0.001)` を最大キャンバスと比べ、
     はみ出すなら**アスペクト比を保ったまま**縮める。下限は `0x1000`
     (= 1画素)で、`0` にはならない。

  3. **合成先の矩形はグローバル4個。** `left = X`、`top = Y`、
     `right = X + dw`、`bottom = Y + dh`。**オブジェクトの左上が原点**で、
     中心ではない。

  4. **`ループ画像` は「1枚を敷き詰めてから全面を矩形にする」。**
     対バッファをクリアしてから、負の座標を `x % dw` で畳んだ位置から
     `table[0x44]` の**単純コピー**(モード語 `0x13000003`)で
     隙間なく並べ、最後に矩形をキャンバス全面に置き換える。

  5. **`前方から合成` / `後方から合成` は `table[0x44]` 1回で終わる。**
     モード語はそれぞれ `0x00000003` と `0x12000003` ―― 下位バイトの
     `3` は「転送元も転送先も8バイト画素」の意味
     ([`blend_modes.md` §2](../common/blend_modes.md))。

  6. **残り3モードのワーカーは、矩形の外でアルファを 0 にする。**
     `色情報を上書き` は Y/Cb/Cr だけを、`輝度をアルファ値として上書き` は
     `dst.a = src.y` を、`輝度をアルファ値として乗算` は
     `dst.a = (src.y · dst.a) >> 12` を書く。どれも**矩形の外側は
     アルファ 0** ―― つまりこの3つはオブジェクトを画像の矩形で切り抜く。

Run via main.py:
    uv run main.py inspect/composite_image/verify_composite.py
"""

import math

from tools.cints import c_div, sar
from tools.disasm import disasm_range
from tools.pe_image import PEImage

FUNC_PROC = 0x1000D5E0
W_COLOR = 0x1000DC90
W_ALPHA_SET = 0x1000DDD0
W_ALPHA_MUL = 0x1000DF00
END = 0x1000E03C

G_RIGHT, G_BOTTOM, G_LEFT, G_TOP = 0x1011EC24, 0x1011EC28, 0x1011EC2C, 0x1011EC30
SCRATCH = 0x101A5328
MAX_W, MAX_H = 0x10196748, 0x101920E0
K0_001 = 0x1009A3A8
K4096 = 0x1009A3A0


def scaled(w, h, zoom, max_w, max_h):
    """0x1000d872-0x1000d937。Q12 の寸法とアスペクト維持のクランプ。"""
    dw = math.trunc((w << 12) * zoom * 0.001)
    dh = math.trunc((h << 12) * zoom * 0.001)
    if dw > (max_w << 12):
        dh = math.trunc(max_w * dh * 4096.0 / dw)
        dw = max_w << 12
    if dh > (max_h << 12):
        dw = math.trunc(max_h * dw * 4096.0 / dh)
        dh = max_h << 12
    dw = max(dw, 0x1000)
    dh = max(dh, 0x1000)
    return sar(dw + (0xFFF if dw < 0 else 0), 12), sar(dh + (0xFFF if dh < 0 else 0), 12)


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    proc = [(i.address, f"{i.mnemonic} {i.op_str}") for i, _ in
            disasm_range(img, FUNC_PROC, 0x6AC, resolve=False)]

    print("--- 1. 拡大率 = 100.0 は別経路 ---")
    seq = [(va, t) for va, t in proc if 0x1000D7F6 <= va <= 0x1000D860]
    for va, t in seq[:16]:
        print(f"  0x{va:08x}: {t}")
    check("`track[2] == 1000` を直接比べる枝がある",
          any("0x3e8" in t for _, t in seq))
    check("等倍なら *(fpip+0xB0) へ直接読む",
          any("+ 0xb0]" in t for va, t in seq if va < 0x1000D83E))
    check("等倍でなければ共有スクラッチ [0x101a5328] へ読む",
          any(f"0x{SCRATCH:08x}" in t for _, t in seq))
    print("  → `拡大率 = 100.0` はリサンプリングを1度も通らない。")

    print("\n--- 2. 拡縮後の寸法は Q12、アスペクト比を保ってクランプ ---")
    print(f"  0x{K0_001:08x} = {img.f64(K0_001)!r}(拡大率の /1000)")
    print(f"  0x{K4096:08x} = {img.f64(K4096)!r}")
    check("定数は 0.001 と 4096.0",
          img.f64(K0_001) == 0.001 and img.f64(K4096) == 4096.0)
    print(f"  {'元画像':>12}{'拡大率':>8}{'拡縮後':>14}   (最大 4096x4096 として)")
    for w, h, z in ((320, 240, 1000), (320, 240, 2000), (320, 240, 50),
                    (320, 240, 8000), (4000, 100, 8000), (10, 10, 0)):
        print(f"  {f'{w}x{h}':>12}{z / 10:>7.1f}%{str(scaled(w, h, z, 4096, 4096)):>14}")
    check("拡大率 0 でも 1x1 になる(0 にはならない)",
          scaled(10, 10, 0, 4096, 4096) == (1, 1))
    check("最大キャンバスを超えるとアスペクト比を保って縮む",
          scaled(4000, 100, 8000, 4096, 4096)[0] == 4096)
    clamp = [t for _, t in proc if t == "mov edi, 0x1000" or t == "mov eax, 0x1000"]
    check("下限 0x1000(= 1画素)のクランプが2本", len(clamp) == 2, f"{clamp}")

    print("\n--- 3. 合成先の矩形 ---")
    rect = [(va, t) for va, t in proc if 0x1000DA08 <= va <= 0x1000DA39]
    for va, t in rect:
        print(f"  0x{va:08x}: {t}")
    check("left = track[0]、top = track[1]",
          any(f"0x{G_LEFT:08x}" in t for _, t in rect)
          and any(f"0x{G_TOP:08x}" in t for _, t in rect))
    check("right = left + 拡縮後の幅、bottom = top + 高さ",
          any(f"0x{G_RIGHT:08x}" in t for _, t in rect)
          and any(f"0x{G_BOTTOM:08x}" in t for _, t in rect))
    print("  → `X`/`Y` は**左上の座標**。中心ではないので、")
    print("    `拡大率` を変えると右下方向へ伸びる。")

    print("\n--- 4. ループ画像 ---")
    loop = [(va, t) for va, t in proc if 0x1000DA39 <= va <= 0x1000DBB8]
    key = [t for _, t in loop if "0x13000003" in t or t.startswith("idiv")
           or "+ 0x44]" in t or f"0x{G_RIGHT:08x}" in t]
    for t in key[:12]:
        print(f"    {t}")
    check("`check[0]`(ループ画像)で分岐", any("[edx], 0" in t for _, t in loop[:3]))
    check("単純コピー(モード語 0x13000003)で敷き詰める",
          sum(1 for _, t in loop if "0x13000003" in t) == 2)
    check("負の座標を剰余で畳む idiv が4本",
          sum(1 for _, t in loop if t.startswith("idiv")) == 4)
    check("最後に矩形をキャンバス全面へ置き換える",
          any(va > 0x1000DB95 and f"0x{G_LEFT:08x}" in t for va, t in loop))
    print("  → 1枚を対バッファ全面に敷き詰めてから、矩形を全面にする。")
    print("    そのあとの合成モードは「画像1枚」の場合とまったく同じ経路を通る。")

    print("\n--- 5. 前2モードは table[0x44] 1回 ---")
    for va in (0x1000DBD2, 0x1000DBD6):
        t = [f"{i.mnemonic} {i.op_str}" for i, _ in
             disasm_range(img, va, 6, resolve=False)][0]
        print(f"  0x{va:08x}: {t}")
    check("前方から合成 = mode 3(= 通常合成 + 8バイト画素)",
          [f"{i.mnemonic} {i.op_str}" for i, _ in
           disasm_range(img, 0x1000DBD2, 2, resolve=False)][0] == "push 3")
    check("後方から合成 = mode 0x12000003(= dst over src + 8バイト画素)",
          [f"{i.mnemonic} {i.op_str}" for i, _ in
           disasm_range(img, 0x1000DBD6, 5, resolve=False)][0] == "push 0x12000003")
    print("  下位バイト 3 = bit0|bit1 = 転送元も転送先も8バイト画素。")
    print("  上位バイトがブレンド関数テーブル 0x1009fbb0 の添字。")

    print("\n--- 6. 3つのワーカー ---")
    for lo, hi, nm in ((W_COLOR, W_ALPHA_SET, "色情報を上書き"),
                       (W_ALPHA_SET, W_ALPHA_MUL, "輝度をアルファ値として上書き"),
                       (W_ALPHA_MUL, END, "輝度をアルファ値として乗算")):
        body = [f"{i.mnemonic} {i.op_str}" for i, _ in
                disasm_range(img, lo, hi - lo, resolve=False)]
        stores = [t for t in body if t.startswith("mov word ptr [ecx")]
        muls = [t for t in body if t.startswith("imul") and "ebp" in t]
        zero = [t for t in body if t == "mov word ptr [esi], di"]
        print(f"  0x{lo:08x} {nm:<28} 書き込み {sorted(set(stores))}")
        checks.append(bool(zero))
    check("3本とも矩形の外でアルファに 0 を書く帯を持つ", all(checks[-3:]))
    body = [f"{i.mnemonic} {i.op_str}" for i, _ in
            disasm_range(img, W_COLOR, W_ALPHA_SET - W_COLOR, resolve=False)]
    check("色情報を上書き が矩形の中で書くのは +0 / +2 / +4 の3成分だけ",
          {"mov word ptr [ecx], bp", "mov word ptr [ecx + 2], bp",
           "mov word ptr [ecx + 4], bp"} <= set(body)
          and "mov word ptr [ecx + 6], bp" not in body)
    print("  (`mov word ptr [ecx], di` は行を丸ごと外した場合の枝で、")
    print("   直前に `add ecx, 6` してあるので書き先はやはりアルファ)")
    mul = [f"{i.mnemonic} {i.op_str}" for i, _ in
           disasm_range(img, 0x1000DFC1, 0x12, resolve=False)]
    print(f"  乗算モードの本体: {mul}")
    check("乗算は `dst.a = (src.y · dst.a) >> 12`",
          mul[:4] == ["movsx edi, word ptr [esi]", "movsx ebp, word ptr [ecx + 6]",
                      "imul edi, ebp", "sar edi, 0xc"])

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
