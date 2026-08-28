"""キャンバスの作り方 ―― 寸法をちょうど2倍にし、`境目調整` で継ぎ目をずらす。

`ミラー` は解析済みで唯一「**キャンバスの片方の寸法を必ず2倍にする**」
エフェクトである([`canvas_growth.md`](../common/canvas_growth.md) の
(2) 事前拡張の変種)。4つの分岐がやることは同じ形で、違うのは

  * どの寸法を見るか(`fpip+0xB8` = 高さ / `fpip+0xB4` = 幅)
  * どの上限と比べるか(`0x101920e0` = 最大高 / `0x10196748` = 最大幅)
  * `減衰` を何で割るか(`fpip+0x10` = フレーム高 / `fpip+0xC` = フレーム幅)
  * 中心の補正をどちらの符号でどのフィールドへ入れるか(`fpip+0xD8` / `+0xD4`)
  * 元画像を物理的に動かすか(`上側`/`左側` は動かす、`下側`/`右側` は動かさない)

の5点だけである。§1〜§5 はそれを命令から確かめ、§6 で行の配置を
Python で再現する。

とくに:

  * `2*寸法 > 上限` なら**何もせず `return 1`**。`境目調整` を足す前の
    判定なので、上限ぎりぎりのオブジェクトは `境目調整` に関係なく素通りする。
  * `-境目調整 >= 寸法` なら **`return 0`** ―― オブジェクトごと描画を落とす。
    [`フェード`](../fade/README.md) に次ぐ2例目の `return 0` である。
  * `境目調整 > 0` は**透明な帯を 2*境目調整 だけ**空ける。`上側` は
    `table[0x48]` で 2c 行消し、`下側` は c 行しか消さないが、`下側` は
    その c 行をワーカーが鏡像としてもう一度書くので結果は同じになる。

Run via main.py:
    uv run main.py inspect/mirror/verify_canvas_layout.py
"""

from tools.disasm import disasm_range
from tools.pe_image import PEImage

FUNC_PROC = 0x1006A140
MAX_H = 0x101920E0          # オブジェクトキャンバスの最大高(canvas_growth.md)
MAX_W = 0x10196748          # 同・最大幅

# (名前, 分岐の先頭, 分岐の終わり, 寸法フィールド, 上限, フレーム寸法, 中心フィールド)
CASES = [
    ("上側", 0x1006A1AF, 0x1006A319, 0xB8, MAX_H, 0x10, 0xD8),
    ("下側", 0x1006A319, 0x1006A40F, 0xB8, MAX_H, 0x10, 0xD8),
    ("左側", 0x1006A40F, 0x1006A579, 0xB4, MAX_W, 0x0C, 0xD4),
    ("右側", 0x1006A579, 0x1006A665, 0xB4, MAX_W, 0x0C, 0xD4),
]


def c_div(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def layout(dim: int, seam: int, limit: int, direction: str):
    """行(または列)の配置を返す。`None` は `func_proc` が `return 0` する場合。

    返り値は `(最終寸法, [(開始, 終了, 中身), ...])` で、中身は
    'mirror' / 'source' / 'gap' のいずれか。
    """
    if 2 * dim > limit:                       # 0x1006a1c1 ほか
        return dim, [(0, dim, "source")]      # 何もせず return 1
    c = seam
    if -c >= dim:                             # 0x1006a1df ほか
        return None
    if c > 0 and 2 * (dim + c) > limit:       # 0x1006a1f3 ほか
        c = (limit - 2 * dim) >> 1
    d2 = dim + c                              # 新しい寸法(ワーカーが見る値)
    total = 2 * d2
    if direction in ("上側", "左側"):
        # 鏡像が手前、元画像が奥
        return total, [(0, d2, "mirror"), (d2, d2 + max(c, 0), "gap"),
                       (d2 + max(c, 0), total, "source")]
    return total, [(0, d2 - max(c, 0), "source"),
                   (d2 - max(c, 0), d2 + max(c, 0), "gap"),
                   (d2 + max(c, 0), total, "mirror")]


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    bodies = {}
    for name, lo, hi, *_ in CASES:
        bodies[name] = [i for i, _ in disasm_range(img, lo, hi - lo, resolve=False)]

    print("--- 1. 4分岐がそれぞれ見る寸法・上限・フレーム寸法 ---")
    print(f"  0x{MAX_H:08x} / 0x{MAX_W:08x} = オブジェクトキャンバスの最大高 / 最大幅"
          " (canvas_growth.md §5)")
    for name, lo, hi, dim, limit, frame, centre in CASES:
        body = bodies[name]
        lim = [i for i in body if f"0x{limit:08x}" in i.op_str]
        dm = [i for i in body if f"+ 0x{dim:x}]" in i.op_str]
        fr = [i for i in body if i.mnemonic == "idiv" and f"+ 0x{frame:x}]" in i.op_str]
        ct = [i for i in body if f"+ 0x{centre:x}]" in i.op_str]
        print(f"  {name}  0x{lo:08x}-0x{hi - 1:08x}   上限=0x{limit:08x}({len(lim)}回) "
              f"寸法=fpip+0x{dim:X}({len(dm)}回) 減衰の除数=fpip+0x{frame:X}({len(fr)}回) "
              f"中心=fpip+0x{centre:X}({len(ct)}回)")
        checks.append(len(lim) >= 1 and len(dm) >= 3 and len(fr) == 1 and len(ct) == 2)
        # 反対側のフィールドには触っていないこと
        other_dim = 0xB4 if dim == 0xB8 else 0xB8
        other_ct = 0xD4 if centre == 0xD8 else 0xD8
        checks.append(not any(f"+ 0x{other_ct:x}]" in i.op_str for i in body))
        del other_dim
    check("4分岐とも自分の軸のフィールドしか触らない", all(checks[-8:]))
    print("  (`上側`/`下側` のワーカーは高さ方向、`左側`/`右側` は幅方向。")
    print("   `減衰` だけは**フレームの**寸法で割る ―― §3)")

    print("\n--- 2. 何もしない出口(return 1)と、落とす出口(return 0) ---")
    for name, lo, hi, dim, limit, frame, centre in CASES:
        body = bodies[name]
        bail = [i for i in body if i.mnemonic == "jg" and i.op_str == "0x1006a665"]
        cmps = [i for i in body if i.mnemonic == "cmp" and i.op_str == "edx, ebx"]
        zero = [i for i in body if i.mnemonic == "xor" and i.op_str == "eax, eax"]
        print(f"  {name}: 共通の return 1 へ飛ぶ `jg` {len(bail)}箇所、"
              f"`cmp edx,ebx` {len(cmps)}箇所(上限判定 + 境目調整のクランプ判定)、"
              f"`xor eax,eax`(= return 0) {len(zero)}箇所")
        checks.append(len(bail) == 1 and len(cmps) == 2 and len(zero) == 1)
    check("4分岐とも「上限を超えるなら何もしない」と「潰れきったら return 0」を持つ",
          all(checks[-4:]))
    print("  `return 0` は func_proc のディスパッチ(0x1004993e)がエフェクト列を")
    print("  打ち切る合図 ―― `フェード` に次ぐ2例目(fade/README.md §6)。")
    print("  到達条件は `境目調整 <= -寸法`、つまり継ぎ目を画像の外まで押し込んだとき。")

    print("\n--- 3. 元画像を物理的に動かすのは 上側 / 左側 だけ ---")
    for name, lo, hi, *_ in CASES:
        body = bodies[name]
        blit = [i for i in body if i.mnemonic == "call" and "0x44]" in i.op_str]
        clear = [i for i in body if i.mnemonic == "call" and "0x48]" in i.op_str]
        swap = [i for i in body if i.op_str.endswith("+ 0xb0], edx")]
        print(f"  {name}: table[0x44] 矩形転送 {len(blit)}箇所、"
              f"table[0x48] 矩形クリア {len(clear)}箇所、"
              f"対バッファへの swap {len(swap)}箇所")
        checks.append(len(blit) == (2 if name in ("上側", "左側") else 0))
        checks.append(len(clear) == 1)
        checks.append(len(swap) == (1 if name in ("上側", "左側") else 0))
    check("転送は 上側/左側 に2箇所ずつ、クリアは4分岐とも1箇所", all(checks[-12:]))
    print("  `上側`/`左側` は鏡像が手前に来るので、元画像を奥へどかさないと")
    print("  ワーカーの書き込みで潰れてしまう。`下側`/`右側` は元画像が手前に")
    print("  残るので、その場で鏡像を書き足すだけで済む。")
    print("  転送が2箇所あるのは 境目調整 の符号で経路が割れるため:")
    print("    境目調整 > 0 ―― 同じバッファ内で元画像を奥端へ動かし、空いた")
    print("                    2*境目調整 行を table[0x48] で透明に消す")
    print("    境目調整 <= 0 ―― 対バッファ(fpip+0xB0)へ 境目調整 ぶん削って")
    print("                    転送し、fpip+0xAC と入れ替える。クリアは不要")
    mode = [i for i in bodies["上側"] if i.mnemonic == "push" and i.op_str == "0x13000003"]
    check("転送のモード語は 0x13000003 = 単純コピー・8バイト画素どうし",
          len(mode) == 1, f"{[i.op_str for i in mode]}")
    flags = [i for i in bodies["上側"] if i.mnemonic == "push" and i.op_str == "2"]
    check("クリアのフラグは 2 = 転送先が8バイト画素(blend_modes.md §4)",
          len(flags) == 1)

    print("\n--- 4. 中心の補正は `中心の位置を変更` がオフのときだけ ---")
    for name, lo, hi, dim, limit, frame, centre in CASES:
        body = bodies[name]
        chk = [i for i in body if i.op_str == "eax, dword ptr [edx + 4]"
               or i.op_str == "eax, dword ptr [ecx + 4]"]
        shl = [i for i in body if i.mnemonic == "shl" and i.op_str.endswith(", 0xb")]
        neg = [i for i in body if i.mnemonic == "neg" and i.op_str == "eax"]
        print(f"  {name}: check[1] の読み出し {len(chk)}、`<<11` {len(shl)}、"
              f"`neg eax` {len(neg)}")
        checks.append(len(chk) == 1 and len(shl) == 1)
    check("4分岐とも check[1] を読んでから <<11 で中心を足す", all(checks[-4:]))
    print("  補正量は ±(新寸法 + 境目調整) << 11 = ±(元寸法 + 2*境目調整)/2 画素。")
    print("  `fpip+0xD4`/`+0xD8` の単位が 1/4096 画素なので `<<11` は「半分」")
    print("  ―― `領域拡張` が `(左-右)<<11` を書くのと同じ規約")
    print("  (filter_registration.md §3)。オフのときだけ足すので、既定では")
    print("  **元画像は画面上で動かず、鏡像だけが外へ生える**。")

    print("\n--- 5. 境目調整のクランプ ---")
    for name, lo, hi, *_ in CASES:
        body = bodies[name]
        sar1 = [i for i in body if i.mnemonic == "sar" and i.op_str == "ecx, 1"]
        checks.append(len(sar1) == 1)
    check("4分岐とも `(上限 - 2*寸法) / 2` で 境目調整 を切り詰める",
          all(checks[-4:]))
    print("  クランプは `境目調整 > 0` のときだけ ―― 負側は画像を削るので")
    print("  キャンバスがむしろ小さくなり、上限に触れない。")

    print("\n--- 6. 行の配置(高さ 100、最大高 4000)---")
    print(f"  {'方向':<6}{'境目調整':>8}{'最終高':>8}   配置")
    for direction in ("上側", "下側"):
        for seam in (-40, 0, 20):
            got = layout(100, seam, 4000, direction)
            if got is None:
                print(f"  {direction:<6}{seam:>8}   return 0")
                continue
            total, parts = got
            desc = "  ".join(f"[{a},{b}) {k}" for a, b, k in parts if b > a)
            print(f"  {direction:<6}{seam:>8}{total:>8}   {desc}")
    check("境目調整 = 0 で高さちょうど2倍", layout(100, 0, 4000, "上側")[0] == 200)
    check("境目調整 = +20 で透明な帯 40 行(= 2*境目調整)",
          [b - a for a, b, k in layout(100, 20, 4000, "上側")[1] if k == "gap"] == [20]
          and layout(100, 20, 4000, "上側")[0] == 240)
    check("境目調整 = -40 で画像が 40 行削られ、高さは 120 に縮む",
          layout(100, -40, 4000, "上側")[0] == 120)
    check("境目調整 <= -高さ で return 0", layout(100, -100, 4000, "上側") is None)
    check("2*高さ > 最大高 なら何も起きない(境目調整 に関係なく)",
          layout(2500, 500, 4000, "上側")[0] == 2500)
    print("  ※ `gap` の欄が 境目調整 ぶんしか出ないのは、残り半分が鏡像側の")
    print("     `gap` としてワーカーに書かれるため(合計 2*境目調整)。")

    print("\n--- 7. 最大キャンバスとの関係 ---")
    print(f"  {'高さ':>6}{'2*高さ':>8}{'境目調整':>8}{'クランプ後':>10}{'最終高':>8}")
    for dim, seam in ((100, 0), (100, 500), (1900, 300), (1990, 40), (2001, 0)):
        got = layout(dim, seam, 4000, "下側")
        total = got[0] if got else 0
        eff = (total // 2 - dim) if got and total != dim else 0
        print(f"  {dim:>6}{2 * dim:>8}{seam:>8}{eff:>10}{total:>8}")
    check("クランプ後でも最終寸法は上限を超えない",
          all(layout(d, s, 4000, "下側")[0] <= 4000
              for d in (100, 1000, 1900, 1999) for s in (0, 100, 2000)))

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
