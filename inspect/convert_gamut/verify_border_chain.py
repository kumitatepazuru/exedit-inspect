"""`特定色域変換` の `境界補正` ―― 3パス。`クロマキー` と同じ骨格に
**アルファ倍**が1つ足されている。

[`border_correction.md`](../common/border_correction.md) が「未解析」として
残していた3行目を埋めるためのスクリプト。6つの主張:

  1. **パイプラインは `クロマキー` と同型の3パス。**
     パス1 が距離マップ `min(d, 4096)` を書き、パス2 が**列分割**で垂直
     ボックス平均、パス3 が水平ボックス平均 → 元マップとの積 → 伸張 →
     適用。マップ2枚はどちらも対バッファ `*(fpip+0xB0)` の中に並ぶ。

  2. **伸張定数は同じ `A = 4096 - 4096/r`、`B = 4096 mod r`。**
     `境界補正` が `0..8` まで動くのは3エフェクト中ここだけなので、
     `r = 6,7,8` の行はこのエフェクトでしか観測できない。
     `t(4096) == 4096` は `r = 1..8` の全域で厳密に成り立つ。

  3. **足されているのはアルファ倍。** `クロマキー`/`カラーキー` が
     `a = (a * t) >> 12` で**アルファを書く**ところで、こちらは
     `t = (a * t) >> 12` として**混合率を作り直す**。形は同じ乗算だが
     意味が違う ―― `特定色域変換` はアルファを1ビットも書かない。

  4. **その結果、半透明の画素は色に関係なく変換される。**
     色域から完全に外れた画素でも `t = alpha` 止まりなので、
     `alpha = 2048` なら半分だけ変換後の色に寄る。`境界補正 = 0` の
     ワーカーはアルファを一切読まないので、**この副作用は
     `境界補正 >= 1` でだけ現れる**。

  5. **画像の縁は必ず余計に変換される。** 除数がカーネル幅固定でゼロ埋め
     なので、キャンバスの端 `r` 画素ではぼかし結果が小さくなり、
     `t` が下がって変換が強まる。`クロマキー` の「端のアルファが落ちる」と
     同じ原因で、向きだけが違う。

  6. **`2r+1 > 寸法` の overrun も同じ形で存在する。** `r` が 8 まで
     選べるぶん発火条件が広く、**幅か高さが 17 未満**で枠外へ書く。

Run via main.py:
    uv run main.py inspect/convert_gamut/verify_border_chain.py
"""

import random

from tools.cints import c_div, sar
from tools.disasm import disasm_range
from tools.pe_image import PEImage
from tools.xrefs import function_owners, nearest_owner

P1, P2, P3 = 0x10015760, 0x10015930, 0x10015AD0
P3_END = 0x10016012
STRETCH_IDIOM = bytes.fromhex("b800100000" "99" "f7")   # mov eax,0x1000; cdq; idiv
MAX_R = 8


def split_dimension(img: PEImage, lo: int, hi: int) -> str:
    """`h*(tid+1)/thread_num` の `h` にあたる寸法を命令から拾う。

    どのパスも「寸法 × スレッド番号 ÷ スレッド数」で担当範囲を出すので、
    最初の `idiv` に流れ込む `imul` の被乗数がそのまま答えになる。
    `+0xB4`/`+0xB8` をレジスタに載せる `mov` を覚えておき、`imul eax, R` か、
    その直前の `mov eax, R` のどちらかで引き当てる。
    """
    dims, eax_src, found = {}, None, None
    for insn, _ in disasm_range(img, lo, hi - lo, resolve=False):
        op = insn.op_str
        if insn.mnemonic == "mov" and "+ 0xb4]" in op or insn.mnemonic == "mov" and "+ 0xb8]" in op:
            dims[op.split(",")[0]] = "幅 (+0xB4)" if "0xb4" in op else "高さ (+0xB8)"
        elif insn.mnemonic == "mov" and op.startswith("eax, "):
            eax_src = dims.get(op[5:])
        elif insn.mnemonic == "lea" and op.startswith("eax,"):
            eax_src = None
        elif insn.mnemonic == "imul" and op.startswith("eax, "):
            found = dims.get(op[5:]) or eax_src
        elif insn.mnemonic == "idiv" and found:
            return found
    return "?"


def stretch_constants(r: int) -> tuple:
    """0x10015b43-0x10015b73。`クロマキー`/`カラーキー` と同じ2定数。"""
    q = c_div(4096, r)
    return 4096 - q, 4096 - q * r


def box_pass(src: list, r: int, stats: dict | None = None) -> list:
    """3フェーズのスライディングウィンドウ、書かれているとおりに。

    `box_blur.md` §4 と `color_key/verify_border_chain.py` の同名関数と同じ
    形。フェーズ2は無条件に `r+1` 回、フェーズ4は `r` 回回るので、
    `n < 2r+1` でも必ず `2r+1` 個書く ―― そこを潰さないために
    クランプを入れずに書いてある。
    """
    n, kw = len(src), 2 * r + 1
    stats = stats if stats is not None else {}
    stats.setdefault("over_read", 0)

    def at(i):
        if 0 <= i < n:
            return src[i]
        stats["over_read"] += 1
        return 0

    out, s, lead, trail = [], 0, 0, 0
    for _ in range(r):                       # フェーズ1: 助走、書かない
        s += at(lead)
        lead += 1
    for _ in range(kw - r):                  # フェーズ2: r+1 回
        s += at(lead)
        lead += 1
        out.append(c_div(s, kw))
    for _ in range(max(0, n - kw)):          # フェーズ3: 定常
        s += at(lead) - at(trail)
        lead, trail = lead + 1, trail + 1
        out.append(c_div(s, kw))
    for _ in range(r):                       # フェーズ4
        s -= at(trail)
        trail += 1
        out.append(c_div(s, kw))
    stats["over_write"] = max(0, len(out) - n)
    return out


def weight(blurred: int, orig_map: int, alpha: int, r: int) -> int:
    """パス3 の末尾(0x10015c17-0x10015c46)。返るのは**混合率**。"""
    a_const, b_const = stretch_constants(r)
    v = sar(blurred * orig_map, 12)
    if v == 0:
        return 0
    t = (v - a_const) * r + b_const
    if t <= 0:
        return 0
    return sar(alpha * t, 12)


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    owners = function_owners(img)

    print("--- 1. 3パスの骨格 ---")
    print("  パス1 0x%08x: 距離マップ min(d,4096) -> map B" % P1)
    print("  パス2 0x%08x: map B の垂直ボックス平均 -> map A(列分割)" % P2)
    print("  パス3 0x%08x: map A の水平ボックス平均 × map B -> 伸張 -> 変換" % P3)
    split = []
    for lo, hi, who in ((P1, P2, "パス1"), (P2, P3, "パス2"), (P3, P3_END, "パス3")):
        split.append((who, split_dimension(img, lo, hi)))
        print(f"    {who} がスレッド分割に使う寸法: {split[-1][1]}")
    check("パス2 だけが幅(列)で分割される",
          split[1][1].startswith("幅") and split[0][1].startswith("高さ")
          and split[2][1].startswith("高さ"), f"{split}")
    print("  → クロマキー(0x100136e0)/ カラーキー(0x10016430)と同じ、")
    print("    「垂直パスだけ列分割」の作法(thread_split.md)。")

    print("\n--- 2. 伸張定数と r = 6,7,8 ---")
    print(f"  {'r':>3}{'カーネル':>10}{'A':>8}{'B':>5}{'t(0)':>10}{'t(2048)':>10}"
          f"{'t(4096)':>10}{'生存下限 v':>12}")
    for r in range(1, MAX_R + 1):
        a_const, b_const = stretch_constants(r)
        t = lambda v: (v - a_const) * r + b_const
        floor_v = next((v for v in range(0, 4097) if t(v) > 0), None)
        print(f"  {r:>3}{2 * r + 1:>10}{a_const:>8}{b_const:>5}"
              f"{t(0):>10}{t(2048):>10}{t(4096):>10}{floor_v:>12}")
        checks.append(t(4096) == 4096)
    check("t(4096) = 4096 が r = 1..8 の全域で厳密に成り立つ", all(checks[-MAX_R:]))
    check("r = 1 は恒等の伸張(A = B = 0、傾き1)", stretch_constants(1) == (0, 0))
    print("  border_correction.md §2 の表は r = 8 の行を「未検証」としていたが、")
    print("  A = 3584 / B = 0 / 生存下限 3585 で予想どおり。")

    print("\n  伸張イディオムの全出現(image 全体をバイト走査):")
    pos, sites = 0, []
    while True:
        i = img.data.find(STRETCH_IDIOM, pos)
        if i < 0:
            break
        sites.append(i + img.image_base)
        pos = i + 1
    for s in sites:
        print(f"    0x{s:08x}  {nearest_owner(owners, s)}")
    check("3箇所だけ(クロマキー / 特定色域変換 / カラーキー)", len(sites) == 3,
          f"{len(sites)} 箇所")

    print("\n--- 3. 足されているのはアルファ倍 ---")
    alpha_reads = [i.address for i, _ in disasm_range(img, P3, P3_END - P3, resolve=False)
                   if i.mnemonic == "movsx" and "[ecx + 6]" in i.op_str]
    print(f"  パス3 で `movsx .., word ptr [ecx+6]`(= 画素のアルファ)を読む命令: "
          f"{[hex(v) for v in alpha_reads]}")
    check("3フェーズそれぞれに1つずつ、計3箇所", len(alpha_reads) == 3)
    writes = [f"{i.mnemonic} {i.op_str}" for i, _ in
              disasm_range(img, P1, P3_END - P1, resolve=False)
              if i.mnemonic == "mov" and i.op_str.startswith("word ptr [ecx + 6]")]
    check("アルファへの書き込みは0箇所 ―― 読むだけ", not writes, f"{writes}")
    print("  クロマキー / カラーキー: `a = (a * t) >> 12`(アルファを書く)")
    print("  特定色域変換          : `t = (a * t) >> 12`(混合率を作り直す)")
    print("  乗算そのものは同じ形なので、`カラーキー` からの流用でアルファへの")
    print("  代入だけが混合率への代入に変わった、と読める(裏付けは無い)。")

    print("\n--- 4. 半透明の画素は色に関係なく変換される ---")
    print(f"  色域から完全に外れた画素(map = 4096、ぼかし後も 4096)、r = 2:")
    print(f"  {'alpha':>8}{'t':>8}{'変換される割合':>18}")
    for alpha in (4096, 3072, 2048, 1024, 0):
        t = weight(4096, 4096, alpha, 2)
        frac = 0.0 if t >= 4096 else (4096 - t) / 4096
        print(f"  {alpha:>8}{t:>8}{frac:>17.1%}")
    check("不透明(4096)なら t = 4096 = 完全に素通し",
          weight(4096, 4096, 4096, 2) == 4096)
    check("alpha = 2048 なら t = 2048 = 半分だけ変換後の色へ寄る",
          weight(4096, 4096, 2048, 2) == 2048)
    plain_alpha = [i.address for i, _ in
                   disasm_range(img, 0x10015540, 0x1001575B - 0x10015540, resolve=False)
                   if "[edi + 6]" in i.op_str or "[ecx + 6]" in i.op_str]
    check("境界補正 = 0 のワーカーはアルファを1度も触らない", not plain_alpha,
          f"{[hex(v) for v in plain_alpha]}")

    print("\n--- 5. 画像の縁は必ず余計に変換される ---")
    n = 24
    outside = [4096] * n            # 全部「色域の外」= 触らないはずの列
    for r in (1, 2, 5, 8):
        blur = box_pass(outside, r)
        ts = [weight(blur[i], outside[i], 4096, r) for i in range(n)]
        conv = [f"{(4096 - min(t, 4096)) * 100 // 4096:>3}%" for t in ts[:6]]
        print(f"  r={r}: 端から6画素の変換率 {' '.join(conv)}   中央 "
              f"{(4096 - min(ts[n // 2], 4096)) * 100 // 4096}%")
        checks.append(ts[n // 2] >= 4096)
    check("中央は r によらず完全に素通し", all(checks[-4:]))
    check("端の画素は必ず変換されてしまう(r >= 1)",
          all(weight(box_pass(outside, r)[0], 4096, 4096, r) < 4096 for r in (1, 2, 5, 8)))
    print("  → キー色が1画素も無い画像でも、上下左右 r 画素の帯が")
    print("    変換後の色に寄る。クロマキー の「端のアルファが落ちる」")
    print("    (border_correction.md §3)と同じ原因・逆向きの症状。")

    print("\n--- 6. 2r+1 より短い辺で枠外へ書く ---")
    print(f"  {'r':>3}{'2r+1':>6}{'n':>5}{'枠外書き':>10}{'枠外読み':>10}")
    for r in (1, 5, 8):
        for n_ in (2 * r + 1, 2 * r, 8):
            st = {}
            box_pass([100] * n_, r, st)
            print(f"  {r:>3}{2 * r + 1:>6}{n_:>5}{st['over_write']:>10}{st['over_read']:>10}")
    st = {}
    box_pass([100] * 16, MAX_R, st)
    check("r = 8 では 幅か高さが 17 未満で溢れる", st["over_write"] > 0)
    st = {}
    box_pass([100] * 17, MAX_R, st)
    check("17 以上なら溢れない", st["over_write"] == 0)
    print("  クロマキー / カラーキー は r <= 5 なので発火条件は「11 未満」。")
    print("  こちらは r = 8 まで選べるぶん **17 未満**まで広がる。")

    print("\n--- 7. ボックス平均は素直な平均と一致する(n >= 2r+1) ---")
    random.seed(7)
    ok = True
    for r in (1, 2, 5, 8):
        src = [random.randrange(0, 4097) for _ in range(3 * (2 * r + 1))]
        got = box_pass(src, r)[:len(src)]
        want = [c_div(sum(src[max(0, i - r):i + r + 1]), 2 * r + 1) for i in range(len(src))]
        ok &= got == want
    check("除数は常にカーネル幅、端はゼロ埋め", ok)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
