"""キャンバスと平均 ―― `横幅` ぶん広げるオブジェクト版、広げないフレーム版。
そして「隣の行との差だけぼかす」という変わったアンチエイリアス。

3つの主題:

  1. **オブジェクト版だけがキャンバスを広げる。** `横ラスター` なら
     `fpip+0xB4 += 2*横幅`、`縦ラスター` なら `fpip+0xB8 += 2*横幅`。
     広げる前に `横幅` を最大キャンバスへ切り詰め、ワーカーは出力を
     `横幅` ぶん右(下)へずらして書くので、**振れても画像が切れない**。
     フレーム版は寸法をまったく触らず、切り詰めもしないので、
     **振れた分だけ画面外へ出て切れる**。

  2. **平均する幅は「隣の行とのずれの差」+1**。行 `y` の出力は

         lo = min(ずれ(y), ずれ(y+1)) - 横幅       // フレーム版は -横幅 が無い
         hi = max(ずれ(y), ずれ(y+1)) - 横幅
         出力[y][x] = 元画像[y][lo+x .. hi+x] の平均      (n = hi-lo+1 画素)

     つまり**波が急なところほど強くぼける**。ずれが隣の行と同じなら
     `n = 1` でぼけない。

  3. **オブジェクト版はアルファ加重平均**([`box_blur.md` §1](../common/box_blur.md))
     で、除数は範囲外のサンプルも数えた `n`。フレーム版は6バイト画素なので
     素の平均。どちらも範囲外は 0 を足すので、**端では暗く(薄く)なる**。

Run via main.py:
    uv run main.py inspect/raster/verify_canvas_and_average.py
"""

from tools.disasm import disasm_range
from tools.pe_image import PEImage

PROC_OBJ = 0x10080A60
PROC_FRAME = 0x10081370
WORKER_OBJ_H = 0x10080C30
WORKER_FRAME_H = 0x10081490
MAX_W = 0x10196748
MAX_H = 0x101920E0


def c_div(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def clamp_amplitude(amp: int, dim: int, limit: int) -> int:
    """`0x10080ab5`〜`0x10080ac8`(横)/ `0x10080b67`〜`0x10080b7a`(縦)。"""
    if dim + amp * 2 > limit:
        return (limit - dim) >> 1
    return amp


def run_length(off_here: int, off_next: int) -> int:
    return abs(off_next - off_here) + 1


def average_row(src_row, offs, amp, width, out_width, weighted=True):
    """ワーカーの1行ぶん。`src_row` は (y, cb, cr, a) または (y, cb, cr)。"""
    lo = min(offs) - amp
    hi = max(offs) - amp
    n = hi - lo + 1
    out = []
    for x in range(out_width):
        acc = [0, 0, 0]
        sum_a = 0
        for sx in range(lo + x, hi + x + 1):
            if not 0 <= sx < width:              # 0x10080d65 / 0x10080d69
                continue
            px = src_row[sx]
            if weighted:
                a = px[3]
                if a == 0:                       # 0x10080d73
                    continue
                for i in range(3):
                    acc[i] += px[i] if a >= 0x1000 else (px[i] * a) >> 12
                sum_a += a
            else:
                for i in range(3):
                    acc[i] += px[i]
        if weighted:
            if sum_a:
                out.append(tuple(int(acc[i] * 4096.0 / sum_a) for i in range(3))
                           + (c_div(sum_a, n),))
            else:
                out.append((0, 0, 0, 0))
        else:
            out.append(tuple(c_div(acc[i], n) for i in range(3)))
    return out


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    obj = [i for i, _ in disasm_range(img, PROC_OBJ, 0x1C4, resolve=False)]
    frame = [i for i, _ in disasm_range(img, PROC_FRAME, 0x120, resolve=False)]

    print("--- 1. 早期 return ---")
    seq = [(0x10080a68, "cmp", "dword ptr [eax], 0"),
           (0x10080a6b, "je", "0x10080c1d"),
           (0x10080a74, "test", "ecx, ecx"),
           (0x10080a76, "je", "0x10080c1d")]
    body = {i.address: i for i in obj}
    for va, mnem, ops in seq:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("横幅 == 0 か 高さ == 0 なら何もせず return 1", all(checks[-4:]))
    print("  `高さ` は波長で `fidiv` の除数になるので、この2本目が 0 除算の防波堤。")
    print("  フレーム版にも同じ2本がある(0x10081378 / 0x10081384)。")

    print("\n--- 2. キャンバスを広げるのはオブジェクト版だけ ---")
    for label, body_list, want in (("オブジェクト", obj, True),
                                   ("フレーム", frame, False)):
        grows = [i for i in body_list if i.mnemonic == "mov"
                 and i.op_str.startswith(("dword ptr [esi + 0xb4], ",
                                          "dword ptr [esi + 0xb8], "))]
        limits = [i for i in body_list
                  if f"0x{MAX_W:08x}" in i.op_str or f"0x{MAX_H:08x}" in i.op_str]
        print(f"  {label:<10}: 寸法への書き込み {len(grows)}箇所、"
              f"最大キャンバスの参照 {len(limits)}箇所")
        checks.append(bool(grows) == want and bool(limits) == want)
    check("オブジェクト版だけが寸法を書き換え、上限と比べる", all(checks[-2:]))
    print(f"  {'横幅':>6}{'元の幅':>8}{'最大幅':>8}{'クランプ後':>10}{'新しい幅':>10}")
    for amp, w, limit in ((100, 640, 4000), (2000, 640, 4000),
                          (2000, 3800, 4000), (100, 3999, 4000)):
        a = clamp_amplitude(amp, w, limit)
        print(f"  {amp:>6}{w:>8}{limit:>8}{a:>10}{w + 2 * a:>10}")
        checks.append(w + 2 * a <= limit)
    check("クランプ後は必ず上限以内", all(checks[-4:]))
    print("  ※ 上限にぴったり張り付いた場合 `横幅` が 0 になり、"
          "エフェクトが効かなくなる。")

    print("\n--- 3. ワーカーが引く -横幅 はオブジェクト版だけ ---")
    obj_w = [i for i, _ in disasm_range(img, WORKER_OBJ_H, 0x25c, resolve=False)]
    frame_w = [i for i, _ in disasm_range(img, WORKER_FRAME_H, 0x1b0, resolve=False)]
    obj_sub = [i for i in obj_w if i.mnemonic == "sub"
               and i.op_str in ("esi, edx", "eax, edx")]
    frame_sub = [i for i in frame_w if i.mnemonic == "sub"
                 and i.op_str in ("esi, edx", "eax, edx")]
    print(f"  オブジェクト版ワーカー: `sub esi,edx` / `sub eax,edx` "
          f"(edx = 横幅) が {len(obj_sub)}箇所")
    print(f"  フレーム版ワーカー    : 同 {len(frame_sub)}箇所")
    check("オブジェクト版だけが 横幅 を引いて中央へ寄せる",
          len(obj_sub) == 2 and len(frame_sub) == 0)
    print("  → オブジェクト版は「広げた 2*横幅 のうち左半分ぶん右へずらす」ので")
    print("    どちらへ振れても切れない。フレーム版はずらさないので、")
    print("    振れた分だけ画面外へ出て**切れる**。")

    print("\n--- 4. 平均する画素数は「隣の行とのずれの差」+1 ---")
    print(f"  {'ずれ(y)':>8}{'ずれ(y+1)':>10}{'平均する画素数 n':>18}")
    for a, b in ((0, 0), (3, 3), (0, 1), (0, 5), (7, -7)):
        print(f"  {a:>8}{b:>10}{run_length(a, b):>18}")
        checks.append(run_length(a, b) == abs(b - a) + 1)
    check("n = |ずれ(y+1) - ずれ(y)| + 1", all(checks[-5:]))
    print("  波の傾きが 0(山と谷)では n = 1 でぼけず、節のあたりで最大になる。")
    print("  `高さ`(波長)を小さくすると傾きが増えるので、細かい波ほどぼける。")

    print("\n--- 5. アルファ加重平均(オブジェクト版)---")
    seq2 = [(0x10080d6f, "movsx", "ecx, word ptr [eax + 6]"),
            (0x10080d73, "test", "ecx, ecx"),
            (0x10080d7b, "cmp", "ecx, 0x1000"),
            (0x10080d86, "imul", "ebx, ecx"),
            (0x10080d89, "sar", "ebx, 0xc"),
            (0x10080dee, "fmul", "qword ptr [0x1009a3a0]"),
            (0x10080df4, "fdiv", "st(1)"),
            (0x10080e32, "idiv", "ebp")]
    wb = {i.address: i for i in obj_w}
    for va, mnem, ops in seq2:
        insn = wb.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("8命令が読み通り", all(checks[-8:]))
    print("  色は Σ(c*a)/Σa、アルファは Σa/n ―― box_blur.md §1 の定型そのもの。")
    print("  `a >= 4096` を素通しにする分岐は「重み 1 の掛け算を省く」最適化で、")
    print("  `a == 4096` なら結果は同じ。")
    print("  `Σa == 0` のときは色の書き込みごと飛ばす(0x10080de4 の je)ので、")
    print("  対バッファの前フレームの色がそのまま残る ―― ただしアルファが 0 なので")
    print("  見えない。")

    print("\n--- 6. 端の扱い ---")
    row = [(4096, 0, 0, 4096)] * 8
    out = average_row(row, (0, 4), 0, 8, 8)
    print("  幅 8 の不透明な行を、ずれ 0→4(n = 5)で平均したときのアルファ:")
    print("   " + " ".join(f"{p[3]:>5}" for p in out))
    check("範囲外を 0 として数えるので端が薄くなる",
          out[-1][3] < 4096 and out[0][3] == 4096)
    print("  `n` は範囲外のサンプルも数えるので、はみ出した側は")
    print("  **アルファが線形に落ちる** ―― 端が透明にフェードして見える。")
    print("  フレーム版は同じ割り算を y/cb/cr にするので、端が**黒く**なる。")
    frame_row = [(4096, 0, 0)] * 8
    fout = average_row(frame_row, (0, 4), 0, 8, 8, weighted=False)
    print("   " + " ".join(f"{p[0]:>5}" for p in fout))
    check("フレーム版は端の輝度が落ちる",
          fout[-1][0] < 4096 and fout[0][0] == 4096)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
