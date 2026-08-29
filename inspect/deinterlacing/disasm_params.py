"""`インターレース解除` の全命令(1196バイト・3関数・367命令)に注釈を付けて出す。

`func_proc` は33命令しか無く、やるのは「`ex_data[0]` を見てワーカーを選ぶ」
「フィールドの偶奇をグローバルに書く」「`二重化` のときだけバッファを
入れ替える」の3つだけ。トラックバーも `fp->check[]` も読まない
(そもそもトラックバーが1本も無い)。

読みどころは2本のワーカーで、**このプロジェクトで初めて画素演算そのものが
SSE2 で書かれている**。読み方のメモ:

  * `xmm` レジスタ1本 = 16バイト = **8ワード = 2画素**(`PIXEL_YCA` は
    y/cb/cr/a の16bit×4)。したがって Y・Cb・Cr・アルファは**同じ命令で
    同じ扱い**を受ける ―― アルファ加重(プリマルチプライ)は無い。
  * `paddsw` / `psubsw` は**飽和**加減算、`psraw` は**算術**シフト
    (= floor)。Python の `//` と同じ向きで、`idiv` の0方向切り捨てとは
    違う([`integer_semantics.md`](../common/integer_semantics.md))。
  * `psraw xmm0, 0xf` → `pxor xmm0, xmm2` の2命令は絶対値の定型だが、
    出るのは `x >= 0 ? x : -x-1` で**負側だけ1小さい**。
    `verify_interpolation.py` §4 がこの1のずれが実際に効くことを見せる。
  * `pcmpgtw a, b` は**符号付き**ワード比較で、真なら `0xffff`。直後の
    `pand` / `pandn` / `paddsw` ×2 は
    `acc += (mask ? avg : cand)` を分岐無しで書く定型。
  * `movdqu [esi-8]` / `[esi+8]` の ±8 は**1画素**ずらした読み ―― レーンが
    2画素なので、両レーンが同時に「左上」「右上」を指す。行の端では
    メモリ上の隣の行にはみ出す(`verify_interpolation.py` §5)。
  * `movdqa` / `movntdq` は 16バイト境界を要求するので、行頭
    (`fpip+0xAC + y * fpip+0xEC * 8`)は必ず16バイト境界に乗っている。
    つまり `+0xEC`(行幅[画素])は**偶数**である。

Run via main.py:
    uv run main.py inspect/deinterlacing/disasm_params.py
    uv run main.py inspect/deinterlacing/disasm_params.py --only worker_field
"""

import argparse

from tools.disasm import dump_range
from tools.pe_image import PEImage

RANGES = {
    "func_proc": (0x1005B050, 0x7B),
    "worker_field": (0x1005B0D0, 0x2C4),
    "worker_blend": (0x1005B3A0, 0x15C),
}

NOTES = {
    # ---------------------------------------------------------- func_proc
    0x1005B050: "eax = fp",
    0x1005B054: "ecx = fp->ex_data_ptr(4バイト)",
    0x1005B057: "type = ex_data[0] ―― コンボの選択値。0=奇数解除 1=偶数解除 2=二重化",
    0x1005B059: "二重化 だけが別のワーカー",
    0x1005B05C: "0 / 1 / それ以外 は フィールド補間ワーカーへ",
    0x1005B05E: "ecx = fp->exfunc(exedit が +0x60 に入れた AviUtl の EXFUNC*)",
    0x1005B062: "esi = fpip",
    0x1005B068: "第1引数 = worker_blend",
    0x1005B06D: "exec_multi_thread_func(worker, fp, fpip)",
    0x1005B073: "eax = fpip+0xB0 = 対バッファ(worker_blend が書いたほう)",
    0x1005B079: "edx = fpip+0xAC = 現在の画像",
    0x1005B082: "対バッファ ← 元の画像",
    0x1005B088: "画像 ← 対バッファ。**入れ替え** ―― 二重化 だけが in-place でない",
    0x1005B08E: "return 1(常に成功)",
    0x1005B095: "edx = fpip",
    0x1005B099: "type == 1 か?",
    0x1005B09E: "第1引数 = worker_field",
    0x1005B0A3: "g_odd = 0 ―― 置き換えるのは偶数行(0,2,4,...)",
    0x1005B0AD: "type == 1(偶数解除)なら 0 のまま",
    0x1005B0AF: "g_odd = 1 ―― 置き換えるのは奇数行(1,3,5,...)。type が 0 でも 3 以上でもこちら",
    0x1005B0BC: "exec_multi_thread_func(worker, fp, fpip)",
    0x1005B0C5: "return 1。**早期 return は1つも無い**",
    # ------------------------------------------------------- worker_field
    0x1005B0D7: "ebx = 第4引数 = fpip",
    0x1005B0DC: "eax = fpip+0xB8 = h",
    0x1005B0E2: "h + 1 …",
    0x1005B0E3: "… cdq / sub / sar 1 = trunc((h+1)/2) = ceil(h/2) ―― 置き換える行の本数",
    0x1005B0EA: "本数 < 2 なら何もしない ―― **h <= 2 のオブジェクトは素通し**",
    0x1005B0F3: "edi = thread_num",
    0x1005B0F6: "ecx = thread_id",
    0x1005B0F9: "ガード (A):本数 < thread_num か?(thread_split.md §2)",
    0x1005B0FF: "小さいときは tid 0 以外は帰る",
    0x1005B105: "**thread_num を 1 に差し替える** ―― 差し替えを持つ少数派の側",
    0x1005B10F: "y0 = 本数 * tid / thread_num(idiv = 0方向切り捨て)",
    0x1005B11A: "y1 = 本数 * (tid+1) / thread_num",
    0x1005B117: "[ebp+0x14] を y0 で潰す(fpip は ebx に退避済み)",
    0x1005B123: "tid == 0 のスレッドだけ …",
    0x1005B127: "… 画像の**1行上**に0行目を複製する。esi = 画像",
    0x1005B12D: "edx = fpip+0xEC = 行幅[画素]",
    0x1005B133: "ecx = fpip+0xB4 = w",
    0x1005B13B: "行幅 * 8 = 1行のバイト数(8バイト/画素)",
    0x1005B13E: "w * 8 = **コピーするのは w 画素ぶんだけ**(行末のパディングは古いまま)",
    0x1005B141: "dst = 画像 - 1行 ―― 行 -1",
    0x1005B148: "rep movsd + rep movsb で w*8 バイト",
    0x1005B157: "edi = thread_num - 1",
    0x1005B158: "最後のスレッドだけ …",
    0x1005B15C: "… 画像の**1行下**に h-1 行目を複製する",
    0x1005B178: "src = 画像 + (h-1) * 行幅 * 8",
    0x1005B185: "dst = 画像 + h * 行幅 * 8 ―― 行 h(画像の外)",
    0x1005B196: "ecx = g_odd(func_proc が書いた 0 / 1)",
    0x1005B1A5: "**y = g_odd + 2*y0** ―― この行から2行おきに置き換える",
    0x1005B1A8: "ecx = 行幅[画素]",
    0x1005B1B3: "edi = 画像 + y * 行幅 * 8 = 置き換える行",
    0x1005B1B6: "[ebp-8] = 中央行(書き込み先)",
    0x1005B1B9: "y - 1 …",
    0x1005B1BF: "… と y + 1(読むだけの行。偶奇が違うので絶対に書かれない)",
    0x1005B1C3: "行幅 * 16 = **2行**ぶんのバイト数 ―― 1周ごとの前進量",
    0x1005B1C9: "ecx = y0",
    0x1005B1CC: "eax = y1 - y0 = このスレッドが置き換える行数",
    0x1005B1CE: "[ebp+8] = 下の行",
    0x1005B1E1: "[ebp-4] = 上の行",
    0x1005B1D4: "eax = w …",
    0x1005B1E4: "… ceil(w/2) = **16バイトブロックの数**(1ブロック = 2画素)",
    0x1005B1E9: "[ebp+0x14] = ブロック数",
    0x1005B1F0: "--- 行ループ ---",
    0x1005B1F6: "3本のポインタを2行ぶん前進させる",
    0x1005B208: "--- 画素ループ:xmm3 = 中央行の2画素(置き換える対象)",
    0x1005B20C: "xmm6 = 0(候補の重み付き和)",
    0x1005B210: "xmm5 = 上の行",
    0x1005B214: "+ 下の行(飽和加算)",
    0x1005B218: "avg = (上 + 下) >> 1 ―― 単純な縦補間。以降の「基準」",
    0x1005B221: "xmm0 = 中央 - avg(飽和減算)",
    0x1005B229: "psraw 15 → pxor = |x| の代用。**負のとき1小さい**",
    0x1005B232: "xmm4 = d0 = f(中央 - avg)",
    0x1005B236: "候補1: 左上(1画素ぶん手前を unaligned 読み)",
    0x1005B250: "mask = f(中央 - 候補) > d0",
    0x1005B258: "mask なら avg …",
    0x1005B25C: "… でなければ候補そのもの",
    0x1005B260: "xmm6 += 選ばれたほう",
    0x1005B268: "候補2: 左下",
    0x1005B29A: "候補3: 右上",
    0x1005B2CC: "候補4: 右下",
    0x1005B2FE: "斜め4本の和を >> 1 ―― **斜めの重みは1本あたり 1/8**",
    0x1005B303: "候補5: 真上(aligned)",
    0x1005B334: "候補6: 真下(aligned)",
    0x1005B368: "(斜め4本/2 + 上 + 下) >> 2 ―― 上下の重みは 1/4 ずつ、合計 1.0",
    0x1005B370: "non-temporal ストア。**16バイト境界必須** = 行頭は必ず16の倍数",
    0x1005B377: "次のブロック(2画素)へ",
    0x1005B37E: "次の行(2行先)へ",
    0x1005B38B: "emms ―― MMX は1命令も使っていないが定型で置かれている",
    0x1005B38D: "早期 return はここに合流する(emms を通らない)",
    # ------------------------------------------------------- worker_blend
    0x1005B3A7: "ebx = fpip",
    0x1005B3AC: "esi = h ―― こちらは **ceil(h/2) ではなく h そのもの**",
    0x1005B3B2: "h < 2 なら何もしない",
    0x1005B3C1: "ガード (A) + thread_num の差し替え(worker_field と同型)",
    0x1005B3D7: "y0 = h * tid / thread_num",
    0x1005B3E2: "y1 = h * (tid+1) / thread_num ―― **全行が対象**",
    0x1005B3F2: "tid == 0: 行 -1 に0行目を複製",
    0x1005B427: "最後のスレッド: 行 h に h-1 行目を複製",
    0x1005B462: "ecx = 行幅[画素]",
    0x1005B46D: "edi = fpip+0xB0 = **対バッファ**(書き込み先)",
    0x1005B478: "dst = 対バッファ + y0 * 行幅 * 8",
    0x1005B47B: "edi = fpip+0xAC = 画像(読み込み元)",
    0x1005B484: "src = 画像 + (y0-1) * 行幅 * 8 ―― 1行上から読み始める",
    0x1005B48D: "eax = w …",
    0x1005B4A0: "… ceil(w/2) = ブロック数",
    0x1005B4A2: "[ebp-8] = 1行のバイト数",
    0x1005B4AC: "--- 行ループ ---",
    0x1005B4BE: "xmm0 = 行 y-1",
    0x1005B4C2: "xmm1 = 行 y",
    0x1005B4C7: "xmm2 = 行 y+1",
    0x1005B4CC: "xmm1 = 2 * 行y(飽和)",
    0x1005B4D0: "xmm0 = 行y-1 + 行y+1(飽和)",
    0x1005B4D4: "合計 = 上 + 2*中央 + 下",
    0x1005B4D8: ">> 2 ―― **1:2:1 の縦フィルタ**。ナイキスト(=櫛)がちょうど0になる",
    0x1005B4E0: "対バッファへ non-temporal ストア",
    0x1005B4F3: "emms",
    0x1005B4F5: "早期 return の合流点",
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="disasm_params")
    parser.add_argument("--only", action="append", choices=sorted(RANGES),
                        help="この範囲だけ出す; 繰り返し可")
    args = parser.parse_args(argv or [])

    img = PEImage(dll_path)
    for label in (args.only or RANGES):
        start, size = RANGES[label]
        dump_range(img, start, size, label, annotations=NOTES, mnemonic_width=9)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
