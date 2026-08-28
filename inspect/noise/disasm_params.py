"""`ノイズ` の要所に注釈を付けて出す。

範囲は6つ ―― `func_init` の表生成 / 乱数場 / `func_proc` /
標本器A の格子と補間 / ノイズ関数の末端 / ワーカーの画素ループ。

読み方のメモ:

  * `func_init` は AviUtl ではなく **exedit 自身の初期化ループ**が呼ぶ
    ([`lut_tables.md`](../common/lut_tables.md))。だから `ノイズ` を
    一度も使わなくても4本の表と乱数場は埋まる。
  * 乱数場と重み表は `.bss` にあるので、**ファイル上は全部ゼロ**。
    生成式は `.rdata` の定数から作り直すしかない
    ([`verify_tables.py`](verify_tables.py))。
  * `sar .., 8` は「1画素 = 256」の固定小数から整数部を取る操作と、
    y 方向の線形補間の両方に出てくる。混同しないこと。

Run via main.py:
    uv run main.py inspect/noise/disasm_params.py
    uv run main.py inspect/noise/disasm_params.py --only sampler_a
"""

import argparse

from tools.disasm import dump_range
from tools.pe_image import PEImage

RANGES = {
    "func_init_tables": (0x1006C689, 0xB8),
    "func_init_field": (0x1006C740, 0x60),
    "func_proc": (0x1006C900, 0x160),
    "func_proc_dispatch": (0x1006CA50, 0x124),
    "sampler_a": (0x1006CC20, 0xB0),
    "type1_tail": (0x1006CBE4, 0x2D),
    "worker_loop": (0x1006D4CC, 0x60),
}

NOTES = {
    # -------------------------------------------------- func_init_tables
    0x1006C68D: "i を double へ",
    0x1006C691: "× 2π/512",
    0x1006C697: "cos",
    0x1006C699: "+ 1.0",
    0x1006C69F: "× 2048 ―― 0..4096 の余弦補間の重み",
    0x1006C6AA: "0x101dad60[i](256要素)",
    0x1006C6C9: "× π/4096",
    0x1006C6D7: "2048 - 2048·cos(...)",
    0x1006C6E2: "0x101dcf78[i] ―― **イージング表**(4097要素)",
    0x1006C701: "× 2π/4096",
    0x1006C707: "角度を複製",
    0x1006C70B: "sin × 4096",
    0x1006C718: "0x101def80[i] ―― **sin 表**(式はここで確定)",
    0x1006C720: "cos × 4096",
    0x1006C72B: "0x101daf68[i] ―― **cos 表**(同上)",
    # --------------------------------------------------- func_init_field
    0x1006C740: "ecx = [0x101a5328] = 共有スクラッチバッファ",
    0x1006C746: "種は固定の 0x12345678",
    0x1006C74D: "後半 256KB を平滑化の書き込み先にする",
    0x1006C757: "9s",
    0x1006C75A: "法 7213",
    0x1006C75F: "73s",
    0x1006C767: "s % 7213",
    0x1006C769: "73s ^ 0x137bd137",
    0x1006C771: "s = (s%7213 + s) + (73s ^ 定数)",
    0x1006C778: "s << 7",
    0x1006C77B: "s >> 2(算術)",
    0x1006C780: "s ^= (s<<7) ^ (s>>2)",
    0x1006C78A: "下位24bitを格納",
    0x1006C78E: "65536回",
    # --------------------------------------------------------- func_proc
    0x1006C90E: "track[0] = 強さ",
    0x1006C929: "g_strength = trunc(強さ*4096/1000)。0..8192",
    0x1006C932: "track[6] = しきい値",
    0x1006C944: "4096 ちょうどなら…",
    0x1006C952: "…4095 に落とす(次の除算が 0 除算になるため)",
    0x1006C96E: "利得 = 0x1000000 / (4096 - しきい値)",
    0x1006C972: "g_gain",
    0x1006C977: "edx = fpip->frame",
    0x1006C97C: "sub_1004d870(fp, frame, 1)= 速度X の時間積分",
    0x1006C989: "× 25.6",
    0x1006C994: "g_offset_x",
    0x1006C9A0: "同・速度Y",
    0x1006C9B8: "g_offset_y",
    0x1006C9C4: "同・変化速度",
    0x1006C9D4: "こちらは × 2.56",
    0x1006C9DF: "g_offset_z",
    0x1006C9E4: "ex_data.seed",
    0x1006C9E9: "0 なら以下を丸ごと飛ばす",
    0x1006C9F6: "乱数表[(seed) & 0xffff]",
    0x1006C9FE: "<< 8 = 1画素単位へ",
    0x1006CA18: "同 [(seed+1) & 0xffff]",
    0x1006CA3D: "同 [(seed+2) & 0xffff]",
    # ------------------------------------------------ func_proc_dispatch
    0x1006CA58: "track[4] = 周期X",
    0x1006CA5B: "<< 8",
    0x1006CA5E: "/100(マジック 0x51eb851f、shift 5)",
    0x1006CA71: "g_period_x = 周期X × 256 / 100",
    0x1006CA7D: "**オクターブ数は定数 6**",
    0x1006CA98: "g_period_y",
    0x1006CA9E: "eax = ex_data.type",
    0x1006CAA1: "1..5 ならジャンプ表、それ以外は Type1",
    0x1006CAA6: "5エントリのジャンプ表(0x1006cb74)",
    0x1006CAE9: "既定 = Type1",
    0x1006CAF3: "**flag & 0x20 が無ければ何もしない**(登録は1個しか無いので常に真)",
    0x1006CAFF: "幅 × 周期X",
    0x1006CB0B: "/2",
    0x1006CB0D: "符号反転",
    0x1006CB12: "g_offset_x -= w·周期X/2 ―― ノイズ場を中心合わせ",
    0x1006CB30: "同・縦",
    0x1006CB36: "ex_data.mode",
    0x1006CB41: "1 = 輝度と乗算",
    0x1006CB5C: "0 = アルファ値と乗算",
    # --------------------------------------------------------- sampler_a
    0x1006CC2E: "xf = x & 0xff",
    0x1006CC3F: "zf = z & 0xff",
    0x1006CC47: "zi = z >> 8",
    0x1006CC50: "xi = x >> 8",
    0x1006CC53: "5·zi",
    0x1006CC5A: "80·zi",
    0x1006CC5D: "79·zi ―― スライスごとの添字のずらし",
    0x1006CC60: "yi = y >> 8",
    0x1006CC69: "x 格子 = (xi + 79·zi) & 0xff",
    0x1006CC72: "y 格子(<< 8 して 0xff00 でマスク = 256行のラップ)",
    0x1006CC75: "x+1",
    0x1006CC84: "yf = y & 0xff",
    0x1006CC8A: "y+1",
    0x1006CC90: "79·zi + 79 = 次のスライス",
    0x1006CCA0: "乱数表 (y, x+1)",
    0x1006CCA8: "同 (y, x)",
    0x1006CCC0: "**重み表[xf]** ―― x は余弦補間",
    0x1006CCD2: "同 (y+1, x)",
    0x1006CCE8: ">> 12",
    0x1006CCEB: "上の行の補間結果",
    0x1006CCF8: "**× yf** ―― y だけ線形補間",
    0x1006CCFB: ">> 8",
    0x1006CCFE: "スライス zi の値",
    # -------------------------------------------------------- type1_tail
    0x1006CBE4: "edx = しきい値",
    0x1006CBEA: "0x800(中間)",
    0x1006CBEF: "0x800 - しきい値",
    0x1006CBF1: "v = fBm + 0x800 - しきい値",
    0x1006CBF3: "負なら…",
    0x1006CBF5: "…0 に潰す",
    0x1006CBF7: "利得",
    0x1006CBFF: ">> 12 ―― コントラスト伸張",
    0x1006CC02: "4096 を超えたら…",
    0x1006CC0A: "…頭打ち",
    # ------------------------------------------------------- worker_loop
    0x1006D4CC: "edi = 画素 + 6 = アルファ(輝度側の 0x1006d550 はここが +0)",
    0x1006D4CF: "周期Y",
    0x1006D4D5: "周期X",
    0x1006D4DB: "z オフセット",
    0x1006D4E0: "× 行番号",
    0x1006D4E3: "× 列番号",
    0x1006D4E6: "第3引数 z",
    0x1006D4EE: "第2引数 y",
    0x1006D4F7: "第1引数 x",
    0x1006D4F8: "**選ばれたノイズ関数を間接呼び出し**",
    0x1006D501: "n - 4096",
    0x1006D509: "× 元の値",
    0x1006D50C: ">> 12",
    0x1006D50F: "× 強さ",
    0x1006D517: "+ 元の値 ―― 100% までは lerp",
    0x1006D51C: "書き戻し",
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="disasm_params")
    parser.add_argument("--only", action="append", choices=sorted(RANGES),
                        help="この範囲だけ出す; 繰り返し可")
    args = parser.parse_args(argv or [])

    img = PEImage(dll_path)
    for label in (args.only or RANGES):
        start, size = RANGES[label]
        dump_range(img, start, size, label, annotations=NOTES)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
