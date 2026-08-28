"""`グラデーション` の要所に注釈を付けて出す。

範囲は5つ ―― `func_proc` の前半(色と合成関数)/ 後半(幾何と形状分岐)/
`線` ワーカーの前処理 / `線` ワーカーの画素ループ / `四角形` の距離計算。

読み方のメモ:

  * 色は `開始色`(`ex_data.color`)と `終了色`(`ex_data.color2`)の2つで、
    グローバルは **Y / Cb / Cr / A が交互**に並ぶ(開始, 終了, 開始, 終了…)。
    `movsx` の並びを見るときはアドレスの偶奇ではなく数値で見分けること。
  * `幅` は `<< 16` して Q16 にしてから使う。`ceil(W/256)` はイージング表の
    添字を作るための除数で、`W` そのものは「開始色に届いたか」の比較に使う。
  * 合成は `[0x101b2078]` の**関数ポインタを画素ごとに間接呼び出し**する。
    引数は `(画素, y, cb, cr, a)` の5つ。

Run via main.py:
    uv run main.py inspect/gradation/disasm_params.py
    uv run main.py inspect/gradation/disasm_params.py --only worker_line_loop
"""

import argparse

from tools.disasm import dump_range
from tools.pe_image import PEImage

RANGES = {
    "func_proc_color": (0x10059040, 0xFA),
    "func_proc_geom": (0x1005913C, 0xFA),
    "worker_line_setup": (0x10059290, 0x62),
    "worker_line_loop": (0x100592F6, 0x130),
    "worker_square_dist": (0x100596D7, 0x80),
}

NOTES = {
    # --------------------------------------------------- func_proc_color
    0x10059047: "eax = fp->track",
    0x1005904A: "ebx = fp->ex_data(16バイト)",
    0x1005904F: "強さ の /1000",
    0x10059066: "g_strength = trunc(強さ*4096/1000)。**word で保存**",
    0x1005906D: "0 以下なら何もせず return 1",
    0x10059086: "sub_1006fed0(&Y1, &Cb1, &Cr1, ex_data.color) ―― 開始色",
    0x1005909E: "同・ex_data.color2 ―― 終了色",
    0x100590B1: "開始側のアルファ = 強さ",
    0x100590B7: "終了側のアルファ = 強さ",
    0x100590A9: "edx = 0x1000000 = 「指定なし」ビット",
    0x100590C4: "開始色が「指定なし」か",
    0x100590C8: "そうなら色を終了色からコピーし…",
    0x100590EF: "…アルファを 0 にする(= その側を透明にする)",
    0x100590F5: "終了色側も同じ",
    0x1005912E: "両方 0 なら何もせず出口へ",
    # ---------------------------------------------------- func_proc_geom
    0x1005913C: "eax = ex_data.blend(合成モードのコンボ)",
    0x10059142: "0..31 の外なら 0 に丸める",
    0x10059149: "**関数テーブル 0x1009fc30 を引く**",
    0x10059154: "g_blend = その関数ポインタ",
    0x1005915D: "eax = *(fpip+0xB4) = 幅",
    0x10059169: "w/2(0方向)",
    0x1005916B: "+ track[1] = 中心X",
    0x1005916D: "g_cx",
    0x10059172: "同・高さ",
    0x10059183: "g_cy",
    0x1005918B: "track[3] = 角度",
    0x1005918E: "track[4] = 幅",
    0x10059191: "g_width(あとで 線 のときだけ +1)",
    0x10059196: "× π/1800",
    0x1005919C: "角度を複製",
    0x1005919E: "sin",
    0x100591A0: "× +65536",
    0x100591AD: "g_vx = trunc(sin(θ)·65536)",
    0x100591AB: "cos",
    0x100591B2: "× -65536 ―― `斜めクリッピング` と同じ符号系",
    0x100591BD: "g_vy = trunc(cos(θ)·(-65536))",
    0x100591C2: "ebx = ex_data.type(形状のコンボ)",
    0x100591CC: "1 = 円",
    0x100591DB: "2 = 四角形",
    0x100591FA: "3 = 凸形",
    0x1005921B: "それ以外(0 = 線)だけ **幅 に +1**",
    0x10059216: "0 = 線",
    # ------------------------------------------------- worker_line_setup
    0x10059290: "ecx = g_width",
    0x10059296: "W = 幅 << 16(Q16)",
    0x1005929F: "W + 255 …",
    0x100592AA: "… 負なら更に +255 …",
    0x100592B2: "edx = g_cy",
    0x100592B8: "× g_vy",
    0x100592BF: "ebp = W/2",
    0x100592C3: "eax = g_vx",
    0x100592C8: "W/2 - cy·vy",
    0x100592D0: "cx·vx",
    0x100592D3: "base = W/2 - cy·vy - cx·vx",
    0x100592DF: "… >> 8 = ceil(W/256)。イージング表の添字を作る除数",
    0x100592D9: "g_vx を退避(列を進めるときに足す)",
    0x100592E4: "ceil(W/256) を退避",
    0x100592E8: "base を退避",
    # -------------------------------------------------- worker_line_loop
    0x10059307: "esi = g_vy",
    0x1005930D: "× 行番号",
    0x10059310: "+ base ―― これが行頭の s",
    0x1005931E: "s <= 0 か",
    0x10059322: "終了色の A / Cr / Cb / Y を積んで…",
    0x10059343: "…合成関数を間接呼び出し",
    0x1005934E: "s >= W か(ecx は W)",
    0x10059352: "開始色をそのまま",
    0x1005937E: "混合: t = (s << 4) / ceil(W/256)",
    0x100593AB: "**イージング表 0x101dcf78 を引く**",
    0x100593B3: "(開始A - 終了A) × ease",
    0x100593B6: ">> 12",
    0x100593B9: "+ 終了A",
    0x100593F7: "合成関数を呼ぶ",
    0x1005940D: "ecx を W に戻す(合成関数が壊すので)",
    0x10059405: "edx = 退避しておいた g_vx",
    0x10059414: "**s += vx** ―― 列を1つ進める",
    0x10059416: "画素を1つ進める(8バイト)",
    0x10059434: "行を1つ進める",
    # ------------------------------------------------ worker_square_dist
    0x100596D7: "ecx = g_vy",
    0x100596F6: "-vy",
    0x10059704: "W/2",
    0x1005970A: "W/2 - cy·vy",
    0x1005971D: "base_A = W/2 - cy·vy - cx·vx",
    0x10059713: "cx·vy",
    0x10059725: "cy·vx",
    0x10059728: "cx·vy - cy·vx",
    0x1005972E: "base_B = W/2 + cx·vy - cy·vx",
    0x10059770: "vx × 行番号",
    0x10059773: "vy × 行番号",
    0x10059790: "W/2",
    0x10059792: "s_perp(符号は逆だが絶対値を取るので同じ)",
    0x10059794: "s_par",
    0x100597A4: "|s_par|",
    0x100597A9: "W - |s_par|",
    0x100597B0: "|s_perp|",
    0x100597B4: "u = W - |s_par| - |s_perp| ―― **L1 距離 = 回転した菱形**",
    0x100597B8: "u > 0 なら開始色側へ",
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
