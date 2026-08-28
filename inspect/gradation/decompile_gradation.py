"""`グラデーション` の8関数を angr で range 限定デコンパイルする。

エフェクト全体が `0x10059040`〜`0x10059e03` の 3524 バイトに収まっているので、
CFG のウィンドウは固定で与えている(手前は `画像ループ` の手前の空き、後ろは
`グループ制御` の周辺コード)。

`角度` の三角関数だけが x87 なので、`func_proc` の中ほどが
`/* unsupported instruction */` になる ―― 式は
[`disasm_params.py`](disasm_params.py) 側にある。それでも次の4点は
デコンパイル結果だけで独立に確認でき、手読みの裏取りになる:

  * `func_proc` が「`強さ <= 0`」と「両方の色が指定なし」の2本で早期 return
    し、`ex_data.type` の4分岐でワーカーを選ぶこと。
  * 合成モードの選択値を `0..31` にクランプして関数テーブルを引き、
    その**関数ポインタをグローバルに置く**こと。
  * 4ワーカーがどれも同じ3分岐(終了色 / 開始色 / 混合)を持ち、
    そのポインタを画素ごとに `(画素, y, cb, cr, a)` で呼ぶこと。
  * `円` だけが `fsqrt` を通ること(他は整数の絶対値だけ)。

Run via main.py:
    uv run main.py inspect/gradation/decompile_gradation.py
    uv run main.py inspect/gradation/decompile_gradation.py --only worker_line
"""

from tools.decompile import decompile_cli

REGION = (0x10059000, 0x1005A000)

TARGETS = {
    "func_proc     0x10059040": 0x10059040,
    "worker_line   0x10059240": 0x10059240,
    "worker_circle 0x10059460": 0x10059460,
    "worker_square 0x10059670": 0x10059670,
    "worker_convex 0x10059900": 0x10059900,
    "func_WndProc  0x10059b30": 0x10059B30,
    "label_rebuild 0x10059c80": 0x10059C80,
    "filter_58     0x10059d60": 0x10059D60,
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    decompile_cli(dll_path, TARGETS, argv, region=REGION)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
