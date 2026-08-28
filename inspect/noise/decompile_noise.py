"""`ノイズ` の14関数を angr で range 限定デコンパイルする。

エフェクト全体が `0x1006c680`〜`0x1006d816` の 4503 バイトに収まっているので、
CFG のウィンドウは固定で与えている(手前は `モーションブラー`、後ろは
`部分フィルタ` 周辺の未登録コード)。

`func_init` の表生成と `Type5`/`Type6` の三角関数は x87 なので
`/* unsupported instruction */` になる ―― 式は
[`disasm_params.py`](disasm_params.py) 側にある。それでも次の4点は
デコンパイル結果だけで独立に確認でき、手読みの裏取りになる:

  * `func_init` が「4本の表 → 65536個の乱数 → 3×3 平滑化 → 正規化」の
    4段構成であること。
  * `func_proc` が `ex_data.type` のジャンプ表でノイズ関数を選び、
    その**アドレスをグローバル `g_101e0f88` に置く**こと。
  * 5本のノイズ関数が同じ6回ループ(`g_101bad58`)で標本器A を呼び、
    座標を半分にしながら `+7 / +17 / +31` ずらすこと。
  * ワーカーが `強さ > 4096` かどうかで2つのループに割れ、
    どちらも画素ごとに `g_101e0f88` を間接呼び出しすること。

Run via main.py:
    uv run main.py inspect/noise/decompile_noise.py
    uv run main.py inspect/noise/decompile_noise.py --only sampler_a
"""

from tools.decompile import decompile_cli

REGION = (0x1006C600, 0x1006D900)

TARGETS = {
    "func_init     0x1006c680": 0x1006C680,
    "func_proc     0x1006c900": 0x1006C900,
    "type1         0x1006cb90": 0x1006CB90,
    "sampler_a     0x1006cc20": 0x1006CC20,
    "type2         0x1006cda0": 0x1006CDA0,
    "type3         0x1006ce30": 0x1006CE30,
    "type4         0x1006ceb0": 0x1006CEB0,
    "sampler_b     0x1006cee0": 0x1006CEE0,
    "type5         0x1006d240": 0x1006D240,
    "type6         0x1006d2f0": 0x1006D2F0,
    "worker_alpha  0x1006d3a0": 0x1006D3A0,
    "worker_luma   0x1006d550": 0x1006D550,
    "func_WndProc  0x1006d6f0": 0x1006D6F0,
    "filter_58     0x1006d780": 0x1006D780,
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    decompile_cli(dll_path, TARGETS, argv, region=REGION)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
