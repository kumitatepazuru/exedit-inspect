"""`画像ファイル合成` の7関数を angr で range 限定デコンパイルする。

`画像ファイル`(オブジェクト)と共有する `0x1000d5e0`〜`0x1000e2e2` の
3331 バイトが対象。手前は `ぼかし` 周辺、後ろは `色ずれ` 手前の空き。

拡縮の寸法計算だけが x87 なので、そこは
`/* unsupported instruction */` になる ―― 式は
[`disasm_params.py`](disasm_params.py) 側にある。それでも次の4点は
デコンパイル結果だけで独立に確認でき、手読みの裏取りになる:

  * `func_proc` の先頭が `fp->flag & 8` で「オブジェクト」と
    「エフェクト」の2経路に割れ、**オブジェクト側だけが `return 0` を
    返しうる**こと(パスが空 / 読み込み失敗)。
  * エフェクト側は `拡大率 == 1000` かどうかで読み込み先が変わること。
  * `ループ画像` の敷き詰めが `table[0x44]` の単純コピーの二重ループで、
    最後に矩形をキャンバス全面へ置き換えること。
  * `ex_data.mode` の5分岐のうち、前2つが `table[0x44]` 1回、
    残り3つが `exec_multi_thread_func` であること。

Run via main.py:
    uv run main.py inspect/composite_image/decompile_composite_image.py
    uv run main.py inspect/composite_image/decompile_composite_image.py --only func_proc
"""

from tools.decompile import decompile_cli

REGION = (0x1000D500, 0x1000E400)

TARGETS = {
    "func_proc      0x1000d5e0": 0x1000D5E0,
    "worker_color   0x1000dc90": 0x1000DC90,
    "worker_a_set   0x1000ddd0": 0x1000DDD0,
    "worker_a_mul   0x1000df00": 0x1000DF00,
    "func_WndProc   0x1000e040": 0x1000E040,
    "label_rebuild  0x1000e220": 0x1000E220,
    "filter_58      0x1000e2a0": 0x1000E2A0,
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    decompile_cli(dll_path, TARGETS, argv, region=REGION)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
