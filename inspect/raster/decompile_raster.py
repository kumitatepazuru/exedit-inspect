"""`ラスター` の7関数を angr で range 限定デコンパイルする。

エフェクト全体が `0x10080a60`〜`0x100817fa` の連続した3483バイトに収まって
いるので、CFG のウィンドウは固定で与えている。手前は `振動`
(`0x100804b0`)、後ろは `反転` のワーカー群。

x87 が絡む変位関数(`0x10080e90`)は angr では
`/* unsupported instruction */` だらけになるので、式は
[`disasm_params.py`](disasm_params.py) の側にある。それでも次の3点は
デコンパイル結果だけで独立に確認でき、手読みの裏取りになる:

  * `func_proc` が 2本の早期 return を持ち、`check[0]` で丸ごと2つに割れ、
    どちらの枝も最後に `field_b4`(または `field_b8`)へ `+ 2*横幅` を
    書いてバッファを swap すること。
  * ワーカーが `sub_10080e90` を毎行1回だけ呼び、返り値の**差**から
    ループ回数(平均する画素数)を作っていること。
  * フレーム版の `func_proc` に寸法への書き込みが1つも無いこと。

Run via main.py:
    uv run main.py inspect/raster/decompile_raster.py
    uv run main.py inspect/raster/decompile_raster.py --only 変位
"""

from tools.decompile import decompile_cli

REGION = (0x10080A00, 0x10081900)

TARGETS = {
    "func_proc(オブジェクト)  0x10080a60": 0x10080A60,
    "worker: 横(オブジェクト) 0x10080c30": 0x10080C30,
    "変位関数                 0x10080e90": 0x10080E90,
    "worker: 縦(オブジェクト) 0x10081110": 0x10081110,
    "func_proc(フレーム)      0x10081370": 0x10081370,
    "worker: 横(フレーム)     0x10081490": 0x10081490,
    "worker: 縦(フレーム)     0x10081640": 0x10081640,
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    decompile_cli(dll_path, TARGETS, argv, region=REGION)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
