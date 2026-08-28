"""`極座標変換` の2関数を angr で range 限定デコンパイルする。

エフェクト全体が `0x100748a0`〜`0x10075299` の連続した2554バイトに収まって
いるので、CFG のウィンドウは固定で与えている。手前は `図形` の
`func_WndProc`、後ろは無関係なコード。

座標の計算はすべて x87 なので、ワーカーの中身は
`/* unsupported instruction */` だらけになる ―― 式は
[`disasm_params.py`](disasm_params.py) の側にある。それでも次の3点は
デコンパイル結果だけで独立に確認でき、手読みの裏取りになる:

  * `func_proc` が `return 0` する枝を2つ持ち、最後に
    `idx->field_b4` と `field_b8` に**同じ値**を書き、`field_d4`/`field_d8`
    を 0 で潰してから `return 1` すること。
  * ワーカーが `g_101e48ec`(= 2R)で行を割ってスレッド分割し、
    `g_101e48c8`(= w)で列を割って巻き付けていること。
  * 標本数の比較 `> 0x101` で経路が2つに割れ、片方が長い平均ループを
    持つこと。

Run via main.py:
    uv run main.py inspect/polar_coordinate_transform/decompile_polar.py
    uv run main.py inspect/polar_coordinate_transform/decompile_polar.py --only worker
"""

from tools.decompile import decompile_cli

REGION = (0x10074800, 0x10075300)

TARGETS = {
    "func_proc  0x100748a0": 0x100748A0,
    "worker     0x10074ac0": 0x10074AC0,
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    decompile_cli(dll_path, TARGETS, argv, region=REGION)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
