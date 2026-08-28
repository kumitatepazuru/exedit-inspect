"""`波紋` の3関数を angr で range 限定デコンパイルする。

エフェクト全体が `0x10082da0`〜`0x1008336c` の連続した1485バイトに収まって
いるので、CFG のウィンドウは固定で与えている。手前は `反転`、後ろは `シーン`。

波の式は全部 x87 なので、ワーカーの中身は
`/* unsupported instruction */` だらけになる ―― 式は
[`disasm_params.py`](disasm_params.py) の側にある。それでも次の3点は
デコンパイル結果だけで独立に確認でき、手読みの裏取りになる:

  * `func_proc` が `track[2] == 0` の1本だけで早期 return し、
    `g_10230968 = index[45] + track[0]*2 + 1` のように**中心を2倍+1**で
    作ってから `exec_multi_thread_func` を1回呼ぶだけであること。
  * ワーカーが `g_10230960` / `g_10230964` / `g_10230940` の3つを見て
    分岐し、片方の枝では **8バイトを2回の `mov` で丸ごとコピー**
    (双一次補間を通らない)していること。
  * 補間の4標本がすべて `x < 0 / x >= w / y < 0 / y >= h` の4条件で
    ガードされていること。

Run via main.py:
    uv run main.py inspect/ripple/decompile_ripple.py
    uv run main.py inspect/ripple/decompile_ripple.py --only worker
"""

from tools.decompile import decompile_cli

REGION = (0x10082D00, 0x10083400)

TARGETS = {
    "func_proc     0x10082da0": 0x10082DA0,
    "worker        0x10082eb0": 0x10082EB0,
    "func_WndProc  0x10083330": 0x10083330,
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    decompile_cli(dll_path, TARGETS, argv, region=REGION)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
