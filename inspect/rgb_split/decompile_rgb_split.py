"""`色ずれ` の7関数を angr で range 限定デコンパイルする。

エフェクト全体が `0x100170a0`〜`0x10018120` の連続した4225バイトに収まって
いるので、CFG のウィンドウは固定で与えている(手前は `カラーキー`、後ろは
`拡散光`)。

`角度` の三角関数は x87 なので `func_proc` の前半は
`/* unsupported instruction */` になる ―― 式は
[`disasm_params.py`](disasm_params.py) 側にある。それでも次の4点は
デコンパイル結果だけで独立に確認でき、手読みの裏取りになる:

  * `func_proc` が **6つのグローバルを OR して 0 なら即 return 1** すること
    (`ずれ幅 = 0` の早期脱出)。
  * オブジェクト側が「パス1 → **矩形クリア** → パス2」の順であること
    ―― キャンバスを一度空にしてから3チャンネルを足し戻す形。
  * パス2 が同じ形のブロックを4つ持ち、4つ目だけが
    `4096 - g_1011ed88`(= `100% - 強さ`)で重み付けされていること。
  * 行末の正規化が `g_1011ed8c` の 0 / 非0 で2通りに割れること。

Run via main.py:
    uv run main.py inspect/rgb_split/decompile_rgb_split.py
    uv run main.py inspect/rgb_split/decompile_rgb_split.py --only worker_split
"""

from tools.decompile import decompile_cli

REGION = (0x10017000, 0x10018200)

TARGETS = {
    "func_proc      0x100170a0": 0x100170A0,
    "worker_to_rgb  0x10017390": 0x10017390,
    "worker_split   0x100174b0": 0x100174B0,
    "frame_to_rgb   0x10017b50": 0x10017B50,
    "frame_split    0x10017c60": 0x10017C60,
    "func_WndProc   0x10018080": 0x10018080,
    "filter_58      0x100180d0": 0x100180D0,
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    decompile_cli(dll_path, TARGETS, argv, region=REGION)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
