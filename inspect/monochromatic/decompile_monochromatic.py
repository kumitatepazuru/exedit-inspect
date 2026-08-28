"""`単色化` の8関数を angr で range 限定デコンパイルする。

エフェクト全体が `0x1006abb0`〜`0x1006b083` の連続した1236バイトに収まって
いるので、CFG のウィンドウは固定で与えている(手前は `モノラル化`、
後ろは `モザイク`)。

このエフェクトは x87 を1命令も使わないので、**デコンパイル結果がそのまま
読める数少ない例**である。手読みの裏取りとして次を確認できる:

  * `func_proc` が `flag & 0x20` と `check[1]` の2分岐だけで4本のワーカーを
    選び、**早期 return が1つも無い**(どの枝も `return 1`)こと。
  * ワーカー4本が同じ形 ―― `thread_split.md` の担当行計算のあと、
    `(c - key) * g_101bad18 >> 12` を成分ごとに繰り返すだけであること。
  * `func_WndProc` が `0x702` / `0x1e1b` の2条件でしか動かないこと。

Run via main.py:
    uv run main.py inspect/monochromatic/decompile_monochromatic.py
    uv run main.py inspect/monochromatic/decompile_monochromatic.py --only worker_obj_keep
"""

from tools.decompile import decompile_cli

REGION = (0x1006AB00, 0x1006B100)

TARGETS = {
    "func_proc          0x1006abb0": 0x1006ABB0,
    "worker_obj_keep    0x1006ac90": 0x1006AC90,
    "worker_frame_keep  0x1006ad40": 0x1006AD40,
    "worker_obj_full    0x1006adf0": 0x1006ADF0,
    "worker_frame_full  0x1006aed0": 0x1006AED0,
    "func_WndProc       0x1006afa0": 0x1006AFA0,
    "label_rebuild      0x1006b010": 0x1006B010,
    "filter_58          0x1006b070": 0x1006B070,
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    decompile_cli(dll_path, TARGETS, argv, region=REGION)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
