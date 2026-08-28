"""`画像ループ` の2関数を angr で range 限定デコンパイルする。

エフェクト全体が `0x1005a570`〜`0x1005b046` の連続した2775バイトに収まって
いるので、CFG のウィンドウは固定で与えている。手前は `グループ制御`、
後ろは `インターレース解除`。

このエフェクトは画素ループを持たず、浮動小数点も `fimul`/`fidiv` が数回
だけなので、angr の出力がほぼそのまま読める。確認できるのは:

  * オブジェクト版が `check[0]` で丸ごと2つに割れ、片方は
    `sub_1004b200` を `横回数×縦回数` 回呼んでから `return 0`、
    もう片方は `table[0x44]` の二重ループのあと `return 1` すること。
  * `idx->field_120` / `field_124`(サブオブジェクトの番号と総数)を
    読んでから掛け合わせて書き戻していること。
  * フレーム版が `field_c` / `field_10`(フレームの寸法)に一度も
    代入しないこと。

Run via main.py:
    uv run main.py inspect/image_loop/decompile_image_loop.py
    uv run main.py inspect/image_loop/decompile_image_loop.py --only フレーム
"""

from tools.decompile import decompile_cli

REGION = (0x1005A500, 0x1005B100)

TARGETS = {
    "func_proc(オブジェクト) 0x1005a570": 0x1005A570,
    "func_proc(フレーム)     0x1005ac70": 0x1005AC70,
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    decompile_cli(dll_path, TARGETS, argv, region=REGION)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
