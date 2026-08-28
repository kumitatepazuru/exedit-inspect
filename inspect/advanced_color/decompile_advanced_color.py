"""`拡張色設定` の5関数を angr で range 限定デコンパイルする。

エフェクト全体が `0x10016a00`〜`0x10017093` の 1684 バイトに収まっていて、
**x87 が1命令も無い**ので、デコンパイル結果がそのまま読める。

手読みの裏取りとして次を確認できる:

  * `func_proc` が `fpip->flag & 0x400` の1本だけで早期 return し、
    やることが「3バイト書く」だけであること。
  * `find_target`(`0x10016a90`)が `lstrcmpA(name, "拡張色設定")` の
    結果で `"color"` と `"color2"` を選び分けること。
  * `func_WndProc` の `0x1e1b` ハンドラが `fp+0xF4` / `fp+0xF8` を
    色ダイアログへ渡すこと、`終了色` 側だけ `fp+0xFC` の
    `[0]` `[1]` `[3]` を見ていること。
  * ラベル張り替え(`0x10016e90`)が `table[0x4c]`(種別0 = トラックバー)と
    `table[0x50]`(範囲設定)を H/S/V と R/G/B で使い分けること。

Run via main.py:
    uv run main.py inspect/advanced_color/decompile_advanced_color.py
    uv run main.py inspect/advanced_color/decompile_advanced_color.py --only func_proc
"""

from tools.decompile import decompile_cli

REGION = (0x10016900, 0x10017100)

TARGETS = {
    "func_proc     0x10016a00": 0x10016A00,
    "find_target   0x10016a90": 0x10016A90,
    "func_WndProc  0x10016b00": 0x10016B00,
    "relabel       0x10016e90": 0x10016E90,
    "filter_58     0x10016ff0": 0x10016FF0,
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    decompile_cli(dll_path, TARGETS, argv, region=REGION)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
