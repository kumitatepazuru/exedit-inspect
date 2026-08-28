"""`特定色域変換` の8関数を angr で range 限定デコンパイルする。

エフェクト全体が `0x10015480`〜`0x100162b3` の連続した3636バイトに収まって
いるので、CFG のウィンドウは固定で与えている(手前は `色調補正`、後ろは
`カラーキー`)。

色相角は x87 なので `/* unsupported instruction */` になる ―― 式は
[`disasm_params.py`](disasm_params.py) 側にある。それでも次の4点は
デコンパイル結果だけで独立に確認でき、手読みの裏取りになる:

  * `func_proc` が `ex_data` の `+6` を 1 と比べる1本だけで早期 return し、
    `track[2]`(`境界補正`)の 0 / 非0 で「ワーカー1本」と「3本連続」に
    割れること。
  * 3パス側が `g_1011ecfc` / `g_1011ed00` の**2枚のマップ**を使い分け、
    どちらも `*(fpip+0xB0)` から作られていること。
  * パス3 の末尾が `(v - A) * r + B` → **画素の `+6`(アルファ)との積**
    という順で、アルファへの代入がどこにも無いこと。
  * `func_WndProc` が `ex_data` の `+6` と `+0xE` という**2つの status** を
    別々に見ていること。

Run via main.py:
    uv run main.py inspect/convert_gamut/decompile_convert_gamut.py
    uv run main.py inspect/convert_gamut/decompile_convert_gamut.py --only worker
"""

from tools.decompile import decompile_cli

REGION = (0x10015400, 0x10016400)

TARGETS = {
    "func_proc     0x10015480": 0x10015480,
    "worker        0x10015540": 0x10015540,
    "border_pass1  0x10015760": 0x10015760,
    "border_pass2  0x10015930": 0x10015930,
    "border_pass3  0x10015ad0": 0x10015AD0,
    "func_WndProc  0x10016020": 0x10016020,
    "label_rebuild 0x10016180": 0x10016180,
    "filter_58     0x100162a0": 0x100162A0,
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    decompile_cli(dll_path, TARGETS, argv, region=REGION)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
