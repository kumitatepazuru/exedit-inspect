"""`インターレース解除` の3関数を angr で range 限定デコンパイルする。

エフェクト全体が `0x1005b050`〜`0x1005b4fb` の連続した1196バイトに収まって
いる(手前は `画像ループ`、後ろは無関係な共有ルーチン、その先が `ライト`)ので、
CFG のウィンドウは固定で与えている。

このエフェクトは **x87 を1命令も持たない**ので `func_proc` は素直に読める
が、ワーカー2本の画素ループは **SSE2** なので angr は
`/* unsupported instruction */` を並べる。デコンパイル結果から取れるのは
「枠」だけで、式は [`disasm_params.py`](disasm_params.py) と
[`verify_interpolation.py`](verify_interpolation.py) 側にある。

それでも枠の部分は3点、独立の裏取りになる:

  * `func_proc` が `ex_data[0]` **1つだけ**で分岐すること ―― トラックバーも
    `fp->check[]` も読まない。`ex_data[0] == 2` だけが別ワーカーで、
    そのあとに `fpip+0xAC` と `fpip+0xB0` を**入れ替える**こと。
  * ワーカー2本とも、行ループに入る前に `tid == 0` と
    `tid == thread_num - 1` で**画像の上と下に1行ずつ複製を作る**こと
    (`rep movsd` の2ブロック)。3タップの縦フィルタが端で読む行の用意。
  * どちらのワーカーも `call` を持たない ―― だから
    [`tools.emulate`](../../tools/emulate.py) の `Sandbox` でそのまま
    実行して検算できる。

`func_proc` は入口 `0x1005b050` から `ret` が2つある形なので、angr が
片方の枝だけを関数として拾うことがある。その場合は
`--only worker` でワーカーだけを見るとよい。

Run via main.py:
    uv run main.py inspect/deinterlacing/decompile_deinterlacing.py
    uv run main.py inspect/deinterlacing/decompile_deinterlacing.py --only worker_field
"""

from tools.decompile import decompile_cli

REGION = (0x1005B000, 0x1005B600)

TARGETS = {
    "func_proc      0x1005b050": 0x1005B050,
    "worker_field   0x1005b0d0": 0x1005B0D0,
    "worker_blend   0x1005b3a0": 0x1005B3A0,
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    decompile_cli(dll_path, TARGETS, argv, region=REGION)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
