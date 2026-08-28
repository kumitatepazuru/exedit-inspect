"""`振動` の全3関数を angr で range 限定デコンパイルする。

エフェクト全体が `0x100804b0`〜`0x10080a50` の連続した1441バイトに収まって
いるので、CFG のウィンドウは `--span` から作らずに固定で与えている。後ろは
`ラスター` のオブジェクト版(`0x10080a60`)なので、はみ出しても遅くなるだけ。

角度の三角関数と Q12 化は x87 なので、angr は
`/* unsupported instruction */` としか言わない ―― 式は
[`disasm_params.py`](disasm_params.py) の側にある。それでも次の3点は
デコンパイル結果だけで独立に確認でき、手で読んだ制御フローの裏取りになる:

  * `func_proc` は `((a0->field_f0 * 16 ^ idx->field_120) * 16 ^ a0->field_ec)
    * 0x100 ^ a0->field_e4` を種にして `sub_100809e0` を呼ぶ ―― 種が
    `fp+0xF0` / `fpip+0x120` / `fp+0xEC` / `fp+0xE4` の4つだけでできている
    という読みの、命令並びに依らない裏付け。
  * 出口が2つあり、片方は `idx->field_bc` / `field_c0` / `field_c4` への
    加算だけ、もう片方は `field_4` / `field_8`(= `ycp_edit` / `ycp_temp`)を
    入れ替えてから `field_64` のテーブル経由で2回呼ぶだけ。**画素ループも
    `exec_multi_thread_func` も現れない。**
  * `sub_100809e0` の `for` が `n % 7 + 1` 回であること、`sub_10080990` が
    引数で割った剰余を返すことは、x87 が絡まないのでそのまま読める。

Run via main.py:
    uv run main.py inspect/vibration/decompile_vibration.py
    uv run main.py inspect/vibration/decompile_vibration.py --only prng
"""

from tools.decompile import decompile_cli

REGION = (0x10080400, 0x10080B00)

TARGETS = {
    "func_proc                      0x100804b0": 0x100804B0,
    "prng: 1ステップ (0x1000 で剰余) 0x10080990": 0x10080990,
    "prng: 種置き                   0x100809e0": 0x100809E0,
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    decompile_cli(dll_path, TARGETS, argv, region=REGION)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
