"""`ミラー` の6関数を angr で range 限定デコンパイルする。

エフェクト全体が `0x1006a140`〜`0x1006aac0` の連続した2433バイトに収まって
いるので、CFG のウィンドウは固定で与えている。前は `モノラル化`
(`0x1006aad0`)ではなく `マスク`(`0x10069870`)側、後ろは `モノラル化` で、
どちらもはみ出しても得るものが無い。

このエフェクトは浮動小数点を1命令も使わないので、angr の出力が
`/* unsupported instruction */` で潰れない ―― 解析済みでは
[`カラーキー`](../color_key/README.md) と同じ性質で、デコンパイル結果が
そのまま読める数少ない例である。確認できるのは:

  * `func_proc` の4分岐が `switch (ex_data[0])` として復元され、4つの分岐が
    同じ形(上限チェック → 減衰の割り算 → `return 0` の出口 → 境目調整の
    クランプ → `table` 呼び出し → ワーカー → 中心補正 → 寸法を2倍)を
    持つこと。
  * ワーカーが `idx->field_ac` を8バイト刻みで歩き、`field_0`/`field_2`/
    `field_4` は素通し、`field_6` にだけ `* 係数 >> 12` を掛けること。
  * `FILTER+0x58` が `SendMessageA` と `SetWindowTextA` を1回ずつ呼ぶこと。

Run via main.py:
    uv run main.py inspect/mirror/decompile_mirror.py
    uv run main.py inspect/mirror/decompile_mirror.py --only worker
"""

from tools.decompile import decompile_cli

REGION = (0x1006A000, 0x1006AB00)

TARGETS = {
    "func_proc          0x1006a140": 0x1006A140,
    "worker: 上側       0x1006a680": 0x1006A680,
    "worker: 下側       0x1006a790": 0x1006A790,
    "worker: 左側       0x1006a8a0": 0x1006A8A0,
    "worker: 右側       0x1006a990": 0x1006A990,
    "FILTER+0x58        0x1006aa70": 0x1006AA70,
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    decompile_cli(dll_path, TARGETS, argv, region=REGION)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
