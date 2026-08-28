"""`動画ファイル合成` の5関数を angr で range 限定デコンパイルする。

`動画ファイル`(オブジェクト)と共有する `0x100053a0`〜`0x10006079` の
3290 バイトが対象。`func_WndProc`(`0x10006080`)と `FILTER+0x58`
(`0x10006bc0`)はこの外にあるので、必要なら `--only` で足すこと。

再生位置の計算は x87 なので `/* unsupported instruction */` になる ――
式は [`disasm_params.py`](disasm_params.py) 側にある。それでも次の4点は
デコンパイル結果だけで独立に確認でき、手読みの裏取りになる:

  * `func_proc` が「動画を開く → フレーム番号 → 拡縮 → 敷き詰め →
    `ex_data.mode` の3分岐」の順であること。
  * 動画が開けなかったときの戻り値が `!(fp->flag >> 3) & 1` という
    ビット演算で作られていること(= オブジェクトだけ 0 を返す)。
  * `sub_10005f50` が `table[0x10]` で先頭区間を取り、`table[0x08]` で
    次へ進む while ループになっていること。
  * 3ワーカーが `fpip->ycp_temp` を 6 バイト刻みで読み、
    `*(fpip+0xAC)` を 8 バイト刻みで書くこと。

Run via main.py:
    uv run main.py inspect/composite_video/decompile_composite_video.py
    uv run main.py inspect/composite_video/decompile_composite_video.py --only frame_number
"""

from tools.decompile import decompile_cli

REGION = (0x10005300, 0x10006200)

TARGETS = {
    "func_proc      0x100053a0": 0x100053A0,
    "worker_color   0x10005b20": 0x10005B20,
    "worker_a_set   0x10005c90": 0x10005C90,
    "worker_a_mul   0x10005df0": 0x10005DF0,
    "frame_number   0x10005f50": 0x10005F50,
    "func_WndProc   0x10006080": 0x10006080,
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    decompile_cli(dll_path, TARGETS, argv, region=REGION)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
