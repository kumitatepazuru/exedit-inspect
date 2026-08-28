"""`動画ファイル合成` の要所に注釈を付けて出す。

範囲は6つ ―― 動画を開く / 同期とループ再生 / 拡縮 / 敷き詰め /
モード分岐 / フレーム番号の計算。

読み方のメモ:

  * `fp` は `ebp`、`fpip` は `ebx`(`[esp+0x84]` から読む)。
  * 映像は **6バイト/画素**(`PIXEL_YC`)。`table[0x44]` のモード語の
    下位バイトが `0` なのはそのため([`blend_modes.md` §2](../common/blend_modes.md))。
  * 寸法は `画像ファイル合成` と同じく **Q12**。

Run via main.py:
    uv run main.py inspect/composite_video/disasm_params.py
    uv run main.py inspect/composite_video/disasm_params.py --only frame_number
"""

import argparse

from tools.disasm import dump_range
from tools.pe_image import PEImage

RANGES = {
    "open": (0x100053A0, 0x70),
    "sync": (0x100056A0, 0x80),
    "loop_play": (0x100055BC, 0x50),
    "tile": (0x10005900, 0xB0),
    "modes": (0x10005AAB, 0x70),
    "frame_number": (0x10005F50, 0xC0),
}

NOTES = {
    # -------------------------------------------------------------- open
    0x100053A5: "ebp = fp",
    0x100053AB: "ecx = fp->check",
    0x100053AE: "eax = fp->ex_data(284バイト)",
    0x100053B5: "check[1]",
    0x100053BA: "0 ならフラグ 0",
    0x100053BC: "cl = fp->flag",
    0x100053BF: "0x40000 = **アルファチャンネルを読み込む**",
    0x100053C7: "bit3 = オブジェクトそのものか",
    0x100053CA: "オブジェクトのときだけ 0x40000 が生きる",
    0x100053DC: "常に 0x10 を足す",
    0x100053E2: "sub_10004ea0(ex_data, flags, &info) ―― 動画を開く。**中身は未読**",
    0x100053EE: "開けなければ…",
    0x100053F8: "…`!(flag >> 3) & 1` ―― **オブジェクトだけ return 0**",
    0x10005407: "edx = fp+0xFC(トラックバーごとのアニメーション種別)",
    0x10005414: "再生位置 が区間内で動かないなら近道へ",
    0x1000541D: "check[0] = ループ再生",
    # -------------------------------------------------------------- sync
    0x100056D8: "同期オフ: 計算したフレーム番号をグローバルへ**書く**",
    0x100056EB: "eax = fp->check",
    0x100056EE: "check[1] = 動画ファイルの同期",
    0x100056F3: "オフならそのまま",
    0x100056F8: "オン: グローバルを**読む**",
    0x100056FF: "再生位置 + そのフレーム番号",
    0x10005703: "負なら何もしない",
    # --------------------------------------------------------- loop_play
    0x100055BC: "ecx = fp->check",
    0x100055BF: "check[0] = ループ再生",
    0x100055C2: "オフなら範囲チェックだけ",
    0x100055CB: "総フレーム数が 0 以下なら何もしない",
    # -------------------------------------------------------------- tile
    0x1000591B: "eax = fp->check",
    0x1000591E: "check[2] = ループ画像",
    0x10005923: "オフなら敷き詰めない",
    0x10005935: "table[0x44] mode=0x13000000 ―― **6バイト画素の単純コピー**",
    0x10005987: "負の座標を幅で畳む",
    0x100059BC: "同・高さ",
    0x10005A1E: "タイル1枚ぶんの転送",
    0x10005A92: "敷き詰め後は矩形をキャンバス全面へ",
    # ------------------------------------------------------------- modes
    0x10005AAF: "eax = ex_data + 0x118 = mode",
    0x10005AB8: "0 = 色情報を上書き",
    0x10005ABB: "1 = 輝度をアルファ値として上書き",
    0x10005ABE: "2 = 輝度をアルファ値として乗算。それ以外は何もしない",
    0x10005AC5: "ワーカー 0x10005df0",
    0x10005AE5: "ワーカー 0x10005c90",
    0x10005B05: "ワーカー 0x10005b20",
    # ------------------------------------------------------ frame_number
    0x10005F63: "eax = fp+0x64 の描画テーブル",
    0x10005F76: "table[0x10] ―― 先頭の区間を取る",
    0x10005F95: "table[0x04] ―― 区間の情報を埋める",
    0x10005FA9: "× 1000.0(再生速度の表示スケール戻し)",
    0x10005FC0: "table[0x04]",
    0x10005FC7: "table[0x08] ―― 次の区間へ",
    0x10005FF4: "区間の長さ × フレーム数 × レート / 1000 を足す",
    0x10006021: "× 0.01 ―― 再生位置(表示スケール100)を戻す",
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="disasm_params")
    parser.add_argument("--only", action="append", choices=sorted(RANGES),
                        help="この範囲だけ出す; 繰り返し可")
    args = parser.parse_args(argv or [])

    img = PEImage(dll_path)
    for label in (args.only or RANGES):
        start, size = RANGES[label]
        dump_range(img, start, size, label, annotations=NOTES)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
