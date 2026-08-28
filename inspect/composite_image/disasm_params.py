"""`画像ファイル合成` の要所に注釈を付けて出す。

範囲は6つ ―― `flag & 8` の分岐 / オブジェクト経路 / 拡縮 / 敷き詰め /
モード分岐 / ワーカー1本。

読み方のメモ:

  * `fp` は `ebp` に入っている。`fpip` は `[esp+0xb4]`(= `ebx`)。
  * 寸法は **Q12** で持つ(`<< 12` してから比較・除算し、最後に `sar 12`)。
  * `table[0x44]` のモード語は「下位バイト = 画素サイズのビット、
    上位バイト = ブレンド関数の添字」
    ([`blend_modes.md` §2](../common/blend_modes.md))。

Run via main.py:
    uv run main.py inspect/composite_image/disasm_params.py
    uv run main.py inspect/composite_image/disasm_params.py --only scale
"""

import argparse

from tools.disasm import dump_range
from tools.pe_image import PEImage

RANGES = {
    "dispatch": (0x1000D5E0, 0x40),
    "object_path": (0x1000D61D, 0x8C),
    "scale": (0x1000D7E8, 0x160),
    "tile": (0x1000DA08, 0x100),
    "modes": (0x1000DBBC, 0x60),
    "worker_color": (0x1000DCEC, 0xA0),
}

NOTES = {
    # ---------------------------------------------------------- dispatch
    0x1000D5E8: "ebp = fp",
    0x1000D5F1: "cl = fp->flag の下位バイト",
    0x1000D5F4: "eax = fp->ex_data",
    0x1000D5F7: "**bit3(0x08)= オブジェクトそのものか**",
    0x1000D5FE: "クリアなら 画像ファイル合成 の経路へ",
    0x1000D604: "ex_data + 4 = file(パス文字列)",
    0x1000D60B: "空文字列なら…",
    0x1000D613: "…**return 0**(オブジェクトを描かせない)",
    # ------------------------------------------------------- object_path
    0x1000D630: "table[0x38](NULL, path, &w, &h, 0, 0) ―― サイズだけ取る",
    0x1000D636: "1 以外なら読み込み失敗",
    0x1000D64C: "最大キャンバス幅",
    0x1000D65A: "最大キャンバス高",
    0x1000D661: "どちらか超えるなら縮小経路へ",
    0x1000D681: "table[0x38](*(fpip+0xAC), path, ...) ―― そのまま読む",
    0x1000D6C2: "sub_1001afc0(fp+0xE4, fpip, 0x6010, &buf)―― 縮小読み込み。**中身は未読**",
    0x1000D71E: "fpip+0xD4 に中心のずれ(Q12)",
    0x1000D770: "同・縦",
    0x1000D7C6: "*(fpip+0xB4) = 幅",
    0x1000D7CC: "*(fpip+0xB8) = 高さ",
    0x1000D7D2: "*(fpip+0xF4) = 0",
    # ------------------------------------------------------------- scale
    0x1000D7E8: "―― ここから 画像ファイル合成 の経路",
    0x1000D7F0: "パスが空なら何もせず return 1",
    0x1000D7F9: "**track[2](拡大率)== 1000 か**",
    0x1000D822: "等倍: *(fpip+0xB0) へ直接読む",
    0x1000D850: "等倍でない: 共有スクラッチ [0x101a5328] へ読む",
    0x1000D875: "w << 12",
    0x1000D878: "拡大率",
    0x1000D885: "× 0.001",
    0x1000D88B: "dw(Q12)",
    0x1000D8A7: "同・dh",
    0x1000D8BF: "最大幅を超えるか",
    0x1000D8C9: "超えたらアスペクト比を保って縮める",
    0x1000D8F7: "同・縦",
    0x1000D91E: "下限 1画素",
    0x1000D92B: "同",
    0x1000D9D8: "table[0x48] 矩形クリア(拡縮先を空にする)",
    0x1000D9FA: "table[0x58] 画像の縮小 ―― `画像ループ` と共有",
    # -------------------------------------------------------------- tile
    0x1000DA0D: "矩形 left = track[0] = X",
    0x1000DA18: "矩形 top = track[1] = Y",
    0x1000DA25: "矩形 right = X + dw",
    0x1000DA33: "矩形 bottom = Y + dh",
    0x1000DA39: "check[0] = ループ画像",
    0x1000DA67: "table[0x44] mode=0x13000003 ―― 対バッファを単純コピーで埋める",
    0x1000DA82: "負の X を dw で畳む",
    0x1000DAA9: "同・Y",
    0x1000DB55: "table[0x44] で1枚ずつ敷き詰める",
    0x1000DB9D: "敷き詰め後は矩形をキャンバス全面に置き換える",
    # ------------------------------------------------------------- modes
    0x1000DBC0: "edx = ex_data.mode",
    0x1000DBC2: "0..4 以外は何もしない",
    0x1000DBCB: "5エントリのジャンプ表(0x1000dc78)",
    0x1000DBD2: "前方から合成 ―― 通常合成(添字 0)",
    0x1000DBD6: "後方から合成 ―― dst over src(添字 0x12)",
    0x1000DBF6: "table[0x44](dst=*(fpip+0xAC), X, Y, src=*(fpip+0xB0), 0, 0, w, h, 0, mode)",
    0x1000DC16: "色情報を上書き",
    0x1000DC39: "輝度をアルファ値として上書き",
    0x1000DC5C: "輝度をアルファ値として乗算",
    # ------------------------------------------------------ worker_color
    0x1000DCEC: "ecx = *(fpip+0xAC) の行頭",
    0x1000DCF2: "矩形 top",
    0x1000DCFC: "行が矩形の上なら行ごと飛ばす",
    0x1000DD02: "矩形 bottom",
    0x1000DD19: "esi = *(fpip+0xB0) の対応する行",
    0x1000DD22: "矩形 left が負なら…",
    0x1000DD2E: "…読み出し位置をずらす",
    0x1000DD3B: "**矩形の左側はアルファ 0**",
    0x1000DD4B: "矩形 right まで",
    0x1000DD53: "src.y",
    0x1000DD5A: "src.cb",
    0x1000DD62: "src.cr ―― **アルファは書かない**",
    0x1000DD8D: "**矩形の右側もアルファ 0**",
    0x1000DDA3: "行ごと外れた場合もアルファ 0",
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
