"""`特定色域変換` の要所に注釈を付けて出す。

範囲は6つ:

  * `func_proc`          ―― `status` ガードと `境界補正` の2分岐、全53命令
  * `worker_key`         ―― 直接ワーカーの前半(スレッド分割とキー色の前処理)
  * `worker_pixel`       ―― 直接ワーカーの画素ループ(距離 → 変換)
  * `border_setup`       ―― パス3 の伸張定数 `A`/`B` を作る12命令
  * `border_apply`       ―― パス3 のフェーズ2の末尾(ぼかし → 伸張 → アルファ倍)
  * `func_WndProc`       ―― スポイト2つの起動と結果の受け取り

読み方のメモ:

  * `fild cr; fild cb; fpatan` は `atan2(cr, cb)`。x87 の `fpatan` は
    `ST(1)/ST(0)` の逆正接を取るので、**後から積んだほうが分母**になる。
  * `movsx eax, si` が色相差を `int16` に切り詰めるところ。定数
    `65536/(2π)` のおかげでこれがそのまま「円周上の短いほうの距離」になる
    ([`クロマキー` §4](../chroma_key/README.md))。
  * `sar` は floor、`idiv` は0方向切り捨て。このエフェクトは同じ式の中で
    両方を使う([`integer_semantics.md`](../common/integer_semantics.md))。

Run via main.py:
    uv run main.py inspect/convert_gamut/disasm_params.py
    uv run main.py inspect/convert_gamut/disasm_params.py --only worker_pixel
"""

import argparse

from tools.disasm import dump_range
from tools.pe_image import PEImage

RANGES = {
    "func_proc": (0x10015480, 0xB8),
    "worker_key": (0x10015540, 0xB9),
    "worker_pixel": (0x10015619, 0x142),
    "border_setup": (0x10015B43, 0x38),
    "border_apply": (0x10015BEC, 0x66),
    "func_WndProc": (0x10016020, 0x15A),
}

NOTES = {
    # ---------------------------------------------------------- func_proc
    0x10015485: "eax = fp->ex_data(16バイト)",
    0x10015488: "ex_data+6 = 変換前の色の status。1 = 取得済み",
    0x1001548D: "**取得済みでなければ何もせず return 1**",
    0x10015493: "ecx = fp->track",
    0x10015496: "eax = track[2] = 境界補正",
    0x1001549B: "0 なら直接ワーカー1本だけ",
    0x100154A4: "edx = *(fpip+0xB0) = 対バッファ",
    0x100154AF: "g_mapA = 対バッファの先頭",
    0x100154B5: "eax = *(fpip+0xEC) = 行あたりの画素数",
    0x100154BB: "× *(fpip+0xB8) = 高さ",
    0x100154CB: "g_mapB = 対バッファ + stride*h*2 ―― 16bit マップ2枚を並べる",
    0x100154D7: "g_r = 境界補正",
    0x100154DC: "2r+1",
    0x100154E0: "g_kw = カーネル幅",
    0x100154E9: "パス1(距離マップ)",
    0x100154F9: "パス2(垂直ボックス平均、列分割)",
    0x10015509: "パス3(水平ボックス平均 + 伸張 + 変換)",
    0x10015512: "常に return 1",
    0x10015523: "境界補正 = 0 の直接ワーカー",
    0x10015531: "status != 1 の出口もここ。**return 1 なので後続のエフェクトは走る**",
    # ------------------------------------------------------- worker_key
    0x1001554E: "esi = fp->ex_data",
    0x10015551: "ecx = *(fpip+0xB8) = 高さ",
    0x10015562: "y_begin = h*tid/thread_num",
    0x10015572: "edi = 変換前の色の Cr(ex_data+4)",
    0x10015576: "esi = 同 Cb(ex_data+2)",
    0x1001557B: "y_end = h*(tid+1)/thread_num",
    0x10015587: "st0 = Cr",
    0x1001558B: "st0 = Cb、st1 = Cr",
    0x1001558F: "atan2(Cr, Cb)",
    0x10015595: "× 65536/(2π) = 16bit の2進角へ",
    0x1001559B: "_ftol(0方向切り捨て)→ key_hue",
    0x100155A7: "|Cr|",
    0x100155B0: "|Cb|",
    0x100155B4: "key_sat = max(|Cb|, |Cr|) ―― チェビシェフノルム",
    0x100155C6: "**クロマキー には無いクランプ**:",
    0x100155C8: "key_sat が 0 なら 1 にする(あとで除数になるため)",
    0x100155DB: "ecx = track[0] = 色相範囲",
    0x100155DD: "eax = track[1] = 彩度範囲",
    0x100155E0: "× key_sat",
    0x100155E5: "sat_range = (彩度範囲 * key_sat) >> 8 ―― キー色の彩度に対する割合",
    0x100155F0: "hue_range = 色相範囲 << 7(256 で半周 = 判定無効)",
    # ----------------------------------------------------- worker_pixel
    0x10015616: "行頭 = *(fpip+0xAC) + y*stride*8",
    0x10015627: "ebx = 画素の Cr",
    0x1001562B: "ebp = 画素の Cb",
    0x1001563F: "atan2(Cr, Cb)",
    0x10015647: "hue",
    0x1001565E: "sat = max(|Cb|, |Cr|)",
    0x10015670: "hue - key_hue",
    0x10015672: "**int16 へ切り詰め = 円周上の短いほうの距離**",
    0x1001567E: "dh = |Δhue|",
    0x10015689: "ds = |sat - key_sat|",
    0x1001568F: "dh > hue_range?",
    0x10015695: "d = dh - hue_range",
    0x1001569B: "ds > sat_range?",
    0x100156A1: "d += 8 * (ds - sat_range) ―― **彩度側は8倍の重み**",
    0x100156A4: "d >= 4096 なら",
    0x100156AA: "この画素には一切触らない",
    0x100156B5: "w = 4096 - d",
    0x100156B7: "Cb * d",
    0x100156BA: "変換後の色の Cb(ex_data+0xA)",
    0x100156C6: "sar 12 = floor",
    0x100156C9: "Cb を書き戻す",
    0x100156CD: "変換後の色の Cr(ex_data+0xC)",
    0x100156DD: "Cr を書き戻す",
    0x100156E7: "key_sat - sat",
    0x100156E9: "<< 12",
    0x100156ED: "idiv = 0方向切り捨て(sar とは違う)",
    0x100156F1: "t = max(d, (key_sat-sat)*4096/key_sat)",
    0x100156F5: "ebx = 画素の Y",
    0x100156F8: "ebp = 変換前の色の Y",
    0x100156FB: "eax = 変換後の色の Y",
    0x100156FF: "画素が変換前の色より暗いか",
    0x10015707: "暗ければ target = dst_y * y / src_y(陰影を残す)",
    0x10015718: "y' = (target*(4096-t) + y*t) >> 12",
    0x1001571B: "Y を書き戻す。**アルファ(+6)には触らない**",
    0x10015727: "次の画素(8バイト)",
    # ----------------------------------------------------- border_setup
    0x10015B43: "ebx = g_r = 境界補正",
    0x10015B4F: "4096 / r(0方向切り捨て)",
    0x10015B5C: "A = 4096 - 4096/r",
    0x10015B65: "保存",
    0x10015B69: "(4096/r) * r",
    0x10015B73: "B = 4096 - (4096/r)*r = 4096 mod r",
    0x10015B77: "保存。border_correction.md §2 と同じ2定数",
    # ----------------------------------------------------- border_apply
    0x10015BEC: "フェーズ2 は無条件に kw - r = r+1 回回る(overrun の元)",
    0x10015C03: "先行サンプルを足す",
    0x10015C0F: "除数は常にカーネル幅 2r+1",
    0x10015C1B: "元マップ(ぼかす前)を読む",
    0x10015C1E: "v = blur * 元マップ",
    0x10015C21: ">> 12",
    0x10015C24: "v == 0 ならそのまま t = 0(= 完全に変換)",
    0x10015C2E: "v - A",
    0x10015C30: "× r",
    0x10015C33: "+ B ―― コントラスト伸張",
    0x10015C39: "0 以下なら t = 0 へ",
    0x10015C3F: "**画素のアルファを読む**(クロマキー では書く側)",
    0x10015C43: "t = alpha * t",
    0x10015C46: ">> 12 ―― 半透明ほど変換が強くなる",
    0x10015C49: "t >= 4096 なら画素に触らない",
    # ------------------------------------------------------ func_WndProc
    0x1001602B: "WM_FILTER_COMMAND 以外は無視",
    0x10016044: "0x1e1b = ボタン押下",
    0x10016054: "0x1e1d(= 0x1e1b+2)= スポイトの結果通知",
    0x1001605C: "lParam = 取得した PIXEL_YC(キャンセルなら NULL)",
    0x10016064: "1本目が「取得待ち」なら",
    0x10016080: "色を書き込んで status = 1",
    0x10016086: "2本目も同様(status2 は +0xE)",
    0x100160BC: "キャンセル: 待ち状態を 0 に戻すだけ",
    0x100160F3: "table[0x80](fp+0xE4, 0) ―― ボタン共通の前置き",
    0x100160FC: "HIWORD(wParam) = どちらのボタンか",
    0x10016118: "table[0x68] = スポイトの起動",
    0x1001611B: "status = 2(取得待ち)",
    0x10016128: "もう一度押すと table[0x68](0,0) で取り消し",
    0x10016163: "ボタンラベルを2つとも書き直す",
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
