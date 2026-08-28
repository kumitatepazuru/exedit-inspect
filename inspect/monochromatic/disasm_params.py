"""`単色化` の全命令(1236バイト・8関数)に注釈を付けて出す。

`func_proc` は「`強さ` を Q12 に直す」「光色を YCbCr に分解する」
「2×2 でワーカーを選ぶ」の3つしかしない。ワーカーは4本とも同じ形で、
`スレッド分割 → 行ループ → 画素ループ → 1成分あたり4命令の lerp` である。
UI 側(`func_WndProc` / ラベル再構築 / `FILTER+0x58`)は `ライト` の
`0x1005c9c0` 系とほぼ同じ定型で、色ボタンが1つあるだけ。

読み方のメモ:

  * `mov dx, word ptr [...]` は edx の**下位16bitだけ**を書き換える。
    続く `sub edx, ebx` は32bit演算なので edx の上位は前の周回の残骸だが、
    書き戻しが `mov word ptr [...], dx` なので結果には影響しない。
  * `sar ebx, 0xc` が floor、`imul` の前の `movsx` が符号拡張 ――
    色差(負になりうる)でここを取り違えると
    [`integer_semantics.md`](../common/integer_semantics.md) の罠に落ちる。

Run via main.py:
    uv run main.py inspect/monochromatic/disasm_params.py
    uv run main.py inspect/monochromatic/disasm_params.py --only worker_obj_full
"""

import argparse

from tools.disasm import dump_range
from tools.pe_image import PEImage

RANGES = {
    "func_proc": (0x1006ABB0, 0xD8),
    "worker_obj_keep": (0x1006AC90, 0xB0),
    "worker_frame_keep": (0x1006AD40, 0xA4),
    "worker_obj_full": (0x1006ADF0, 0xD4),
    "worker_frame_full": (0x1006AED0, 0xC8),
    "func_WndProc": (0x1006AFA0, 0x68),
    "label_rebuild": (0x1006B010, 0x56),
    "filter_58": (0x1006B070, 0x14),
}

NOTES = {
    # ---------------------------------------------------------- func_proc
    0x1006ABB1: "esi = fp",
    0x1006ABB6: "eax = fp->track (int*)",
    0x1006ABB9: "edi = fp->ex_data ―― 4バイト、中身は色24bitだけ",
    0x1006ABBC: "ecx = track[0] = 強さ (生値 0..1000)",
    0x1006ABBE: "MSVC のマジックナンバー除算 /1000",
    0x1006ABC3: "強さ << 12 ―― 先に Q12 へ",
    0x1006ABC6: "imul は符号付き。0x10624dd3 は正なのでそのまま /1000",
    0x1006ABC8: "sar edx,6 ―― magic/shift の組で除数 1000",
    0x1006ABCD: "shr 31 + add = 負の商を0方向へ寄せる補正(ここでは常に 0)",
    0x1006ABD2: "g_strength = trunc(強さ*4096/1000)。強さ=1000 でちょうど 4096",
    0x1006ABD8: "edx = ex_data[0] = 0x00RRGGBB",
    0x1006ABDA: "sub_1006fed0(&g_y, &g_cb, &g_cr, color) ―― rgb_ycbcr.md §2",
    0x1006ABE5: "第1引数 = Y の書き込み先",
    0x1006ABE0: "第2引数 = Cb",
    0x1006ABDB: "第3引数 = Cr",
    0x1006ABEF: "al = fp->flag の下位バイト",
    0x1006ABF4: "bit5 (0x20) = オブジェクト効果か",
    0x1006ABF6: "クリアならフレームフィルタ側(6バイト/画素)へ",
    0x1006ABF8: "eax = fp->check (int*)",
    0x1006ABFB: "ecx = check[1] = 輝度を保持する",
    0x1006AC00: "0 なら Y も塗る側へ",
    0x1006AC0B: "ワーカー = 0x1006ac90(オブジェクト・保持ON)",
    0x1006AC10: "exec_multi_thread_func(worker, fp, fpip)",
    0x1006AC19: "常に return 1 ―― 早期 return は1つも無い",
    0x1006AC2A: "ワーカー = 0x1006adf0(オブジェクト・保持OFF)",
    0x1006AC53: "ワーカー = 0x1006ad40(フレーム・保持ON)",
    0x1006AC72: "ワーカー = 0x1006aed0(フレーム・保持OFF)",
    # -------------------------------------------------- worker_obj_keep
    0x1006AC93: "esi = thread_id",
    0x1006AC98: "edi = fpip",
    0x1006AC9F: "ebx = thread_num",
    0x1006ACA3: "ecx = *(fpip+0xB8) = オブジェクトの高さ",
    0x1006ACAD: "y_end = h*(tid+1)/thread_num ―― thread_split.md の定型",
    0x1006ACB7: "y_begin = h*tid/thread_num",
    0x1006ACBF: "担当行が空なら何もしない(高さ < thread_num のとき起こる)",
    0x1006ACC1: "edx = *(fpip+0xB4) = 幅",
    0x1006ACC7: "ecx = *(fpip+0xEC) = 行あたりの画素数(stride)",
    0x1006ACCD: "esi = *(fpip+0xAC) = オブジェクトのキャンバス",
    0x1006ACD6: "行頭 = base + y*stride*8 ―― 8バイト/画素",
    0x1006ACDF: "以降 [ecx-4] が画素先頭。つまり [ecx-2] = +2 = Cb",
    0x1006ACE2: "dx = Cb",
    0x1006ACE6: "次の画素へ(8バイト)",
    0x1006ACE9: "ebp = g_cb",
    0x1006ACF0: "ebx = (int16)Cb ―― 符号拡張",
    0x1006ACF3: "ebx = Cb - g_cb",
    0x1006ACF5: "× 強さ(Q12)",
    0x1006ACFC: "sar 12 = floor。**四捨五入でも0方向でもない**",
    0x1006ACFF: "Cb - floor(...) = ceil の lerp",
    0x1006AD01: "書き戻し(16bit)",
    0x1006AD05: "dx = Cr(+4)",
    0x1006AD22: "書き戻し。**アルファ(+6)は読みも書きもしない**",
    0x1006AD2E: "画素ループ",
    0x1006AD37: "行ループ",
    # ------------------------------------------------- worker_frame_keep
    0x1006AD53: "ecx = fpip->h(FILTER_PROC_INFO +0x10)―― フレーム版は素の SDK 構造体",
    0x1006AD6E: "edx = fpip->w (+0x0C)",
    0x1006AD71: "ecx = fpip->max_w (+0x14)",
    0x1006AD74: "esi = fpip->ycp_edit (+0x04)",
    0x1006AD7A: "×3 ... ",
    0x1006AD7D: "... ×2 = 6バイト/画素",
    0x1006AD86: "[ecx-4] が画素先頭 -> [ecx-2] = +2 = Cb",
    0x1006AD8D: "次の画素へ(6バイト)",
    # -------------------------------------------------- worker_obj_full
    0x1006AE43: "dx = Y(+0)―― 保持OFF だけがここを読む",
    0x1006AE49: "ebp = g_y。このグローバルの読み手は全部で2箇所しか無い",
    0x1006AE61: "Y の書き戻し",
    0x1006AE65: "dx = Cb(+2)",
    0x1006AE85: "dx = Cr(+4)",
    0x1006AEA2: "Cr の書き戻し。ここでもアルファは素通り",
    # ------------------------------------------------------ func_WndProc
    0x1006AFAF: "edi = fp->ex_data",
    0x1006AFAA: "WM_FILTER_COMMAND (0x702) 以外は無視",
    0x1006AFB4: "LOWORD(wParam) == 0x1e1b = ボタン押下(filter_registration.md §7)",
    0x1006AFC9: "table[0x80](fp+0xE4, 0) ―― 色ボタンの前置き。発光/グロー/ライトと同じ",
    0x1006AFD6: "table[0x6c](fp, ex_data, 2) = 色選択ダイアログ。**フラグ 2**",
    0x1006AFDE: "キャンセルなら何もしない",
    0x1006AFEC: "sub_1004a7e0(fp+0xE4, \"color\") ―― フィールド変更の通知",
    0x1006AFF3: "ボタンラベルを描き直す",
    0x1006AFFB: "return 1 = 再描画が要る",
    # ----------------------------------------------------- label_rebuild
    0x1006B01B: "cl = ex_data[2] = B",
    0x1006B01E: "dl = ex_data[1] = G",
    0x1006B024: "cl = ex_data[0] = R ―― COLORREF と同じ並び",
    0x1006B02C: "書式 'RGB ( %d , %d , %d )'(14箇所で共有)",
    0x1006B032: "wsprintfA",
    0x1006B03E: "table[0x4c](fp+0xE4, 5, 0) = check[0] のボタンの HWND",
    0x1006B05A: "SetWindowTextA",
    # --------------------------------------------------------- filter_58
    0x1006B079: "設定ウィンドウ更新 = ラベル再構築を呼ぶだけ",
    0x1006B081: "return 0",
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
