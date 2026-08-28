"""`拡張色設定` の全命令(1684バイト・5関数)に注釈を付けて出す。

範囲は5つ ―― `func_proc` / 書き込み先の探索 / `func_WndProc` /
ラベル張り替え / `FILTER+0x58`。

読み方のメモ:

  * `func_proc` は MSVC の常套手段で**引数のスタックスロットをローカルに
    再利用する**。`mov [esp+0x1c], ecx` は「呼び出し元が置いた `fpip` の
    上に `R` を書く」で、`fp` はすでに `esi` にあるので壊れても困らない。
  * `fp+0xE4` は `HIWORD = エフェクトの通し番号 / LOWORD = オブジェクト番号`
    のパックされたハンドル。共有ルーチンはこれを整数として増減させる。
  * `neg ecx / sbb ecx, ecx / and ecx, 0x400` は「非0なら 0x400、0なら 0」の
    分岐なしイディオム。

Run via main.py:
    uv run main.py inspect/advanced_color/disasm_params.py
    uv run main.py inspect/advanced_color/disasm_params.py --only func_proc
"""

import argparse

from tools.disasm import dump_range
from tools.pe_image import PEImage

RANGES = {
    "func_proc": (0x10016A00, 0x90),
    "find_target": (0x10016A90, 0x66),
    "func_WndProc": (0x10016B00, 0x100),
    "relabel": (0x10016E90, 0x160),
    "filter_58": (0x10016FF0, 0xA4),
}

NOTES = {
    # ---------------------------------------------------------- func_proc
    0x10016A00: "eax = 第2引数 = fpip(`sub esp` の前なので +8 が第2引数)",
    0x10016A07: "ecx = fpip->flag",
    0x10016A09: "bit10(0x400)―― このエフェクトだけが見るビット",
    0x10016A0C: "立っていなければ何もせず return 1",
    0x10016A0F: "esi = fp",
    0x10016A18: "edx = fp+0xE4 = エントリのハンドル",
    0x10016A20: "書き込み先の3バイトを探す",
    0x10016A2C: "見つからなければ return 1(前の項目に color が無い場合)",
    0x10016A2E: "eax = fp->track",
    0x10016A31: "esi = fp->check",
    0x10016A37: "R を退避 ―― **呼び出し元が置いた fpip のスロットを再利用**",
    0x10016A3E: "G を退避(fp のスロット)",
    0x10016A45: "B を退避(自前のローカル)",
    0x10016A49: "check[0] = RGB⇔HSV",
    0x10016A4E: "オフなら変換せずそのまま",
    0x10016A62: "sub_1004d560(h, s, v, &r, &g, &b) ―― 共有の HSV→RGB",
    0x10016A6E: "書き込み先 +0 = R",
    0x10016A74: "+1 = G",
    0x10016A7B: "+2 = B",
    0x10016A80: "どの経路でも return 1",
    # -------------------------------------------------------- find_target
    0x10016A96: "1つ前のエントリ(HIWORD - 1)",
    0x10016AA0: "無ければ NULL",
    0x10016AA6: "ecx = \"拡張色設定\"(自分自身の登録名)",
    0x10016AAE: "そのエントリの登録名を引く",
    0x10016AB7: "lstrcmpA",
    0x10016ABF: "違う名前 = 普通のオブジェクト -> \"color\"",
    0x10016AC2: "同じ名前 = もう1つ 拡張色設定 -> さらに1つ前へ",
    0x10016AD2: "-> \"color2\"(終了色)",
    0x10016AD9: "-> \"color\"(開始色)",
    0x10016AE6: "呼び出し元へ対象のハンドルも返す",
    0x10016AEC: "sub_1004b070(エントリ, フィールド名, 3)= 3バイトへのポインタ",
    # ------------------------------------------------------- func_WndProc
    0x10016B06: "WM_FILTER_COMMAND 以外は無視",
    0x10016B1D: "0x1e14 = **対象の色が外から変わった**という通知",
    0x10016B28: "0x1e1a = チェックボックス変更",
    0x10016B31: "0x1e1b = ボタン押下",
    0x10016B48: "table[0x80](fp+0xE4, 0)―― 色ボタン共通の前置き",
    0x10016B53: "HIWORD = どちらのボタンか",
    0x10016B56: "1 = 開始色",
    0x10016B62: "ecx = check[0]",
    0x10016B6C: "非0なら -1、0なら 0",
    0x10016B6E: "-> 0x400 か 0",
    0x10016B74: "フラグ = 0x202 または 0x602",
    0x10016B64: "eax = *(fp+0xF4) = 区間開始側のトラックバー値 int[3]",
    0x10016B7D: "table[0x6c] 色ダイアログ ―― **ex_data ではなくここへ書かせる**",
    0x10016B89: "2 = 終了色",
    0x10016B93: "eax = *(fp+0xFC) = トラックバーごとのアニメーション種別",
    0x10016BA6: "**添字 3 ―― トラックバーは3本しか無い(+8 を飛ばしている)**",
    0x10016BAB: "3本とも 0(= 区間内で動かない)なら終了色は開けない",
    0x10016BB6: "種別 5 のトラックバーがあっても開けない",
    0x10016BD8: "edx = *(fp+0xF8) = 区間終了側の int[3]",
    0x10016BFB: "―― 0x1e1a: HIWORD が 0(= check[0])のときだけ",
    0x10016C09: "ラベルと範囲を張り替える",
    # ----------------------------------------------------------- relabel
    0x10016EA4: "check[0](RGB⇔HSV)が 0 か",
    0x10016EAA: "0 なら RGB 側(0x10016f3e)へ",
    0x10016EB0: "table[0x4c](fp+0xE4, 0, 0) ―― **種別0 = トラックバーのラベル**",
    0x10016EC0: "\"H\"",
    0x10016EE0: "\"S\"",
    0x10016F00: "\"V\"",
    # --------------------------------------------------------- filter_58
    0x10016FF9: "種別 3",
    0x10017005: "table[0x4c](fp+0xE4, 3, 0)",
    0x1001702B: "SetWindowPos ―― 位置を決め打ちする",
    0x10017038: "種別 4、添字 1(開始色ボタン)",
    0x1001700C: "ebx = SetWindowPos",
    0x1001708B: "戻り値 -42 ―― 設定ウィンドウの高さ調整とみられる(未確定)",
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
