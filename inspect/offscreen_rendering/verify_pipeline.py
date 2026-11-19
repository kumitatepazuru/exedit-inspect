"""`オフスクリーン描画` の**前後で**何が起きるか ―― オブジェクト描画
パイプライン `0x10049370` と、`標準描画` の描画ルーチン `0x10019160`、
カメラ補助 `0x10024530` の該当命令を1本ずつ照合する。

`verify_offscreen_state.py` / `verify_draw_object.py` は本体2関数を
実行して確かめたが、それだけでは「オフスクリーン描画のあと最終描画で
何が効くか」は半分しか決まらない。残り半分 ―― **誰が `+0xF8` bit1 を
立てるか**、**`+0x140`(合成モード)を誰が書くか**、**エフェクト列の中で
描画フィルタがいつ呼ばれるか** ―― はパイプライン側にあるので、ここで
命令単位の主張として固定する。

主張:

  1. **オブジェクトごとの初期化**(`0x1004949f`〜`0x100494f4`)。
     `+0xBC`〜`+0xE8` を 0、`+0xE0 = 0x10000`、`+0xB4 = +0xB8 = 0`、
     `+0xF4 = 0`、`+0xF8 &= 0xff0000`、`+0x140 = 0`。
     `オフスクリーン描画` が最後にやる初期化(`0x10048794`〜)は、
     **オブジェクトの描き始めの状態に戻す**のと同じ形である。

  2. **エフェクト列のループは `flag & 0x10` のフィルタを飛ばす**
     (`0x10049736`)。`標準描画` などの描画フィルタはループ内では呼ばれず、
     最後の描画 `0x10048320` の経路C で初めて呼ばれる。だから
     `オフスクリーン描画` が経路C を**途中で**呼ぶと、描画フィルタが
     **前倒しで**走ることになる。

  3. **`func_proc` が 1 以外を返すと、そのオブジェクトは描かれない**
     (`0x10049979` → `0x100499ea`、最終描画を通らずに return)。
     カメラ制御の state 3 で `オフスクリーン描画` が 0 を返すとき、
     自分で `0x10048320` を呼んでから 0 を返すのはこのため。

  4. **最終描画の直前にだけ `+0xF8 |= 2`**(`0x10049b4f`)。
     このビットが立っているときだけ、描画ルーチンは `+0x140` の合成モードを
     モード語へ OR する(`0x10048383` / `0x1004846e` / `0x100191ff`)。

  5. **`+0x140` を書くのは描画フィルタ自身**(`0x100191e7`、
     `標準描画` の `ex_data[0]` = 合成モード `<< 24` が第3引数で来る)。
     `+0xF8` bit1 が立っていないオフスクリーンの描画では、オブジェクトは
     **通常合成で透明なバッファへ描かれ**、合成モードは `+0x140` に
     残るだけ。`0x10048670` は `+0x140` に触らないので、最終描画
     (経路A)で初めてフレームに対して効く。

  6. **`上のオブジェクトでクリッピング` も同じ `0x10048670` を使う**
     (`0x10049a17`〜`0x10049b48`)。`fpip+0x128[レイヤー]` が 0 でなければ
     名前付きキャッシュ(`0x1004d7d0(-100, w, h, 0x40, fpip+0x11C, ...)`)を
     取ってから `0x10048670(fpip)` でフレーム大に描き直し、マスクを
     掛け合わせる(ワーカー `0x1005b600`/`0x1005b8a0`)か保存する
     (`0x1005b500`/`0x1005b7a0`)。

  7. **カメラ制御(Zバッファ有効)では `+0xF8` bit0 がモード語 `0x8000` に
     なる**(`0x1002462a`〜`0x10024638`)。描画ルーチンはこのビットを見ると
     経路A と**同じ式**で画面上の位置を計算する(`0x10019324`〜`0x1001935a`)。

  8. **`fpip->flag` bit4(`0x10`)= 選択中のオブジェクト、bit11(`0x800`)=
     そのマーカーを描かない。** 経路C はパイプラインと同じ判定で bit4 を
     立て直してから描画フィルタを呼ぶ。描画ルーチンは bit4 が立っていて
     bit11 が立っていないときだけ `table[0x24]` で 10×10 / 7×7 の四角を描く
     (編集画面の選択マーカーと推定)。`モーションブラー` が再入時に
     オフスクリーン描画へ渡す `0x800`([`モーションブラー` §7](../motion_blur/README.md)
     の未確定)は、**過去の時刻で描き直すときにマーカーを描かせない**ための
     ものと読める。

Run via main.py:
    uv run main.py inspect/offscreen_rendering/verify_pipeline.py
"""

from tools.disasm import disasm_range
from tools.filter_table import find
from tools.pe_image import PEImage

# (アドレス, 期待する命令, 意味)
EXPECT = {
    "1. オブジェクトごとの初期化(0x10049370)": [
        (0x1004949F, "mov ecx, 0xc", "12 dword"),
        (0x100494A6, "lea edi, [esi + 0xbc]", "fpip+0xBC から"),
        (0x100494B0, "rep stosd dword ptr es:[edi], eax", "0 で埋める"),
        (0x100494B2, "mov ebx, dword ptr [esi + 0xf8]", ""),
        (0x100494BA, "and ebx, 0xff0000", "+0xF8 は bit16〜23 だけ残す(bit0/1 は落ちる)"),
        (0x100494C2, "mov dword ptr [esi + 0xe0], 0x10000", "拡大率 = 1.0"),
        (0x100494CC, "mov dword ptr [esi + 0xb4], edi", "obj 幅 = 0"),
        (0x100494D2, "mov dword ptr [esi + 0xb8], edi", "obj 高 = 0"),
        (0x100494D8, "mov dword ptr [esi + 0xf4], edi", "8バイト画素"),
        (0x100494DE, "mov dword ptr [esi + 0xf8], ebx", ""),
        (0x100494F4, "mov dword ptr [esi + 0x140], edi", "合成モード = 0(通常)"),
    ],
    "2. エフェクト列のループは描画フィルタを飛ばす": [
        (0x1004972C, "mov ebp, dword ptr [eax*4 + 0x10187c98]", "枠のフィルタ"),
        (0x10049733, "mov ecx, dword ptr [ebp]", "fp->flag"),
        (0x10049736, "test cl, 0x10", "描画フィルタ(標準描画 ほか)か"),
        (0x10049739, "jne 0x1004997e", "→ 呼ばずに次の枠へ"),
        (0x1004993E, "call dword ptr [ebp + 0x30]", "それ以外の func_proc"),
    ],
    "3. func_proc が 1 以外ならそのオブジェクトは描かない": [
        (0x10049944, "mov edi, eax", ""),
        (0x10049979, "cmp edi, 1", ""),
        (0x1004997C, "jne 0x100499ea", "→ 0x100499ea で return(最終描画を通らない)"),
    ],
    "4. 最終描画の直前にだけ +0xF8 |= 2": [
        (0x10049B48, "mov edx, dword ptr [esi + 0xf8]", ""),
        (0x10049B4F, "or edx, 2", "「合成モードを使ってよい」"),
        (0x10049B52, "mov dword ptr [esi + 0xf8], edx", ""),
        (0x10049B58, "call 0x10048320", "最終描画"),
        (0x10048379, "test cl, 2", "経路A: bit1 なら"),
        (0x10048383, "mov eax, dword ptr [esi + 0x140]", "合成モードを"),
        (0x10048389, "or al, 5", "モード語へ"),
        (0x1004846E, "or eax, dword ptr [esi + 0x140]", "経路B も同じ"),
    ],
    "5. +0x140 を書くのは描画フィルタ自身(0x10019160)": [
        (0x1008A028, "mov eax, dword ptr [ecx + 0x4c]", "標準描画: ex_data"),
        (0x1008A02D, "shl eax, 0x18", "ex_data[0](合成モード)<< 24"),
        (0x1008A030, "or eax, 0x111", ""),
        (0x1008A038, "call 0x10019160", "描画ルーチンの第3引数"),
        (0x100191D8, "test ecx, 0x1000000", "+0xF8 bit24 が無ければ"),
        (0x100191E2, "and eax, 0xff000000", ""),
        (0x100191E7, "mov dword ptr [ebx + 0x140], eax", "**合成モードを +0x140 へ**"),
        (0x100191F6, "test cl, 2", "+0xF8 bit1 のときだけ"),
        (0x100191FF, "or eax, dword ptr [ebx + 0x140]", "自分の描画にも合成モードを使う"),
        (0x10019209, "cmp dword ptr [ebx + 0xf4], edi", "+0xF4 == 0(8バイト画素)なら"),
        (0x10019211, "or al, 1", "転送元 8B"),
        (0x10019217, "test byte ptr [ebx + 1], 1", "fpip->flag & 0x100 なら"),
        (0x1001921D, "or al, 2", "転送先 8B"),
    ],
    "6. 上のオブジェクトでクリッピング も 0x10048670 を使う": [
        (0x10049A17, "mov eax, dword ptr [esi + 0x128]", "レイヤーごとのクリッピング設定"),
        (0x10049A29, "cmp dword ptr [eax + ecx*4], 0", "[レイヤー] が 0 なら飛ばす"),
        (0x10049A49, "push -0x64", "名前付きキャッシュの ID = -100"),
        (0x10049A4B, "call 0x1004d7d0", "(-100, w, h, 0x40, fpip+0x11C, &既存)"),
        (0x10049A6D, "call 0x10048670", "**オフスクリーン描画と同じ本体**"),
        (0x10049A87, "test byte ptr [eax + ebx*4], 2", "bit1(推定): このレイヤーは切り抜かれる側"),
        (0x10049AA4, "push 0x1005b8a0", "(推定)マスクを掛ける(8B フレーム)"),
        (0x10049ABA, "push 0x1005b600", "マスクを掛ける(6B フレーム)"),
        (0x10049AE1, "call 0x10081f90", "保存済みマスクが無ければ全部消す"),
        (0x10049AF2, "test al, 1", "bit0(推定): 次のレイヤーのマスクになる側"),
        (0x10049B1D, "push 0x1005b7a0", "(推定)マスクを保存(8B)"),
        (0x10049B30, "push 0x1005b500", "マスクを保存(6B)"),
    ],
    "7. カメラ制御: +0xF8 bit0 → モード語 0x8000": [
        (0x1002461A, "mov ecx, dword ptr [edi]", "0x1013596c[cam]"),
        (0x1002461C, "cmp ecx, 1", "Zバッファ OFF(state 1)以外なら"),
        (0x10024623, "or eax, 0x400000", "Zバッファ"),
        (0x1002462A, "mov cl, byte ptr [ebx + 0xf8]", ""),
        (0x10024630, "test cl, 1", "オフスクリーン済みなら"),
        (0x10024635, "or ah, 0x80", "**モード語 |= 0x8000**"),
        (0x10019318, "mov ecx, dword ptr [esp + 0x1c]", "描画ルーチン側"),
        (0x1001931C, "test ch, ch", "0x8000 なら"),
        (0x10019324, "mov eax, dword ptr [ebx + 0xd4]", "x = c_div(w - c_div(D4,2048) - obj_w, 2)"),
        (0x10019348, "mov eax, dword ptr [esi]", "  + c_div(+0xBC, 4096)  ―― 経路A と同じ式"),
        (0x1001935A, "mov dword ptr [0x101ec878], edi", "画面上の x"),
        (0x100193BB, "mov dword ptr [0x101ec87c], edi", "画面上の y"),
    ],
    "8. fpip->flag 0x10 / 0x800(選択中オブジェクトのマーカー)": [
        (0x100485F9, "mov eax, dword ptr [esp + 0x18]", "経路C: 選択中のオブジェクトなら"),
        (0x100485FD, "or al, 0x10", "fpip->flag |= 0x10(パイプライン 0x100498a3〜 と同じ判定)"),
        (0x1001985F, "mov eax, dword ptr [ebx]", "0x10019160: fpip->flag"),
        (0x10019861, "test al, 0x10", "選択中で"),
        (0x10019869, "test ah, 8", "0x800 が立っていなければ"),
        (0x100198F0, "push 0xa", "10 x 10 の"),
        (0x10019903, "call dword ptr [eax + 0x24]", "(推定)編集用マーカーを描く table[0x24]"),
        (0x10019921, "test ah, 8", "7 x 7 のほうも 0x800 で止まる"),
        (0x1001999C, "call dword ptr [ecx + 0x24]", ""),
        (0x1006BD5C, "or ch, 8", "モーションブラー: 再入時だけ fpip->flag |= 0x800 にして"),
        (0x1006BD61, "call dword ptr [0x100b8c60]", "オフスクリーン描画を呼ぶ(戻ったら flag を元に戻し 0 を返す)"),
    ],
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    def insn_at(va):
        for insn, _ in disasm_range(img, va, 16, resolve=False):
            return f"{insn.mnemonic} {insn.op_str}"

    for section, rows in EXPECT.items():
        print(f"\n--- {section} ---")
        ok_all = True
        for va, want, note in rows:
            got = insn_at(va)
            ok = got == want
            ok_all &= ok
            mark = "" if ok else f"   !! 実際は {got!r}"
            print(f"  0x{va:08x}: {want:<44} {('<-- ' + note) if note else ''}{mark}")
        check(f"{len(rows)} 命令すべて期待どおり", ok_all)

    print("\n--- 5'. 標準描画 の ex_data[0] は合成モードのコンボ ---")
    r = find(img, "標準描画")[0]
    print(f"  標準描画 func_proc=0x{r.func_proc:08x} check[0]={r.check_names[:1]} ex_data_size={r.ex_data_size}")
    check("標準描画 の func_proc は 0x1008a020", r.func_proc == 0x1008A020)
    print("  合成モード13種(添字 = ex_data[0])の名前と式は blend_modes.md §3。")

    print("\n--- 1'. オフスクリーン描画の初期化とパイプラインの初期化の対応 ---")
    off = [f"{i.mnemonic} {i.op_str}" for i, _ in disasm_range(img, 0x10048794, 0x52, resolve=False)]
    want = ["mov ecx, 0xc", "xor eax, eax", "lea edi, [ebp + 0xbc]", "rep stosd dword ptr es:[edi], eax",
            "mov dword ptr [ebp + 0xe0], 0x10000", "mov dword ptr [ebp + 0xf4], 0"]
    for w in want:
        print(f"  {w:<40} {'あり' if w in off else 'なし'}")
    check("0x10048670 も 12 dword ゼロ埋め + 拡大率 0x10000 + +0xF4 = 0 を同じ形で持つ",
          all(w in off for w in want))
    print("  違いは3点: obj 幅/高を 0 ではなくフレームの w/h にする、+0xF8 は")
    print("  マスクせず bit0 を足す、+0x140(合成モード)には触らない。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
