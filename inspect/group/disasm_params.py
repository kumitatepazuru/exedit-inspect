"""`グループ制御` のパラメータが内部値になるまでを、命令に注釈を付けて読む。

対象は3つ:

  * `func_proc`(`0x1005a4c0`)―― `flag & 0x80` と `0x10019160(fp, fpip, 0x95d)` だけ
  * `0x1005a120` ―― 鎖をたどり、トラック7本を Q12 / Q16 にして行列関数へ渡す
  * `0x100383c0` ―― `対象レイヤー数` から範囲の排他的終端を作る

式そのものの検算は `verify_transform_params.py`(Unicorn で5004通り + 全域の総当たり)と
`verify_ui_range.py`(`0x100383c0` の実走)。ここは「その式がどの命令か」を示す。

`0x1005a120` の中で x87 が使う定数は3つだけ:

    0x1009a508  409.6               = 4096 / 10    (X/Y/Z: 表示スケール 10 → Q12)
    0x1009a440  6.5536              = 65536 / 10000(拡大率: 100.00% → Q16)
    0x1009a3d8  1.8204444444444445  = 65536 / 36000(回転: 0.01度 → Q16)

Run via main.py:
    uv run main.py inspect/group/disasm_params.py
"""

from tools.disasm import dump_range
from tools.pe_image import PEImage

NOTES = {
    # func_proc
    0x1005A4C0: "eax = fpip",
    0x1005A4C4: "flag の下位バイトの符号 = flag & 0x80(借り物の列の途中)",
    0x1005A4C9: "→ return 1(素通し)",
    0x1005A4CF: "mode = 0x95d",
    0x1005A4D5: "fp(読まずに渡すだけ)",
    0x1005A4DA: "0x10019160(fp, fpip, 0x95d) ―― 操作点の用意",
    0x1005A4E2: "return 0(自分の列はここで打ち切る)",
    # 0x1005a120: 入口
    0x1005A123: "layer",
    0x1005A127: "table = fpip+0x134",
    0x1005A12E: "g = table[layer]",
    0x1005A137: "NULL でなければ続ける",
    0x1005A139: "return 0(グループの配下ではない)",
    0x1005A143: "0x10065570 の第8引数 &グループ制御 を先積み",
    0x1005A148: "第7引数 7(トラック本数)",
    0x1005A14D: "0x1002b0d0(g) = オブジェクトの通し番号(1引数、残り4つは次の呼び出し用)",
    0x1005A152: "subframe",
    0x1005A159: "raw = スタック上の int[7]",
    0x1005A15E: "frame",
    0x1005A165: "0x10065570(raw, frame, subframe, 番号, 0, 0, 7, &グループ制御) = 時刻での値",
    # X
    0x1005A16A: "raw[0] = X [0.1px]",
    0x1005A176: "X == 10 なら",
    0x1005A17A: "0x1000(1.0 px の近道。式でも同じ値)",
    0x1005A185: "X",
    0x1005A189: "* 409.6",
    0x1005A18F: "_ftol(0方向切り捨て)",
    0x1005A1AB: "out[0] = X(Q12)",
    # Y
    0x1005A1B5: "Y",
    0x1005A1B9: "* 409.6",
    0x1005A1CC: "out[1] = Y(Q12)",
    # Z
    0x1005A1DD: "Z",
    0x1005A1E1: "* 409.6",
    0x1005A1FD: "out[2] = Z(Q12)",
    # 拡大率
    0x1005A1F8: "拡大率 == 10000(100.00%)なら",
    0x1005A202: "0x10000",
    0x1005A209: "拡大率",
    0x1005A20D: "* 6.5536",
    0x1005A226: "out[9] = 拡大率(Q16)",
    0x1005A229: "out[11] = 0(透明度の枠)",
    0x1005A22C: "out[10] = 0(縦横比の枠)",
    # 回転
    0x1005A21E: "36000",
    0x1005A224: "X軸回転 idiv 36000 → edx = 剰余(符号は被除数に従う)",
    0x1005A22F: "剰余 == 36000 なら 0x10000(剰余は ±35999 までなので到達しない)",
    0x1005A23E: "剰余",
    0x1005A242: "* 65536/36000",
    0x1005A25B: "out[3] = X軸回転(Q16)",
    0x1005A259: "Y軸回転 idiv 36000",
    0x1005A28A: "out[4] = Y軸回転(Q16)",
    0x1005A288: "Z軸回転 idiv 36000",
    0x1005A2B3: "out[5] = Z軸回転(Q16)",
    0x1005A2BB: "out[6..8] = 0(中心の枠)",
    0x1005A2AF: "push 拡大率",
    0x1005A2B2: "push Z軸回転",
    0x1005A2BA: "push Y軸回転",
    0x1005A2C8: "push X軸回転",
    0x1005A2C9: "push Z",
    0x1005A2CA: "push Y",
    0x1005A2CB: "push X",
    0x1005A2CC: "0x1007eb50(X, Y, Z, rx, ry, rz, 拡大率) = 行列をこのグループでリセット",
    # 親
    0x1005A2DE: "g のレイヤー(g+0x5C0)",
    0x1005A2E4: "g = table[g のレイヤー] = 親",
    0x1005A2E9: "NULL なら終わり",
    0x1005A2FD: "親の通し番号",
    0x1005A315: "親の時刻での値(以下同じ変換)",
    0x1005A487: "0x1007ed00(…) = 親を外側から合成",
    0x1005A48C: "親のレイヤー",
    0x1005A499: "さらに親",
    0x1005A49E: "あれば繰り返す",
    0x1005A4A7: "return 1",
    # 0x100383c0
    0x100383C4: "obj->flag & 0x100000(範囲を持つ制御オブジェクト)",
    0x100383CA: "無ければ 100",
    0x100383CC: "obj+0x50 = 中間点の先頭の添字(負なら自分)",
    0x100383E1: "先頭オブジェクト",
    0x100383E4: "ex_data の位置(+0x4B8)",
    0x100383EF: "&ex_data[0] = [0x101e0fa8] + 位置 + 4",
    0x100383F3: "n = ex_data[0](対象レイヤー数)",
    0x100383F7: "0 なら 100(一番下まで)",
    0x100383F9: "先頭オブジェクトのレイヤー",
    0x100383FF: "layer + n + 1(排他的終端)",
    0x10038403: "100 を超えたら",
    0x10038408: "100",
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    img = PEImage(dll_path)
    dump_range(img, 0x1005A4C0, 0x25, "func_proc 0x1005a4c0", annotations=NOTES)
    dump_range(img, 0x1005A120, 0x1D0, "0x1005a120 前半: 最初のグループ", annotations=NOTES)
    dump_range(img, 0x1005A2F0, 0x1C1, "0x1005a120 後半: 親をたどる", annotations=NOTES)
    dump_range(img, 0x100383C0, 0x4E, "0x100383c0 範囲の終端", annotations=NOTES)
    print("\n定数:")
    for va, what in ((0x1009A508, "4096/10"), (0x1009A440, "65536/10000"), (0x1009A3D8, "65536/36000")):
        print(f"  0x{va:08x} = {img.f64(va)!r}   ({what} = {eval(what)!r})")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
