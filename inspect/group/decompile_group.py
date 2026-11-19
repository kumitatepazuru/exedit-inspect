"""`グループ制御` 固有のコードブロックと、範囲終端の共有ヘルパーを angr でデコンパイルする。

固有コードは `0x10059e10`〜`0x1005a565` の1ブロック(1878バイト)に収まっている:

    0x10059e10  updown の押下(WM_FILTER_COMMAND, wParam = 0x651e24)で ex_data[0] を増減
    0x10059eb0  「対象レイヤー数」の3コントロールを生成・表示(FILTER+0x58 の本体)
    0x1005a0e0  同・隠す(FILTER+0x5C の本体)
    0x1005a120  グループ制御の鎖をたどって変換を組み立てる(描画ルーチンが呼ぶ)
    0x1005a4c0  func_proc
    0x1005a4f0  func_WndProc
    0x1005a560  FILTER+0x58(jmp 0x10059eb0)

このうち UI の3本は `時間制御` / `カメラ制御` も使う(`verify_registration.py` §4)。
範囲の終端を出す `0x100383c0` はタイムライン側のコードにあるので2つ目の窓で拾う。

デコンパイル結果から独立に読み取れること:

  * `func_proc` は `*(char *)fpip < 0`(= `fpip->flag & 0x80`)なら 1 を返し、
    そうでなければ `0x10019160(fp, fpip, 0x95d)` を呼んで 0 を返す。
  * `0x1005a120` は `arr[idx]` が NULL なら 0。そうでなければ
    `0x1002b0d0` → `0x10065570` でトラック7本を取り、`0x1007eb50` を1回、
    続いて `arr[obj+0x5C0]` をたどりながら `0x1007ed00` を繰り返して 1 を返す。
    x87 部分(`409.6` / `6.5536` / `65536/36000` 倍)は `/* unsupported */` に
    なるので `disasm_params.py` と `verify_transform_params.py` で補う。
  * `0x100383c0` は `obj->flag & 0x100000` と `ex_data[0]` で 100 か
    `layer + n + 1`(100 で頭打ち)を返す。

Run via main.py:
    uv run main.py inspect/group/decompile_group.py
    uv run main.py inspect/group/decompile_group.py --only chain
"""

import argparse
import logging

import angr

from tools.decompile import decompile_one

REGIONS = [(0x10059E10, 0x1005A570), (0x100383C0, 0x10038410)]

TARGETS = {
    "func_proc      0x1005a4c0": 0x1005A4C0,
    "func_WndProc   0x1005a4f0": 0x1005A4F0,
    "spin           0x10059e10": 0x10059E10,
    "ui_show        0x10059eb0": 0x10059EB0,
    "ui_hide        0x1005a0e0": 0x1005A0E0,
    "chain          0x1005a120": 0x1005A120,
    "range_end      0x100383c0": 0x100383C0,
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", help="ラベルの部分文字列")
    args = parser.parse_args(argv or [])

    selected = {k: v for k, v in TARGETS.items() if not args.only or args.only in k}
    if not selected:
        print(f"no target label contains {args.only!r}; known: {list(TARGETS)}")
        return

    logging.getLogger("angr").setLevel(logging.ERROR)
    proj = angr.Project(dll_path, auto_load_libs=False)
    cfg = proj.analyses.CFGFast(regions=REGIONS, force_complete_scan=False, normalize=True)
    for label, addr in selected.items():
        decompile_one(proj, cfg, addr, label)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
