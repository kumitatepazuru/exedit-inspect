"""`オフスクリーン描画` にかかわる関数を angr で range 限定デコンパイルする。

`func_proc`(`0x1008a520`)と本体2関数(`0x10048670` / `0x10048320`)は
240KB 以上離れているので、CFG は2つの窓を並べて1回で作る:

    0x10048200〜0x10048830   offscreen / draw_object / subobj_finish と、
                             その手前の書き戻し 0x10048230
    0x1008a500〜0x1008a550   func_proc

3関数とも **x87 を1命令も持たない**ので、angr の擬似Cはほぼそのまま読める。
デコンパイル結果から独立に読み取れること:

  * `func_proc` は `0x10048670(a1)` の戻り値だけで分岐し、第1引数(`fp`)を
    使わない。
  * `0x10048670` の冒頭に `fpip+0xF8` の bit0 / bit16 と
    `0x1013596c[fpip+0x11C]` の 3 / 2 / 4 の比較が並び、2/4 の枝が自分自身を
    再帰呼び出しする。
  * 通常経路の後半は `+0x04` / `+0xAC` / `+0xB0` の3つのポインタの回転と、
    `+0xB4`/`+0xB8` ← `+0x0C`/`+0x10`、`+0xE0` ← `0x10000`、`+0xF4` ← 0、
    `+0xF8 |= 1` の代入だけ。画素ループは無い。
  * `0x10048320` は `+0xF8` の bit0 → bit15 → `+0x13C` の順で3つに分かれ、
    最後の枝は `*(0x10187c98 + 4*添字)` から取った構造体の `+0x30` を
    間接呼び出しする(= 描画フィルタの `func_proc`)。

式の確定は `verify_offscreen_state.py` / `verify_draw_object.py`(Unicorn で実走)、
命令ごとの注釈は `disasm_params.py`。

Run via main.py:
    uv run main.py inspect/offscreen_rendering/decompile_offscreen_rendering.py
    uv run main.py inspect/offscreen_rendering/decompile_offscreen_rendering.py --only offscreen
"""

import argparse
import logging

import angr

from tools.decompile import decompile_one

REGIONS = [(0x10048200, 0x10048830), (0x1008A500, 0x1008A550)]

TARGETS = {
    "func_proc      0x1008a520": 0x1008A520,
    "offscreen      0x10048670": 0x10048670,
    "draw_object    0x10048320": 0x10048320,
    "subobj_finish  0x100487f0": 0x100487F0,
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
