"""オブジェクト描画 `0x10048320(fpip)` の3経路を実行して確かめる。

`オフスクリーン描画` の本体 `0x10048670` は、描画先をすり替えてから
この関数を呼ぶだけである。そして**同じ関数が、すべてのオブジェクトの
最終描画**(パイプライン `0x10049b58`)でも呼ばれる。したがって
「オフスクリーン描画のあと、最終描画で何が効いて何が捨てられるか」は
この関数の分岐を読めば決まる。

呼び先(`0x1007e610` 描画ターゲット設定 / `0x10081b40` 矩形転送 =
`table[0x44]` / `0x1004c200` 画像描画 = `table[0x34]` /
`0x10047e30`・`0x10048230` エントリ設定の充填と書き戻し / 描画フィルタの
`func_proc`)はすべて [`tools.emulate`](../../tools/emulate.py) の
スタブに差し替え、渡された引数を照合する。

主張:

  0. **3経路とも、描く前に `0x1007e610(w, h, 0x400000, 0, 0)`** ―― 描画
     ターゲットをフレームの `w × h`(`fpip+0x0C`/`+0x10`)に設定する。
     矩形転送のモード語 bit2 が選ぶ「代替クリップ矩形」
     (`0x101e9edc`/`0x101e9ee4`/`0x101ec798`/`0x101ec794`)は**この関数が
     `(0, 0, w, h)` に書く**ので、bit2 = 「描画ターゲットの矩形でクリップ」
     ([`blend_modes.md` §2](../common/blend_modes.md) の未確定を解消)。

  A. **`+0xF8` bit0(オフスクリーン済み)なら、ただの矩形転送。**
       x = c_div(w - c_div(+0xD4, 2048) - obj_w, 2) + c_div(+0xBC, 4096)
       y = c_div(h - c_div(+0xD8, 2048) - obj_h, 2) + c_div(+0xC0, 4096)
       table[0x44](ycp_edit, x, y, +0xAC, 0, 0, obj_w, obj_h, 0, mode)
       mode = 5 | (+0xF8 bit1 ? +0x140 : 0) | (flag & 0x100 ? 2 : 0)
     **Z・回転3軸・拡大率・透明度(`+0xC4`〜`+0xE8` の残り)は1つも
     読まない**。位置も整数画素に0方向切り捨て。ただしカメラ制御下で
     `0x1013596c[cam] > 1` のときはこの経路に入らない(B/C へ)。

  B. **`+0xF8` bit15(`シーンチェンジ` が立てる)なら `table[0x34]` で直接描く。**
       table[0x34](ycp_edit, X, Y, Z, rx, ry, rz, +0xE0, +0xE4, 透明度,
                   +0xAC, 0, 0, obj_w, obj_h, obj_w*2048, obj_h*2048, 0, mode, fpip+0x144)
     中心は画像の中央(Q12)固定で、`+0xD4`/`+0xD8` は渡さない。
     mode = 5 (8B 描画先なら 7) | +0xF8 の bit1/3/11/12 由来のビット。

  C. **それ以外は、オブジェクトの「描画フィルタ」の `func_proc` を呼ぶ。**
     `fpip+0x13C`(オブジェクト)のエフェクト枠を **11番から1番へ逆順に**
     見て、最初に見つかった有効な枠(添字 >= 0)のフィルタを取る。
     (0番 = ソースそのものは有効性を検査しない。常にあるものとして扱う。)
     その `flag & 0x10` が立っていなければ**何も描かない**。立っていれば
     `fpip->flag &= 0x7fffff00`、`0x10047e30` で枠の設定を充填、
     `fp->flag |= 1` を付けて `func_proc(fp, fpip)`、元に戻して
     `0x10048230`。`flag & 0x10` を持つのは `標準描画`/`拡張描画`/
     `パーティクル出力`/`標準再生`(音声オブジェクト)の4登録 ―― **オブジェクトの最後に付いている描画
     フィルタを、エフェクトの途中で前倒しで呼ぶ**のがこの経路である。

Run via main.py:
    uv run main.py inspect/offscreen_rendering/verify_draw_object.py
"""

import random
import re

from tools.cints import c_div, to_i32
from tools.disasm import disasm_range
from tools.emulate import Sandbox
from tools.filter_table import walk
from tools.pe_image import PEImage

DRAW = 0x10048320
TARGET = 0x1007E610          # 描画ターゲット設定
BLIT = 0x10081B40            # table[0x44]
IMAGE_DRAW = 0x1004C200      # table[0x34]
FILL = 0x10047E30            # エントリ設定の充填
WRITE_BACK = 0x10048230
CAMERA_STATE = 0x1013596C
FILTERS = 0x10187C98         # FILTER*[] 添字 = エフェクトの通し番号
SELECTED = 0x10177A10        # 選択中のオブジェクト番号(-1 = なし)
OBJ_BASE = 0x101E0FA4        # オブジェクト配列の先頭(1個 0x5C8 バイト)
CLIP = (0x101E9EDC, 0x101E9EE4, 0x101EC798, 0x101EC794)   # 代替クリップ矩形 x0, y0, x1, y1

W, H, CAM = 640, 360, 2


class World:
    def __init__(self, img: PEImage):
        self.sb = sb = Sandbox(img)
        self.fpip = sb.scratch_base + 0x100
        self.obj = sb.scratch_base + 0x1000            # オブジェクト構造体(0x5C8)
        self.fake_filters = sb.scratch_base + 0x2000   # FILTER 構造体を並べる場所
        self.order = []
        for va, name in ((TARGET, "target"), (BLIT, "blit"), (IMAGE_DRAW, "image_draw"),
                         (FILL, "fill"), (WRITE_BACK, "write_back")):
            sb.stub(va, self._rec(name), nargs=20)
        sb.u32(SELECTED, 0xFFFFFFFF)
        sb.u32(OBJ_BASE, self.obj)

    def _rec(self, name):
        def h(sb, a):
            self.order.append(name)
            if name == "target":       # 実物の代わりにクリップ矩形だけ書く(§0 で実物と照合)
                pass
        return h

    def fpip_fields(self, kv: dict):
        for off in range(0, 0x148, 4):
            self.sb.u32(self.fpip + off, 0x5A000000 | off)
        base = {0x00: 0, 0x04: 0x00700000, 0x0C: W, 0x10: H, 0xF8: 0, 0x11C: CAM, 0x13C: 0,
                0x140: 0x05000000}
        base.update({o: 0 for o in range(0xBC, 0xEC, 4)})      # 位置・回転・中心ずれ = 0
        base[0xE0] = 0x10000                                    # 拡大率 = 1.0
        base.update(kv)
        for off, v in base.items():
            self.sb.u32(self.fpip + off, v)
        return base

    def args(self, name):
        va = {"target": TARGET, "blit": BLIT, "image_draw": IMAGE_DRAW,
              "fill": FILL, "write_back": WRITE_BACK}[name]
        return [list(map(to_i32, a)) for a in self.sb.calls_to(va)]


def expected_blit(f: dict) -> tuple:
    x = c_div(W - c_div(f[0xD4], 2048) - f[0xB4], 2) + c_div(f[0xBC], 4096)
    y = c_div(H - c_div(f[0xD8], 2048) - f[0xB8], 2) + c_div(f[0xC0], 4096)
    mode = 5
    if f[0xF8] & 2:
        mode = f[0x140] | 5
    if f[0x00] & 0x100:
        mode |= 2
    return (f[0x04], x, y, f[0xAC], 0, 0, f[0xB4], f[0xB8], 0, to_i32(mode))


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    rnd = random.Random(20261009)

    print("--- 0. 描画ターゲット設定 0x1007e610 は代替クリップ矩形を (0,0,w,h) にする ---")
    sb = Sandbox(img)
    for va in CLIP:
        sb.u32(va, 0x77777777)
    sb.u32(0x10196764, 100)       # 0x1007e610 が x87 で読む別のグローバル(値は何でもよい)
    sb.call(TARGET, [W, H, 0x400000, 0, 0])
    got = [sb.i32(va) for va in CLIP]
    print(f"  0x1007e610(640, 360, 0x400000, 0, 0) 後: x0,y0,x1,y1 = {got}")
    check("x0 = y0 = 0, x1 = w, y1 = h", got == [0, 0, W, H])
    reads = [i for i, _ in disasm_range(img, 0x10081B94, 0x28, resolve=False)]
    print("  矩形転送 0x10081b40 の mode bit2 の枝:")
    for i in reads:
        print(f"    0x{i.address:08x}: {i.mnemonic} {i.op_str}")
    used = {int(m, 16) for i in reads for m in re.findall(r"\[(0x1[0-9a-f]{7})\]", i.op_str)}
    check("矩形転送は `test bl, 4` が真のとき、まさにこの4つをクリップ矩形として読む",
          reads[0].op_str == "bl, 4" and used == set(CLIP))
    print("  → モード語 bit2 = 「いまの描画ターゲット(0x1007e610 が設定)の矩形でクリップ」。")

    print("\n--- A. +0xF8 bit0(オフスクリーン済み)= 矩形転送1回 ---")
    ok_all = True
    for trial in range(400):
        wd = World(img)
        f = wd.fpip_fields({
            0x00: rnd.choice([0, 0x100, 0x10, 0x900]),
            0xF8: 1 | rnd.choice([0, 2]) | rnd.choice([0, 0x2000, 0x10000]),
            0xAC: 0x00710000, 0xB4: rnd.randint(1, 2000), 0xB8: rnd.randint(1, 1200),
            0xBC: rnd.randint(-5_000_000, 5_000_000), 0xC0: rnd.randint(-5_000_000, 5_000_000),
            0xD4: rnd.randint(-3_000_000, 3_000_000), 0xD8: rnd.randint(-3_000_000, 3_000_000),
            0xC4: rnd.randint(-10**6, 10**6), 0xC8: rnd.randint(0, 65535), 0xCC: rnd.randint(0, 65535),
            0xD0: rnd.randint(0, 65535), 0xE0: rnd.randint(1, 0x40000), 0xE4: rnd.randint(-65536, 0),
            0xE8: rnd.randint(0, 4096), 0x140: rnd.choice([0, 0x01000000, 0x0C000000]),
        })
        f = {k: to_i32(v) for k, v in f.items()}
        if f[0xF8] & 0x10000:
            wd.sb.u32(CAMERA_STATE + 4 * CAM, 1)
        wd.sb.call(DRAW, [wd.fpip])
        blit = wd.args("blit")
        ok = (wd.order == ["target", "blit"] and wd.args("target")[0][:5] == [W, H, 0x400000, 0, 0]
              and tuple(blit[0][:10]) == expected_blit(f))
        if not ok and ok_all:
            print(f"    不一致: {wd.order} {blit[0][:10] if blit else None} vs {expected_blit(f)}")
        ok_all &= ok
    check("400通りの乱数入力で、引数が式どおり(位置は c_div、mode は 5|合成|8B)", ok_all)

    wd = World(img)
    f = wd.fpip_fields({0xF8: 1, 0xAC: 0x00710000, 0xB4: 100, 0xB8: 50})
    wd.sb.call(DRAW, [wd.fpip])
    base = wd.args("blit")[0][:10]
    for off, label in ((0xC4, "Z"), (0xC8, "X軸回転"), (0xCC, "Y軸回転"), (0xD0, "Z軸回転"),
                       (0xE0, "拡大率"), (0xE4, "拡大率差分"), (0xE8, "透明度"), (0xDC, "+0xDC")):
        wd = World(img)
        wd.fpip_fields({0xF8: 1, 0xAC: 0x00710000, 0xB4: 100, 0xB8: 50, off: 12345})
        wd.sb.call(DRAW, [wd.fpip])
        checks.append(wd.args("blit")[0][:10] == base)
    check("Z・回転3軸・拡大率・透明度を変えても転送の引数は1つも変わらない", all(checks[-8:]))
    print(f"  例: obj 100x50、位置0 → table[0x44](ycp_edit, {base[1]}, {base[2]}, src, 0, 0, 100, 50, 0, {base[9]})")
    for bc in (4095, -4095, 4096, -4096, 6143, -6143):
        wd = World(img)
        wd.fpip_fields({0xF8: 1, 0xB4: 100, 0xB8: 50, 0xBC: bc})
        wd.sb.call(DRAW, [wd.fpip])
        x = wd.args("blit")[0][1]
        checks.append(x == 270 + c_div(bc, 4096))
        print(f"    +0xBC = {bc:>6} ({bc / 4096:+.4f} 画素) → x = {x}")
    check("位置の端数は0方向に切り捨て(±0.999 画素はどちらも 0)", all(checks[-6:]))

    for state, path in ((0, "A"), (1, "A"), (2, "B/C"), (4, "B/C"), (3, "B/C")):
        wd = World(img)
        wd.fpip_fields({0xF8: 0x10001, 0x13C: 0})
        wd.sb.u32(CAMERA_STATE + 4 * CAM, state)
        wd.sb.call(DRAW, [wd.fpip])
        took_a = "blit" in wd.order
        checks.append(took_a == (path == "A"))
        print(f"    カメラ制御下 state={state}: 呼び出し {wd.order} → 経路 {'A' if took_a else 'B/C'}")
    check("カメラ制御下で state > 1 なら、オフスクリーン済みでも経路 A に入らない", all(checks[-5:]))

    print("\n--- B. +0xF8 bit15 = table[0x34] で直接描く ---")
    for f8, flag in ((0x8000, 0), (0x8002, 0x100), (0x8000 | 0x8 | 0x800 | 0x1000, 0)):
        wd = World(img)
        f = wd.fpip_fields({0x00: flag, 0xF8: f8, 0xAC: 0x00710000, 0xB4: 101, 0xB8: 51,
                              **{o: 0x100 + o for o in range(0xBC, 0xEC, 4)}})
        wd.sb.call(DRAW, [wd.fpip])
        a = wd.args("image_draw")
        mode = (7 if flag & 0x100 else 5) | (f[0x140] if f8 & 2 else 0) \
            | (0x200 if f8 & 8 else 0) | (0x100000 if f8 & 0x800 else 0) | (8 if f8 & 0x1000 else 0)
        exp = [f[0x04], f[0xBC], f[0xC0], f[0xC4], f[0xC8], f[0xCC], f[0xD0], f[0xE0], f[0xE4], f[0xE8],
               f[0xAC], 0, 0, 101, 51, c_div(101 << 12, 2), c_div(51 << 12, 2), 0, mode, wd.fpip + 0x144]
        print(f"  +0xF8=0x{f8:x} flag=0x{flag:x}: mode=0x{a[0][18] & 0xFFFFFFFF:x}")
        checks.append(wd.order == ["target", "image_draw"] and a[0][:20] == exp)
    check("引数20個が (dst, X, Y, Z, rx, ry, rz, +E0, +E4, +E8, src, 0, 0, w, h, w*2048, h*2048, 0, mode, fpip+0x144)",
          all(checks[-3:]))
    print("  → 中心は画像の真ん中(Q12)固定。+0xD4/+0xD8(キャンバス拡張のずれ)は渡されない。")

    print("\n--- C. 描画フィルタの func_proc を前倒しで呼ぶ ---")
    draw_filters = [r.name for r in walk(img) if r.flag & 0x10]
    print(f"  flag & 0x10 を持つ登録: {draw_filters}")
    check("flag & 0x10 は 標準描画 / 拡張描画 / パーティクル出力 / 標準再生(音声)の4登録だけ",
          sorted(draw_filters) == sorted(["標準描画", "拡張描画", "パーティクル出力", "標準再生"]))

    def path_c(slots: dict, flags: dict, fp_flag0: int = 0, fpip_flag: int = 0xFF | 0x80000000 | 0x900):
        wd = World(img)
        wd.fpip_fields({0x00: fpip_flag, 0xF8: 0, 0x13C: wd.obj})
        for i in range(12):
            wd.sb.u32(wd.obj + 0x54 + 0xC * i, 0xFFFFFFFF)
        seen = {}
        for i, idx in slots.items():
            wd.sb.u32(wd.obj + 0x54 + 0xC * i, idx)
            fake = wd.fake_filters + 0x200 * idx
            wd.sb.u32(FILTERS + 4 * idx, fake)
            wd.sb.u32(fake, flags[idx] | fp_flag0)

            def proc(sb, a, idx=idx, fake=fake):
                wd.order.append(f"func_proc[{idx}]")
                seen[idx] = (a[0], a[1], sb.i32(fake) & 0xFFFFFFFF, sb.i32(wd.fpip) & 0xFFFFFFFF)
            wd.sb.u32(fake + 0x30, wd.sb.new_stub(proc))
        wd.sb.call(DRAW, [wd.fpip])
        return wd, seen

    wd, seen = path_c({0: 7, 3: 40, 5: 41}, {7: 0, 40: 0, 41: 0x10})
    print(f"  枠 0/3/5 に フィルタ 7/40/41(41 だけ flag 0x10): 呼び出し {wd.order}")
    fp_, fpip_, fpflag, fpipflag = seen.get(41, (0, 0, 0, 0))
    check("一番後ろの有効な枠(5番)のフィルタが呼ばれる", list(seen) == [41])
    check("引数は (その FILTER*, fpip)", fp_ == wd.fake_filters + 0x200 * 41 and fpip_ == wd.fpip)
    check("呼び出し中 fp->flag |= 1、終わったら元に戻る",
          fpflag & 1 and (wd.sb.i32(wd.fake_filters + 0x200 * 41) & 1) == 0)
    check("fpip->flag は呼ぶ前に & 0x7fffff00(下位バイトと bit31 を落とす。戻さない)",
          fpipflag == (0xFF | 0x80000000 | 0x900) & 0x7FFFFF00
          and wd.sb.i32(wd.fpip) & 0xFFFFFFFF == fpipflag)
    check("順序は 充填 → ターゲット設定 → func_proc → 書き戻し",
          wd.order == ["fill", "target", "func_proc[41]", "write_back"])
    fill = wd.args("fill")[0]
    check("充填と書き戻しには (オブジェクト, 枠番号 5, ...) を渡す",
          fill[0] == wd.obj and fill[1] == 5 and wd.args("write_back")[0][:2] == [wd.obj, 5])

    wd, seen = path_c({0: 7, 3: 40, 5: 41}, {7: 0x10, 40: 0x10, 41: 0})
    print(f"  最後の枠のフィルタが flag 0x10 を持たない: 呼び出し {wd.order}")
    check("一番後ろの枠が描画フィルタでなければ、手前に描画フィルタがあっても何も描かない",
          wd.order == [] and not seen)
    wd, seen = path_c({0: 41}, {41: 0x10})
    check("有効な枠が0番(ソース)だけなら0番を見る", list(seen) == [41])
    wd2 = World(img)
    wd2.fpip_fields({0xF8: 0, 0x13C: 0})
    wd2.sb.call(DRAW, [wd2.fpip])
    check("fpip+0x13C が NULL なら何も呼ばない", wd2.order == [])

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
