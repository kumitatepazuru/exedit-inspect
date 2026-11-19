"""`0x1005a120` ―― グループ制御の鎖をたどって変換を組み立てる ―― を Unicorn で実走させる。

描画ルーチン `0x10019160` は、描くオブジェクトのレイヤー `fp+0x120`
(= `obj+0x5C0`)と `fpip+0x134`(レイヤー添字のグループ制御表、
`verify_layer_scan.py`)を渡してこれを呼ぶ:

    0x1005a120(scratch, table = fpip+0x134, layer = fp+0x120,
               frame = fpip+0xA8, subframe = fpip+0x114)

呼び先のうち `0x10065570`(トラックバー値の時刻評価)だけを Python に
差し替え、グループ制御オブジェクトごとに決めた7値を返させる。行列の2関数
`0x1007eb50` / `0x1007ed00` は §1〜§3 では記録用スタブ、§4 では実コードで走らせる。

主張:

  1. **`table[layer]` が NULL なら何も呼ばずに 0。** NULL でなければ 1 を返し、
     描画ルーチンはモード語に `0x200000` を立てる(`verify_draw_modes.py`)。
     値が初期値(全部 0・拡大率 100%)でも 1 ―― 「グループ制御の配下にいる」
     こと自体がフラグになる。

  2. **トラックの取り方:** `0x1002b0d0(g)`(オブジェクト → 通し番号、
     `(g - [0x101e0fa4]) / 0x5C8`)を引数に、
     `0x10065570(&raw[7], frame, subframe, 番号, 0, 0, 7, &グループ制御)`。
     `raw` は `0x1005a120` 自身のスタック上の7要素で、`scratch` には変換後の
     値だけが入る。`frame`/`subframe` は呼び手から素通し。

  3. **生値 → 内部値の変換(全域で式と一致):**
     ```
     X/Y/Z [0.1px]    → Q12 [px]      : v == 10 ? 4096 : trunc(v * 409.6)       = c_div(v*2048, 5)
     拡大率 [0.01%]   → Q16           : v == 10000 ? 65536 : trunc(v * 6.5536)  = c_div(v*4096, 625)
     回転   [0.01度]  → Q16 [1/65536回転]: r = c_mod(v, 36000);
                                        r == 36000 ? 65536 : trunc(r * 65536/36000) = c_div(r*2048, 1125)
     ```
     `== 36000` の近道は剰余が 36000 になり得ないので死んでいる。回転は
     **1周の剰余を取ってから**変換するので、`±3600` 度の範囲でも Q16 は
     `±65535` に収まる。x87 の `409.6` などは2進で割り切れないが、正確な有理数
     との差が整数をまたぐことはない(§3 は X/Y/Z 199万9999通り・拡大率50万1通り・
     回転72万1通りを Python で総当たり、Unicorn で無作為5000通り)。

  4. **鎖:** 最初のグループ `g = table[layer]` で `0x1007eb50(x, y, z, rx, ry, rz, s)`
     (= 行列のリセット)、以後 `g = table[g+0x5C0]` が NULL になるまで
     `0x1007ed00(…)`(= 親を外側から合成)。**内側から外側へ**の順。
     `scratch` には最後に処理したグループの12値が
     `fpip+0xBC` と同じ並び(X,Y,Z,回転3,中心3=0,拡大率,縦横比=0,透明度=0)で残る
     ―― 戻り値として使われるのはグローバルの行列だけ(`verify_matrix.py`)。

Run via main.py:
    uv run main.py inspect/group/verify_transform_params.py
"""

import random
import struct

from tools.cints import c_div, c_mod, to_i32
from tools.emulate import Sandbox
from tools.pe_image import PEImage
from tools.transform3d import chain

CHAIN = 0x1005A120
MATRIX = 0x101EC740             # double[3][3]
TX, TY, TZ = 0x101E9ED4, 0x101E9ED0, 0x101E9ED8
SCALE = 0x101EC880
OBJ_INDEX = 0x1002B0D0
TRACK_EVAL = 0x10065570
MAT_SET = 0x1007EB50
MAT_COMPOSE = 0x1007ED00
STRUCT = 0x100A6BA8
OBJ_BASE_PTR = 0x101E0FA4
OBJ_SIZE = 0x5C8


def ref_xyz(v):
    return 4096 if v == 10 else c_div(v * 2048, 5)


def ref_scale(v):
    return 65536 if v == 10000 else c_div(v * 4096, 625)


def ref_rot(v):
    return c_div(c_mod(v, 36000) * 2048, 1125)


def ref_params(vals):
    x, y, z, s, rx, ry, rz = vals
    return [ref_xyz(x), ref_xyz(y), ref_xyz(z), ref_rot(rx), ref_rot(ry), ref_rot(rz), ref_scale(s)]


class World:
    """オブジェクト配列・レイヤー表・トラック値を Sandbox の上に置く。"""

    def __init__(self, img, native_matrix: bool):
        self.sb = Sandbox(img)
        b = self.sb.scratch_base
        self.scratch = b + 0x100
        self.table = b + 0x400
        self.objs = b + 0x1000
        self.sb.u32(OBJ_BASE_PTR, self.objs)
        self.values = {}            # 通し番号 -> 7値
        self.evals = []
        self.sb.stub(TRACK_EVAL, self._eval, nargs=8)
        if not native_matrix:
            self.sb.stub(MAT_SET, nargs=7)
            self.sb.stub(MAT_COMPOSE, nargs=7)

    def _eval(self, sb, a):
        self.evals.append(a)
        out, idx = a[0], a[3]
        for i, v in enumerate(self.values[idx]):
            sb.u32(out + 4 * i, v)
        return 0

    def obj(self, idx, layer):
        va = self.objs + idx * OBJ_SIZE
        self.sb.u32(va + 0x5C0, layer)
        return va

    def clear_table(self):
        self.sb.fill(self.table, 400)

    def put(self, layer, obj_va):
        self.sb.u32(self.table + 4 * layer, obj_va)

    def call(self, layer, frame=123, subframe=45):
        self.sb.calls.clear()
        self.evals.clear()
        return self.sb.call(CHAIN, [self.scratch, self.table, layer, frame, subframe])


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    w = World(img, native_matrix=False)

    print("--- 1. table[layer] が NULL なら 0、あれば 1 ---")
    w.clear_table()
    eax = w.call(7)
    check("NULL: 戻り値 0、呼び出しは1つも無い", eax == 0 and w.sb.calls == [])
    g = w.obj(3, 2)
    w.values[3] = [0, 0, 0, 10000, 0, 0, 0]
    w.put(7, g)
    eax = w.call(7)
    check("初期値のグループ制御1個でも戻り値 1", eax == 1)

    print("\n--- 2. トラックの取り方 ---")
    a = w.evals[0]
    print(f"  0x10065570 の引数: out=0x{a[0]:x} frame={a[1]} subframe={a[2]} 番号={a[3]} "
          f"{a[4]}, {a[5]}, {a[6]}, 0x{a[7]:08x}")
    esp_in = w.sb.esp0 + 4                      # 0x1005a120 の第1引数の位置
    check("(スタック上の raw, frame, subframe, 通し番号, 0, 0, 7, &グループ制御)",
          esp_in - 0x60 < a[0] < esp_in and a[1:3] == (123, 45) and a[3] == 3
          and a[4:7] == (0, 0, 7) and a[7] == STRUCT,
          f"raw = 第1引数の位置 - 0x{esp_in - a[0]:x}")
    calls = [t for t, _ in w.sb.calls]
    check("呼ぶ順は 0x10065570 → 0x1007eb50 の2本だけ(0x1002b0d0 は実コードで走る)",
          calls == [TRACK_EVAL, MAT_SET])
    check("初期値 → 0x1007eb50(0,0,0, 0,0,0, 0x10000)",
          [to_i32(v) for v in w.sb.calls_to(MAT_SET)[0]] == [0, 0, 0, 0, 0, 0, 0x10000])

    print("\n--- 3. 生値 → 内部値の変換 ---")
    bad = [v for v in range(-999999, 1000000) if int(v * 409.6) != ref_xyz(v)]
    check("X/Y/Z: trunc(v*409.6) == c_div(v*2048,5) を ±999999 の全域で", not bad, f"{len(bad)} 件ずれ")
    bad = [v for v in range(0, 500001) if v != 10000 and int(v * 6.5536) != c_div(v * 4096, 625)]
    check("拡大率: trunc(v*6.5536) == c_div(v*4096,625) を 0..500000 の全域で", not bad)
    k = 1.8204444444444445
    bad = [v for v in range(-360000, 360001) if int(c_mod(v, 36000) * k) != ref_rot(v)]
    check("回転: trunc(c_mod(v,36000)*65536/36000) == c_div(r*2048,1125) を ±360000 の全域で", not bad)
    check("回転の Q16 は ±65535 に収まる(剰余が先)",
          max(abs(ref_rot(v)) for v in range(-360000, 360001, 7)) <= 65535)
    rnd = random.Random(20261104)
    mism = 0
    edge = [[10, -10, 0, 10000, 36000, -36000, 35999], [999999, -999999, 5, 0, 360000, -359999, 1],
            [1, -1, 2, 1, 18000, -18000, 9000], [-5, 5, -999998, 500000, 35999, -35999, 0]]
    cases = edge + [[rnd.randint(-999999, 999999) for _ in range(3)] + [rnd.randint(0, 500000)]
                    + [rnd.randint(-360000, 360000) for _ in range(3)] for _ in range(5000)]
    for vals in cases:
        w.values[3] = vals
        w.call(7)
        got = [to_i32(v) for v in w.sb.calls_to(MAT_SET)[0]]
        if got != ref_params(vals):
            mism += 1
            if mism < 4:
                print(f"    mismatch {vals}: {got} vs {ref_params(vals)}")
    check(f"Unicorn で {len(cases)} 通り、0x1007eb50 の7引数 = (X,Y,Z,X回転,Y回転,Z回転,拡大率) の変換値",
          mism == 0)
    sc = [to_i32(v) for v in struct_words(w.sb, w.scratch, 12)]
    exp = ref_params(cases[-1])
    check("scratch に fpip+0xBC 形の12値(X,Y,Z,回転3,0,0,0,拡大率,0,0)が残る",
          sc == exp[:3] + exp[3:6] + [0, 0, 0, exp[6], 0, 0], f"{sc}")

    print("\n--- 4. 鎖は table[g+0x5C0] をたどり、内側から外側へ ---")
    w.clear_table()
    inner = w.obj(10, 20)            # レイヤー20のグループ制御(描くオブジェクトはレイヤー30)
    mid = w.obj(11, 12)
    outer = w.obj(12, 3)
    w.values[10] = [100, 0, 0, 10000, 0, 0, 9000]
    w.values[11] = [0, 200, 0, 20000, 0, 0, 0]
    w.values[12] = [0, 0, 300, 10000, 4500, 0, 0]
    w.put(30, inner)
    w.put(20, mid)                   # inner の親
    w.put(12, outer)                 # mid の親
    w.put(3, 0)                      # outer の親は無し
    eax = w.call(30)
    seq = [(t, a[3]) if t == TRACK_EVAL else (t,) for t, a in w.sb.calls]
    print(f"  呼び出し列: {[(hex(s[0]),) + s[1:] for s in seq]}")
    check("eval(10) → set → eval(11) → compose → eval(12) → compose、戻り値 1",
          seq == [(TRACK_EVAL, 10), (MAT_SET,), (TRACK_EVAL, 11), (MAT_COMPOSE,),
                  (TRACK_EVAL, 12), (MAT_COMPOSE,)] and eax == 1)
    comp = [[to_i32(v) for v in a] for a in w.sb.calls_to(MAT_COMPOSE)]
    check("compose の引数は親それぞれの変換値(set と同じ並び)",
          comp == [ref_params(w.values[11]), ref_params(w.values[12])])

    print("\n--- 5. 実コードの行列関数で走らせても同じ順に合成される ---")
    n = World(img, native_matrix=True)
    for idx, layer in ((10, 20), (11, 12), (12, 3)):
        n.obj(idx, layer)
    n.values = dict(w.values)
    n.clear_table()
    n.put(30, n.objs + 10 * OBJ_SIZE)
    n.put(20, n.objs + 11 * OBJ_SIZE)
    n.put(12, n.objs + 12 * OBJ_SIZE)
    n.sb.u32(0x100ADE44, 0xFFFFFFFF)
    n.call(30)
    M, t, s = read_globals(n.sb)
    eM, et, es = chain([ref_params(w.values[i]) for i in (10, 11, 12)])
    err = max(abs(M[i][j] - eM[i][j]) for i in range(3) for j in range(3))
    check("グローバル行列 = M(outer)·M(mid)·M(inner)、平行移動・拡大率も一致",
          err < 1e-9 and t == et and s == es, f"|ΔM|={err:.1e} t={t} 期待={et} s={s}/{es}")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


def struct_words(sb, va, n):
    return struct.unpack(f"<{n}I", sb.read(va, 4 * n))


def read_globals(sb):
    """0x1007eb50 / 0x1007ed00 が残すグループ変換: 行列 9 double・平行移動・拡大率。"""
    d = struct.unpack("<9d", sb.read(MATRIX, 72))
    m = [list(d[0:3]), list(d[3:6]), list(d[6:9])]
    return m, [sb.i32(TX), sb.i32(TY), sb.i32(TZ)], sb.i32(SCALE)


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
