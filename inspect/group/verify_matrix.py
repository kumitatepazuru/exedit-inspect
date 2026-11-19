"""グループ変換の行列 ―― `0x1007eb50`(リセット)と `0x1007ed00`(親を合成)―― を実走で確定する。

どちらも引数は `(x, y, z, rx, ry, rz, s)`(Q12 画素 / Q16 回転 / Q16 拡大率、
`verify_transform_params.py`)で、結果を .data のグローバルに置く:

    0x101ec740  double M[3][3]   回転×拡大率(行優先、列ベクトルに左から掛ける)
    0x101e9ed4 / 0x101e9ed0 / 0x101e9ed8   平行移動 tx / ty / tz(Q12)
    0x101ec880  拡大率(Q16)
    0x101e9ecc / 0x101e9ec0 / 0x100ade44   直前の rx / ry / rz(キャッシュ判定用)

主張:

  1. **回転は `M = Rx(rx)·Ry(ry)·Rz(rz)`、角度はすべて正の向きの右手系行列。**
     点は Z → Y → X の順に回る。6通りの積の順 × 8通りの符号 × 転置の有無を
     総当たりし、一致するのはこれと、その恒等な別表記
     `(Rz(-c)·Ry(-b)·Rx(-a))ᵀ` の2つだけ。画面の y は下向きなので、
     `Z軸回転` の正は画面上で時計回り。

  2. **拡大率は行列に畳み込まれる**(`M = R · s/65536`)。角度は
     `& 0xffff` してから使う ―― `rx` と `rx + 65536`、`-a` と `65536 - a` は
     同じ行列。

  3. **`0x1007eb50` は7引数が直前と同じなら何もしない**(9要素を
     再計算せず、前の行列を残す)。`0x1007ed00` は入口で rz のキャッシュを
     `-1` に壊すので、合成の後のリセットは必ず計算し直す。`0x100ade44` の
     初期値も `-1`。

  4. **合成は親を外側から掛ける:** `M' = Mp·M`、
     `t' = trunc(Mp·t + tp)`、`s' = trunc(s · sp/65536)`。無作為300通りで
     平行移動・拡大率は完全一致、行列は 1e-12 以内(`tools.transform3d`)。

  5. **x87 は 53bit 精度で走らせる必要がある。** Unicorn の初期 FPCW は 0
     (24bit 精度)で、そのままだと同じ300通りで行列が ~1e-6 ずれ、
     平行移動の切り捨てが ±1 変わる。`tools.emulate` は MSVC CRT の既定
     `0x27F` を入れるよう修正済みで、この節はその差を再現して見せる。

Run via main.py:
    uv run main.py inspect/group/verify_matrix.py
"""

import itertools
import math
import random
import struct

from unicorn import x86_const as UC

from tools.emulate import MSVC_FPCW, Sandbox
from tools.pe_image import PEImage
from tools.transform3d import Q16_RAD, compose, group_matrix, matmul, rotation

MAT_SET = 0x1007EB50
MAT_COMPOSE = 0x1007ED00
MATRIX = 0x101EC740
TX, TY, TZ = 0x101E9ED4, 0x101E9ED0, 0x101E9ED8
SCALE = 0x101EC880
RZ_CACHE = 0x100ADE44


def read(sb):
    d = struct.unpack("<9d", sb.read(MATRIX, 72))
    return [list(d[0:3]), list(d[3:6]), list(d[6:9])], [sb.i32(TX), sb.i32(TY), sb.i32(TZ)], sb.i32(SCALE)


def reset(sb, p):
    sb.u32(RZ_CACHE, 0xFFFFFFFF)
    sb.call(MAT_SET, list(p))


def maxdiff(a, b):
    return max(abs(a[i][j] - b[i][j]) for i in range(3) for j in range(3))


def axis(name, a):
    c, s = math.cos(a), math.sin(a)
    return {"x": [[1, 0, 0], [0, c, -s], [0, s, c]],
            "y": [[c, 0, s], [0, 1, 0], [-s, 0, c]],
            "z": [[c, -s, 0], [s, c, 0], [0, 0, 1]]}[name]


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    sb = Sandbox(img)

    print("--- 1. 回転の順と向き ---")
    rx, ry, rz = 3000, 7000, 11000
    reset(sb, [0, 0, 0, rx, ry, rz, 0x10000])
    m, _, _ = read(sb)
    ang = {"x": rx * Q16_RAD, "y": ry * Q16_RAD, "z": rz * Q16_RAD}
    hits = []
    for order in itertools.permutations("xyz"):
        for sg in itertools.product((1, -1), repeat=3):
            sgn = dict(zip("xyz", sg))
            p = matmul(matmul(axis(order[0], sgn[order[0]] * ang[order[0]]),
                              axis(order[1], sgn[order[1]] * ang[order[1]])),
                       axis(order[2], sgn[order[2]] * ang[order[2]]))
            for tr in (False, True):
                q = [list(r) for r in zip(*p)] if tr else p
                if maxdiff(q, m) < 1e-12:
                    hits.append(("·".join(f"R{o}" for o in order), sg, tr))
    print(f"  (rx,ry,rz)=({rx},{ry},{rz}) に一致する組: {hits}")
    # (Rz(-c)·Ry(-b)·Rx(-a))ᵀ = Rx(a)·Ry(b)·Rz(c) は同じ行列の別表記(転置で順と符号が反転する)
    check("一致は Rx·Ry·Rz(符号すべて正)と、その恒等な別表記 (Rz·Ry·Rx 全部負)ᵀ の2つだけ",
          hits == [("Rx·Ry·Rz", (1, 1, 1), False), ("Rz·Ry·Rx", (-1, -1, -1), True)])
    for name, args in (("x", (16384, 0, 0)), ("y", (0, 16384, 0)), ("z", (0, 0, 16384))):
        reset(sb, [0, 0, 0, *args, 0x10000])
        m, _, _ = read(sb)
        print(f"  {name} 90度: " + " / ".join(" ".join(f"{v:+.0f}" for v in row) for row in m))
    reset(sb, [0, 0, 0, 0, 0, 16384, 0x10000])
    m, _, _ = read(sb)
    check("Z 90度は (1,0) → (0,1)(画面の y 下向きで時計回り)",
          abs(m[0][0]) < 1e-12 and abs(m[1][0] - 1) < 1e-12)

    print("\n--- 2. 拡大率の畳み込みと角度の 16bit マスク ---")
    reset(sb, [0, 0, 0, rx, ry, rz, 0x18000])
    m15, _, s = read(sb)
    check("拡大率 1.5 (0x18000) は回転行列の 1.5 倍、0x101ec880 = 0x18000",
          maxdiff(m15, rotation(rx, ry, rz, 0x18000)) < 1e-12 and s == 0x18000)
    reset(sb, [0, 0, 0, rx + 65536, ry - 65536, rz + 3 * 65536, 0x10000])
    a, _, _ = read(sb)
    reset(sb, [0, 0, 0, rx, ry, rz, 0x10000])
    b, _, _ = read(sb)
    check("角度に ±65536 の倍数を足しても同じ行列", maxdiff(a, b) == 0)

    print("\n--- 3. 0x1007eb50 のキャッシュ ---")
    p = [4096, -8192, 12288, 1000, 2000, 3000, 0x10000]
    reset(sb, p)
    sb.write(MATRIX, struct.pack("<9d", *([7.0] * 9)))
    sb.call(MAT_SET, p)
    kept, _, _ = read(sb)
    check("同じ7引数での再呼び出しは行列を書き直さない(壊した値が残る)",
          all(v == 7.0 for row in kept for v in row))
    sb.call(MAT_SET, p[:6] + [0x10001])
    again, _, _ = read(sb)
    check("1つでも違えば計算し直す", maxdiff(again, rotation(*p[3:6], 0x10001)) < 1e-12)
    sb.call(MAT_COMPOSE, [0, 0, 0, 0, 0, 0, 0x10000])
    check("0x1007ed00 は rz キャッシュを -1 にする", sb.i32(RZ_CACHE) == -1)
    check("0x100ade44 の初期値(ファイル上)も -1", img.i32(RZ_CACHE) == -1)

    print("\n--- 4. 合成は親を外側から ---")
    rnd = random.Random(7)
    cases = []
    for _ in range(300):
        c = [rnd.randint(-400000, 400000) for _ in range(3)] + [rnd.randint(-70000, 70000) for _ in range(3)] \
            + [rnd.randint(0, 300000)]
        q = [rnd.randint(-400000, 400000) for _ in range(3)] + [rnd.randint(-70000, 70000) for _ in range(3)] \
            + [rnd.randint(0, 300000)]
        cases.append((c, q))
    worst, bad = 0.0, 0
    for c, q in cases:
        reset(sb, c)
        sb.call(MAT_COMPOSE, q)
        m, t, s = read(sb)
        em, et, es = compose(q, group_matrix(*c))
        worst = max(worst, maxdiff(m, em))
        bad += (t != et) or (s != es)
    check("300通り: 行列 M' = Mp·M(1e-12 以内)", worst < 1e-12, f"max |Δ| = {worst:.1e}")
    check("300通り: t' = trunc(Mp·t + tp)、s' = trunc(s·sp/65536) が完全一致", bad == 0, f"{bad} 件ずれ")

    print("\n--- 5. Unicorn 既定の FPCW = 0 だと合わない ---")
    raw = Sandbox(img)
    worst0, bad0 = 0.0, 0
    for c, q in cases:
        raw.u32(RZ_CACHE, 0xFFFFFFFF)
        for fn, args in ((MAT_SET, c), (MAT_COMPOSE, q)):
            # Sandbox.call は FPCW を 0x27F に戻すので、ここだけ手で 0 を入れて走らせる
            esp = 0x00300000 + 0x8000 - 4
            raw.uc.mem_write(esp, struct.pack("<I", 0x00200000))
            for i, a in enumerate(args):
                raw.uc.mem_write(esp + 4 + 4 * i, struct.pack("<I", a & 0xFFFFFFFF))
            raw.uc.reg_write(UC.UC_X86_REG_ESP, esp)
            raw.uc.reg_write(UC.UC_X86_REG_FPCW, 0)
            raw.uc.emu_start(fn, 0x00200000, count=200000)
        m, t, s = read(raw)
        em, et, es = compose(q, group_matrix(*c))
        worst0 = max(worst0, maxdiff(m, em))
        bad0 += (t != et)
    print(f"  FPCW=0x0000: max |Δ| = {worst0:.1e}、平行移動のずれ {bad0}/300 件 "
          f"(FPCW=0x{MSVC_FPCW:04x}: {worst:.1e}、0 件)")
    check("FPCW=0 では行列が 1e-9 より大きくずれ、平行移動も食い違う", worst0 > 1e-9 and bad0 > 0)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
