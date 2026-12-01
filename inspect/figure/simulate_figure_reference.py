"""組み込み図形の整数忠実リファレンス実装と、実バイト列との端から端までの照合。

verify_*.py が個別に確かめた式(前処理 / 円 / 四角形の枠と塗りつぶし /
多角形・星型)を1本の Python 関数 `render(番号, サイズ, ライン幅, 縦横比, 色)` に
まとめ、**ローダ `0x10073470` → ローダが呼んだワーカー**を実バイト列のまま
走らせた結果と画素単位で比べる。パラメータは乱数で、トラックバーの範囲
(サイズ 1〜200 に絞る、ライン幅 1〜4000、縦横比 -1000〜1000)と番号 0〜6。

一致したら、各図形を小さいサイズで ASCII で描いて見せる(` ` = 透明、
`.:-=+*#%@` = 不透明度の9段階)。三角形が画像の上 3/4 にしか無いこと、
四角形の枠に中間値が無いこと、星型の内側の頂点などが目で確かめられる。

Run via main.py:
    uv run main.py inspect/figure/simulate_figure_reference.py
    uv run main.py inspect/figure/simulate_figure_reference.py --cases 40 --seed 3
"""

import argparse
import math
import random

from tools.cints import c_div, msvc_div, to_i32
from tools.filter_sandbox import FilterSandbox
from tools.pe_image import PEImage

LOADER = 0x10073470
G_MAXW, G_MAXH = 0x10196748, 0x101920E0
G_Y, G_CB, G_CR = 0x101E48B8, 0x101E48A8, 0x101E48B0
C = dict(pi=0x1009A4B0, two_pi=0x1009A738, pi5=0x1009A7E8, two_pi5=0x1009A7E0, inv2pi=0x1009A7D0,
         star=0x1009A7D8, sixty4th=0x1009A7C8, half=0x1009A3B0)
CAP = (200, 200)            # 最大キャンバス(テスト用)
FRAME = (160, 90)
NAMES = ["背景", "円", "四角形", "三角形", "五角形", "六角形", "星型"]


def mul(a, b):
    return to_i32(a * b)


# ---------------------------------------------------------------- reference --

def prologue(S, L, a):
    if S <= 0 or L <= 0:
        return None
    S = min(S, 0x4000)
    L = 0 if L > 0x4000 else L
    w = h = S
    if a < 0:
        h = msvc_div((a + 1000) * S)
    if a > 0:
        w = msvc_div((1000 - a) * S)
    if w == 0 or h == 0:
        return None
    return S, L, min(w, CAP[0]), min(h, CAP[1])


def circle(S, L, w, h):
    K = c_div(mul(c_div(mul(mul(S, S), 8), w), S), h)
    r = max(S - 2 * L - 1, 0) if L else 0
    Ki = c_div(mul(c_div(mul(mul(S, r), 8), w), S), h) if r else 0
    out = {}
    for y in range(h):
        Y = c_div(mul(2 * y - h + 1, S), h)
        for x in range(w):
            X = c_div(mul(2 * x - w + 1, S), w)
            t = to_i32(mul(S, S) - mul(Y, Y) - mul(X, X))
            a = 0 if t <= 0 else (c_div(to_i32(t << 12), K) if t < K else 0x1000)
            if r:
                u = to_i32(mul(X, X) - (mul(r, r) - mul(Y, Y)) + Ki)
                a = 0 if u < 0 else (c_div(mul(a, u), Ki) if u < Ki else a)
            out[(x, y)] = a
    return out


def polygon(k, S, N, L, w, h):
    ftol = int
    A, B, Cc = [0] * 10, [0] * 10, [0] * 10
    d = 0
    if N == 10:
        for i in range(0, 10, 2):
            ip = i * k["pi5"]
            ta = k["two_pi5"] + ip
            A[i], B[i] = ftol(math.sin(ta) * 65536.0), ftol(math.cos(ta) * -65536.0)
            tb = (i + 1) * k["pi5"] - k["pi5"]
            A[i + 1], B[i + 1] = ftol(math.sin(tb) * 65536.0), ftol(math.cos(tb) * -65536.0)
            Cc[i] = to_i32(ftol(math.sin(ip) * A[i] * S) - ftol(math.cos(ip) * B[i] * S) + 0x20000)
            p2 = (i + 2) * k["pi5"]
            Cc[i + 1] = to_i32(ftol(math.sin(p2) * A[i + 1] * S) - ftol(math.cos(p2) * B[i + 1] * S) + 0x20000)
        if L:
            d = to_i32(0x20000 - ftol(to_i32(L << 18) * k["star"]))
    else:
        for i in range(N):
            phi = i * k["two_pi"] / N
            th = k["pi"] / N + phi
            A[i], B[i] = ftol(math.sin(th) * 65536.0), ftol(math.cos(th) * -65536.0)
            Cc[i] = to_i32(ftol(math.sin(phi) * A[i] * S) - ftol(math.cos(phi) * B[i] * S) + 0x20000)
        if L:
            d = to_i32(ftol(to_i32(L << 18) * (math.cos(k["pi"] / N) * k["half"])) + 0x20000)
    kk = N * k["inv2pi"]
    out = {}
    for y in range(h):
        Y = 2 * y - h + 1
        for x in range(w):
            X = 2 * x - w + 1
            raw = ftol((math.atan2(-X, Y) + k["pi"]) * kk)
            s = raw % N
            v = to_i32(Cc[s] - mul(A[s], X) - mul(B[s], Y))
            a = 0x1000 if v >= 0x40000 else (0 if v <= 0 else ftol(v * k["sixty4th"]))
            if d and v > d:
                v2 = to_i32(v - d)
                a = 0 if v2 >= 0x40000 else mul(ftol((0x40000 - v2) * k["sixty4th"]), a) >> 12
            out[(x, y)] = a
    return out


def render(k, kind, S, L, a):
    """→ (戻り値, w, h, {(x,y): alpha} or None(矩形クリアで塗りつぶし), fpip+0xE4 or None)"""
    p = prologue(S, L, a)
    if p is None:
        return 0, None
    S, L, w, h = p
    if kind == 1:
        return 1, (w, h, circle(S, L, w, h), None)
    if 3 <= kind <= 6:
        N = {3: 3, 4: 5, 5: 6, 6: 10}[kind]
        side_w, side_h = min(S, CAP[0]), min(S, CAP[1])
        return 1, (side_w, side_h, polygon(k, S, N, L, side_w, side_h), msvc_div(a << 16))
    if kind != 2:
        w, h = FRAME
    if L > 0 and S > 2 * L:
        return 1, (w, h, {(x, y): 0 if (L <= x < w - L and L <= y < h - L) else 0x1000
                          for y in range(h) for x in range(w)}, None)
    return 1, (w, h, None, None)


# ------------------------------------------------------------------ emulate --

def emulate(img, kind, S, L, a, color):
    fs = FilterSandbox(img, CAP[0], CAP[1], scratch_size=0x400000)
    fs.set32(G_MAXW, CAP[0])
    fs.set32(G_MAXH, CAP[1])
    fs.fpip_set(0x0C, FRAME[0])
    fs.fpip_set(0x10, FRAME[1])
    fs.fpip_set(0x14, 1920)
    fs.fpip_set(0x18, 1080)
    fs.fpip_set(0xE4, 0xE4E4)
    ret = fs.call(LOADER, [fs.put_str(""), kind, color, S, L, a & 0xFFFFFFFF, 1, fs.fp, fs.fpip])
    for worker, p1, p2 in fs.multi_thread_calls():
        fs.run_threads(worker, 4, p1, p2)
    w, h = fs.fpip_get(0xB4), fs.fpip_get(0xB8)
    col = tuple(fs.sb.words(g, 1)[0] for g in (G_Y, G_CB, G_CR))
    clear = fs.table_calls(0x48)
    px = None if clear else {(x, y): fs.cv.pixel(x, y) for y in range(h) for x in range(w)}
    e4 = fs.fpip_get(0xE4, signed=True)
    return ret, w, h, px, col, clear, e4


def ascii_art(alpha, w, h, step=1):
    ramp = " .:-=+*#%@"
    lines = []
    for y in range(0, h, 2 * step):
        lines.append("".join(ramp[min(alpha[(x, y)] * 9 // 4096, 9)] for x in range(0, w, step)))
    return "\n".join(lines)


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="simulate_figure_reference.py")
    ap.add_argument("--cases", type=int, default=24)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args(argv or [])
    img = PEImage(dll_path)
    k = {name: img.f64(va) for name, va in C.items()}
    rnd = random.Random(args.seed)

    print("--- リファレンス vs 実バイト列(ローダ → ワーカー、全画素) ---")
    ok_all = 0
    cases = []
    for i in range(args.cases):
        kind = i % 7
        S = rnd.choice([rnd.randint(1, 63), rnd.randint(64, 200)])
        L = rnd.choice([4000, rnd.randint(1, 60), rnd.randint(1, 8)])
        a = rnd.choice([0, rnd.randint(-1000, 1000), rnd.randint(-300, 300)])
        cases.append((kind, S, L, a))
    for kind, S, L, a in cases:
        color = rnd.randint(0, 0xFFFFFF)
        ret_ref, body = render(k, kind, S, L, a)
        ret, w, h, px, col, clear, e4 = emulate(img, kind, S, L, a, color)
        if ret_ref == 0:
            ok = ret == 0
        else:
            rw, rh, alpha, re4 = body
            if alpha is None:
                ok = ret == 1 and (w, h) == (rw, rh) and len(clear) == 1 and clear[0][8] == 0x1000
            else:
                ok = ret == 1 and (w, h) == (rw, rh) and not clear and all(
                    px[p] == [*col, alpha[p]] for p in alpha)
            if re4 is not None:
                ok = ok and e4 == re4
        ok_all += ok
        print(f"  [{'ok' if ok else 'FAIL'}] {NAMES[kind]:<4} S={S:<3} L={L:<4} 縦横比={a:<5} → ret={ret} {w}x{h}"
              + (" 塗りつぶし(矩形クリア)" if clear else ""))
    print(f"\n{ok_all}/{len(cases)} cases match")

    print("\n--- 見本(実バイト列の出力、S = 40、縦は2行を1行に) ---")
    for kind, L, a in ((1, 4000, 0), (1, 6, 0), (1, 4000, 500), (2, 5, 0), (3, 4000, 0), (4, 4000, 0),
                       (5, 4000, 0), (6, 4000, 0), (6, 3, 0)):
        ret, w, h, px, col, clear, e4 = emulate(img, kind, 40, L, a, 0xFFFFFF)
        print(f"\n{NAMES[kind]}  サイズ 40  ライン幅 {L}  縦横比 {a / 10:+.1f}  → {w}x{h}"
              + (f"  (+0xE4 = {e4})" if 3 <= kind <= 6 else ""))
        print(ascii_art({p: v[3] for p, v in px.items()}, w, h))


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
