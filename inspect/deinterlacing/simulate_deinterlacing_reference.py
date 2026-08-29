"""`インターレース解除` の整数忠実リファレンス実装と、その出力の可視化。

再現しているもの:

  * `func_proc` の分岐(`ex_data[0]`:0 = 奇数解除 / 1 = 偶数解除 /
    2 = 二重化、3以上は 奇数解除 と同じ)と、`二重化` のバッファ入れ替え
  * `worker_field`:6候補のエッジ適応補間。飽和加減算・`psraw`(floor)・
    絶対値もどき `x >= 0 ? x : -x-1` まで含めて逐語
  * `worker_blend`:`(上 + 2*中 + 下) >> 2`
  * 端2行の複製(行 -1 ← 行 0、行 h ← 行 h-1)を **`w` 画素ぶんだけ**
  * `ceil(h/2) < 2`(= `h <= 2`)で `worker_field` が何もしないこと
  * バッファを**平坦な1次元配列**として扱うので、行の左右端で ±1 画素の
    窓が隣の行に食い込むこと(行幅 `pitch` を幅より広く取れば再現できる)

再現していないもの:

  * スレッド分割。実物は行を N 等分して並列に走らせるが、ここは1スレッド
    固定。[`verify_interpolation.py`](verify_interpolation.py) §1 が
    1〜16スレッドで実バイト列と一致することを確かめており、差が出うるのは
    左右端の1列だけである(§7)。

すべての式は [`verify_interpolation.py`](verify_interpolation.py) と
[`verify_blend.py`](verify_blend.py) が Unicorn で実バイト列を回して
ワード単位で照合済み。

Run via main.py:
    uv run main.py inspect/deinterlacing/simulate_deinterlacing_reference.py
    uv run main.py inspect/deinterlacing/simulate_deinterlacing_reference.py --type 2
    uv run main.py inspect/deinterlacing/simulate_deinterlacing_reference.py --scene edge --size 24
"""

import argparse

FULL = 4096
ODD, EVEN, DOUBLE = 0, 1, 2


def sat(v: int) -> int:
    """`paddsw` / `psubsw` ―― 符号付き16bit飽和。"""
    return -32768 if v < -32768 else (32767 if v > 32767 else v)


def f_abs(x: int) -> int:
    """`psraw xmm,15` → `pxor` の絶対値もどき。負側だけ1小さい。"""
    return x if x >= 0 else -x - 1


class Canvas:
    """8バイト/画素のオブジェクトバッファを平坦な配列として持つ。

    `pitch`(= `fpip+0xEC`)は幅と別で、実機では最大キャンバス幅である。
    行 -1 と行 h も持つ ―― ワーカーがそこに書くので、無いと再現できない。
    """

    def __init__(self, w: int, h: int, pitch: int | None = None, slack: int = 2):
        self.w, self.h = w, h
        self.pitch = pitch if pitch is not None else w + (w & 1)
        self.slack = slack
        self.px = {self.index(x, y): [0, 0, 0, 0]
                   for y in range(-slack, h + slack) for x in range(self.pitch)}

    def index(self, x: int, y: int) -> int:
        return y * self.pitch + x

    def get(self, x: int, y: int):
        return self.px[self.index(x, y)]

    def set(self, x: int, y: int, v):
        self.px[self.index(x, y)] = list(v)

    def copy(self):
        c = Canvas(self.w, self.h, self.pitch, self.slack)
        c.px = {k: list(v) for k, v in self.px.items()}
        return c


def duplicate_edges(cv: Canvas) -> None:
    """行 -1 ← 行 0、行 h ← 行 h-1。コピーは w 画素ぶんだけ。"""
    for x in range(cv.w):
        cv.set(x, -1, cv.get(x, 0))
    for x in range(cv.w):
        cv.set(x, cv.h, cv.get(x, cv.h - 1))


def worker_field(cv: Canvas, g_odd: int) -> None:
    """`0x1005b0d0`。行 `g_odd + 2k` を6候補のエッジ適応補間で作り直す。"""
    rows = (cv.h + 1) // 2
    if rows < 2:
        return
    duplicate_edges(cv)
    blocks = (cv.w + 1) // 2
    for k in range(rows):
        y = g_odd + 2 * k
        for j in range(blocks * 2):                # 1ブロック = 2画素
            i = cv.index(j, y)
            cur = list(cv.px[i])
            up, down = list(cv.px[i - cv.pitch]), list(cv.px[i + cv.pitch])
            diag = [list(cv.px[i - cv.pitch - 1]), list(cv.px[i + cv.pitch - 1]),
                    list(cv.px[i - cv.pitch + 1]), list(cv.px[i + cv.pitch + 1])]
            out = []
            for c in range(4):
                avg = sat(up[c] + down[c]) >> 1
                d0 = f_abs(sat(cur[c] - avg))
                acc = 0
                for d in diag:                     # 斜め4本、重み 1/8 ずつ
                    acc = sat(acc + (avg if f_abs(sat(cur[c] - d[c])) > d0 else d[c]))
                acc >>= 1
                for v in (up, down):               # 上下2本、重み 1/4 ずつ
                    acc = sat(acc + (avg if f_abs(sat(cur[c] - v[c])) > d0 else v[c]))
                out.append(acc >> 2)
            cv.px[i] = out                         # in-place(次のブロックが読む)


def worker_blend(cv: Canvas) -> Canvas:
    """`0x1005b3a0`。全行に 1:2:1 の縦フィルタ。書き先は対バッファ。"""
    if cv.h < 2:
        return cv
    duplicate_edges(cv)
    dst = Canvas(cv.w, cv.h, cv.pitch, cv.slack)
    blocks = (cv.w + 1) // 2
    for y in range(cv.h):
        for j in range(blocks * 2):
            i = cv.index(j, y)
            for c in range(4):
                mid = sat(cv.px[i][c] + cv.px[i][c])
                ends = sat(cv.px[i - cv.pitch][c] + cv.px[i + cv.pitch][c])
                dst.px[i][c] = sat(mid + ends) >> 2
    return dst


def func_proc(cv: Canvas, type_value: int) -> Canvas:
    """`0x1005b050`。返るのは「入れ替え後の画像バッファ」。"""
    if type_value == DOUBLE:
        return worker_blend(cv)                    # 対バッファと入れ替え
    worker_field(cv, 0 if type_value == EVEN else 1)
    return cv


# ---------------------------------------------------------------- テスト画像

def scene_comb(w: int, h: int) -> Canvas:
    """縦縞の板が横に動いているところを、インターレースで撮ったもの。

    偶数行は時刻 t、奇数行は時刻 t+1/2 の絵。フィールドごとに縞の位置が
    3画素ずれているので、フレームとして見ると櫛が立つ。
    """
    cv = Canvas(w, h, pitch=w + 4)
    for y in range(-cv.slack, h + cv.slack):
        shift = 0 if y % 2 == 0 else 3             # フィールド間の動き
        for x in range(cv.pitch):
            v = 3400 if ((x + shift) // 4) % 2 else 700
            cv.set(x, y, (v, 0, 0, FULL))
    return cv


def scene_edge(w: int, h: int) -> Canvas:
    """静止した急な斜めエッジ。櫛は無いので「解除」で崩れないのが理想。"""
    cv = Canvas(w, h, pitch=w + 4)
    for y in range(-cv.slack, h + cv.slack):
        for x in range(cv.pitch):
            v = 3600 if x * 2 > y * 3 else 500
            cv.set(x, y, (v, 0, 0, FULL))
    return cv


def scene_line(w: int, h: int) -> Canvas:
    """1ライン幅の水平な白線。縦解像度がどれだけ落ちるかが見える。"""
    cv = Canvas(w, h, pitch=w + 4)
    for y in range(-cv.slack, h + cv.slack):
        for x in range(cv.pitch):
            v = 4000 if y == h // 2 else 400
            cv.set(x, y, (v, 0, 0, FULL))
    return cv


SCENES = {"comb": scene_comb, "edge": scene_edge, "line": scene_line}

RAMP = " .:-=+*#%@"


def render(cv: Canvas, ch: int = 0):
    rows = []
    for y in range(cv.h):
        rows.append("".join(
            RAMP[min(max(cv.get(x, y)[ch] * (len(RAMP) - 1) // FULL, 0), len(RAMP) - 1)]
            for x in range(cv.w)))
    return rows


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="simulate_deinterlacing_reference")
    parser.add_argument("--type", type=int, default=None,
                        help="ex_data[0]: 0=奇数解除 1=偶数解除 2=二重化(既定は全部)")
    parser.add_argument("--scene", default="comb", choices=sorted(SCENES))
    parser.add_argument("--size", type=int, default=20)
    args = parser.parse_args(argv or [])

    w = h = args.size
    names = {ODD: "奇数解除", EVEN: "偶数解除", DOUBLE: "二重化"}
    types = [args.type] if args.type is not None else [ODD, EVEN, DOUBLE]

    src = SCENES[args.scene](w, h)
    outs = {t: func_proc(src.copy(), t) for t in types}

    print(f"シーン {args.scene!r}  {w}x{h}  行幅 pitch = {src.pitch}(幅より4画素広い)\n")
    cols = [("入力", render(src))] + [(names[t], render(outs[t])) for t in types]
    print("  " + "   ".join(f"{name:<{w}}" for name, _ in cols))
    for i in range(h):
        print("  " + "   ".join(f"{rows[i]:<{w}}" for _, rows in cols))

    print("\n  ワーカーが書き直した行:")
    for t in types:
        if t == DOUBLE:
            print(f"  {names[t]:<10} 0..{h - 1} の全行(対バッファへ書いて入れ替え)")
            continue
        g = 0 if t == EVEN else 1
        target = [g + 2 * k for k in range((h + 1) // 2)]
        changed = [y for y in target if 0 <= y < h
                   and any(outs[t].get(x, y) != src.get(x, y) for x in range(w))]
        print(f"  {names[t]:<10} g_odd = {g} -> {target}"
              f"   (うち値が実際に変わったのは {changed})")
    print("  補間の結果が元と一致する行もあるので、「書いた行」と「変わった行」は別。")

    print("\n  代表画素の値(x = 2 の列、輝度 Y):")
    header = "".join(f"{names[t]:>12}" for t in types)
    print(f"  {'行':>4}{'入力':>10}{header}")
    for y in range(min(h, 10)):
        cells = "".join(f"{outs[t].get(2, y)[0]:>12}" for t in types)
        print(f"  {y:>4}{src.get(2, y)[0]:>10}{cells}")

    if args.scene == "comb":
        print("\n  `奇数解除` / `偶数解除` は片方のフィールドだけを残して残りを")
        print("  作り直すので、縞は消えるが「時間的にどちらか一方の瞬間」になる。")
        print("  作り直した行が残す側と完全に同じにならないのは、縦のバーの境目で")
        print("  斜めの候補(左上/右上)が「捨てる側の値」と一致してしまい、")
        print("  エッジが斜めだと判定されるため ―― 境界が1画素ぶんなまる。")
        print("  `二重化` は両方を 50:50 で混ぜるので、動いた部分が二重に見える。")
    if args.scene == "line":
        print("\n  1ライン幅の線は「残す側のフィールドに乗っているか」で運命が変わる ――")
        print("  乗っていれば残るが上下の行ににじみ、乗っていなければほぼ消える。")
        print("  `二重化` はどちらの場合も 1/2 に薄まって上下ににじむ。")
    print("\n  端の行(0 と h-1)は、複製した行が自分自身のコピーなので")
    print("  内側と同じ扱いにならない ―― verify_interpolation.py §3 / verify_blend.py §6。")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
