"""`ミラー` の整数忠実リファレンス実装と、その出力の可視化。

再現しているもの:

  * `透明度` / `減衰` の `/1000` マジックナンバー除算と、`減衰` を
    **フレームの**寸法で割る正規化(`verify_decay.py`)
  * `2*寸法 > 上限` で何もしない / `境目調整 <= -寸法` で `return 0` /
    `境目調整` のクランプ(`verify_canvas_layout.py`)
  * `上側`/`左側` が元画像を物理的に動かし、`下側`/`右側` が動かさないこと
  * 継ぎ目からの距離に比例する係数と、その**下限が無いこと**(負のアルファも
    16bit の折り返しもそのまま出す)
  * `係数 == 0` の行だけ画素を丸ごと 0 で埋める特別扱い

再現していないもの: `table[0x44]` / `table[0x48]` はクリップ矩形やモード語の
細部を持つが、ここでは「単純コピー」「透明で塗り潰す」として扱っている
(`ミラー` が渡すモード語 `0x13000003` / フラグ `2` はまさにその意味である
―― [`blend_modes.md`](../common/blend_modes.md))。

Run via main.py:
    uv run main.py inspect/mirror/simulate_mirror_reference.py
    uv run main.py inspect/mirror/simulate_mirror_reference.py --type 0 --seam 3
    uv run main.py inspect/mirror/simulate_mirror_reference.py --type 2 --decay 3000
"""

import argparse

from tools.cints import c_div, msvc_div, sar

TYPES = {0: "上側", 1: "下側", 2: "左側", 3: "右側"}
# 画素は (y, cb, cr, a) の4つ組。透明は全部 0。
CLEAR = (0, 0, 0, 0)


def to_i16(x: int) -> int:
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


class Mirror:
    """`func_proc` + ワーカーを1つにまとめた参照実装。

    画像は `rows[y][x] = (y, cb, cr, a)` の二次元リスト。`apply` は新しい
    リストを返すか、`func_proc` が `return 0` する場合に `None` を返す。
    """

    def __init__(self, alpha_raw=0, decay_raw=0, seam=0, type_=1,
                 change_centre=False, frame_w=1280, frame_h=720,
                 max_w=4000, max_h=4000):
        self.opacity = 0x1000 - msvc_div(alpha_raw << 12)     # 0x1006a150
        self.decay = msvc_div(decay_raw << 12)                # 0x1006a170
        self.seam = seam                                      # 0x1006a191
        self.type = type_
        self.change_centre = change_centre
        self.frame_w, self.frame_h = frame_w, frame_h
        self.max_w, self.max_h = max_w, max_h
        self.centre_delta = 0                                 # fpip+0xD4 / +0xD8 への加算

    # ------------------------------------------------------------------

    def _factor(self, d: int) -> int:
        """継ぎ目から d 行(列)目に掛かる Q12 の係数。下限クランプは無い。"""
        return self.opacity - sar(self.per_step * d, 12)

    def _blend(self, src):
        """ワーカーの内側1画素ぶん。`self.f` は現在の行(列)の係数。"""
        if self.f == 0:                                       # 0x1006a725
            return CLEAR
        y, cb, cr, a = src
        return (y, cb, cr, to_i16(sar(a * self.f, 12)))       # 0x1006a743

    # ------------------------------------------------------------------

    def apply(self, rows):
        if self.type in (2, 3):
            # 横向きは行列を転置して縦向きと同じ処理に流し、最後に戻す。
            # 実装は別ワーカーだが、命令列は src/dst の入れ替えだけしか
            # 違わない(verify_workers.py §1)。
            flipped = Mirror.__new__(Mirror)
            flipped.__dict__.update(self.__dict__)
            flipped.type = 0 if self.type == 2 else 1
            flipped.frame_h = self.frame_w
            flipped.max_h = self.max_w
            out = flipped.apply([list(c) for c in zip(*rows)])
            self.centre_delta = flipped.centre_delta
            return None if out is None else [list(c) for c in zip(*out)]

        h, w = len(rows), len(rows[0])
        if 2 * h > self.max_h:                                # 0x1006a1c1
            return [r[:] for r in rows]                       # return 1、何もしない
        self.per_step = c_div(self.decay << 12, self.frame_h)  # 0x1006a1cd
        c = self.seam
        if -c >= h:                                           # 0x1006a1df
            return None                                       # return 0
        if c > 0 and 2 * (h + c) > self.max_h:                # 0x1006a1f3
            c = (self.max_h - 2 * h) >> 1
        h2 = h + c                                            # fpip+0xB8 = h'
        buf = [[CLEAR] * w for _ in range(2 * h2)]

        if self.type == 0:                                    # 上側
            if c > 0:
                # 0x1006a24c: 元画像を奥端へ動かし、0x1006a27e: 2c 行を消す
                for y in range(h):
                    buf[h + 2 * c + y] = list(rows[y])
            else:
                # 0x1006a2a7: 対バッファへ -c 行削って転送し、入れ替える
                for y in range(h2):
                    buf[h2 + y] = list(rows[y - c])
        else:                                                 # 下側
            for y in range(min(h, h2)):
                buf[y] = list(rows[y])
            if c > 0:
                for y in range(h, h + c):                     # 0x1006a39f
                    buf[y] = [CLEAR] * w

        # ワーカー(0x1006a680 / 0x1006a790)
        for d in range(h2):
            self.f = self._factor(d)
            src, dst = (h2 + d, h2 - 1 - d) if self.type == 0 else (h2 - 1 - d, h2 + d)
            buf[dst] = [self._blend(p) for p in buf[src]]

        if not self.change_centre:                            # 0x1006a2db
            sign = 1 if self.type == 0 else -1
            self.centre_delta = sign * ((h2 + c) << 11)
        return buf


def sample(w: int, h: int) -> list:
    """上ほど濃く、左に印を持つテスト画像。鏡像の向きが目で分かるようにする。"""
    out = []
    for y in range(h):
        a = 4096 - (4096 * y) // (2 * h)
        row = [(1000, 0, 0, a) for _ in range(w)]
        for x in range(min(3, w)):
            row[x] = (4000, 0, 0, 4096 if y < 2 else a)
        out.append(row)
    return out


def render(rows: list) -> list:
    """アルファを ASCII 8階調で。負は `!`、4096 超は `@`。"""
    ramp = " .:-=+*#"
    out = []
    for row in rows:
        line = []
        for _, _, _, a in row:
            if a < 0:
                line.append("!")
            elif a > 4096:
                line.append("@")
            else:
                line.append(ramp[min(7, a * 8 // 4097)])
        out.append("".join(line))
    return out


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--type", type=int, default=1, choices=(0, 1, 2, 3),
                        help="0=上側 1=下側(既定) 2=左側 3=右側")
    parser.add_argument("--alpha", type=int, default=0, help="透明度 の生値 0..1000")
    parser.add_argument("--decay", type=int, default=0, help="減衰 の生値 0..5000")
    parser.add_argument("--seam", type=int, default=0, help="境目調整 の生値")
    parser.add_argument("--change-centre", action="store_true")
    parser.add_argument("--width", type=int, default=16)
    parser.add_argument("--height", type=int, default=10)
    parser.add_argument("--frame-h", type=int, default=40,
                        help="減衰 の正規化に使うフレーム寸法(小さいほど急)")
    args = parser.parse_args(argv or [])

    m = Mirror(alpha_raw=args.alpha, decay_raw=args.decay, seam=args.seam,
               type_=args.type, change_centre=args.change_centre,
               frame_w=args.frame_h, frame_h=args.frame_h)
    src = sample(args.width, args.height)
    out = m.apply(src)

    print(f"ミラーの方向={TYPES[args.type]}  透明度={args.alpha / 10:.1f}  "
          f"減衰={args.decay / 10:.1f}  境目調整={args.seam}  "
          f"中心の位置を変更={'オン' if args.change_centre else 'オフ'}")
    print(f"入力 {args.width}x{args.height}、フレーム寸法 {args.frame_h}")
    print(f"不透明度={m.opacity} (Q12)、1行あたりの減衰="
          f"{c_div(m.decay << 12, args.frame_h)} (Q12)\n")

    print("入力:")
    for line in render(src):
        print("  |" + line + "|")
    if out is None:
        print("\n出力: func_proc が return 0 ―― オブジェクトごと描画されない")
        return
    print(f"\n出力 ({len(out[0])}x{len(out)}):")
    for line in render(out):
        print("  |" + line + "|")
    print(f"\nfpip+0x{'D8' if args.type < 2 else 'D4'} への加算: "
          f"{m.centre_delta} (1/4096画素) = {m.centre_delta / 4096:.2f} 画素")
    print("凡例:  ' '=透明  '#'=不透明  '!'=負のアルファ  '@'=4096超")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
