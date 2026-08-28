"""`画像ループ` の整数忠実リファレンス実装と、その出力の可視化。

再現しているもの:

  * `横回数` / `縦回数` の下限クランプ
  * 静止した `速度X`/`速度Y` での総移動量 `速度 × frame / 10`
    (キーフレーム積分側は入力が要るので `--segments` で明示的に与える)
  * 非負の剰余と、4矩形による巻き戻し(`dst(x,y) = src((x+ox)%w, (y+oy)%h)`)
  * オブジェクト版のタイル縮小(キャンバス上限に収まらないとき)と
    `w×横回数` / `h×縦回数` への拡張
  * `個別オブジェクト` のタイル番号 `((親×縦回数 + 行)×横回数 + 列)` と総数

再現していないもの: `table[0x58]`(縮小)の補間そのもの。ここでは最近傍で
代用しているので、縮小が起きる設定では色が実機と一致しない ―― タイルの
**配置**を確かめるためのものである。

Run via main.py:
    uv run main.py inspect/image_loop/simulate_image_loop_reference.py
    uv run main.py inspect/image_loop/simulate_image_loop_reference.py --nx 3 --ny 2
    uv run main.py inspect/image_loop/simulate_image_loop_reference.py --speed-x 100 --frame 6
"""

import argparse

from tools.cints import c_div, c_mod, msvc_div

MAGIC_10 = 0x66666667


def positive_mod(v: int, m: int) -> int:
    return c_mod(c_mod(v, m) + m, m)


def scroll_offset(speed_raw: int, frame: int, segments=None) -> int:
    """総移動量[画素]。`segments` は [(速度, フレーム数), ...]。"""
    if segments:
        total, left = 0, frame
        for speed, span in segments:
            n = min(span, left)
            total += speed * n
            left -= n
            if left <= 0:
                break
        raw = total
    else:
        raw = speed_raw * frame
    return msvc_div(raw, MAGIC_10, 2)


def rewind(rows, ox: int, oy: int):
    """4矩形の巻き戻し。`table[0x44]` を4回呼ぶのと同じ結果。"""
    h, w = len(rows), len(rows[0])
    return [[rows[(y + oy) % h][(x + ox) % w] for x in range(w)] for y in range(h)]


def fit(w, h, nx, ny, max_w, max_h):
    tw = min(c_div(max_w, nx), w)
    th = min(c_div(max_h, ny), h)
    if tw == w and th == h:
        return w, h, False
    if h * tw > w * th:
        tw = max(c_div(w * th, h), 1)
    else:
        th = max(c_div(h * tw, w), 1)
    return tw, th, True


def shrink(rows, tw, th):
    """`table[0x58]` の代役(最近傍)。配置の確認用。"""
    h, w = len(rows), len(rows[0])
    return [[rows[y * h // th][x * w // tw] for x in range(tw)] for y in range(th)]


def tile(rows, nx, ny, ox, oy, max_w=4000, max_h=4000):
    """敷き詰め経路。`(出力, タイル寸法, 縮小したか)` を返す。"""
    h, w = len(rows), len(rows[0])
    tw, th, shrunk = fit(w, h, nx, ny, max_w, max_h)
    src = shrink(rows, tw, th) if shrunk else rows
    sx, sy = positive_mod(ox, tw), positive_mod(oy, th)
    out = [[src[(y + sy) % th][(x + sx) % tw] for x in range(tw * nx)]
           for y in range(th * ny)]
    return out, (tw, th), shrunk


def numbering(parent_index, parent_count, nx, ny):
    count = parent_count * ny * nx
    return [(((parent_index * ny + row) * nx) + col, count)
            for row in range(ny) for col in range(nx)]


def sample_image(w, h):
    """左上に印を持つ画像。巻き戻しと敷き詰めの向きが読めるようにする。"""
    out = []
    for y in range(h):
        row = []
        for x in range(w):
            if x < 2 and y < 2:
                row.append("#")
            elif y == 0 or x == 0:
                row.append("+")
            elif (x + y) % 5 == 0:
                row.append(":")
            else:
                row.append(".")
        out.append(row)
    return out


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--nx", type=int, default=2, help="横回数")
    parser.add_argument("--ny", type=int, default=2, help="縦回数")
    parser.add_argument("--speed-x", type=int, default=0, help="速度X の生値")
    parser.add_argument("--speed-y", type=int, default=0, help="速度Y の生値")
    parser.add_argument("--frame", type=int, default=0)
    parser.add_argument("--width", type=int, default=12)
    parser.add_argument("--height", type=int, default=8)
    parser.add_argument("--individual", action="store_true",
                        help="個別オブジェクト をオンにする")
    parser.add_argument("--parent-index", type=int, default=0)
    parser.add_argument("--parent-count", type=int, default=1)
    parser.add_argument("--max-canvas", type=int, default=4000)
    args = parser.parse_args(argv or [])

    nx, ny = max(args.nx, 1), max(args.ny, 1)
    src = sample_image(args.width, args.height)
    ox = scroll_offset(args.speed_x, args.frame)
    oy = scroll_offset(args.speed_y, args.frame)

    print(f"横回数={nx} 縦回数={ny} 速度X={args.speed_x / 10:.1f} "
          f"速度Y={args.speed_y / 10:.1f} frame={args.frame} "
          f"個別オブジェクト={'オン' if args.individual else 'オフ'}")
    print(f"入力 {args.width}x{args.height}、総移動量 ({ox}, {oy}) 画素 "
          f"-> 巻き戻し ({positive_mod(ox, args.width)}, "
          f"{positive_mod(oy, args.height)})\n")

    print("入力:")
    for row in src:
        print("  |" + "".join(row) + "|")

    if args.individual:
        rolled = rewind(src, positive_mod(ox, args.width),
                        positive_mod(oy, args.height))
        print("\n巻き戻し後(これを N 枚に分けて別オブジェクトとして描く):")
        for row in rolled:
            print("  |" + "".join(row) + "|")
        print(f"\nタイルの通し番号(親 {args.parent_index}/{args.parent_count}):")
        nums = numbering(args.parent_index, args.parent_count, nx, ny)
        for row in range(ny):
            print("  " + " ".join(f"{nums[row * nx + col][0]:>4}"
                                  for col in range(nx)))
        print(f"  総数 = {nums[0][1]}")
        print(f"\n最終キャンバス {args.width * nx}x{args.height * ny}、"
              f"func_proc は **return 0**(本体は描かれない)")
        return

    out, (tw, th), shrunk = tile(src, nx, ny, ox, oy,
                                 args.max_canvas, args.max_canvas)
    print(f"\n出力 {len(out[0])}x{len(out)}  "
          f"タイル {tw}x{th}{'(縮小あり)' if shrunk else ''}:")
    for row in out:
        print("  |" + "".join(row) + "|")
    print(f"\nfpip+0xB4 = {tw * nx}、fpip+0xB8 = {th * ny}、return 1")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
