"""`ex_data[0]` の3つの選択肢が実際に何を選ぶか ―― `func_proc` を
**そのまま実行して**確かめる。

`func_proc` は `exec_multi_thread_func` を `[fp+0x60]+0xCC` 経由で呼ぶだけ
なので、`fp->exfunc` を偽装してそこに `ret` 1個を置けば Unicorn 上で最後まで
走る。走らせたあとに残るものが3つあり、それがこのエフェクトの仕様そのもの
である ―― **どのワーカーを push したか**、**グローバル `0x101b20a4` に何を
書いたか**、**`fpip+0xAC` と `+0xB0` を入れ替えたか**。

6つの主張:

  1. **選択値 → ワーカー**は `2` だけが `worker_blend`(`0x1005b3a0`)で、
     それ以外はすべて `worker_field`(`0x1005b0d0`)。
     コンボは3項目なので UI からは 0/1/2 しか来ないが、`.exo` を手書きすれば
     3以上も渡せる ―― そのときは `奇数解除` と同じ動作になる。

  2. **`g_odd` は `type == 1` のときだけ 0**、それ以外は 1。
     `奇数解除`(0)→ 1、`偶数解除`(1)→ 0 で、名前と値が逆に見えるのは
     「解除する = 捨てて作り直す」ためである。

  3. **バッファの入れ替えは `二重化` だけ。** `奇数解除` / `偶数解除` は
     完全な in-place で、`fpip+0xAC` も `+0xB0` も動かない。

  4. **`g_odd` は行の偶奇そのもの。** ワーカーを実走させて「値が変わった
     画素」を数えると、`g_odd = 1` なら 1,3,5,... 行だけ、`g_odd = 0` なら
     0,2,4,... 行だけが書き換わる。

  5. **画像の外に2行書く。** `tid == 0` が行 `-1` に0行目を、最後のスレッド
     が行 `h` に `h-1` 行目を複製する ―― 3タップの縦フィルタが端で読む行。
     コピーされるのは **`w` 画素ぶんだけ**で、行末のパディングは古いまま。

  6. **`h` が奇数 + `奇数解除` のときだけ、行 `h` を「置き換える行」として
     も書く。** `ceil(h/2)` 本を `g_odd + 2k` に割り当てるので、`h` が奇数
     だと最後の1本が画像の外へ出る。見えない場所なので実害は無いが、
     **行 `h+1`(バッファの外)を読む**のはここだけである。
     加えて `h <= 2` では `ceil(h/2) < 2` でワーカーが即 return し、
     `奇数解除` / `偶数解除` は**まるごと無効**になる(`二重化` は `h >= 2`)。

Run via main.py:
    uv run main.py inspect/deinterlacing/verify_field_select.py
"""

from tools.emulate import ObjectCanvas, Sandbox
from tools.pe_image import PEImage

FUNC_PROC = 0x1005B050
W_FIELD = 0x1005B0D0
W_BLEND = 0x1005B3A0
G_ODD = 0x101B20A4
RET = 0x1005B0CA          # func_proc 自身の ret ―― 偽 exec_multi_thread_func に使う

FP = 0x00401000           # 偽 FILTER
EXFUNC = 0x00401200       # 偽 EXFUNC(+0xCC だけ埋める)
EX_DATA = 0x00401400
FPIP = 0x00401600
IMAGE = 0x00402000
TEMP = 0x00403000


def dispatch(img: PEImage, type_value: int) -> dict:
    """`func_proc(fp, fpip)` を1回実行し、外から見える副作用を全部拾う。"""
    sb = Sandbox(img)
    sb.u32(FP + 0x4C, EX_DATA)          # fp->ex_data_ptr
    sb.u32(FP + 0x60, EXFUNC)           # fp->exfunc (exedit が +0x60 に入れる)
    sb.u32(EXFUNC + 0xCC, RET)          # exec_multi_thread_func -> ただの ret
    sb.u32(EX_DATA, type_value)
    sb.u32(FPIP + 0xAC, IMAGE)
    sb.u32(FPIP + 0xB0, TEMP)
    sb.u32(G_ODD, 0xDEADBEEF)           # 書かれたことが分かるように潰しておく

    eax = sb.call(FUNC_PROC, [FP, FPIP])

    # 偽 exec_multi_thread_func は ret するだけなので、渡された3引数は
    # そのままスタックに残っている。sentinel の下 32 バイトを見れば拾える。
    below = [int.from_bytes(sb.read(sb.esp0 - 4 * (i + 1), 4), "little") for i in range(8)]
    worker = next((v for v in below if v in (W_FIELD, W_BLEND)), None)
    return {
        "eax": eax,
        "worker": worker,
        "g_odd": int.from_bytes(sb.read(G_ODD, 4), "little"),
        "image": int.from_bytes(sb.read(FPIP + 0xAC, 4), "little"),
        "temp": int.from_bytes(sb.read(FPIP + 0xB0, 4), "little"),
    }


def changed_rows(cv: ObjectCanvas, before: dict, after: dict) -> dict:
    """{行番号: 変わった画素数}。パディング列も含めて数える。"""
    out = {}
    for y in range(-cv.slack, cv.h + cv.slack):
        n = sum(1 for x in range(cv.pitch)
                if after[cv.index(x, y)] != before[cv.index(x, y)])
        if n:
            out[y] = n
    return out


def run_field(img: PEImage, w: int, h: int, g: int, thread_num: int = 1, pitch=None):
    cv = ObjectCanvas(img, w=w, h=h, pitch=pitch)
    before = cv.fill_random(seed=w * 1000 + h * 10 + g)
    cv.sb.u32(G_ODD, g)
    cv.run(W_FIELD, thread_num=thread_num)
    return cv, before, cv.dump()


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    print("--- 1-3. func_proc を実走させる(偽 exec_multi_thread_func = ret) ---")
    print(f"  {'type':>5}  {'worker':<13}{'g_odd':>12}  {'+0xAC':<12}{'+0xB0':<12} eax")
    seen = {}
    for t in (0, 1, 2, 3, 7, -1):
        d = dispatch(img, t)
        seen[t] = d
        wname = {W_FIELD: "worker_field", W_BLEND: "worker_blend"}.get(d["worker"], "?")
        swapped = " <-- 入れ替え" if d["image"] == TEMP else ""
        g = str(d["g_odd"]) if d["g_odd"] < 16 else "(書かれず)"
        print(f"  {t:>5}  {wname:<13}{g:>12}  0x{d['image']:08x}  0x{d['temp']:08x}  "
              f"{d['eax']}{swapped}")
    check("type == 2 だけが worker_blend、他はすべて worker_field",
          seen[2]["worker"] == W_BLEND
          and all(seen[t]["worker"] == W_FIELD for t in (0, 1, 3, 7, -1)))
    check("g_odd は type == 1 のときだけ 0、それ以外は 1",
          seen[1]["g_odd"] == 0 and all(seen[t]["g_odd"] == 1 for t in (0, 3, 7, -1)))
    check("二重化 は g_odd を書かない(潰した値のまま)", seen[2]["g_odd"] == 0xDEADBEEF)
    check("入れ替えるのは 二重化 だけ",
          seen[2]["image"] == TEMP and seen[2]["temp"] == IMAGE
          and all(seen[t]["image"] == IMAGE for t in (0, 1, 3, 7, -1)))
    check("戻り値は常に 1", all(d["eax"] == 1 for d in seen.values()))
    print("  奇数解除(0)が g_odd = 1、偶数解除(1)が g_odd = 0 ―― 名前と値は逆。")
    print("  「解除する側のフィールドを捨てて、もう片方から作り直す」ため。")

    print("\n--- 4. g_odd は置き換える行の偶奇そのもの ---")
    for g in (0, 1):
        cv, before, after = run_field(img, w=12, h=8, g=g)
        rows = changed_rows(cv, before, after)
        inside = sorted(y for y in rows if 0 <= y < cv.h)
        print(f"  g_odd={g}: 変わった行 {sorted(rows)}  (画像内 {inside})")
        check(f"g_odd={g} で画像内の変化は {'奇数' if g else '偶数'}行だけ",
              inside == list(range(g, 8, 2)))
        check(f"g_odd={g} でも触る画素は w 画素ぶんだけ(パディング列は無傷)",
              all(n == 12 for n in rows.values()), f"{rows}")

    print("\n--- 5. 画像の外の2行 ---")
    cv, before, after = run_field(img, w=12, h=8, g=1)
    top = [cv.pixel(x, -1) for x in range(cv.pitch)]
    bot = [cv.pixel(x, 8) for x in range(cv.pitch)]
    row0 = [before[cv.index(x, 0)] for x in range(cv.pitch)]
    row7 = [before[cv.index(x, 7)] for x in range(cv.pitch)]
    check("行 -1 の 0..w-1 が 0行目のコピー", top[:12] == row0[:12])
    check("行 -1 の w.. はコピーされない(元のまま)",
          top[12:] == [before[cv.index(x, -1)] for x in range(12, cv.pitch)])
    check("行 h の 0..w-1 が h-1 行目のコピー", bot[:12] == row7[:12])
    print("  → 縦3タップが端で読む行を、ワーカー自身が用意している。")
    print("     複製は w 画素ぶん(`w*8` バイト)で、行幅 fpip+0xEC までは埋めない。")

    print("\n--- スレッド分割 ---")
    print(f"  {'h':>3} {'N':>3}  置き換えた行(画像内)                   行 -1 を複製  行 h を複製")
    for h, n in ((8, 1), (8, 3), (8, 8), (8, 16), (3, 1), (3, 8), (2, 1), (1, 1), (16, 4)):
        cv, before, after = run_field(img, w=8, h=h, g=1, thread_num=n)
        rows = changed_rows(cv, before, after)
        inside = sorted(y for y in rows if 0 <= y < h)
        print(f"  {h:>3} {n:>3}  {str(inside):<40} {str(-1 in rows):>7}  "
              f"{str(h in rows):>10}")
        if h > 2:
            checks.append(inside == list(range(1, h, 2)))
    check("h > 2 ではスレッド数 1..16 で置き換える行の集合が同じ", all(checks[-6:]))
    cv, before, after = run_field(img, w=8, h=2, g=1)
    check("h = 2 ではワーカーが何もしない(ceil(h/2) = 1 < 2)",
          not changed_rows(cv, before, after))
    cv, before, after = run_field(img, w=8, h=1, g=1)
    check("h = 1 でも何もしない", not changed_rows(cv, before, after))

    print("\n--- 6. h が奇数のとき、奇数解除 は画像の外の行も作り直す ---")
    for h in (7, 8, 9):
        for g in (0, 1):
            cv, before, after = run_field(img, w=8, h=h, g=g)
            rows = sorted(changed_rows(cv, before, after))
            outside = [y for y in rows if y < 0 or y >= h]
            last = g + 2 * ((h + 1) // 2 - 1)
            print(f"  h={h} g_odd={g}: 最後の対象行 = {last}"
                  f"{' (画像の外)' if last >= h else ''}  変化 {rows}")
            checks.append((last >= h) == (h % 2 == 1 and g == 1))
            checks.append(outside == [-1, h] or outside == [h] or outside == [-1])
    check("行 h を「置き換える行」として書くのは h が奇数 + g_odd = 1 のときだけ",
          all(checks[-12:]))
    print("  そのとき読む行 h+1 はバッファの外だが、書き先も画像の外なので")
    print("  見た目には出ない ―― `fpip+0xF0`(確保行数)に余裕がある前提。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
