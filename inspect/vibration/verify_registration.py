"""`振動` が何でできているか ―― そして `flag` の既存の記述が間違っていること。

6つの主張:

  1. **登録は2個で、`func_proc` は共有**(`0x100adf10` = オブジェクト効果、
     `0x100ae038` = フレームフィルタ、どちらも `0x100804b0`)。`+0x74` 拡張
     ブロックも `0x100adef0` の1個を共有する。トラックバー4本
     (`X`/`Y`/`Z`/`周期`)とチェックボックス2個は両者で完全に同じ。

  2. **`振動` の `flag` は `0x20` であって `0x8020` ではない。**
     [`inspect/base/README.md`](../base/README.md) §1 と
     [`filter_registration.md` §3](../common/filter_registration.md) は
     「`座標`/`拡大率`/… に加えて `振動` の9登録が bit 0x8000 を立てる」と
     書いているが、実際に立てているのは **8登録**で `振動` は入らない。
     `振動` は `座標` とまったく同じ `fpip+0xBC`/`+0xC0`/`+0xC4` の積み上げを
     するのに bit を持たない ―― つまり **bit 0x8000 は「遅延蓄積系かどうか」
     ではない**。

  3. **エフェクト固有コードは `0x100804b0`-`0x10080a50` の 1441 バイト・
     3関数**で、間は `ret` + `nop` 1バイトだけ。`func_proc` 本体と、
     専用の擬似乱数2本(`0x10080990` 生成 / `0x100809e0` 種置き)。

  4. **ワーカーが1つも無い。** `exec_multi_thread_func` を呼ばず、
     `*(fpip+0xAC)` の画素にも触らない。オブジェクト側は `fpip` の座標
     フィールドへ足すだけ、フレーム側は矩形クリア + 画像描画を1回ずつ呼ぶだけ。

  5. **擬似乱数の状態 `0x102308b4` / `0x102308b8` は振動の私物。**
     イメージ全体でこの2つに触るのは `0x10080990` / `0x100809e0` だけで、
     `ノイズ` も `ラスター` の `ランダム振幅` も別の仕組みを使っている。

  6. **`0x10080990` / `0x100809e0` は他から呼ばれない。** dword 即値としても
     `call`/`jmp` の rel32 としても、`func_proc` の中以外にヒットが無い。

Run via main.py:
    uv run main.py inspect/vibration/verify_registration.py
"""

import struct

from tools.disasm import function_body
from tools.filter_table import find, walk
from tools.pe_image import PEImage
from tools.xrefs import function_owners, nearest_owner, scan

NAME = "振動"
FUNC_PROC = 0x100804B0
PRNG_NEXT = 0x10080990
PRNG_SEED = 0x100809E0
FUNCS = (FUNC_PROC, PRNG_NEXT, PRNG_SEED)

PRNG_GLOBALS = {
    0x102308B4: "種置きが毎ステップ足す mix = n ^ (n>>2) ^ (n<<7)",
    0x102308B8: "擬似乱数の状態(32bit)",
}

FTOL = 0x10091AD8

# 他エフェクトの README が確定させているサイズ(比較用)
KNOWN_SIZES = {"フェード": 342, "凸エッジ": 846, "ルミナンスキー": 959,
               "斜めクリッピング": 1016}


def relative_branch_targets(img: PEImage) -> dict:
    """.text 全域の `call rel32` / `jmp rel32` を {target: [起点...]} で返す。

    tools.xrefs は dword 即値しか見ない。擬似乱数の2本は関数ポインタとして
    どこにも置かれていないので、「振動の外から呼ばれない」を言うには
    rel32 側を見る必要がある。
    """
    out = {}
    for s in img.pe.sections:
        if s.Name.rstrip(b"\x00") != b".text":
            continue
        base = img.image_base + s.VirtualAddress
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        data = img.data[s.VirtualAddress:s.VirtualAddress + size]
        for i in range(len(data) - 5):
            if data[i] in (0xE8, 0xE9):
                rel = struct.unpack_from("<i", data, i + 1)[0]
                out.setdefault(base + i + 5 + rel, []).append(base + i)
    return out


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    owners = function_owners(img)
    regs = find(img, NAME)

    print("--- 1. 登録エントリ ---")
    check("登録は2個(オブジェクト効果 + フレームフィルタ)", len(regs) == 2,
          f"{len(regs)} 個")
    for r in regs:
        print(f"  [{r.index}] struct=0x{r.struct_va:08x} flag=0x{r.flag:08x} "
              f"ext=0x{r.ext_va:08x} -> {r.role}")
    check("func_proc は2登録とも 0x100804b0(実装を共有)",
          {r.func_proc for r in regs} == {FUNC_PROC})
    check("+0x74 拡張ブロックも1個を共有",
          len({r.ext_va for r in regs}) == 1)
    check("func_init / func_exit / func_update / func_WndProc は全部 NULL",
          not any(r.func_init or r.func_exit or r.func_update or r.func_wndproc
                  for r in regs))
    check("ex_data も ex_data_def も無い",
          not any(r.ex_data_size or r.ex_data_def for r in regs))

    r = regs[0]
    print(f"\n  {'track':<8}{'raw def':>9}{'raw range':>16}{'scale':>7}"
          f"{'shown def':>12}{'drag':>18}{'group':>7}")
    for i, nm in enumerate(r.track_names):
        drag = "-"
        if r.drag_min and r.drag_max:
            drag = f"{r.drag_min[i]}..{r.drag_max[i]}"
        grp = r.slot1[i] if r.slot1 else 0
        print(f"  {nm:<8}{r.track_defaults[i]:>9}"
              f"{f'{r.track_s[i]}..{r.track_e[i]}':>16}{r.track_scale(i):>7}"
              f"{r.shown(i, r.track_defaults[i]):>12}{drag:>18}{grp:>7}")
    for i, nm in enumerate(r.check_names):
        print(f"  check[{i}] {nm!r} default={r.check_defaults[i]}")
    check("トラックバー4本 / チェックボックス2個",
          r.track_n == 4 and r.check_n == 2)
    check("表示スケールは4本とも 1 ―― UI の数字がそのまま生値",
          [r.track_scale(i) for i in range(4)] == [1, 1, 1, 1])
    check("既定値は X=10 Y=10 Z=0 周期=1",
          list(r.track_defaults) == [10, 10, 0, 1])
    check("周期 の生値範囲は 1..100(だから func_proc の下限クランプは保険)",
          (r.track_s[3], r.track_e[3]) == (1, 100))
    check("既定で ランダムに強さを変える だけ ON",
          list(r.check_defaults) == [1, 0])
    check("X/Y/Z にグループ化マーカーが無い ―― 3成分コントロールではない",
          not r.slot1 or not any(r.slot1))
    print("  (座標 は X/Y/Z を {1,1,-2} でまとめている。振動 の3本は独立した")
    print("   スライダーとして出る ―― param_scaling.md §1)")
    coord = find(img, "座標")[0]
    print(f"    座標 slot[1] = {coord.slot1}")
    print(f"    振動 slot[1] = {r.slot1}")

    print("\n--- 2. flag bit 0x8000 ―― 既存の記述の訂正 ---")
    with_bit = [x for x in walk(img) if x.flag & 0x8000]
    for x in with_bit:
        print(f"  [{x.index:>3}] {x.name:<14} flag=0x{x.flag:08x}")
    check("bit 0x8000 を立てる登録は 8個", len(with_bit) == 8, f"{len(with_bit)} 個")
    check("振動 はその中に入っていない",
          NAME not in [x.name for x in with_bit])
    check("振動 の2登録の flag は 0x20 / 0x00",
          sorted(x.flag for x in regs) == [0x00, 0x20],
          f"{[hex(x.flag) for x in regs]}")
    print("  → filter_registration.md §3 と inspect/base/README.md §1 の")
    print("    「9登録」「振動 も 0x8020」は誤り。座標 とまったく同じ")
    print("    fpip+0xBC/+0xC0/+0xC4 への加算をする 振動 が bit を持たないので、")
    print("    bit 0x8000 は「遅延蓄積系かどうか」を表してはいない。")

    print("\n--- 3. 1441バイト・3関数で全部 ---")
    total, span_end = 0, 0
    for addr, label in ((FUNC_PROC, "func_proc"), (PRNG_NEXT, "擬似乱数 生成"),
                        (PRNG_SEED, "擬似乱数 種置き")):
        body = function_body(img, addr, limit=0x600)
        end = body[-1].address + body[-1].size
        span_end = max(span_end, end)
        total += end - addr
        print(f"  0x{addr:08x}-0x{end - 1:08x}  {end - addr:>5} バイト  "
              f"{len(body):>3} 命令  {label}")
    span = span_end - FUNC_PROC
    print(f"  連続領域 0x{FUNC_PROC:08x}-0x{span_end - 1:08x} = {span} バイト "
          f"(うち命令 {total}、残り {span - total} バイトは nop)")
    check("3関数が隙間なく並んでいる", 0 <= span - total < 3 * 16,
          f"パディング {span - total} バイト")
    check("エフェクト固有コードは 1441 バイト", span == 1441, f"{span}")
    ranking = sorted(list(KNOWN_SIZES.items()) + [(NAME, span)], key=lambda kv: kv[1])
    print("  解析済みの小さいエフェクト: "
          + " < ".join(f"{n}({s})" for n, s in ranking))
    check("フェード/凸エッジ/ルミナンスキー/斜めクリッピング に次ぐ5番目",
          [n for n, _ in ranking].index(NAME) == 4)

    print("\n--- 4. ワーカーが無い ---")
    body = function_body(img, FUNC_PROC, limit=0x600)
    indirect = [i for i in body if i.mnemonic == "call" and not i.op_str.startswith("0x")]
    for i in indirect:
        print(f"  0x{i.address:08x}: call {i.op_str}")
    check("間接呼び出しは2箇所だけ", len(indirect) == 2)
    check("どちらも [fp+0x64] 経由 = 矩形クリア table[0x48] / 画像描画 table[0x34]",
          [i.op_str for i in indirect] == ["dword ptr [edx + 0x48]",
                                           "dword ptr [edx + 0x34]"],
          f"{[i.op_str for i in indirect]}")
    print("  → [fp+0x60]+0xCC (exec_multi_thread_func) の呼び出しが1つも無い。")
    print("    解析済みで同じなのは 座標/拡大率/透明度/回転(inspect/base の")
    print("    「遅延蓄積系」4つ)と 音量フェード。振動 はその両方の性質を持つ")
    print("    ―― オブジェクト側は遅延蓄積、フレーム側は table 経由の描画。")
    reads_pixels = [i for i in body if "0xac]" in i.op_str or "0xb0]" in i.op_str]
    check("*(fpip+0xAC) / *(fpip+0xB0) を読む命令も無い", not reads_pixels,
          f"{[hex(i.address) for i in reads_pixels]}")

    print("\n--- 5. 擬似乱数の状態は振動の私物 ---")
    for va, what in PRNG_GLOBALS.items():
        hits = scan(img, va)
        outside = [v for v in hits if not (FUNC_PROC <= v < span_end)]
        who = {nearest_owner(owners, v).split(" +")[0] for v in hits}
        print(f"  0x{va:08x}  {what}")
        print(f"     参照 {len(hits)} 箇所、所有者 {sorted(who)}")
        check(f"0x{va:08x} の参照は振動の中だけ", not outside,
              f"外の参照 {[hex(v) for v in outside]}")
    high_word = scan(img, 0x102308BA)
    check("状態の上位ワード 0x102308ba を読むのは生成関数の1命令だけ",
          len(high_word) == 1 and PRNG_NEXT <= high_word[0] < PRNG_SEED,
          f"{[hex(v) for v in high_word]}")

    print("\n--- 6. 擬似乱数2本の入口 ---")
    branches = relative_branch_targets(img)
    for addr, label in ((PRNG_NEXT, "生成"), (PRNG_SEED, "種置き")):
        rel = branches.get(addr, [])
        dwords = scan(img, addr)
        inside = [v for v in rel if FUNC_PROC <= v < span_end]
        print(f"  0x{addr:08x} {label:<6} rel32 call {len(rel)} 箇所 "
              f"(振動の中 {len(inside)})   dword 即値 {len(dwords)} 箇所")
        check(f"{label}: 呼び出しはすべて func_proc の中",
              len(rel) == len(inside) and not dwords,
              f"外 {[hex(v) for v in rel if v not in inside]}")
    check("生成は12箇所から呼ばれる(単純 3軸 + 複雑 3軸×3分岐)",
          len(branches.get(PRNG_NEXT, [])) == 12,
          f"{len(branches.get(PRNG_NEXT, []))} 箇所")
    check("種置きは2箇所(単純経路 / 複雑経路のオクターブループ)",
          len(branches.get(PRNG_SEED, [])) == 2)

    calls = sorted({int(i.op_str, 16) for i in body
                    if i.mnemonic == "call" and i.op_str.startswith("0x")})
    print(f"\n  func_proc の直接呼び出し先: {[hex(t) for t in calls]}")
    check("_ftol と擬似乱数2本以外を直接呼ばない",
          calls == sorted([FTOL, PRNG_NEXT, PRNG_SEED]),
          f"{[hex(t) for t in calls]}")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
