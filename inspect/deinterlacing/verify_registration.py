"""`インターレース解除` が何でできているか ―― 3関数、グローバル1個、
そして **exedit で唯一 SSE2 で画素を計算するエフェクト**。

7つの主張:

  1. **登録は1個だけ**(`0x100a70e8`、`flag = 0x20` = オブジェクト効果)。
     `ぼかし` / `モザイク` / `単色化` のような「1実装2登録」ではなく、
     フレームフィルタ版が存在しない ―― したがって**6バイト画素の
     ワーカーが無い**。

  2. **トラックバーが1本も無い。** UI はコンボボックス1個だけで、
     `track_n = 0` は全100登録のうち10件、そのうち `check_n = 1` は
     `画像ファイル` / `フレームバッファ` / `インターレース解除` の3件。

  3. **コンボは3項目**(`奇数解除` / `偶数解除` / `二重化`)で、
     `check_name[0] = 0x100a70c0` から連続する cp932 文字列として並ぶ。
     `func_WndProc` は5登録が共有する汎用ハンドラ `0x10018080`、
     `FILTER+0x58` は `ルミナンスキー` と共有の `0x10065270`
     ([`filter_registration.md`](../common/filter_registration.md))。

  4. **`ex_data` は `type` 1本だけ**(4バイト)。`+0x70` フィールド表
     `0x100a70b8` は `{kind=1, size=4, "type"}` のみで、18登録が共有する
     文字列 `0x1009d6c4` を指す。`+0x74` は NULL(トラックバーが無いので
     表示スケールも要らない)。

  5. **エフェクト固有コードは `0x1005b050`-`0x1005b4fb` の 1196 バイト・
     3関数・367命令**(共有 UI コードは含まない)。触る構造体フィールドは
     `fp->ex_data_ptr` / `fp->exfunc` と `fpip` の
     `+0xAC`/`+0xB0`/`+0xB4`/`+0xB8`/`+0xEC` の**7つだけ** ―― トラックバーも
     チェックボックスも `fp->flag` も `fpip->frame` も読まない。

  6. **グローバルは1個だけ**(`0x101b20a4` = フィールドの偶奇)。参照3箇所
     すべてがこの1196バイトの中。`ex_data_def`(`0x101b20a8`)は
     そのすぐ隣の4バイトゼロ。

  7. **x87 は0命令、SSE2 は94命令。** そして image 全体を走査すると、
     `xmm` レジスタで**算術**をしているのは
     共有の色変換・合成ブロック(`0x1006f60c`-`0x10070200`)と
     **このエフェクトの2ワーカーだけ**である。他のエフェクトに出てくる
     `xmm` はすべてブロック転送・ゼロ埋めで、加減算もシフトも比較も無い。

Run via main.py:
    uv run main.py inspect/deinterlacing/verify_registration.py
"""

import re
from collections import Counter

from tools.disasm import disasm_range, make_md
from tools.filter_table import find, walk
from tools.pe_image import PEImage
from tools.xrefs import function_owners, nearest_owner, scan

NAME = "インターレース解除"
STRUCT = 0x100A70E8
FUNC_PROC = 0x1005B050
W_FIELD = 0x1005B0D0
W_BLEND = 0x1005B3A0
END = 0x1005B4FC
FIELD_TABLE = 0x100A70B8
COMBO = 0x100A70C0
SHARED_WNDPROC = 0x10018080
FILTER58 = 0x10065270
G_ODD = 0x101B20A4
EX_DATA_DEF = 0x101B20A8

FUNCS = [
    (FUNC_PROC, 0x1005B0CB, "func_proc ―― ex_data[0] で分岐、g_odd を書く、二重化 だけバッファ入れ替え"),
    (W_FIELD, 0x1005B394, "worker_field ―― 片フィールドを6候補のエッジ適応補間で作り直す"),
    (W_BLEND, END, "worker_blend ―― 全行に 1:2:1 の縦フィルタ、対バッファへ"),
]

# 「算術」とみなす SSE2 ニーモニックの接頭辞。転送(movdq*/movq/movd/movnt)と
# ゼロ化(pxor)、ブロードキャスト(punpck)は除く ―― memcpy/memset の SSE2 版は
# exedit のあちこちにあり、それらと「画素を計算している」ことを分けるため。
SIMD_ARITH = ("padd", "psub", "psra", "psll", "psrl", "pcmp", "pmul", "pmadd",
              "pavg", "pmin", "pmax", "pack")

SHARED_COMPOSITE = (0x1006F400, 0x10070300)   # 共有の RGB<->YCbCr / 合成ブロック

FIELD_RE = re.compile(r"\[(e[a-z]{2}) \+ (0x[0-9a-f]+)\]")
FIELD_MEANING = {
    0x4C: "fp->ex_data_ptr",
    0x60: "fp->exfunc(exedit が入れる EXFUNC*)",
    0xAC: "fpip: オブジェクトの画像バッファ",
    0xB0: "fpip: 対バッファ",
    0xB4: "fpip: 幅 w",
    0xB8: "fpip: 高さ h",
    0xCC: "EXFUNC+0xCC = exec_multi_thread_func",
    0xEC: "fpip: バッファの行幅 pitch [画素]",
}


def combo_items(img: PEImage, va: int, limit: int = 12):
    """`check_name[i]` の先から連続する cp932 文字列(空文字列で終端)。"""
    out = []
    for _ in range(limit):
        s = img.cstr(va)
        if not s:
            break
        out.append(s)
        va += len(s.encode("cp932")) + 1
    return out


def xmm_clusters(img: PEImage):
    """.text 全域を線形逆アセンブルし、`xmm` を使う命令を塊にまとめる。

    x86 は自己同期しないので、途中で復号に失敗したら1バイト進めて復帰する
    (`tools.xrefs` の `instruction_containing` と同じ事情)。誤復号が混じり
    うるので、判定は「塊の中に算術命令があるか」という粗い粒度でしか使わない。
    """
    md = make_md()
    lo, hi = 0x10001000, 0x1009A000
    data = img.code(lo, hi - lo)
    pos, hits = 0, []
    while pos < len(data):
        got = False
        for insn in md.disasm(data[pos:], lo + pos):
            got = True
            if "xmm" in insn.op_str:
                hits.append((insn.address, insn.mnemonic))
            pos = insn.address - lo + insn.size
        if not got:
            pos += 1
    clusters = []
    for addr, mn in hits:
        if clusters and addr - clusters[-1][-1][0] < 0x100:
            clusters[-1].append((addr, mn))
        else:
            clusters.append([(addr, mn)])
    return clusters


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    owners = function_owners(img)
    regs = find(img, NAME)

    print("--- 1. 登録は1個だけ ---")
    check("登録は1個", len(regs) == 1, f"{len(regs)} 個")
    r = regs[0]
    print(f"  [{r.index}] struct=0x{r.struct_va:08x} flag=0x{r.flag:08x} -> {r.role}")
    print(f"      func_proc=0x{r.func_proc:08x} func_init=0x{r.func_init:08x} "
          f"func_exit=0x{r.func_exit:08x} func_update=0x{r.func_update:08x}")
    print(f"      func_WndProc=0x{r.func_wndproc:08x} FILTER+0x58=0x{img.u32(r.struct_va + 0x58):08x}")
    print(f"      ex_data_size={r.ex_data_size} ex_data_def=0x{r.ex_data_def:08x} "
          f"+0x70=0x{img.u32(r.struct_va + 0x70):08x} +0x74=0x{r.ext_va:08x}")
    check("struct は 0x100a70e8 / flag = 0x20(オブジェクト効果)",
          r.struct_va == STRUCT and r.flag == 0x20)
    check("func_proc は 0x1005b050", r.func_proc == FUNC_PROC)
    check("func_init / func_exit / func_update はすべて NULL",
          not (r.func_init or r.func_exit or r.func_update))
    check("+0x74(表示スケール等)は NULL ―― トラックバーが無いので要らない",
          r.ext_va == 0)
    same_proc = [x for x in walk(img) if x.func_proc == FUNC_PROC]
    check("この func_proc を指す登録は他に無い(フレームフィルタ版が存在しない)",
          len(same_proc) == 1)

    print("\n--- 2. トラックバーが1本も無い ---")
    notrack = [x for x in walk(img) if x.track_n == 0]
    print(f"  track_n = 0 の登録: {len(notrack)} 件 {[x.name for x in notrack]}")
    one_combo = [x for x in notrack if x.check_n == 1]
    print(f"  そのうち check_n = 1: {[x.name for x in one_combo]}")
    check("track_n = 0 / check_n = 1", r.track_n == 0 and r.check_n == 1)
    check("track_n=0 かつ check_n=1 は3件で、その1つ", len(one_combo) == 3
          and NAME in [x.name for x in one_combo])
    check("check[0] の既定は -2 = コンボボックス", r.check_defaults[0] == -2)

    print("\n--- 3. コンボは3項目、UI コードは共有 ---")
    p = img.u32(img.u32(r.struct_va + 0x28))
    items = combo_items(img, p)
    print(f"  check_name[0] = 0x{p:08x}  {items}")
    check("項目は 奇数解除 / 偶数解除 / 二重化 の3つ",
          p == COMBO and items == ["奇数解除", "偶数解除", "二重化"])
    users = [x for x in walk(img) if x.func_wndproc == SHARED_WNDPROC]
    print(f"  func_WndProc 0x{SHARED_WNDPROC:08x} を共有する登録: {[x.name for x in users]}")
    check("汎用コンボハンドラを5登録で共有", len(users) == 5)
    f58 = [x for x in walk(img) if img.u32(x.struct_va + 0x58) == FILTER58]
    print(f"  FILTER+0x58 0x{FILTER58:08x} を共有する登録: {[x.name for x in f58]}")
    check("+0x58 は ルミナンスキー と2登録で共有",
          sorted(x.name for x in f58) == sorted(["ルミナンスキー", NAME]))
    check("どちらもエフェクト固有コードの外にある",
          not (FUNC_PROC <= SHARED_WNDPROC < END) and not (FUNC_PROC <= FILTER58 < END))

    print("\n--- 4. ex_data は type 1本だけ ---")
    fields, total = [], 0
    for i in range(4):
        kind = img.u16(FIELD_TABLE + 8 * i)
        size = img.u16(FIELD_TABLE + 8 * i + 2)
        ptr = img.u32(FIELD_TABLE + 8 * i + 4)
        name = img.cstr(ptr) if img.valid(ptr) and ptr else None
        fields.append((kind, size, name, ptr))
        print(f"    +0x{8 * i:02x}  kind={kind} size={size} {name!r} @0x{ptr:08x}")
        total += size
        if total >= r.ex_data_size:
            break
    check("宣言は type(4バイト)1本だけで ex_data_size を使い切る",
          [(f[0], f[1], f[2]) for f in fields] == [(1, 4, "type")] and r.ex_data_size == 4)
    check("文字列は18登録が共有する 0x1009d6c4", fields[0][3] == 0x1009D6C4,
          f"0x{fields[0][3]:08x}")
    print(f"  ex_data_def = 0x{r.ex_data_def:08x} : {r.ex_data_def_bytes.hex(' ')}")
    check("既定は 0 = 奇数解除", r.ex_data_def == EX_DATA_DEF
          and r.ex_data_def_bytes == b"\x00\x00\x00\x00")

    print("\n--- 5. 1196バイト・3関数・367命令 ---")
    total_b, total_i = 0, 0
    for lo, hi, label in FUNCS:
        n = sum(1 for _ in disasm_range(img, lo, hi - lo, resolve=False))
        total_b += hi - lo
        total_i += n
        print(f"  0x{lo:08x}-0x{hi - 1:08x}  {hi - lo:>4} バイト  {n:>3} 命令  {label}")
    span = END - FUNC_PROC
    print(f"  連続領域 0x{FUNC_PROC:08x}-0x{END - 1:08x} = {span} バイト "
          f"(本体 {total_b}、残り {span - total_b} は nop パディング)")
    check("固有コードは 1196 バイト", span == 1196, f"{span}")
    check("3関数が隙間なく並んでいる", 0 <= span - total_b < 3 * 16)
    check("命令は 367", total_i == 367, f"{total_i}")
    calls = [(i.address, i.op_str) for lo, hi, _ in FUNCS
             for i, _ in disasm_range(img, lo, hi - lo, resolve=False) if i.mnemonic == "call"]
    print(f"  call は {len(calls)} 箇所: {[(hex(a), s) for a, s in calls]}")
    check("直接 call は0箇所 ―― 間接の exec_multi_thread_func 2回だけ",
          all(not s.startswith("0x") for _, s in calls) and len(calls) == 2)
    check("2本のワーカーは call を1つも持たない(= Unicorn でそのまま回せる)",
          all(not (W_FIELD <= a < END) for a, _ in calls))

    print("\n  触る構造体フィールド(絶対オフセット付きのメモリ参照を全部数える):")
    fields = Counter()
    for lo, hi, _ in FUNCS:
        for insn, _ in disasm_range(img, lo, hi - lo, resolve=False):
            for m in FIELD_RE.finditer(insn.op_str):
                if int(m.group(2), 16) >= 0x40:      # スタックフレームは除く
                    fields[int(m.group(2), 16)] += 1
    for off, n in sorted(fields.items()):
        print(f"    +0x{off:02X}  {n:>2} 回   {FIELD_MEANING.get(off, '?')}")
    check("fpip は +0xAC/+0xB0/+0xB4/+0xB8/+0xEC の5つだけ、fp は +0x4C/+0x60 の2つだけ",
          sorted(fields) == [0x4C, 0x60, 0xAC, 0xB0, 0xB4, 0xB8, 0xCC, 0xEC])
    print("  → `fp->track` も `fp->check` も `fp->flag` も `fpip->frame` も読まない。")
    print("    `fpip+0xF0`(確保行数)も見ないので、行 -1 / 行 h の書き込みは")
    print("    バッファに余裕がある前提で無条件に走る。")

    print("\n--- 6. グローバルは1個 ---")
    hits = scan(img, G_ODD)
    for va in hits:
        print(f"  0x{va:08x}  ({nearest_owner(owners, va)})")
    check("0x101b20a4 の参照は3箇所", len(hits) == 3, f"{len(hits)} 箇所")
    check("3箇所とも 0x1005b050-0x1005b4fb の中",
          all(FUNC_PROC <= v < END for v in hits))
    print(f"  ex_data_def 0x{EX_DATA_DEF:08x} は g_odd のすぐ隣(+4)")
    check("g_odd + 4 == ex_data_def", G_ODD + 4 == EX_DATA_DEF)

    print("\n--- 7. x87 は0、SSE2 で画素を計算するのはここだけ ---")
    mn = Counter(i.mnemonic for lo, hi, _ in FUNCS
                 for i, _ in disasm_range(img, lo, hi - lo, resolve=False))
    x87 = sum(v for k, v in mn.items() if k.startswith("f") and k != "fs")
    simd = sum(v for k, v in mn.items()
               if k.startswith(("movdq", "movnt", "p")) and not k.startswith("pop")
               and not k.startswith("push"))
    print(f"  x87 = {x87} 命令 / SSE2 = {simd} 命令")
    print(f"  内訳: {dict(sorted((k, v) for k, v in mn.items() if k.startswith(('movdq', 'movnt', 'p')) and k not in ('pop', 'push')))}")
    check("x87 は0命令(浮動小数点を1つも使わない)", x87 == 0)
    check("SSE2 は94命令", simd == 94, f"{simd}")

    clusters = xmm_clusters(img)
    print(f"  image 全体の xmm 使用箇所: {len(clusters)} 塊")
    arith = []
    for c in clusters:
        kinds = {m for _, m in c}
        is_arith = any(k.startswith(SIMD_ARITH) for k in kinds)
        own = nearest_owner(owners, c[0][0]).split(" +")[0]
        tag = "算術" if is_arith else "転送のみ"
        print(f"    0x{c[0][0]:08x}-0x{c[-1][0]:08x} {len(c):>4} 命令  {tag:<8} {own}")
        if is_arith:
            arith.append((c[0][0], c[-1][0]))
    ours = [a for a in arith if W_FIELD <= a[0] < END]
    shared = [a for a in arith if SHARED_COMPOSITE[0] <= a[0] < SHARED_COMPOSITE[1]]
    check("算術をする塊は「共有の色変換・合成ブロック」と「このエフェクト」だけ",
          len(arith) == len(ours) + len(shared) and ours and shared,
          f"算術 {len(arith)} 塊 / 自分 {len(ours)} / 共有 {len(shared)}")
    check("うち自分のぶんは2塊(worker_field の画素ループと worker_blend の画素ループ)",
          len(ours) == 2)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
