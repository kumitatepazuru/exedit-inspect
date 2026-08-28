"""擬似乱数 ―― `ランダムに強さを変える` の「ランダム」が何で決まるか。

`振動` は自前の32bit擬似乱数を2関数だけ持っている(`0x10080990` 生成 /
`0x100809e0` 種置き)。どちらも `ノイズ` の LUT とも CRT の `rand` とも
無関係で、状態 `0x102308b8` に触るのはこの2つだけ
(`verify_registration.py` §5)。

肝は**種の作り方**である:

    h = ((((fp[0xF0] << 4) ^ fpip[0x120]) << 4) ^ fp[0xEC]) << 8) ^ fp[0xE4]
    状態 = h を置いて (n mod 7) + 1 回だけ空回し     n = floor(frame / 周期)

`fp+0xEC` / `fp+0xF0` はこの区間の開始・終了フレーム、`fpip+0x120` は
サブオブジェクトの通し番号、`fp+0xE4` はエフェクト列の中での自分の位置
なので、**乱数はフレーム・オブジェクト・エフェクト枠だけの関数**である。
帰結:

  * 同じプロジェクトを何度描き直しても揺れ方が変わらない(プレビューと
    出力が一致する)。
  * オブジェクトを時間軸で動かすと `fp+0xEC`/`fp+0xF0` が変わるので、
    **揺れのパターンが丸ごと変わる**。長さを1フレーム変えても同じ。
  * 同じオブジェクトに `振動` を2つ載せると `fp+0xE4` が違うので別々に揺れる。
  * `オブジェクト分割` / `テキスト` の `文字毎に個別オブジェクト` /
    `画像ループ` の `個別オブジェクト` が作る分身は `fpip+0x120` が違うので
    別々に揺れる ―― これが `振動` が `fpip+0x120` を読む唯一の理由。

Run via main.py:
    uv run main.py inspect/vibration/verify_prng.py
"""

import statistics

from tools.disasm import disasm_range, function_body
from tools.pe_image import PEImage

MASK = 0xFFFFFFFF
PRNG_DIV = 0x1C2D          # 0x10080998 / 0x10080a17
PRNG_XOR = 0x137BD137      # 0x100809ab / 0x10080a2a
FUNC_PROC = 0x100804B0
PRNG_NEXT = 0x10080990
PRNG_SEED = 0x100809E0


def c_div(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def c_mod(a: int, b: int) -> int:
    return a - b * c_div(a, b)


def step(c: int) -> int:
    """`0x1008099d`〜`0x100809c6`(生成)と `0x10080a1c`〜`0x10080a41`(種置き)
    に共通の1ステップ。

        73c = c + 8*(9c)              lea eax,[ecx+ecx*8] / lea edx,[ecx+eax*8]
        c   = (c mod 7213) + c + ((73c) ^ 0x137bd137)     div は符号なし
        c  ^= (c << 7) ^ (c >> 2)                          shr = 論理シフト
    """
    c &= MASK
    high = (c + (c + c * 8) * 8) & MASK
    c = ((c % PRNG_DIV) + c + (high ^ PRNG_XOR)) & MASK
    return (c ^ (((c << 7) & MASK) ^ (c >> 2))) & MASK


def seed(hash_value: int, n: int) -> int:
    """`0x100809e0`。`mix` を毎ステップ足すのが生成側との唯一の違い。"""
    mix = (n ^ (n >> 2) ^ (n << 7)) & MASK
    state = hash_value & MASK
    for _ in range(c_mod(n, 7) + 1):
        state = step((state + mix) & MASK)
    return state


def rand(state: int, modulus: int = 0x1000) -> tuple:
    """`0x10080990`。返るのは `((新状態>>16) ^ 新状態) mod modulus`。"""
    state = step(state)
    return state, ((state >> 16) ^ state) % modulus


def seed_hash(seg_start, seg_end, sub_index, slot_id, salt=0) -> int:
    h = (seg_end << 4) & MASK
    h = (h ^ (sub_index & MASK)) & MASK
    h = ((h << 4) & MASK) ^ (seg_start & MASK)
    return (((h << 8) & MASK) ^ (salt & MASK) ^ (slot_id & MASK)) & MASK


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    print("--- 1. 定数と命令 ---")
    seq = [(0x10080998, "mov", "edi, 0x1c2d"),
           (0x1008099d, "lea", "eax, [ecx + ecx*8]"),
           (0x100809a0, "lea", "edx, [ecx + eax*8]"),
           (0x100809a9, "div", "edi"),
           (0x100809ab, "xor", "esi, 0x137bd137"),
           (0x100809bc, "shl", "eax, 7"),
           (0x100809bf, "shr", "edx, 2"),
           (0x100809d0, "mov", "ax, word ptr [0x102308ba]"),
           (0x100809d8, "div", "dword ptr [esp + 4]")]
    body = {i.address: i for i, _ in disasm_range(img, PRNG_NEXT, 0x50, resolve=False)}
    for va, mnem, ops in seq:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("生成側の9命令が読み通り", all(checks[-9:]))
    print("  `div`(符号なし)なので `c mod 7213` は常に非負。`shr edx,2` も")
    print("  論理シフトで、状態は最初から最後まで符号なし32bitとして扱われる。")

    sd = {i.address: i for i, _ in disasm_range(img, PRNG_SEED, 0x74, resolve=False)}
    seq2 = [(0x100809e9, "sar", "esi, 2"),
            (0x100809ec, "shl", "edx, 7"),
            (0x100809f4, "mov", "edi, 7"),
            (0x100809fa, "idiv", "edi"),
            (0x10080a0c, "lea", "edi, [edx + 1]"),
            (0x10080a15, "add", "ecx, esi"),
            (0x10080a43, "dec", "edi"),
            (0x10080a44, "jne", "0x10080a15")]
    for va, mnem, ops in seq2:
        insn = sd.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("種置き側の8命令が読み通り", all(checks[-8:]))
    print("  `dec edi` が**ループの末尾**にあるので回数はちょうど `(n mod 7)+1`。")
    print("  (angr は最後の1周を畳んで `while (i != 1)` と書くが、`jne` は")
    print("   ZF を見ているだけで、edi = 1 で入っても本体は1回走る。)")
    print("  `sar esi,2` は算術、`idiv edi` は0方向切り捨て ―― n が負なら")
    print("  反復回数 `(n mod 7)+1` が 0 以下になり、状態はハッシュそのままで")
    print("  一度も撹拌されない(integer_semantics.md §1)。")

    print("\n--- 2. 状態は毎回 種置き で上書きされる ---")
    calls = [(i.address, int(i.op_str, 16))
             for i in function_body(img, FUNC_PROC, limit=0x600)
             if i.mnemonic == "call" and i.op_str.startswith("0x")
             and int(i.op_str, 16) in (PRNG_NEXT, PRNG_SEED)]
    first = calls[0]
    print(f"  最初の擬似乱数呼び出し 0x{first[0]:08x} -> "
          f"0x{first[1]:08x} ({'種置き' if first[1] == PRNG_SEED else '生成'})")
    seeds = [a for a, t in calls if t == PRNG_SEED]
    check("生成の呼び出しはすべて、どれかの種置きより後ろにある",
          all(a > min(seeds) for a, t in calls if t == PRNG_NEXT))
    check("種置きは2箇所(単純経路 / 複雑経路のオクターブループ)", len(seeds) == 2,
          f"{[hex(a) for a in seeds]}")
    print("  → フレームをまたぐ状態が無い。`func_proc` は毎フレーム同じ入力から")
    print("    同じ乱数列を作り直す ―― 描き直しても揺れが変わらないのはこれ。")
    print("    `モーションブラー` が同じフレームを何度も描き直しても崩れない。")

    print("\n--- 3. 種は何で変わるか ---")
    base = dict(seg_start=100, seg_end=200, sub_index=0, slot_id=0x00010001)
    ref = seed_hash(**base)
    print(f"  基準 (区間 100..200、サブ番号 0、枠 0x00010001) -> h = 0x{ref:08x}")
    variants = {
        "区間の終わりを1フレーム伸ばす": dict(base, seg_end=201),
        "区間の始まりを1フレームずらす": dict(base, seg_start=101),
        "サブオブジェクト番号が1違う": dict(base, sub_index=1),
        "エフェクト列の中の位置が1違う": dict(base, slot_id=0x00010002),
    }
    for label, kw in variants.items():
        h = seed_hash(**kw)
        s0, s1 = seed(ref, 3), seed(h, 3)
        _, r0 = rand(s0)
        _, r1 = rand(s1)
        print(f"  {label:<28} h = 0x{h:08x}   最初の乱数 {r0:>4} -> {r1:>4}")
        checks.append(h != ref and r0 != r1)
    check("4つとも種が変わり、最初の乱数も変わる", all(checks[-4:]))

    print("\n--- 4. 反復回数は 1..7 しかない ---")
    counts = {c_mod(n, 7) + 1 for n in range(0, 200)}
    check("n >= 0 での反復回数は 1..7", counts == set(range(1, 8)), f"{sorted(counts)}")
    same_iters = [n for n in range(0, 200) if c_mod(n, 7) + 1 == 3]
    states = {seed(ref, n) for n in same_iters}
    check("反復回数が同じ n どうしでも状態は全部違う(mix が効いている)",
          len(states) == len(same_iters), f"{len(states)}/{len(same_iters)}")
    no_mix = {seed(ref, 0) for _ in same_iters}
    print(f"  反復回数 3 の n が {len(same_iters)} 通り、状態は {len(states)} 通り")
    print(f"  (mix を外すと当然 {len(no_mix)} 通りに潰れる)")

    print("\n--- 5. 分布 ---")
    vals = []
    state = seed(ref, 0)
    for _ in range(60000):
        state, v = rand(state)
        vals.append(v)
    mean = statistics.fmean(vals)
    print(f"  60000 個の平均 {mean:8.2f} (理想 2047.5)  "
          f"最小 {min(vals)}  最大 {max(vals)}  相異なる値 {len(set(vals))}/4096")
    check("平均が理想値の ±1%", abs(mean - 2047.5) < 20.5, f"{mean:.2f}")
    check("0..4095 を満遍なく取る", len(set(vals)) == 4096)
    print("  法が 4096 = 2^12 なので、返るのは `((c>>16)^c)` の下位12ビット。")
    print("  つまり `r/4096` が Q12 の振幅係数そのままになる(README §5)。")

    print("\n--- 6. X / Y / Z は別々の乱数を引く ---")
    state = seed(ref, 0)
    draws = []
    for _ in range(3):
        state, v = rand(state)
        draws.append(v)
    print(f"  1フレームぶんの3連続 = {draws}  (X, Y, Z の順)")
    check("3つとも違う値", len(set(draws)) == 3)
    print("  → `X = Y` にしても斜め45度には揺れない。X と Y の振幅が毎回")
    print("    独立に決まるので、軌跡は直線ではなく矩形の中の飛び回りになる。")
    print("  → `Z = 0` でも3本目の乱数は必ず引かれる(`0x1008060d` は")
    print("    track[2] を見ずに呼ばれる)。Z を 0 にしても X/Y の値は変わらない。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
