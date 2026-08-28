"""`ランダム振幅` ―― 9本の正弦波を足し、`200704` で割って `横幅` に収める。

チェックを入れると変位関数 `0x10080e90` は12命令から**208命令**に膨らむ
(`0x10080ed6`〜`0x1008110b`)。中身は 3オクターブ × 3タップ = 9本の正弦波の
和で、各タップの**振幅が擬似乱数**である:

    t0 = 行 + 位相,  t1 = 行 + (位相 >> 1),  t2 = 行 + (位相 >> 2)
    base = 65536
    for i in 0..2:
        for (t, w) in ((t0, base), (t1, base>>1), (t2, base>>2)):
            k    = trunc(t / 高さ)                     // いま何波目か
            r    = 擬似乱数(mix(k) + fp[0xE4] + i + 定数)
            amp  = (r * (w + 1)) >> 16                 // ≒ r * w / 65536
            acc += trunc(amp * sin(2π t / 高さ) + 0.5)
        t0 *= 2 ; t1 *= 2 ; t2 *= 2 ; base >>= 1
    return trunc(横幅 * acc / 200704)

読みどころ:

  * **擬似乱数の1ステップが `振動` とビット単位で同じ**
    (`0x1c2d` で割った剰余 + `73c ^ 0x137bd137`、そして
    `c ^= (c<<7) ^ (c>>2)`)。`振動` は `0x10080990` という関数にしているが、
    こちらは**関数を呼ばずに9箇所へ展開**してある
    ([`inspect/vibration` §5](../vibration/README.md))。
  * **種は `trunc(t / 高さ)`**、つまり「いま何波目か」。だから振幅は
    **1波長ごとに**ランダムに変わり、波の中では一定である。
  * **除数 `200704` は取りうる最大値そのもの**
    ―― `(65536 + 32768 + 16384) × (1 + 1/2 + 1/4) = 200704`。
    おかげで `|ずれ| <= 横幅` が保証される。
  * `t1`/`t2` は位相を 1/2・1/4 にしたもの。**同じ波を違う速さで流した3枚**を
    重ねているので、スクロールが一様に見えない。

Run via main.py:
    uv run main.py inspect/raster/verify_random_amplitude.py
"""

import math

from tools.cints import msvc_div
from tools.disasm import disasm_range
from tools.pe_image import PEImage

MASK = 0xFFFFFFFF
PRNG_DIV = 0x1C2D
PRNG_XOR = 0x137BD137
NORMALISER_MAGIC = 0x5397829D      # 0x100810f2
NORMALISER_SHIFT = 16              # 0x100810fa
NORMALISER = 200704                # = 2^48 / magic、丸めまで含めて厳密


def prng_step(c: int) -> int:
    """`0x10080f30`〜`0x10080f5a` ほか。`振動` の `0x10080990` と同じ1ステップ。"""
    c &= MASK
    high = (c + (c + c * 8) * 8) & MASK
    c = ((c % PRNG_DIV) + c + (high ^ PRNG_XOR)) & MASK
    return (c ^ (((c << 7) & MASK) ^ (c >> 2))) & MASK


def mix(k: int) -> int:
    """`0x10080f15`〜`0x10080f1f`。`振動` の種置きと違い `shr`(論理シフト)。"""
    k &= MASK
    return (k ^ ((k << 7) & MASK) ^ (k >> 2)) & MASK


def random_offset(row: int, ph: int, amplitude: int, wavelength: int,
                  slot_id: int) -> int:
    """`0x10080ed6`〜`0x1008110b` の逐語再実装。"""
    ts = [row + ph, row + (ph >> 1), row + (ph >> 2)]
    base, acc = 0x10000, 0
    for i in range(3):
        for j, (t, extra) in enumerate(zip(ts, (0, 7, 13))):
            k = int(t / wavelength)                       # _ftol、0方向切り捨て
            state = prng_step((mix(k) + slot_id + i + extra) & MASK)
            r = ((state >> 16) ^ (state & 0xFFFF)) & MASK
            amp = (r * ((base >> j) + 1)) >> 16
            acc += int(amp * math.sin(2 * math.pi * t / wavelength) + 0.5)
        ts = [t * 2 for t in ts]
        base >>= 1
    return msvc_div(amplitude * acc, NORMALISER_MAGIC, NORMALISER_SHIFT)


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    body = {i.address: i for i, _ in disasm_range(img, 0x10080ED6, 0x240, resolve=False)}

    print("--- 1. 擬似乱数の1ステップは 振動 と同じ ---")
    seq = [(0x10080f21, "mov", "ebp, 0x1c2d"),
           (0x10080f30, "lea", "eax, [ecx + ecx*8]"),
           (0x10080f33, "lea", "edx, [ecx + eax*8]"),
           (0x10080f3c, "div", "ebp"),
           (0x10080f44, "xor", "esi, 0x137bd137"),
           (0x10080f52, "shl", "eax, 7"),
           (0x10080f55, "shr", "ecx, 2")]
    for va, mnem, ops in seq:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("7命令が読み通り", all(checks[-7:]))
    vib = {i.address: i for i, _ in disasm_range(img, 0x10080990, 0x50, resolve=False)}
    print("  振動 の 0x10080990 側:")
    for va in (0x10080998, 0x1008099d, 0x100809a0, 0x100809a9, 0x100809ab,
               0x100809bc, 0x100809bf):
        insn = vib[va]
        print(f"    0x{va:08x}: {insn.mnemonic} {insn.op_str}")
    check("除数 7213 と XOR 定数が一致",
          "0x1c2d" in vib[0x10080998].op_str
          and "0x137bd137" in vib[0x100809ab].op_str)
    print("  → **同じ擬似乱数を、`振動` は関数に、`ラスター` は展開して持つ。**")
    print("    種の作り方だけが違う(`振動` は時間・オブジェクト・枠、")
    print("     `ラスター` は「何波目か」・枠・オクターブ番号)。")

    seed_fn = {i.address: i for i, _
               in disasm_range(img, 0x100809E0, 0x40, resolve=False)}
    print("\n  種の混ぜ方の違い:")
    print(f"    振動   0x100809e9: {seed_fn[0x100809E9].mnemonic} "
          f"{seed_fn[0x100809E9].op_str}   (算術シフト)")
    print(f"    ラスター 0x10080f1c: {body[0x10080F1C].mnemonic} "
          f"{body[0x10080F1C].op_str}   (論理シフト)")
    check("振動 は sar、ラスター は shr ―― 負の k で結果が違う",
          seed_fn[0x100809E9].mnemonic == "sar"
          and body[0x10080F1C].mnemonic == "shr")

    print("\n--- 2. 3オクターブ × 3タップ ---")
    seq2 = [(0x10080ee6, "add", "eax, edx"),
            (0x10080ef6, "mov", "dword ptr [esp + 0x18], 0x10000"),
            (0x10081003, "sar", "edx, 2"),
            (0x10081006, "sar", "ebx, 1"),
            (0x1008100a, "inc", "edx"),
            (0x1008103d, "inc", "ebp"),
            (0x1008107e, "lea", "eax, [ebx + 1]"),
            (0x100810c2, "add", "ebp, ebp"),
            (0x100810cd, "cmp", "ebx, 3")]
    for va, mnem, ops in seq2:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("9命令が読み通り(重み 1 / 1/2 / 1/4、周期倍化、3周ループ)",
          all(checks[-9:]))
    print("  重みの基準は 65536 → 32768 → 16384 とオクターブごとに半分、")
    print("  その中で 1 / 1/2 / 1/4 の3タップ。位相も 1 / 1/2 / 1/4 と")
    print("  違うので、**3枚の層が別々の速さで流れる**。")

    print("\n--- 3. 除数 200704 は取りうる最大値そのもの ---")
    print(f"  0x100810f2: mov eax, 0x{NORMALISER_MAGIC:08x}")
    print(f"  0x100810fa: sar edx, {NORMALISER_SHIFT}")
    check("マジックナンバー除算の除数はちょうど 200704",
          all(msvc_div(x, NORMALISER_MAGIC, NORMALISER_SHIFT) == int(x / NORMALISER)
              for x in range(-3000000, 3000000, 7919)))
    bound = sum((65536 >> i) + ((65536 >> i) >> 1) + ((65536 >> i) >> 2)
                for i in range(3))
    print(f"  Σ_i (65536>>i) * (1 + 1/2 + 1/4) = {bound}")
    check("その値が除数と一致する", bound == NORMALISER, f"{bound}")
    print("  → 9本の正弦波がすべて振り切っても `横幅` を超えない、という設計。")

    print("\n--- 4. |ずれ| <= 横幅 の実測 ---")
    worst = 0
    for amp in (100, 1000, 2000):
        for wl in (7, 40, 300):
            for ph in (-500, 0, 137):
                for row in range(0, 400, 7):
                    v = random_offset(row, ph, amp, wl, 0x00010001)
                    worst = max(worst, abs(v) / amp)
    check("全サンプルで |ずれ| <= 横幅", worst <= 1.0, f"最大比 {worst:.3f}")
    print(f"  最大でも 横幅 の {worst:.1%} までしか振れない ―― 9本が同時に")
    print("  振り切ることは実際には起きないので、`ランダム振幅` をオンにすると")
    print("  **同じ 横幅 でも見た目の振れ幅は小さくなる**。")

    print("\n--- 5. 振幅は1波長ごとに変わる ---")
    wl, amp, ph, slot = 40, 100, 0, 0x00010001
    rows = list(range(0, 3 * wl))
    peaks = {}
    for row in rows:
        k = int((row + ph) / wl)
        peaks.setdefault(k, []).append(abs(random_offset(row, ph, amp, wl, slot)))
    print(f"  高さ = {wl}、横幅 = {amp}: 波ごとの最大 ずれ")
    for k in sorted(peaks):
        print(f"    {k} 波目: {max(peaks[k]):>4}")
    check("波ごとに最大値が違う(= 振幅がランダムに変わっている)",
          len({max(v) for v in peaks.values()}) > 1)
    print("  種が `trunc(t / 高さ)` なので、**波の境目でしか振幅が変わらない**。")
    print("  それが「ランダムな乱れ」ではなく「波ごとに強弱が付く」見え方になる理由。")

    print("\n--- 6. 種はエフェクト枠にしか依らない ---")
    a = [random_offset(r, 0, 100, 40, 0x00010001) for r in range(20)]
    b = [random_offset(r, 0, 100, 40, 0x00010002) for r in range(20)]
    print(f"  fp+0xE4 = 0x00010001: {a[:10]}")
    print(f"  fp+0xE4 = 0x00010002: {b[:10]}")
    check("エフェクト枠が違えば別の乱れになる", a != b)
    print("  `振動` と違って**オブジェクトの時間区間もサブオブジェクト番号も")
    print("  種に入らない**(`0x102308cc` に入るのは `fp+0xE4` だけ)。")
    print("  同じレイヤーに `ラスター` を2つ載せれば別々の乱れになるが、")
    print("  オブジェクトを時間軸で動かしても乱れ方は変わらない。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
