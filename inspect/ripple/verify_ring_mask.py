"""`詳細設定` の3つ ―― `波紋数` / `波紋間隔` / `増幅減衰回数`。

輪の通し番号は `n = floor(u)`(`u = (波面 - r2)/(幅×0.4)`)で、
**`n = 0` が波面のすぐ内側、`n < 0` が波面の外**である。3つの設定はどれも
この `n` だけを見て振幅を潰す/縮める:

    if (波紋数 != 0    && (n < 0 || n >= 波紋数))      振幅 = 0     // 0x10082fdc
    if (波紋間隔+1 != 0 && n % (波紋間隔+1) != 0)      振幅 = 0     // 0x10082ff6
    if (増幅減衰回数 > 0 && n < 増幅減衰回数)          振幅 *= n/回数 // 0x10083019
    if (増幅減衰回数 < 0)                                            // 0x1008301f
        n >= -回数 ? 元画素をそのまま : 振幅 *= (-回数 - n)/回数

`func_proc` は `波紋数` と `増幅減衰回数` を**あらかじめ `(波紋間隔+1)` 倍**
してからグローバルへ書く(`0x10082e39`)ので、`波紋間隔` を増やしても
「見える輪の本数」と「増幅にかかる輪の本数」は変わらない ―― 間引かれた
ぶんだけ範囲が広がる。

いちばん妙なのは **`増幅減衰回数` が負のとき、減衰だけでなく符号まで
反転する**ことである(`fidiv` の除数が負のまま)。変位の向きが逆になるので、
`減衰` のつもりで負値を入れると輪が裏返る。

Run via main.py:
    uv run main.py inspect/ripple/verify_ring_mask.py
"""

import math

from tools.disasm import disasm_range
from tools.pe_image import PEImage


def c_div(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def c_mod(a: int, b: int) -> int:
    return a - b * c_div(a, b)


def fold(num: int, interval: int, add: int):
    """`0x10082e0d`〜`0x10082e5a`。3つの ex_data をグローバル3個へ。"""
    step = interval + 1
    if step >= 1:
        num, add = num * step, add * step
    else:
        step = 0
    if num < 0:
        num = 0
    return num, step, add


def ring_index(u: float) -> int:
    """`0x10082f8c`〜`0x10082fa8`。`fcom` の結果で `_ftol` の後に `dec` する。"""
    n = int(u)                       # _ftol: 0方向切り捨て
    return n - 1 if u < 0 else n


def apply_mask(amp: float, n: int, num: int, step: int, add: int):
    """振幅への3つのマスク。`None` は「元画素をそのままコピー」。"""
    if num != 0 and (n < 0 or n >= num):
        amp = 0.0
    if step != 0 and c_mod(n, step) != 0:
        amp = 0.0
    if add > 0:
        if n < add:
            amp = amp * n / add
    elif add < 0:
        if n >= -add:
            return None
        amp = amp * (-(add + n)) / add
    if amp == 0.0:
        return None
    return amp


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    body = {}
    for lo, size in ((0x10082DA0, 0x10C), (0x10082EB0, 0x1B0)):
        body.update({i.address: i for i, _ in disasm_range(img, lo, size, resolve=False)})

    print("--- 1. 輪の番号 n = floor(u) ---")
    seq = [(0x10082f8c, "fcom", "qword ptr [0x1009a3c0]"),
           (0x10082f96, "test", "ah, 5"),
           (0x10082f99, "jp", "0x10082fa3"),
           (0x10082fa0, "dec", "eax")]
    for va, mnem, ops in seq:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("4命令が読み通り(0未満なら _ftol の結果から1引く)", all(checks[-4:]))
    print(f"  {'u':>8}{'_ftol(u)':>10}{'n = floor 相当':>16}")
    for u in (2.7, 0.5, 0.0, -0.5, -2.7, -3.0):
        print(f"  {u:>8.1f}{int(u):>10}{ring_index(u):>16}")
    checks.append(all(ring_index(u) == math.floor(u)
                      for u in (2.7, 0.5, 0.0, -0.5, -2.7)))
    check("非整数では floor と一致", checks[-1])
    check("負の整数ちょうどでは floor より 1 小さい ―― `dec` が余分に効く",
          ring_index(-3.0) == -4 and math.floor(-3.0) == -3)
    print("  `u` がちょうど負の整数になるのは `波面 - r2` が波長の整数倍のとき。")
    print("  実害は境界1本ぶん輪がずれることだけで、`r2` が double なので")
    print("  実際に踏むことはまず無い。")

    print("\n--- 2. 3つの ex_data の畳み方 ---")
    seq2 = [(0x10082e10, "inc", "ecx"),
            (0x10082e22, "cmp", "ecx, 1"),
            (0x10082e39, "imul", "edi, ecx"),
            (0x10082e3c, "imul", "edx, ecx"),
            (0x10082e4b, "test", "edi, edi")]
    for va, mnem, ops in seq2:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("5命令が読み通り", all(checks[-5:]))
    print(f"  {'波紋数':>8}{'波紋間隔':>10}{'増幅減衰回数':>14}"
          f"{'-> num':>10}{'step':>8}{'add':>8}")
    for a, b, c in ((0, 0, 0), (3, 0, 0), (3, 1, 0), (3, 2, 2), (0, 0, -4),
                    (-2, 0, 0)):
        print(f"  {a:>8}{b:>10}{c:>14}" + "{:>10}{:>8}{:>8}".format(*fold(a, b, c)))
    check("既定(全部 0)では num=0 / step=1 / add=0 = マスク無し",
          fold(0, 0, 0) == (0, 1, 0))
    check("波紋間隔 を増やすと 波紋数 も 増幅減衰回数 も同じ倍率で伸びる",
          fold(3, 1, 2) == (6, 2, 4))
    check("負の 波紋数 は 0 に潰れる = 制限なし", fold(-2, 0, 0)[0] == 0)

    print("\n--- 3. 波紋数 と 波紋間隔 ---")
    num, step, add = fold(3, 0, 0)
    kept = [n for n in range(-3, 8) if apply_mask(-1.0, n, num, step, add)]
    print(f"  波紋数=3 波紋間隔=0 -> 生き残る n: {kept}")
    check("波面のすぐ内側から3本だけ", kept == [0, 1, 2])
    num, step, add = fold(3, 1, 0)
    kept = [n for n in range(-3, 12) if apply_mask(-1.0, n, num, step, add)]
    print(f"  波紋数=3 波紋間隔=1 -> 生き残る n: {kept}")
    check("1本おきに3本 ―― 範囲は倍に伸びる", kept == [0, 2, 4])
    num, step, add = fold(0, 2, 0)
    kept = [n for n in range(-6, 10) if apply_mask(-1.0, n, num, step, add)]
    print(f"  波紋数=0 波紋間隔=2 -> 生き残る n: {kept}")
    check("波紋数=0 なら本数無制限で、外側(n<0)にも輪が出る",
          kept == [-6, -3, 0, 3, 6, 9])
    print("  → **`波紋数` を 0 のままにすると波面の外にも輪が出る**。")
    print("    有限の波紋列にしたいなら `波紋数` を入れる必要がある。")

    print("\n--- 4. 増幅減衰回数 ---")
    num, step, add = fold(0, 0, 4)
    print(f"  増幅減衰回数 = +4(振幅 -1.0 に対して):")
    print(f"    {'n':>4}{'倍率':>10}")
    for n in range(0, 7):
        got = apply_mask(-1.0, n, num, step, add)
        print(f"    {n:>4}{'0(そのまま)' if got is None else f'{got:>10.3f}':>10}")
    check("n = 0 は 0 倍(= 元画素そのまま)", apply_mask(-1.0, 0, num, step, add) is None)
    check("n = add で 1 倍に達し、以降は変わらない",
          abs(apply_mask(-1.0, 4, num, step, add) + 1.0) < 1e-12
          and abs(apply_mask(-1.0, 6, num, step, add) + 1.0) < 1e-12)
    print("  → 正の値は「波面から数えて何本かけて振幅を立ち上げるか」。")
    print("    立ち上がりは線形で、波面のすぐ内側の1本は必ず消える。")

    num, step, add = fold(0, 0, -4)
    print(f"\n  増幅減衰回数 = -4(同じく振幅 -1.0):")
    print(f"    {'n':>4}{'倍率':>10}")
    for n in range(0, 6):
        got = apply_mask(-1.0, n, num, step, add)
        print(f"    {n:>4}{'―(そのまま)' if got is None else f'{got:>10.3f}':>10}")
    check("n = 0 で **+1.0** ―― 符号が反転している",
          abs(apply_mask(-1.0, 0, num, step, add) - 1.0) < 1e-12)
    check("|n| が増えると 0 へ減衰し、n >= 4 で消える",
          abs(apply_mask(-1.0, 2, num, step, add) - 0.5) < 1e-12
          and apply_mask(-1.0, 4, num, step, add) is None)
    print("  → 大きさの振る舞いは「4本かけて減衰」で名前どおりだが、")
    print("    `fidiv` の除数が負のままなので**変位の向きが逆になる**。")
    print("    `高さ` の符号を反転したのと同じ効果が同時に起きる。")
    seq3 = [(0x1008301f, "mov", "edx, ecx"),
            (0x10083021, "neg", "edx"),
            (0x10083027, "add", "ecx, eax"),
            (0x10083029, "neg", "ecx"),
            (0x10083035, "fidiv", "dword ptr [0x10230940]")]
    for va, mnem, ops in seq3:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"    0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("負側は分子だけ符号を直し、分母は負のまま", all(checks[-5:]))

    print("\n--- 5. 振幅 0 は「元画素をそのままコピー」 ---")
    seq4 = [(0x1008303b, "fcom", "qword ptr [0x1009a3c0]"),
            (0x10083043, "test", "ah, 0x44"),
            (0x10083046, "jp", "0x1008305a"),
            (0x10083048, "mov", "eax, dword ptr [esi]"),
            (0x1008304a, "mov", "dword ptr [ebp], eax")]
    for va, mnem, ops in seq4:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("5命令が読み通り", all(checks[-5:]))
    print("  8バイト = 1画素を dword 2回で丸ごと写す。**双一次補間を通らない**ので、")
    print("  輪の外側は元の画像がビット単位でそのまま残る ―― マスクされた領域が")
    print("  にじまない理由。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
