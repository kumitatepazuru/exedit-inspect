"""`透明度` と `減衰` ―― 鏡像に掛かる Q12 の係数と、その**下限が無いこと**。

ワーカーが1行(1列)ごとに作るのは1つの数だけである(`0x1006a6fe`〜`0x1006a713`):

    係数(y) = 不透明度 - ((1行あたりの減衰 * y) >> 12)

    不透明度      = 4096 - trunc(透明度 * 4096 / 1000)      // 0x1006a150〜0x1006a16b
    1行あたりの減衰 = trunc(trunc(減衰*4096/1000) << 12 / フレーム寸法)
                                                            // 0x1006a1c9〜0x1006a1d4

`y` は継ぎ目からの距離で、画素ごとに

    y/cb/cr はそのままコピー、a' = (a * 係数) >> 12

を行う。ここで確かめるのは3つ:

  1. **`減衰` はフレームの寸法で正規化されている。** 割るのが `fpip+0x10`
     (フレーム高)/`fpip+0xC`(フレーム幅)であって、オブジェクトの寸法では
     ない。したがって `減衰 = 100.0` は「**画面の高さ1つぶんで消えきる**」で、
     オブジェクトの大きさを変えても勾配は変わらない。

  2. **係数に下限クランプが無い。** `係数 == 0` だけが特別扱い(画素を丸ごと
     0 で埋める)で、負は素通りする。`(a * 負) >> 12` は `sar` なので
     **負のアルファがそのまま16bitで書き戻される**。

  3. 係数が `-32768` を下回ると16bitストアで符号が戻り、**消えたはずの帯が
     もう一度不透明になる**。`減衰` を上げて背の高いオブジェクトに掛けると
     実際に踏める。

Run via main.py:
    uv run main.py inspect/mirror/verify_decay.py
"""

from tools.cints import MAGIC_1000, c_div, msvc_div, sar
from tools.disasm import disasm_range
from tools.pe_image import PEImage

WORKER_TOP = 0x1006A680


def to_i16(x: int) -> int:
    """`mov word ptr [ecx+6], bp` ―― 下位16bitだけが書かれる。"""
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


def opacity(alpha_raw: int) -> int:
    """`0x1006a150`〜`0x1006a16b`。`透明度` の生値(0..1000)→ Q12。"""
    return 0x1000 - msvc_div(alpha_raw << 12)


def decay_per_row(decay_raw: int, frame_dim: int) -> int:
    """`0x1006a170`〜`0x1006a18c` と `0x1006a1c9`〜`0x1006a1d4`。"""
    return c_div(msvc_div(decay_raw << 12) << 12, frame_dim)


def factor(y: int, alpha_raw: int, decay_raw: int, frame_dim: int) -> int:
    return opacity(alpha_raw) - sar(decay_per_row(decay_raw, frame_dim) * y, 12)


def out_alpha(a: int, f: int) -> int:
    """`0x1006a73f`〜`0x1006a756`。`f == 0` は画素ごと 0 で潰す。"""
    if f == 0:
        return 0
    return sar(a * f, 12)


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    print("--- 1. /1000 はマジックナンバー除算 ---")
    seq = [(0x1006a150, "mov", "eax, 0x10624dd3"),
           (0x1006a155, "shl", "ecx, 0xc"),
           (0x1006a158, "imul", "ecx"),
           (0x1006a15a, "sar", "edx, 6"),
           (0x1006a169, "sub", "eax, edx")]
    body = {i.address: i for i, _ in disasm_range(img, 0x1006A140, 0x60, resolve=False)}
    for va, mnem, ops in seq:
        insn = body.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("5命令が読み通り(0x10624dd3 / sar 6 = /1000)", all(checks[-5:]))
    check("マジックナンバーは param_scaling.md §4 の 0x10624dd3",
          MAGIC_1000 == 0x10624DD3)
    check("透明度 = 0 で不透明度 4096(鏡像はそのまま)", opacity(0) == 4096)
    check("透明度 = 1000 (= 100.0) で不透明度 0", opacity(1000) == 0)
    check("透明度 = 500 (= 50.0) で不透明度 2048", opacity(500) == 2048)

    print("\n--- 2. 減衰はフレームの寸法で正規化されている ---")
    print(f"  {'減衰(表示)':>12}{'D = 減衰*4096/1000':>20}"
          f"{'1行あたり(1080)':>18}{'消えきる行数':>14}")
    for shown, raw in ((0.0, 0), (50.0, 500), (100.0, 1000), (200.0, 2000),
                       (500.0, 5000)):
        d = msvc_div(raw << 12)
        per = decay_per_row(raw, 1080)
        rows = next((y for y in range(0, 20000) if factor(y, 0, raw, 1080) <= 0), None)
        print(f"  {shown:>12.1f}{d:>20}{per:>18}{str(rows):>14}")
        if raw:
            checks.append(abs(rows - 1080 * 1000 / raw) <= 2)
    check("消えきる行数 ≒ フレーム高 * 1000 / 減衰の生値", all(checks[-4:]))
    print("  → `減衰 = 100.0` は「画面の高さ1つで不透明度が 0 まで落ちる」。")
    print("    オブジェクトの高さは式に一切入らないので、**同じ設定なら")
    print("    大きいオブジェクトほど鏡像が長く残る**。")

    print("\n  同じ 減衰 でもフレーム寸法が変われば勾配が変わる:")
    for fd in (480, 720, 1080, 2160):
        rows = next(y for y in range(0, 20000) if factor(y, 0, 1000, fd) <= 0)
        print(f"    フレーム寸法 {fd:>5}   1行あたり {decay_per_row(1000, fd):>6}   "
            f"消えきる行数 {rows}")
    checks.append(all(abs(next(y for y in range(0, 20000)
                              if factor(y, 0, 1000, fd) <= 0) - fd) <= 2
                      for fd in (480, 720, 1080, 2160)))
    check("減衰 = 100.0 では消えきる行数 = フレーム寸法", checks[-1])

    print("\n--- 3. 係数に下限クランプが無い ---")
    seq2 = [(0x1006a704, "imul", "ebp, eax"),
            (0x1006a710, "sar", "ebp, 0xc"),
            (0x1006a713, "sub", "esi, ebp"),
            (0x1006a725, "cmp", "esi, ebp"),
            (0x1006a727, "je", "0x1006a74b"),
            (0x1006a73f, "movsx", "ebp, word ptr [edx + 6]"),
            (0x1006a743, "imul", "ebp, esi"),
            (0x1006a746, "sar", "ebp, 0xc"),
            (0x1006a756, "mov", "word ptr [ecx + 6], bp")]
    wbody = {i.address: i for i, _ in disasm_range(img, WORKER_TOP, 0x110, resolve=False)}
    for va, mnem, ops in seq2:
        insn = wbody.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("9命令が読み通り", all(checks[-9:]))
    clamps = [i for i, _ in disasm_range(img, WORKER_TOP, 0x110, resolve=False)
              if i.mnemonic in ("cmovl", "cmovg", "cmovle", "cmovge")]
    print(f"  ワーカー全88命令中の条件付き move: {len(clamps)} 個")
    check("`cmov` 系が1つも無い = クランプが無い", not clamps)
    print("  比較は `cmp esi, ebp`(ebp = 0)からの `je` 1本だけで、"
          "**等しいときにしか分岐しない**。")
    print("  つまり負は「色をコピーしてアルファに負の係数を掛ける」経路を通る。")

    print("\n--- 4. 負のアルファが実際に出る ---")
    print("  透明度 = 0.0、減衰 = 500.0、フレーム高 1080、元アルファ 4096")
    print(f"  {'y(継ぎ目からの行)':>18}{'係数':>10}{'出力アルファ':>14}"
          f"{'16bit に丸めた値':>18}")
    for y in (0, 100, 200, 216, 217, 400, 1000, 2000):
        f = factor(y, 0, 5000, 1080)
        a = out_alpha(4096, f)
        print(f"  {y:>18}{f:>10}{a:>14}{to_i16(a):>18}")
    neg = [y for y in range(0, 1080) if out_alpha(4096, factor(y, 0, 5000, 1080)) < 0]
    check("負のアルファになる行が存在する", bool(neg),
          f"最初は y = {neg[0] if neg else '-'}")
    print("  以降の合成がアルファを非負と仮定しているかは追っていない(§10)。")

    print("\n--- 5. 極端な設定では 16bit が折り返して**不透明に戻る** ---")
    print("  書き戻しは `mov word ptr [ecx+6], bp` の16bitストアなので、")
    print("  係数が -32768 を下回ると符号が反転する。")
    print(f"  {'減衰(表示)':>12}{'折り返す y':>12}{'そこでの係数':>14}"
          f"{'書かれる値':>12}")
    wrapped = []
    for shown, raw in ((100.0, 1000), (200.0, 2000), (500.0, 5000)):
        y = next((y for y in range(0, 4000)
                  if to_i16(out_alpha(4096, factor(y, 0, raw, 1080))) > 0
                  and out_alpha(4096, factor(y, 0, raw, 1080)) < 0), None)
        if y is None:
            print(f"  {shown:>12.1f}{'―':>12}{'―':>14}{'―':>12}")
            continue
        f = factor(y, 0, raw, 1080)
        wrapped.append((raw, y))
        print(f"  {shown:>12.1f}{y:>12}{f:>14}"
              f"{to_i16(out_alpha(4096, f)):>12}")
    check("減衰を上げると折り返す行が実際に現れる", bool(wrapped))
    check("折り返した先は 4096 を大きく超える = 過剰に不透明",
          all(to_i16(out_alpha(4096, factor(y, 0, raw, 1080))) > 4096
              for raw, y in wrapped))
    print("  つまり `減衰` を上げすぎると、消えたはずの遠くの帯が")
    print("  **もう一度濃く出てくる**。実機での見え方は未確認(§10)。")
    print("  折り返しに必要なのは 係数 < -32768、つまり")
    print("  `(1行あたりの減衰 * y) >> 12 > 不透明度 + 32768` で、")
    print("  上の例では継ぎ目から 1945 行 ―― キャンバス上限(0x101920e0)が")
    print("  その倍を許す設定でないと届かない。AviUtl の `最大画像サイズ` 次第。")

    print("\n--- 6. 係数がちょうど 0 になる行は稀 ---")
    exact = [y for y in range(0, 4000) if factor(y, 0, 5000, 1080) == 0]
    print(f"  透明度 = 0.0 / 減衰 = 500.0: 係数が 0 の行 {exact}")
    print("  (216行目が +1、217行目が -18。1行あたりの減衰が 4096 より")
    print("   ずっと大きいので、ランプは 0 をまたいで飛ぶ)")
    check("この設定では `係数 == 0` の特別扱いに一度も入らない", not exact)
    print("  確実に入るのは 透明度 = 100.0 の1点:")
    f0 = factor(0, 1000, 0, 1080)
    print(f"    透明度 = 100.0、減衰 = 0.0 -> 全行で係数 {f0}")
    check("そのとき全画素が y/cb/cr ごと 0 で潰される(色も残らない)",
          f0 == 0 and out_alpha(4096, f0) == 0)
    print("  → `透明度 = 100.0` は「アルファ 0」ではなく「画素を 0 で埋める」。")
    print("    アルファが 0 なら色は見えないので結果は同じだが、")
    print("    そこだけ経路が別であることは押さえておく。")

    print("\n--- 7. 減衰 = 0 なら定数倍 ---")
    check("減衰 = 0 では1行あたりの減衰も 0", decay_per_row(0, 1080) == 0)
    check("その場合の係数は全行 = 不透明度",
          {factor(y, 300, 0, 1080) for y in range(0, 3000)} == {opacity(300)})
    print(f"  透明度 = 30.0 なら係数は全行 {opacity(300)} = 元の "
          f"{opacity(300) / 4096:.1%}")
    print("  → 既定(透明度 = 0.0、減衰 = 0.0)では鏡像は**元画像とまったく同じ**"
          "明るさで出る。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
