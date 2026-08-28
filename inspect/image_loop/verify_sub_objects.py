"""`個別オブジェクト` ―― タイルを1枚ずつ**別のオブジェクトとして描き直す**。

チェックを入れると `func_proc` は敷き詰めをやめ、`横回数 × 縦回数` 枚の
タイルそれぞれについて

    1. `fpip+0xBC`〜`+0xE8`(描画パラメータ12個)を退避
    2. `fpip+0xB4`/`+0xB8` をタイル1枚の寸法に切り詰める
    3. `fpip+0xBC`/`+0xC0`(X/Y、Q12画素)にタイルの位置を足す
    4. `fpip+0x120` に通し番号、`+0x124` に総数、`fpip+0xF8` に bit25 を書く
    5. `0x1004b200`(別オブジェクトとして描画)を呼ぶ
    6. 退避したパラメータを書き戻す

を繰り返し、最後に `0x100487f0` を呼んで **`return 0`** する。
`return 0` はエフェクト列の打ち切り = 「もう描いたので本体は描かないで」の
合図である([`フェード` §6](../fade/README.md))。

この「分身に分けて自分は消える」形は `オブジェクト分割` と `テキスト` の
`文字毎に個別オブジェクト` と同じで、3者は `0x100487f0` を共有する
([`sub_object.md`](../common/sub_object.md))。番号の付け方は**入れ子**に
なっていて、`画像ループ` は親の番号を読んでから自分の番号を掛け合わせる。

Run via main.py:
    uv run main.py inspect/image_loop/verify_sub_objects.py
"""

from tools.disasm import disasm_range
from tools.pe_image import PEImage

PROC_OBJ = 0x1005A570
PROC_FRAME = 0x1005AC70


def numbering(parent_index, parent_count, nx, ny):
    """`0x1005a835`〜`0x1005a90e`。(通し番号, 総数) を全タイルぶん返す。"""
    count = parent_count * ny * nx                        # 0x1005a838 / 0x1005a849
    out = []
    for row in range(ny):
        base = (parent_index * ny + row) * nx             # 0x1005a841 / 0x1005a863
        for col in range(nx):
            out.append((base + col, count))               # 0x1005a905
    return out


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    obj = {i.address: i for i, _
           in disasm_range(img, PROC_OBJ, PROC_FRAME - PROC_OBJ, resolve=False)}

    print("--- 1. 分岐と、描画パラメータの退避・復元 ---")
    seq = [(0x1005a68f, "mov", "eax, dword ptr [ecx]"),
           (0x1005a697, "je", "0x1005a9c2"),
           (0x1005a6a1, "lea", "esi, [ebx + 0xbc]"),
           (0x1005a6a7, "mov", "ecx, 0xc"),
           (0x1005a6b0, "rep movsd", "dword ptr es:[edi], dword ptr [esi]"),
           (0x1005a941, "rep movsd", "dword ptr es:[edi], dword ptr [esi]")]
    for va, mnem, ops in seq:
        insn = obj.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("6命令が読み通り", all(checks[-6:]))
    print("  `check[0] == 0` なら敷き詰め(0x1005a9c2)へ。オンならこちら。")
    print("  `rep movsd` × 12 dword は `fpip+0xBC`〜`+0xE8` の描画パラメータ")
    print("  (X/Y/Z、3軸の回転、拡大率の分数2つ、透明度 ―― "
          "filter_registration.md §3)。")
    print("  1枚描くたびに書き戻すので、タイルどうしが干渉しない。")

    print("\n--- 2. タイルごとに寸法と位置を差し替える ---")
    seq2 = [(0x1005a882, "cmp", "dword ptr [ebx + 0xb4], edi"),
            (0x1005a88a, "mov", "dword ptr [ebx + 0xb4], edi"),
            (0x1005a89e, "mov", "dword ptr [ebx + 0xb8], eax"),
            (0x1005a8b6, "shl", "eax, 0xc"),
            (0x1005a8c2, "sar", "eax, 1"),
            (0x1005a8dd, "mov", "dword ptr [edi], edx"),
            (0x1005a8ff, "mov", "dword ptr [ebx + 0xc0], edx")]
    for va, mnem, ops in seq2:
        insn = obj.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("7命令が読み通り", all(checks[-7:]))
    print("  寸法は `min(現在の値, タイル寸法)` に切り詰める(最後のタイルが")
    print("  欠ける場合のため)。位置は `(タイル寸法 - 残り) << 12 / 2` を")
    print("  `fpip+0xBC`/`+0xC0` に足す ―― `<<12` が Q12 画素、`sar 1` が半分。")
    print("  つまり**タイルの中心のずれ**を座標として渡している。")

    print("\n--- 3. 通し番号の付け方は入れ子 ---")
    seq3 = [(0x1005a7ee, "mov", "eax, dword ptr [ebx + 0x120]"),
            (0x1005a7f4, "mov", "edx, dword ptr [ebx + 0x124]"),
            (0x1005a838, "imul", "ecx, ebp"),
            (0x1005a841, "imul", "ebp, dword ptr [esp + 0x20]"),
            (0x1005a849, "imul", "ecx, eax"),
            (0x1005a863, "imul", "ebp, dword ptr [esp + 0x14]"),
            (0x1005a8b0, "mov", "dword ptr [ebx + 0x124], ecx"),
            (0x1005a905, "lea", "edx, [ecx + ebp]"),
            (0x1005a90e, "mov", "dword ptr [ebx + 0x120], edx"),
            (0x1005a908, "or", "esi, 0x2000000"),
            (0x1005a914, "mov", "dword ptr [ebx + 0xf8], esi")]
    for va, mnem, ops in seq3:
        insn = obj.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("11命令が読み通り", all(checks[-11:]))
    print("  総数    = 親の総数 × 縦回数 × 横回数")
    print("  通し番号 = ((親の番号 × 縦回数) + 行) × 横回数 + 列")
    print(f"\n  {'親(番号/総数)':>16}{'横×縦':>8}  子の番号")
    for pi, pc, nx, ny in ((0, 1, 3, 2), (1, 4, 2, 2), (2, 3, 2, 1)):
        got = numbering(pi, pc, nx, ny)
        print(f"  {f'({pi}/{pc})':>16}{f'{nx}x{ny}':>8}  "
              f"{[i for i, _ in got]}  総数 {got[0][1]}")
        checks.append(len({i for i, _ in got}) == nx * ny
                      and all(0 <= i < got[0][1] for i, _ in got))
    check("番号は総数の範囲に収まり、重複しない", all(checks[-3:]))
    print("  → `オブジェクト分割` の中で `画像ループ` を使う、のように重ねても")
    print("    番号が衝突しない。`振動` はこの番号を乱数の種に混ぜるので、")
    print("    **タイルごとに違う揺れ方になる**(inspect/vibration §5)。")

    print("\n--- 4. 描いて、自分は消える ---")
    seq4 = [(0x1005a91a, "mov", "eax, dword ptr [eax + 0xe4]"),
            (0x1005a922, "or", "ecx, 0x1000000"),
            (0x1005a92b, "call", "0x1004b200"),
            (0x1005a9a1, "mov", "dword ptr [ebx + 0xb4], edi"),
            (0x1005a9ad, "call", "0x100487f0"),
            (0x1005a9b5, "xor", "eax, eax")]
    for va, mnem, ops in seq4:
        insn = obj.get(va)
        got = f"{insn.mnemonic} {insn.op_str}" if insn else "<命令境界に乗らない>"
        print(f"  0x{va:08x}: {got}")
        checks.append(insn is not None and insn.mnemonic == mnem and insn.op_str == ops)
    check("6命令が読み通り", all(checks[-6:]))
    print("  `0x1004b200(fp+0xE4, fpip, fp+0xE4 | 0x1000000)` は `シャドー` の")
    print("  `影を別オブジェクトで描画` と同じ入口。第3引数の bit24 が")
    print("  「ここから先のエフェクトを適用して描け」の意味だと読める。")
    print("  最後に寸法を `w×横回数` / `h×縦回数` に戻してから `0x100487f0` を")
    print("  呼び、**`return 0`** で自分自身の描画を打ち切る。")
    print("  `return 0` するのは解析済みで フェード / ミラー に次ぐ3例目で、")
    print("  「失敗」ではなく「もう描いた」の意味なのはこれが初めて。")

    print("\n--- 5. スクロールとの関係 ---")
    blits = sorted(a for a in obj if obj[a].mnemonic == "call"
                   and "0x44]" in obj[a].op_str)
    clears = sorted(a for a in obj if obj[a].mnemonic == "call"
                    and "0x48]" in obj[a].op_str)
    print(f"  table[0x44] 矩形転送: {[hex(a) for a in blits]}")
    print(f"  table[0x48] 矩形クリア: {[hex(a) for a in clears]}")
    check("巻き戻しの転送・クリア(0x1005a715 / 0x1005a7ac)は "
          "個別オブジェクト 経路の中",
          blits[0] < 0x1005A9C2 and clears[0] < 0x1005A9C2)
    check("敷き詰めの転送・クリア(0x1005aad3 / 0x1005abf5)は分岐の向こう側",
          blits[1] > 0x1005A9C2 and clears[1] > 0x1005A9C2)
    print("  → `個別オブジェクト` オンでは「元画像を巻き戻してから "
          "N枚に分けて描く」、")
    print("    オフでは「タイルの原点をずらして敷き詰める」。同じ見た目を")
    print("    別の手順で作っている。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
