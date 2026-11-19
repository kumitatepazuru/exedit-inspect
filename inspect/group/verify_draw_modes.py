"""共有の描画ルーチン `0x10019160(fp, fpip, mode)` の中の、グループ制御にかかわる枝。

`0x10019160` はオブジェクトの描画フィルタが最終描画で呼ぶ共有ルーチンで、
第3引数 `mode` の下位ビットが「何をするか」を決める。

主張:

  1. **呼び手は6つ、グループを見る(`mode & 0x10`)のは4つ:**
     `標準描画` `(合成<<24)|0x111` / `拡張描画` `(合成<<24)|0x195(|0x100000)` /
     `パーティクル出力` `0x11d` / `グループ制御` `0x95d` は持ち、
     `部分フィルタ` `1` / `放射ブラー`(フレーム版)`0x80d` は持たない。

  2. **グループの枝:** `mode & 0x10` かつ `fpip+0x134 != NULL` なら
     `0x1005a120(&tmp, fpip+0x134, fp+0x120, fpip+0xA8, fpip+0x114)` を呼び、
     1 が返れば転送モード語 `md`(`table[0x34]` の第19引数)に `0x200000` を立てる。
     `fp+0x120` は描くオブジェクトのレイヤー(`obj+0x5C0` の写し)。

  3. **`+0x78` の枠の値は `track * 4096 / fp+0xCC[i]` で Q12 にする**(一致すれば
     `0x1000` の近道)。`fp+0xCC` は起動時の初期化ループが `+0x74` ブロックの
     表示スケール配列を写したもの(`0x100315b1`。`+0xD0`/`+0xD4`/`+0xD8` に残りの3スロット)。
     `グループ制御` の X/Y/Z(スケール 10)ではこれが `0x1005a120` の直書き
     `409.6` と同じ式になる。

  4. **選択中のメンバーには、グループ原点に 7×7 の印を描く**(`md & 0x200000` かつ
     `fpip->flag & 0x10` かつ `!(flag & 0x800)`): 原点 `(0,0,0)` を `md` 付きで
     `0x1007e560` に投影し、`table[0x24](…, 7, 7, Y=0x960, Cb=-1355, Cr=-1715, 0xc00, 0x100804, 0)`。
     色は BT.601 の逆変換で RGB ≈ (0, 255, 0) の緑。

  5. **`グループ制御` 自身の `mode = 0x95d`** のビットごとの意味(命令で示す):
     `0x8` → 転送先を NULL にして**画素を描かない**、`0x4` → 選択中なら中心に
     10×10 の印、`0x40` → 選択中ならクリック範囲を**フレーム全体**にする、
     `0x10` → 親のグループ制御の変換を受ける(入れ子のギズモが親の空間に出る)、
     `0x100` → カメラ制御の補助を通す、`0x800` → 位置の積み上げ(`fpip+0xBC`)を
     使わない2回目の `table[0x34]`、`0x1` → X/Y/Z が動いていれば `mode |= 2`。
     **`グループ制御` の `func_proc` がやるのはプレビュー上の操作点の用意だけ**で、
     メンバーへの効果は §2 の枝(メンバー側の描画)で起きる。

Run via main.py:
    uv run main.py inspect/group/verify_draw_modes.py
"""

from tools.disasm import disasm_range, dump_range
from tools.filter_table import walk
from tools.find_insn import function_start
from tools.pe_image import PEImage
from tools.xrefs import rel_callers

DRAW = 0x10019160
PALETTE = 0x100A1E80           # Y[6], Cb[6], Cr[6]

NOTES = {
    # §2 グループの枝
    0x100192A8: "mode & 0x10",
    0x100192B2: "fpip+0x134(レイヤーごとのグループ制御)",
    0x100192BC: "fpip+0x114(1/100 フレーム)",
    0x100192C2: "fpip+0xA8(現在フレーム)",
    0x100192C9: "fp+0x120 = このオブジェクトのレイヤー",
    0x100192D7: "0x1005a120(&tmp, table, layer, frame, subframe)",
    0x100192E3: "md |= 0x200000",
    # §3 +0x78 の枠
    0x10019410: "枠0(X)のトラック添字",
    0x10019416: "fp+0xCC = 表示スケール配列",
    0x10019426: "track == scale なら",
    0x10019435: "0x1000(= 1.0 px)",
    0x1001943C: "track * 4096.0 / scale",
    # §4 緑の印
    0x10019909: "md & 0x200000",
    0x10019919: "fpip->flag & 0x10(選択中)",
    0x10019921: "!(flag & 0x800)",
    0x10019957: "0x1007e560: 原点 (0,0,0) を md 付きで投影",
    0x10019980: "Cr = -1715",
    0x10019985: "Cb = -1355",
    0x1001998A: "Y = 0x960 = 2400",
    0x1001998F: "高さ 7",
    0x10019991: "幅 7",
    0x1001999C: "table[0x24]",
    # §5 mode のビット
    0x10019272: "fpip+0xF8 bit30 → mode |= 0x800",
    0x10019284: "mode & 0x800",
    0x1001928D: "→ クリック範囲の属性に 0x100000",
    0x100192F2: "mode & 0x100 → カメラ補助 0x10024530",
    0x100196A4: "mode & 1",
    0x100196E6: "X/Y/Z のどれかが動いていれば mode |= 2",
    0x10019851: "mode & 4 → 選択中なら中心に 10×10 の印",
    0x100198BB: "パレット[4] の Cr",
    0x100198C2: "パレット[4] の Cb",
    0x100198D9: "パレット[4] の Y(-1)",
    0x10019903: "table[0x24](…, x-5, y-5, 10, 10, …)",
    0x100199A2: "拡大率が 0 なら",
    0x100199AA: "mode |= 8",
    0x100199BA: "透明度 >= 0x1000 でも",
    0x100199D4: "mode & 8 なら",
    0x100199DE: "転送先 = NULL(画素を描かない)",
    0x100199E2: "そうでなければ fpip->ycp_edit",
    0x100199EF: "第19引数 = md",
    0x10019A48: "table[0x34](dst, x, y, z, …, md, fpip+0x144)",
    0x10019A7A: "mode & 0x40",
    0x10019A83: "選択中なら",
    0x10019AA2: "クリック範囲 = (0,0)-(w,h) のフレーム全体",
    0x10019AC0: "0x1001ab80 に登録",
    0x10019AC8: "mode & 0x800",
    0x10019ADF: "0x100a1ebc = 0 が11個と拡大率 0x10000 の静的な枠(fpip+0xBC の代わり)",
    0x10019C2D: "2回目の table[0x34](dst = NULL)",
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    names = {}
    for r in walk(img):
        names.setdefault(r.func_proc, r.name)

    print("--- 1. 呼び手とモード語 ---")
    sites = {}
    for src in sorted(rel_callers(img, DRAW)):
        st = function_start(img, src)
        ins = [i for i, _ in disasm_range(img, st, src - st + 5, resolve=False)]
        if not ins or ins[-1].address != src:
            continue
        tail = [f"{i.mnemonic} {i.op_str}" for i in ins[-12:]]
        imm = [t for t in tail if t.startswith(("push 0x", "or eax, 0x", "push 1"))]
        sites[names.get(st, hex(st))] = imm
        print(f"  0x{src:08x} {names.get(st, hex(st)):<10} {imm}")
    expect = {"放射ブラー": ["push 0x80d"], "拡張描画": ["or eax, 0x195", "or eax, 0x100000"],
              "グループ制御": ["push 0x95d"], "部分フィルタ": ["push 1"], "パーティクル出力": ["push 0x11d"],
              "標準描画": ["or eax, 0x111"]}
    check("呼び手は6つ、モード語は上の即値", sites == expect, f"{sites}")
    modes = {"放射ブラー": 0x80D, "拡張描画": 0x195, "グループ制御": 0x95D, "部分フィルタ": 1,
             "パーティクル出力": 0x11D, "標準描画": 0x111}
    grp = sorted(n for n, m in modes.items() if m & 0x10)
    check("mode & 0x10 を持つのは 標準描画 / 拡張描画 / パーティクル出力 / グループ制御",
          grp == sorted(["標準描画", "拡張描画", "パーティクル出力", "グループ制御"]))
    check("パーティクル出力 の func_proc も自前で 0x1005a120 を呼ぶ(0x1006ee2d)",
          0x1006EE2D in rel_callers(img, 0x1005A120) and function_start(img, 0x1006EE2D) == 0x1006ED50)

    insn = {i.address: f"{i.mnemonic} {i.op_str}" for i, _ in disasm_range(img, DRAW, 0x1A20, resolve=False)}

    def at(va, text):
        return insn.get(va) == text

    for label, (lo, hi) in {"2. グループの枝": (0x100192A8, 0x100192EB),
                            "3. +0x78 の枠 X": (0x10019410, 0x1001945A),
                            "4. 緑の印": (0x10019909, 0x100199A2),
                            "5. mode & 4: 中心の印": (0x10019851, 0x10019909),
                            "5. mode & 8 / 第19引数": (0x100199A2, 0x10019A4B),
                            "5. mode & 0x40: クリック範囲": (0x10019A70, 0x10019AC8),
                            "5. mode & 0x800 / bit30": (0x10019272, 0x10019295)}.items():
        dump_range(img, lo, hi - lo, label, resolve=False, annotations=NOTES)

    print("\n--- 2. グループの枝 ---")
    check("mode & 0x10 と fpip+0x134 で 0x1005a120 を呼び、1 なら md |= 0x200000",
          at(0x100192A8, "test byte ptr [esp + 0xf4], 0x10") and at(0x100192B2, "mov eax, dword ptr [ebx + 0x134]")
          and at(0x100192C9, "mov ecx, dword ptr [ebp + 0x120]") and at(0x100192D7, "call 0x1005a120")
          and at(0x100192E3, "or dword ptr [esp + 0x1c], 0x200000"))
    check("md([esp+0x1c])が table[0x34] の第19引数(push 1回後の [esp+0x20])",
          at(0x100199EF, "mov eax, dword ptr [esp + 0x20]") and at(0x100199EE, "push eax")
          and at(0x100199E5, "lea eax, [ebx + 0x144]"))

    print("\n--- 3. 枠の値と fp+0xCC ---")
    check("X = track == scale ? 0x1000 : track*4096.0/scale(scale = fp+0xCC[i])",
          at(0x10019416, "mov edx, dword ptr [ebp + 0xcc]") and at(0x10019426, "cmp eax, edx")
          and at(0x10019435, "mov eax, 0x1000") and at(0x10019446, "fidiv dword ptr [esp + 0x94]"))
    init = {i.address: f"{i.mnemonic} {i.op_str}" for i, _ in disasm_range(img, 0x1003159C, 0x40, resolve=False)}
    check("初期化ループが fp+0xCC/D0/D4/D8 = (+0x74)[0..3] を写す",
          init.get(0x1003159C) == "mov eax, dword ptr [esi + 0x74]"
          and init.get(0x100315B1) == "mov dword ptr [esi + 0xcc], edx"
          and init.get(0x100315BA) == "mov dword ptr [esi + 0xd0], edx"
          and init.get(0x100315C3) == "mov dword ptr [esi + 0xd4], edx"
          and init.get(0x100315CC) == "mov dword ptr [esi + 0xd8], eax")
    check("グループ制御 X の表示スケール 10 → 4096/10 = 409.6(0x1005a120 の定数)",
          img.f64(0x1009A508) == 409.6 and 4096 / 10 == 409.6)

    print("\n--- 4. 緑の印 ---")
    check("条件: md & 0x200000、flag & 0x10、!(flag & 0x800)",
          at(0x10019909, "test dword ptr [esp + 0x1c], 0x200000") and at(0x10019919, "test al, 0x10")
          and at(0x10019921, "test ah, 8"))
    check("7×7、(Y, Cb, Cr) = (0x960, -0x54b, -0x6b3)",
          at(0x1001998A, "push 0x960") and at(0x10019985, "push 0xfffffab5") and at(0x10019980, "push 0xfffff94d")
          and at(0x1001998F, "push 7") and at(0x10019991, "push 7"))
    y, cb, cr = 0x960, -0x54B, -0x6B3
    rgb = [round(max(0, min(4096, v)) * 255 / 4096) for v in
           (y + 1.402 * cr, y - 0.344136 * cb - 0.714136 * cr, y + 1.772 * cb)]
    print(f"  BT.601 逆変換: RGB = {rgb}")
    check("緑 (0, 255, 0)", rgb == [0, 255, 0])
    pal = [[img.i16(PALETTE + 12 * k + 2 * i) for i in range(6)] for k in range(3)]
    print(f"  パレット 0x100a1e80: Y={pal[0]} Cb={pal[1]} Cr={pal[2]}")
    cols = [[round(max(0, min(4096, v)) * 255 / 4096) for v in
             (Y + 1.402 * Cr, Y - 0.344136 * Cb - 0.714136 * Cr, Y + 1.772 * Cb)]
            for Y, Cb, Cr in zip(*pal)]
    print(f"  → RGB {cols}(添字4 の Y = -1 は特別値と推定)")
    check("パレットは 白 / 薄緑 / 薄赤 / 薄青 / (Y=-1) / 黒",
          cols[0] == [255, 255, 255] and cols[5] == [0, 0, 0] and pal[0][4] == -1
          and cols[1][1] == 255 and cols[2][0] == 255 and cols[3][2] == 255)
    check("中心の印(mode & 4)はパレット[4] の色(0x100a1e88/94/a0)",
          at(0x100198BB, "mov cx, word ptr [0x100a1ea0]") and at(0x100198C2, "mov dx, word ptr [0x100a1e94]")
          and at(0x100198D9, "mov cx, word ptr [0x100a1e88]"))

    print("\n--- 5. グループ制御の mode = 0x95d ---")
    bits = [b for b in range(12) if 0x95D >> b & 1]
    print(f"  0x95d のビット: {[hex(1 << b) for b in bits]}")
    check("0x95d = 0x800|0x100|0x40|0x10|0x8|0x4|0x1", 0x95D == 0x800 | 0x100 | 0x40 | 0x10 | 0x8 | 0x4 | 0x1)
    check("mode & 8 → 転送先 NULL", at(0x100199D4, "test byte ptr [esp + 0xf4], 8") and at(0x100199DE, "xor ecx, ecx")
          and at(0x100199E2, "mov ecx, dword ptr [ebx + 4]"))
    check("mode & 4 → 選択中の中心の印", at(0x10019851, "test byte ptr [esp + 0xf4], 4"))
    check("mode & 0x40 → 選択中ならクリック範囲 = フレーム全体((0,0)-(w,h))",
          at(0x10019A7A, "and eax, 0x40") and at(0x10019A9A, "mov eax, dword ptr [ebx + 0xc]")
          and at(0x10019AA8, "mov eax, dword ptr [ebx + 0x10]"))
    check("mode & 0x100 → カメラ補助、mode & 0x800 → 静的な枠 0x100a1ebc で2回目",
          at(0x100192F2, "test ah, 1") and at(0x10019ACF, "test ah, 8") and at(0x10019B16, "mov esi, 0x100a1ebc"))
    base = [img.i32(0x100A1EBC + 4 * i) for i in range(12)]
    check("0x100a1ebc は 0 が11個と +0x24(拡大率)= 0x10000", base == [0] * 9 + [0x10000, 0, 0], f"{base}")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
