"""グループ制御に**付けたフィルタ効果**が、メンバーのオブジェクト1つずつに掛かる仕組み。

`func_proc`(`0x1005a4c0`、37バイト・13命令)は2通りにしか動かない:

    if (fpip->flag & 0x80) return 1;               // 借り物の列の途中: 素通し
    0x10019160(fp, fpip, 0x95d);  return 0;        // 自分の番: ギズモだけ描いて列を打ち切る

`0x80` を立てるのはオブジェクト描画パイプライン `0x10049370` で、
「他のオブジェクトから借りてきたエフェクト列」を回している間だけである。

主張:

  1. **`func_proc` は `flag` の下位バイトの符号ビット(`0x80`)しか見ない。**
     立っていれば何も呼ばずに 1。立っていなければ
     `0x10019160(fp, fpip, 0x95d)` を呼んで 0。`fp` は渡すだけで読まない
     (未マップの番地を渡しても落ちない)。`flag` の他のビット(`0x80000000` を含む)は
     結果を変えない。

  2. **パイプラインはエフェクト列を「自分 → 直前オブジェクト → グループ制御の鎖」の
     順に並べる**(`obj->flag & 0x10000` のオブジェクトだけ):
     `list[0] = obj`、続いて `fpip+0x130` の下のレイヤーで `0x40000` かつ
     `!0x80000` のものを途切れるまで、最後に `g = fpip+0x134[obj+0x5C0]` から
     `g = fpip+0x134[g+0x5C0]` を NULL まで(`verify_layer_scan.py` の表)。

  3. **列を回すループ:** 各 `list[j]` の枠 0〜11 について、描画フィルタ
     (`fp->flag & 0x10`)と無効な枠(先頭オブジェクトの `+0xE4+枠` の bit0 が 0)を
     飛ばし、`fpip->flag &= 0x7fffff00` で下位バイトを毎回消してから
     **`j != 0` のときだけ `|= 0x80`**、`0x10047e30(list[j], 枠, …)` で `fp` を
     `list[j]` の値で埋めて `func_proc` を呼ぶ。戻り値が 1 以外なら最終描画せずに
     抜ける。

  4. **帰結:**
     * メンバーの列の中でグループ制御の枠0 が来ると `0x80` が立っているので素通しし、
       **その後ろに付けたフィルタがメンバー自身の画像に掛かる**(パラメータは
       グループ制御オブジェクトのもの)。メンバー自身のフィルタの**後**、内側の
       グループ → 外側のグループの順。
     * グループ制御を自分のオブジェクトとして描く番(`j = 0`)では `0x80` が無いので、
       ギズモを描いて 0 ―― 付けたフィルタはグループ制御自身には走らず、
       最終描画も無い。
     * 描画フィルタ(`flag & 0x10`)は借りない。グループ制御に `標準描画` は無いが、
       仮に何が付いていてもメンバーの最終描画はメンバー自身の描画フィルタで行う。

Run via main.py:
    uv run main.py inspect/group/verify_effect_chain.py
"""

from tools.disasm import disasm_range, dump_range, function_body
from tools.emulate import Sandbox
from tools.pe_image import PEImage

FUNC_PROC = 0x1005A4C0
DRAW = 0x10019160
PIPELINE = 0x10049370
UNMAPPED_FP = 0xDEAD0000

NOTES = {
    # 列の組み立て
    0x100493C6: "obj->flag & 0x10000 のときだけ列を組む",
    0x100493CD: "fpip+0x130(レイヤーごとのオブジェクト)",
    0x100493DD: "自分の1つ下のレイヤーから",
    0x100493EE: "0x40000 かつ",
    0x100493F6: "!0x80000(= 直前オブジェクト型)",
    0x100493FE: "list[n++] = それ",
    0x10049413: "fpip+0x134(レイヤーごとのグループ制御)",
    0x10049424: "list[0]->+0x5C0 = 自分のレイヤー",
    0x1004942A: "g = table[レイヤー]",
    0x10049431: "list[n++] = g",
    0x10049438: "g のレイヤー",
    0x1004943F: "g = table[g のレイヤー](親)",
    0x10049446: "列の長さ",
    # 列を回す
    0x10049617: "list[j]",
    0x1004972C: "枠のフィルタ",
    0x10049736: "flag & 0x10(描画フィルタ)は飛ばす",
    0x10049777: "先頭オブジェクトの +0xE4+枠 の bit0 = 有効",
    0x10049804: "flag &= 0x7fffff00(下位バイトを毎回消す)",
    0x100498DB: "j",
    0x100498E1: "j == 0 なら立てない",
    0x100498E5: "flag |= 0x80(借り物の列)",
    0x10049917: "0x10047e30(list[j], 枠, …, fpip) で fp を list[j] の値で埋める",
    0x1004993E: "func_proc(fp, fpip)",
    0x10049979: "戻り値 == 1",
    0x1004997C: "でなければ最終描画せずに抜ける",
    0x100499A4: "次の list[j]",
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    print("--- 1. func_proc は flag & 0x80 だけを見る ---")
    body = function_body(img, FUNC_PROC)
    for i in body:
        print(f"  0x{i.address:08x}: {i.mnemonic:<6} {i.op_str}")
    size = body[-1].address + body[-1].size - FUNC_PROC
    check("37バイト・13命令", size == 37 and len(body) == 13, f"{size} バイト / {len(body)} 命令")
    sb = Sandbox(img)
    sb.stub(DRAW, nargs=3)
    fpip = sb.scratch_base + 0x100
    rows = []
    for flag in (0x80, 0xFF, 0x80000080, 0x0, 0x7F, 0x100, 0x80000000, 0xFFFFFF7F):
        sb.u32(fpip, flag)
        sb.calls.clear()
        eax = sb.call(FUNC_PROC, [UNMAPPED_FP, fpip])
        rows.append((flag, eax, list(sb.calls)))
        print(f"  flag=0x{flag:08x} → ret={eax} calls={[(hex(t), [hex(x) for x in a]) for t, a in sb.calls]}")
    on = [r for r in rows if r[0] & 0x80]
    off = [r for r in rows if not r[0] & 0x80]
    check("flag & 0x80 なら 1 を返し、何も呼ばない", all(r[1] == 1 and not r[2] for r in on))
    check("そうでなければ 0x10019160(fp, fpip, 0x95d) を1回呼んで 0",
          all(r[1] == 0 and r[2] == [(DRAW, (UNMAPPED_FP, fpip, 0x95D))] for r in off))
    check("fp に未マップの番地を渡しても落ちない(読まない)", True)

    dump_range(img, 0x100493C6, 0x88, "2. 列の組み立て(0x10049370)", resolve=False, annotations=NOTES)
    dump_range(img, 0x1004960B, 0x28, "3. 列を回す: list[j]", resolve=False, annotations=NOTES)
    dump_range(img, 0x1004971D, 0x66, "3. 枠の選別", resolve=False, annotations=NOTES)
    dump_range(img, 0x10049802, 0x0E, "3. flag の下位バイトを消す", resolve=False, annotations=NOTES)
    dump_range(img, 0x100498DB, 0xD0, "3. 0x80 と呼び出し", resolve=False, annotations=NOTES)

    insn = {i.address: f"{i.mnemonic} {i.op_str}".strip() for i, _ in disasm_range(img, PIPELINE, 0x830, resolve=False)}

    def at(va, text):
        return insn.get(va) == text

    print("\n--- 2. 列は 自分 → 直前オブジェクト → グループ制御の鎖 ---")
    check("列は obj->flag & 0x10000 のときだけ組む", at(0x100493C6, "test eax, 0x10000")
          and at(0x100493CB, "je 0x1004944c"))
    check("直前オブジェクト型 = 下のレイヤーで 0x40000 かつ !0x80000。空のレイヤーは飛ばし、それ以外で終わり",
          at(0x100493EE, "test ecx, 0x40000") and at(0x100493F4, "je 0x1004940f")
          and at(0x100493F6, "test ecx, 0x80000") and at(0x100493FC, "jne 0x1004940f")
          and at(0x100493E8, "test eax, eax") and at(0x100493EA, "je 0x10049406"))
    check("鎖: g = table134[list[0]->+0x5C0]、以後 g = table134[g->+0x5C0] を NULL まで",
          at(0x10049413, "mov ecx, dword ptr [esi + 0x134]") and at(0x10049424, "mov eax, dword ptr [eax + 0x5c0]")
          and at(0x1004942A, "mov eax, dword ptr [ecx + eax*4]") and at(0x10049438, "mov eax, dword ptr [eax + 0x5c0]")
          and at(0x1004943F, "mov eax, dword ptr [ecx + eax*4]") and at(0x10049444, "jne 0x10049431"))

    print("\n--- 3. 列を回すループ ---")
    check("描画フィルタ(flag & 0x10)は飛ばす", at(0x10049736, "test cl, 0x10") and at(0x10049739, "jne 0x1004997e"))
    check("無効な枠(+0xE4+枠 の bit0 = 0)は飛ばす", at(0x10049777, "and al, 1") and at(0x1004977B, "jne 0x100497b9"))
    check("呼ぶ前に flag &= 0x7fffff00", at(0x10049804, "and ecx, 0x7fffff00") and at(0x1004980A, "mov dword ptr [esi], ecx"))
    check("j != 0 のときだけ flag |= 0x80", at(0x100498DB, "mov eax, dword ptr [esp + 0x1c]")
          and at(0x100498E1, "je 0x100498e9") and at(0x100498E5, "or al, 0x80"))
    check("j は外側ループの添字(0x1004960b で list[j] を引く同じ [esp+0x1c])",
          at(0x1004960B, "mov eax, dword ptr [esp + 0x1c]") and at(0x10049617, "mov eax, dword ptr [esp + eax*4 + 0x1ec]")
          and at(0x100499A3, "inc eax") and at(0x100499AA, "jl 0x1004960b"))
    check("fp は list[j] の値で埋める(0x10047e30 の第1引数 = [esp+0x768] = list[j])",
          at(0x1004961E, "mov dword ptr [esp + 0x768], eax") and at(0x1004990D, "mov eax, dword ptr [esp + 0x774]")
          and at(0x10049917, "call 0x10047e30"))
    check("戻り値が 1 以外なら最終描画せずに抜ける", at(0x10049979, "cmp edi, 1") and at(0x1004997C, "jne 0x100499ea")
          and at(0x10049A16, "ret"))

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
