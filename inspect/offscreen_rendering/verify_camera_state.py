"""カメラ制御の描画パス状態 `0x1013596c[cam]` の 1〜4 が何を意味するか。

`オフスクリーン描画` の本体 `0x10048670` は、カメラ制御下(`fpip+0xF8`
bit16)だとこの値で3通りに分かれる(`verify_offscreen_state.py` §4)。
その値を書いているのは `カメラ制御` の描画関数 `0x100255e0` と
`シャドー(カメラ制御)` の `func_proc` なので、前者を Unicorn で実走させて
**状態がどの順に書かれ、各オブジェクトがどの状態の下で描かれるか**を
観測する。

`0x100255e0(fp, fpip, zbuf)` の呼び先(`0x100383c0` 下位オブジェクト数 /
`table[0x1c]` レイヤーのオブジェクト取得 / `0x1001afc0` 3D 描画の準備 /
`0x1004b200` 別オブジェクトとして描画 / `0x1007d2e0`・`0x1007d350`
Zバッファ・シャドウマップの準備)はすべてスタブ。`table[0x1c]` の第5引数
(種別)は、ここでは「オブジェクトの属性に対するマスク」として返す ――
スタブ側の仮定で、検証の対象ではない。レイヤーは3枚:

    L+1: 3D オブジェクト A(奥行き z = 30)
    L+2: `シャドー(カメラ制御)` ―― 描かれた瞬間に状態 2 → 3 にする
         (実物の func_proc `0x10023cc0` がやることを §3 で命令照合)
    L+3: 3D オブジェクト C(奥行き z = 10)

主張:

  1. **第3引数 `zbuf` = 0 なら状態 1。** 各レイヤーのオブジェクトを
     レイヤー順にその場で描く。
  2. **`zbuf` != 0 なら状態 2。** 3D オブジェクトはまず**集めるだけ**で、
     途中の非 3D オブジェクト(`シャドー(カメラ制御)` など)はその場で描く。
     集め終わったら **z の大きい順(奥から)**に描く。
  3. **集めている間に状態が 3 になっていたら**(= `シャドー(カメラ制御)`
     があった)、`0x1007d350` が成功すれば**状態 3 のまま全員をもう一度
     描き**(シャドウマップ作成)、状態を 4 にしてから奥から順に描く。
     `0x1007d350` が失敗すれば 2 に戻してシャドウは無し。
  4. 関数の間だけ `fpip+0xF8` bit16(カメラ制御下)が立つ。
  5. `zbuf` は `カメラ制御` の `check[0]`「Zバッファ/シャドウマップを
     有効にする」(既定 ON)。`func_proc` `0x10027210` → `0x100254b0` →
     `0x100255e0` と第3引数で運ばれる(§5 で命令照合)。

したがって `オフスクリーン描画` から見ると:

    状態 1(Zバッファ OFF)            → 通常どおり
    状態 2 / 4(Zバッファ ON の本描画)  → 状態 1 として描かせ、座標などは戻す
    状態 3(シャドウマップ作成中)       → 自分で描いて 0、以降のフィルタは掛けない

Run via main.py:
    uv run main.py inspect/offscreen_rendering/verify_camera_state.py
"""

from tools.disasm import disasm_range
from tools.emulate import Sandbox
from tools.filter_table import find
from tools.pe_image import PEImage

PASS = 0x100255E0
STATE = 0x1013596C
COUNT = 0x100383C0
DRAW_OBJ = 0x1004B200
PREP3D = 0x1001AFC0
ZINIT = 0x1007D2E0
SHADOW_INIT = 0x1007D350

CAM = 2
SELF_LAYER = 5          # fpip+0x120 = カメラ制御のレイヤー
# (名前, 属性, z)。table[0x1c] の kind は属性のマスクとして扱う(スタブ側の仮定):
#   0x11 = カメラで 3D 描画できるもの / 0x40 = 別のカメラ制御(そこで打ち切り)/ 0x80 = 描けるもの全般
OBJS = {SELF_LAYER + 1: ("A", 0x91, 30), SELF_LAYER + 2: ("影", 0x80, None), SELF_LAYER + 3: ("C", 0x91, 10)}


def simulate(img: PEImage, zbuf: int, shadow_ok: int, with_shadow: bool = True,
             objs: dict = OBJS) -> dict:
    sb = Sandbox(img)
    fp = sb.scratch_base + 0x100
    fpip = sb.scratch_base + 0x400
    table = sb.scratch_base + 0x800
    names = {}
    events = []

    for off in range(0, 0x200, 4):
        sb.u32(fp + off, 0)
        sb.u32(fpip + off, 0)
    sb.u32(fp + 0x64, table)                 # exedit 内部の関数テーブル
    sb.u32(fp + 0xE4, 0x00030007)
    sb.u32(fp + 0x120, SELF_LAYER)
    sb.u32(fp + 0x124, 0)
    sb.u32(fpip + 0x11C, CAM)
    sb.u32(fpip + 0xF8, 0x2000)
    sb.u32(STATE + 4 * CAM, 0)

    def state():
        return sb.i32(STATE + 4 * CAM)

    def lookup(sb, a):                        # table[0x1c](frame, layer, ?, 0, kind)
        layer, kind = a[1], a[4]
        o = objs.get(layer)
        if not o or (o[0] == "影" and not with_shadow):
            return 0
        if o[1] & kind:
            oid = 100 + layer
            names[oid] = o[0]
            return oid
        return 0

    def prep(sb, a):                          # 0x1001afc0(obj, fpip, 0x2110, &info) → info+8 = z
        z = objs[a[0] - 100][2]
        sb.u32(a[3] + 8, z)
        return 1

    def draw(sb, a):
        who = names.get(a[0], "自分" if a[0] == 0x00030007 else hex(a[0]))
        events.append((who, state(), bool(sb.i32(fpip + 0xF8) & 0x10000)))
        if who == "影" and state() > 1:       # シャドー(カメラ制御) の func_proc がやること
            sb.u32(STATE + 4 * CAM, 3)
        return 0

    sb.stub(COUNT, lambda sb, a: SELF_LAYER + 1 + len(objs))
    sb.u32(table + 0x1C, sb.new_stub(lookup))
    sb.stub(PREP3D, prep)
    sb.stub(DRAW_OBJ, draw)
    sb.stub(ZINIT, lambda sb, a: events.append(("Zバッファ準備", state(), None)))
    sb.stub(SHADOW_INIT, lambda sb, a: (events.append(("シャドウマップ準備", state(), None)), shadow_ok)[1])

    eax = sb.call(PASS, [fp, fpip, zbuf])
    return {"eax": eax, "events": events, "state": state(), "f8": sb.i32(fpip + 0xF8)}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)

    def show(r):
        for who, st, cam in r["events"]:
            print(f"    {who:<16} state={st}" + ("" if cam is None else f"  F8 bit16={int(cam)}"))
        print(f"    終了時 state={r['state']}  F8=0x{r['f8'] & 0xFFFFFFFF:x}  戻り値={r['eax']}")

    print("--- 1. zbuf = 0: 状態 1、レイヤー順にその場で描く ---")
    r = simulate(img, zbuf=0, shadow_ok=1)
    show(r)
    draws = [(w, s) for w, s, c in r["events"] if c is not None]
    check("状態は 1 だけ", {s for _, s in draws} == {1} and r["state"] == 1)
    check("自分 → A → 影 → C のレイヤー順", [w for w, _ in draws] == ["自分", "A", "影", "C"])

    print("\n--- 2. zbuf = 1、シャドー無し: 状態 2、3D は集めてから奥から描く ---")
    r = simulate(img, zbuf=1, shadow_ok=1, with_shadow=False)
    show(r)
    draws = [(w, s) for w, s, c in r["events"] if c is not None]
    check("状態は 2 のまま", {s for _, s in draws} == {2} and r["state"] == 2)
    check("3D オブジェクトは z の大きい順(A: 30 → C: 10)", [w for w, _ in draws] == ["自分", "A", "C"])
    swapped = dict(OBJS)
    swapped[SELF_LAYER + 1] = ("A", 0x91, 10)
    swapped[SELF_LAYER + 3] = ("C", 0x91, 30)
    r2 = simulate(img, zbuf=1, shadow_ok=1, with_shadow=False, objs=swapped)
    order = [w for w, s, c in r2["events"] if c is not None]
    print(f"    z を入れ替える(A: 10, C: 30)と: {order}")
    check("レイヤー順ではなく z で決まる(入れ替えると C → A)", order == ["自分", "C", "A"])
    check("Zバッファ準備 0x1007d2e0 を状態 2 で1回", [e for e in r["events"] if e[0] == "Zバッファ準備"]
          == [("Zバッファ準備", 2, None)])

    print("\n--- 3. zbuf = 1、シャドーあり ---")
    r = simulate(img, zbuf=1, shadow_ok=1)
    show(r)
    seq = [(w, s) for w, s, c in r["events"]]
    check("影 が描かれた時点で 2 → 3、シャドウマップ準備(状態 3)に成功すると A・C を状態 3 で描き直し、"
          "4 にしてから奥から順に描く",
          seq == [("Zバッファ準備", 2), ("自分", 2), ("影", 2), ("シャドウマップ準備", 3),
                  ("A", 3), ("C", 3), ("A", 4), ("C", 4)] and r["state"] == 4, f"{seq}")
    r = simulate(img, zbuf=1, shadow_ok=0)
    seq = [(w, s) for w, s, c in r["events"]]
    print(f"    0x1007d350 が失敗: {seq} 終了時 {r['state']}")
    check("シャドウマップ準備に失敗すると 2 に戻し、描き直しは無い",
          seq == [("Zバッファ準備", 2), ("自分", 2), ("影", 2), ("シャドウマップ準備", 3),
                  ("A", 2), ("C", 2)] and r["state"] == 2)

    print("\n--- 4. 関数の間だけ fpip+0xF8 bit16 ---")
    check("描画中は常に bit16 が立ち、終了時は落ちる(他のビット 0x2000 は残る)",
          all(c for _, _, c in r["events"] if c is not None) and r["f8"] & 0xFFFFFFFF == 0x2000)
    check("戻り値は 1", r["eax"] == 1)

    def insns(va, size):
        return {i.address: f"{i.mnemonic} {i.op_str}" for i, _ in disasm_range(img, va, size, resolve=False)}

    print("\n--- 3'. シャドー(カメラ制御) の func_proc が 3 を書く ---")
    want = {
        0x10023CC9: "mov eax, dword ptr [edi + 0xf8]",
        0x10023CCF: "mov ebp, dword ptr [edi + 0x11c]",
        0x10023CD5: "test eax, 0x10000",
        0x10023CDA: "mov eax, 1",
        0x10023CE5: "cmp dword ptr [ebp*4 + 0x1013596c], eax",
        0x10023CEC: "jle 0x10024128",
        0x10023CF8: "mov dword ptr [ebp*4 + 0x1013596c], 3",
    }
    got = insns(0x10023CC0, 0x50)
    for va, w in want.items():
        print(f"  0x{va:08x}: {got.get(va)}")
    check("カメラ制御下 かつ 状態 > 1 のときだけ 状態 = 3", all(got.get(va) == w for va, w in want.items()))

    print("\n--- 5. zbuf は カメラ制御 の check[0] ---")
    r = find(img, "カメラ制御")[0]
    print(f"  カメラ制御 check[0] = {r.check_names[0]!r} 既定 {r.check_defaults[0]}")
    check("check[0] は「Zバッファ/シャドウマップを有効にする」、既定 ON",
          r.check_names[0] == "Zバッファ/シャドウマップを有効にする" and r.check_defaults[0] == 1)
    flow = [
        (0x10027210, 0x40, {0x1002721E: "mov edi, dword ptr [esp + 0x14]",       # 4 push 後: edi = fp
                            0x10027229: "mov eax, dword ptr [edi + 0x48]",       # fp->check
                            0x10027234: "mov ecx, dword ptr [eax]",              # check[0]
                            0x1002723D: "mov dword ptr [esp + 0x18], ecx"}),     # 5 push 後: 第1引数の枠へ
        (0x10027375, 0x20, {0x10027380: "mov eax, dword ptr [esp + 0x1c]",       # 4+2 push 後: 同じ枠
                            0x10027384: "push eax",                              # 第3引数
                            0x10027387: "call 0x100254b0"}),
        (0x100254B0, 0x90, {0x100254D8: "mov esi, dword ptr [esp + 0x18]",
                            0x1002552E: "mov ebp, dword ptr [esp + 0x1c]",       # 4 push 後: 第3引数
                            0x10025532: "push ebp",
                            0x10025535: "call 0x100255e0"}),
        (0x10025600, 0x40, {0x10025621: "mov eax, dword ptr [esp + 0x38]",       # 0x18+4 push+1 push 後: 第3引数
                            0x10025628: "test eax, eax",
                            0x10025630: "mov dword ptr [ebx*4 + 0x1013596c], 1"}),
    ]
    ok = True
    for start, size, want in flow:
        got = insns(start, size)
        for va, w in want.items():
            print(f"  0x{va:08x}: {got.get(va)}")
            ok &= got.get(va) == w
    check("check[0] が第3引数として 0x100255e0 まで運ばれ、0 なら状態 1", ok)
    print("  スタック位置の読み: 0x1002723d は push 5回後の [esp+0x18] = 第1引数(fp)の枠を")
    print("  check[0] で上書きし、0x10027380 は push 6回後の [esp+0x1c] = 同じ枠を読む。")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
