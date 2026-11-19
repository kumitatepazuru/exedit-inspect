"""`対象レイヤー数` ―― `ex_data[0]` の UI と、それがレイヤー範囲になるまで。

`グループ制御` / `時間制御` / `カメラ制御` が共有する3本(`verify_registration.py` §4)を
Win32 API をスタブにして実走させ、範囲の終端を出す `0x100383c0` も実走させる。

主張:

  1. **設定ウィンドウの部品は3つ**(`0x10059eb0` = `FILTER+0x58` の本体、
     引数 `(hinst, hwnd, y, id_base, show, fp)`):
     ```
     STATIC "対象レイヤー数"                        style 0x50000200
     STATIC (値の表示, WS_EX_STATICEDGE)  ID = id_base+0x64  style 0x50000201
     msctls_updown32                       ID = id_base+0x65  style 0x50000000、範囲 UDM_SETRANGE32(0, 99)
     ```
     ハンドルは .data の `0x101b2098` / `0x101b207c` / `0x101b2094` に1組だけ
     持ち、**初回だけ生成**して以後は使い回す(3つの制御オブジェクトで共有)。
     表示のたびに値を書き、`UDM_SETPOS32(0, ex_data[0])`、`SetWindowPos` で
     `(352, y-17)` / `(437, y-18)` / `(461, y-21)`(`y - 0x15` 起点に +4/+3/+0)へ
     動かして `ShowWindow(SW_SHOWNOACTIVATE)`。生成時の座標 `(12, …)` などは
     最初の表示で上書きされる。
     `show = 0` なら3つとも `ShowWindow(SW_HIDE)`。戻り値は常に 4。
     `0x1005a0e0`(`FILTER+0x5C`)は存在するものだけ隠す。

  2. **値は `ex_data[0]`、0〜99、0 は `"--"`。** `0x10059e10` は
     `WM_FILTER_COMMAND`(`0x702`)かつ `wParam == 0x651e24` のときだけ動き、
     `lParam` を `NMUPDOWN*` として `ex_data[0] -= iDelta`(`+0x10`)、
     負なら 0、99 超なら 99 に詰めて、0 なら `lstrcpyA(buf, "--")`、
     それ以外は `wsprintfA(buf, "%d\\n", n)` を値の STATIC へ書き、
     `0x10039230`(タイムラインの再描画)を呼んで 1 を返す。
     `iDelta` を**引く**ので、updown の上矢印(Windows の既定で `iDelta = +1`)で
     値が減る ―― タイムラインの下方向に範囲が伸びる向きに合わせたと読める(推定)。

  3. **範囲の終端 `0x100383c0(obj)`:** `obj->flag & 0x100000` が無ければ 100。
     あれば中間点の先頭オブジェクト(`obj+0x50`、負なら自分)の `ex_data[0]` を
     読み、0 なら 100、そうでなければ `min(先頭のレイヤー + n + 1, 100)`。
     層ループはこれを**排他的な終端**として使う(`verify_layer_scan.py`)ので、
     対象は**自分のレイヤーの1つ下から n 段**、0 なら一番下(レイヤー100)まで。

  4. **タイムライン側(`0x10038940`)は `ex_data` の無名16バイトを作業領域に
     使う:** 表示範囲にかかる制御オブジェクトについて `ex_data[4]` に種別
     (`時間制御`=1 / `グループ制御`=2 / それ以外=4)、`ex_data[1]` / `[2]` に
     開始・終了フレームの画面 x(`0x10032bd0`、終了は開始+1 以上)、
     `ex_data[3]` に `layer + n`(n=0 なら `layer + 100`)を書く。
     保存される `range` は先頭の4バイトだけで、残りは描画のたびに作り直す
     キャッシュである(注釈で示す)。

Run via main.py:
    uv run main.py inspect/group/verify_ui_range.py
"""

import struct

from tools.cints import to_i32
from tools.disasm import dump_range
from tools.emulate import Sandbox
from tools.pe_image import PEImage

SPIN = 0x10059E10
UI_SHOW = 0x10059EB0
UI_HIDE = 0x1005A0E0
RANGE_END = 0x100383C0
TIMELINE_REDRAW = 0x10039230
H_LABEL, H_VALUE, H_SPIN = 0x101B2098, 0x101B207C, 0x101B2094
OBJ_BASE_PTR, EX_BASE_PTR = 0x101E0FA4, 0x101E0FA8
OBJ_SIZE = 0x5C8

IAT = {
    "lstrcpyA": (0x1009A1B8, 2, True),
    "SetWindowTextA": (0x1009A284, 2, True),
    "wsprintfA": (0x1009A270, 3, False),
    "CreateWindowExA": (0x1009A24C, 12, True),
    "SendMessageA": (0x1009A334, 4, True),
    "SetWindowLongA": (0x1009A2D8, 3, True),
    "SetWindowPos": (0x1009A28C, 7, True),
    "ShowWindow": (0x1009A27C, 2, True),
}


class UI:
    def __init__(self, img):
        sb = self.sb = Sandbox(img)
        b = sb.scratch_base
        self.fp = b + 0x100
        self.ex = b + 0x400
        self.nm = b + 0x500
        self.parent = 0x00ABCD00
        sb.u32(self.fp + 0x4C, self.ex)
        self.created = []
        self.texts = []
        self.stub = {}
        for name, (slot, n, std) in IAT.items():
            self.stub[name] = sb.stub_import(slot, getattr(self, "_" + name, None), n, std)
        self.stub["redraw"] = sb.stub(TIMELINE_REDRAW, nargs=0)

    # -- Win32 の代役 --------------------------------------------------------
    def _lstrcpyA(self, sb, a):
        sb.write(a[0], sb.read(a[1], 64).split(b"\0")[0] + b"\0")
        return a[0]

    def _wsprintfA(self, sb, a):
        fmt = sb.cstr(a[1])
        s = fmt.replace("%d", str(to_i32(a[2])))
        sb.write(a[0], s.encode("cp932") + b"\0")
        return len(s)

    def _SetWindowTextA(self, sb, a):
        self.texts.append((a[0], sb.cstr(a[1])))
        return 1

    def _CreateWindowExA(self, sb, a):
        h = 0x0000A000 + 0x10 * len(self.created)
        self.created.append((h, a))
        return h

    # -----------------------------------------------------------------------
    def spin(self, ex0, delta, wparam=0x651E24, msg=0x702):
        self.sb.u32(self.ex, ex0)
        self.sb.u32(self.nm + 0x10, delta)
        self.sb.calls.clear()
        self.texts.clear()
        eax = self.sb.call(SPIN, [0x1234, msg, wparam, self.nm, 0, self.fp])
        return eax, self.sb.i32(self.ex)

    def show(self, ex0, show=1, y=100, id_base=0x1000):
        self.sb.u32(self.ex, ex0)
        self.sb.calls.clear()
        self.texts.clear()
        return self.sb.call(UI_SHOW, [0x400000, self.parent, y, id_base, show, self.fp])

    def calls(self, name):
        return [tuple(to_i32(v) for v in a) for a in self.sb.calls_to(self.stub[name])]


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    ui = UI(img)

    print("--- 1. 3つの部品(0x10059eb0) ---")
    eax = ui.show(7, y=100, id_base=0x1000)
    for h, a in ui.created:
        print(f"  hwnd=0x{h:x}: ex=0x{a[0]:x} class={img.cstr(a[1])!r} text={img.cstr(a[2]) if a[2] else None!r} "
              f"style=0x{a[3]:08x} rect=({to_i32(a[4])},{to_i32(a[5])},{a[6]},{a[7]}) parent=0x{a[8]:x}")
    cls = [(img.cstr(a[1]), img.cstr(a[2]) if a[2] else None, a[0], a[3]) for _, a in ui.created]
    check("STATIC『対象レイヤー数』/ STATIC(値, WS_EX_STATICEDGE)/ msctls_updown32 の3つ",
          cls == [("STATIC", "対象レイヤー数", 0, 0x50000200), ("STATIC", None, 0x20000, 0x50000201),
                  ("msctls_updown32", None, 0, 0x50000000)])
    h_label, h_value, h_spin = (h for h, _ in ui.created)
    check("ハンドルは 0x101b2098 / 0x101b207c / 0x101b2094 に保存",
          [ui.sb.i32(a) for a in (H_LABEL, H_VALUE, H_SPIN)] == [h_label, h_value, h_spin])
    ids = ui.calls("SetWindowLongA")
    check("GWL_ID: 値 = id_base+0x64、updown = id_base+0x65",
          ids == [(h_value, -12, 0x1064), (h_spin, -12, 0x1065)], f"{ids}")
    sm = ui.calls("SendMessageA")
    print(f"  SendMessageA: {[(hex(h), hex(m), w, l) for h, m, w, l in sm]}")
    check("UDM_SETRANGE32(0x46f)(0, 99) と UDM_SETPOS32(0x471)(0, ex_data[0]=7)",
          (h_spin, 0x46F, 0, 99) in sm and (h_spin, 0x471, 0, 7) in sm)
    check("WM_SETFONT(0x30) はラベルと値の2つ", sum(1 for x in sm if x[1] == 0x30) == 2)
    check("値の表示は wsprintfA(\"%d\\n\") の \"7\\n\"", ui.texts == [(h_value, "7\n")], f"{ui.texts}")
    pos = ui.calls("SetWindowPos")
    check("SetWindowPos: (352, y-17) / (437, y-18) / (461, y-21)、flags 0x15(NOSIZE|NOZORDER|NOACTIVATE)",
          pos == [(h_label, 0, 352, 83, 0, 0, 0x15), (h_value, 0, 437, 82, 0, 0, 0x15),
                  (h_spin, 0, 461, 79, 0, 0, 0x15)], f"{pos}")
    check("ShowWindow(SW_SHOWNOACTIVATE=4) ×3、戻り値 4",
          ui.calls("ShowWindow") == [(h_label, 4), (h_value, 4), (h_spin, 4)] and eax == 4)
    eax = ui.show(0, y=50)
    check("2回目は生成しない / 0 は \"--\"", len(ui.created) == 3 and ui.texts == [(h_value, "--")])
    eax = ui.show(3, show=0)
    check("show=0 なら3つとも SW_HIDE、戻り値 4",
          ui.calls("ShowWindow") == [(h_label, 0), (h_value, 0), (h_spin, 0)] and eax == 4
          and not ui.calls("SetWindowPos"))
    ui.sb.calls.clear()
    ui.sb.call(UI_HIDE, [])
    check("0x1005a0e0 は3つを SW_HIDE", ui.calls("ShowWindow") == [(h_label, 0), (h_value, 0), (h_spin, 0)])

    print("\n--- 2. updown の押下(0x10059e10) ---")
    rows = []
    for ex0, d in ((0, -1), (5, -1), (5, 1), (1, 1), (0, 1), (98, -5), (99, -1), (40, 30), (40, -100)):
        eax, ex1 = ui.spin(ex0, d)
        rows.append((ex0, d, ex1, ui.texts[-1][1] if ui.texts else None, eax))
        print(f"  ex={ex0:>3} iDelta={d:>4} → ex={ex1:>3} text={rows[-1][3]!r} ret={eax}")
    check("ex_data[0] -= iDelta を [0, 99] に詰める",
          [r[2] for r in rows] == [1, 6, 4, 0, 0, 99, 99, 10, 99])
    check("0 は \"--\"、それ以外は \"%d\\n\"", all((r[3] == "--") if r[2] == 0 else r[3] == f"{r[2]}\n" for r in rows))
    check("処理したら 1 を返し、タイムライン再描画 0x10039230 を呼ぶ",
          all(r[4] == 1 for r in rows) and ui.sb.calls_to(ui.stub["redraw"]))
    eax, ex1 = ui.spin(10, 1, wparam=0x641E24)
    check("wParam が 0x651e24 以外なら 0 を返し、ex_data も触らない", eax == 0 and ex1 == 10 and not ui.sb.calls)
    eax, ex1 = ui.spin(10, 1, msg=0x111)
    check("メッセージが 0x702 以外なら 0", eax == 0 and ex1 == 10 and not ui.sb.calls)

    print("\n--- 3. 範囲の終端 0x100383c0 ---")
    sb = Sandbox(img)
    objs, exb = sb.scratch_base + 0x1000, sb.scratch_base + 0x8000
    sb.u32(OBJ_BASE_PTR, objs)
    sb.u32(EX_BASE_PTR, exb)

    def obj(i, flag, layer, n, head=-1, ex_off=None):
        va = objs + i * OBJ_SIZE
        off = 0x40 * i if ex_off is None else ex_off
        sb.u32(va, flag)
        sb.u32(va + 0x50, head & 0xFFFFFFFF)
        sb.u32(va + 0x4B8, off)
        sb.u32(va + 0x5C0, layer)
        sb.u32(exb + off + 4, n)
        return va

    cases = [
        ("flag & 0x100000 無し", obj(0, 0x80000, 10, 3), 100),
        ("n = 0(\"--\")", obj(1, 0x180000, 10, 0), 100),
        ("layer 10, n 3", obj(2, 0x180000, 10, 3), 14),
        ("layer 0, n 1", obj(3, 0x180000, 0, 1), 2),
        ("layer 97, n 5 → 頭打ち", obj(4, 0x180000, 97, 5), 100),
        ("layer 96, n 3 → 100 ちょうど", obj(5, 0x180000, 96, 3), 100),
    ]
    obj(6, 0x180000, 20, 4)                                   # 中間点の先頭(添字6)
    cases.append(("中間点の2つ目: 先頭(layer 20, n 4)の値を使う", obj(7, 0x180000, 55, 9, head=6, ex_off=0x7C0), 25))
    ok = True
    for label, va, exp in cases:
        got = to_i32(sb.call(RANGE_END, [va]))
        print(f"  {label:<44} → {got}(期待 {exp})")
        ok &= got == exp
    check("100 / min(先頭のレイヤー + n + 1, 100)", ok)

    print("\n--- 4. タイムライン側の作業領域(0x10038940) ---")
    dump_range(img, 0x100389C6, 0x6, "範囲を持つ制御オブジェクトだけ", annotations={
        0x100389C6: "obj->flag & 0x100000(0x100383c0 と同じ判定)"})
    dump_range(img, 0x10038A70, 0xA2, "ex_data[1..4] に書く", annotations={
        0x10038A7B: "ebp = ex_data[0](range)",
        0x10038A7F: "esi = &ex_data[0]",
        0x10038A87: "0 なら 100",
        0x10038A95: "layer + n がスクロール位置 0x101a5308 より上なら描かない",
        0x10038AA9: "0x100b9d10 = 時間制御",
        0x10038AB0: "ex_data[4] = 1",
        0x10038AB9: "0x100a6ba8 = グループ制御",
        0x10038AC0: "ex_data[4] = 2",
        0x10038AC9: "ex_data[4] = 4(カメラ制御)",
        0x10038ADF: "開始フレーム → 画面 x",
        0x10038AE8: "ex_data[1] = 開始の x",
        0x10038AEB: "終了フレーム+1 → 画面 x",
        0x10038AF5: "ex_data[2] = 終了の x(開始+1 以上)",
        0x10038B0E: "ex_data[3] = layer + n",
        0x10038B1C: "描く対象の表 0x10192200 に積む(最大 0xfff 個)",
    })
    code = img.code(0x10038AB0, 7) + img.code(0x10038AC0, 7) + img.code(0x10038AC9, 7)
    check("ex_data[4] へ即値 1 / 2 / 4 を書く3命令(mov dword ptr [esi+0x10], imm)",
          code == bytes.fromhex("c7461001000000") + bytes.fromhex("c7461002000000") + bytes.fromhex("c7461004000000"))

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
