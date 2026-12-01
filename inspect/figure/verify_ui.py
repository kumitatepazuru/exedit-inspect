"""`図形` の UI ―― 図形名リスト・`func_WndProc`・設定ウィンドウ更新・表示名。

`図形` は登録構造体に `func_init`(`0x100732f0`)・`func_exit`(`0x10073450`)・
`func_WndProc`(`0x100744a0`)・`FILTER+0x58`(`0x100747c0`)を全部持つ。
画素には関わらないが、`ex_data` の書き方(= ローダが受け取る値)を決めるのはここ。

**図形名リスト `0x100a9a90`**(`.data` の `char[0x4000]`、NUL 区切り・空文字列で終端)
は `check_name[0]` そのもので、コンボボックスの項目になる。初期内容は
`背景`/`円`/`四角形`/`三角形`/`五角形`/`六角形`/`星型` の7個で、`func_init` が:

    GetModuleFileNameA(exedit.auf の HINSTANCE [0x10178e38]) のファイル名部分を
    "figure\\" に置き換え → 0x101e47a0(以後ローダが "%s%s.png" に使う)
    "<figure>\\*.png" を列挙し、拡張子を落とした名前を末尾に足す(合計 254 個まで)
    最後に "(ファイルから選択)" を足す。その添字 = 項目数を 0x101e48a4 に置く
    CreatePopupMenu → "(ファイルから選択)" を除く全項目を InsertMenuA(MF_BYPOSITION, id = 添字+1)

ポップアップメニュー `0x101e48b4` の使い手はスクリプトのパラメータ設定ダイアログ
(`SCRIPT_PARAM`、`0x100034d0`)で、`func_exit` が `DestroyMenu` する。

`ex_data`(264 バイト)= `{ int type; BYTE color[3]; BYTE 無名; char name[256]; }`
(フィールド表 `0x100a9a70`。`シャドー` の `color` + 無名 + `file` の前に `type` を足した形)。

主張:

  1. `func_init` の動作(上)。図形フォルダは **`exedit.auf` と同じフォルダの
     `figure\\`**(`aviutl.exe` の場所ではない)。列挙は `FindFirstFileA` の順。
  2. **リストのバッファは 16384 バイトで、書き込みに長さの検査が無い**。数える
     のは項目数(254)だけなので、長い名前の PNG が多いと `0x100ada90` 以降
     (`図形` 自身のトラックバー名の表、登録構造体)を上書きする。
  3. コンボの選択(`0x1e1c`、`lParam` = 添字):
        添字 < 7         → 番号 = 添字、名前 = ""
        添字 = 項目数    → 番号 = 0、名前 = "*"(既に "*…" なら保持)。ローダは "*" だけだと 0 を返す
        それ以外         → 番号 = 0、名前 = リストの文字列(= figure フォルダの PNG 名)
     どれも `table[0x80](fp+0xE4, 0)` を先に呼び、最後に表示を更新して TRUE。
  4. ボタン(`0x1e1b`): `HIWORD(wParam) == 1`(`色の設定`)なら色ダイアログ
     `table[0x6c](fp, &ex.色, 2)`、成功で `0x1004a7e0(fp+0xE4, "color")`。
     それ以外(ファイル選択ボタン)は名前が `*` で始まるときだけ
     `0x10020900(名前+1, table[0x3c](名前+1))`。
  5. `0x1e14` / `0x1e18`(exedit 本体からの通知)は表示名を作り直して FALSE。
     表示名は `wsprintfA("%s(%s)", 図形名, fp->name)` = 例 `"円(図形)"` を
     `table[0x54](fp+0xE4, …)` へ。`table[0x54]`(`0x1004a3b0`)はオブジェクト
     構造体の `+0x10`(63 文字まで)へ写してタイムラインを再描画する。
     `*パス` のときはパスのファイル名部分(拡張子つき)。
  6. 色ボタンのラベルは `"RGB ( %d , %d , %d )"`(R, G, B の順 = COLORREF を
     バイトに分けたもの)。名前が `*` で始まるときだけファイル選択ボタンを表示し、
     静的テキストにパスを出す。それ以外は `"図形の種類"`。
  7. 設定ウィンドウ更新 `FILTER+0x58`: コンボの選択位置は
     名前が空 → 番号、`*…` → 項目数("(ファイルから選択)")、それ以外 → リスト中の
     位置(**見つからなければ 0 = 背景**)。
  8. `obj.load("figure", 名前, …)` の入口 `0x10074420`: リストを `lstrcmpA` で
     引き、添字 < 7 なら `(名前 "", 番号 添字)`、それ以外は `(名前そのまま, 番号 0)`。
     リストに無い名前は 0。

Run via main.py:
    uv run main.py inspect/figure/verify_ui.py
"""

from tools.filter_sandbox import FilterSandbox
from tools.pe_image import PEImage

FUNC_INIT, FUNC_EXIT, WNDPROC, UPDATE = 0x100732F0, 0x10073450, 0x100744A0, 0x100747C0
LABELS, TITLE, OBJLOAD = 0x10074640, 0x10074740, 0x10074420
LIST, LIST_END = 0x100A9A90, 0x100ADA90
G_FOLDER, G_COUNT, G_MENU, G_HINST = 0x101E47A0, 0x101E48A4, 0x101E48B4, 0x10178E38
IAT = dict(GetModuleFileNameA=0x1009A1B0, IsDBCSLeadByteEx=0x1009A1AC, FindFirstFileA=0x1009A194,
           FindNextFileA=0x1009A198, FindClose=0x1009A19C, CreatePopupMenu=0x1009A350, InsertMenuA=0x1009A20C,
           DestroyMenu=0x1009A264, SetWindowTextA=0x1009A284, ShowWindow=0x1009A27C, SendMessageA=0x1009A334,
           SetWindowPos=0x1009A28C)
NOTIFY_FIELD, FILE_DIALOG, RESIZE = 0x1004A7E0, 0x10020900, 0x1004DB30
LOADER = 0x10073470
BUILTIN = ["背景", "円", "四角形", "三角形", "五角形", "六角形", "星型"]
MODULE = "C:\\tools\\aviutl\\plugins\\exedit.auf"
HMENU = 0x4D454E55


def lead(b):
    return 0x81 <= b <= 0x9F or 0xE0 <= b <= 0xFC


class UI:
    def __init__(self, img, files=()):
        self.fs = fs = FilterSandbox(img, 8, 8)
        sb = fs.sb
        self.files = list(files)
        self.found = []
        self.menu = []
        self.texts = []
        self.shown = []
        self.sent = []
        self.created = 0
        self.destroyed = []

        def gmfn(s, a):
            self.hmodule = a[0]
            s.write(a[1], MODULE.encode() + b"\x00")
            return len(MODULE)
        sb.stub_import(IAT["GetModuleFileNameA"], gmfn, 3)
        sb.stub_import(IAT["IsDBCSLeadByteEx"], lambda s, a: int(lead(a[1] & 0xFF)), 2)
        it = iter(self.files)

        def put(s, buf):
            try:
                name = next(it)
            except StopIteration:
                return 0
            s.write(buf + 0x2C, name.encode("cp932") + b"\x00")
            return 1

        def ffirst(s, a):
            self.found.append(s.cstr(a[0]))
            return 0x1234 if put(s, a[1]) else 0xFFFFFFFF
        sb.stub_import(IAT["FindFirstFileA"], ffirst, 2)
        sb.stub_import(IAT["FindNextFileA"], lambda s, a: put(s, a[1]), 2)
        sb.stub_import(IAT["FindClose"], None, 1)

        def cpm(s, a):
            self.created += 1
            return HMENU
        sb.stub_import(IAT["CreatePopupMenu"], cpm, 0)
        sb.stub_import(IAT["InsertMenuA"], lambda s, a: self.menu.append((a[0], a[1], a[2], a[3], s.cstr(a[4]))) or 1, 5)
        sb.stub_import(IAT["DestroyMenu"], lambda s, a: self.destroyed.append(a[0]) or 1, 1)
        sb.stub_import(IAT["SetWindowTextA"], lambda s, a: self.texts.append((a[0], s.cstr(a[1]))) or 1, 2)
        sb.stub_import(IAT["ShowWindow"], lambda s, a: self.shown.append((a[0], a[1])) or 1, 2)
        sb.stub_import(IAT["SendMessageA"], lambda s, a: self.sent.append(tuple(a[:4])) or 0, 4)
        sb.stub_import(IAT["SetWindowPos"], None, 7)
        fs.table_stub(0x4C, lambda s, a: 0x5000 + (a[1] << 8) + a[2], nargs=3)
        fs.table_stub(0x6C, lambda s, a: self.color_ok, nargs=3)
        self.color_ok = 1
        self.path_va = fs.put_str("RESOLVED\\path.png")
        fs.table_stub(0x3C, lambda s, a: self.path_va, nargs=1)
        self.titles = []
        fs.table_stub(0x54, lambda s, a: self.titles.append(s.cstr(a[1])) or 1, nargs=2)
        for va in (NOTIFY_FIELD, FILE_DIALOG, RESIZE):
            fs.stub(va, nargs=2)
        sb.u32(fs.fp + 0x0C, fs.put_str("図形"))

    def init(self):
        self.fs.set32(G_HINST, 0x10000000)
        return self.fs.call(FUNC_INIT, [])

    def list(self):
        out, va = [], LIST
        while self.fs.sb.read(va, 1) != b"\x00":
            s = self.fs.sb.cstr(va, 300)
            out.append(s)
            va += len(s.encode("cp932")) + 1
        return out, va

    def set_ex(self, kind, color, name):
        fs = self.fs
        fs.ex_u32(0, kind)
        fs.ex_u32(4, color)
        fs.ex_write(8, name.encode("cp932") + b"\x00")

    def ex(self):
        fs = self.fs
        return fs.get32(fs.ex_data, True), fs.get32(fs.ex_data + 4), fs.sb.cstr(fs.ex_data + 8)

    def wndproc(self, msg, wparam, lparam):
        fs = self.fs
        for l in (self.texts, self.shown, self.sent, self.titles, fs.sb.calls):
            l.clear()
        fs.printed.clear()
        return fs.call(WNDPROC, [0x7777, msg, wparam, lparam, 0, fs.fp])


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    print("--- 0. 静的な状態 ---")
    reg = 0x100ADB08
    check("check_name[0] = 0x100a9a90(図形名リスト = コンボの項目)、check_name[1] = '色の設定'",
          img.u32(img.u32(reg + 0x28)) == LIST and img.cstr(img.u32(img.u32(reg + 0x28) + 4)) == "色の設定")
    check("ex_data_size = 264、ex_data_def = {1(円), 0x00ffffff(白), \"\"}",
          img.u32(reg + 0x50) == 264 and img.u32(0x100A9968) == 1 and img.u32(0x100A9968 + 4) == 0xFFFFFF
          and img.data[img.rva(0x100A9968 + 8)] == 0)
    ft = img.u32(reg + 0x70)
    fields = [(img.u32(ft + 8 * i) & 0xFFFF, img.u32(ft + 8 * i) >> 16,
               img.cstr(img.u32(ft + 8 * i + 4)) if img.u32(ft + 8 * i + 4) else None) for i in range(4)]
    check(f"フィールド表 +0x70 = {ft:#x}: {fields} = type(int 4) / color(色 3) / 無名(1) / name(文字列 256)",
          fields == [(1, 4, "type"), (3, 3, "color"), (0, 1, None), (2, 256, "name")])
    ui = UI(img)
    names, end = ui.list()
    check(f"初期リスト = {names}", names == BUILTIN)
    zero = all(b == 0 for b in img.data[img.rva(end):img.rva(LIST_END)])
    check(f"バッファは {LIST_END - LIST} バイト(0x100a9a90〜0x100ada8f はゼロ、0x100ada90 = 図形のトラック名の表)",
          LIST_END - LIST == 0x4000 and zero and img.u32(reg + 0x14) == LIST_END)

    print("\n--- 1. func_init ---")
    files = ["ハート.png", "arrow.PNG", "a.b.png"]
    ui = UI(img, files)
    ret = ui.init()
    names, _ = ui.list()
    folder = ui.fs.sb.cstr(G_FOLDER)
    check(f"戻り値 1、図形フォルダ = {folder!r}(exedit.auf の場所 + figure\\)",
          ret == 1 and folder == "C:\\tools\\aviutl\\plugins\\figure\\" and ui.hmodule == 0x10000000)
    check(f"列挙パターン = {ui.found}", ui.found == ["C:\\tools\\aviutl\\plugins\\figure\\*.png"])
    check(f"リスト = 組み込み7個 + 拡張子を落とした名前(最後の '.' から先)+ '(ファイルから選択)': {names[7:]}",
          names == BUILTIN + ["ハート", "arrow", "a.b", "(ファイルから選択)"])
    check(f"項目数 0x101e48a4 = {ui.fs.get32(G_COUNT)} = '(ファイルから選択)' の添字",
          ui.fs.get32(G_COUNT) == 10 == names.index("(ファイルから選択)"))
    check("CreatePopupMenu 1回、InsertMenuA(menu, i, MF_BYPOSITION=0x400, i+1, 名前) を '(ファイルから選択)' 以外の10項目",
          ui.created == 1 and ui.fs.get32(G_MENU) == HMENU
          and ui.menu == [(HMENU, i, 0x400, i + 1, n) for i, n in enumerate(names[:10])])
    ui.fs.call(FUNC_EXIT, [])
    check("func_exit: DestroyMenu(0x101e48b4)", ui.destroyed == [HMENU])

    many = [f"f{i:03d}.png" for i in range(300)]
    ui = UI(img, many)
    ui.init()
    names, _ = ui.list()
    check(f"PNG 300個: 足すのは 247 個まで(合計 254 = 0xfe)、項目数 = {ui.fs.get32(G_COUNT)}",
          len(names) == 255 and names[-2] == "f246" and ui.fs.get32(G_COUNT) == 254)

    print("\n--- 2. 長さの検査が無い ---")
    longnames = [("x" * 90) + f"{i:03d}.png" for i in range(200)]
    ui = UI(img, longnames)
    before = ui.fs.sb.read(LIST_END, 0x80)
    ui.init()
    after = ui.fs.sb.read(LIST_END, 0x80)
    total = sum(len(n) - 3 for n in longnames) + 7 * 0
    check(f"94 バイトの名前 × 200 個(約 {total} バイト)で 0x100ada90 以降(図形のトラック名の表と登録構造体)が書き換わる",
          before != after and ui.fs.sb.read(0x100ADB08, 4) != img.data[img.rva(0x100ADB08):img.rva(0x100ADB08) + 4])

    print("\n--- 3. コンボの選択(0x1e1c) ---")
    ui = UI(img, files)
    ui.init()
    for idx, start, exp in ((3, (0, 0xFF, "ハート"), (3, "")), (0, (5, 0xFF, "*D:\\a.png"), (0, "")),
                            (8, (2, 0xFF, ""), (0, "arrow")), (9, (1, 0xFF, ""), (0, "a.b")),
                            (10, (4, 0xFF, "arrow"), (0, "*")), (10, (4, 0xFF, "*D:\\a.png"), (0, "*D:\\a.png"))):
        ui.set_ex(*start)
        r = ui.wndproc(0x702, 0x1E1C, idx)
        k, c, n = ui.ex()
        check(f"添字 {idx:<2} ({start[2]!r:>12} から): 番号 {k}、名前 {n!r}、色は不変、table[0x80](fp+0xE4, 0) → TRUE",
              r == 1 and (k, n) == exp and c == 0xFF
              and [tuple(a[:2]) for a in ui.fs.table_calls(0x80)] == [(0x00030007, 0)])

    print("\n--- 4. ボタン(0x1e1b) ---")
    ui.set_ex(1, 0x00332211, "")
    r = ui.wndproc(0x702, (1 << 16) | 0x1E1B, 0)
    c6c = ui.fs.table_calls(0x6C)
    check("HIWORD 1(色の設定): table[0x6c](fp, &ex.色, 2) → 0x1004a7e0(fp+0xE4, 'color') → TRUE",
          r == 1 and [tuple(a[:3]) for a in c6c] == [(ui.fs.fp, ui.fs.ex_data + 4, 2)]
          and [ui.fs.sb.cstr(a[1]) for a in ui.fs.calls_to(NOTIFY_FIELD)] == ["color"])
    check(f"  ラベル = {[t for t in ui.texts if t[0] == 0x5501]}(R, G, B = 0x11, 0x22, 0x33)",
          (0x5501, "RGB ( 17 , 34 , 51 )") in ui.texts)
    ui.color_ok = 0
    r = ui.wndproc(0x702, (1 << 16) | 0x1E1B, 0)
    check("色ダイアログがキャンセル → FALSE、通知もラベル更新もしない",
          r == 0 and not ui.fs.calls_to(NOTIFY_FIELD) and not ui.texts)
    ui.color_ok = 1
    ui.set_ex(0, 0, "*D:\\pic\\heart.png")
    r = ui.wndproc(0x702, 0x1E1B, 0)
    fd = ui.fs.calls_to(FILE_DIALOG)
    check("HIWORD 0(ファイル選択)で名前が '*…': 0x10020900(名前+1, table[0x3c](名前+1)) → TRUE",
          r == 1 and [tuple(a[:2]) for a in fd] == [(ui.fs.ex_data + 9, ui.path_va)]
          and [a[0] for a in ui.fs.table_calls(0x3C)] == [ui.fs.ex_data + 9])
    ui.set_ex(1, 0, "")
    r = ui.wndproc(0x702, 0x1E1B, 0)
    check("HIWORD 0 で名前が '*' で始まらない: 何もしない(FALSE)", r == 0 and not ui.fs.calls_to(FILE_DIALOG))

    print("\n--- 5. 0x1e14 / 0x1e18 と表示名 ---")
    for kind, name, title in ((1, "", "円(図形)"), (0, "", "背景(図形)"), (6, "", "星型(図形)"),
                              (0, "arrow", "arrow(図形)"), (0, "*D:\\pic\\heart.png", "heart.png(図形)")):
        for msg in (0x1E14, 0x1E18):
            ui.set_ex(kind, 0, name)
            r = ui.wndproc(0x702, msg, 0)
            check(f"{msg:#x} 番号 {kind} 名前 {name!r}: table[0x54](fp+0xE4, {title!r}) → FALSE",
                  r == 0 and ui.titles == [title] and ui.fs.table_calls(0x54)[0][0] == 0x00030007)
    r = ui.wndproc(0x111, 0x1E14, 0)
    check("0x702 以外のメッセージ: FALSE、何もしない", r == 0 and not ui.titles)
    for wp in (0x1E15, 0x1E19, 0x1E1A, 0x1E1D):
        r = ui.wndproc(0x702, wp, 0)
        check(f"{wp:#x}: ジャンプ表の既定(何もしない FALSE)", r == 0 and not ui.titles and not ui.fs.sb.calls)

    print("\n--- 6. ラベルとファイル選択ボタン ---")
    ui.set_ex(0, 0x00FF8040, "*D:\\pic\\heart.png")
    ui.wndproc(0x702, 0x1E1C, 10)
    check("名前 '*…': 静的テキスト(種別 7)= パス、種別 4 #0(ファイル選択ボタン)を ShowWindow(…, 4)",
          (0x5700, "D:\\pic\\heart.png") in ui.texts and (0x5400, 4) in ui.shown)
    ui.wndproc(0x702, 0x1E1C, 1)
    check("それ以外: 静的テキスト = '図形の種類'、ボタンを ShowWindow(…, 0)",
          (0x5700, "図形の種類") in ui.texts and (0x5400, 0) in ui.shown)

    print("\n--- 7. 設定ウィンドウ更新 FILTER+0x58 = 0x100747c0 ---")
    check("登録構造体 +0x58 = 0x100747c0", img.u32(reg + 0x58) == UPDATE)
    for kind, name, sel in ((5, "", 5), (0, "*x.png", 10), (0, "arrow", 8), (0, "nothere", 0), (3, "arrow", 8)):
        ui.set_ex(kind, 0, name)
        ui.sent.clear()
        ui.fs.call(UPDATE, [0, 0, 100, 0, 5, ui.fs.fp])
        cb = [s for s in ui.sent if s[1] == 0x14E]
        check(f"番号 {kind} 名前 {name!r}: CB_SETCURSEL(combo, {sel})", cb == [(0x5600, 0x14E, sel, 0)], f"{cb}")

    print("\n--- 8. obj.load(\"figure\") の入口 0x10074420 ---")
    ui = UI(img, files)
    ui.init()
    ui.fs.stub(LOADER, nargs=9)
    for name, exp in (("円", ("", 1)), ("背景", ("", 0)), ("星型", ("", 6)), ("ハート", ("ハート", 0)),
                      ("(ファイルから選択)", ("(ファイルから選択)", 0)), ("nothere", None)):
        ui.fs.sb.calls.clear()
        nva = ui.fs.put_str(name)
        r = ui.fs.call(OBJLOAD, [nva, 0xFF, 100, 4000, 0, ui.fs.fp, ui.fs.fpip])
        got = [(ui.fs.sb.cstr(a[0]), a[1]) + tuple(a[2:9]) for a in ui.fs.calls_to(LOADER)]
        if exp is None:
            check(f"{name!r}: リストに無い → ローダを呼ばず 0", r == 0 and not got)
        else:
            check(f"{name!r} → ローダ({exp[0]!r}, {exp[1]}, 色, サイズ, ライン幅, 縦横比, 1, fp, fpip)",
                  got == [(exp[0], exp[1], 0xFF, 100, 4000, 0, 1, ui.fs.fp, ui.fs.fpip)], f"{got}")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
