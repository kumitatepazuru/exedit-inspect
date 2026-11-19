"""`オフスクリーン描画` を挟んだエフェクト列を、`fpip` の状態のレベルで
再現するリファレンス。

検証スクリプトが確定させた次の部品をつなぐ:

  * オブジェクトごとの初期化(`verify_pipeline.py` §1)
  * `座標` / `回転` / `透明度` の遅延蓄積(式は [`inspect/base` §3](../base/README.md))
  * `オフスクリーン描画` の通常経路(`verify_offscreen_state.py` §2)
  * 最終描画の経路A(`verify_draw_object.py` §A、位置の式とモード語)
  * 合成モード `+0x140` の受け渡し(`verify_pipeline.py` §4/§5)

**1つだけ検証していない仮定がある。** 経路C の中身 ―― `標準描画` の
`func_proc`(`0x10019160`)が画素をどこへどう置くか ―― は読んでいない。
ASCII の描画例(§2)では、回転0・拡大率1.0・透明度0 のとき
`標準描画` は「経路A と同じ位置の式で1:1 に置く」と仮定している
(`0x10019160` がカメラ用のモード語 `0x8000` で経路A と同じ式を使う
こと(`verify_pipeline.py` §7)からの類推で、通常描画では未確認)。
§1 の状態遷移表はこの仮定を使わない。

Run via main.py:
    uv run main.py inspect/offscreen_rendering/simulate_offscreen_reference.py
"""

from dataclasses import dataclass, field

from tools.cints import c_div, c_mod, msvc_div

W, H = 32, 12                       # フレーム(fpip+0x0C / +0x10)
BLEND = ["通常", "加算", "減算", "乗算", "スクリーン", "オーバーレイ", "比較(明)", "比較(暗)",
         "輝度", "色差", "陰影", "明暗", "差分"]
GEOM = ("X", "Y", "Z", "rx", "ry", "rz", "dX", "dY", "E0", "E4", "alpha")


@dataclass
class Fpip:
    obj_w: int = 0
    obj_h: int = 0
    X: int = 0          # +0xBC Q12 画素
    Y: int = 0          # +0xC0
    Z: int = 0          # +0xC4
    rx: int = 0         # +0xC8 Q16 回転
    ry: int = 0
    rz: int = 0
    dX: int = 0         # +0xD4 中心のずれ(1/4096 画素)
    dY: int = 0         # +0xD8
    E0: int = 0x10000   # 拡大率
    E4: int = 0
    alpha: int = 0      # +0xE8 透明度 Q12(0 = 不透明)
    f8: int = 0
    blend: int = 0      # +0x140 >> 24
    image: list = field(default_factory=list)
    log: list = field(default_factory=list)

    def geom(self) -> dict:
        return {k: getattr(self, k) for k in GEOM}


# ---------------------------------------------------------------- 遅延蓄積系
def eff_coord(s: Fpip, x10: int, y10: int = 0, z10: int = 0) -> None:
    """座標(raw は 1/10 画素)。+= c_div(raw << 12, 10)"""
    s.X += c_div(x10 << 12, 10)
    s.Y += c_div(y10 << 12, 10)
    s.Z += c_div(z10 << 12, 10)


def eff_rotate(s: Fpip, rz100: int) -> None:
    """回転 Z(raw は 1/100 度)。+= trunc((raw mod 36000) * 65536 / 36000)"""
    s.rz += c_div(c_mod(rz100, 36000) * 65536, 36000)


def eff_alpha(s: Fpip, raw10: int) -> None:
    """透明度(raw は 1/10 %)。不透明度どうしの掛け算"""
    if raw10:
        s.alpha = 4096 - msvc_div((4096 - s.alpha) * (1000 - raw10))


# ---------------------------------------------------------------- 描画
def place(s: Fpip) -> tuple:
    """経路A の位置(verify_draw_object.py §A で 400 通り照合済み)。"""
    x = c_div(W - c_div(s.dX, 2048) - s.obj_w, 2) + c_div(s.X, 4096)
    y = c_div(H - c_div(s.dY, 2048) - s.obj_h, 2) + c_div(s.Y, 4096)
    return x, y


def blit(frame: list, img: list, x: int, y: int, mark=None) -> None:
    """描画ターゲット (0,0,W,H) でクリップしながら置く。"""
    for j, row in enumerate(img):
        for i, ch in enumerate(row):
            if ch != " " and 0 <= x + i < W and 0 <= y + j < H:
                frame[y + j][x + i] = mark or ch


def draw_filter(s: Fpip, frame: list, std: dict) -> None:
    """経路C = 標準描画 の func_proc。**画素配置は仮定**(docstring 参照)。
    合成モードは +0x140 に書くだけで、+0xF8 bit1 が無ければ自分では使わない。"""
    s.blend = std["blend"]
    t = Fpip(**{**s.__dict__})
    eff_coord(t, std["X"] * 10, std["Y"] * 10)
    blit(frame, s.image, *place(t))


def offscreen(s: Fpip, std: dict) -> None:
    """0x10048670 の通常経路(verify_offscreen_state.py §2)。"""
    if s.f8 & 1:
        s.log.append("オフスクリーン描画: +0xF8 bit0 済み → 何もしない")
        return
    buf = [[" "] * W for _ in range(H)]          # table[0x48]: W×H を透明に
    draw_filter(s, buf, std)                      # 0x10048320 → 経路C(+0xF8 bit1 なし = 通常合成)
    before = s.geom()
    s.image = ["".join(r) for r in buf]
    s.obj_w, s.obj_h = W, H
    for k in GEOM:
        setattr(s, k, 0)
    s.E0 = 0x10000
    s.f8 |= 1
    baked = {k: v for k, v in before.items() if v != (0x10000 if k == "E0" else 0)}
    s.log.append(f"オフスクリーン描画: 標準描画 (X={std['X']}, Y={std['Y']}) と蓄積 {baked} を"
                 f"焼き込み、{W}x{H} の画像に差し替え。合成モード {BLEND[s.blend]} は +0x140 に保留")


def final_draw(s: Fpip, frame: list, std: dict) -> None:
    s.f8 |= 2                                     # 0x10049b4f
    if s.f8 & 1:                                  # 経路A
        ignored = {k: v for k, v in s.geom().items()
                   if k not in ("X", "Y", "dX", "dY") and v != (0x10000 if k == "E0" else 0)}
        x, y = place(s)
        blit(frame, s.image, x, y)
        s.log.append(f"最終描画 経路A: table[0x44] で ({x}, {y}) へ1:1、合成 {BLEND[s.blend]}"
                     + (f"。**無視されたフィールド {ignored}**" if ignored else ""))
    else:
        draw_filter(s, frame, std)
        s.log.append("最終描画 経路C: 標準描画 がここで初めて走る")


def start(image: list) -> Fpip:
    """0x1004949f〜: オブジェクトの描き始め。"""
    return Fpip(obj_w=max(len(r) for r in image), obj_h=len(image), image=list(image))


def run_chain(image, chain, std):
    s = start(image)
    frame = [["."] * W for _ in range(H)]
    for name, *a in chain:
        if name == "座標":
            eff_coord(s, *a)
        elif name == "回転":
            eff_rotate(s, *a)
        elif name == "透明度":
            eff_alpha(s, *a)
        elif name == "オフスクリーン描画":
            offscreen(s, std)
            continue
        s.log.append(f"{name}{tuple(a)}: X={s.X / 4096:+.2f}px rz={s.rz} alpha={s.alpha}")
    final_draw(s, frame, std)
    return s, ["".join(r) for r in frame]


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    obj = ["########", "#AAAAAA#", "#AAAAAA#", "########"]

    print("--- 1. 状態遷移(仮定なし) ---")
    std = {"X": 0, "Y": 0, "blend": 1}
    chain = [("座標", 40), ("オフスクリーン描画",), ("座標", 35), ("回転", 4500), ("透明度", 500),
             ("オフスクリーン描画",)]
    s, _ = run_chain(obj, chain, std)
    for line in s.log:
        print(f"  {line}")
    print("  → オフスクリーン描画より後ろの 回転 と 透明度 は経路A に読まれない。座標 だけが")
    print("    整数画素(0方向切り捨て)で効く。合成モードは最後に1回だけ効く。")

    print("\n--- 2. 描画例(標準描画 の画素配置は仮定) ---")
    std = {"X": 14, "Y": 0, "blend": 0}
    for title, chain in (
        ("A. オフスクリーン描画なし: 標準描画 X=+14、そのあと 座標 X-10", [("座標", -100)]),
        ("B. 同じ並びの途中に オフスクリーン描画", [("オフスクリーン描画",), ("座標", -100)]),
        ("C. 座標 X-10 を先に置く", [("座標", -100), ("オフスクリーン描画",)]),
    ):
        s, frame = run_chain(obj, chain, std)
        print(f"\n  {title}")
        for line in s.log:
            print(f"    {line}")
        for row in frame:
            print(f"    {row}")
    print("\n  B ではフレームの外(右端より先)にはみ出した部分が、オフスクリーンの")
    print("  キャンバス(フレームと同じ W×H、クリップ矩形 (0,0,W,H))で切り落とされた")
    print("  まま左へ戻ってくる。A と C は同じ最終位置だが欠けない。")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
