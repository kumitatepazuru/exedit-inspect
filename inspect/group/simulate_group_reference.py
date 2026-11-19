"""`グループ制御` のリファレンス実装 ―― タイムラインの並びから、メンバーの画面上の四隅まで。

検算スクリプトで確定させた規則をそのままつなぐ:

    層ループ       verify_layer_scan.py      どのレイヤーをどのグループ制御が支配するか
    鎖と変換値     verify_transform_params.py 生値 → Q12 / Q16、内側から外側へ
    行列           verify_matrix.py           M = s·Rx·Ry·Rz、親を外側から合成
    頂点           verify_vertex_transform.py 2D 経路(カメラ制御の外)の透視

仮定(未検証)は2つ:

  * メンバーの四隅は「画像の中心を原点に ±幅/2・±高さ/2」(`table[0x34]` が
    四隅を作る部分は読んでいない。拡大率 100%・中心ずれ無しの場合)。
  * 近クリップの係数 `[0x10196764]` は 10(=`zmin` は D の 10%)。どの例でも
    効かない程度に遠い。

画面は 640×480、透視の焦点距離 D = 1024 px(`0x1007e610` の呼び手の値)。
位置は画面中心からの画素、回転は度、拡大率は % で入力し、内部では
exedit と同じ生値(0.1px / 0.01度 / 0.01%)に直してから変換する。

Run via main.py:
    uv run main.py inspect/group/simulate_group_reference.py
"""

from dataclasses import dataclass

from tools.cints import c_div, c_mod
from tools.transform3d import chain, vertex_2d

W, H = 640, 480
D = 0x400000
ZMIN = int(10 * D * 0.01)
CENTER = (W << 11, H << 11)


def q12(px):            # 生値 0.1px → Q12(0x1005a120 / 0x10019160 と同じ式)
    raw = round(px * 10)
    return 4096 if raw == 10 else c_div(raw * 2048, 5)


def q16_rot(deg):       # 生値 0.01度 → Q16
    return c_div(c_mod(round(deg * 100), 36000) * 2048, 1125)


def q16_scale(pct):     # 生値 0.01% → Q16
    raw = round(pct * 100)
    return 65536 if raw == 10000 else c_div(raw * 4096, 625)


@dataclass
class Group:
    layer: int
    x: float = 0
    y: float = 0
    z: float = 0
    scale: float = 100
    rx: float = 0
    ry: float = 0
    rz: float = 0
    n: int = 0                 # 対象レイヤー数(0 = "--" = 一番下まで)
    check0: int = 0            # 上位グループ制御の影響を受ける
    check1: int = 1            # 同じグループのオブジェクトを対象にする
    gid: int = 0               # タイムラインのグループ番号(0 = グループ化していない)
    enabled: bool = True       # 枠0 の有効チェック
    start: int = 0
    end: int = 10 ** 9
    name: str = "G"

    def params(self):
        return [q12(self.x), q12(self.y), q12(self.z), q16_rot(self.rx), q16_rot(self.ry), q16_rot(self.rz),
                q16_scale(self.scale)]


@dataclass
class Media:
    layer: int
    w: int = 100
    h: int = 100
    x: float = 0
    y: float = 0
    z: float = 0
    rz: float = 0
    gid: int = 0
    start: int = 0
    end: int = 10 ** 9
    name: str = "obj"


def scan(objs, frame=0, hidden=()):
    """フレーム描画 0x10048830 の層ループ(fpip+0x134 の表を作る部分)。"""
    table = [None] * 100
    grp_end = grp_gid = -2
    grp_obj = None
    for o in sorted(objs, key=lambda o: (o.layer, o.start)):
        if not (o.start <= frame <= o.end) or o.layer in hidden:
            continue
        L = o.layer
        if grp_end >= 0 and L >= grp_end:
            grp_end = grp_gid = -1
        if o.gid == grp_gid:
            table[L] = grp_obj
        elif grp_gid >= 0 and grp_obj is not None and grp_obj.check1 == 0:
            table[L] = grp_obj
        if isinstance(o, Group) and o.enabled:
            grp_gid, grp_obj = o.gid, o
            grp_end = 100 if o.n == 0 else min(L + o.n + 1, 100)
            if o.check0 == 0:
                table[L] = None
    return table


def groups_of(table, layer):
    """0x1005a120 がたどる鎖: table[layer] → table[g.layer] → …(内側から外側)。"""
    out, g = [], table[layer]
    while g is not None:
        out.append(g)
        g = table[g.layer]
    return out


def corners_px(m: Media, groups):
    hw, hh = m.w * 2048.0, m.h * 2048.0
    pos = (q12(m.x), q12(m.y), q12(m.z))
    rot = (0, 0, q16_rot(m.rz))
    g = chain([x.params() for x in groups]) if groups else None
    out = [vertex_2d(c, rot, pos, g, center=CENTER, d=D, zmin=ZMIN)
           for c in ((-hw, -hh, 0.0), (hw, -hh, 0.0), (hw, hh, 0.0), (-hw, hh, 0.0))]
    return [(x / 4096 - W / 2, y / 4096 - H / 2) for x, y in out]


def describe(m: Media, groups):
    c = corners_px(m, groups)
    cx, cy = sum(p[0] for p in c) / 4, sum(p[1] for p in c) / 4
    w = ((c[1][0] - c[0][0]) ** 2 + (c[1][1] - c[0][1]) ** 2) ** 0.5
    chain_s = " → ".join(g.name for g in groups) or "(なし)"
    return f"{m.name:<10} L{m.layer:<2} 鎖 {chain_s:<12} 中心 ({cx:+7.1f}, {cy:+7.1f})  幅 {w:6.1f}"


def scene(title, objs, frame=0, hidden=()):
    print(f"\n=== {title} ===")
    table = scan(objs, frame, hidden)
    for o in sorted(objs, key=lambda o: o.layer):
        if isinstance(o, Group):
            print(f"  {o.name:<10} L{o.layer:<2} グループ制御 X={o.x} Y={o.y} Z={o.z} 拡大率={o.scale}% "
                  f"回転=({o.rx},{o.ry},{o.rz}) 対象={o.n or '--'} 上位={o.check0} 同じグループ={o.check1} gid={o.gid}")
    for o in sorted(objs, key=lambda o: o.layer):
        if isinstance(o, Media):
            if not (o.start <= frame <= o.end) or o.layer in hidden:
                continue
            print("  " + describe(o, groups_of(table, o.layer)))
    return table


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    print(f"画面 {W}x{H}、D = 1024 px、位置は画面中心からの画素。メンバーは 100x100、自身の位置 0 が既定。")

    scene("1. 平行移動。対象レイヤー数 '--' は一番下まで、同じレイヤーと上には効かない", [
        Media(0, name="上"), Group(1, x=100, name="G"), Media(2, name="下1"), Media(5, name="下4"),
    ])
    scene("2. 対象レイヤー数 = 1 なら1段だけ", [
        Group(0, x=100, n=1, name="G"), Media(1, name="下1"), Media(2, name="下2"),
    ])
    for c0 in (0, 1):
        scene(f"3. 入れ子(内側の 上位グループ制御の影響を受ける = {c0})", [
            Group(0, x=100, name="G1"), Media(1, name="G1だけ"), Group(2, y=50, n=2, check0=c0, name="G2"),
            Media(3, name="G2の下"), Media(4, name="G2の下"), Media(5, name="G2の範囲外"),
        ])
    print("  → G2 の範囲を抜けた L5 は G1 の範囲(一番下まで)の中なのに、どちらも効かない"
          "(状態は1組で、G1 は G2 に出会った時点で終わっている)")
    for c1, ggid in ((1, 0), (0, 0), (1, 5)):
        scene(f"4. タイムラインのグループ化(同じグループのオブジェクトを対象にする = {c1}、グループ制御の gid = {ggid})", [
            Group(0, x=100, check1=c1, gid=ggid, name="G"), Media(1, gid=0, name="gid0"), Media(2, gid=5, name="gid5"),
        ])
    scene("5. 回転と拡大率はグループ原点(= G の X/Y/Z)まわり", [
        Group(0, rz=90, name="G回転"), Media(1, x=100, name="x+100"),
        Group(2, scale=200, name="G拡大"), Media(3, x=50, name="x+50"),
    ])
    scene("6. 恒等のグループ制御でも Z があると位置が変わる(透視の中心が原点へ)", [
        Media(0, x=200, z=1024, name="グループ外"), Group(1, name="G恒等"), Media(2, x=200, z=1024, name="グループ内"),
    ])
    scene("7. 非表示レイヤー・存在しない時刻のグループ制御は範囲を作らない", [
        Group(0, x=100, name="G(L0非表示)"), Media(1, name="下1"),
        Group(2, x=-100, start=100, end=200, name="G(時刻外)"), Media(3, name="下3"),
    ], hidden=(0,))


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
