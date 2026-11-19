"""グループ変換が**どこで**頂点に掛かるか ―― `table[0x34]` → `0x1007d430` を実走で確かめる。

描画ルーチン `0x10019160` はモード語に `0x200000` を立てて `table[0x34]`
(`0x1004c200`、画像描画)を呼ぶ(`verify_draw_modes.py`)。`table[0x34]` は
四隅を作って頂点変換 `0x1007d430(verts, 4, rx, ry, rz, x, y, z, mode|0x800, out)`
を呼び、そこで初めてグループの行列(`verify_matrix.py` のグローバル)が使われる。

主張:

  1. **`0x1007e610(w, h, D, …)` が透視の前提を置く:** 画面中心 `(w<<11, h<<11)`
     (Q12)、焦点距離 `D`(呼び手はすべて `0x400000` = 1024 px)、近クリップ
     `zmin = trunc([0x10196764] · D · 0.01)`。

  2. **`table[0x34]` の高速経路(拡大率1・回転0・z=0・画素境界)はモード語
     `& 0x610200` で除外され、`0x200000` はその中にある** ―― グループ配下の
     オブジェクトは必ず汎用経路を通る。`0x1007d430` へはモード語に `0x800` を
     足して渡す。

  3. **カメラ制御外(`mode & 0x10000 == 0`)の頂点変換は次の式と完全一致**
     (無作為300通り × グループ有/無 × 透視有/無、`tools.transform3d.vertex_2d`):
     ```
     グループ無し:  P = R_obj·c;                 P.z += z_obj;           原点 = 中心 + (x_obj, y_obj)
     グループ有り:  P = M_g·(R_obj·c + p_obj);   P.z += t_g.z;           原点 = 中心 + (t_g.x, t_g.y)
     k = D / max(P.z + D, zmin)   (D = 0 なら k = 1)
     画面 = trunc(原点 + k · P.xy)
     ```
     グループ無しでは**オブジェクト自身の x/y は透視の外**にあり、Z を動かすと
     自分の位置を中心に拡大縮小するだけ。グループ有りでは位置ごと行列に通すので、
     **透視の中心がグループの原点に移る**。

  4. **その帰結:** 値がすべて初期値のグループ制御でも、`Z ≠ 0` のオブジェクトは
     画面上の位置が変わる(x=+200, z=+1024 px の 200×100 は、グループ無しで中心
     +200・幅100、恒等グループ下で中心 +100・幅100)。`Z = 0` かつ X/Y軸回転の
     無いオブジェクトなら、恒等グループの有無で1画素も変わらない。
     グループの `拡大率` は位置ごと原点まわりに拡大し、`Z軸回転` は原点まわりに
     回す(+100,0 → 90度 → 0,+100)。

  5. **カメラ制御下(`mode & 0x10000`)でも同じ順に掛かる**(命令を注釈で示す):
     `M_g·(R_obj·c + p) + t_g` をカメラ行列に渡す前に計算し、カメラの方を向く
     モード(`0xe0000`)では先に `M_gᵀ` を掛けて**グループの回転を打ち消す**。

Run via main.py:
    uv run main.py inspect/group/verify_vertex_transform.py
"""

import random
import struct

from tools.disasm import dump_range
from tools.emulate import Sandbox
from tools.pe_image import PEImage
from tools.transform3d import group_matrix, vertex_2d

SET_TARGET = 0x1007E610
VERTEX = 0x1007D430
IMAGE_DRAW = 0x1004C200
MAT_SET = 0x1007EB50
RZ_CACHE = 0x100ADE44
CLIP_PCT = 0x10196764
D_GLOBAL, CX, CY, ZMIN = 0x101EC848, 0x101EC84C, 0x101EC850, 0x101EC72C
W, H, D = 640, 480, 0x400000


class Vertex:
    def __init__(self, img):
        self.sb = Sandbox(img)
        self.verts = self.sb.scratch_base + 0x1000
        self.out = self.sb.scratch_base + 0x2000

    def target(self, w, h, d, pct):
        self.sb.u32(CLIP_PCT, pct)
        self.sb.call(SET_TARGET, [w, h, d, 0, 0])
        return [self.sb.i32(a) for a in (CX, CY, D_GLOBAL, ZMIN)]

    def group(self, p):
        self.sb.u32(RZ_CACHE, 0xFFFFFFFF)
        self.sb.call(MAT_SET, list(p))

    def run(self, corners, rot, pos, mode):
        for i, c in enumerate(corners):
            self.sb.write(self.verts + 0x28 * i, struct.pack("<5d", *c, 0.0, 0.0))
        self.sb.fill(self.out, 8 * len(corners))
        self.sb.call(VERTEX, [self.verts, len(corners), *rot, *pos, mode, self.out])
        return [struct.unpack("<2i", self.sb.read(self.out + 8 * i, 8)) for i in range(len(corners))]


def rect(w_px, h_px):
    hw, hh = w_px * 2048.0, h_px * 2048.0
    return [(-hw, -hh, 0.0), (hw, -hh, 0.0), (hw, hh, 0.0), (-hw, hh, 0.0)]


def px(out):
    """Q12 の画面座標 → 画面中心からの画素。"""
    return [(x / 4096 - W / 2, y / 4096 - H / 2) for x, y in out]


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    v = Vertex(img)

    print("--- 1. 0x1007e610 が置く透視の前提 ---")
    cx, cy, d, zmin = v.target(W, H, D, 10)
    print(f"  (w,h,D)=({W},{H},0x{D:x}), [0x10196764]=10 → 中心=({cx},{cy}) D={d} zmin={zmin}")
    check("中心 = (w<<11, h<<11)、D はそのまま、zmin = trunc(10·D·0.01)",
          (cx, cy, d) == (W << 11, H << 11, D) and zmin == int(10 * D * 0.01))

    print("\n--- 2. table[0x34] の高速経路は 0x200000 を除外する ---")
    dump_range(img, 0x1004C281, 0x1B, "table[0x34] 高速経路の最後の条件", annotations={
        0x1004C291: "edx = 第19引数 = モード語",
        0x1004C294: "0x610200 = 0x400000|0x200000|0x10000|0x200 のどれかが立てば汎用経路",
    })
    dump_range(img, 0x1004C5A3, 0x33, "table[0x34] → 0x1007d430", annotations={
        0x1004C5AC: "モード語 |= 0x800",
        0x1004C5AF: "out = 0x10149818(4頂点の画面座標)",
        0x1004C5BB: "z = 第4引数",
        0x1004C5BF: "y = 第3引数",
        0x1004C5C3: "x = 第2引数",
        0x1004C5C7: "rz = 第7引数",
        0x1004C5C8: "ry = 第6引数",
        0x1004C5C9: "rx = 第5引数",
        0x1004C5CE: "頂点数 4",
        0x1004C5D1: "0x1007d430(verts, 4, rx, ry, rz, x, y, z, mode|0x800, out)",
    })
    code = img.code(0x1004C294, 6)
    check("test edx, 0x610200 の即値は 0x200000 を含む",
          code[:2] == b"\xf7\xc2" and struct.unpack("<I", code[2:])[0] == 0x610200 and 0x610200 & 0x200000)

    print("\n--- 3. 2D 経路は式と完全一致 ---")
    rnd = random.Random(11)
    bad = total = 0
    for trial in range(300):
        dd = D if trial % 3 else 0
        cx, cy, _, zmin = v.target(W, H, dd, 10)
        w_px, h_px = rnd.randint(1, 400), rnd.randint(1, 400)
        corners = rect(w_px, h_px)
        rot = [rnd.randint(-70000, 70000) for _ in range(3)]
        pos = [rnd.randint(-300, 300) * 4096 + rnd.randint(0, 4095) for _ in range(3)]
        g = [rnd.randint(-200, 200) * 4096 for _ in range(3)] + [rnd.randint(-70000, 70000) for _ in range(3)] \
            + [rnd.randint(20000, 200000)]
        v.group(g)
        for mode, grp in ((0, None), (0x200000, group_matrix(*g))):
            out = v.run(corners, rot, pos, mode)
            exp = [vertex_2d(c, rot, pos, grp, center=(cx, cy), d=dd, zmin=zmin) for c in corners]
            total += 1
            if out != exp:
                bad += 1
                if bad < 4:
                    print(f"    mismatch mode=0x{mode:x} D={dd}: {out} vs {exp}")
    check(f"{total} 通り(グループ有/無 × D=0x400000/0)すべて一致", bad == 0, f"{bad} 件ずれ")

    print("\n--- 4. 帰結 ---")
    v.target(W, H, D, 10)
    v.group([0, 0, 0, 0, 0, 0, 0x10000])
    obj = rect(200, 100)
    a = px(v.run(obj, (0, 0, 0), (200 * 4096, 0, 1024 * 4096), 0))
    b = px(v.run(obj, (0, 0, 0), (200 * 4096, 0, 1024 * 4096), 0x200000))
    print(f"  x=+200,z=+1024 の 200x100: グループ無し {a}")
    print(f"                              恒等グループ {b}")
    check("グループ無し: 中心 +200 のまま半分の大きさ(x 150..250)", a[0] == (150.0, -25.0) and a[2] == (250.0, 25.0))
    check("恒等グループ: 透視の中心が原点になり中心 +100(x 50..150)", b[0] == (50.0, -25.0) and b[2] == (150.0, 25.0))
    flat = [(rnd.randint(-300, 300) * 4096, rnd.randint(-300, 300) * 4096, 0) for _ in range(50)]
    same = all(v.run(obj, (0, 0, r), p, 0) == v.run(obj, (0, 0, r), p, 0x200000)
               for p in flat for r in (0, 5000))
    check("Z=0・X/Y軸回転なしなら、恒等グループの有無で出力は同一(50位置 × Z軸回転2通り)", same)
    v.group([0, 0, 0, 0, 0, 0, 0x20000])
    c = px(v.run(rect(100, 100), (0, 0, 0), (50 * 4096, 0, 0), 0x200000))
    print(f"  グループ拡大率200%、x=+50 の 100x100: {c}")
    check("位置ごと原点まわりに2倍(中心 +100、幅200)", c[0] == (0.0, -100.0) and c[2] == (200.0, 100.0))
    v.group([0, 0, 0, 0, 0, 16384, 0x10000])
    r = px(v.run(rect(20, 20), (0, 0, 0), (100 * 4096, 0, 0), 0x200000))
    ctr = (sum(x for x, _ in r) / 4, sum(y for _, y in r) / 4)
    print(f"  グループZ軸回転90度、x=+100 の 20x20: 中心 {ctr}")
    check("原点まわりに時計回り 90度: (+100,0) → (0,+100)",
          abs(ctr[0]) < 1 and abs(ctr[1] - 100) < 1)

    print("\n--- 5. カメラ制御下の経路(注釈のみ) ---")
    dump_range(img, 0x1007D54E, 0x1F, "モードで経路を分ける", annotations={
        0x1007D557: "mode & 0x10000(カメラ制御下)",
        0x1007D567: "0 なら 2D 経路 0x1007dbb9 へ",
    })
    dump_range(img, 0x1007D7F8, 0x10, "カメラ経路の前準備", annotations={
        0x1007D7F8: "mode & 0xe0000 = カメラの方を向く3モード",
        0x1007D7FD: "ebx = mode & 0x200000(グループ)",
    })
    dump_range(img, 0x1007D938, 0x6A, "カメラの方を向くとき: 回した四隅に M_gᵀ を掛ける", annotations={
        0x1007D938: "グループでなければ飛ばす",
        0x1007D942: "列0 (m20, m10, m00) との内積 = 転置の行0 → グループの回転を打ち消す",
    })
    dump_range(img, 0x1007D9A0, 0xAB, "位置を足してから M_g·v + t_g", annotations={
        0x1007D9A2: "v = R_obj·c + p_obj",
        0x1007D9C3: "グループでなければ飛ばす",
        0x1007D9EF: "x' = m00·x + m01·y + m02·z + tx",
        0x1007DA17: "y' の + ty",
        0x1007DA3D: "z' の + tz",
    })
    dump_range(img, 0x1007DC81, 0x9A, "2D 経路: M_g·(R_obj·c + p) と + tz だけ", annotations={
        0x1007DC81: "グループでなければ飛ばす(P.z += z_obj は直前で済み)",
        0x1007DC87: "x = P.x + x_obj",
        0x1007DC92: "y = P.y + y_obj",
        0x1007DD07: "z' = M_g の行2 · (x,y,z) + tz",
    })
    dump_range(img, 0x1007DD43, 0x30, "2D 経路: 投影の原点", annotations={
        0x1007DD43: "グループなら",
        0x1007DD4B: "原点 x = tx(オブジェクトの x は頂点側に入った)",
        0x1007DD53: "原点 y = ty",
        0x1007DD5A: "グループでなければ原点 y = y_obj(x は第6引数のまま)",
        0x1007DD66: "+ 画面中心 w<<11",
        0x1007DD71: "+ 画面中心 h<<11",
    })
    body = img.code(0x1007D7FD, 6)
    check("カメラ経路の ebx = mode & 0x200000(and ebx, imm32)",
          body[:2] == b"\x81\xe3" and struct.unpack("<I", body[2:])[0] == 0x200000)

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
