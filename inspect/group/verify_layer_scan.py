"""フレーム描画の層ループが「どのオブジェクトがどのグループ制御の下にいるか」を決める。

フレーム描画関数 `0x10048830` は、スタック上の `FILTER_PROC_INFO`(`esp+0x34`)と
レイヤー添字の表3本を作ってから、レイヤー順にオブジェクトを描く。
グループ制御が効く相手はここで**描く前に全部**決まる。

主張(命令は注釈付きで下に出す):

  1. **表は3本、どれも `int[100]`(レイヤー添字)でスタック上:**
     `esp+0x374` → `fpip+0x128`(クリッピング)、`esp+0x504` → `fpip+0x130`
     (そのレイヤーで今描くオブジェクト)、`esp+0x1e4` → `fpip+0x134`
     (**そのレイヤーを支配するグループ制御**)。毎フレーム 0 で初期化し、
     `fpip+0x130` / `+0x134` のポインタ自体もフレームの頭で NULL にする
     (`0x100488d8` / `0x100488df`)。

  2. **走査はレイヤー順(同じレイヤーは開始フレーム順)にオブジェクトを1つずつ**見て、
     現在フレームに存在しない / `obj->flag & 0x20000` / レイヤーの bit0
     (非表示と推定)のものは飛ばす。状態は3つ:
     ```
     grp_end = -2, grp_gid = -2, grp_obj = NULL         // 初期値
     ```
     各オブジェクト(レイヤー L)で:
     ```
     if (grp_end >= 0 && L >= grp_end) { grp_end = -1; grp_gid = -1; }   // 範囲を抜けた
     if (obj->gid == grp_gid)                                  table[L] = grp_obj;
     else if (grp_gid >= 0 && grp_obj && grp_obj->check[1] == 0) table[L] = grp_obj;
     if (obj が制御オブジェクト(0x80000) && 主フィルタ == グループ制御 && 枠0 が有効) {
         grp_gid = obj->gid;  grp_obj = obj;  grp_end = 0x100383c0(obj);
         fpip+0x134 = table;
         if (obj->check[0] == 0) table[L] = 0;                 // 上位の影響を受けない
     }
     ```
     `gid` は `obj+0x4BC`(タイムラインのグループ化。0 = 無し、
     `verify_registration.py` ではなく §3 の命令で確認)、`check[0]`/`[1]` は
     `obj+0x3F8`/`+0x3FC`(枠0 のチェック)、「枠0 が有効」は中間点の先頭
     オブジェクトの `+0xE4` バイトの bit0。

  3. **帰結:**
     * 対象は自分の1つ下のレイヤーから `0x100383c0` の終端の手前まで
       (`対象レイヤー数 = n` なら n 段、0 なら一番下まで)。**同じレイヤーや
       上のレイヤーには効かない。**
     * **次のグループ制御に出会うと、前のグループ制御はそこで終わる**(状態が
       1組しかない)。前の範囲が残っていても、内側の範囲を抜けた後で元に
       戻ることは無い。
     * 内側のグループ制御自身も「前のグループの配下か」を同じ規則で判定され、
       配下なら `table[L_inner] = 前のグループ` ―― これが
       `0x1005a120` のたどる親の鎖になる。`上位グループ制御の影響を受ける`
       (`check[0]`)が OFF なら鎖はそこで切れる。
     * `同じグループのオブジェクトを対象にする`(`check[1]`、既定 ON)は
       「`obj->gid == グループ制御の gid` のものだけ」。グループ化していない
       グループ制御(gid 0)は**グループ化していないオブジェクトだけ**を対象にし、
       グループ化されたオブジェクトは範囲内でも外れる。OFF なら範囲内すべて。
     * 存在しない時刻・非表示レイヤー・無効(枠0 の bit0 が 0)のグループ制御は
       範囲を作らない。

  4. **描くのは表が出来上がった後**(`0x10048ea3` 以降のレイヤー 0..99 の
     ループで `0x10049370(table130[L], &fpip, 0)`)。

  5. **`obj+0x4BC` はグループ化コマンドが書く:** 新しい番号 `0x10034ee0` は
     既存の正の番号の最小値-1(1 以上なら)か最大値+1 で、**常に正**。解除は 0、
     オブジェクト生成時も 0(`0x10034439`)。

Run via main.py:
    uv run main.py inspect/group/verify_layer_scan.py
"""

from tools.disasm import disasm_range, dump_range
from tools.pe_image import PEImage

FRAME = 0x10048830
STRUCT = 0x100A6BA8
FPIP = 0x34                    # esp オフセット(この関数の本体で)

NOTES = {
    # 初期化
    0x1004883D: "ebp = 0(以後この関数の中で 0 を保つ。ループ末尾 0x10048e81 でも 0 に戻す)",
    0x10048AF3: "-2",
    0x10048AF8: "時間制御の範囲終端 = -2",
    0x10048B00: "grp_end = -2",
    0x10048B04: "grp_gid = -2",
    0x10048B0F: "esp+0x374: クリッピングの表(→ fpip+0x128)",
    0x10048B24: "esp+0x504: レイヤーごとのオブジェクト(→ fpip+0x130)",
    0x10048B32: "esp+0x1e4: レイヤーごとのグループ制御(→ fpip+0x134)",
    0x10048B47: "grp_obj = NULL(ebp)",
    # オブジェクトとレイヤー
    0x10048B7E: "シーン0: オブジェクト表 0x10168fa8(レイヤー順・開始フレーム順)",
    0x10048B85: "L = obj+4",
    0x10048B88: "レイヤーの属性(8バイト/レイヤー)",
    0x10048BA7: "他のシーン: L = obj+0x5C0",
    # 存在・属性
    0x10048C6E: "obj->start(+8) > frame なら飛ばす",
    0x10048C7B: "obj->end(+0xC) < frame なら飛ばす",
    0x10048C83: "obj->flag & 0x20000 なら飛ばす",
    0x10048C8F: "レイヤー属性 bit0 なら飛ばす(非表示と推定)",
    0x10048D1A: "table130[L] = obj",
    # 範囲の終わり
    0x10048D3F: "eax = grp_end",
    0x10048D47: "L >= grp_end なら",
    0x10048D4B: "grp_end = grp_gid = -1",
    0x10048D58: "eax = grp_gid",
    # 割り当て
    0x10048D5C: "obj->gid(+0x4BC) == grp_gid",
    0x10048D68: "table134[L] = grp_obj",
    0x10048D71: "grp_gid < 0 なら割り当てない",
    0x10048D7D: "grp_obj->check[1](+0x3FC)== 0 なら gid に関係なく",
    0x10048D87: "table134[L] = grp_obj",
    # グループ制御の検出
    0x10048D8E: "obj->flag & 0x80000(制御オブジェクト)",
    0x10048D96: "枠0 のフィルタ番号(obj+0x54)",
    0x10048D99: "g_filters[番号] == グループ制御",
    0x10048DA6: "中間点の先頭(obj+0x50)",
    0x10048DCA: "枠0 のバイト(+0xE4)の bit0 = 有効",
    0x10048DD0: "gid",
    0x10048DD7: "grp_gid = obj->gid",
    0x10048DDB: "grp_obj = obj",
    0x10048DDF: "0x100383c0(obj) = 範囲の排他的終端",
    0x10048DE4: "edx = &table134(push esi で esp が 4 ずれている)",
    0x10048DEB: "grp_end = 終端",
    0x10048DEF: "fpip+0x134 = table134",
    0x10048DF6: "obj->check[0](+0x3F8)",
    0x10048E03: "0 なら table134[L] = 0(上位の影響を受けない)",
    0x10048E81: "ebp = 0 に戻して次へ",
    # 描く
    0x10048EAC: "obj = table130[L]",
    0x10048EC0: "0x1004a290(obj, 3, obj, &fpip)",
    0x10048ED4: "0x10049370(obj, &fpip, 0) = オブジェクト1個の描画",
    0x10048EDD: "L < 100",
}


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    insn = {i.address: f"{i.mnemonic} {i.op_str}" for i, _ in disasm_range(img, FRAME, 0x700, resolve=False)}

    def at(va, text):
        return insn.get(va) == text

    for label, (lo, hi) in {"初期化": (0x10048AF0, 0x10048B5D), "オブジェクトとレイヤー": (0x10048B5D, 0x10048BBE),
                            "存在・属性": (0x10048C67, 0x10048C94), "表130": (0x10048D1A, 0x10048D21),
                            "範囲・割り当て・検出": (0x10048D3F, 0x10048E0E), "次へ": (0x10048E76, 0x10048E8F),
                            "描く": (0x10048EA1, 0x10048EE2)}.items():
        dump_range(img, lo, hi - lo, label, resolve=False, annotations=NOTES)

    print("\n--- 1. 表は3本、スタック上の int[100] ---")
    check("3本とも rep stosd 100 dword でゼロ埋め",
          all(at(a, "mov ecx, 0x64") for a in (0x10048B08, 0x10048B1F, 0x10048B2D))
          and [insn.get(a) for a in (0x10048B0F, 0x10048B24, 0x10048B32)]
          == ["lea edi, [esp + 0x374]", "lea edi, [esp + 0x504]", "lea edi, [esp + 0x1e4]"])
    check("esp+0x504 → fpip+0x130(0x164 - 0x34)",
          at(0x10048D31, "lea eax, [esp + 0x504]") and at(0x10048D38, "mov dword ptr [esp + 0x164], eax")
          and 0x164 - FPIP == 0x130)
    check("esp+0x374 → fpip+0x128(0x15c - 0x34)",
          at(0x10048E52, "lea eax, [esp + 0x374]") and at(0x10048E59, "mov dword ptr [esp + 0x15c], eax")
          and 0x15C - FPIP == 0x128)
    pushed = at(0x10048DD6, "push esi") and at(0x10048DFC, "add esp, 4")
    check("esp+0x1e4 → fpip+0x134(push esi の間なので 0x1e8-4 と 0x16c-4)",
          pushed and at(0x10048DE4, "lea edx, [esp + 0x1e8]") and at(0x10048DEF, "mov dword ptr [esp + 0x16c], edx")
          and (0x16C - 4) - FPIP == 0x134 and 0x1E8 - 4 == 0x1E4)
    check("fpip は esp+0x34(描画への引数 lea ecx, [esp + 0x34])",
          at(0x10048E8F, "lea ecx, [esp + 0x34]") and at(0x10048ECD, "lea eax, [esp + 0x34]"))
    check("フレームの頭で fpip+0x130 / +0x134 = NULL(ebp = 0)",
          at(0x100488D8, "mov dword ptr [esp + 0x164], ebp") and at(0x100488DF, "mov dword ptr [esp + 0x168], ebp")
          and 0x168 - FPIP == 0x134)

    print("\n--- 2. 状態3つと規則 ---")
    check("初期値 grp_end = grp_gid = -2、grp_obj = ebp = 0",
          at(0x10048AF3, "mov eax, 0xfffffffe") and at(0x10048B00, "mov dword ptr [esp + 0x18], eax")
          and at(0x10048B04, "mov dword ptr [esp + 0x30], eax") and at(0x10048B47, "mov dword ptr [esp + 0x2c], ebp")
          and at(0x1004883D, "xor ebp, ebp"))
    check("範囲の判定は L >= grp_end(jl で抜ける)",
          at(0x10048D47, "cmp ebp, eax") and at(0x10048D49, "jl 0x10048d58")
          and at(0x10048D4B, "or eax, 0xffffffff"))
    check("割り当ての条件: gid 一致、または grp_gid >= 0 かつ grp_obj の check[1] == 0",
          at(0x10048D5C, "cmp dword ptr [esi + 0x4bc], eax") and at(0x10048D73, "jl 0x10048d8e")
          and at(0x10048D7D, "mov ecx, dword ptr [eax + 0x3fc]") and at(0x10048D85, "jne 0x10048d8e"))
    check("検出の条件: flag & 0x80000、g_filters[obj+0x54] == 0x100a6ba8、先頭の +0xE4 bit0",
          at(0x10048D8E, "test dword ptr [esi], 0x80000") and at(0x10048D96, "mov edx, dword ptr [esi + 0x54]")
          and at(0x10048D99, f"cmp dword ptr [edx*4 + 0x10187c98], {STRUCT:#x}") and at(0x10048DCA, "and al, 1"))
    check("check[0](+0x3F8)が 0 なら自分のレイヤーの表を 0 にする",
          at(0x10048DF6, "mov eax, dword ptr [esi + 0x3f8]")
          and at(0x10048E03, "mov dword ptr [esp + ebp*4 + 0x1e4], 0"))
    check("範囲は 0x100383c0 が返す排他的終端", at(0x10048DDF, "call 0x100383c0")
          and at(0x10048DEB, "mov dword ptr [esp + 0x1c], eax"))
    check("+0x3F8/+0x3FC は枠0 のチェック: fp->check = obj + 0x3F8 + check_start*4(0x10047e9c)",
          "lea eax, [esi + eax*4 + 0x3f8]" in [f"{i.mnemonic} {i.op_str}" for i, _ in
                                                 disasm_range(img, 0x10047E9C, 8, resolve=False)])

    print("\n--- 4. 表は描く前に完成する ---")
    check("走査ループ(0x10048b5d〜0x10048e89 の jl)の後に描画ループ(0x10048ea3〜)",
          at(0x10048E89, "jl 0x10048b5d") and at(0x10048ED4, "call 0x10049370")
          and at(0x10048EE0, "jl 0x10048ea3"))

    print("\n--- 5. グループ番号 obj+0x4BC ---")
    dump_range(img, 0x10034EE0, 0x53, "新しいグループ番号 0x10034ee0", resolve=False, annotations={
        0x10034F02: "正の番号だけを見る",
        0x10034F17: "最小値 - 1",
        0x10034F18: "最大値 + 1",
        0x10034F1D: "最小値-1 が 0 なら 最大値+1",
        0x10034F1F: "最小値-1 > 最大値+1(= 番号が1つも無く 14999 > 1)でも 最大値+1 = 1",
        0x10034F27: "== 15000 なら 0 を返す番兵だが、減算後なので到達しない",
    })
    dump_range(img, 0x1003442B, 0x19, "オブジェクト生成", resolve=False, annotations={
        0x1003442B: "obj+0x50 = -1(中間点の先頭)",
        0x10034439: "obj+0x4BC = 0(グループ無し)",
    })
    dump_range(img, 0x10042213, 0x30, "グループ化(選択中のオブジェクトへ番号を書く)", resolve=False, annotations={
        0x1004221C: "0x1008d290(obj, 0) ―― 書き換え前の記録(undo と推定)",
        0x1004223B: "obj+0x4BC = 番号",
    })
    check("番号は正の範囲で探す(test eax,eax; jle で 0 以下を飛ばす)",
          [f"{i.mnemonic} {i.op_str}" for i, _ in disasm_range(img, 0x10034F02, 4, resolve=False)]
          == ["test eax, eax", "jle 0x10034f12"])
    check("生成時は 0", [f"{i.mnemonic} {i.op_str}" for i, _ in disasm_range(img, 0x10034439, 11, resolve=False)][0]
          == "mov dword ptr [esi + edx + 0x4bc], 0")

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
