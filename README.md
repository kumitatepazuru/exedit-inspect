# exedit-inspect

AviUtl 拡張編集 (`exedit.auf`) の標準エフェクトを静的解析し、**実装を式のレベルまで
復元して検算する**プロジェクト。対象は 32bit PE、`ImageBase = 0x10000000`。
本文中のアドレスはすべて VA(`RVA = VA - 0x10000000`)。

方針は「読んで分かったことを書く」ではなく、**主張ごとに検算スクリプトを置く**こと。
各 `verify_*.py` は逆アセンブルの該当命令に注釈を付けて出力するか、Python で
同じ計算を再実装して総当たりで一致を確認するかのどちらかをやっている。

## 実行方法

```
uv run main.py <スクリプト>            # inspect/ 配下はファイルパス
uv run main.py tools.<ツール>          # tools/ 配下はドット区切りのモジュール名
```

`main.py` は指定されたスクリプトに DLL パス(既定 `data/exedit.auf`)とヘッダー一覧
(既定 `data/filter.h`)を渡すだけの踏み台。`inspect` はパッケージ名にすると標準
ライブラリの `inspect` を隠してしまうので、`inspect/` 配下だけはファイルパスで
読み込む。

`data/` は `.gitignore` されている。`exedit.auf` と AviUtl SDK の `filter.h` を
各自で配置すること。

## 解析済みエフェクト

| ディレクトリ                                                   | エフェクト   | 概要                                                                          |
| -------------------------------------------------------------- | ------------ | ----------------------------------------------------------------------------- |
| [`inspect/blur`](inspect/blur/README.md)                       | `ぼかし`     | 4パス連鎖のボックス平均。軸ごとの2パスが三角形カーネルを合成する              |
| [`inspect/boundary_blur`](inspect/boundary_blur/README.md)     | `境界ぼかし` | アルファだけを操作する erosion + cosine イージングテーブル                    |
| [`inspect/luminous`](inspect/luminous/README.md)               | `発光`       | 明部抽出 + 6段マルチスケールぼかし。`拡散速度` は指数/対数空間でのぼかし      |
| [`inspect/mozaic`](inspect/mozaic/README.md)                   | `モザイク`   | ブロック平均と `タイル風` のハイライト                                        |
| [`inspect/glint`](inspect/glint/README.md)                     | `閃光`       | 中心へ向かう放射状の光線サンプリング。輝度をそのままアルファに移して出力      |
| [`inspect/diffusion_light`](inspect/diffusion_light/README.md) | `拡散光`     | 画像そのもののボックス平均を2ラウンド。「元より明るくなった画素だけ」書き戻す |
| [`inspect/glow`](inspect/glow/README.md)                       | `グロー`     | 明部抽出 + `形状` 6択(カスケードぼかし / 縦横・斜めのストリーク)。平均せず足す |
| [`inspect/chroma_key`](inspect/chroma_key/README.md)           | `クロマキー` | Cb-Cr 平面の色相角＋彩度だけで抜く。`境界補正` は16bitマットの3パス処理       |
| [`inspect/color_key`](inspect/color_key/README.md)             | `カラーキー` | YCbCr の軸並行な直方体で2値判定。浮動小数点ゼロ。`境界補正` がアルファを潰す |
| [`inspect/luma_key`](inspect/luma_key/README.md)               | `ルミナンスキー` | 輝度1軸のランプ4種。959バイト・グローバル0個で解析済み中最小            |
| [`inspect/light`](inspect/light/README.md)                     | `ライト`     | `比率` がアルファ勾配ベースの陰影(自分に加算)と後光(別キャンバス)を配分する2系統エフェクト |
| [`inspect/shadow`](inspect/shadow/README.md)                   | `シャドー`   | アルファだけを4パスでぼかして平坦な色で塗る。`ex_data` にパターン画像のパスを持つ |
| [`inspect/border`](inspect/border/README.md)                   | `縁取り`     | アルファを**割らずに**足して飽和させる = 膨張(dilation)。`ぼかし` は窓の和に掛かる利得 |
| [`inspect/convex_edge`](inspect/convex_edge/README.md)         | `凸エッジ`   | アルファの方向微分を輝度に足す面取り。暗側は乗算・明側は加算。**846バイトで解析済み最小** |
| [`inspect/edge_extraction`](inspect/edge_extraction/README.md) | `エッジ抽出` | Prewitt オペレータ。エッジの強さがそのまま単色画像のアルファになる            |
| [`inspect/sharp`](inspect/sharp/README.md)                     | `シャープ`   | アンシャープマスク。ぼかしの2ワーカーは `ぼかし` の `サイズ固定` 版と**命令単位で同一** |
| [`inspect/fade`](inspect/fade/README.md)                       | `フェード`   | 入力が画素ではなく**時間**の初の解析対象。アルファに定数を掛けるだけ。**342バイトで解析済み最小** |
| [`inspect/wipe`](inspect/wipe/README.md)                       | `ワイプ`     | 進捗ランプは`フェード`と同型。5種の型(円・四角・時計・横・縦)でアルファをマスク。カスタムPNGパターンは`シーンチェンジ`と`transition`フォルダを共有 |
| [`inspect/diagonal_clipping`](inspect/diagonal_clipping/README.md) | `斜めクリッピング` | 直線からの符号付き距離1本でアルファをマスク。`幅` は0をまたいで不連続な3モードセレクタ(半平面 / 帯を残す / 帯を消す) |
| [`inspect/emission_blur`](inspect/emission_blur/README.md)     | `放射ブラー` | 中心へ向かう線分を平均。`範囲` は「中心までの何%走るか」で、サンプル数の山の頂点がちょうどスライダー上限 750 |
| [`inspect/directional_blur`](inspect/directional_blur/README.md) | `方向ブラー` | `角度` 方向に `±範囲` 画素の対称な線分を平均。`sin` 側が x であることを確定(`angle_vector.md` の保留を解消) |
| [`inspect/lens_blur`](inspect/lens_blur/README.md)             | `レンズブラー` | **円板カーネル**で玉ボケを作る。`範囲` は半径ではなく縮小率 ―― 画像を最大22倍に縮めてから半径45でぼかす |
| [`inspect/motion_blur`](inspect/motion_blur/README.md)         | `モーションブラー` | **時計を巻き戻して描き直す**唯一のエフェクト。サブフレーム標本の指数移動平均で、蓄積はキャッシュ経由でフレームをまたぐ |
| [`inspect/base`](inspect/base/README.md)                       | `座標`/`拡大率`/`透明度`/`回転`/`領域拡張`/`リサイズ`/`ローテーション`/`反転` | `標準描画`/`拡張描画` と同名だが**コードは共有せず fpip の状態だけ共有**。前者4つは画素に触れず加算・合成するだけの「遅延蓄積系」、後者4つはその場でピクセルを書き換える「即時ピクセル系」 |
| [`inspect/vibration`](inspect/vibration/README.md)             | `振動`       | 画素に触れず `座標` と同じ枠へ Q12 のずれを積むだけ。**`周期` は半周期**で、自前の擬似乱数の種はフレーム・オブジェクト・エフェクト枠だけの関数 |
| [`inspect/mirror`](inspect/mirror/README.md)                   | `ミラー`     | 寸法をちょうど2倍にして鏡像を生やす。**浮動小数点0命令**、`減衰` は画面の寸法で正規化、係数に下限クランプが無く負のアルファが出る |
| [`inspect/raster`](inspect/raster/README.md)                   | `ラスター`   | 行ごとに横へずらす正弦波。`周期` は毎秒何波長で秒基準。`ランダム振幅` は**`振動` と同じ擬似乱数を展開した**3オクターブ×3タップ |
| [`inspect/ripple`](inspect/ripple/README.md)                   | `波紋`       | 同心円の波で歪ませる。座標を全部2倍にして半径の逆数を打ち消す。**双一次補間を最後まで読めた初の例**。`詳細設定` は `+0x70` の後半リスト |
| [`inspect/image_loop`](inspect/image_loop/README.md)           | `画像ループ` | 敷き詰めて無限スクロール。**画素を1つも直接触らない**(table 経由のみ)。**トラックバーのアニメーションを自分で積分する唯一のエフェクト** |
| [`inspect/polar_coordinate_transform`](inspect/polar_coordinate_transform/README.md) | `極座標変換` | 行が輪・列が放射線になる極座標写像。出力は**必ず正方形**で、中心へ寄るほど標本を増やす**適応的スーパーサンプリング**を持つ |
| [`inspect/monochromatic`](inspect/monochromatic/README.md) | `単色化`     | 色差を指定色へ寄せる1行の lerp。`sar` が floor なので**丸めは常に ceil**。浮動小数点0命令の3例目 |
| [`inspect/convert_gamut`](inspect/convert_gamut/README.md) | `特定色域変換` | キー距離を作る117バイトが `クロマキー` と**バイト単位で同一**。`境界補正` はアルファを書かず**混合率**に掛ける |
| [`inspect/rgb_split`](inspect/rgb_split/README.md)         | `色ずれ`     | R/G/B を別方向へずらすため**自前で RGB へ往復する**。その逆行列は RGB 空間で合成する8つのブレンド関数と共通 |
| [`inspect/advanced_color`](inspect/advanced_color/README.md) | `拡張色設定` | **画素に1バイトも触らない**。1つ上のエントリの `ex_data` に色を書き、色ボタンはトラックバーの区間値を書き換える |
| [`inspect/gradation`](inspect/gradation/README.md)         | `グラデーション` | 4形状 × 13合成モード。**ブレンド関数2枚のテーブル(26関数)全部の式を確定させた**エフェクト。片方の表だけ4モードの変換 shift が2ビットずれ、素朴な式の64倍の値になる |
| [`inspect/noise`](inspect/noise/README.md)                 | `ノイズ`     | `func_init` が共有 LUT 4本と 256×256 の乱数場を作る。6オクターブの値ノイズで、**x と z は余弦補間・y だけ線形** |
| [`inspect/composite_image`](inspect/composite_image/README.md) | `画像ファイル合成` | **オブジェクト `画像ファイル` と `func_proc` を共有**(`flag & 8` で分岐)。`拡大率 100%` だけリサンプリングを通らない |
| [`inspect/composite_video`](inspect/composite_video/README.md) | `動画ファイル合成` | 同じ構図の2例目で画素は6バイト。フレーム番号は**区間を列挙して `再生速度` を積分**し、`同期` はグローバル経由 |
| [`inspect/deinterlacing`](inspect/deinterlacing/README.md) | `インターレース解除` | 櫛を消す3方式。**画素演算を SSE2 で書いた唯一のエフェクト**で、`奇数解除`/`偶数解除` は6候補のエッジ適応補間(ELA)、`二重化` は 1:2:1 の縦フィルタ。トラックバー0本 |
| [`inspect/group`](inspect/group/README.md)                     | `グループ制御` | **画素に1バイトも触らない**制御オブジェクト。層ループが「レイヤー → 支配するグループ制御」の表を作り、メンバーの描画で `M = 拡大率·Rx·Ry·Rz` が頂点ごとに掛かる。付けたフィルタは `flag & 0x80` の借り物の列としてメンバー1つずつに走る。**配下に入るだけで透視の中心がグループ原点に移る**。メンバーの `オフスクリーン描画` はグループの変換を1回だけ焼き込み、後ろの `座標` はグループを受けない |
| [`inspect/offscreen_rendering`](inspect/offscreen_rendering/README.md) | `オフスクリーン描画` | **パラメータが1つも無い**。最終描画を途中で前倒しして、フレーム大の透明なバッファへ描いた絵を新しいオブジェクトにする。本体は描画パイプラインと共有(`上のオブジェクトでクリッピング` も同じ本体)。後ろの `回転`/`拡大率`/`透明度` は読まれず、合成モードは最後に1回だけ |

## アドレス図鑑と共通実装 ([`inspect/common`](inspect/common/README.md))

同定済みのアドレス(関数・登録構造体・定数・グローバル)を1箇所に集めた索引と、
エフェクトをまたいで共有されている実装の解説。合成モード、アルファ加重の
ボックス平均、指数/対数の輝度カーブ、RGB→YCbCr、登録構造体とディスパッチ、
キャンバス拡張、スレッド分割、整数の丸め、サブオブジェクト、フレーム描画の
層ループとエフェクト列、頂点変換と透視 ―― このあたりは
個別 README を読み直さなくても `inspect/common/` で足りる。**新しいエフェクトを
解析するときの出発点**。

## 共通ツール (`tools/`)

エフェクト非依存の部分はここに集約してある。`inspect/` 配下のスクリプトはすべて
これらの上に乗っていて、pefile / capstone / angr を直接触るのは、CFG そのものを
一覧したい2箇所だけ。

| ツール                   | 役割                                                                                                                                                    |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tools.get_func_address` | `FILTER_DLL` 配列(先頭 `0x100a3e28`)を1行/エフェクトでダンプ                                                                                            |
| `tools.filter_table`     | 登録構造体の完全デコード。トラックバー・チェックボックス・`ex_data_def`・`+0x74` 拡張ブロック。`--name <名前>` で1エフェクト分を詳細表示                |
| `tools.track_scale`      | `+0x74` 拡張ブロックの解読 ―― 表示スケール / スライダーのドラッグ範囲 / 多成分コントロールのグループ化マーカー。`--groups` で全エフェクト分の根拠を出力 |
| `tools.disasm`           | capstone 逆アセンブル。絶対メモリオペランドの定数解決(IAT のスロットは関数名)と、アドレス指定・ルール指定どちらの注釈にも対応                       |
| `tools.decompile`        | angr の範囲限定デコンパイル。`--calls` で直接呼び出し先を列挙                                                                                           |
| `tools.emulate`          | Unicorn による実バイト列の直接実行。基本は leaf 関数(`call` を持たない)向けで、呼び先はスタブで差し替える(下記)。`call_cdecl` は引数と1画素だけを渡す軽い口、`Sandbox` はスクラッチ RAM を丸ごと開けた口、`ObjectCanvas` はそこに `FILTER_PROC_INFO` と8バイト画素バッファを組み立てて**ワーカーを実走させる**口。angr がポインタ/値のエイリアシングを誤読するケースの答え合わせ([`グラデーション` の合成関数13種](inspect/gradation/verify_blend_formulas.py))と、SSE2 で読めないワーカーの式の確定([`インターレース解除`](inspect/deinterlacing/verify_interpolation.py))に使う。`Sandbox.stub` / `new_stub` で呼び先を Python に差し替えれば `call` を持つ関数も走らせられ、**誰に何を渡したか**を `sb.calls` で検査できる([`オフスクリーン描画`](inspect/offscreen_rendering/verify_offscreen_state.py)) |
| `tools.xrefs`            | 任意の VA への参照を全画像から検索し、どのエフェクトのコードかを推定。`--rel` で rel32 の `call`/`jmp` の呼び手も列挙(`rel_branch_targets` / `rel_callers` はライブラリとしても使える) |
| `tools.find_insn`        | `.text` を線形スイープして命令文字列を正規表現で検索。**構造体オフセット(`+ 0x5c0]` など)やモード語の即値を誰が触るか**という、絶対アドレスを持たない参照を探す口。`--owner` でヒットを含む関数の入口も出す(`function_start` は ret+パディングの規則と効果表の関数ポインタで入口を推定) |
| `tools.pe_image`         | (ライブラリ)PE を VA でアドレッシングする共通基盤。`import_name(va)` で IAT のスロットを `"USER32.dll!SetWindowTextA"` に解決(`tools.disasm` の注釈もこれを使う) |
| `tools.cints`            | (ライブラリ)C / x86 の整数意味論。`c_div`(0方向切り捨て)、`sar`(floor)、MSVC のマジックナンバー除算の逐語再現                                           |
| `tools.transform3d`      | (ライブラリ)exedit の3D変換の参照実装。Q16 角・`Rx·Ry·Rz`・グループ行列の合成・頂点変換 `0x1007d430` の2D 経路の透視([`vertex_transform.md`](inspect/common/vertex_transform.md)) |

`tools.pe_image` / `tools.cints` / `tools.transform3d` はライブラリなので `main.py` からは実行できない。

### `tools.emulate` の x87 精度

Unicorn は x87 の制御語を 0(精度 24bit・例外非マスク)で始めるが、exedit は
MSVC CRT の既定 `0x27F`(53bit)の下で走る。`tools.emulate` は `Sandbox` の生成時と
`call` のたび、`call_cdecl` の起動時に `FPCW = 0x27F` を入れる。これが無いと
x87 を使う関数の実走結果が float 精度に丸まる(`グループ制御` の行列で 7e-6 のずれ、
[`verify_matrix.py`](inspect/group/verify_matrix.py) §5)。Win32 API を呼ぶ関数は
`Sandbox.stub_import(IAT, handler, nargs)` で IAT を stdcall のスタブに差し替えて走らせる
(`stub(..., pop=n)` で呼ばれた側が引数を降ろす規約も指定できる)。

### なぜ `tools.cints` が要るか

Python の `//` は floor、C の `/` と x86 の `idiv` は0方向への切り捨てで、
負の被除数で結果が食い違う。exedit は固定小数のスケーリングに `sar`(= floor)を、
平均に `idiv`(= truncate)を、隣り合った行で使い分けている。色差 Cb/Cr は符号付き
なので、ここを取り違えたリファレンス実装は**グレースケールでは一致するのに色が
付いた瞬間ずれる**。

`msvc_div` のマジックナンバーにも同じ罠がある ―― `imul` は符号付きなので、
`2^31` を超える magic は**負の定数**である。`極座標変換` の `0xae147ae1` は
`/100` ではなく `/(-100)` で、符号なしとして読むと `渦巻` の下駄の向きを
取り違える([`param_scaling.md` §2](inspect/common/param_scaling.md))。
