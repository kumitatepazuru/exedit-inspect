"""`obj.getaudio(buf, file, type[, size])` の戻り値の形と、`"audiobuffer"` の
正体を実走で確かめる。

主張:

  1. **引数。** 第2引数 `file` が文字列でなければ戻り値 0 個。第4引数 `size` は
     省略で 4096、1 未満なら戻り値 0 個。第3引数 `type` は `luaL_checklstring`
     (文字列必須)。
  2. **`file == "audiobuffer"`(大小を区別)**: AviUtl の EXFUNC
     `get_file_info(editp, &fi)` で**編集中のプロジェクトに音声があるか**
     (`fi.flag & FILE_INFO_FLAG_AUDIO`)を見て、無ければ戻り値 0 個。あれば
     `get_audio_filtered(editp, fpip+0xA8 = 現在の絶対フレーム, buf)` ――
     **AviUtl のフィルタ処理後の音声のうち、いま描いているフレーム1枚分**。
     レートは `fi.audio_rate`。
  3. **それ以外の `file` はファイル名**: `0x10005250(file, 0x10000020, &info)`
     (`動画ファイル合成` などと共有の動画/音声ファイルを開く口、ハンドルを
     キャッシュする)で開き、EXFUNC `avi_file_read_audio_sample(h, start, n, buf)`
     で読む。区間は **オブジェクト先頭からの相対フレーム `f = fpip->frame`** で
     `start = trunc(f·R·scale/rate)`、`n = trunc((f+1)·R·scale/rate) - start`
     (`R` = ファイルのサンプルレート、`rate/scale` = プロジェクトの fps)。
     読めなかった分はゼロ埋め。
  4. **ステレオはモノラルに畳む**: `s = (L + R) / 2`(0方向切り捨て)。
  5. **`type`**: `"spectrum"` は `size` を 1024 で頭打ちにして
     `0x1008ddc0(buf, n, size)`(`音声波形表示` と共有)→ 要素数 `size`。
     `"fourier"` は `0x1008db60(buf, n)` → 要素数は**常に 1024**(`size` は無視)。
     それ以外(`"pcm"` を含む何でも)は生の PCM で要素数 `min(n, size)`。
  6. **戻り値の形**: 第1引数 `buf` が nil なら `(要素数, サンプルレート, 新しい
     テーブル)` の3つ、テーブルなら `buf[1..要素数]` に書いて `(要素数,
     サンプルレート)` の2つ。値はすべて整数(PCM は -32768〜32767、
     spectrum/fourier は 0〜32767)。`buf` の要素数より後ろは消さない。
  7. **`fourier` の中身**(`0x1008db60` を実走して参照 FFT と照合): 入力を 2048 点に
     **巡回して**詰め(足りなければ頭から繰り返す)、`x/32768` に窓を掛けずに
     2048 点 FFT、ビン 0〜1023 の `trunc(48·|X_k|)` を 0〜32767 に飽和。
     2048 を超える入力は 2048 ずつ処理して**最後のブロックの結果だけ**が残る。
     ビン k の周波数は `k·R/2048`。
  8. **`spectrum` の周波数軸は対数**(`0x1008ddc0` を正弦波で実走し、周波数が
     4倍になるごとにピーク位置がほぼ一定量ずつ進むことを見る)。
  9. **`spectrum` の値の式**(各段を実走して参照実装と照合):
     a. `0x1008dad0(512)`: パワー P[k] = |X_k|² の k = 1..510 を
        `max(P[k], min(P[k-1], P[k+1]))`(元の値で比較)。
     b. `0x1008d830(512)`: 帯域 j = FFT ビン区間 [e(j/512), e((j+1)/512)]、
        `e(x) = 2·384^x + 256·x^9`(2 → 1024)で P を階段関数として積分
        (幅 < 1 なら 幅 × 左端の線形補間)。
     c. `0x1008d9f0(dst, src, n, r, b)`: 重み `(r+1)·256 − |d|·(b+256)` の
        加重平均(端は在る分だけで正規化、切り捨て)。
     d. 全体: `L = clamp(trunc(48·√S) − 64, 0, 32767)`、ブロックごとに最大値、
        `[1,2,1]/4` で平滑化、`size > 512` は線形補間 / 以下は四捨五入位置へ最大値、
        `size` に応じた仕上げ平滑化。全要素が参照式と一致。
     e. 性質: 無音で 0、2048 超は最大値で合成、振幅に線形、`size > 512` は
        出力バッファの [512](前回の残り)を読む。

Run via main.py:
    uv run main.py inspect/extra/verify_lua_getaudio.py
"""

import cmath
import math
import random
import struct

from tools.emulate import Sandbox
from tools.lua_api import LuaSandbox, lua_api_globals
from tools.pe_image import PEImage

GETAUDIO = 0x100617A0
OPEN_FILE = 0x10005250
SPECTRUM = 0x1008DDC0
FOURIER = 0x1008DB60
FILL_DIPS = 0x1008DAD0
BANDS = 0x1008D830
SMOOTH = 0x1008D9F0
POW_RE = 0x10249E30   # FFT 実部 → spectrum ではパワー P[k] の置き場
POW_IM = 0x10245E30   # FFT 虚部 → spectrum では帯域エネルギー(double ×512)の置き場
SPEC_OUT = 0x10244E30
SAMPLEBUF = 0x101A5328
AVIUTL_EXFUNC = 0x10159174

U = 0xFFFFFFFF


def s16(v):
    return struct.unpack("<h", struct.pack("<H", v & 0xFFFF))[0]


def fft(x):
    """参照用の radix-2 FFT(numpy.fft.fft と同じ符号・正規化なし)。"""
    n = len(x)
    if n == 1:
        return [complex(x[0])]
    even, odd = fft(x[0::2]), fft(x[1::2])
    tw = [cmath.exp(-2j * math.pi * k / n) * odd[k] for k in range(n // 2)]
    return [even[k] + tw[k] for k in range(n // 2)] + [even[k] - tw[k] for k in range(n // 2)]


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    checks = []

    def check(name, ok, detail=""):
        checks.append(bool(ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f"   {detail}" if detail else ""))

    img = PEImage(dll_path)
    api = lua_api_globals(img)

    def case(args, ch=1, rate=44100, has_audio=True, samples=None, read_short=None, frame=10, absframe=777):
        lua = LuaSandbox(img, args, api=api)
        sb = lua.sb
        buf = lua.free + 0x10000
        sb.u32(SAMPLEBUF, buf)
        lua.fpip_set(0x1C, frame)
        lua.fpip_set(0xA8, absframe)
        lua.fpip_set(0xFC, 30000)
        lua.fpip_set(0x100, 1001)
        lua.fpip_set(0x3C, 0xED17)
        seen = {}
        samples = samples if samples is not None else [(i * 37 % 200) - 100 for i in range(4096 * ch)]

        def fill(dst, n):
            vals = samples[:n * ch]
            sb.write(dst, struct.pack(f"<{len(vals)}h", *vals))

        aviutl = lua.free + 0x30000
        sb.u32(AVIUTL_EXFUNC, aviutl)

        def file_info(sb, a):
            seen["file_info"] = tuple(a[:1])
            fi = a[1]
            sb.fill(fi, 0x30, 0)
            sb.u32(fi, 2 if has_audio else 1)
            sb.u32(fi + 0x18, rate)
            sb.u32(fi + 0x1C, ch)
            return 1

        def audio_filtered(sb, a):
            seen["filtered"] = tuple(a[:3])
            n = len(samples) // ch
            fill(a[2], n)
            return n
        sb.u32(aviutl + 0x5C, sb.new_stub(file_info, nargs=2))
        sb.u32(aviutl + 0x6C, sb.new_stub(audio_filtered, nargs=3))

        info = lua.free + 0x31000
        sb.fill(info, 0x30, 0)
        sb.u32(info + 0x18, rate)
        sb.u32(info + 0x1C, ch)

        def open_file(sb, a):
            seen["open"] = (sb.cstr(a[0]), a[1])
            sb.u32(a[2], info)
            return 0xF11E

        def read_sample(sb, a):
            seen["read"] = tuple(a[:3])
            n = a[2] if read_short is None else read_short
            sb.fill(a[3], a[2] * ch * 2, 0x55)
            fill(a[3], n)
            return n
        lua.stub(OPEN_FILE, open_file, nargs=3)
        exe = lua.free + 0x32000
        sb.u32(lua.fp + 0x60, exe)
        sb.u32(exe + 0x100, sb.new_stub(read_sample, nargs=4))
        lua.stub(SPECTRUM, lambda sb, a: (seen.__setitem__("spectrum", tuple(a[1:3])), buf)[1], nargs=3)
        lua.stub(FOURIER, lambda sb, a: (seen.__setitem__("fourier", (a[1],)), buf)[1], nargs=2)
        eax = lua.call(GETAUDIO)
        return eax, lua.pushed(), seen, [s16(v) for v in struct.unpack(f"<{4096}H", sb.read(buf, 8192))]

    def decode(pushed):
        """戻り値と、テーブルに入った値の並びに分ける。"""
        vals, table, rets = [], [], []
        i = 0
        while i < len(pushed):
            p = pushed[i]
            if p[0] == "settable":
                table.append(vals[-1][1])
                vals = vals[:-2]
            elif p[0] == "table":
                rets.append("table")
            else:
                vals.append(p)
            i += 1
        rets = [v[1] for v in vals] + rets
        return rets, table

    print("--- 1. 引数 ---")
    eax, pushed, _, _ = case([None, "audiobuffer", "pcm", 0])
    check("size = 0 → 戻り値 0 個", eax == 0 and not pushed)
    eax, pushed, _, _ = case([None, None, "pcm"])
    check("file が文字列でない → 戻り値 0 個", eax == 0 and not pushed)
    eax, pushed, _, _ = case([None, "audiobuffer", "pcm"], samples=list(range(5000)))
    rets, table = decode(pushed)
    check("size 省略 → 4096(5000 サンプルが 4096 個に切られる)", eax == 3 and rets[0] == 4096 and len(table) == 4096)

    print("\n--- 2. audiobuffer ---")
    smp = [(i * 37 % 200) - 100 for i in range(735)]
    eax, pushed, seen, _ = case([None, "audiobuffer", "pcm", 1000], samples=smp)
    rets, table = decode(pushed)
    check("get_file_info(editp) → get_audio_filtered(editp, fpip+0xA8 = 絶対フレーム 777, 共有バッファ 0x101a5328)",
          seen.get("file_info") == (0xED17,) and seen.get("filtered", (0,))[:2] == (0xED17, 777))
    check("戻り値 (735, 44100, table)、table = PCM そのまま", eax == 3 and rets == [735, 44100, "table"] and table == smp,
          f"{rets}")
    eax, pushed, seen, _ = case([None, "audiobuffer", "pcm", 1000], has_audio=False)
    check("プロジェクトに音声が無い(flag & 2 なし)→ 戻り値 0 個、読みもしない", eax == 0 and not pushed and "filtered" not in seen)
    eax, pushed, seen, _ = case([None, "AudioBuffer", "pcm", 1000])
    check("\"AudioBuffer\"(大小違い)はファイル名として開きに行く", seen.get("open", ("",))[0] == "AudioBuffer")

    print("\n--- 3. ファイル指定 ---")
    eax, pushed, seen, _ = case([None, "a.wav", "pcm", 4096], rate=48000, frame=10, absframe=777)
    start = math.trunc(10 * 48000 * 1001 / 30000)
    end = math.trunc(11 * 48000 * 1001 / 30000)
    rets, table = decode(pushed)
    print(f"    open {seen.get('open')}  read {seen.get('read')}  期待 start={start} n={end - start}")
    check("0x10005250(\"a.wav\", 0x10000020, &info) で開く", seen.get("open") == ("a.wav", 0x10000020))
    check("avi_file_read_audio_sample(h, trunc(f·R·scale/rate), 1フレーム分) ―― f は相対フレーム fpip+0x1C(10)、絶対 777 ではない",
          seen.get("read") == (0xF11E, start, end - start))
    check("戻り値 (n, ファイルのレート 48000, table)", rets == [end - start, 48000, "table"])
    eax, pushed, seen, buf = case([None, "a.wav", "pcm", 4096], rate=48000, read_short=1000)
    rets, table = decode(pushed)
    check("読めたのが 1000 サンプルだけなら残りはゼロ埋め", table[:1000] == [(i * 37 % 200) - 100 for i in range(1000)]
          and all(v == 0 for v in table[1000:]) and len(table) == end - start)

    print("\n--- 4. ステレオ → モノラル ---")
    st = [-3, 0, 5, 2, -32768, -32768, 32767, 32767, -1, 0, 7, -8]
    eax, pushed, _, _ = case([None, "audiobuffer", "pcm", 100], ch=2, samples=st)
    rets, table = decode(pushed)
    exp = [int((st[2 * i] + st[2 * i + 1]) / 2) for i in range(len(st) // 2)]
    check(f"(L + R) / 2 を 0 方向に切り捨て: {table}", table == exp, f"期待 {exp}")

    print("\n--- 5. type ---")
    for typ, size, exp_n, exp_seen in (("spectrum", 100, 100, ("spectrum", (735, 100))),
                                       ("spectrum", 5000, 1024, ("spectrum", (735, 1024))),
                                       ("fourier", 10, 1024, ("fourier", (735,))),
                                       ("pcm", 100, 100, None), ("raw", 100, 100, None)):
        eax, pushed, seen, _ = case([None, "audiobuffer", typ, size], samples=smp)
        rets, table = decode(pushed)
        ok = rets[0] == exp_n and len(table) == exp_n
        if exp_seen:
            ok &= seen.get(exp_seen[0]) == exp_seen[1]
        check(f"type={typ!r} size={size}: 要素数 {exp_n}" + (f"、{exp_seen[0]}{exp_seen[1]}" if exp_seen else "(生の PCM)"), ok,
              f"{rets[:2]}")

    print("\n--- 6. buf にテーブルを渡したとき ---")
    eax, pushed, _, _ = case([{}, "audiobuffer", "pcm", 4], samples=smp)
    sets = [p for p in pushed if p[0] == "settable"]
    tail = [p for p in pushed if p[0] in ("int", "table")][-2:]
    check("buf[1..n] に lua_settable(L, 1) で書き、戻り値は (n, rate) の2つ(テーブルは作らない)",
          eax == 2 and len(sets) == 4 and all(p[1] == 1 for p in sets) and tail == [("int", 4), ("int", 44100)]
          and not any(p[0] == "table" for p in pushed))
    check("  キーは 1 始まり", [p[1] for p in pushed if p[0] == "int"][0:8:2] == [1, 2, 3, 4])

    print("\n--- 7. fourier 0x1008db60 の中身(実走 vs 参照 FFT) ---")
    sb = Sandbox(img)
    R = 48000
    for n, label in ((2048, "ちょうど 2048"), (1000, "1000(巡回して詰める)"), (3000, "3000(最後のブロックだけ残る)")):
        k0 = 37
        src = [int(round(8000 * math.sin(2 * math.pi * k0 * i / 2048) + 3000 * math.cos(2 * math.pi * 300 * i / 2048 + 0.3)))
               for i in range(n)]
        buf = sb.scratch_base + 0x1000
        sb.write(buf, struct.pack(f"<{n}h", *src))
        out_va = sb.call(FOURIER, [buf, n])
        out = [s16(v) for v in struct.unpack("<1024H", sb.read(out_va, 2048))]
        last = ((n - 1) // 2048) * 2048
        x = [src[(i + last) % n] / 32768.0 for i in range(2048)]
        mag = [abs(c) for c in fft(x)[:1024]]
        ref = [min(max(int(m * 48), 0), 32767) for m in mag]
        diff = max(abs(a - b) for a, b in zip(out, ref))
        peak = out.index(max(out))
        print(f"    n={n}: 戻り値 0x{out_va:08x}  ピーク ビン {peak}(= {peak * R / 2048:.0f} Hz @48kHz)"
              f"  最大値 {max(out)}  参照 FFT との差の最大 {diff}")
        check(f"{label}: 1024 個すべて trunc(48·|FFT(x/32768)|) と ±1 以内", out_va == 0x10244E30 and diff <= 1)

    print("\n--- 8. spectrum 0x1008ddc0 の周波数軸(実走) ---")
    for size in (64, 1024):
        peaks = []
        for k0 in (4, 16, 64, 256):
            sb = Sandbox(img)
            src = [int(8000 * math.sin(2 * math.pi * k0 * i / 2048)) for i in range(2048)]
            buf = sb.scratch_base + 0x1000
            sb.write(buf, struct.pack("<2048h", *src))
            r = sb.call(SPECTRUM, [buf, 2048, size])
            out = list(struct.unpack(f"<{size}h", sb.read(r, size * 2)))
            peaks.append(out.index(max(out)))
        steps = [b - a for a, b in zip(peaks, peaks[1:])]
        print(f"    size={size}: FFT ビン 4/16/64/256 の正弦波 → ピーク位置 {peaks}(差 {steps})")
        check(f"size={size}: 周波数が4倍になるごとにピークがほぼ同じ量だけ進む = **対数周波数軸**",
              all(s > 0 for s in steps) and max(steps) <= 1.25 * min(steps))

    rng = random.Random(1234)

    print("\n--- 9a. 谷埋め 0x1008dad0(512)(実走 vs 参照) ---")
    for trial in range(3):
        sb = Sandbox(img)
        p = [rng.choice((0.0, rng.random() * 100)) for _ in range(1025)]
        sb.write(POW_RE, struct.pack("<1025d", *p))
        sb.call(FILL_DIPS, [512])
        got = list(struct.unpack("<1025d", sb.read(POW_RE, 1025 * 8)))
        check(f"試行 {trial}: P[i] = max(P[i], min(P[i-1], P[i+1]))(i = 1..510、元の値で比較)、他は不変",
              got == fill_dips_ref(p))

    print("\n--- 9b. 帯域積分 0x1008d830(512)(実走 vs 参照) ---")
    for trial in range(3):
        sb = Sandbox(img)
        p = [rng.random() * 50 for _ in range(1025)]
        sb.write(POW_RE, struct.pack("<1025d", *p))
        sb.call(BANDS, [512])
        got = list(struct.unpack("<512d", sb.read(POW_IM, 512 * 8)))
        ref = bands_ref(p)
        err = max(abs(a - b) / max(abs(b), 1e-300) for a, b in zip(got, ref))
        check(f"試行 {trial}: 512 帯域すべてが ∫_{{e(j/512)}}^{{e((j+1)/512)}} P と相対誤差 1e-9 以内",
              err < 1e-9, f"最大相対誤差 {err:.2e}")
    edges = [band_edge(j / 512) for j in (0, 128, 256, 384, 512)]
    print("    帯域の境界 e(x) = 2·384^x + 256·x^9(FFT ビン): " +
          ", ".join(f"x={j / 512:.2f}→{e:.1f}" for j, e in zip((0, 128, 256, 384, 512), edges)))
    check("境界は e(0) = 2 から e(1) = 1024(ナイキスト)まで", abs(edges[0] - 2) < 1e-12 and abs(edges[-1] - 1024) < 1e-6)

    print("\n--- 9c. 平滑化 0x1008d9f0(dst, src, n, r, b)(実走 vs 参照) ---")
    for n, r, b in ((512, 1, 0), (64, 1, 256 - 128), (300, 2, 0), (1024, 8, 0), (10, 3, 0)):
        sb = Sandbox(img)
        src = [rng.randrange(0, 32768) for _ in range(n)]
        sa, da = sb.scratch_base + 0x1000, sb.scratch_base + 0x2000
        sb.write(sa, struct.pack(f"<{n}h", *src))
        sb.call(SMOOTH, [da, sa, n, r, b])
        got = list(struct.unpack(f"<{n}h", sb.read(da, n * 2)))
        check(f"n={n} r={r} b={b}: 重み (r+1)·256 − |d|·(b+256) の加重平均(端は在る分だけで正規化、切り捨て)",
              got == smooth_ref(src, r, b))

    print("\n--- 9d. spectrum 0x1008ddc0 全体(実走 vs 参照式) ---")
    for n, size, stale in ((2048, 1024, 0), (1600, 512, 0), (1600, 100, 0), (5000, 64, 0), (1000, 10, 0),
                           (1600, 1, 0), (2048, 700, 0), (1600, 300, 0), (2048, 1024, 20000)):
        sb = Sandbox(img)
        src = [int(round(6000 * math.sin(2 * math.pi * 37.3 * i / 2048) + 2500 * math.sin(2 * math.pi * 211.7 * i / 2048)
                         + rng.uniform(-1500, 1500))) for i in range(n)]
        buf = sb.scratch_base + 0x1000
        sb.write(buf, struct.pack(f"<{n}h", *src))
        sb.write(SPEC_OUT + 512 * 2, struct.pack("<h", stale))
        r = sb.call(SPECTRUM, [buf, n, size])
        got = list(struct.unpack(f"<{size}h", sb.read(r, size * 2)))
        ref = spectrum_ref(src, size, stale)
        diff = max(abs(a - b) for a, b in zip(got, ref))
        check(f"n={n} size={size}" + (f" [512]={stale}" if stale else "") + ": 全要素が参照式と ±1 以内",
              r == SPEC_OUT and diff <= 1, f"差の最大 {diff}  最大値 {max(got)}")
    print("    (±1 は FFT の丸め差。式の取り違えなら数十〜数千ずれる)")

    print("\n--- 9e. 性質 ---")
    sb = Sandbox(img)
    buf = sb.scratch_base + 0x1000
    sb.write(buf, struct.pack("<2048h", *([0] * 2048)))
    r = sb.call(SPECTRUM, [buf, 2048, 64])
    check("無音なら全部 0(−64 の床で 0 に飽和)", list(struct.unpack("<64h", sb.read(r, 128))) == [0] * 64)
    two = []
    for n in (2048, 4096):
        sb = Sandbox(img)
        src = [int(8000 * math.sin(2 * math.pi * 64 * i / 2048)) if i < 2048 else 0 for i in range(n)]
        buf = sb.scratch_base + 0x1000
        sb.write(buf, struct.pack(f"<{n}h", *src))
        r = sb.call(SPECTRUM, [buf, n, 128])
        two.append(list(struct.unpack("<128h", sb.read(r, 256))))
    check("2048 を超える入力はブロックごとの**最大値**(後半が無音でも前半の結果が残る。fourier と違う)",
          two[0] == two[1] and max(two[0]) > 0)
    sb = Sandbox(img)
    a = [int(4000 * math.sin(2 * math.pi * 64 * i / 2048)) for i in range(2048)]
    b2 = [2 * v for v in a]
    outs = []
    for s in (a, b2):
        buf = sb.scratch_base + 0x1000
        sb.write(buf, struct.pack("<2048h", *s))
        r = sb.call(SPECTRUM, [buf, 2048, 512])
        outs.append(list(struct.unpack("<512h", sb.read(r, 1024))))
    pk = outs[0].index(max(outs[0]))
    print(f"    振幅 4000 → ピーク {outs[0][pk]}、振幅 8000 → {outs[1][pk]}")
    # 平滑化の隣に −64 の床で 0 に潰れた帯域が混ざるので厳密に2倍にはならない。
    # dB なら 2倍の振幅は +6 dB 分の定数加算で、比は 1.1 程度になる。
    check("値は振幅に**線形**(dB ではない): 振幅2倍で (v+64) がほぼ2倍",
          abs((outs[1][pk] + 64) / (outs[0][pk] + 64) - 2) < 0.05)
    src = [int(6000 * math.sin(2 * math.pi * 700.3 * i / 2048)) for i in range(2048)]
    tails = []
    for stale in (0, 20000):
        sb = Sandbox(img)
        buf = sb.scratch_base + 0x1000
        sb.write(buf, struct.pack("<2048h", *src))
        sb.write(SPEC_OUT + 512 * 2, struct.pack("<h", stale))
        r = sb.call(SPECTRUM, [buf, 2048, 1024])
        tails.append(list(struct.unpack("<1024h", sb.read(r, 2048)))[-10:])
    print(f"    size=1024 の末尾10個: [512] = 0 → {tails[0]}, [512] = 20000 → {tails[1]}")
    check("size > 512 の補間は出力バッファ [512](前回の呼び出しの残り)を読む → 末尾に混ざる",
          tails[0] != tails[1])

    print(f"\n{sum(checks)}/{len(checks)} checks passed")


def fill_dips_ref(p, n=512):
    q = list(p)
    for i in range(1, n - 1):
        q[i] = max(p[i], min(p[i - 1], p[i + 1]))
    return q


def band_edge(x):
    return 2 * 384 ** x + 256 * x ** 9


def bands_ref(p, n=512):
    """0x1008d830: 帯域 j = [e(j/n), e((j+1)/n)] で P(⌊t⌋) を積分。幅 < 1 の帯域は
    左端での線形補間 × 幅。"""
    q = 384 ** (1 / n)
    a = s = 2.0
    out = []
    for i in range(n):
        a = q * a
        e = ((i + 1) / n) ** 9 * 256 + a
        width = e - s
        if width < 1:
            k = int(s)
            w = (k + 1) - s
            v = (w * p[k] + (1 - w) * p[k + 1]) * width
        else:
            v, cur = 0.0, s
            k0 = int(s)
            if k0 != s:
                v += (k0 + 1 - s) * p[k0]
                cur = float(k0 + 1)
            lo, hi = int(cur), int(e)
            for k in range(lo, hi):
                v += p[k]
            if hi > lo:
                cur = float(hi)
            if e > cur:
                v += (e - cur) * p[int(cur)]
        out.append(v)
        s = e
    return out


def smooth_ref(src, r, b):
    n = len(src)
    out = []
    for i in range(n):
        acc = wsum = 0
        for j in range(max(i - r, 0), min(i + r, n - 1) + 1):
            w = (r + 1) * 256 - abs(j - i) * (b + 256)
            acc += src[j] * w
            wsum += w
        out.append(int(acc / wsum))
    return out


def spectrum_ref(src, size, stale=0):
    n = len(src)
    lvl = [0] * 512
    for blk in range(0, n, 2048):
        X = fft([src[(i + blk) % n] / 32768.0 for i in range(2048)])
        p = [abs(c) ** 2 for c in X[:1024]] + [X[1024].real]  # [1024] は FFT 実部の残り
        for j, v in enumerate(bands_ref(fill_dips_ref(p))):
            c = -64 - int(math.sqrt(v) * -48.0)
            lvl[j] = max(lvl[j], min(max(c, 0), 32767))
    s1 = smooth_ref(lvl, 1, 0) + [stale]
    if size > 512:
        mid = []
        for i in range(size):
            t = i * 512.0 / size
            k = int(t)
            w = (k + 1) - t
            mid.append(int(s1[k + 1] * (1 - w) + s1[k] * w))
    else:
        mid = [0] * size
        for j in range(512):
            k = (256 + j * size) >> 9
            if k < size:
                mid[k] = max(mid[k], s1[j])
    m = size * 2
    if m >= 256:
        return smooth_ref(mid, m >> 8, 0)
    if m >= 32:
        return smooth_ref(mid, 1, 256 - m)
    return mid


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
