"""Unicorn-based x86 emulation of small, self-contained (no-call) leaf
functions in exedit.auf.

Most of this project reads code statically (tools/disasm.py, tools/decompile.py)
because that is enough to recover the *shape* of a function. But a handful of
functions - the blend-mode implementations behind `0x1009fbb0`/`0x1009fc30`
([blend_modes.md](../inspect/common/blend_modes.md)) - mix pointer and integer
values in the same register in a way that trips up angr's decompiler (a
register holding a struct pointer gets reassigned to hold `*ptr` mid-function,
and the decompiler renders the later `ptr[1]`/`ptr[2]` uses against the
now-scalar variable instead of the original pointer). Hand-disassembly is
unambiguous but slow and error-prone for anything beyond a few dozen
instructions. Running the actual bytes through a CPU emulator sidesteps both
problems: whatever the compiler actually generated is what executes.

This only works for functions that do not `call` anything (no CRT helpers, no
other exedit routines) - true of every blend-mode function, which are pure
integer arithmetic over their five arguments, and of the two SSE2 workers
behind `インターレース解除`. `call_cdecl` maps the whole PE image read+exec at
its preferred base (so absolute memory operands into .rdata resolve
correctly), a scratch stack, and a scratch data page, then runs one `cdecl`
call and returns whatever ended up in the data page plus the final EAX.

`Sandbox` is the same machine with the scratch page opened up: instead of one
four-word pixel it hands out a megabyte of RAM the caller lays out itself.
That is what a *worker* needs - a `FILTER_PROC_INFO` to point at, an image
buffer to chew on, and the effect's parameter globals poked into .data - and
it turns "run the real bytes over a real buffer and diff against a Python
reimplementation" into a two-line test (inspect/deinterlacing/verify_*.py).

As a library:

    from tools.emulate import call_cdecl
    from tools.pe_image import PEImage

    img = PEImage(dll_path)
    pixel = call_cdecl(img, 0x10008410, [0x2000, 0x2000, 0x2000, 0x1000],
                        pixel_in=(0x2000, 0x2000, 0x2000, 0x1000))
    # pixel == (y, cb, cr, a) written back through the first argument

    from tools.emulate import Sandbox

    sb = Sandbox(img)                       # PE + stack + 1 MB of scratch
    sb.u32(fpip + 0xAC, buffer_va)          # build the struct the worker reads
    sb.put_words(buffer_va, pixels)
    sb.call(0x1005b0d0, [tid, thread_num, 0, fpip])
    out = sb.words(buffer_va, len(pixels))

A function that *does* `call` - a func_proc that only dispatches to shared
exedit routines - can still run if every callee is replaced by a Python
stub (`Sandbox.stub(va, handler)` for rel32 targets, `Sandbox.new_stub()` for
function pointers fetched from a struct). The stubs log `(target, args)` in
`sb.calls`, so the test asserts on *what was handed to whom* instead of on
pixels (inspect/offscreen_rendering/verify_*.py):

    sb.stub(0x10081f90)                     # table[0x48] clear: just record it
    sb.stub(0x10048320, lambda sb, a: snapshot(sb, a[0]))
    eax = sb.call(0x10048670, [fpip])
    sb.calls_to(0x10081f90)                 # [(dst, x, y, w, h, ...), ...]

Win32 calls go through the IAT (`call dword ptr [0x1009a284]`), whose file
bytes are unbound hint/name RVAs. `Sandbox.stub_import(iat_va, handler, nargs)`
points the slot at a stub that pops its arguments like the real `stdcall` API
(inspect/group/verify_ui_range.py runs a settings-window helper that way):

    sb.stub_import(0x1009a284, lambda sb, a: texts.append(sb.cstr(a[1])), 2)   # SetWindowTextA

Every entry point sets the x87 control word to MSVC's 0x27F first (see
MSVC_FPCW): Unicorn's default of 0 would run x87 code at single precision.

`ObjectCanvas` puts the exedit-shaped world on top of that - a
`FILTER_PROC_INFO` with the private `+0xAC`/`+0xB0`/`+0xB4`/`+0xB8`/`+0xEC`
fields filled in, two 8-byte-per-pixel buffers, and `run(worker, thread_num)`
to drive every thread over it:

    from tools.emulate import ObjectCanvas

    cv = ObjectCanvas(img, w=16, h=8)
    cv.fill_random(seed=1)
    cv.run(0x1005b0d0, thread_num=4)
    cv.pixel(x, y)                          # (y, cb, cr, a) after the run

As a script (dumps the raw bytes written back for one call, mostly for
sanity-checking the harness itself):

    uv run main.py tools.emulate --addr 0x10008410 --pixel 2048,0,0,4096 --args 2048,0,0,4096
"""

import argparse
import random
import struct

import unicorn
from unicorn import x86_const as UC

from tools.pe_image import PEImage

STACK_BASE = 0x00300000
STACK_SIZE = 0x00010000
DATA_BASE = 0x00400000
DATA_SIZE = 0x00001000
RETURN_SENTINEL = 0x00200000  # unmapped; emulation stops when EIP lands here
STUB_BASE = 0x00280000        # Sandbox.new_stub() hands out addresses here (below the stack, clear of scratch)
STUB_SIZE = 0x00001000
FLD_TRAMPOLINE = STUB_BASE + 0xF00   # `fld qword ptr [FLD_SLOT]; ret` - see Sandbox.stub (float results)
FLD_SLOT = STUB_BASE + 0xF10

# x87 control word the code under test expects. Unicorn starts the FPU with
# FPCW = 0x0000: precision control 00 (24-bit single!) and every exception
# unmasked. exedit runs inside aviutl.exe, whose MSVC CRT leaves the 32-bit
# default `_PC_53 | _RC_NEAR | all masked` = 0x027F. Emulating x87 code with
# the Unicorn default silently rounds every intermediate to float precision -
# inspect/group/verify_matrix.py caught it as 6e-6 errors in a 3x3 matrix and
# +-1 in truncated translations. Integer/SSE2 emulation is unaffected.
MSVC_FPCW = 0x027F

_PAGE = 0x1000


def _page_align_down(addr: int) -> int:
    return addr & ~(_PAGE - 1)


def _page_align_up(size: int) -> int:
    return (size + _PAGE - 1) & ~(_PAGE - 1)


def call_cdecl(img: PEImage, func_va: int, int_args: list[int],
                pixel_in: tuple[int, int, int, int] | None = None,
                pixel_arg_index: int = 0) -> dict:
    """Emulate one __cdecl call to `func_va` inside the mapped exedit.auf image.

    `int_args` are the function's arguments left-to-right, e.g. for a blend
    function `[y, cb, cr, a]` - the leading pixel pointer is supplied
    automatically as `pixel_arg_index` and backed by a scratch page seeded
    with `pixel_in` (four signed 16-bit words: y, cb, cr, a).

    Returns {"pixel": (y, cb, cr, a), "eax": int} - `pixel` is whatever ended
    up at the scratch page (the callee's read-modify-write output), `eax` is
    the raw return value (several of these functions return a blend weight
    there rather than the pointer, per their decompilation).
    """
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)

    base = _page_align_down(img.image_base)
    end = _page_align_up(img.image_base - base + len(img.data))
    uc.mem_map(base, end, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC | unicorn.UC_PROT_WRITE)
    uc.mem_write(img.image_base, bytes(img.data))

    uc.mem_map(STACK_BASE, STACK_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
    uc.mem_map(DATA_BASE, DATA_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)

    if pixel_in is not None:
        uc.mem_write(DATA_BASE, struct.pack("<4h", *pixel_in))

    args = list(int_args)
    args.insert(pixel_arg_index, DATA_BASE)

    esp = STACK_BASE + STACK_SIZE // 2
    esp -= 4
    uc.mem_write(esp, struct.pack("<I", RETURN_SENTINEL))
    for i, a in enumerate(args):
        slot = esp + 4 + 4 * i
        uc.mem_write(slot, struct.pack("<i", a))

    for reg in (UC.UC_X86_REG_EAX, UC.UC_X86_REG_EBX, UC.UC_X86_REG_ECX, UC.UC_X86_REG_EDX,
                UC.UC_X86_REG_ESI, UC.UC_X86_REG_EDI, UC.UC_X86_REG_EBP):
        uc.reg_write(reg, 0)
    uc.reg_write(UC.UC_X86_REG_ESP, esp)
    uc.reg_write(UC.UC_X86_REG_FPCW, MSVC_FPCW)

    uc.emu_start(func_va, RETURN_SENTINEL, timeout=0, count=200000)

    y, cb, cr, a = struct.unpack("<4h", uc.mem_read(DATA_BASE, 8))
    return {"pixel": (y, cb, cr, a), "eax": uc.reg_read(UC.UC_X86_REG_EAX)}


class Sandbox:
    """The PE image, a stack, and a block of scratch RAM the caller lays out.

    `call_cdecl` above is enough for a leaf that takes scalars and one pixel.
    A *worker* takes `(thread_id, thread_num, param1, param2)` and reaches
    everything else through pointers - `FILTER_PROC_INFO` fields at
    exedit-private offsets, the object image buffer, and the parameter
    globals `func_proc` left in .data. Handing those out means owning the
    memory map, so this class exposes it: `write`/`u32`/`put_words` to build
    the world, `call` to run one function, `read`/`words` to see what changed.

    Writes into the mapped image are allowed and persist for the lifetime of
    the Sandbox - that is how a worker's parameter global gets set without
    running `func_proc` first. Nothing is written back to the file on disk.

    Same restriction as `call_cdecl` by default: the callee must not `call`
    anything, since no imports are resolved and no thunks are mapped. The way
    around it is `stub()`: every callee the function reaches is replaced by a
    Python callback that sees the arguments, records them, and returns a
    value. That turns "what does this dispatcher hand to whom, in what order,
    with which fields of fpip set at that moment" into something a script can
    assert on - the shape of question a func_proc that only calls shared
    exedit routines raises (inspect/offscreen_rendering).
    """

    def __init__(self, img: PEImage, scratch_base: int = DATA_BASE,
                 scratch_size: int = 0x00100000):
        self.img = img
        self.scratch_base = scratch_base
        self.scratch_size = scratch_size
        uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
        base = _page_align_down(img.image_base)
        end = _page_align_up(img.image_base - base + len(img.data))
        uc.mem_map(base, end, unicorn.UC_PROT_ALL)
        uc.mem_write(img.image_base, bytes(img.data))
        uc.mem_map(STACK_BASE, STACK_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
        uc.mem_map(scratch_base, _page_align_up(scratch_size),
                   unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
        uc.mem_map(STUB_BASE, STUB_SIZE, unicorn.UC_PROT_ALL)
        # fld qword ptr [FLD_SLOT]; ret  - the tail a stub jumps to when its
        # handler returns a float (a C function returning double in ST(0)).
        uc.mem_write(FLD_TRAMPOLINE, b"\xdd\x05" + struct.pack("<I", FLD_SLOT) + b"\xc3")
        uc.reg_write(UC.UC_X86_REG_FPCW, MSVC_FPCW)   # see MSVC_FPCW
        self.uc = uc
        self.esp0 = 0
        self.calls = []         # [(stub_va, args_tuple)] in call order, see stub()
        self._next_stub = STUB_BASE

    # -- stubs -------------------------------------------------------------

    def stub(self, va: int, handler=None, nargs: int = 12, name: str = "", pop: int = 0) -> int:
        """Replace whatever is at `va` with a Python callee.

        When execution reaches `va` the hook reads `nargs` dwords above the
        return address, appends `(va, args)` to `self.calls`, calls
        `handler(self, args)` if given (it may read/write memory, including
        recursing into `self.call`-free code paths by mutating state), sets EAX
        to its return value (default 0), and performs the `ret` itself. The
        original bytes are never executed. Returns `va` for chaining.

        `pop` is how many argument dwords the callee removes: 0 for `cdecl`
        (exedit's own functions, `wsprintfA`), the argument count for
        `stdcall` (every other Win32 API - `SetWindowTextA` is `pop=2`).
        Getting it wrong leaves ESP off by `4*pop` after the call, which
        usually surfaces as a crash at the caller's `ret`.

        `args` holds raw unsigned dwords; callers that care about sign use
        `to_i32` from tools.cints.

        A handler that returns a Python `float` makes the stub return it the
        way MSVC returns `double`: in ST(0). A hook cannot push onto the x87
        stack itself, so the double is parked at FLD_SLOT and execution
        continues at FLD_TRAMPOLINE (`fld qword ptr [FLD_SLOT]; ret`), which
        pops the return address like the real callee would. Only `pop=0`
        (cdecl) is supported for that case - which is every Lua API that
        returns `lua_Number` (luaL_checknumber, lua_tonumber).
        """
        def hook(uc, address, size, _user):
            esp = uc.reg_read(UC.UC_X86_REG_ESP)
            ret = struct.unpack("<I", uc.mem_read(esp, 4))[0]
            args = struct.unpack(f"<{nargs}I", uc.mem_read(esp + 4, 4 * nargs))
            self.calls.append((va, args))
            eax = handler(self, args) if handler else 0
            if isinstance(eax, float):
                if pop:
                    raise NotImplementedError("float results are only supported for cdecl stubs")
                uc.mem_write(FLD_SLOT, struct.pack("<d", eax))
                uc.reg_write(UC.UC_X86_REG_EIP, FLD_TRAMPOLINE)
                return
            uc.reg_write(UC.UC_X86_REG_EAX, (eax or 0) & 0xFFFFFFFF)
            uc.reg_write(UC.UC_X86_REG_ESP, esp + 4 + 4 * pop)
            uc.reg_write(UC.UC_X86_REG_EIP, ret)
        self.uc.hook_add(unicorn.UC_HOOK_CODE, hook, begin=va, end=va)
        return va

    def new_stub(self, handler=None, nargs: int = 12, pop: int = 0) -> int:
        """`stub()` at a fresh address outside the image - for function
        pointers the code under test fetches from a struct (a FILTER's
        func_proc, an EXFUNC slot) rather than calling by rel32."""
        va = self._next_stub
        if va >= FLD_TRAMPOLINE:
            raise RuntimeError("out of stub addresses")
        self._next_stub += 0x10
        self.write(va, b"\xc3")     # never reached; keeps a disassembler happy
        return self.stub(va, handler, nargs, pop=pop)

    def stub_import(self, iat_va: int, handler=None, nargs: int = 4, stdcall: bool = True) -> int:
        """Bind the IAT slot `iat_va` (`call dword ptr [iat_va]`) to a new stub.

        The file's IAT holds unbound hint/name RVAs, so a Win32 call would jump
        into unmapped memory. This points the slot at a `new_stub()` instead;
        `stdcall=True` (the Win32 default) pops `nargs` dwords like the real
        API would. Returns the stub address (what `calls_to` is keyed by)."""
        va = self.new_stub(handler, nargs, pop=nargs if stdcall else 0)
        self.u32(iat_va, va)
        return va

    def cstr(self, va: int, max_len: int = 256, encoding: str = "cp932") -> str:
        b = self.read(va, max_len)
        return b.split(b"\x00", 1)[0].decode(encoding, "replace")

    def calls_to(self, va: int) -> list:
        return [args for target, args in self.calls if target == va]

    def i32(self, va: int) -> int:
        return struct.unpack("<i", self.read(va, 4))[0]

    # -- memory ------------------------------------------------------------

    def write(self, va: int, data: bytes) -> None:
        self.uc.mem_write(va, bytes(data))

    def read(self, va: int, size: int) -> bytes:
        return bytes(self.uc.mem_read(va, size))

    def u32(self, va: int, value: int) -> None:
        """Store one dword. Building a struct is mostly this."""
        self.uc.mem_write(va, struct.pack("<I", value & 0xFFFFFFFF))

    def fill(self, va: int, size: int, byte: int = 0) -> None:
        self.uc.mem_write(va, bytes([byte]) * size)

    def words(self, va: int, count: int) -> list:
        """`count` signed 16-bit words - the shape every exedit pixel has."""
        return list(struct.unpack(f"<{count}h", self.read(va, 2 * count)))

    def put_words(self, va: int, values) -> None:
        vals = list(values)
        self.write(va, struct.pack(f"<{len(vals)}h", *vals))

    # -- execution ---------------------------------------------------------

    def call(self, func_va: int, args: list, count: int = 20_000_000) -> int:
        """One `cdecl` call with `args` pushed left-to-right. Returns EAX.

        `count` bounds instruction retirement rather than wall clock, so a
        runaway loop fails loudly instead of hanging the test.
        """
        esp = STACK_BASE + STACK_SIZE // 2 - 4
        self.esp0 = esp     # where the return sentinel went; args start at esp0+4.
                            # Kept so a caller can read back what the callee
                            # pushed for a call of its own (see
                            # inspect/deinterlacing/verify_field_select.py,
                            # which recovers the worker address func_proc
                            # handed to exec_multi_thread_func).
        self.uc.mem_write(esp, struct.pack("<I", RETURN_SENTINEL))
        for i, a in enumerate(args):
            self.uc.mem_write(esp + 4 + 4 * i, struct.pack("<I", a & 0xFFFFFFFF))
        for reg in (UC.UC_X86_REG_EAX, UC.UC_X86_REG_EBX, UC.UC_X86_REG_ECX,
                    UC.UC_X86_REG_EDX, UC.UC_X86_REG_ESI, UC.UC_X86_REG_EDI,
                    UC.UC_X86_REG_EBP):
            self.uc.reg_write(reg, 0)
        self.uc.reg_write(UC.UC_X86_REG_ESP, esp)
        self.uc.reg_write(UC.UC_X86_REG_FPCW, MSVC_FPCW)   # each call starts from the CRT default
        self.uc.emu_start(func_va, RETURN_SENTINEL, timeout=0, count=count)
        return self.uc.reg_read(UC.UC_X86_REG_EAX)


class ObjectCanvas:
    """A `Sandbox` laid out the way an exedit *object effect* worker expects.

    Object-effect workers are handed `(thread_id, thread_num, fp, fpip)` and
    read the world through `FILTER_PROC_INFO`'s exedit-private fields
    (filter_registration.md §3):

        +0xAC  image buffer, 8 bytes/pixel (y, cb, cr, a as int16)
        +0xB0  the paired scratch buffer
        +0xB4  object width  [px]        +0xB8  object height [px]
        +0xEC  buffer row pitch [px]     +0xF0  rows allocated

    Both buffers are allocated with `slack` rows above and below row 0, since
    workers with a vertical kernel write a duplicate of the first/last row
    just outside the image (inspect/deinterlacing). `base` therefore points at
    row 0, not at the allocation - negative row indices are legal and
    readable, which is what makes "did it write outside the image?" a question
    this class can answer.

    Row 0 is 16-byte aligned and `pitch` defaults to even, because SSE2
    workers store with `movdqa`/`movntdq` and would fault otherwise.
    """

    PIXEL = 8  # bytes

    def __init__(self, img: PEImage, w: int, h: int, pitch: int | None = None,
                 slack: int = 4, fp: int = 0, scratch_size: int = 0x00100000):
        if pitch is None:
            pitch = w + (w & 1)
        if pitch % 2:
            raise ValueError("pitch must be even: SSE2 workers need 16-byte aligned rows")
        self.w, self.h, self.pitch, self.slack, self.fp = w, h, pitch, slack, fp
        self.row_bytes = pitch * self.PIXEL
        self.rows = h + 2 * slack

        self.sb = Sandbox(img, scratch_size=scratch_size)
        b = self.sb.scratch_base
        self.fpip = b
        self.image = _align16(b + 0x1000 + slack * self.row_bytes)
        self.temp = _align16(self.image + (self.rows + slack) * self.row_bytes)
        end = self.temp + (self.rows + slack) * self.row_bytes
        self.end = end      # first scratch byte past both buffers (tools.filter_sandbox puts the FILTER here)
        if end - b > self.sb.scratch_size:
            raise ValueError("canvas does not fit in the sandbox scratch")

        self.sb.u32(self.fpip + 0xAC, self.image)
        self.sb.u32(self.fpip + 0xB0, self.temp)
        self.sb.u32(self.fpip + 0xB4, w)
        self.sb.u32(self.fpip + 0xB8, h)
        self.sb.u32(self.fpip + 0xEC, pitch)
        self.sb.u32(self.fpip + 0xF0, self.rows)

    # -- addressing --------------------------------------------------------

    def index(self, x: int, y: int) -> int:
        """Flat pixel index, as the worker's pointer arithmetic sees it.

        Not `(x, y)` clamped to the image: `x` past the pitch or `y` past the
        height simply lands on the next row, which is exactly the aliasing a
        SIMD worker with a +-1 pixel window produces at the row ends.
        """
        return y * self.pitch + x

    def addr(self, idx: int, buffer: str = "image") -> int:
        return (self.image if buffer == "image" else self.temp) + idx * self.PIXEL

    # -- contents ----------------------------------------------------------

    def fill_random(self, seed: int = 0, lo: int = -2048, hi: int = 4096,
                    buffer: str = "image") -> dict:
        """Fill slack rows included, so nothing the worker reads is unmapped
        garbage. Returns {index: [y, cb, cr, a]} as the reference's input."""
        rnd = random.Random(seed)
        out = {}
        for y in range(-self.slack, self.h + self.slack):
            for x in range(self.pitch):
                i = self.index(x, y)
                out[i] = [rnd.randint(lo, hi) for _ in range(4)]
                self.sb.put_words(self.addr(i, buffer), out[i])
        return out

    def load(self, pixels: dict, buffer: str = "image") -> None:
        for i, v in pixels.items():
            self.sb.put_words(self.addr(i, buffer), v)

    def dump(self, buffer: str = "image") -> dict:
        out = {}
        for y in range(-self.slack, self.h + self.slack):
            for x in range(self.pitch):
                i = self.index(x, y)
                out[i] = self.sb.words(self.addr(i, buffer), 4)
        return out

    def pixel(self, x: int, y: int, buffer: str = "image") -> list:
        return self.sb.words(self.addr(self.index(x, y), buffer), 4)

    # -- execution ---------------------------------------------------------

    def run(self, worker_va: int, thread_num: int = 1) -> None:
        """Every thread, in id order. Real exedit runs them concurrently; the
        sequential order here is the one a race-free worker must agree with,
        so a difference against it *is* the race."""
        for tid in range(thread_num):
            self.sb.call(worker_va, [tid, thread_num, self.fp, self.fpip])


def _align16(va: int) -> int:
    return (va + 15) & ~15


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="tools.emulate")
    parser.add_argument("--addr", required=True, help="function VA, e.g. 0x10008410")
    parser.add_argument("--pixel", required=True, help="dest pixel y,cb,cr,a (before the call)")
    parser.add_argument("--args", required=True, help="y,cb,cr,a passed as the call's 4 int args")
    args = parser.parse_args(argv or [])

    img = PEImage(dll_path)
    pixel_in = tuple(int(x) for x in args.pixel.split(","))
    call_args = [int(x) for x in args.args.split(",")]
    out = call_cdecl(img, int(args.addr, 0), call_args, pixel_in=pixel_in)
    print(f"in : pixel={pixel_in} args={call_args}")
    print(f"out: pixel={out['pixel']}  eax=0x{out['eax']:08x}")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
