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
integer arithmetic over their five arguments. `call_cdecl` maps the whole PE
image read+exec at its preferred base (so absolute memory operands into
.rdata resolve correctly), a scratch stack, and a scratch data page, then runs
one `cdecl` call and returns whatever ended up in the data page plus the
final EAX.

As a library:

    from tools.emulate import call_cdecl
    from tools.pe_image import PEImage

    img = PEImage(dll_path)
    pixel = call_cdecl(img, 0x10008410, [0x2000, 0x2000, 0x2000, 0x1000],
                        pixel_in=(0x2000, 0x2000, 0x2000, 0x1000))
    # pixel == (y, cb, cr, a) written back through the first argument

As a script (dumps the raw bytes written back for one call, mostly for
sanity-checking the harness itself):

    uv run main.py tools.emulate --addr 0x10008410 --pixel 2048,0,0,4096 --args 2048,0,0,4096
"""

import argparse
import struct

import unicorn
from unicorn import x86_const as UC

from tools.pe_image import PEImage

STACK_BASE = 0x00300000
STACK_SIZE = 0x00010000
DATA_BASE = 0x00400000
DATA_SIZE = 0x00001000
RETURN_SENTINEL = 0x00200000  # unmapped; emulation stops when EIP lands here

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

    uc.emu_start(func_va, RETURN_SENTINEL, timeout=0, count=200000)

    y, cb, cr, a = struct.unpack("<4h", uc.mem_read(DATA_BASE, 8))
    return {"pixel": (y, cb, cr, a), "eax": uc.reg_read(UC.UC_X86_REG_EAX)}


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
