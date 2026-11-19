"""Search every instruction in .text for a regex, and find where functions start.

tools/xrefs answers "who mentions this *address*", which covers globals and
functions. It cannot answer the other recurring question: "who touches this
*struct offset*" - who writes `obj+0x5C0`, who reads `fpip+0x134`, who tests
mode bit `0x200000`. Those are register-relative operands with no absolute
address to scan for, so the only way to find them is to disassemble everything
and grep the text. This module does that once, with a linear sweep over .text.

A linear sweep is not a real CFG: jump tables and padding inside .text can
desynchronise it for a few instructions. On exedit's MSVC output it
re-synchronises almost immediately (padding is `nop`/`int3`, and capstone's
skipdata steps over undecodable bytes), so a hit is reliable and a miss is
"very probably absent" rather than proof. Scripts that rely on a miss should
say so.

`function_start(img, va)` is the companion: MSVC pads between functions with
`nop` after a `ret`/`ret n`, so walking back from an address to the nearest
`ret` + padding gives the entry of the function containing it. That is what
turns a hit like `0x1001b33f` into "inside 0x1001afc0", which tools/xrefs'
owner attribution (nearest *registered* entry point) cannot do for helpers that
are not in the effect table.

As a library:

    from tools.find_insn import search, function_start
    for insn in search(img, r"\\+ 0x5c0\\]"): ...
    function_start(img, 0x1001b33f)          # -> 0x1001afc0

As a script:

    uv run main.py tools.find_insn --pattern "\\+ 0x134\\]"
    uv run main.py tools.find_insn --pattern "^test .*, 0x200000$" --owner
"""

import argparse
import re

from tools.disasm import make_md
from tools.pe_image import PEImage


def _text_sections(img: PEImage):
    for s in img.pe.sections:
        if s.Name.rstrip(b"\x00") == b".text":
            base = img.image_base + s.VirtualAddress
            size = s.Misc_VirtualSize or s.SizeOfRawData
            yield base, img.data[s.VirtualAddress:s.VirtualAddress + size]


def sweep(img: PEImage):
    """Every instruction of .text in address order (linear sweep)."""
    md = make_md()
    md.skipdata = True
    for base, data in _text_sections(img):
        yield from md.disasm(data, base)


def search(img: PEImage, pattern: str):
    """Instructions whose "mnemonic op_str" text matches `pattern`."""
    rx = re.compile(pattern)
    for insn in sweep(img):
        if rx.search(f"{insn.mnemonic} {insn.op_str}"):
            yield insn


_ENTRIES = {}


def _known_entries(img: PEImage) -> list[int]:
    """Function pointers stored in the effect table (func_proc, func_WndProc,
    FILTER+0x58/+0x5C ...). Those are entries for certain, even when nothing
    pads them off from the function before."""
    key = id(img)
    if key not in _ENTRIES:
        from tools.filter_table import walk     # local: filter_table imports nothing from here
        s = set()
        for r in walk(img):
            for off in (0x30, 0x34, 0x38, 0x3C, 0x40, 0x58, 0x5C):
                p = img.u32(r.struct_va + off)
                if p and img.valid(p):
                    s.add(p)
        _ENTRIES[key] = sorted(s)
    return _ENTRIES[key]


def function_start(img: PEImage, va: int, look_back: int = 0x4000) -> int | None:
    """Entry of the function containing `va`.

    Primary rule: walk back over the bytes before `va` for a run of `nop`
    (0x90) or `int3` (0xCC) padding directly preceded by `ret` (C3) or
    `ret imm16` (C2 xx xx); the first byte after the padding is the entry.

    MSVC does not always pad: `カメラ制御`'s func_WndProc (0x10027db0) starts
    on the byte right after the previous function's `ret`. So the result is
    the later of (padding boundary, nearest function pointer from the effect
    table at or below `va`). An unpadded helper that is *not* in the table is
    still reported as part of its predecessor - that is the residual blind
    spot, worth keeping in mind when an owner looks too big.
    """
    lo = max(va - look_back, img.image_base)
    b = img.code(lo, va - lo)
    i = len(b) - 1
    pad = (0x90, 0xCC)
    found = None
    while i > 3:
        if b[i] in pad:
            j = i
            while j > 3 and b[j] in pad:
                j -= 1
            if b[j] == 0xC3 or b[j - 2] == 0xC2:
                found = lo + i + 1
                break
            i = j
        i -= 1
    known = [e for e in _known_entries(img) if e <= va and va - e < look_back]
    if known and (found is None or known[-1] > found):
        return known[-1]
    return found


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="tools.find_insn")
    parser.add_argument("--pattern", action="append", required=True,
                        help='regex over "mnemonic op_str", e.g. "\\+ 0x5c0\\]"; repeatable (OR)')
    parser.add_argument("--owner", action="store_true",
                        help="also print the entry of the function containing each hit")
    parser.add_argument("--limit", type=int, default=0, help="stop after this many hits (0 = all)")
    args = parser.parse_args(argv or [])

    img = PEImage(dll_path)
    rx = re.compile("|".join(f"(?:{p})" for p in args.pattern))
    n = 0
    for insn in sweep(img):
        text = f"{insn.mnemonic} {insn.op_str}"
        if not rx.search(text):
            continue
        own = ""
        if args.owner:
            st = function_start(img, insn.address)
            own = f"   (in 0x{st:08x})" if st else "   (in ?)"
        print(f"0x{insn.address:08x}: {text}{own}")
        n += 1
        if args.limit and n >= args.limit:
            break
    print(f"{n} hit(s)")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
