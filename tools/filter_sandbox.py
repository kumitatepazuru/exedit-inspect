"""A `FILTER` + `FILTER_PROC_INFO` + object canvas, for running a func_proc
(or a helper it calls) on the real bytes with every exedit service stubbed.

`tools.emulate.ObjectCanvas` is enough for a *worker*: it reads fpip and the
pixel buffer and nothing else. A func_proc reaches further - `fp->track[]`,
`fp->ex_data_ptr`, the EXFUNC table behind `fp+0x60` (for
`exec_multi_thread_func` at `+0xCC`), exedit's own function table behind
`fp+0x64` (`table[0x38]` image load, `table[0x44]` blit, `table[0x48]` clear,
...), and the string functions of KERNEL32/USER32 to build paths. Every
inspect/ script that ran a func_proc used to lay that out by hand (or borrowed
tools.lua_api.LuaSandbox, which has the right shape but a Lua stack bolted on).
This is the shared version:

  * the canvas is an `ObjectCanvas` (fpip at the scratch base, `+0xAC`/`+0xB0`
    buffers with slack rows, `+0xB4`/`+0xB8`/`+0xEC`/`+0xF0` filled in);
  * the `FILTER` sits right after the buffers with `+0x44` track, `+0x48`
    check, `+0x4C` ex_data, `+0x60` EXFUNC, `+0x64` table and `+0xE4` handle;
  * every EXFUNC slot and every table slot is a recording stub, so
    `multi_thread_calls()` = what was handed to `exec_multi_thread_func`
    (worker, param1, param2) and `table_calls(0x48)` = every rectangle clear;
  * `lstrcmpA` / `lstrcmpiA` / `lstrcpyA` / `lstrcatA` / `wsprintfA` are real
    (the formatter is tools.lua_api's), so path building runs and `printed`
    holds every string wsprintfA produced.

Workers are not run by the stub - a Unicorn hook cannot re-enter emu_start.
The pattern is "run func_proc, read back what it handed over, then run that
worker yourself":

    from tools.filter_sandbox import FilterSandbox

    fs = FilterSandbox(img, 64, 64)
    fs.track_set([100, 0, 4000])
    fs.call(func_proc, [fs.fp, fs.fpip])
    for worker, p1, p2 in fs.multi_thread_calls():
        fs.run_threads(worker, 4, p1, p2)
    fs.cv.pixel(x, y)

Nothing here is effect-specific. It is a library - there is no `run()`.
"""

import struct

from tools.emulate import ObjectCanvas
from tools.lua_api import (IAT_LSTRCATA, IAT_LSTRCMPA, IAT_LSTRCMPIA, IAT_LSTRCPYA,
                           IAT_WSPRINTFA, _c_format)
from tools.pe_image import PEImage

EXEC_MULTI_THREAD = 0xCC     # EXFUNC::exec_multi_thread_func(func, param1, param2)
HANDLE = 0x00030007          # an arbitrary fp+0xE4 (HIWORD effect slot / LOWORD object), as in tools.lua_api


def _align(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


class FilterSandbox:
    """ObjectCanvas + the FILTER around it. See the module docstring."""

    EXFUNC_SIZE = 0x100
    TABLE_SIZE = 0x100

    def __init__(self, img: PEImage, w: int, h: int, pitch: int | None = None, slack: int = 4,
                 scratch_size: int = 0x00100000, track_n: int = 16, check_n: int = 16,
                 ex_data_size: int = 0x400, free_size: int = 0x4000):
        self.img = img
        self.cv = ObjectCanvas(img, w, h, pitch=pitch, slack=slack, scratch_size=scratch_size)
        sb = self.sb = self.cv.sb
        self.fpip = self.cv.fpip

        cursor = _align(self.cv.end, 0x100)

        def alloc(n):
            nonlocal cursor
            va = cursor
            cursor = _align(cursor + n, 0x10)
            return va

        self.fp = alloc(0x200)
        self.exfunc = alloc(self.EXFUNC_SIZE)
        self.table = alloc(self.TABLE_SIZE)
        self.track = alloc(4 * track_n)
        self.check = alloc(4 * check_n)
        self.ex_data = alloc(ex_data_size)
        self.free = alloc(free_size)
        self._free_cursor = self.free
        self._free_end = cursor
        if cursor - sb.scratch_base > sb.scratch_size:
            raise ValueError("FILTER does not fit after the canvas: raise scratch_size")

        sb.u32(self.fp + 0x44, self.track)
        sb.u32(self.fp + 0x48, self.check)
        sb.u32(self.fp + 0x4C, self.ex_data)
        sb.u32(self.fp + 0x50, ex_data_size)
        sb.u32(self.fp + 0x60, self.exfunc)
        sb.u32(self.fp + 0x64, self.table)
        sb.u32(self.fp + 0xE4, HANDLE)

        self._exfunc_stub = {}
        for slot in range(0, self.EXFUNC_SIZE, 4):
            self._exfunc_stub[slot] = sb.new_stub(nargs=12)
            sb.u32(self.exfunc + slot, self._exfunc_stub[slot])
        self._table_stub = {}
        for slot in range(0, self.TABLE_SIZE, 4):
            self._table_stub[slot] = sb.new_stub(nargs=12)
            sb.u32(self.table + slot, self._table_stub[slot])

        cmp = lambda a, b: (a > b) - (a < b)
        sb.stub_import(IAT_LSTRCMPA, lambda s, a: cmp(s.cstr(a[0]), s.cstr(a[1])), 2)
        sb.stub_import(IAT_LSTRCMPIA, lambda s, a: cmp(s.cstr(a[0]).lower(), s.cstr(a[1]).lower()), 2)

        def strcpy(s, a, append=False):
            head = s.read(a[0], 1024).split(b"\x00", 1)[0] if append else b""
            s.write(a[0], head + s.read(a[1], 1024).split(b"\x00", 1)[0] + b"\x00")
            return a[0]
        sb.stub_import(IAT_LSTRCPYA, strcpy, 2)
        sb.stub_import(IAT_LSTRCATA, lambda s, a: strcpy(s, a, append=True), 2)
        self.printed = []
        sb.stub_import(IAT_WSPRINTFA, self._wsprintf, 12, stdcall=False)

    # -- strings -------------------------------------------------------------

    def _wsprintf(self, sb, a):
        text = _c_format(sb.cstr(a[1]), list(a[2:]), sb.cstr)
        sb.write(a[0], text.encode("cp932") + b"\x00")
        self.printed.append(text)
        return len(text)

    def put_str(self, text: str) -> int:
        """Copy a cp932 C string into the free area and return its VA."""
        raw = text.encode("cp932") + b"\x00"
        va = self._free_cursor
        if va + len(raw) > self._free_end:
            raise ValueError("free area exhausted")
        self.sb.write(va, raw)
        self._free_cursor = _align(va + len(raw), 0x10)
        return va

    # -- FILTER / FILTER_PROC_INFO fields -------------------------------------

    def track_set(self, values) -> None:
        for i, v in enumerate(values):
            self.sb.u32(self.track + 4 * i, v)

    def check_set(self, values) -> None:
        for i, v in enumerate(values):
            self.sb.u32(self.check + 4 * i, v)

    def ex_write(self, off: int, data: bytes) -> None:
        self.sb.write(self.ex_data + off, data)

    def ex_u32(self, off: int, value: int) -> None:
        self.sb.u32(self.ex_data + off, value)

    def fpip_set(self, off: int, value: int) -> None:
        self.sb.u32(self.fpip + off, value)

    def fpip_get(self, off: int, signed: bool = False) -> int:
        return self.get32(self.fpip + off, signed)

    def get32(self, va: int, signed: bool = False) -> int:
        return struct.unpack("<i" if signed else "<I", self.sb.read(va, 4))[0]

    def set32(self, va: int, value: int) -> None:
        self.sb.u32(va, value)

    # -- calls -------------------------------------------------------------

    def stub(self, va: int, handler=None, nargs: int = 12) -> int:
        return self.sb.stub(va, handler, nargs)

    def calls_to(self, va: int) -> list:
        return self.sb.calls_to(va)

    def table_calls(self, slot: int) -> list:
        return self.sb.calls_to(self._table_stub[slot])

    def table_stub(self, slot: int, handler, nargs: int = 12) -> None:
        """Give a table slot a handler (the default stub only records and returns 0)."""
        self.sb.u32(self.table + slot, self.sb.new_stub(handler, nargs))
        self._table_stub[slot] = self.get32(self.table + slot)

    def exfunc_calls(self, slot: int) -> list:
        return self.sb.calls_to(self._exfunc_stub[slot])

    def multi_thread_calls(self) -> list:
        """[(worker, param1, param2)] handed to exec_multi_thread_func."""
        return [tuple(a[:3]) for a in self.exfunc_calls(EXEC_MULTI_THREAD)]

    def order(self, known: dict) -> list:
        """Call order as labels: `known` maps VA -> label; table/EXFUNC slots
        are labelled automatically."""
        labels = {v: f"table[0x{k:02x}]" for k, v in self._table_stub.items()}
        labels.update({v: f"exfunc[0x{k:02x}]" for k, v in self._exfunc_stub.items()})
        labels.update(known)
        return [labels[va] for va, _ in self.sb.calls if va in labels]

    def call(self, func_va: int, args: list) -> int:
        return self.sb.call(func_va, args)

    def run_threads(self, worker: int, thread_num: int = 1, p1: int | None = None,
                    p2: int | None = None) -> None:
        """Run a worker the way exec_multi_thread_func would, threads in id order."""
        p1 = self.fp if p1 is None else p1
        p2 = self.fpip if p2 is None else p2
        for tid in range(thread_num):
            self.sb.call(worker, [tid, thread_num, p1, p2])
