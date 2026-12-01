"""exedit's Lua binding: API pointer names, the `obj.*` table, and a sandbox
that runs one `obj.*` C function with Python-supplied Lua arguments.

exedit does not import lua51.dll through the IAT. It `LoadLibrary`s it and
fills ~30 function-pointer globals with `GetProcAddress(h, "lua_gettop")` and
friends, so every Lua call in the binary is `call dword ptr [0x101b23ac]` with
nothing in the bytes saying *which* API that is. `lua_api_globals()` recovers
the mapping the same way the DLL builds it: find each `"lua_*"`/`"luaL_*"`
name string, find the `push <name>` that hands it to GetProcAddress, and take
the `mov dword ptr [global], eax` that stores the result.

`obj_functions()` decodes the `luaL_Reg` table registered as `obj`
(`{name, lua_CFunction}` pairs ending in `{NULL, NULL}`), which is the entry
point for any question of the form "what does `obj.load(...)` actually do".

`LuaSandbox` is tools.emulate.Sandbox laid out for those C functions:

  * `[0x101b2b20]` = a `FILTER_PROC_INFO` and `[0x101b2b10]` = a `FILTER`
    (the two globals every `obj.*` function reads), with `fp+0x64` pointing at
    a 64-slot stand-in for exedit's function table `0x100a41e0` whose every
    slot is a recording stub (`table_calls(0x44)` = what was handed to the
    rectangle blit);
  * every Lua API pointer bound to a Python stub that answers from `args`
    (the Lua stack, 1-based like Lua) - `lua_gettop`, `luaL_checklstring`,
    `luaL_checkinteger`, `luaL_checknumber`, `lua_toboolean`, `lua_type`,
    ... - and records everything else (`pushed()` decodes the `lua_push*` /
    `lua_setfield` / `lua_settable` traffic back into values);
  * `lstrcmpA`/`lstrcmpiA`/`lstrcpyA`/`lstrcatA`/`wsprintfA` given real
    implementations, since the `obj.*` functions dispatch on option names and
    build cache keys / file paths with them.

`luaL_checknumber`/`lua_tonumber` return a double in ST(0); the stub returns
a Python float and `tools.emulate.Sandbox.stub` finishes the call through a
`fld qword [slot]; ret` trampoline, so `obj.draw(ox, oy, ...)` and friends
run with real numeric arguments. Arguments are Python values: `None` = nil,
`bool`, `int`/`float` = number, `str`, and `dict`/`list` = a table (only its
type is modelled).

    from tools.lua_api import LuaSandbox
    lua = LuaSandbox(img, ["framebuffer", 10, 20, 64, 32])
    lua.fpip_set(0x0C, 640); lua.fpip_set(0x10, 360)
    lua.stub(0x1005d5e0)                 # obj-table refresh: just record it
    lua.call(0x1005ef50)                 # obj.load
    lua.table_calls(0x44)                # [(dst, dx, dy, src, sx, sy, w, h, op, mode)]

As a script (dumps the API map and the obj table):

    uv run main.py tools.lua_api
"""

import argparse
import re
import struct

from tools.disasm import disasm_range
from tools.emulate import Sandbox
from tools.pe_image import PEImage

FPIP_GLOBAL = 0x101B2B20    # FILTER_PROC_INFO* of the object running the script
FP_GLOBAL = 0x101B2B10      # FILTER* of the script's effect slot
LUA_GLOBALSINDEX = -10002   # Lua 5.1 pseudo-index (0xffffd8ee in the bytes)

IAT_LSTRCMPA = 0x1009A1C0
IAT_LSTRCMPIA = 0x1009A1A4
IAT_LSTRCATA = 0x1009A1B4
IAT_LSTRCPYA = 0x1009A1B8
IAT_WSPRINTFA = 0x1009A270

L_STATE = 0x0BAD1000        # never mapped: a stray dereference of L stops emulation


def _text_ranges(img: PEImage):
    for s in img.pe.sections:
        name = s.Name.rstrip(b"\x00")
        lo = img.image_base + s.VirtualAddress
        yield name, lo, lo + max(s.Misc_VirtualSize, s.SizeOfRawData)


def _dword_refs(img: PEImage, target: int, section: bytes | None = None) -> list:
    pat = struct.pack("<I", target)
    out, i = [], img.data.find(pat)
    while i != -1:
        va = img.image_base + i
        if section is None or any(n == section and lo <= va < hi for n, lo, hi in _text_ranges(img)):
            out.append(va)
        i = img.data.find(pat, i + 1)
    return out


def lua_api_globals(img: PEImage) -> dict:
    """{global VA: "lua_gettop"} for every GetProcAddress'd Lua API pointer."""
    out = {}
    for m in re.finditer(rb"(?<=\x00)(luaL?_[A-Za-z_]+|luaopen_[a-z]+)\x00", img.data):
        name_va = img.image_base + m.start()
        for ref in _dword_refs(img, name_va, b".text"):
            # `push imm32` is 68 xx xx xx xx: the dword sits one byte into it.
            for insn, _ in disasm_range(img, ref - 1, 0x30, resolve=False):
                mm = re.fullmatch(r"dword ptr \[(0x[0-9a-f]+)\], eax", insn.op_str)
                if insn.mnemonic == "mov" and mm:
                    out[int(mm.group(1), 16)] = m.group(1).decode()
                    break
    return out


def lua_api_by_name(img: PEImage) -> dict:
    return {v: k for k, v in lua_api_globals(img).items()}


def obj_functions(img: PEImage, anchor: str = "copybuffer") -> list:
    """[(name, func VA, entry VA)] of the luaL_Reg table that holds `anchor`."""
    m = re.search(rb"\x00" + anchor.encode() + rb"\x00", img.data)
    if not m:
        return []
    name_va = img.image_base + m.start() + 1
    for ref in _dword_refs(img, name_va):
        if not img.valid(img.u32(ref + 4)):
            continue
        va = ref
        while img.valid(img.u32(va - 8)) and img.valid(img.u32(va - 4)):
            va -= 8
        out = []
        while img.u32(va):
            out.append((img.cstr(img.u32(va)), img.u32(va + 4), va))
            va += 8
        return out
    return []


def _c_format(fmt: str, args: list, read_str) -> str:
    """Enough of wsprintfA for exedit's key strings: %d %u %x %08x %s."""
    out, ai = [], 0
    for tok in re.split(r"(%[-0]?\d*[dusxX])", fmt):
        if not tok.startswith("%") or tok == "%":
            out.append(tok)
            continue
        v = args[ai]
        ai += 1
        conv, spec = tok[-1], tok[1:-1]
        if conv == "s":
            out.append(read_str(v))
        elif conv == "d":
            out.append(format(v - (1 << 32) if v & 0x80000000 else v, spec + "d"))
        else:
            out.append(format(v, spec + ("d" if conv == "u" else conv)))
    return "".join(out)


class LuaSandbox:
    """One `obj.*` C function, run on the real bytes with a fake Lua stack."""

    SCRATCH_FPIP = 0x100
    SCRATCH_FP = 0x400
    SCRATCH_TABLE = 0x800
    SCRATCH_STR = 0x1000
    SCRATCH_FREE = 0x4000   # first byte callers may use for buffers

    def __init__(self, img: PEImage, args: list, api: dict | None = None):
        self.img = img
        self.args = list(args)
        self.sb = sb = Sandbox(img)
        base = sb.scratch_base
        self.fpip = base + self.SCRATCH_FPIP
        self.fp = base + self.SCRATCH_FP
        self.table = base + self.SCRATCH_TABLE
        self.free = base + self.SCRATCH_FREE
        self._str_at = {}
        self.log = []           # [(api name, args)] in call order

        sb.u32(FPIP_GLOBAL, self.fpip)
        sb.u32(FP_GLOBAL, self.fp)
        sb.u32(self.fp + 0x64, self.table)
        self._slot_stub = {}
        for slot in range(0, 0x100, 4):
            va = sb.new_stub(nargs=24)
            sb.u32(self.table + slot, va)
            self._slot_stub[slot] = va

        cursor = base + self.SCRATCH_STR
        for i, a in enumerate(self.args, 1):
            if isinstance(a, str):
                sb.write(cursor, a.encode("cp932") + b"\x00")
                self._str_at[i] = cursor
                cursor += (len(a.encode("cp932")) + 16) & ~15

        api = api if api is not None else lua_api_globals(img)
        for g, name in api.items():
            sb.u32(g, sb.new_stub(self._api_handler(name), nargs=6))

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

    # -- the fake Lua stack --------------------------------------------------

    def _arg(self, i: int):
        return self.args[i - 1] if 1 <= i <= len(self.args) else None

    def _api_handler(self, name: str):
        def h(sb, a):
            self.log.append((name, a))
            idx = a[1] if len(a) > 1 else 0
            v = self._arg(idx)
            if name == "lua_gettop":
                return len(self.args)
            if name in ("luaL_checklstring", "lua_tolstring"):
                return self._str_at.get(idx, 0)
            if name in ("luaL_checkinteger", "lua_tointeger"):
                return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else 0
            if name == "lua_isnumber":
                return int(isinstance(v, (int, float)) and not isinstance(v, bool))
            if name == "lua_toboolean":
                return int(bool(v)) if v is not None else 0
            if name in ("luaL_checknumber", "lua_tonumber"):
                # lua_Number comes back in ST(0); Sandbox.stub turns a float
                # result into `fld qword [slot]; ret`.
                return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else 0.0
            if name == "lua_type":
                return self._lua_type(idx)
            if name == "luaL_error":
                raise RuntimeError(f"luaL_error: {sb.cstr(a[1])}")
            return 0
        return h

    def _lua_type(self, idx: int) -> int:
        """LUA_TNONE/NIL/BOOLEAN/NUMBER/STRING/TABLE for a 1-based stack slot
        (negative indices are not modelled: they answer LUA_TNIL)."""
        if not 1 <= idx <= len(self.args):
            return -1 if idx > 0 else 0
        v = self.args[idx - 1]
        if v is None:
            return 0
        if isinstance(v, bool):
            return 1
        if isinstance(v, (int, float)):
            return 3
        if isinstance(v, str):
            return 4
        return 5            # dict / list: a table

    def pushed(self) -> list:
        """What the C function handed back to Lua, decoded from the API log:
        [("int", v) | ("num", v) | ("bool", v) | ("str", s) | ("nil",) |
         ("table", narr, nrec) | ("setfield", name) | ("settable", idx)].
        Read it like a tiny stack machine: a `setfield`/`settable` consumes
        the value(s) pushed right before it."""
        out = []
        for name, a in self.log:
            if name == "lua_pushinteger":
                out.append(("int", struct.unpack("<i", struct.pack("<I", a[1]))[0]))
            elif name == "lua_pushnumber":
                out.append(("num", struct.unpack("<d", struct.pack("<II", a[1], a[2]))[0]))
            elif name == "lua_pushboolean":
                out.append(("bool", a[1]))
            elif name == "lua_pushstring":
                out.append(("str", self.sb.cstr(a[1]) if a[1] else None))
            elif name == "lua_pushnil":
                out.append(("nil",))
            elif name == "lua_createtable":
                out.append(("table", a[1], a[2]))
            elif name == "lua_setfield":
                out.append(("setfield", self.sb.cstr(a[2])))
            elif name == "lua_settable":
                out.append(("settable", struct.unpack("<i", struct.pack("<I", a[1]))[0]))
        return out

    def _wsprintf(self, sb, a):
        text = _c_format(sb.cstr(a[1]), list(a[2:]), sb.cstr)
        sb.write(a[0], text.encode("cp932") + b"\x00")
        self.printed.append(text)
        return len(text)

    # -- helpers -----------------------------------------------------------

    def fpip_set(self, off: int, value: int) -> None:
        self.sb.u32(self.fpip + off, value)

    def fpip_get(self, off: int) -> int:
        return struct.unpack("<I", self.sb.read(self.fpip + off, 4))[0]

    def g(self, va: int) -> int:
        return struct.unpack("<I", self.sb.read(va, 4))[0]

    def stub(self, va: int, handler=None, nargs: int = 8) -> int:
        return self.sb.stub(va, handler, nargs)

    def calls_to(self, va: int) -> list:
        return self.sb.calls_to(va)

    def table_calls(self, slot: int) -> list:
        return self.sb.calls_to(self._slot_stub[slot])

    def api_calls(self, name: str) -> list:
        return [a for n, a in self.log if n == name]

    def order(self, known: dict) -> list:
        """Call order as labels: `known` maps VA -> label; table slots and
        Lua APIs are labelled automatically."""
        slots = {v: f"table[0x{k:02x}]" for k, v in self._slot_stub.items()}
        out = []
        for va, _ in self.sb.calls:
            if va in known:
                out.append(known[va])
            elif va in slots:
                out.append(slots[va])
        return out

    def call(self, func_va: int) -> int:
        return self.sb.call(func_va, [L_STATE])


def run(dll_path: str, headers: list[str], argv: list[str] | None = None) -> None:
    argparse.ArgumentParser(prog="tools.lua_api").parse_args(argv or [])
    img = PEImage(dll_path)
    api = lua_api_globals(img)
    print(f"Lua API pointers ({len(api)}):")
    for g in sorted(api):
        print(f"  0x{g:08x}  {api[g]}")
    funcs = obj_functions(img)
    print(f"\nluaL_Reg 'obj' ({len(funcs)} functions):")
    for name, fn, entry in funcs:
        print(f"  0x{entry:08x}  obj.{name:<14} -> 0x{fn:08x}")


if __name__ == "__main__":
    run("data/exedit.auf", ["data/filter.h"])
