"""A Windows process in Unicorn, enough to run a protector's loader (VMProtect's) up to the program it unpacks.

The program is mapped at its preferred base; the system DLLs it needs are this machine's (System32 for x64,
SysWOW64 for x86), mapped and relocated with their export tables, so that a loader that walks the modules list and
parses export directories itself (as VMProtect's does) finds what Windows would give it. No DLL code runs: the entry
of every export is a trap, and the calls a loader makes are answered here (api_* methods), as are the system calls it
makes directly (syscall on x64, the WOW64 gateway on x86), numbered from the mapped ntdll's own stubs.

Unicorn runs at its own speed: the only Python hooks are the DLL images (an API call), the system call gateway,
writes into the program's own sections and execution there (the end: `run` stops when the program's code, written
by the loader, starts running), plus CPUID and the faults.

The process looks like a plain one, not debugged: PEB.BeingDebugged = 0, NtGlobalFlag = 0, no debug port, the OS
version and build of this machine, CPUID as Unicorn's CPU without the hypervisor bit (the "clean" CPUID of emu.py,
which then emulates the program from the snapshot this process gives).
"""

import os
import struct
import sys

from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_32, UC_MODE_64, UC_HOOK_CODE, \
    UC_HOOK_MEM_UNMAPPED, UC_HOOK_INSN, UC_HOOK_INTR, UC_PROT_ALL
from unicorn import x86_const as X

from . import pe as pelib

PAGE = 0x1000
STATUS_SUCCESS = 0
STATUS_INVALID_HANDLE = 0xC0000008
STATUS_NOT_IMPLEMENTED = 0xC0000002
STATUS_PORT_NOT_SET = 0xC0000353
STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034
STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
STATUS_INVALID_PARAMETER = 0xC000000D


def align(v, a=PAGE):
    return (v + a - 1) & ~(a - 1)


class Stop(Exception):
    pass


def _on_core(mask, fn):
    """fn() run with this (Python) thread bound to the processors of `mask`"""
    import ctypes
    k32 = ctypes.windll.kernel32
    k32.GetCurrentThread.restype = ctypes.c_void_p
    k32.SetThreadAffinityMask.restype = ctypes.c_size_t
    k32.SetThreadAffinityMask.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    thread = k32.GetCurrentThread()
    old = k32.SetThreadAffinityMask(thread, mask)
    try:
        return fn()
    finally:
        if old:
            k32.SetThreadAffinityMask(thread, old)


class Process:
    def __init__(self, exe_path, log=print, max_api_calls=200_000, cpuid="host"):
        """cpuid: "host" (this machine's processor: VMProtect's demo binds a program to the machine that protected
        it, through CPUID, and the program's start checks it) or "clean" (Unicorn's CPU without the hypervisor bit,
        as vmp-lazy-unpack answers)"""
        self.cpuid = cpuid
        self.cpus = min(os.cpu_count() or 1, 64 if self.cpuid == "host" else 4)
        self.all_cpus = (1 << self.cpus) - 1
        self.affinity = self.all_cpus
        self.path = os.path.abspath(exe_path)
        self.pe = pelib.load(self.path)
        self.x64 = self.pe.pe64
        self.ps = 8 if self.x64 else 4
        self.log = log
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64 if self.x64 else UC_MODE_32)
        self.sysdir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32" if self.x64 else "SysWOW64")
        self.modules = {}       # lower name -> dict(base, size, pe, path, ldr)
        self.api_at = {}        # address -> (module, name)
        self.regions = {}       # base -> [size, protect, kind]
        self.handles = {}       # handle -> object
        self.next_handle = 0x100
        self.files = {}
        self.last_error = 0
        self.events = []        # what the loader did, for the report
        self.api_calls = 0
        self.max_api_calls = max_api_calls
        self.trace = bool(os.environ.get("VMPFUSE_UNPACK_TRACE"))  # every API call into the events
        self.probe = None  # unpack.py's import recovery: a dict while a call site is probed
        self.written_pages = set()
        self.stop_reason = None
        self.oep = None
        self.tick = 0x10000
        major, minor, build = 10, 0, 19045
        if hasattr(sys, "getwindowsversion"):
            v = sys.getwindowsversion()
            major, minor, build = v.major, v.minor, v.build
        self.version = (major, minor, build)
        # address space: allocations from `alloc_base` up, modules from `dll_base` up
        if self.x64:
            self.alloc_base, self.dll_base = 0x0000_0002_0000_0000, 0x0000_7FF9_0000_0000
        else:
            self.alloc_base, self.dll_base = 0x0200_0000, 0x6000_0000
        self._setup()

    # ---- memory ----

    def is_free(self, base, size):
        for b, e, _ in self.uc.mem_regions():
            if base <= e and b < base + size:
                return False
        return True

    def map(self, base, size, kind, protect=0x40):
        size = align(size)
        self.uc.mem_map(base, size, UC_PROT_ALL)
        self.regions[base] = [size, protect, kind]
        return base

    def alloc(self, size, kind="private", at=None, protect=0x04):
        size = align(size)
        if at and self.is_free(at & ~0xFFF, size):
            return self.map(at & ~0xFFF, size, kind, protect)
        base = align(self.alloc_base, 0x10000)
        while not self.is_free(base, size):
            base += 0x10000
        self.alloc_base = base + size
        return self.map(base, size, kind, protect)

    def rd(self, addr, size):
        return bytes(self.uc.mem_read(addr, size))

    def rdp(self, addr):
        return int.from_bytes(self.rd(addr, self.ps), "little")

    def wrp(self, addr, v):
        self.uc.mem_write(addr, (v & ((1 << (8 * self.ps)) - 1)).to_bytes(self.ps, "little"))

    def wr32(self, addr, v):
        self.uc.mem_write(addr, struct.pack("<I", v & 0xFFFFFFFF))

    def cstr(self, addr, wide=False, limit=1024):
        if not addr:
            return None
        out = bytearray()
        step = 2 if wide else 1
        for i in range(0, limit * step, step):
            c = self.rd(addr + i, step)
            if c == b"\0" * step:
                break
            out += c
        return out.decode("utf-16-le" if wide else "latin-1", "replace")

    def ustr(self, addr):
        """a UNICODE_STRING"""
        if not addr:
            return None
        n = struct.unpack("<H", self.rd(addr, 2))[0]
        buf = self.rdp(addr + (8 if self.x64 else 4))
        return self.rd(buf, n).decode("utf-16-le", "replace") if buf and n else ""

    def new_str(self, text, wide=True):
        data = text.encode("utf-16-le" if wide else "latin-1") + (b"\0\0" if wide else b"\0")
        a = self.heap(len(data))
        self.uc.mem_write(a, data)
        return a

    def new_ustr(self, text):
        """a UNICODE_STRING and its buffer, returns the structure's address"""
        buf = self.new_str(text)
        s = self.heap(16)
        n = len(text) * 2
        self.uc.mem_write(s, struct.pack("<HH", n, n + 2))
        self.wrp(s + (8 if self.x64 else 4), buf)
        return s

    def heap(self, size):
        """small allocations (strings, structures): a bump allocator in one region"""
        size = align(size, 16)
        if not hasattr(self, "_heap") or self._heap_next + size > self._heap + self._heap_size:
            self._heap_size = max(0x100000, align(size))
            self._heap = self.alloc(self._heap_size, "heap")
            self._heap_next = self._heap
        a = self._heap_next
        self._heap_next += size
        return a

    # ---- images ----

    def map_image(self, pe, base, data=None):
        size = align(pe.size_of_image)
        self.map(base, size, "image", 0x02)
        self.uc.mem_write(base, pe.data[:min(pe.size_of_headers, len(pe.data))])
        for s in pe.sections:
            raw = pe.data[s.raw:s.raw + min(s.rawsize, max(s.vsize, s.rawsize))]
            if raw and s.rva < size:
                self.uc.mem_write(base + s.rva, raw[:size - s.rva])
        delta = base - pe.image_base
        if delta:
            for rva, kind in pe.relocs:
                if kind == 10:  # DIR64
                    v = struct.unpack("<Q", self.rd(base + rva, 8))[0]
                    self.uc.mem_write(base + rva, struct.pack("<Q", (v + delta) & 0xFFFFFFFFFFFFFFFF))
                elif kind == 3:  # HIGHLOW
                    v = struct.unpack("<I", self.rd(base + rva, 4))[0]
                    self.uc.mem_write(base + rva, struct.pack("<I", (v + delta) & 0xFFFFFFFF))
            # the in-memory header names the base it is loaded at
            nt = struct.unpack_from("<I", pe.data, 0x3C)[0]
            opt = base + nt + 24
            if pe.pe64:
                self.uc.mem_write(opt + 24, struct.pack("<Q", base))
            else:
                self.uc.mem_write(opt + 28, struct.pack("<I", base))
        return base

    def load_module(self, name):
        """a system DLL (and what its forwarders name), mapped once; returns its record or None"""
        key = name.lower()
        if not key.endswith(".dll"):
            key += ".dll"
        if key in self.modules:
            return self.modules[key]
        path = os.path.join(self.sysdir, key)
        if not os.path.isfile(path):
            # api-ms-win-* sets resolve to kernelbase / ucrtbase on today's Windows
            if key.startswith("api-ms-win-") or key.startswith("ext-ms-"):
                target = "ucrtbase.dll" if "-crt-" in key else "kernelbase.dll"
                m = self.load_module(target)
                self.modules[key] = m
                return m
            return None
        pe = pelib.load(path)
        base = align(self.dll_base, 0x10000)
        while not self.is_free(base, align(pe.size_of_image)):
            base += 0x10000
        self.dll_base = base + align(pe.size_of_image, 0x10000)
        self.map_image(pe, base)
        m = {"name": os.path.basename(path), "base": base, "size": align(pe.size_of_image), "pe": pe, "path": path}
        self.modules[key] = m
        for fname, rva in pe.exports.items():
            self.api_at.setdefault(base + rva, (m["name"], fname))
        for ordinal, rva in pe.ordinals.items():
            self.api_at.setdefault(base + rva, (m["name"], f"#{ordinal}"))
        # every call into the image is an API call
        self.uc.hook_add(UC_HOOK_CODE, self._on_api, None, base, base + m["size"] - 1)
        self._ldr_add(m)
        return m

    def resolve(self, module, name):
        """the address of module!name (following forwarders), or 0"""
        m = self.load_module(module) if isinstance(module, str) else module
        if not m:
            return 0
        pe = m["pe"]
        if isinstance(name, int):
            rva = pe.ordinals.get(name)
            return m["base"] + rva if rva else 0
        if name in pe.exports:
            return m["base"] + pe.exports[name]
        if name in pe.forwarders:
            dll, _, fn = pe.forwarders[name].partition(".")
            return self.resolve(dll, int(fn[1:]) if fn.startswith("#") else fn)
        return 0

    # ---- the process ----

    def _setup(self):
        uc, pe = self.uc, self.pe
        if not self.is_free(pe.image_base, align(pe.size_of_image)):
            raise RuntimeError("the program's base is taken")
        self.image = self.map_image(pe, pe.image_base)
        self.image_end = self.image + align(pe.size_of_image)
        # stack
        self.stack_size = 0x100000
        self.stack = self.alloc(self.stack_size, "stack", at=0x0000_0000_7000_0000 if self.x64 else 0x0070_0000)
        # TEB, PEB, loader data, process parameters, KUSER_SHARED_DATA
        self.teb = self.alloc(0x3000, "teb")
        self.peb = self.teb + 0x1000
        self.gateway = self.teb + 0x2000  # x86: the system call gateway (TEB.WOW32Reserved)
        self.map(0x7FFE0000, PAGE, "kuser", 0x02)
        major, minor, build = self.version
        uc.mem_write(0x7FFE0000 + 0x260, struct.pack("<I", build))
        uc.mem_write(0x7FFE0000 + 0x26C, struct.pack("<II", major, minor))
        uc.mem_write(0x7FFE0000 + 0x26A, struct.pack("<H", 1))  # NtProductType = workstation
        self.ldr = self.heap(0x100)
        params = self.heap(0x400)
        image_path = self.new_ustr(self.path)
        cmdline = self.new_ustr(f'"{self.path}"')
        if self.x64:
            uc.mem_write(self.teb + 0x08, struct.pack("<QQ", self.stack + self.stack_size, self.stack))
            uc.mem_write(self.teb + 0x30, struct.pack("<Q", self.teb))
            uc.mem_write(self.teb + 0x40, struct.pack("<QQ", 0x1000, 0x1004))  # ClientId
            uc.mem_write(self.teb + 0x60, struct.pack("<Q", self.peb))
            uc.mem_write(self.peb + 0x10, struct.pack("<Q", self.image))
            uc.mem_write(self.peb + 0x18, struct.pack("<Q", self.ldr))
            uc.mem_write(self.peb + 0x20, struct.pack("<Q", params))
            uc.mem_write(self.peb + 0x30, struct.pack("<Q", self.heap(0x100)))  # ProcessHeap
            uc.mem_write(self.peb + 0xB8, struct.pack("<I", self.cpus))  # NumberOfProcessors
            uc.mem_write(self.peb + 0x118, struct.pack("<IIHHI", major, minor, build, 0, 2))
            uc.mem_write(params + 0x60, self.rd(image_path, 16))
            uc.mem_write(params + 0x70, self.rd(cmdline, 16))
            uc.mem_write(self.ldr + 0x04, b"\x01")
            for off in (0x10, 0x20, 0x30):  # empty lists
                uc.mem_write(self.ldr + off, struct.pack("<QQ", self.ldr + off, self.ldr + off))
            uc.reg_write(X.UC_X86_REG_GS_BASE, self.teb)
        else:
            uc.mem_write(self.teb + 0x04, struct.pack("<II", self.stack + self.stack_size, self.stack))
            uc.mem_write(self.teb + 0x18, struct.pack("<I", self.teb))
            uc.mem_write(self.teb + 0x20, struct.pack("<II", 0x1000, 0x1004))
            uc.mem_write(self.teb + 0x30, struct.pack("<I", self.peb))
            uc.mem_write(self.teb + 0xC0, struct.pack("<I", self.gateway))
            uc.mem_write(self.gateway, b"\xC3")  # the gateway's code is never run: the hook answers
            uc.mem_write(self.peb + 0x08, struct.pack("<I", self.image))
            uc.mem_write(self.peb + 0x0C, struct.pack("<I", self.ldr))
            uc.mem_write(self.peb + 0x10, struct.pack("<I", params))
            uc.mem_write(self.peb + 0x18, struct.pack("<I", self.heap(0x100)))
            uc.mem_write(self.peb + 0x64, struct.pack("<I", self.cpus))
            uc.mem_write(self.peb + 0xA4, struct.pack("<IIHHI", major, minor, build, 0, 2))
            ip = self.rd(image_path, 8)
            uc.mem_write(params + 0x38, ip[:4] + self.rd(image_path + 4, 4))
            uc.mem_write(params + 0x40, self.rd(cmdline, 4) + self.rd(cmdline + 4, 4))
            uc.mem_write(self.ldr + 0x04, b"\x01")
            for off in (0x0C, 0x14, 0x1C):
                uc.mem_write(self.ldr + off, struct.pack("<II", self.ldr + off, self.ldr + off))
            self._gdt()
            uc.hook_add(UC_HOOK_CODE, self._on_gateway, None, self.gateway, self.gateway)
        # the program first in the modules list, then the system DLLs every process has
        self._ldr_add({"name": os.path.basename(self.path), "path": self.path, "base": self.image,
                       "size": align(pe.size_of_image), "pe": pe})
        for dll in ("ntdll", "kernel32", "kernelbase"):
            self.load_module(dll)
        if not self.x64:
            # WOW64's ntdll calls the gateway through this variable
            w = self.resolve("ntdll", "Wow64Transition")
            if w:
                self.wr32(w, self.gateway)
        # the system call numbers, from the mapped ntdll's stubs (mov eax, N)
        self.syscalls = {}
        nt = self.modules["ntdll.dll"]
        for fname, rva in nt["pe"].exports.items():
            if fname.startswith("Nt"):
                code = self.rd(nt["base"] + rva, 8)
                i = code.find(b"\xB8")
                if 0 <= i <= 3:
                    self.syscalls[struct.unpack_from("<I", code, i + 1)[0]] = fname
        self._resolve_imports()
        # hooks: system calls, CPUID, writes into the program's sections, execution there, faults
        if self.x64:
            uc.hook_add(UC_HOOK_INSN, self._on_syscall, None, 1, 0, X.UC_X86_INS_SYSCALL)
        uc.hook_add(UC_HOOK_INSN, self._on_cpuid, None, 1, 0, X.UC_X86_INS_CPUID)
        # what the loader wrote there is found by comparing a page with its first content when code runs in it, not
        # by a write hook: a memory hook sends every access of the emulation through Unicorn's slow path, and the
        # loader writes millions of times into these sections (decryption)
        self.original = self._original_sections()
        self._first_content = {}
        for lo, hi in self.original:
            data = self.rd(lo, hi - lo)
            for off in range(0, hi - lo, PAGE):
                self._first_content[lo + off] = data[off:off + PAGE]
            uc.hook_add(UC_HOOK_CODE, self._on_original_code, None, lo, hi - 1)
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._on_unmapped)
        uc.hook_add(UC_HOOK_INTR, self._on_interrupt)

    def _gdt(self):
        gdt = self.alloc(PAGE, "gdt")

        def entry(base, limit, access, flags):
            return (limit & 0xFFFF) | (base & 0xFFFFFF) << 16 | (access & 0xFF) << 40 | \
                   ((limit >> 16) & 0xF) << 48 | (flags & 0xF) << 52 | ((base >> 24) & 0xFF) << 56
        self.uc.mem_write(gdt + 8, struct.pack("<Q", entry(self.teb, 0xF, 0x93, 0xC)))
        self.uc.mem_write(gdt + 16, struct.pack("<Q", entry(0, 0xFFFFF, 0x93, 0xC)))
        self.uc.reg_write(X.UC_X86_REG_GDTR, (0, gdt, 23, 0))
        self.uc.reg_write(X.UC_X86_REG_FS, 1 << 3)
        for seg in (X.UC_X86_REG_SS, X.UC_X86_REG_DS, X.UC_X86_REG_ES):
            self.uc.reg_write(seg, 2 << 3)

    def _ldr_add(self, m):
        """an LDR_DATA_TABLE_ENTRY at the end of the three module lists"""
        uc, x64 = self.uc, self.x64
        e = self.heap(0x120)
        full, base_name = self.new_ustr(m["path"]), self.new_ustr(os.path.basename(m["path"]))
        entry_rva = m["pe"].entry_rva
        if x64:
            uc.mem_write(e + 0x30, struct.pack("<QQQ", m["base"], m["base"] + entry_rva if entry_rva else 0, m["size"]))
            uc.mem_write(e + 0x48, self.rd(full, 16))
            uc.mem_write(e + 0x58, self.rd(base_name, 16))
            heads, links, step = (0x10, 0x20, 0x30), (0x00, 0x10, 0x20), 16
        else:
            uc.mem_write(e + 0x18, struct.pack("<III", m["base"], m["base"] + entry_rva if entry_rva else 0, m["size"]))
            uc.mem_write(e + 0x24, self.rd(full, 8))
            uc.mem_write(e + 0x2C, self.rd(base_name, 8))
            heads, links, step = (0x0C, 0x14, 0x1C), (0x00, 0x08, 0x10), 8
        for head_off, link_off in zip(heads, links):
            head, link = self.ldr + head_off, e + link_off
            last = self.rdp(head + self.ps)  # Blink
            self.wrp(link, head)
            self.wrp(link + self.ps, last)
            self.wrp(last, link)            # last.Flink
            self.wrp(head + self.ps, link)  # head.Blink
        m["ldr"] = e

    def _resolve_imports(self):
        """the program's import table, filled as the Windows loader would (VMProtect keeps a small one for itself)"""
        for imp in self.pe.imports:
            name = int(imp.name[8:]) if imp.name.startswith("ordinal#") else imp.name
            addr = self.resolve(imp.dll, name)
            if not addr:
                self.events.append({"event": "import not found", "dll": imp.dll, "name": imp.name})
            self.wrp(self.image + imp.thunk_rva, addr)

    def _original_sections(self):
        """the executable sections but the loader's own (the entry point's): the end is reached when code the
        loader wrote runs in one of them. With VMProtect that is not always the program's .text: the program's
        start (the compiler's runtime start-up) may have been moved and mutated into the protector's sections, and
        the loader hands over there (the point vmp-lazy-unpack stops at too)."""
        entry_section = self.pe.section_of(self.pe.entry_rva)
        return [(self.image + s.rva, self.image + s.rva + align(max(s.vsize, s.rawsize)))
                for s in self.pe.sections if s.executable and s is not entry_section]

    # ---- hooks ----

    def page_written(self, page):
        """whether the page of one of the program's sections no longer holds what was mapped there"""
        if page in self.written_pages:
            return True
        first = self._first_content.get(page)
        if first is None or self.rd(page, PAGE) == first:
            return False
        self.written_pages.add(page)
        return True

    def _on_original_code(self, uc, address, size, _):
        if self.probe is not None:
            return
        # VMProtect plants lone `ret` instructions in the program's sections and leaves its VMs through them (the
        # call then seems to come from the program): running one is not the program starting
        if self.rd(address, 1)[0] in (0xC3, 0xC2):
            return
        if self.oep is None and self.page_written(address & ~0xFFF):
            self.oep = address
            self.stop_reason = "reached the unpacked code"
            uc.emu_stop()

    def _on_unmapped(self, uc, access, address, size, value, _):
        pc = uc.reg_read(X.UC_X86_REG_RIP if self.x64 else X.UC_X86_REG_EIP)
        self.stop_reason = f"unmapped access at {address:#x} (pc {pc:#x})"
        return False

    def _on_interrupt(self, uc, intno, _):
        pc = uc.reg_read(X.UC_X86_REG_RIP if self.x64 else X.UC_X86_REG_EIP)
        self.stop_reason = f"interrupt {intno} at {pc:#x} (an exception the emulation does not dispatch)"
        uc.emu_stop()

    def _on_cpuid(self, uc, _):
        leaf, sub = uc.reg_read(X.UC_X86_REG_EAX) & 0xFFFFFFFF, uc.reg_read(X.UC_X86_REG_ECX) & 0xFFFFFFFF
        if self.cpuid == "host":
            # this machine's processor, read on the processor the emulated thread is bound to (the APIC id in
            # EBX differs per core): what the program, run here, would get
            from .emu import host_cpuid
            r = list(_on_core(self.affinity, lambda: host_cpuid(leaf, sub)))
        elif 0x40000000 <= leaf < 0x50000000:
            r = [0, 0, 0, 0]
        else:
            if not hasattr(self, "_cpu"):
                self._cpu = Uc(UC_ARCH_X86, UC_MODE_64 if self.x64 else UC_MODE_32)
                self._cpu.ctl_set_cpu_model(uc.ctl_get_cpu_model())
                self._cpu.mem_map(0x1000, PAGE)
                self._cpu.mem_write(0x1000, bytes((0x0F, 0xA2)))
            cpu = self._cpu
            cpu.reg_write(X.UC_X86_REG_CR4, uc.reg_read(X.UC_X86_REG_CR4))
            cpu.reg_write(X.UC_X86_REG_EAX, leaf)
            cpu.reg_write(X.UC_X86_REG_ECX, sub)
            cpu.emu_start(0x1000, 0x1002, count=1)
            r = [cpu.reg_read(x) & 0xFFFFFFFF for x in (X.UC_X86_REG_EAX, X.UC_X86_REG_EBX, X.UC_X86_REG_ECX,
                                                       X.UC_X86_REG_EDX)]
            if leaf == 1:
                r[2] &= ~(1 << 31)
        self.events.append({"event": "cpuid", "leaf": hex(leaf), "affinity": hex(self.affinity)}) if self.trace else None
        regs = (X.UC_X86_REG_RAX, X.UC_X86_REG_RBX, X.UC_X86_REG_RCX, X.UC_X86_REG_RDX) if self.x64 else \
               (X.UC_X86_REG_EAX, X.UC_X86_REG_EBX, X.UC_X86_REG_ECX, X.UC_X86_REG_EDX)
        for reg, v in zip(regs, r):
            uc.reg_write(reg, v)
        return True

    # calling conventions

    def reg(self, name):
        return self.uc.reg_read(getattr(X, "UC_X86_REG_" + name.upper()))

    def setreg(self, name, v):
        self.uc.reg_write(getattr(X, "UC_X86_REG_" + name.upper()), v)

    def args(self, n):
        """the n arguments of an API entered by `call` (x64 MS ABI / x86 stdcall)"""
        if self.x64:
            regs = [self.reg("rcx"), self.reg("rdx"), self.reg("r8"), self.reg("r9")]
            sp = self.reg("rsp")
            return (regs + [self.rdp(sp + 0x28 + 8 * i) for i in range(max(0, n - 4))])[:n]
        sp = self.reg("esp")
        return [self.rdp(sp + 4 + 4 * i) for i in range(n)]

    def ret(self, value, nargs):
        """returns from the API: the result, the return address popped (with the arguments on x86)"""
        if self.x64:
            sp = self.reg("rsp")
            self.setreg("rax", value & 0xFFFFFFFFFFFFFFFF)
            self.setreg("rsp", sp + 8)
            self.setreg("rip", self.rdp(sp))
        else:
            sp = self.reg("esp")
            self.setreg("eax", value & 0xFFFFFFFF)
            self.setreg("esp", sp + 4 + 4 * nargs)
            self.setreg("eip", self.rdp(sp))

    def _on_api(self, uc, address, size, _):
        api = self.api_at.get(address)
        if self.probe is not None:
            # probing a call site (unpack.py's import recovery): the API reached is the answer, nothing runs
            self.probe["api"] = api
            self.probe["address"] = address
            self.probe["return"] = self.rdp(self.reg("rsp" if self.x64 else "esp"))
            uc.emu_stop()
            return
        if api is None:
            self.stop_reason = f"execution inside a system DLL at {address:#x} (not at an export)"
            uc.emu_stop()
            return
        module, name = api
        self.api_calls += 1
        if self.api_calls > self.max_api_calls:
            self.stop_reason = "too many API calls"
            uc.emu_stop()
            return
        handler = getattr(self, "api_" + name, None)
        if handler is None and name.startswith("Zw"):
            handler = getattr(self, "api_Nt" + name[2:], None)
        if handler is None and name[:2] in ("Nt", "Zw") and self.x64 is not None:
            handler = self._syscall_handler(name)
        if handler is None:
            self.events.append({"event": "unhandled API", "api": f"{module}!{name}"})
            self.stop_reason = f"unhandled API {module}!{name}"
            uc.emu_stop()
            return
        nargs = handler.__code__.co_argcount - 1
        args = self.args(nargs)
        if self.trace:
            caller = self.rdp(self.reg("rsp" if self.x64 else "esp"))
            self.events.append({"event": "api", "api": f"{module}!{name}", "args": [hex(x) for x in args],
                                "from": hex(caller)})
        try:
            result = handler(*args)
        except Stop as e:
            self.stop_reason = str(e)
            uc.emu_stop()
            return
        self.ret(result if result is not None else 0, nargs)

    def _syscall_handler(self, name):
        h = getattr(self, "nt_" + name[2:], None)
        return h

    def _on_syscall(self, uc, _):
        """x64 `syscall`: number in eax, arguments in r10, rdx, r8, r9, then the stack"""
        number = self.reg("rax") & 0xFFFFFFFF
        name = self.syscalls.get(number, f"syscall#{number:#x}")
        h = self._syscall_handler(name)
        self.events.append({"event": "direct syscall", "name": name})
        if h is None:
            self.stop_reason = f"unhandled direct system call {name}"
            uc.emu_stop()
            return
        n = h.__code__.co_argcount - 1
        sp = self.reg("rsp")
        a = [self.reg("r10"), self.reg("rdx"), self.reg("r8"), self.reg("r9")] + \
            [self.rdp(sp + 0x28 + 8 * i) for i in range(max(0, n - 4))]
        try:
            self.setreg("rax", (h(*a[:n]) or 0) & 0xFFFFFFFF)
        except Stop as e:
            self.stop_reason = str(e)
            uc.emu_stop()

    def _on_gateway(self, uc, address, size, _):
        """x86: the WOW64 gateway (call fs:[0xC0] / [Wow64Transition]): number in eax, arguments after two
        return addresses (the gateway's, the stub's)"""
        number = self.reg("eax")
        name = self.syscalls.get(number, f"syscall#{number:#x}")
        h = self._syscall_handler(name)
        self.events.append({"event": "direct syscall", "name": name})
        if h is None:
            self.stop_reason = f"unhandled direct system call {name}"
            uc.emu_stop()
            return
        n = h.__code__.co_argcount - 1
        sp = self.reg("esp")
        a = [self.rdp(sp + 8 + 4 * i) for i in range(n)]
        try:
            self.setreg("eax", (h(*a) or 0) & 0xFFFFFFFF)
        except Stop as e:
            self.stop_reason = str(e)
            uc.emu_stop()
            return
        self.setreg("esp", sp + 4)
        self.setreg("eip", self.rdp(sp))

    # ---- running ----

    def run(self, max_instructions=0, timeout_s=0):
        uc = self.uc
        sp = self.stack + self.stack_size - 0x1000
        exit_stub = self.alloc(PAGE, "exit")
        uc.mem_write(exit_stub, b"\xF4")
        self.exit_stub = exit_stub
        uc.hook_add(UC_HOOK_CODE, self._on_exit_stub, None, exit_stub, exit_stub)
        entry = self.image + self.pe.entry_rva
        if self.x64:
            sp &= ~0xF
            sp -= 8
            self.wrp(sp, exit_stub)
            self.setreg("rsp", sp)
            self.setreg("rcx", self.peb)  # the process start passes the PEB
            self.setreg("rdx", entry)
        else:
            sp &= ~0xF
            sp -= 4
            self.wrp(sp + 4, self.peb)
            self.wrp(sp, exit_stub)
            self.setreg("esp", sp)
        uc.reg_write(X.UC_X86_REG_EFLAGS, 0x202)
        try:
            uc.emu_start(entry, 0, timeout=timeout_s * 1_000_000, count=max_instructions)
        except UcError as e:
            if not self.stop_reason:
                self.stop_reason = f"fault: {e}"
        if not self.stop_reason:
            self.stop_reason = "the emulation ended (time or instruction limit)"
        return self.oep is not None

    def _on_exit_stub(self, uc, address, size, _):
        self.stop_reason = "the entry point returned before the program's code ran"
        uc.emu_stop()

    # ---- APIs (the names are the exports'; the arguments, those of the API) ----

    def _handle(self, obj):
        h = self.next_handle
        self.next_handle += 4
        self.handles[h] = obj
        return h

    # kernel32 / kernelbase
    def api_GetModuleHandleA(self, name):
        return self._module_handle(self.cstr(name))

    def api_GetModuleHandleW(self, name):
        return self._module_handle(self.cstr(name, True))

    def _module_handle(self, name):
        if name is None:
            return self.image
        key = name.lower()
        if not key.endswith(".dll") and not key.endswith(".exe"):
            key += ".dll"
        if key == os.path.basename(self.path).lower():
            return self.image
        m = self.modules.get(key)
        if not m:
            self.last_error = 126
        return m["base"] if m else 0

    def api_GetModuleHandleExW(self, flags, name, out):
        h = self.image if not name or flags & 4 else self._module_handle(self.cstr(name, True))
        self.wrp(out, h)
        return 1 if h else 0

    def api_LoadLibraryA(self, name):
        return self._load(self.cstr(name))

    def api_LoadLibraryW(self, name):
        return self._load(self.cstr(name, True))

    def api_LoadLibraryExA(self, name, file, flags):
        return self._load(self.cstr(name))

    def api_LoadLibraryExW(self, name, file, flags):
        return self._load(self.cstr(name, True))

    def _load(self, name):
        m = self.load_module(os.path.basename(name or ""))
        self.events.append({"event": "LoadLibrary", "name": name, "ok": bool(m)})
        return m["base"] if m else 0

    def _module_at(self, base):
        for m in self.modules.values():
            if m["base"] == base:
                return m
        return None

    def api_GetProcAddress(self, module, name):
        m = self._module_at(module)
        fn = name if name < 0x10000 else self.cstr(name)
        addr = self.resolve(m, fn) if m else 0
        self.events.append({"event": "GetProcAddress", "module": m["name"] if m else hex(module), "name": fn,
                            "address": hex(addr)})
        return addr

    def api_VirtualAlloc(self, addr, size, type_, protect):
        if addr and (addr & ~0xFFF) in self.regions or (addr and not self.is_free(addr & ~0xFFF, align(size))):
            return addr  # committing reserved memory: it is mapped already
        return self.alloc(size, "private", at=addr or None, protect=protect)

    def api_VirtualFree(self, addr, size, type_):
        return 1

    def api_VirtualProtect(self, addr, size, protect, old):
        if old:
            self.wr32(old, 0x40)
        return 1

    def api_VirtualQuery(self, addr, info, length):
        return self._query(addr, info)

    def _query(self, addr, info):
        for b, e, _ in self.uc.mem_regions():
            if b <= addr <= e:
                base, size = b, e - b + 1
                kind = 0x1000000 if self.image <= addr < self.image_end or any(
                    m["base"] <= addr < m["base"] + m["size"] for m in self.modules.values()) else 0x20000
                if self.x64:
                    self.uc.mem_write(info, struct.pack("<QQIIQIII", addr & ~0xFFF, base, 0x40, 0, base + size - (addr & ~0xFFF),
                                                        0x1000, 0x40, kind))
                    return 48
                self.uc.mem_write(info, struct.pack("<IIIIIII", addr & ~0xFFF, base, 0x40, base + size - (addr & ~0xFFF),
                                                    0x1000, 0x40, kind))
                return 28
        return 0

    def api_GetModuleFileNameW(self, module, buf, size):
        name = self.path if not module or module == self.image else (self._module_at(module) or {}).get("path", "")
        data = name.encode("utf-16-le")[:max(0, size - 1) * 2] + b"\0\0"
        self.uc.mem_write(buf, data)
        return len(data) // 2 - 1

    def api_GetModuleFileNameA(self, module, buf, size):
        name = self.path if not module or module == self.image else (self._module_at(module) or {}).get("path", "")
        data = name.encode("latin-1", "replace")[:max(0, size - 1)] + b"\0"
        self.uc.mem_write(buf, data)
        return len(data) - 1

    def api_GetCurrentProcess(self):
        return (1 << (8 * self.ps)) - 1

    def api_GetCurrentThread(self):
        return (1 << (8 * self.ps)) - 2

    def api_GetCurrentProcessId(self):
        return 0x1000

    def api_GetCurrentThreadId(self):
        return 0x1004

    def api_GetLastError(self):
        return self.last_error

    def api_SetLastError(self, code):
        self.last_error = code

    def api_IsDebuggerPresent(self):
        return 0

    def api_CheckRemoteDebuggerPresent(self, process, out):
        self.wr32(out, 0)
        return 1

    def api_GetTickCount(self):
        self.tick += 16
        return self.tick

    def api_GetTickCount64(self):
        self.tick += 16
        return self.tick

    def api_QueryPerformanceCounter(self, out):
        self.tick += 1000
        self.uc.mem_write(out, struct.pack("<Q", self.tick))
        return 1

    def api_QueryPerformanceFrequency(self, out):
        self.uc.mem_write(out, struct.pack("<Q", 10_000_000))
        return 1

    def api_GetSystemTimeAsFileTime(self, out):
        self.uc.mem_write(out, struct.pack("<Q", 133_000_000_000_000_000 + self.tick))

    def api_GetSystemInfo(self, out):
        self._system_info(out)

    def api_GetNativeSystemInfo(self, out):
        self._system_info(out)

    def _system_info(self, out):
        if self.x64:
            data = struct.pack("<HHIQQQIIIHH", 9, 0, PAGE, 0x10000, 0x7FFFFFFEFFFF, 0xF, 4, 8664, 0x10000, 6, 0)
        else:
            data = struct.pack("<HHIIIIIIIHH", 0, 0, PAGE, 0x10000, 0x7FFEFFFF, 0xF, 4, 586, 0x10000, 6, 0)
        self.uc.mem_write(out, data)

    def api_CloseHandle(self, h):
        return 1 if self.handles.pop(h, None) is not None else 0

    def api_ExitProcess(self, code):
        raise Stop(f"ExitProcess({code})")

    def api_MessageBoxA(self, hwnd, text, caption, kind):
        self.events.append({"event": "MessageBox", "text": self.cstr(text), "caption": self.cstr(caption)})
        return 1

    def api_MessageBoxW(self, hwnd, text, caption, kind):
        self.events.append({"event": "MessageBox", "text": self.cstr(text, True), "caption": self.cstr(caption, True)})
        return 1

    def api_GetCommandLineW(self):
        return self.new_str(f'"{self.path}"')

    def api_GetCommandLineA(self):
        return self.new_str(f'"{self.path}"', wide=False)

    def api_GetProcessHeap(self):
        return self.rdp(self.peb + (0x30 if self.x64 else 0x18))

    def api_HeapAlloc(self, heap, flags, size):
        return self.heap(size)

    def api_RtlAllocateHeap(self, heap, flags, size):
        return self.heap(size)

    def api_HeapFree(self, heap, flags, mem):
        return 1

    def api_RtlFreeHeap(self, heap, flags, mem):
        return 1

    def api_FlushInstructionCache(self, process, addr, size):
        return 1

    def api_OutputDebugStringA(self, s):
        pass

    def api_OutputDebugStringW(self, s):
        pass

    def api_Sleep(self, ms):
        pass

    def api_GetVersion(self):
        major, minor, build = self.version
        return major | (minor << 8) | (build << 16)

    # files: the program's own file (protectors check it), any existing file read-only

    def _open(self, path):
        if not path or not os.path.isfile(path):
            self.last_error = 2
            return None
        with open(path, "rb") as f:
            data = f.read()
        self.events.append({"event": "open file", "path": path})
        return self._handle({"file": path, "data": data, "pos": 0})

    def api_CreateFileW(self, name, access, share, sa, disp, flags, template):
        h = self._open(self.cstr(name, True))
        return h if h is not None else (1 << (8 * self.ps)) - 1

    def api_CreateFileA(self, name, access, share, sa, disp, flags, template):
        h = self._open(self.cstr(name))
        return h if h is not None else (1 << (8 * self.ps)) - 1

    def api_ReadFile(self, h, buf, size, read, overlapped):
        f = self.handles.get(h)
        if not f or "data" not in f:
            return 0
        chunk = f["data"][f["pos"]:f["pos"] + size]
        self.uc.mem_write(buf, chunk)
        f["pos"] += len(chunk)
        if read:
            self.wr32(read, len(chunk))
        return 1

    def api_GetFileSize(self, h, high):
        f = self.handles.get(h)
        if high:
            self.wr32(high, 0)
        return len(f["data"]) if f and "data" in f else 0xFFFFFFFF

    def api_GetFileSizeEx(self, h, out):
        f = self.handles.get(h)
        self.uc.mem_write(out, struct.pack("<Q", len(f["data"]) if f else 0))
        return 1 if f else 0

    def api_SetFilePointer(self, h, low, high, method):
        f = self.handles.get(h)
        if not f:
            return 0xFFFFFFFF
        base = {0: 0, 1: f["pos"], 2: len(f["data"])}[method]
        f["pos"] = base + (low if low < 0x80000000 else low - (1 << 32))
        return f["pos"]

    def api_CreateFileMappingW(self, h, sa, protect, high, low, name):
        f = self.handles.get(h)
        return self._handle({"mapping": f}) if f else 0

    def api_CreateFileMappingA(self, h, sa, protect, high, low, name):
        return self.api_CreateFileMappingW(h, sa, protect, high, low, name)

    def api_MapViewOfFile(self, h, access, high, low, size):
        m = self.handles.get(h)
        if not m or "mapping" not in m:
            return 0
        data = m["mapping"]["data"]
        base = self.alloc(len(data), "mapped")
        self.uc.mem_write(base, data)
        return base

    def api_UnmapViewOfFile(self, addr):
        return 1

    # ntdll (also reached as direct system calls: nt_*)

    def api_RtlInitUnicodeString(self, dst, src):
        s = self.cstr(src, True) or ""
        n = len(s) * 2
        self.uc.mem_write(dst, struct.pack("<HH", n, n + 2 if src else 0))
        self.wrp(dst + (8 if self.x64 else 4), src)

    def api_RtlInitAnsiString(self, dst, src):
        s = self.cstr(src) or ""
        self.uc.mem_write(dst, struct.pack("<HH", len(s), len(s) + 1 if src else 0))
        self.wrp(dst + (8 if self.x64 else 4), src)

    def api_LdrLoadDll(self, path, flags, name, out):
        base = self._load(self.ustr(name))
        if out:
            self.wrp(out, base)
        return STATUS_SUCCESS if base else 0xC0000135

    def api_LdrGetDllHandle(self, path, flags, name, out):
        base = self._module_handle(self.ustr(name))
        if out:
            self.wrp(out, base)
        return STATUS_SUCCESS if base else 0xC0000135

    def api_LdrGetProcedureAddress(self, module, name, ordinal, out):
        m = self._module_at(module)
        fn = None
        if name:
            n = struct.unpack("<H", self.rd(name, 2))[0]
            fn = self.rd(self.rdp(name + (8 if self.x64 else 4)), n).decode("latin-1")
        addr = self.resolve(m, fn if fn else ordinal) if m else 0
        if out:
            self.wrp(out, addr)
        return STATUS_SUCCESS if addr else 0xC0000139

    def nt_QueryInformationProcess(self, process, klass, info, length, out_len):
        # the debugging classes say: not debugged
        values = {7: 0, 0x1E: None, 0x1F: 1, 0: None}
        if klass == 0x1E:
            self.wrp(info, 0)
            return STATUS_PORT_NOT_SET
        if klass == 0:  # ProcessBasicInformation
            if self.x64:
                # ExitStatus, PebBaseAddress, AffinityMask (4 processors), BasePriority, pid, parent pid
                self.uc.mem_write(info, struct.pack("<QQQQQQ", 0x103, self.peb, self.all_cpus, 8, 0x1000, 0x800))
                n = 48
            else:
                self.uc.mem_write(info, struct.pack("<IIIIII", 0x103, self.peb, self.all_cpus, 8, 0x1000, 0x800))
                n = 24
            if out_len:
                self.wr32(out_len, n)
            return STATUS_SUCCESS
        if klass in values:
            v = values[klass]
            if klass == 0x1F:
                self.wr32(info, v)
            else:
                self.wrp(info, v)
            if out_len:
                self.wr32(out_len, 4 if klass == 0x1F else self.ps)
            return STATUS_SUCCESS
        self.events.append({"event": "NtQueryInformationProcess", "class": klass})
        return STATUS_INVALID_PARAMETER

    def nt_SetInformationThread(self, thread, klass, info, length):
        if klass == 4:  # ThreadAffinityMask: the processors CPUID will be read on
            mask = self.rdp(info) if info else 0
            if not mask or mask & ~self.all_cpus:
                return STATUS_INVALID_PARAMETER
            self.affinity = mask
        return STATUS_SUCCESS

    def nt_QueryInformationThread(self, thread, klass, info, length, out_len):
        if klass == 0:  # ThreadBasicInformation: its TEB, its ids
            if self.x64:
                data = struct.pack("<IIQQQQiI", 0x103, 0, self.teb, 0x1000, 0x1004, self.affinity, 8, 8)
            else:
                data = struct.pack("<IIIIIiI", 0x103, self.teb, 0x1000, 0x1004, self.affinity, 8, 8)
            self.uc.mem_write(info, data[:length])
            if out_len:
                self.wr32(out_len, len(data))
            return STATUS_SUCCESS
        self.events.append({"event": "NtQueryInformationThread", "class": klass})
        return STATUS_INVALID_PARAMETER

    def nt_QuerySystemInformation(self, klass, info, length, out_len):
        if klass == 0x23:  # SystemKernelDebuggerInformation: none
            self.uc.mem_write(info, b"\x00\x01")
            if out_len:
                self.wr32(out_len, 2)
            return STATUS_SUCCESS
        self.events.append({"event": "NtQuerySystemInformation", "class": klass})
        return STATUS_INVALID_PARAMETER

    def nt_Close(self, h):
        return STATUS_SUCCESS if self.handles.pop(h, None) is not None else STATUS_INVALID_HANDLE

    def nt_RaiseHardError(self, status, n, mask, params, options, response):
        # VMProtect's demo notice: answered OK
        texts = []
        for i in range(min(n, 4)):
            if mask & (1 << i):
                texts.append(self.ustr(self.rdp(params + self.ps * i)))
        self.events.append({"event": "hard error (message box)", "status": hex(status), "text": texts})
        if response:
            self.wr32(response, 6)  # ResponseOk
        return STATUS_SUCCESS

    def nt_ProtectVirtualMemory(self, process, base_ptr, size_ptr, protect, old):
        if old:
            self.wr32(old, 0x40)
        return STATUS_SUCCESS

    def nt_AllocateVirtualMemory(self, process, base_ptr, zero_bits, size_ptr, type_, protect):
        want = self.rdp(base_ptr)
        size = self.rdp(size_ptr)
        if want and not self.is_free(want & ~0xFFF, align(size)):
            return STATUS_SUCCESS
        a = self.alloc(size, "private", at=want or None, protect=protect)
        self.wrp(base_ptr, a)
        self.wrp(size_ptr, align(size))
        return STATUS_SUCCESS

    def nt_FreeVirtualMemory(self, process, base_ptr, size_ptr, type_):
        return STATUS_SUCCESS

    def nt_QueryVirtualMemory(self, process, addr, klass, info, length, out_len):
        if klass != 0:
            return STATUS_INVALID_PARAMETER
        n = self._query(addr, info)
        if out_len:
            self.wrp(out_len, n)
        return STATUS_SUCCESS if n else STATUS_INVALID_PARAMETER

    def nt_TerminateProcess(self, process, status):
        if process in (0, (1 << (8 * self.ps)) - 1):
            raise Stop(f"NtTerminateProcess({status:#x})")
        return STATUS_SUCCESS

    def nt_YieldExecution(self):
        return STATUS_SUCCESS

    def nt_DelayExecution(self, alertable, interval):
        self.tick += 16
        return STATUS_SUCCESS

    def nt_QueryPerformanceCounter(self, counter, freq):
        self.tick += 1000
        if counter:
            self.uc.mem_write(counter, struct.pack("<Q", self.tick))
        if freq:
            self.uc.mem_write(freq, struct.pack("<Q", 10_000_000))
        return STATUS_SUCCESS

    def _object_path(self, attrs):
        """the path of an OBJECT_ATTRIBUTES, as a Win32 path"""
        name = self.rdp(attrs + (0x10 if self.x64 else 0x08))
        path = self.ustr(name) or ""
        for prefix in ("\\??\\", "\\\\?\\"):
            if path.startswith(prefix):
                path = path[len(prefix):]
        return path

    def nt_OpenFile(self, out, access, attrs, iosb, share, options):
        h = self._open(self._object_path(attrs))
        if h is None:
            return STATUS_OBJECT_NAME_NOT_FOUND
        self.wrp(out, h)
        return STATUS_SUCCESS

    def nt_CreateFile(self, out, access, attrs, iosb, alloc, attributes, share, disposition, options, ea, ea_len):
        return self.nt_OpenFile(out, access, attrs, iosb, share, options)

    def nt_ReadFile(self, h, event, apc, ctx, iosb, buf, length, offset, key):
        f = self.handles.get(h)
        if not f or "data" not in f:
            return STATUS_INVALID_HANDLE
        if offset:
            f["pos"] = struct.unpack("<Q", self.rd(offset, 8))[0]
        chunk = f["data"][f["pos"]:f["pos"] + length]
        self.uc.mem_write(buf, chunk)
        f["pos"] += len(chunk)
        if iosb:
            self.wrp(iosb, 0)
            self.wrp(iosb + self.ps, len(chunk))
        return STATUS_SUCCESS

    def nt_QueryInformationFile(self, h, iosb, info, length, klass):
        f = self.handles.get(h)
        if not f or "data" not in f:
            return STATUS_INVALID_HANDLE
        if klass == 5:  # FileStandardInformation
            n = len(f["data"])
            self.uc.mem_write(info, struct.pack("<QQIBB", align(n), n, 1, 0, 0))
            return STATUS_SUCCESS
        return STATUS_INVALID_PARAMETER

    def nt_CreateSection(self, out, access, attrs, size, protect, attributes, file):
        f = self.handles.get(file)
        if not f:
            return STATUS_INVALID_HANDLE
        self.wrp(out, self._handle({"mapping": f}))
        return STATUS_SUCCESS

    def nt_MapViewOfSection(self, section, process, base_ptr, zero, commit, offset, size_ptr, inherit, type_, protect):
        m = self.handles.get(section)
        if not m or "mapping" not in m:
            return STATUS_INVALID_HANDLE
        data = m["mapping"]["data"]
        base = self.alloc(len(data), "mapped")
        self.uc.mem_write(base, data)
        self.wrp(base_ptr, base)
        if size_ptr:
            self.wrp(size_ptr, align(len(data)))
        return STATUS_SUCCESS

    def nt_UnmapViewOfSection(self, process, base):
        return STATUS_SUCCESS


# the ntdll functions answered as APIs are the system calls' handlers too
for _name in [n for n in dir(Process) if n.startswith("nt_")]:
    setattr(Process, "api_Nt" + _name[3:], getattr(Process, _name))
