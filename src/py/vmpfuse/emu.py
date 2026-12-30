"""Unicorn side of the dynamic engine: maps a PE image, calls one of its functions and streams the execution.

Every executed instruction becomes a Step (address, bytes, registers before it, memory it read) handed to a
callback as soon as the instruction has completed, which is the bridge to the symbolic replay (symbolic.py): Triton
sees the same instruction with the same concrete state Unicorn had, one instruction behind. The same stream can be
written as a trace file in vmp-devirt's format (mr / r / i lines), and such files can be replayed without Unicorn.

Memory comes either from the PE file, mapped at its preferred base (no relocation needed), or from a snapshot of
the running program (snapshot.py): the image at its real base, already unpacked, plus the memory the protection's
loader allocated, which packed VMProtect programs need. Calls out of the image return 0 and are recorded in
RunResult.api_calls: the file's imports point at one-byte `ret` stubs, and any other fetch outside the mapped memory
(a DLL in a snapshot) gets a page of `ret` on demand. On x86 a stub pops nothing (cdecl) unless the caller gives the
API's argument bytes in `stdcall`. A TEB / PEB pair of zeroed pages sits behind GS (x64) / FS (x86, a GDT segment).
"""

import struct
from dataclasses import dataclass, field

from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_32, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, \
    UC_HOOK_MEM_UNMAPPED, UC_HOOK_INSN, UC_PROT_ALL, UC_MEM_FETCH_UNMAPPED
from unicorn import x86_const as X

REGS64 = ["rax", "rbx", "rcx", "rdx", "rdi", "rsi", "rbp", "rsp",
          "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
REGS32 = ["eax", "ebx", "ecx", "edx", "edi", "esi", "ebp", "esp"]

STACK_SIZE = 0x00200000
# the emulator's own areas, in this order, 16 MiB apart: stack, buffers, stubs, TEB / PEB / GDT, sentinel
AREA_NAMES = ("stack", "buffer", "stub", "teb", "sentinel")
AREA_CANDIDATES = (0x70000000, 0x10000000, 0x20000000, 0x30000000, 0x50000000, 0x60000000, 0x7A000000)


@dataclass
class Step:
    __slots__ = ("addr", "code", "regs", "reads", "api", "writes")
    addr: int
    code: bytes
    regs: tuple          # REGS64 / REGS32 order, before the instruction
    reads: list          # (address, size, bytes) read by the instruction
    api: str             # the call out this stub stands for, or None
    writes: list         # (address, size) written by the instruction (emulated runs; empty from trace files)


@dataclass
class RunResult:
    reason: str                      # "returned", "max-steps", "fault: ..."
    steps: int = 0
    retval: int = 0
    api_calls: list = field(default_factory=list)


def _align(v, a=0x1000):
    return (v + a - 1) & ~(a - 1)


def _os_version():
    """(major, minor, build) of this Windows, %VMPFUSE_OS_BUILD% overriding the build"""
    import os
    import sys
    major, minor, build = 10, 0, 19045
    if hasattr(sys, "getwindowsversion"):
        v = sys.getwindowsversion()
        major, minor, build = v.major, v.minor, v.build
    if os.environ.get("VMPFUSE_OS_BUILD"):
        build = int(os.environ["VMPFUSE_OS_BUILD"])
    return major, minor, build


_cpuid_fn = None


def host_cpuid(leaf, subleaf=0):
    """CPUID of the host processor (x64 Windows, a 26-byte routine run through ctypes), or None"""
    global _cpuid_fn
    if _cpuid_fn is None:
        import ctypes
        import struct as _s
        try:
            if _s.calcsize("P") != 8:
                raise OSError("64-bit Python only")
            k32 = ctypes.windll.kernel32
            k32.VirtualAlloc.restype = ctypes.c_void_p
            k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
            # push rbx; mov eax, ecx; mov ecx, edx; cpuid; mov [r8], eax / ebx / ecx / edx; pop rbx; ret
            code = bytes.fromhex("5389C889D10FA2418900418958044189480841895" "00C5BC3")
            mem = k32.VirtualAlloc(None, 0x1000, 0x3000, 0x40)
            ctypes.memmove(mem, code, len(code))
            _cpuid_fn = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p)(mem)
        except Exception:
            _cpuid_fn = False
    if not _cpuid_fn:
        return None
    import ctypes
    out = (ctypes.c_uint32 * 4)()
    _cpuid_fn(leaf & 0xFFFFFFFF, subleaf & 0xFFFFFFFF, ctypes.addressof(out))
    return tuple(out)


def capture_cpuid_map():
    """The host's CPUID over the leaves VMProtect reads, as {"leaf:sub": [a, b, c, d]} (host-independent replay),
    or None off a real x64 Windows processor. Stored in a snapshot so it replays the same on any machine or OS."""
    if host_cpuid(0) is None:
        return None
    leaves = list(range(0x00, 0x21)) + list(range(0x40000000, 0x40000011)) + list(range(0x80000000, 0x80000021))
    m = {}
    for leaf in leaves:
        r = host_cpuid(leaf, 0)
        if r is not None:
            m[f"{leaf}:0"] = list(r)
    return m


class Emulator:
    def __init__(self, pe, stdcall=None, snapshot=None, cpuid=None):
        """pe: vmpfuse.pe.PE (from the file, or the snapshot's dump); snapshot: (meta, [(addr, bytes)]) or None"""
        self.pe = pe
        self.x64 = pe.pe64
        self.ps = pe.ptr_size
        self.regnames = REGS64 if self.x64 else REGS32
        self.stdcall = stdcall or {}
        self.snapshot = snapshot
        # "host" for a native snapshot, "clean" otherwise (see call())
        meta = snapshot[0] if snapshot else {}
        self.cpuid = cpuid or meta.get("cpuid") or ("host" if snapshot and not meta.get("emulated") else "clean")
        # CPUID the snapshot was captured with (if recorded): replayed verbatim, so a snapshot made on one machine
        # devirtualizes the same on any machine or OS, even where the real processor cannot be queried (Linux).
        cm = meta.get("cpuid_map")
        self.cpuid_map = {tuple(int(x, 0) for x in k.split(":")): tuple(v) for k, v in cm.items()} if cm else None
        self._uc_regs = [getattr(X, "UC_X86_REG_" + r.upper()) for r in self.regnames]
        self.stubs = {}       # stub address -> "dll!name"
        self.ret_pages = set()
        self.areas = self._place_areas()

    def _place_areas(self):
        """the emulator's areas, clear of the image and of the snapshot's regions"""
        taken = [(self.pe.image_base, self.pe.image_base + _align(self.pe.size_of_image))]
        if self.snapshot:
            taken += [(a, a + _align(len(d))) for a, d in self.snapshot[1]]
        span = 0x01000000
        for base in AREA_CANDIDATES:
            lo, hi = base, base + span * len(AREA_NAMES)
            if all(hi <= a or lo >= b for a, b in taken):
                return {n: base + i * span for i, n in enumerate(AREA_NAMES)}
        raise RuntimeError("no free room for the emulator's stack and stubs below 4 GiB")

    @property
    def sentinel(self):
        return self.areas["sentinel"]

    @property
    def stack_top(self):
        return self.areas["stack"] + STACK_SIZE - 0x10000

    # ---- setup ----

    def _map_image(self, uc):
        pe = self.pe
        if self.snapshot:
            pages = {}
            for addr, data in self.snapshot[1]:
                for p in range(addr & ~0xFFF, _align(addr + len(data)), 0x1000):
                    pages[p] = True
            # map runs of contiguous pages, then write the regions
            run = None
            for p in sorted(pages):
                if run and p == run[1]:
                    run[1] += 0x1000
                else:
                    if run:
                        uc.mem_map(run[0], run[1] - run[0], UC_PROT_ALL)
                    run = [p, p + 0x1000]
            if run:
                uc.mem_map(run[0], run[1] - run[0], UC_PROT_ALL)
            for addr, data in self.snapshot[1]:
                uc.mem_write(addr, data)
            return  # the imports are resolved in the snapshot: calls out land on `ret` pages on demand
        size = _align(pe.size_of_image)
        uc.mem_map(pe.image_base, size, UC_PROT_ALL)
        uc.mem_write(pe.image_base, pe.data[:min(pe.size_of_headers, len(pe.data), size)])
        for s in pe.sections:
            raw = pe.data[s.raw:s.raw + min(s.rawsize, max(s.vsize, s.rawsize))]
            if raw and s.rva + len(raw) <= size:
                uc.mem_write(pe.image_base + s.rva, raw)
        # imports: one `ret` stub each
        stub_base = self.areas["stub"]
        uc.mem_map(stub_base, _align(max(16 * len(pe.imports), 1) + 16), UC_PROT_ALL)
        for i, imp in enumerate(pe.imports):
            stub = stub_base + 16 * i
            pops = self.stdcall.get(imp.name, 0) if not self.x64 else 0
            uc.mem_write(stub, b"\xC2" + struct.pack("<H", pops) if pops else b"\xC3")
            uc.mem_write(pe.image_base + imp.thunk_rva, stub.to_bytes(self.ps, "little"))
            self.stubs[stub] = f"{imp.dll}!{imp.name}"

    def _map_runtime(self, uc):
        stack, teb, sentinel = self.areas["stack"], self.areas["teb"], self.areas["sentinel"]
        uc.mem_map(stack, STACK_SIZE, UC_PROT_ALL)
        uc.mem_map(sentinel, 0x1000, UC_PROT_ALL)
        uc.mem_write(sentinel, b"\xF4")  # never executed: the run stops when it gets there
        # TEB (self pointer, stack bounds, PEB pointer), a zeroed PEB, and the x86 GDT
        uc.mem_map(teb, 0x3000, UC_PROT_ALL)
        peb = teb + 0x2000
        meta = self.snapshot[0] if self.snapshot else {}
        if meta.get("teb"):
            # the snapshot's own TEB / PEB (what the protection's loader saw), with the bounds of this stack
            teb, peb = meta["teb"], meta["peb"]
            if self.x64:
                uc.mem_write(teb + 0x08, struct.pack("<QQ", stack + STACK_SIZE, stack))
                uc.reg_write(X.UC_X86_REG_GS_BASE, teb)
                return
            uc.mem_write(teb + 0x04, struct.pack("<II", stack + STACK_SIZE, stack))
            self._load_gdt(uc, teb)
            return
        # The OS version in the PEB and KUSER_SHARED_DATA: VMProtect's VMs read OSBuildNumber (to pick the numbers
        # of the system calls it makes itself); with a zero build they take a different path and return garbage.
        major, minor, build = _os_version()
        kuser = 0x7FFE0000
        try:
            uc.mem_map(kuser, 0x1000, UC_PROT_ALL)
            uc.mem_write(kuser + 0x260, struct.pack("<I", build))          # NtBuildNumber
            uc.mem_write(kuser + 0x26C, struct.pack("<II", major, minor))  # NtMajorVersion, NtMinorVersion
        except UcError:
            pass  # a snapshot brought its own
        if self.x64:
            uc.mem_write(teb + 0x08, struct.pack("<QQ", stack + STACK_SIZE, stack))
            uc.mem_write(teb + 0x30, struct.pack("<Q", teb))
            uc.mem_write(teb + 0x60, struct.pack("<Q", peb))
            uc.mem_write(peb + 0x10, struct.pack("<Q", self.pe.image_base))
            uc.mem_write(peb + 0x118, struct.pack("<IIHHI", major, minor, build, 0, 2))  # ..., OSPlatformId
            uc.reg_write(X.UC_X86_REG_GS_BASE, teb)
        else:
            uc.mem_write(teb + 0x04, struct.pack("<II", stack + STACK_SIZE, stack))
            uc.mem_write(teb + 0x18, struct.pack("<I", teb))
            uc.mem_write(teb + 0x30, struct.pack("<I", peb))
            uc.mem_write(peb + 0x08, struct.pack("<I", self.pe.image_base))
            uc.mem_write(peb + 0xA4, struct.pack("<IIHHI", major, minor, build, 0, 2))
            self._load_gdt(uc, teb)

    def _load_gdt(self, uc, teb):
        """x86: 32-bit mode has no FS_BASE register in Unicorn: FS is a selector of a GDT data segment at the TEB"""
        gdt = self.areas["teb"] + 0x1000

        def entry(base, limit, access, flags):
            return (limit & 0xFFFF) | (base & 0xFFFFFF) << 16 | (access & 0xFF) << 40 | \
                   ((limit >> 16) & 0xF) << 48 | (flags & 0xF) << 52 | ((base >> 24) & 0xFF) << 56
        # index 1: the TEB (present, ring 0, data, read/write, accessed; 4 KiB granularity, 32-bit)
        uc.mem_write(gdt + 8, struct.pack("<Q", entry(teb, 0xF, 0x93, 0xC)))
        # index 2: the flat 4 GiB data segment for SS / DS / ES (with a GDT loaded they must be real
        # 32-bit segments, else the stack is addressed with 16 bits)
        uc.mem_write(gdt + 16, struct.pack("<Q", entry(0, 0xFFFFF, 0x93, 0xC)))
        uc.reg_write(X.UC_X86_REG_GDTR, (0, gdt, 24 - 1, 0))
        uc.reg_write(X.UC_X86_REG_FS, 1 << 3)
        for seg in (X.UC_X86_REG_SS, X.UC_X86_REG_DS, X.UC_X86_REG_ES):
            uc.reg_write(seg, 2 << 3)

    def layout_call(self, args, buffers):
        """Where the call's inputs live: returns (rsp at entry, {"reg": name} / {"mem": addr} per argument,
        buffer addresses). Buffers are placed one after another, 16-byte aligned."""
        buf_addrs, a = [], self.areas["buffer"]
        for b in buffers:
            buf_addrs.append(a)
            a = _align(a + len(b) + 1, 16)
        rsp = self.stack_top
        locs = []
        if self.x64:
            # Microsoft x64: rcx, rdx, r8, r9, then the stack above the 32-byte home area
            rsp -= 8 * max(4, len(args)) + 8
            rsp &= ~0xF
            rsp -= 8  # as after the `call`: rsp + 8 is 16-byte aligned
            for i in range(len(args)):
                locs.append({"reg": ["rcx", "rdx", "r8", "r9"][i]} if i < 4 else {"mem": rsp + 8 + 8 * i})
        else:
            # cdecl / stdcall: the arguments above the return address
            rsp -= 4 * len(args) + 4
            rsp &= ~0xF
            for i in range(len(args)):
                locs.append({"mem": rsp + 4 + 4 * i})
        return rsp, locs, buf_addrs

    # ---- run ----

    def call(self, start_va, args, buffers=(), on_step=None, max_steps=5_000_000):
        """Calls start_va(args...) with `args` as integers (an argument that is a buffer index is given as
        ("buf", i)); on_step(Step) gets every executed instruction. Returns a RunResult."""
        uc = Uc(UC_ARCH_X86, UC_MODE_64 if self.x64 else UC_MODE_32)
        self.stubs = {}
        self.ret_pages = set()
        self._map_image(uc)
        self._map_runtime(uc)
        sentinel = self.sentinel

        rsp, locs, buf_addrs = self.layout_call(args, buffers)
        if buffers:
            base = self.areas["buffer"]
            uc.mem_map(base, _align(buf_addrs[-1] + len(buffers[-1]) + 1 - base) + 0x1000, UC_PROT_ALL)
            for addr, b in zip(buf_addrs, buffers):
                uc.mem_write(addr, bytes(b) + b"\0")
        values = [buf_addrs[a[1]] if isinstance(a, tuple) else a for a in args]
        ps = self.ps
        uc.mem_write(rsp, sentinel.to_bytes(ps, "little"))
        for v, loc in zip(values, locs):
            if "reg" in loc:
                uc.reg_write(getattr(X, "UC_X86_REG_" + loc["reg"].upper()), v & ((1 << 64) - 1))
            else:
                uc.mem_write(loc["mem"], (v & ((1 << (8 * ps)) - 1)).to_bytes(ps, "little"))
        uc.reg_write(X.UC_X86_REG_RSP if self.x64 else X.UC_X86_REG_ESP, rsp)
        uc.reg_write(X.UC_X86_REG_EFLAGS, 0x202)  # user mode as Windows starts it (IF = 1), as the replay assumes

        result = RunResult("returned")
        state = {"pending": None, "steps": 0, "fault": None, "tsc": 0x1000000000}
        uc_regs = self._uc_regs
        pc_reg = X.UC_X86_REG_RIP if self.x64 else X.UC_X86_REG_EIP
        ret_reg = X.UC_X86_REG_RAX if self.x64 else X.UC_X86_REG_EAX

        def flush():
            p = state["pending"]
            if p is not None:
                state["pending"] = None
                if on_step:
                    on_step(p)

        def hook_code(uc, address, size, _):
            flush()
            if address == sentinel:
                uc.emu_stop()
                return
            state["steps"] += 1
            if state["steps"] > max_steps:
                result.reason = "max-steps"
                uc.emu_stop()
                return
            api = self.stubs.get(address)
            if api is None and (address & ~0xFFF) in self.ret_pages:
                api = f"extern@{address:#x}"
            if api:
                result.api_calls.append(api)
                uc.reg_write(ret_reg, 0)
            regs = tuple(uc.reg_read(r) for r in uc_regs)
            code = bytes(uc.mem_read(address, size))
            state["pending"] = Step(address, code, regs, [], api, [])
            if code[-2:] == b"\x0f\x31" and all(b in (0x66, 0xF2, 0xF3, 0x2E, 0x3E) or 0x40 <= b <= 0x4F for b in code[:-2]):
                # rdtsc: a time stamp that advances by a few cycles per read. Under emulation the real counter
                # races ahead between two reads, which VMProtect's VMs take for a debugger (they then leave to a
                # garbage address on purpose).
                state["tsc"] += 0x40
                uc.reg_write(ret_reg, state["tsc"] & 0xFFFFFFFF)
                uc.reg_write(X.UC_X86_REG_RDX if self.x64 else X.UC_X86_REG_EDX, state["tsc"] >> 32)
                uc.reg_write(pc_reg, address + size)

        def hook_read(uc, access, address, size, value, _):
            p = state["pending"]
            if p is not None:
                p.reads.append((address, size, bytes(uc.mem_read(address, size))))

        def hook_write(uc, access, address, size, value, _):
            p = state["pending"]
            if p is not None:
                p.writes.append((address, size))

        def hook_unmapped(uc, access, address, size, value, _):
            if access == UC_MEM_FETCH_UNMAPPED and self.snapshot:
                # a call out of the snapshot (a DLL): a page of `ret`, the call returns 0 (see hook_code)
                page = address & ~0xFFF
                try:
                    uc.mem_map(page, 0x1000, UC_PROT_ALL)
                    uc.mem_write(page, b"\xC3" * 0x1000)
                    self.ret_pages.add(page)
                    return True
                except UcError:
                    pass
            state["fault"] = f"unmapped access at {address:#x} (pc {uc.reg_read(pc_reg):#x})"
            return False

        uc.hook_add(UC_HOOK_CODE, hook_code)
        uc.hook_add(UC_HOOK_MEM_READ, hook_read)
        uc.hook_add(UC_HOOK_MEM_WRITE, hook_write)
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, hook_unmapped)
        # cpuid. VMProtect's VMs fold CPUID into their keys (the demo binds a program to its machine, and the
        # hypervisor bit is checked), so they must see what the protection's loader saw when it derived them:
        #   "clean": the emulated CPU with the hypervisor bit of leaf 1 cleared and the hypervisor leaves zeroed,
        #            as vmp-lazy-unpack answers while it runs the loader (files it unpacked, emulated snapshots);
        #   "host":  the real processor (native snapshots: the loader ran on it).
        side = {}

        def hook_cpuid(uc, _):
            leaf, sub = uc.reg_read(X.UC_X86_REG_EAX) & 0xFFFFFFFF, uc.reg_read(X.UC_X86_REG_ECX) & 0xFFFFFFFF
            stored = self.cpuid_map.get((leaf, sub)) or self.cpuid_map.get((leaf, 0)) if self.cpuid_map else None
            if stored is not None:
                r = stored
            elif self.cpuid == "host" and host_cpuid(0) is not None:
                r = host_cpuid(leaf, sub)
            elif 0x40000000 <= leaf < 0x50000000:
                r = (0, 0, 0, 0)
            else:
                if "uc" not in side:
                    side["uc"] = Uc(UC_ARCH_X86, UC_MODE_64 if self.x64 else UC_MODE_32)
                    side["uc"].ctl_set_cpu_model(uc.ctl_get_cpu_model())
                    side["uc"].mem_map(0x1000, 0x1000)
                    side["uc"].mem_write(0x1000, bytes((0x0F, 0xA2)))  # cpuid
                cpu = side["uc"]
                cpu.reg_write(X.UC_X86_REG_CR4, uc.reg_read(X.UC_X86_REG_CR4))
                cpu.reg_write(X.UC_X86_REG_EAX, leaf)
                cpu.reg_write(X.UC_X86_REG_ECX, sub)
                cpu.emu_start(0x1000, 0x1002, count=1)
                r = [cpu.reg_read(x) & 0xFFFFFFFF for x in (X.UC_X86_REG_EAX, X.UC_X86_REG_EBX, X.UC_X86_REG_ECX, X.UC_X86_REG_EDX)]
                if leaf == 1:
                    r[2] &= ~(1 << 31)
            out = (X.UC_X86_REG_RAX, X.UC_X86_REG_RBX, X.UC_X86_REG_RCX, X.UC_X86_REG_RDX) if self.x64 else                   (X.UC_X86_REG_EAX, X.UC_X86_REG_EBX, X.UC_X86_REG_ECX, X.UC_X86_REG_EDX)
            for reg, v in zip(out, r):
                uc.reg_write(reg, v)
            return True
        uc.hook_add(UC_HOOK_INSN, hook_cpuid, None, 1, 0, X.UC_X86_INS_CPUID)
        try:
            uc.emu_start(start_va, sentinel)
        except UcError as e:
            flush()
            result.reason = f"fault: {state['fault'] or e}"
        flush()
        result.steps = state["steps"]
        if result.reason == "returned" and uc.reg_read(pc_reg) != sentinel:
            result.reason = "stopped before returning"
        result.retval = uc.reg_read(ret_reg)
        if not self.x64:
            # edx:eax, for the functions that return 64 bits on x86 (the callers keep the bits they need)
            result.retval |= uc.reg_read(X.UC_X86_REG_EDX) << 32
        return result


# ---- vmp-devirt's trace format: "mr:addr:size:value", "r:<16 registers>", "i:addr:size:bytes" ----

class TraceWriter:
    def __init__(self, path):
        import gzip
        self.f = gzip.open(path, "wt") if str(path).endswith(".gz") else open(path, "w")

    def __call__(self, step):
        w = self.f.write
        for addr, size, data in step.reads:
            w(f"mr:{addr:#x}:{size}:{int.from_bytes(data, 'little'):#x}\n")
        w("r:" + ":".join(f"{v:#x}" for v in step.regs) + "\n")
        w(f"i:{step.addr:#x}:{len(step.code)}:{step.code.hex().upper()}\n")

    def close(self):
        self.f.close()


def read_trace(path):
    """Steps of a vmp-devirt trace file (plain or .gz); memory reads come before the registers and the instruction."""
    import gzip
    opener = gzip.open if str(path).endswith(".gz") else open
    reads, regs = [], ()
    with opener(path, "rt") as f:
        for line in f:
            parts = line.rstrip("\n").split(":")
            kind = parts[0]
            if kind == "mr":
                size = int(parts[2])
                reads.append((int(parts[1], 16), size, int(parts[3], 16).to_bytes(size, "little")))
            elif kind == "r":
                regs = tuple(int(v, 16) for v in parts[1:])
            elif kind == "i":
                yield Step(int(parts[1], 16), bytes.fromhex(parts[3]), regs, reads, None, [])
                reads = []
