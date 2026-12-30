"""Snapshot of a running protected program, for the dynamic engine.

A packed VMProtect program only becomes runnable after its loader has run: it unpacks the sections, rebuilds the
imports and allocates memory the VMs use later (pointers to it are stored in the VM's data). An image dumped by an
unpacker carries those pointers but not the memory behind them, so the VMs fault when emulated from the dump alone.

    vmpfuse snapshot <exe> [--wait-ms 2000] [--out file.snap] [-- program arguments]

starts the program (stdin a pipe, so a program waiting for input stays there), waits, suspends it, reads the main
module's image and every committed private region, then terminates it. The .snap file (a zip: regions.json and one
blob per region) is what `dyn --snapshot` emulates from: the image at its real base, already unpacked and relocated,
and the loader's allocations at their addresses. It also writes <out>.dump.exe, the in-memory image as a PE file
(raw offsets = rvas, ImageBase = the real base) for the static tools (`scan`, `vmenter`, `novmp`, `mog`).

Runs the program natively: only for programs one trusts (one's own test programs). Windows only.
"""

import ctypes
import ctypes.wintypes as W
import json
import os
import struct
import subprocess
import sys
import time
import zipfile

MEM_COMMIT, MEM_PRIVATE, MEM_IMAGE = 0x1000, 0x20000, 0x1000000
PAGE_NOACCESS, PAGE_GUARD = 0x01, 0x100


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_uint64), ("AllocationBase", ctypes.c_uint64),
                ("AllocationProtect", W.DWORD), ("PartitionId", W.WORD), ("RegionSize", ctypes.c_uint64),
                ("State", W.DWORD), ("Protect", W.DWORD), ("Type", W.DWORD)]


def _api():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    k32.VirtualQueryEx.argtypes = [W.HANDLE, ctypes.c_uint64, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    k32.ReadProcessMemory.argtypes = [W.HANDLE, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_size_t,
                                      ctypes.POINTER(ctypes.c_size_t)]
    ntdll.NtSuspendProcess.argtypes = [W.HANDLE]
    psapi.EnumProcessModulesEx.argtypes = [W.HANDLE, ctypes.POINTER(ctypes.c_uint64), W.DWORD,
                                           ctypes.POINTER(W.DWORD), W.DWORD]
    return k32, ntdll, psapi


def _read(k32, h, addr, size):
    buf = ctypes.create_string_buffer(size)
    n = ctypes.c_size_t(0)
    if not k32.ReadProcessMemory(h, addr, buf, size, ctypes.byref(n)):
        return None
    return buf.raw[:n.value]


def _message_box(title):
    """a visible dialog (#32770) titled `title` (case-insensitive) exists"""
    u = ctypes.windll.user32
    found = []

    @ctypes.WINFUNCTYPE(W.BOOL, W.HWND, W.LPARAM)
    def each(h, _):
        cls, text = ctypes.create_unicode_buffer(64), ctypes.create_unicode_buffer(260)
        u.GetClassNameW(h, cls, 64)
        u.GetWindowTextW(h, text, 260)
        if cls.value == "#32770" and text.value.lower() == title and u.IsWindowVisible(h):
            found.append(h)
        return True
    u.EnumWindows(each, 0)
    return bool(found)


def take(exe, args=(), wait_ms=2000, out=None, dialog_timeout=300):
    k32, ntdll, psapi = _api()
    out = os.path.abspath(out or os.path.splitext(exe)[0] + ".snap")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    exe = os.path.abspath(exe)
    p = subprocess.Popen([exe, *args], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(wait_ms / 1000)
        # VMProtect's demo shows "This application is protected with demo version of VMProtect" before the program
        # runs, as a system message box (csrss, a higher integrity level: no other program can press its OK
        # button). The loader has not finished then: wait for the user to close it, then for the program.
        title = os.path.basename(exe).lower()
        if _message_box(title):
            print(f"snapshot: click OK on the message box '{os.path.basename(exe)}' (VMProtect's demo notice); "
                  f"waiting up to {dialog_timeout} s", flush=True)
            t0 = time.time()
            while _message_box(title) and time.time() - t0 < dialog_timeout and p.poll() is None:
                time.sleep(0.5)
            if _message_box(title):
                raise RuntimeError("the message box was not closed")
            time.sleep(wait_ms / 1000)
        if p.poll() is not None:
            raise RuntimeError(f"the program exited (code {p.returncode}) before the snapshot: give it a way to "
                               "wait (an argument, input) or a shorter --wait-ms")
        h = int(p._handle)
        ntdll.NtSuspendProcess(h)

        # the main module: the first module (32-bit list for a WOW64 process, then the native one)
        base = 0
        for flag in (0x01, 0x02):
            mods = (ctypes.c_uint64 * 1)()
            need = W.DWORD(0)
            if psapi.EnumProcessModulesEx(h, mods, 8, ctypes.byref(need), flag) and need.value:
                base = mods[0]
                break
        if not base:
            raise RuntimeError("cannot find the main module")
        hdr = _read(k32, h, base, 0x1000)
        nt = struct.unpack_from("<I", hdr, 0x3C)[0]
        magic = struct.unpack_from("<H", hdr, nt + 24)[0]
        pe64 = magic == 0x20B
        size_of_image = struct.unpack_from("<I", hdr, nt + 24 + 56)[0]

        regions = []
        addr, mbi = 0, MEMORY_BASIC_INFORMATION()
        limit = (1 << 47) if pe64 else (1 << 32)
        while addr < limit and k32.VirtualQueryEx(h, addr, ctypes.byref(mbi), ctypes.sizeof(mbi)):
            start, size = mbi.BaseAddress, mbi.RegionSize
            readable = mbi.State == MEM_COMMIT and not (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) and mbi.Protect
            main_image = mbi.Type == MEM_IMAGE and base <= start < base + size_of_image
            if readable and (main_image or mbi.Type == MEM_PRIVATE):
                data = _read(k32, h, start, size)
                if data:
                    regions.append({"addr": start, "size": len(data), "kind": "image" if main_image else "private",
                                    "protect": mbi.Protect, "data": data})
            addr = start + size
    finally:
        p.kill()
        p.wait()

    # the image, contiguous (uncommitted gaps as zeros)
    image = bytearray(size_of_image)
    for r in regions:
        if r["kind"] == "image":
            off = r["addr"] - base
            image[off:off + r["size"]] = r["data"][:max(0, size_of_image - off)]
    meta = {"exe": os.path.abspath(exe), "args": list(args), "pe64": pe64, "image_base": base,
            "size_of_image": size_of_image, "regions": []}
    # Record this machine's CPUID so the snapshot replays the same on any machine or OS (see emu.capture_cpuid_map).
    try:
        from .emu import capture_cpuid_map
        cm = capture_cpuid_map()
        if cm:
            meta["cpuid_map"] = cm
    except Exception:
        pass
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for i, r in enumerate(regions):
            name = f"{i:04d}.bin"
            z.writestr(name, r["data"])
            meta["regions"].append({k: v for k, v in r.items() if k != "data"} | {"blob": name})
        z.writestr("regions.json", json.dumps(meta, indent=1))
    dump = os.path.splitext(out)[0] + ".dump.exe"
    with open(dump, "wb") as f:
        f.write(as_pe_file(bytes(image), base))
    return out, dump, meta


def as_pe_file(image, base, entry_rva=None):
    """the in-memory image as a PE file: each section's raw data at its rva, ImageBase = the real base
    (and the entry point given: the unpacked program's)"""
    img = bytearray(image)
    nt = struct.unpack_from("<I", img, 0x3C)[0]
    nsec = struct.unpack_from("<H", img, nt + 6)[0]
    optsize = struct.unpack_from("<H", img, nt + 20)[0]
    opt = nt + 24
    if entry_rva is not None:
        struct.pack_into("<I", img, opt + 16, entry_rva)
    if struct.unpack_from("<H", img, opt)[0] == 0x20B:
        struct.pack_into("<Q", img, opt + 24, base)
    else:
        struct.pack_into("<I", img, opt + 28, base)
    for i in range(nsec):
        sh = opt + optsize + 40 * i
        vsize, rva = struct.unpack_from("<II", img, sh + 8)
        size = min(max(vsize, 0), len(img) - rva) if rva < len(img) else 0
        struct.pack_into("<II", img, sh + 16, size, rva)  # SizeOfRawData, PointerToRawData
    return bytes(img)


def load(path):
    """(meta, [(addr, bytes)]) of a .snap file"""
    with zipfile.ZipFile(path) as z:
        meta = json.loads(z.read("regions.json"))
        return meta, [(r["addr"], z.read(r["blob"])) for r in meta["regions"]]


def default_lazy_dir():
    d = os.environ.get("VMPFUSE_LAZY_UNPACK")
    if d:
        return d
    return os.path.join(os.path.expanduser("~"), "Downloads", "vmp-lazy-unpack-main", "vmp-lazy-unpack-main")


def take_emulated(exe, out=None, lazy_dir=None, python=None, engine="builtin"):
    """the snapshot of an emulated run of the protection's loader: vmp-fusion's own (unpack.py, the default), or
    vmp-lazy-unpack's (engine="lazy", _lazy_snapshot.py)"""
    if engine == "builtin":
        from . import unpack
        r = unpack.unpack(exe, out)
        if not r["ok"]:
            raise SystemExit(f"snapshot: the emulated loader did not reach the program ({r['stop']})")
        return r["snapshot"], r["dump"]
    import shutil
    from . import pe as pelib
    lazy_dir = lazy_dir or default_lazy_dir()
    if not os.path.isdir(os.path.join(lazy_dir, "unpack")):
        raise SystemExit(f"snapshot: vmp-lazy-unpack not found in {lazy_dir} (--lazy-unpack or %VMPFUSE_LAZY_UNPACK%)")
    if not python:
        # this Python when it has vmp-lazy-unpack's dependencies (pefile, capstone, unicorn: the project's .venv
        # has them), else the py launcher's
        try:
            import capstone  # noqa: F401
            import pefile  # noqa: F401
            import unicorn  # noqa: F401
            python = sys.executable
        except ImportError:
            python = shutil.which("py") or sys.executable
    out = os.path.abspath(out or os.path.splitext(exe)[0] + ".snap")
    helper = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_lazy_snapshot.py")
    cmd = [python, helper, lazy_dir, os.path.abspath(exe), out] + ([] if pelib.load(exe).pe64 else ["--32bit"])
    if subprocess.run(cmd).returncode != 0:
        raise SystemExit("snapshot: the emulated run failed (see above)")
    return out, os.path.splitext(out)[0] + ".dump.exe"


def cmd_snapshot(a):
    if a.emulate:
        take_emulated(a.exe, a.out, a.lazy_unpack, a.python, a.engine)
        return 0
    out, dump, meta = take(a.exe, a.program_args, a.wait_ms, a.out, a.dialog_timeout)
    n = len(meta["regions"])
    total = sum(r["size"] for r in meta["regions"])
    print(f"snapshot: {meta['exe']} at base {meta['image_base']:#x} ({'x64' if meta['pe64'] else 'x86'}), "
          f"{n} region(s), {total // 1024} KiB")
    print(f"  {out}\n  {dump}")
    return 0


def add_parsers(sub):
    s = sub.add_parser("snapshot", help="run a protected program and capture its memory for `dyn --snapshot`")
    s.add_argument("exe")
    s.add_argument("--wait-ms", type=int, default=2000)
    s.add_argument("--dialog-timeout", type=int, default=300,
                   help="seconds to wait for the user to close VMProtect's demo notice")
    s.add_argument("--out")
    s.add_argument("--emulate", action="store_true",
                   help="do not run the program: emulate its loader with vmp-lazy-unpack (no native execution)")
    s.add_argument("--engine", choices=("builtin", "lazy"), default="builtin",
                   help="--emulate: vmp-fusion's emulated loader (unpack.py) or vmp-lazy-unpack")
    s.add_argument("--lazy-unpack", help="vmp-lazy-unpack's directory (default %%VMPFUSE_LAZY_UNPACK%% or ~\\Downloads)")
    s.add_argument("--python", help="a Python with vmp-lazy-unpack's dependencies (default: py)")
    s.add_argument("program_args", nargs="*", help="after --: the program's arguments")
    s.set_defaults(func=cmd_snapshot)
