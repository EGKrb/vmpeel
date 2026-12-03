"""A devirtualized function's LLVM IR as a DLL one can call (ctypes), to run the result instead of reading it.

clang (LLVM 17 of the remill superbuild, %VMPFUSE_CLANG% or the PATH) compiles the IR to an object, and the
Visual Studio linker makes a DLL of it, with no entry point and no import (the function only computes): link.exe
/DLL /NOENTRY /EXPORT:devirt. Windows x64 only (the test harness and `dyn --dll`).
"""

import glob
import os
import shutil
import subprocess


def find_clang():
    for p in (os.environ.get("VMPFUSE_CLANG"),
              os.path.join(os.path.expanduser("~"), "remill-deps", "install", "bin", "clang.exe"),
              shutil.which("clang")):
        if p and os.path.isfile(p):
            return p
    return None


def find_link():
    roots = glob.glob(r"C:\Program Files\Microsoft Visual Studio\2022\*\VC\Tools\MSVC\*\bin\Hostx64\x64\link.exe")
    return sorted(roots)[-1] if roots else shutil.which("link")


def build_dll(ir_path, dll_path, export="devirt"):
    clang, link = find_clang(), find_link()
    if not clang or not link:
        raise RuntimeError("clang and link.exe are needed (remill superbuild, Visual Studio 2022)")
    obj = os.path.splitext(dll_path)[0] + ".obj"
    p = subprocess.run([clang, "--target=x86_64-pc-windows-msvc", "-O2", "-c", ir_path, "-o", obj],
                       capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError(f"clang: {p.stderr.strip()[:800]}")
    p = subprocess.run([link, "/NOLOGO", "/DLL", "/NOENTRY", f"/EXPORT:{export}", f"/OUT:{dll_path}", obj],
                       capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError(f"link: {(p.stdout + p.stderr).strip()[:800]}")
    return dll_path


def load(dll_path, arg_bits, ret_bits, export="devirt"):
    """the exported function, callable with Python integers"""
    import ctypes
    types = {8: ctypes.c_uint8, 16: ctypes.c_uint16, 32: ctypes.c_uint32, 64: ctypes.c_uint64}
    lib = ctypes.CDLL(dll_path)
    f = getattr(lib, export)
    f.argtypes = [types[b] for b in arg_bits]
    f.restype = types[ret_bits]
    return f
