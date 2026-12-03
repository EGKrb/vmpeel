"""A program frozen in PyInstaller's archive format, for the tests (PyInstaller itself could not be installed
here): a bootloader stand-in (any PE file), then the CArchive - the main script as a marshalled code object
('s'), a module ('m'), a PYZ archive of the program's other modules ('z') - and its cookie, as PyInstaller 6 lays
them out. Frozen with this Python, so that the extracted .pyc runs here.

    python pyfreeze.py <stub.exe> <out.exe>
"""

import importlib.util
import marshal
import os
import struct
import sys
import zlib

MAIN = """import helper
print("frozen main says", helper.greet("peel"))
"""
HELPER = """def greet(who):
    return "hello " + who + " from the PYZ"
"""


def entry(name, offset, data, ulen, typ, compressed):
    nm = name.encode() + b"\0"
    size = 18 + len(nm)
    size += -size % 16
    nm = nm.ljust(size - 18, b"\0")
    return struct.pack("!iIIIBc", size, offset, len(data), ulen, compressed, typ.encode()) + nm


def main(stub, out, key=None, mode="ctr"):
    with open(stub, "rb") as f:
        boot = f.read()
    magic = importlib.util.MAGIC_NUMBER
    # the PYZ: header, the modules (zlib of marshalled code), its TOC (marshalled list)
    helper = zlib.compress(marshal.dumps(compile(HELPER, "helper.py", "exec")))
    if key:
        # PyInstaller 4.x - 5.x --key: a 16-byte IV, then AES (tinyaes CTR; PyInstaller 3.x: CFB8) of the zlib data;
        # the key, zfill-ed to 16, in the module pyimod00_crypto_key
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src", "py"))
        from vmpfuse.layers import aes
        k = (key[:16] if len(key) > 16 else key.zfill(16)).encode()
        iv = os.urandom(16)
        body = aes.ctr(k, iv, helper) if mode == "ctr" else aes.cfb8_encrypt(k, iv, helper)
        helper = iv + body
    pyz = bytearray(b"PYZ\0" + magic + b"\0\0\0\0")
    toc = [("helper", (0, len(pyz), len(helper)))]
    pyz += helper
    struct.pack_into("!i", pyz, 8, len(pyz))
    pyz += marshal.dumps(toc)
    items = [("pyimod01_archive", "m", marshal.dumps(compile("x = 1\n", "pyimod01_archive.py", "exec")), True)]
    if key:
        items.append(("pyimod00_crypto_key", "m",
                      marshal.dumps(compile(f"key = {key!r}\n", "pyimod00_crypto_key.py", "exec")), True))
    items += [("PYZ.pyz", "z", bytes(pyz), False),
             ("main", "s", marshal.dumps(compile(MAIN, "main.py", "exec")), True)]
    pkg = bytearray()
    toc_bytes = bytearray()
    for name, typ, data, comp in items:
        blob = zlib.compress(data) if comp else data
        toc_bytes += entry(name, len(pkg), blob, len(data), typ, int(comp))
        pkg += blob
    toc_off = len(pkg)
    pkg += toc_bytes
    pyver = sys.version_info.major * 100 + sys.version_info.minor
    cookie_len = 88
    pkglen = len(pkg) + cookie_len
    pkg += struct.pack("!8sIIii64s", b"MEI\x0c\x0b\x0a\x0b\x0e", pkglen, toc_off, len(toc_bytes), pyver,
                       f"python{pyver}.dll".encode())
    with open(out, "wb") as f:
        f.write(boot + pkg)


if __name__ == "__main__":
    # python pyfreeze.py <stub.exe> <out.exe> [key [ctr|cfb8]]: with a key, the PYZ encrypted as PyInstaller 3.x - 5.x's
    main(sys.argv[1], sys.argv[2], *(sys.argv[3:5]))
