"""`scan`'s VM entry discovery on VMENTER stubs other than the classic `push imm32; call rel32`.

    .venv\\Scripts\\python.exe -I tests\\test_vmenter_variants.py [-v]

A synthetic x64 image (forged bytes, no protector involved) holds a minimal 3.6+-style table-dispatch VMENTER
reached in several ways from .text:
  - classic:      jmp -> push imm32; call body                     (found before as well: the control)
  - push_jmp:     jmp -> push imm32; jmp -> call body              (the PUSH not followed by the CALL)
  - jmp_stub:     call -> jmp rel8 -> push imm32; call body        (a JMP stub in front, same section)
  - cross_stub:   jmp -> jmp rel32 (.vmp0) -> push; call (.vmp1)   (the stub would match as a site of its own)
and two decoys that start with PUSH imm32 but are no VMENTER (no bytecode fetch, no dispatch), which must not be
reported. Needs dist\\vmpfuse-vtil.exe (build.ps1 -Target x64); dist\\vmpfuse-vtil32.exe is checked too if present.
"""

import json
import os
import struct
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src", "py"))

from vmpfuse import driver  # noqa: E402

CACHE = os.path.join(ROOT, "tests", ".cache")
VTIL64 = os.path.join(ROOT, "dist", "vmpfuse-vtil.exe")
VTIL32 = os.path.join(ROOT, "dist", "vmpfuse-vtil32.exe")
FA, SA = 0x200, 0x1000
BASE = 0x140000000
X, R = 0x60000020, 0x40000040   # code (execute | read), read-only data
TEXT, VMP0, VMP1, RDATA = 0x1000, 0x2000, 0x3000, 0x4000


def _align(x, a):
    return (x + a - 1) // a * a


def _build_pe(path, sections, image_base):
    nt, opt_size = 0x80, 240
    sh_off = nt + 24 + opt_size
    hdr_size = _align(sh_off + 40 * len(sections), FA)
    img = bytearray(hdr_size)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, nt)
    img[nt:nt + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", img, nt + 4, 0x8664, len(sections), 0, 0, 0, opt_size, 0x22)
    o = nt + 24
    struct.pack_into("<H", img, o, 0x20B)
    struct.pack_into("<I", img, o + 16, sections[0][1])
    struct.pack_into("<Q", img, o + 24, image_base)
    struct.pack_into("<II", img, o + 32, SA, FA)
    struct.pack_into("<I", img, o + 56, _align(max(rva + len(d) for _, rva, d, _ in sections), SA))
    struct.pack_into("<I", img, o + 60, hdr_size)
    struct.pack_into("<I", img, o + 108, 16)
    raw, cur = bytearray(), hdr_size
    for i, (name, rva, data, ch) in enumerate(sections):
        rs = _align(len(data), FA)
        struct.pack_into("<8sIIIIIIHHI", img, sh_off + 40 * i, name.encode()[:8].ljust(8, b"\0"),
                         len(data), rva, rs, cur, 0, 0, 0, 0, ch)
        raw += data + b"\0" * (rs - len(data))
        cur += rs
    with open(path, "wb") as f:
        f.write(bytes(img) + bytes(raw))


class _Sec:
    def __init__(self, rva, size=0x400, fill=b"\xcc"):
        self.rva, self.b = rva, bytearray(fill * size)

    def put(self, off, code):
        self.b[off:off + len(code)] = code
        return self.rva + off


def _rel32(src_rva, insn_len, dst_rva):
    return struct.pack("<i", dst_rva - (src_rva + insn_len))


def _jmp(at, dst):
    return b"\xe9" + _rel32(at, 5, dst)


def _call(at, dst):
    return b"\xe8" + _rel32(at, 5, dst)


def build_image(path):
    """the image and the expected entries: {name: (site_rva, vmenter_rva)}, and the decoys' rvas"""
    text, vmp0, vmp1, rdata = _Sec(TEXT), _Sec(VMP0), _Sec(VMP1), _Sec(RDATA, fill=b"\0")
    bytecode, table, handler = RDATA + 0x00, RDATA + 0x100, VMP0 + 0x3F0
    rdata.put(0x00, b"\x00")                                                   # opcode 0
    rdata.put(0x100, struct.pack("<i", (BASE + handler) - (BASE + table)))     # table[0] -> the handler
    vmp0.put(handler - VMP0, b"\xc3")

    # the VM entry's body (after PUSH imm32; CALL): context, VSP, VIP fetch, table dispatch
    body = vmp0.put(0x300,
                    b"\x9c" b"\x50"                                    # pushfq; push rax
                    b"\x48\x89\xe5"                                    # mov rbp, rsp          (VSP)
                    b"\x48\xbe" + struct.pack("<Q", BASE + bytecode) +  # mov rsi, bytecode     (VIP)
                    b"\x0f\xb6\x06" b"\x48\xff\xc6"                    # movzx eax, byte [rsi]; inc rsi
                    b"\x48\xba" + struct.pack("<Q", BASE + table) +     # mov rdx, table
                    b"\x48\x63\x0c\x82" b"\x48\x01\xd1" b"\xff\xe1")   # movsxd rcx, [rdx+rax*4]; add rcx, rdx; jmp rcx

    def push(key):
        return b"\x68" + struct.pack("<I", key)

    want = {}
    # classic: push imm32; call body
    a = VMP0 + 0x000
    vmp0.put(0x000, push(0x11111111) + _call(a + 5, body))
    want["classic"] = (text.put(0x00, _jmp(TEXT + 0x00, a)), a)
    # push_jmp: push imm32; jmp L; L: call body
    b = VMP0 + 0x040
    vmp0.put(0x040, push(0x22222222) + _jmp(b + 5, b + 0x20))
    vmp0.put(0x060, _call(b + 0x20, body))
    want["push_jmp"] = (text.put(0x10, _jmp(TEXT + 0x10, b)), b)
    # jmp_stub: (call site) -> jmp rel8 -> push imm32; call body, stub and entry in the same section
    stub, c = VMP0 + 0x080, VMP0 + 0x0A0
    vmp0.put(0x080, b"\xeb" + bytes([c - (stub + 2)]))
    vmp0.put(0x0A0, push(0x33333333) + _call(c + 5, body))
    want["jmp_stub"] = (text.put(0x20, _call(TEXT + 0x20, stub)), c)
    # cross_stub: jmp -> jmp rel32 in .vmp0 -> push imm32; call body in .vmp1
    stub2, d = VMP0 + 0x0C0, VMP1 + 0x000
    vmp0.put(0x0C0, _jmp(stub2, d))
    vmp1.put(0x000, push(0x44444444) + _call(d + 5, body))
    want["cross_stub"] = (text.put(0x30, _jmp(TEXT + 0x30, stub2)), d)

    # decoys: PUSH imm32 then ordinary code, no VMENTER
    e = VMP1 + 0x040
    vmp1.put(0x040, push(0x55555555) + _jmp(e + 5, e + 0x20))
    vmp1.put(0x060, b"\x31\xc0\xc3")                                       # xor eax, eax; ret
    text.put(0x40, _jmp(TEXT + 0x40, e))
    f = VMP1 + 0x080
    vmp1.put(0x080, push(0x66666666) + b"\x58" b"\xc3")                    # push imm32; pop rax; ret
    text.put(0x50, _call(TEXT + 0x50, f))

    _build_pe(path, [(".text", TEXT, bytes(text.b), X), (".vmp0", VMP0, bytes(vmp0.b), X),
                     (".vmp1", VMP1, bytes(vmp1.b), X), (".rdata", RDATA, bytes(rdata.b), R)], BASE)
    return want, (e, f)


def run_json(cmd):
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    return json.loads(out[out.index("{"):])


@unittest.skipUnless(os.path.isfile(VTIL64), "build.ps1 -Target x64 first")
class VmEnterVariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.makedirs(CACHE, exist_ok=True)
        cls.image = os.path.join(CACHE, "vmenter_variants64.exe")
        cls.want, cls.decoys = build_image(cls.image)
        cls.vtils = [v for v in (VTIL64, VTIL32) if os.path.isfile(v)]

    def test_scan_finds_every_variant(self):
        for vtil in self.vtils:
            r = run_json([vtil, "scan", self.image, "-json"])
            got = {(int(e["site_rva"], 16), int(e["vmenter_rva"], 16)) for e in r["vm_entries"]}
            self.assertEqual(got, set(self.want.values()), vtil)
            for e in r["vm_entries"]:
                self.assertTrue(e["vmenter_parsed"], e)
                self.assertEqual(e["family"], "3.6-3.12", e)
            kinds = {int(e["site_rva"], 16): e["kind"] for e in r["vm_entries"]}
            self.assertEqual(kinds[self.want["jmp_stub"][0]], "call")
            self.assertEqual(kinds[self.want["classic"][0]], "jmp")

    def test_no_decoy(self):
        for vtil in self.vtils:
            r = run_json([vtil, "scan", self.image, "-json"])
            found = {int(e["vmenter_rva"], 16) for e in r["vm_entries"]}
            self.assertFalse(found & set(self.decoys), vtil)
            v = run_json([vtil, "vmenter", self.image, "-vms", *(f"{x:x}" for x in self.decoys), "-json"])
            self.assertFalse(any(x["ok"] for x in v["vmenters"]), "the parser refuses the decoys")

    def test_vmenter_default_list(self):
        # `vmenter` without -vms reads the shared discovery's entries
        r = run_json([VTIL64, "vmenter", self.image, "-json"])
        self.assertEqual({int(v["vmenter_rva"], 16) for v in r["vmenters"]}, {v for _, v in self.want.values()})
        self.assertTrue(all(v["ok"] and v["dispatch"] == "table" for v in r["vmenters"]))

    def test_driver_start_behind_stub(self):
        # dyn finds the function from a rel32 landing on the PUSH; behind a stub the driver gives it the site's
        for name, (site, vmenter) in self.want.items():
            start = driver.start_behind_stub(self.image, {"rva": vmenter, "site_rva": hex(site)})
            if name in ("classic", "push_jmp"):
                self.assertIsNone(start, name)
            else:
                self.assertEqual(start, site, name)     # no .pdata / export here: the site itself
        self.assertIsNone(driver.start_behind_stub(self.image, {"rva": 0x2000, "site_rva": None}))


if __name__ == "__main__":
    unittest.main()
