"""Hyperion (Byfron) family: identification, the band dispatch map, the page layout — on synthetic PE64 images.

    .venv\\Scripts\\python.exe tests\\test_hyperion.py [-v]

The images are built here: a fake RobloxPlayerBeta.exe (.text 0x402000 bytes = 1026 pages, tempest, .byfron)
and a fake RobloxPlayerBeta.dll (.byfron 0x210000 bytes holding two band tests: `add r11, -base; cmp r11,
0x1fffff; jbe handler` and `lea rcx, [r8 - base]; cmp rcx, 0x1fffff; ja` + fall-through handler).
No real binary, no emulation, nothing run.
"""

import contextlib
import io
import os
import struct
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src", "py"))

from vmpfuse import driver, hyperion  # noqa: E402

CACHE = os.path.join(ROOT, "tests", ".cache")
FA, SA = 0x200, 0x1000


def _align(x, a):
    return (x + a - 1) // a * a


def _build_pe(path, sections, entry_rva, image_base):
    nt, opt_size = 0x80, 240
    sh_off = nt + 24 + opt_size
    hdr_size = _align(sh_off + 40 * len(sections), FA)
    img = bytearray(hdr_size)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, nt)
    img[nt:nt + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", img, nt + 4, 0x8664, len(sections), 0, 0, 0, opt_size, 0x2022)
    o = nt + 24
    struct.pack_into("<H", img, o, 0x20B)
    struct.pack_into("<I", img, o + 16, entry_rva)
    struct.pack_into("<Q", img, o + 24, image_base)
    struct.pack_into("<II", img, o + 32, SA, FA)
    img_end = max(rva + len(data) for _, rva, data, _ in sections)
    struct.pack_into("<I", img, o + 56, _align(img_end, SA))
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


def _band_block_jbe(base, span, handler_delta):
    """add r11, -base ; cmp r11, span-1 ; jbe block+20+delta"""
    neg = (-base) & 0xFFFFFFFF
    return b"\x49\x81\xc3" + struct.pack("<I", neg) + b"\x49\x81\xfb" + struct.pack("<I", span - 1) + \
        b"\x0f\x86" + struct.pack("<i", handler_delta)


def _band_block_lea_ja(base):
    """lea rcx, [r8 - base] ; cmp rcx, span-1 ; ja (handler = fall-through = block+20)"""
    neg = (-base) & 0xFFFFFFFF
    return b"\x49\x8d\x88" + struct.pack("<I", neg) + b"\x48\x81\xf9" + struct.pack("<I", 0x200000 - 1) + \
        b"\x0f\x87" + struct.pack("<i", 0x40)


def _october_block(base, delta=0x100):
    """48 81 C2 neg ; 48 81 FA 1fffff ; 0F 86 rel32 — the October-2026 writeups' 20-byte form, rdx."""
    return b"\x48\x81\xc2" + struct.pack("<I", (-base) & 0xFFFFFFFF) + b"\x48\x81\xfa" + \
        struct.pack("<I", 0x1FFFFF) + b"\x0f\x86" + struct.pack("<i", delta)


def _spaced_block(base, fill=b"\x90\x90\x90"):
    """dd59's spaced form: add rdx, -base ; <fill> ; cmp rdx, 0x1fffff ; ja rel32."""
    return b"\x48\x81\xc2" + struct.pack("<I", (-base) & 0xFFFFFFFF) + fill + b"\x48\x81\xfa" + \
        struct.pack("<I", 0x1FFFFF) + b"\x0f\x87" + struct.pack("<i", 0x40)


def _rol32(x, k):
    x &= 0xFFFFFFFF
    k &= 31
    return ((x << k) | (x >> (32 - k))) & 0xFFFFFFFF if k else x


def _mutated_block(base, key_cl, key_op, c1=0x11111111, c3=0x3D90C4BD):
    """dd59's mutated form: mov edx,C1 ; xor edx,C2 ; mov rcx,[rbp+0x158] ; rol edx,cl ;
    sub edx,[rbp+0x188] ; imul edx,edx,C3 ; movsxd rdx,edx ; add rdx,r10 ; cmp rdx,0x1fffff ; jbe rel32."""
    target = (-base) & 0xFFFFFFFF
    x = (((target * pow(c3, -1, 1 << 32)) + key_op) & 0xFFFFFFFF)
    x = _rol32(x, 32 - (key_cl & 31))          # ror
    c2 = c1 ^ x
    return (b"\xba" + struct.pack("<I", c1) + b"\x81\xf2" + struct.pack("<I", c2) +
            b"\x48\x8b\x8d" + struct.pack("<I", 0x158) + b"\xd3\xc2" +
            b"\x2b\x95" + struct.pack("<I", 0x188) + b"\x69\xd2" + struct.pack("<I", c3) +
            b"\x48\x63\xd2" + b"\x4c\x01\xd2" + b"\x48\x81\xfa" + struct.pack("<I", 0x1FFFFF) +
            b"\x0f\x86" + struct.pack("<i", 0x80))


class HyperionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.makedirs(CACHE, exist_ok=True)
        cls.exe = os.path.join(CACHE, "hyperion_test_exe.exe")
        cls.dll = os.path.join(CACHE, "hyperion_test_dll.dll")
        cls.plain = os.path.join(CACHE, "hyperion_test_plain.exe")
        # EXE: .text 0x402000 bytes (1026 pages), tempest magic 0x83e11343, .byfron naming the DLL
        text = bytes((i * 131 + 7) & 0xFF for i in range(0x402000))
        tem = struct.pack("<I", 0x83E11343) + b"\xcc" * 0x10
        bf = b"RobloxPlayerBeta.dll".ljust(0x105, b"\0") + b"run".ljust(0x20, b"\0")
        _build_pe(cls.exe, [(".text", 0x1000, text, 0x60000020), ("tempest", 0x403000, tem, 0xC0000040),
                            (".byfron", 0x404000, bf, 0xC0000040)], 0x403004, 0x140000000)
        # DLL: .byfron 0x210000 bytes with two band tests
        sec = bytearray(0x210000)
        a, b = 0x100, 0x200
        sec[a:a + 20] = _band_block_jbe(0x201000, 0x200000, 0x100)
        sec[b:b + 20] = _band_block_lea_ja(0x401000)
        # both tests jump to rva 0x1214: a tiny SSE2 "handler" (state in [rbp+0xa0]/[rbp+0xb0], then jmp)
        h = 0x214
        sec[h:h + 32] = (b"\x66\x0f\x6f\x9d" + struct.pack("<i", 0xa0) +      # movdqa xmm3, [rbp+0xa0]
                         b"\x66\x0f\xef\x9d" + struct.pack("<i", 0xb0) +      # pxor   xmm3, [rbp+0xb0]
                         b"\x66\x0f\x7f\x9d" + struct.pack("<i", 0xa0) +      # movdqa [rbp+0xa0], xmm3
                         b"\xe9" + struct.pack("<i", 0))                       # jmp next
        _build_pe(cls.dll, [(".byfron", 0x1000, bytes(sec), 0x60000020)], 0x1000, 0x180000000)
        # a PE that is neither
        _build_pe(cls.plain, [(".text", 0x1000, b"\xc3" * 0x200, 0x60000020)], 0x1000, 0x140000000)

    # ---- identification

    def test_identify_exe(self):
        info = hyperion.detect(self.exe)
        self.assertEqual(info["kind"], "exe")
        self.assertEqual(info["arch"], "x64")
        self.assertTrue(any("tempest" in e and "83e11343" in e for e in info["evidence"]))
        self.assertTrue(any("RobloxPlayerBeta.dll" in e for e in info["evidence"]))
        self.assertEqual(info["text"]["pages"], 1026)
        self.assertEqual(info["text"]["rawsize"], 0x402000)

    def test_identify_dll(self):
        info = hyperion.detect(self.dll)
        self.assertEqual(info["kind"], "dll")
        self.assertTrue(any(".byfron" in e and "executable" in e for e in info["evidence"]))

    def test_not_hyperion(self):
        self.assertIsNone(hyperion.detect(self.plain))

    # ---- the band map

    def test_band_blocks(self):
        pe = hyperion.pelib.load(self.dll)
        blocks = hyperion.band_blocks(hyperion._secbytes(pe, hyperion._sections(pe)[".byfron"]), 0x1000)
        self.assertEqual([b["base"] for b in blocks], [0x201000, 0x401000])
        self.assertEqual([b["span"] for b in blocks], [0x200000, 0x200000])
        self.assertEqual([b["sense"] for b in blocks], ["jbe", "ja"])
        # jbe: target = block + 20 + delta ; ja: fall-through = block + 20
        self.assertEqual(blocks[0]["handler_rva"], 0x1000 + 0x100 + 20 + 0x100)
        self.assertEqual(blocks[1]["handler_rva"], 0x1000 + 0x200 + 20)
        self.assertEqual(blocks[0]["block_rva"], 0x1100)
        self.assertEqual(blocks[1]["block_rva"], 0x1200)

    def test_band_table(self):
        m = hyperion.band_table(self.dll)
        self.assertTrue(m["ok"])
        self.assertEqual(m["bases"], 2)
        self.assertEqual(m["blocks"], 2)
        self.assertEqual(m["min_base"], "0x201000")
        self.assertEqual(m["max_base"], "0x401000")
        self.assertEqual(m["last_span"], "0x200000")
        self.assertEqual(m["bands"][0]["handlers"], [0x1100 + 0x114])
        self.assertEqual(m["bands"][0]["senses"], ["jbe"])
        self.assertEqual(m["bands"][1]["senses"], ["ja"])

    def test_band_table_on_a_non_hyperion_dll(self):
        m = hyperion.band_table(self.plain)
        self.assertFalse(m["ok"])

    # ---- the other writings of a band test: October, spaced, mutated

    def test_october_form_rdx(self):
        """the writeups' 20-byte form: 48 81 C2 … 48 81 FA … 0F 86 (add rdx ; cmp rdx ; jbe)."""
        sec = bytearray(0x400)
        sec[0x40:0x40 + 20] = _october_block(0x201000, 0x100)
        blocks = hyperion.band_blocks(bytes(sec), 0x1000)
        self.assertEqual(len(blocks), 1)
        b = blocks[0]
        self.assertEqual((b["base"], b["span"], b["sense"]), (0x201000, 0x200000, "jbe"))
        self.assertEqual(b["block_rva"], 0x1040)
        self.assertEqual(b["handler_rva"], 0x1000 + 0x40 + 20 + 0x100)

    def test_spaced_form(self):
        """dd59's spaced test: add rdx, -0x1000 ; 3 filler bytes ; cmp rdx, 0x1fffff ; ja."""
        sec = bytearray(0x400)
        blk = _spaced_block(0x1000)
        sec[0x80:0x80 + len(blk)] = blk
        blocks = hyperion.band_blocks(bytes(sec), 0x1000)
        self.assertEqual(len(blocks), 1)
        b = blocks[0]
        self.assertEqual((b["base"], b["span"], b["sense"]), (0x1000, 0x200000, "ja"))
        self.assertEqual(b["handler_rva"], 0x1000 + 0x80 + 7 + 3 + 13)

    def test_mutated_form(self):
        """dd59's mutated test: the base is computed from the key slots [rbp+0x158] / [rbp+0x188].

        The two blocks use different constants, as dd59's do (0x3d90c4bd / 0xc8a8a823): the per-block
        multiplier is what pins the absolute base down (same multiplier on both sides would leave every grid
        shift of the pair consistent with the same key)."""
        key_cl, key_op = 0x16, 0x8953606C
        sec = bytearray(0x400)
        b1 = _mutated_block(0x401000, key_cl, key_op, c3=0x3D90C4BD)
        b2 = _mutated_block(0x601000, key_cl, key_op, c3=0xC8A8A823)
        sec[0x40:0x40 + len(b1)] = b1
        sec[0x100:0x100 + len(b2)] = b2
        mut, summary = hyperion._resolve_mutated(bytes(sec), 0x1000, set(), max_base=0x801000)
        self.assertEqual(sorted(m["base"] for m in mut), [0x401000, 0x601000])
        self.assertEqual(summary["keys"], {"0x158": hex(key_cl), "0x188": hex(key_op)})
        self.assertEqual(summary["resolved"], 2)
        self.assertTrue(all(m["mutated"] for m in mut))

    def test_band_table_says_no_mutated_test_on_the_plain_dll(self):
        self.assertEqual(hyperion.band_table(self.dll)["mutated"]["sites"], 0)

    # ---- the handlers

    def test_handlers_profile(self):
        """`handlers` reads the block a band test jumps to: extent to the first jmp, mix, slots, writes, exit."""
        r = hyperion.handlers(self.dll)
        self.assertTrue(r["ok"])
        self.assertEqual(r["handlers"], 1)                 # both bands jump to the same block
        p = r["profiles"][0]
        self.assertEqual(p["rva"], 0x1214)
        self.assertEqual(p["band"], 0x201000)
        self.assertEqual((p["insns"], p["simd"]), (4, 3))
        self.assertEqual(p["slots"], [0xA0, 0xB0])
        self.assertEqual(p["writes"], [0xA0])
        self.assertEqual(p["calls"], [])
        self.assertTrue(p["straight"])
        self.assertEqual(p["end"]["op"], "jmp")
        self.assertIsNotNone(p["end"]["target"])
        self.assertEqual(r["ends"], {"jmp %#x" % p["end"]["target"]: 1})

    # ---- the pages

    def test_pages(self):
        r = hyperion.pages(self.exe, self.dll)
        self.assertTrue(r["ok"])
        t = r["text"]
        self.assertEqual(t["pages"], 1026)
        self.assertEqual(t["pages_per_band"], 512)
        self.assertEqual(r["bands"]["count"], 2)
        self.assertEqual(r["bands"]["pages_matched"], 514)   # 512 (0x201000..0x401000) + 2
        self.assertEqual(r["bands"]["pages_outside"], 512)   # 0x1000..0x201000, first band not in the chain
        self.assertEqual(r["bands"]["unmatched_first"], "0x1000")
        self.assertEqual(r["bands"]["per_band"]["0x201000"], 512)
        self.assertEqual(r["bands"]["per_band"]["0x401000"], 2)
        s = {x["page"]: x for x in r["sample"]}
        self.assertIsNone(s[0]["band"])          # first band (0x1000) is not in the chain
        self.assertIsNone(s[1]["band"])
        mid = 1026 // 2                           # page 513 -> rva 0x202000, in band 0x201000
        self.assertEqual(s[mid]["band"], "0x201000")
        self.assertEqual(s[mid]["handler"], hex(0x1100 + 0x114))

    # ---- the command line and peel

    def test_cli_identify(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = driver.main(["hyperion", "identify", self.exe])
        self.assertEqual(rc, 0)
        self.assertIn("tempest", out.getvalue())

    def test_cli_map_json(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = driver.main(["hyperion", "map", self.dll, "--json"])
        self.assertEqual(rc, 0)
        import json
        m = json.loads(out.getvalue())
        self.assertEqual(m["bases"], 2)

    def test_devirt_hyperion(self):
        """`vmpfuse.py devirt <exe>` takes the Hyperion branch and writes hyperion.json (complete: false)."""
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = driver.main(["devirt", self.exe, "--dll", self.dll, "--out", tmp])
            self.assertEqual(rc, 0, out.getvalue())
            self.assertIn("Hyperion (Byfron) image", out.getvalue())
            with open(os.path.join(tmp, "hyperion.json")) as f:
                js = json.load(f)
            h = js["hyperion"]
            self.assertFalse(h["complete"])
            self.assertEqual(h["map"]["bases"], 2)
            self.assertEqual(h["detection"]["kind"], "exe")
            lift = h["lift"]
            self.assertFalse(lift["implemented"])
            self.assertEqual(lift["handlers"], 1)
            self.assertEqual((lift["simd"], lift["straight"]), (3, 1))
            self.assertIn("not lifted", lift["reason"])


if __name__ == "__main__":
    unittest.main()
