"""devirt auto-unpacks a packed image when scan finds no VM entry (the "no VM entry found" report, issue #1).

    .venv\\Scripts\\python.exe -I tests\\test_auto_unpack.py [-v]

On the real 3.12 sample `tests/data/vmp312/vmp_target64.vmp.exe`, which is packed: scan on the file as it is on
disk finds nothing (its code is filled by the loader at run time); `devirt` unpacks it (its emulated loader),
scans the dumped image and devirtualizes. Needs dist/vmpfuse-vtil.exe and triton/unicorn (the dynamic engine).
"""
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src", "py"))

from vmpfuse import driver  # noqa: E402

PACKED = os.path.join(ROOT, "tests", "data", "vmp312", "vmp_target64.vmp.exe")
VTIL64 = os.path.join(ROOT, "dist", "vmpfuse-vtil.exe")
MBA_RVA = "1717e3"   # vmp_mba in the 3.12 x64 sample (visible only once unpacked)


@unittest.skipUnless(os.path.isfile(PACKED) and os.path.isfile(VTIL64), "need the 3.12 sample and vtil")
class AutoUnpack(unittest.TestCase):
    def test_devirt_packed_exe(self):
        with tempfile.TemporaryDirectory() as d:
            js = os.path.join(d, "devirt.json")
            rc = driver.main(["devirt", PACKED, "--vms", MBA_RVA, "--out", d, "--json", js])
            self.assertEqual(rc, 0, "devirt should auto-unpack the packed exe and devirtualize")
            rep = json.load(open(js))
            self.assertEqual(len(rep["vms"]), 1)
            self.assertTrue(rep["vms"][0]["ok"], rep["vms"][0])
            # and it emitted C for the recovered function
            c = os.path.join(d, f"{int(MBA_RVA, 16):08x}.dyn.c")
            self.assertTrue(os.path.isfile(c), "a .c is written next to the .ll")
            self.assertIn("devirt(", open(c).read())

    def test_no_auto_unpack_reports_no_entry(self):
        with tempfile.TemporaryDirectory() as d:
            rc = driver.main(["devirt", PACKED, "--no-auto-unpack", "--out", d])
            self.assertEqual(rc, 3, "without auto-unpack the packed file has no visible VM entry")


if __name__ == "__main__":
    unittest.main()
