"""vmp-fusion's tests.

    .venv\\Scripts\\python.exe -I tests\\test_vmpfuse.py [-v] [-k pattern]

What they establish:
  - the VMENTER parser (vmpfuse-vtil vmenter) on VMProtect 3.0.9 x86 and 3.11 and 3.12 x86 / x64, from both builds;
    NoVmp32 lifting and optimizing 3.0.9 x86; `scan` / `novmp` report the family, NoVmp refuses a 3.6 - 3.12 entry;
  - the symbolic half on vmp-devirt's six samples (Pin traces): the merged expression is PROVEN equal to the C
    source's function by the solver, branches included (found by the engine, not given);
  - the dynamic engine on VMProtect 3.11 and 3.12, x64 and x86, from emulated snapshots: vmp_mba proven equal to
    x + y; on 3.11 vmp_sum and vmp_check rebuilt as control flow, their LLVM IR compiled and run against the C source;
  - the unpacker: a toy packer's original entry point and code byte for byte; VMProtect 3.11 unpacked with every
    import of the program recovered;
  - peel: native layers down to VMProtect's VMs; .NET (renaming, string decryption, Costura), Java (string
    decryption, jar in an exe), scripts (every layer down to the payload, the peeled layers running the same),
    a PyInstaller-format archive, a zip;
  - the driver's fallback: a 3.6 - 3.12 VM goes to the dynamic engine.

The samples of tests/tools (xorpack, netgarble, netstrings, javastrings, scriptobf, pyfreeze) stand in for the
packers and obfuscators that could not be installed here; they are built into tests\\.cache. Missing tools or
binaries (csc, a JDK, PowerShell, Node.js, the builds) skip the tests that need them. MogVMP's golden tests are C++
(tests\\mog\\lifter_golden_test.cpp, build.ps1 -Target mog-test).
"""

import contextlib
import io
import json
import os
import random
import struct
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src", "py"))

from triton import SOLVER_STATE  # noqa: E402

from vmpfuse import dyn, driver, hyperion, nativeir, snapshot  # noqa: E402

DATA = os.path.join(ROOT, "tests", "data")
CACHE = os.path.join(ROOT, "tests", ".cache")
VTIL64 = os.path.join(ROOT, "dist", "vmpfuse-vtil.exe")
VTIL32 = os.path.join(ROOT, "dist", "vmpfuse-vtil32.exe")
S309 = os.path.join(DATA, "mogvmp", "devirtualizeme32_vmp_3.0.9_v1.exe")
T64 = os.path.join(DATA, "vmp311", "vmp_target64.vmp.exe")
T32 = os.path.join(DATA, "vmp311", "vmp_target32.vmp.exe")
U64 = os.path.join(DATA, "vmp311", "vmp_target64.vmp_unpacked.exe")
U32 = os.path.join(DATA, "vmp311", "vmp_target32.vmp_unpacked.exe")
# the VM entries of vmp_target (tests/data/vmp311/vmp_target.c): vmp_check, vmp_mba, vmp_sum
VMS64 = {"check": 0x16EDB5, "mba": 0x31D4D, "sum": 0x27CF0}
VMS32 = {"check": 0xB423B, "mba": 0x2AFDB, "sum": 0x96DE5}
# the same source protected with the VMProtect 3.12 demo (tests/protect_vmp_target.ps1): the 3.6 - 3.12 VM is one
# table-dispatch generation, so scan / vmenter read it the same and label it 3.6-3.12
T64_312 = os.path.join(DATA, "vmp312", "vmp_target64.vmp.exe")
T32_312 = os.path.join(DATA, "vmp312", "vmp_target32.vmp.exe")
U64_312 = os.path.join(DATA, "vmp312", "vmp_target64.vmp_unpacked.exe")
U32_312 = os.path.join(DATA, "vmp312", "vmp_target32.vmp_unpacked.exe")
VMS64_312 = {"check": 0x1533E8, "mba": 0x1717E3, "sum": 0x1AAFED}
VMS32_312 = {"check": 0xC05C3, "mba": 0xCA748, "sum": 0xCA73E}


def run_json(cmd):
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    return json.loads(out[out.index("{"):])


def proven_equal(ctx, ast, a, b):
    """the solver finds no input where a != b"""
    _, status, _ = ctx.getModel(ast.lnot(ast.equal(a, b)), status=True)
    return status == SOLVER_STATE.UNSAT


# ---- the VMENTER parser ----

@unittest.skipUnless(os.path.isfile(VTIL64) and os.path.isfile(VTIL32), "build.ps1 -Target x64 / x86 first")
class VmenterParser(unittest.TestCase):
    def check_table_vm(self, image, vms, arch, vsp_vip, missing_empty=True):
        """a 3.6 - 3.12 table-dispatch VM, read the same by either build (either build reads either architecture)"""
        for vtil in (VTIL64, VTIL32):
            r = run_json([vtil, "vmenter", image, "-json"])
            self.assertEqual(r["arch"], arch)
            entries = {int(v["vmenter_rva"], 16): v for v in r["vmenters"]}
            self.assertEqual(set(entries), set(vms.values()))
            tables = set()
            for v in entries.values():
                self.assertTrue(v["ok"], v)
                self.assertEqual(v["family"], "3.6-3.12")
                self.assertEqual(v["dispatch"], "table")
                self.assertEqual((v["vsp"], v["vip"]), vsp_vip)
                if missing_empty:
                    self.assertEqual(v["missing"], [], "every register, the flags and the reloc are in the context")
                self.assertGreater(v["context_stores"], 0, "3.6+ stores part of the context with mov")
                self.assertEqual(v["vip_direction"], 1)
                tables.add(v["handler_table"])
            self.assertEqual(len(tables), 1, "one handler table shared by the VMs of the image")

    def test_311_x64(self):
        self.check_table_vm(U64, VMS64, "x64", ("rbp", "rsi"))
        v = run_json([VTIL64, "vmenter", U64, "-vms", "31d4d", "-json"])["vmenters"][0]
        # r12 and rbp are stored over the slots of the return address and the encrypted VIP
        ctx = [s["value"] for s in v["context"]]
        self.assertEqual(ctx[-2:], ["r12", "rbp"])

    def test_311_x86(self):
        self.check_table_vm(U32, VMS32, "x86", ("ebp", "esi"))

    # VMProtect 3.12 (Ultimate 3.12.0 build 2903): the same source, the same table-dispatch VM, read and labelled
    # 3.6-3.12. x86 keeps eax out of the saved context here (missing == ['eax']), which the parse handles.
    def test_312_x64(self):
        self.check_table_vm(U64_312, VMS64_312, "x64", ("rbp", "rsi"))

    def test_312_x86(self):
        self.check_table_vm(U32_312, VMS32_312, "x86", ("ebp", "esi"), missing_empty=False)

    def test_309_x86(self):
        v = run_json([VTIL32, "vmenter", S309, "-json"])["vmenters"][0]
        self.assertTrue(v["ok"], v)
        self.assertEqual(v["family"], "3.0-3.5")
        self.assertEqual(v["dispatch"], "computed")
        self.assertEqual((v["vsp"], v["vip"]), ("ebp", "esi"))
        self.assertEqual(v["missing"], [])
        ctx = [s["value"] for s in v["context"]]
        self.assertEqual(ctx[0], "reloc")
        self.assertEqual(ctx[-2:], ["retaddr", "vip_enc"])

    def test_scan_reports_family(self):
        r = run_json([VTIL64, "scan", U64, "-json"])
        self.assertEqual({e["family"] for e in r["vm_entries"]}, {"3.6-3.12"})
        r = run_json([VTIL32, "scan", S309, "-json"])
        self.assertEqual([e["family"] for e in r["vm_entries"]], ["3.0-3.5"])

    def test_scan_312(self):
        # the VMProtect 3.12 demo's output: scan discovers the three VMs and labels them 3.6-3.12
        for vtil, dump, vms in ((VTIL64, U64_312, VMS64_312), (VTIL32, U32_312, VMS32_312)):
            r = run_json([vtil, "scan", dump, "-json"])
            self.assertEqual({int(e["vmenter_rva"], 16) for e in r["vm_entries"]}, set(vms.values()))
            self.assertEqual({e["family"] for e in r["vm_entries"]}, {"3.6-3.12"})
            self.assertTrue(all(e["vmenter_parsed"] for e in r["vm_entries"]))

    def test_novmp_refuses_311(self):
        js = os.path.join(CACHE, "novmp311.json")
        os.makedirs(CACHE, exist_ok=True)
        subprocess.run([VTIL64, "novmp", U64, "-vms", "31d4d", "-out", os.path.join(CACHE, "vms"), "-json", js],
                       capture_output=True)
        v = json.load(open(js))["vms"][0]
        self.assertFalse(v["ok"])
        self.assertEqual(v["family"], "3.6-3.12")
        self.assertIn("dynamic engine", v["error"])

    def test_novmp32_309(self):
        # NoVmp's x86 port on VMProtect 3.0.9 x86 (devirtualizeme32): every handler recognized, the routine
        # optimized by VTIL; the three VMs chained by their native calls (GetTickCount, sub_401000 at rva 0x1000,
        # MessageBoxW), as MogVMP's golden test describes the same function
        js = os.path.join(CACHE, "novmp309.json")
        os.makedirs(CACHE, exist_ok=True)
        out = os.path.join(CACHE, "vms309")
        subprocess.run([VTIL32, "novmp", S309, "-out", out, "-json", js], capture_output=True, timeout=600)
        v = json.load(open(js))["vms"][0]
        self.assertTrue(v["ok"], v)
        self.assertGreater(v["opt_instructions"], 0)
        self.assertLess(v["opt_instructions"], v["instructions"] / 2)
        text = subprocess.run([VTIL32, "dump", v["optimized"]], capture_output=True, text=True).stdout
        self.assertEqual(text.count("vxcall"), 3, "three native calls between the VMs")
        self.assertIn("vxcalld  0x1000", text)
        self.assertIn("vexit", text)


# ---- the symbolic half on vmp-devirt's samples ----

TRACES = os.path.join(DATA, "vmp-devirt", "traces")


class VmpDevirtReplay(unittest.TestCase):
    """Each sample's merged expression against its C source (tests/data/vmp-devirt/sources), for every input."""

    def replay(self, n, symsize, reference, bits=32):
        files = sorted(f for f in os.listdir(TRACES) if f.startswith(f"sample{n}."))
        rep, expr, report = dyn.replay_traces([os.path.join(TRACES, f) for f in files], symsize, quiet=True)
        self.assertTrue(report["self_check"])
        ast = rep.ast
        x, y = rep.var_ast["x"], rep.var_ast["y"]
        got = ast.extract(bits - 1, 0, expr)
        self.assertTrue(proven_equal(rep.ctx, ast, got, reference(ast, x, y)), report["expression"][:500])
        return report

    def test_sample1_add(self):
        self.replay(1, 4, lambda a, x, y: a.bvadd(x, y))

    def test_sample2_xor(self):
        self.replay(2, 4, lambda a, x, y: a.bvxor(x, y))

    def test_sample3_mba_char(self):
        # char secret(char x, char y): the MBA computes (x ^ 92) + y, returned as a char
        self.replay(3, 1, lambda a, x, y: a.bvadd(a.bvxor(x, a.bv(92, 8)), y), bits=8)

    def test_sample4_max(self):
        r = self.replay(4, 4, lambda a, x, y: a.ite(a.bvsge(x, y), x, y))
        self.assertEqual([len(p["branches"]) for p in r["paths"]], [1, 1])

    def test_sample5_branch_eq(self):
        self.replay(5, 4, lambda a, x, y: a.ite(a.equal(a.bvadd(x, y), a.bv(1001, 32)),
                                                 a.bvadd(x, a.bv(1, 32)), a.bvsub(y, a.bv(1, 32))))

    def test_sample6_branch_ult(self):
        self.replay(6, 4, lambda a, x, y: a.ite(a.bvult(a.bvadd(x, y), a.bv(1234, 32)),
                                                 a.bvadd(x, a.bv(1, 32)), a.bvsub(y, a.bv(1, 32))))


# ---- the dynamic engine on VMProtect 3.11 ----

def lazy_available():
    """the emulated snapshots come from vmp-fusion's own loader emulation (unpack.py): Windows' system DLLs"""
    return sys.platform == "win32"


def snap_of(exe):
    """the emulated snapshot of exe, made once"""
    os.makedirs(CACHE, exist_ok=True)
    out = os.path.join(CACHE, os.path.splitext(os.path.basename(exe))[0] + ".snap")
    if not os.path.isfile(out):
        snapshot.take_emulated(exe, out)
    return out


@unittest.skipUnless(lazy_available() and os.path.isfile(T64), "Windows needed (its system DLLs) for the emulated snapshots")
class Dynamic311(unittest.TestCase):
    def dyn(self, snap, vm, *extra):
        out = os.path.join(CACHE, "dyn")
        code = dyn.main(["dyn", snap, "--vm", f"{vm:x}", "--out", out, "--json",
                         os.path.join(out, f"{vm:08x}.json")] + list(extra))
        return code, dict(dyn.last_result)

    def check_mba(self, exe, vm):
        code, r = self.dyn(snap_of(exe), vm, "--args", "2", "--values", "0x12345678,0x0fedcba9")
        self.assertEqual(code, 0)
        rep, expr, report = r["replayer"], r["expression"], r["report"]
        self.assertEqual(report["family"], "3.6-3.12")
        self.assertGreater(report["handlers"]["unique"], 20)
        self.assertEqual(report["paths"][0]["return"], hex(0x12345678 + 0x0fedcba9))
        ast = rep.ast
        # vmp_mba: (x ^ y) + 2 * (x & y), that is x + y
        self.assertTrue(proven_equal(rep.ctx, ast, ast.extract(31, 0, expr),
                                     ast.bvadd(rep.var_ast["arg0"], rep.var_ast["arg1"])))

    def test_mba_x64(self):
        self.check_mba(T64, VMS64["mba"])

    def test_mba_x86(self):
        self.check_mba(T32, VMS32["mba"])

    def summarized(self, report):
        """the summary that stands for the function: the rebuilt control flow (vcfg.py), else the loop (loops.py)"""
        if report.get("cfg", {}).get("ok") and report["cfg"].get("closed"):
            return "cfg", report["cfg"]
        return "loop", report.get("loop", {})

    def check_sum(self, exe, vm, bits, snap=None):
        # vmp_sum(n, k) = sum of i * k for i < n: a loop over n. It must come out whole (a loop, not one path per
        # n), and be right for every n, far beyond the iteration counts the runs went through. On x86 the 64-bit
        # result comes back in edx:eax, all of it checked
        code, r = self.dyn(snap or snap_of(exe), vm, "--args", "2", "--values", "3,5", "--ret-size", "8")
        self.assertEqual(code, 0)
        report = r["report"]
        self.assertTrue(report["complete"])
        kind, summary = self.summarized(report)
        self.assertTrue(summary.get("ok"), report.get("cfg") or report.get("loop"))
        self.assertTrue(all(c["ok"] for c in summary["checks"] if not c.get("skipped")))
        self.assertLessEqual(len(report["paths"]), 3, "the loop is summarized, not enumerated")
        expected = lambda n, k: (n * (n - 1) // 2 * k) & ((1 << bits) - 1)  # noqa: E731
        cases = [(n, k) for n in list(range(0, 40)) + [1000, 123457]
                 for k in (0, 1, 5, 0xFFFFFFFF, random.randrange(1 << 32))]
        if nativeir.find_clang() and nativeir.find_link():
            # the devirtualized IR itself, compiled and run
            dll = nativeir.build_dll(report["ir"], os.path.splitext(report["ir"])[0] + f".{os.path.basename(exe)}.dll")
            f = nativeir.load(dll, [32, 32], bits)
            for n, k in cases:
                self.assertEqual(f(n, k), expected(n, k), f"n={n} k={k}")
        else:
            model = r.get("cfg") or r.get("loop")
            for n, k in cases[:60]:
                got = model.evaluate({"arg0": n, "arg1": k})
                got = got[0] if isinstance(got, tuple) else got
                self.assertEqual(got & ((1 << bits) - 1), expected(n, k), f"n={n} k={k}")

    def test_sum_x64(self):
        self.check_sum(T64, VMS64["sum"], 64)

    def test_sum_x86_64bit_result(self):
        self.check_sum(T32, VMS32["sum"], 64)

    def test_check_serial_whole(self):
        self.check_serial(snap_of(T64), VMS64["check"])

    def check_serial(self, snap, vm):
        # vmp_check(serial): each of the 8 bytes tested (a branch each, in a loop of fixed count): 256 paths, and
        # the rebuilt control flow takes all of them from a few runs. Checked on 20000 serials against the C source
        # (tests/data/vmp311/vmp_target.c): ok only when every (serial[i] ^ 0x2a) + i == expected[i] + i
        code, r = self.dyn(snap, vm, "--args", "1", "--buffer", "0=12345678",
                           "--symbolic-buffer", "0", "--max-paths", "12")
        self.assertEqual(code, 0)
        report = r["report"]
        self.assertTrue(report["complete"])
        kind, summary = self.summarized(report)
        self.assertEqual(kind, "cfg")
        self.assertLessEqual(len(report["paths"]), 4)
        exp = [0x1B, 0x18, 0x19, 0x1E, 0x1F, 0x1C, 0x1D, 0x12]
        ref = lambda s: int(all(((s[i] ^ 0x2A) + i) & 0xFF == (exp[i] + i) & 0xFF for i in range(8)))  # noqa: E731
        rng = random.Random(5)
        cases = [list(b"12345678")] + [[rng.randrange(256) for _ in range(8)] for _ in range(20000)]
        for i in range(8):
            for v in range(256):
                c = list(b"12345678")
                c[i] = v
                cases.append(c)
        if nativeir.find_clang() and nativeir.find_link():
            dll = nativeir.build_dll(report["ir"], os.path.splitext(report["ir"])[0] + ".check.dll")
            f = nativeir.load(dll, [8] * 8, 32)
            for c in cases:
                self.assertEqual(f(*c), ref(c), bytes(c))
        else:
            g = r["cfg"]
            for c in cases[:300]:
                got = g.evaluate({f"buf0_{j}": v for j, v in enumerate(c)})
                self.assertEqual(got & 0xFFFFFFFF, ref(c), bytes(c))


# ---- the dynamic engine on VMProtect 3.12 ----

@unittest.skipUnless(lazy_available() and os.path.isfile(T64_312), "Windows needed (its system DLLs) for the emulated snapshots")
class Dynamic312(unittest.TestCase):
    """VMProtect 3.12 end to end: the emulated snapshot (unpack.py) through the dynamic engine. The engine does not
    depend on the VM's version, so vmp_mba comes back as x + y the same as on the 3.11 samples."""

    def snap(self, exe):
        os.makedirs(CACHE, exist_ok=True)
        out = os.path.join(CACHE, "vmp312_" + os.path.splitext(os.path.basename(exe))[0] + ".snap")
        if not os.path.isfile(out):
            snapshot.take_emulated(exe, out)
        return out

    def check_mba(self, exe, vm):
        out = os.path.join(CACHE, "dyn312")
        code = dyn.main(["dyn", self.snap(exe), "--vm", f"{vm:x}", "--args", "2",
                         "--values", "0x12345678,0x0fedcba9", "--out", out, "--json", os.path.join(out, f"{vm:08x}.json")])
        self.assertEqual(code, 0)
        r = dict(dyn.last_result)
        rep, expr, report = r["replayer"], r["expression"], r["report"]
        self.assertEqual(report["family"], "3.6-3.12")
        self.assertEqual(report["paths"][0]["return"], hex(0x12345678 + 0x0FEDCBA9))
        ast = rep.ast  # vmp_mba: (x ^ y) + 2 * (x & y), that is x + y
        self.assertTrue(proven_equal(rep.ctx, ast, ast.extract(31, 0, expr),
                                     ast.bvadd(rep.var_ast["arg0"], rep.var_ast["arg1"])))

    def test_mba_x64(self):
        self.check_mba(T64_312, VMS64_312["mba"])

    def test_mba_x86(self):
        self.check_mba(T32_312, VMS32_312["mba"])

    # vmp_sum as on 3.11. On x64 the VM exits into a native lea rax, [rsi + rdi]: an address computed, not read,
    # which the rebuilt control flow must not take for a decision
    dyn, summarized, check_sum = Dynamic311.dyn, Dynamic311.summarized, Dynamic311.check_sum

    def test_sum_x64(self):
        self.check_sum(T64_312, VMS64_312["sum"], 64, self.snap(T64_312))

    def test_sum_x86_64bit_result(self):
        self.check_sum(T32_312, VMS32_312["sum"], 64, self.snap(T32_312))

    # vmp_check as on 3.11. On x64 the 8 tests are decisions at distinct sites (no site met twice in a path): the
    # paths multiply without repeating a decision, and the exploration must stop at a few of them all the same,
    # not enumerate --max-paths of the 256
    check_serial = Dynamic311.check_serial

    def test_check_serial_x64(self):
        self.check_serial(self.snap(T64_312), VMS64_312["check"])

    def test_check_serial_x86(self):
        self.check_serial(self.snap(T32_312), VMS32_312["check"])


XORPACK = os.path.join(ROOT, "tests", "tools", "xorpack.py")
PLAIN = {"x64": os.path.join(DATA, "native", "vmp_target_plain.exe"),
         "x86": os.path.join(DATA, "native", "vmp_target_plain32.exe")}


@unittest.skipUnless(sys.platform == "win32" and all(os.path.isfile(p) for p in PLAIN.values()),
                     "Windows and tests/native/build_plain.cmd needed")
class Unpacker(unittest.TestCase):
    """vmp-fusion's emulated loader (unpack.py / winproc.py) and peel.py"""

    def packed(self, arch):
        out = os.path.join(CACHE, "xorpack", f"packed_{arch}.exe")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        subprocess.run([sys.executable, "-I", XORPACK, PLAIN[arch], out], check=True)
        return out

    def check_xorpack(self, arch):
        from vmpfuse import unpack, pe
        packed = self.packed(arch)
        r = unpack.unpack(packed, os.path.join(CACHE, "xorpack", f"packed_{arch}.snap"), log=lambda *a: None)
        self.assertTrue(r["ok"], r["stop"])
        orig, dump = pe.load(PLAIN[arch]), pe.load(r["dump"])
        self.assertEqual(int(r["oep_rva"], 16), orig.entry_rva, "the original entry point")
        t = orig.sections[0]
        n = min(t.vsize, t.rawsize)
        self.assertEqual(dump.read(t.rva, n), orig.read(t.rva, n), "the code, byte for byte")

    def test_xorpack_x64(self):
        self.check_xorpack("x64")

    def test_xorpack_x86(self):
        self.check_xorpack("x86")

    def check_vmprotect(self, exe, arch):
        from vmpfuse import unpack, pe
        r = unpack.unpack(exe, os.path.join(CACHE, "unpack", os.path.basename(exe) + ".snap"), log=lambda *a: None)
        self.assertTrue(r["ok"], r["stop"])
        # VMProtect's loader found nothing wrong with the emulated process: its fatal errors are a hard error
        # (NtRaiseHardError) followed by ExitProcess(0xDEADC0DE)
        self.assertNotIn("hard error (message box)", {e["event"] for e in r["events"]})
        # the program's imports, recovered from the protector's stubs: those of the same program built plain
        sysdir = os.path.join(os.environ.get("SystemRoot", "C:" + os.sep + "Windows"),
                              "System32" if arch == "x64" else "SysWOW64")
        k32 = pe.load(os.path.join(sysdir, "kernel32.dll"))

        def canon(dll, name):
            if dll.lower() == "kernel32.dll" and name in k32.forwarders:
                return k32.forwarders[name].split(".")[-1]
            return name
        want = {canon(i.dll, i.name) for i in pe.load(PLAIN[arch]).imports}
        want -= {"VMProtectBeginVirtualization", "VMProtectEnd"}
        got = {i.name for i in pe.load(r["dump"]).imports}
        self.assertEqual(sorted(want - got), [], "every import of the program recovered")
        self.assertLess(r["seconds"], 30)

    def test_vmprotect_x64(self):
        self.check_vmprotect(T64, "x64")

    def test_vmprotect_x86(self):
        self.check_vmprotect(T32, "x86")

    def test_peel_identify(self):
        from vmpfuse import peel
        self.assertEqual(peel.layers(peel.identify(PLAIN["x64"])), [])
        self.assertEqual([f["name"] for f in peel.layers(peel.identify(self.packed("x64")))], ["unknown packer"])
        r = peel.identify(S309)
        self.assertEqual(peel.layers(r)[0]["name"], "VMProtect")
        self.assertEqual({v["family"] for v in r["vm_entries"]}, {"3.0-3.5"})

    def test_peel_auto(self):
        from vmpfuse import peel
        ctx = peel.auto(T32, os.path.join(CACHE, "peel", "t32"), log=lambda *a: None)
        self.assertEqual(peel.layers(ctx[0]["identify"])[0]["name"], "unknown packer")
        last = ctx[-1]
        self.assertEqual(peel.layers(last["identify"])[0]["name"], "VMProtect")
        self.assertEqual({v["family"] for v in last["identify"]["vm_entries"]}, {"3.6-3.12"})
        self.assertIn("vmpfuse devirt", last["next"])


NATIVE = os.path.join(DATA, "native", "vmp_target_plain.exe")


@unittest.skipUnless(os.path.isfile(NATIVE) and sys.platform == "win32", "tests/native/build_plain.cmd first")
class NativeSnapshot(unittest.TestCase):
    """the native snapshot: a running process (vmp_target.c built without VMProtect, waiting for a key), its image
    at its real (ASLR) base, emulated with the host's CPUID"""

    def test_mba_from_native_snapshot(self):
        os.makedirs(CACHE, exist_ok=True)
        snap, dump, meta = snapshot.take(NATIVE, ["wait"], 1500, os.path.join(CACHE, "native", "plain.snap"))
        self.assertFalse(meta.get("emulated"))
        self.assertNotEqual(meta["image_base"], 0x140000000, "the snapshot is at the process's base")
        out = os.path.join(CACHE, "native")
        code = dyn.main(["dyn", snap, "--export", "vmp_mba", "--args", "2", "--values", "0x12345678,0x0fedcba9",
                         "--out", out, "--json", os.path.join(out, "mba.json")])
        self.assertEqual(code, 0)
        r = dict(dyn.last_result)
        rep, expr = r["replayer"], r["expression"]
        self.assertTrue(proven_equal(rep.ctx, rep.ast, rep.ast.extract(31, 0, expr),
                                     rep.ast.bvadd(rep.var_ast["arg0"], rep.var_ast["arg1"])))


@unittest.skipUnless(lazy_available() and os.path.isfile(VTIL64), "Windows and the x64 build needed")
class Driver(unittest.TestCase):
    def test_311_goes_to_dynamic_engine(self):
        snap = snap_of(T64)
        out = os.path.join(CACHE, "devirt64")
        js = os.path.join(out, "devirt.json")
        code = driver.main(["devirt", snap, "--vms", "31d4d", "--args", "2", "--out", out, "--json", js])
        self.assertEqual(code, 0)
        vm = json.load(open(js))["vms"][0]
        self.assertEqual(vm["family"], "3.6-3.12")
        self.assertEqual(vm["chain"], ["dyn"])
        self.assertEqual(vm["engine"], "dyn")
        self.assertTrue(vm["ok"])

    def test_forced_novmp_then_fallback(self):
        # NoVmp forced first on a 3.11 VM: it refuses, the chain goes on to the dynamic engine
        snap = snap_of(T64)
        out = os.path.join(CACHE, "devirt64b")
        js = os.path.join(out, "devirt.json")
        code = driver.main(["devirt", snap, "--vms", "31d4d", "--chain", "novmp,dyn", "--args", "2",
                            "--out", out, "--json", js])
        self.assertEqual(code, 0)
        vm = json.load(open(js))["vms"][0]
        self.assertEqual([a["engine"] for a in vm["attempts"]], ["novmp", "dyn"])
        self.assertFalse(vm["attempts"][0]["ok"])
        self.assertEqual(vm["engine"], "dyn")


@unittest.skipUnless(os.path.isfile(VTIL64) and os.path.isfile(VTIL32), "build.ps1 -Target x64 / x86 first")
class NoVmEntry(unittest.TestCase):
    """devirt on a file where the scan finds nothing says why"""

    def devirt(self, image):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = driver.main(["devirt", image, "--out", os.path.join(CACHE, "noentry")])
        self.assertEqual(code, 3)
        self.assertIn("no VM entry found", out.getvalue())
        return out.getvalue()

    def test_packed(self):
        for name in ("vmp_target64.vmp.exe", "vmp_target32.vmp.exe"):
            out = self.devirt(os.path.join(DATA, "vmp311", name))
            self.assertIn("looks packed", out)
            self.assertIn("vmpfuse.py unpack", out)

    def test_not_protected(self):
        for name in ("vmp_target_plain.exe", "vmp_target_plain32.exe"):
            out = self.devirt(os.path.join(DATA, "native", name))
            self.assertNotIn("looks packed", out)
            self.assertIn("3.0 - 3.12", out)


# ---- peel beyond native programs ----

TOOLS = os.path.join(ROOT, "tests", "tools")
CSC = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe")


def which(name):
    import shutil
    return shutil.which(name)


def run_out(cmd, **kw):
    """a program's standard output, as UTF-8 text"""
    r = subprocess.run(cmd, capture_output=True, timeout=300, **kw)
    return r.returncode, r.stdout.decode("utf-8", "replace").replace("\r\n", "\n")


def read_text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def write_bytes(path, data):
    with open(path, "wb") as f:
        f.write(data)


def tool(name, *args):
    subprocess.run([sys.executable, "-I", os.path.join(TOOLS, name), *args], check=True, capture_output=True)


class PeelDotNet(unittest.TestCase):
    """.NET: names renamed and strings decrypted, the assembly still running the same; what Costura embeds"""

    @classmethod
    def setUpClass(cls):
        if not os.path.isfile(CSC):
            raise unittest.SkipTest("the .NET Framework's csc.exe is needed")
        cls.dir = os.path.join(CACHE, "peel_dotnet")
        os.makedirs(cls.dir, exist_ok=True)
        cls.sample = os.path.join(cls.dir, "Sample.exe")
        subprocess.run([CSC, "-nologo", "-optimize", "-out:" + cls.sample,
                        os.path.join(ROOT, "tests", "native", "dotnet", "Sample.cs")], check=True, capture_output=True)
        cls.garbled = os.path.join(cls.dir, "garbled.exe")
        tool("netgarble.py", cls.sample, cls.garbled)

    def test_rename(self):
        from vmpfuse import peel
        from vmpfuse.layers import dotnet
        ref = run_out([self.sample])
        self.assertEqual(run_out([self.garbled]), ref, "the garbled assembly still runs the same")
        r = peel.identify(self.garbled)
        self.assertIn("renamed definitions", {f["name"] for f in r["findings"]})
        res = peel.peel_once(self.garbled, os.path.join(self.dir, "renamed"), r, log=lambda *a: None)
        clean = res["clean"]
        self.assertEqual(run_out([clean]), ref, "the renamed assembly runs the same")
        md = dotnet.Assembly(clean).md
        names = [md.string(x[1]) for x in md.rows[0x02]] + [md.string(x[3]) for x in md.rows[0x06]] + \
                [md.string(x[1]) for x in md.rows[0x04]]
        self.assertEqual([n for n in names if dotnet.garbled(n)], [], "no garbled name left")

    def test_strings(self):
        from vmpfuse import peel
        from vmpfuse.layers import cil, dotnet
        d = os.path.join(self.dir, "strings")
        tool("netstrings.py", d)
        exe = os.path.join(d, "StrSample.exe")
        subprocess.run([CSC, "-nologo", "-optimize", "-out:" + exe, os.path.join(d, "StrSample.cs")], check=True,
                       capture_output=True)
        expected = read_text(os.path.join(d, "expected.txt"))
        self.assertEqual(run_out([exe])[1], expected)
        res = peel.peel_once(exe, os.path.join(d, "out"), log=lambda *a: None)
        self.assertEqual(len(res["strings"]), 8)
        self.assertEqual(run_out([res["clean"]])[1], expected, "the rewritten assembly runs the same")
        # Main calls no decryptor any more, and its strings are plain ldstr
        asm = dotnet.Assembly(res["clean"])
        md = asm.md
        main = next(r for r in md.rows[0x06] if md.string(r[3]) == "Main")
        called = {md.string(md.rows[0x06][(a & 0xFFFFFF) - 1][3]) for _, op, a, _ in cil.decode(asm.method_body(main[0])[0])[0]
                  if op == 0x28 and a >> 24 == 0x06}
        self.assertFalse(called & {"D", "G"}, called)
        self.assertIn("blob string one", [s for _, s in md.user_strings()])

    def test_costura(self):
        # an assembly carrying the garbled one as Costura does (a deflated resource): peel finds it, renames it
        import zlib
        from vmpfuse import peel
        d = os.path.join(self.dir, "costura")
        os.makedirs(d, exist_ok=True)
        comp = zlib.compressobj(9, zlib.DEFLATED, -15)
        res_path = os.path.join(d, "costura.inner.dll.compressed")
        with open(self.garbled, "rb") as f:
            write_bytes(res_path, comp.compress(f.read()) + comp.flush())
        src = os.path.join(d, "Outer.cs")
        write_bytes(src, b'class Outer { static void Main() { System.Console.WriteLine("outer"); } }\n')
        outer = os.path.join(d, "Outer.exe")
        subprocess.run([CSC, "-nologo", "-out:" + outer, "-resource:" + res_path + ",costura.inner.dll.compressed",
                        src], check=True, capture_output=True)
        r = peel.identify(outer)
        self.assertIn("Costura.Fody", {f["name"] for f in r["findings"]})
        ctx = peel.auto(outer, os.path.join(d, "peeled"), log=lambda *a: None)
        inner = [s for s in ctx if s["depth"] == 1]
        self.assertEqual(len(inner), 1)
        self.assertIn("renamed definitions", {f["name"] for f in inner[0]["identify"]["findings"]})
        self.assertEqual(run_out([inner[0]["peel"]["clean"]]), run_out([self.sample]))


JAVAC, JAVA = which("javac"), which("java")


@unittest.skipUnless(JAVAC and JAVA, "a JDK is needed")
class PeelJava(unittest.TestCase):
    """Java: strings decrypted by the bytecode interpreter (Allatori's, an int key's, ZKM's ways), the jar still
    running the same; a jar wrapped in an exe"""

    @classmethod
    def setUpClass(cls):
        import zipfile
        cls.dir = os.path.join(CACHE, "peel_java")
        tool("javastrings.py", cls.dir)
        classes = os.path.join(cls.dir, "classes")
        os.makedirs(classes, exist_ok=True)
        subprocess.run([JAVAC, "-encoding", "UTF-8", "-d", classes, os.path.join(cls.dir, "Main.java"),
                        os.path.join(cls.dir, "Strs.java")], check=True, capture_output=True)
        cls.jar = os.path.join(cls.dir, "app.jar")
        with zipfile.ZipFile(cls.jar, "w") as z:
            z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nMain-Class: Main\r\n\r\n")
            for n in ("Main.class", "Strs.class"):
                z.write(os.path.join(classes, n), n)
        cls.expected = read_text(os.path.join(cls.dir, "expected.txt"))

    def run_jar(self, jar):
        # stdout.encoding: JDK 19+; sun.stdout.encoding: JDK 8 - 18 (else the console's code page: '?' for 中)
        return run_out([JAVA, "-Dstdout.encoding=UTF-8", "-Dsun.stdout.encoding=UTF-8", "-jar", jar])[1]

    def test_strings(self):
        from vmpfuse import peel
        from vmpfuse.layers import java
        import zipfile
        self.assertEqual(self.run_jar(self.jar), self.expected)
        r = peel.identify(self.jar)
        self.assertIn("string encryption", {f["name"] for f in r["findings"]})
        res = peel.peel_once(self.jar, os.path.join(self.dir, "out"), r, log=lambda *a: None)
        self.assertEqual(len(res["strings"]), 11)
        self.assertEqual(self.run_jar(res["clean"]), self.expected, "the rewritten jar runs the same")
        with zipfile.ZipFile(res["clean"]) as z:
            main = java.ClassFile(z.read("Main.class"))
        calls = set()
        for m in main.methods:
            if m.name in ("main", "helper") and m.code:
                for pc, op, _ in java.instructions(m.code)[0]:
                    if op == 0xB8:
                        calls.add(main.ref(struct_unpack(">H", m.code, pc + 1))[1])
                    if op == 0xB2:
                        calls.add("getstatic " + main.ref(struct_unpack(">H", m.code, pc + 1))[1])
        self.assertFalse(calls & {"a", "b", "getstatic z"}, calls)
        self.assertIn("keyed on its caller", main.strings())

    def test_control_flow(self):
        # flattened methods (tests/tools/jflatten.py): every transition relinked in place, the class verified and
        # run by the JVM as before
        from vmpfuse import peel
        d = os.path.join(CACHE, "peel_jflow")
        tool("jflatten.py", d)
        classes = os.path.join(d, "classes")
        os.makedirs(classes, exist_ok=True)
        subprocess.run([JAVAC, "-d", classes, os.path.join(d, "Flat.java")], check=True, capture_output=True)
        expected = read_text(os.path.join(d, "expected.txt"))
        cls = os.path.join(classes, "Flat.class")
        r = peel.identify(cls)
        self.assertIn("control flow flattening", {f["name"] for f in r["findings"]})
        out = os.path.join(d, "out")
        res = peel.peel_once(cls, out, r, log=lambda *a: None)
        self.assertEqual(sum(m["gotos"] for m in res["control_flow"]), 12, "4 + 8 transitions")
        # the entries too: the code laid out again with a jump (and the dispatcher's stores) before the dispatcher
        self.assertEqual(sum(m["entries"] for m in res["control_flow"]), 2, "both methods' entries")
        run_dir = os.path.join(d, "run")
        os.makedirs(run_dir, exist_ok=True)
        import shutil
        shutil.copyfile(res["clean"], os.path.join(run_dir, "Flat.class"))
        self.assertEqual(run_out([JAVA, "-cp", run_dir, "Flat"])[1], expected)

    def test_wrapped_jar(self):
        from vmpfuse import peel
        exe = os.path.join(self.dir, "wrapped.exe")
        with open(os.path.join(DATA, "native", "vmp_target_plain.exe"), "rb") as f, open(self.jar, "rb") as j:
            write_bytes(exe, f.read() + j.read())
        r = peel.identify(exe)
        self.assertEqual(r["kind"], "Java wrapper")
        ctx = peel.auto(exe, os.path.join(self.dir, "wrapped"), log=lambda *a: None)
        jar_step = [s for s in ctx if s["depth"] == 1][0]
        self.assertEqual(jar_step["identify"]["kind"], "Java")
        self.assertEqual(self.run_jar(jar_step["peel"]["clean"]), self.expected)


def struct_unpack(fmt, data, off):
    import struct
    return struct.unpack_from(fmt, data, off)[0]


class PeelScripts(unittest.TestCase):
    """scripts: the layers of PowerShell, JavaScript, VBScript, batch and Python obfuscation, down to the payload;
    each peeled layer still runs the same where its interpreter is here"""

    @classmethod
    def setUpClass(cls):
        cls.dir = os.path.join(CACHE, "peel_scripts")
        tool("scriptobf.py", cls.dir)
        cls.samples = json.loads(read_text(os.path.join(cls.dir, "samples.json")))

    def test_payloads(self):
        from vmpfuse import peel
        for name, payload in self.samples.items():
            with self.subTest(name):
                path = os.path.join(self.dir, name)
                r = peel.identify(path)
                self.assertEqual(r["kind"], "script")
                self.assertGreater(len(r["info"]["layers"]), 1)
                res = peel.peel_once(path, os.path.join(self.dir, "out", name), r, log=lambda *a: None)
                last = read_text(res["clean"])
                self.assertIn(payload, last)

    def check_layers_run(self, name, interpreter, ext):
        from vmpfuse import peel
        path = os.path.join(self.dir, name)
        ref = run_out(interpreter + [path])
        res = peel.peel_once(path, os.path.join(self.dir, "run", name), log=lambda *a: None)
        for p in res["outputs"]:
            if p.endswith(ext):
                self.assertEqual(run_out(interpreter + [p]), ref, os.path.basename(p))

    @unittest.skipUnless(which("pwsh") or which("powershell"), "PowerShell is needed")
    def test_powershell_layers_run(self):
        self.check_layers_run("ps_layers.ps1", [which("pwsh") or which("powershell"), "-NoProfile", "-File"], ".ps1")

    @unittest.skipUnless(which("node"), "Node.js is needed")
    def test_javascript_layers_run(self):
        self.check_layers_run("js_layers.js", [which("node")], ".js")

    def test_archive(self):
        # a zip carrying a script: extracted, then peeled
        import zipfile
        from vmpfuse import peel
        z = os.path.join(self.dir, "bundle.zip")
        with zipfile.ZipFile(z, "w") as f:
            f.write(os.path.join(self.dir, "vb_layers.vbs"), "inner/vb_layers.vbs")
        ctx = peel.auto(z, os.path.join(self.dir, "zip"), log=lambda *a: None)
        self.assertEqual([s["identify"]["kind"] for s in ctx], ["archive", "script"])
        last = read_text(ctx[1]["peel"]["clean"])
        self.assertIn(self.samples["vb_layers.vbs"], last)


class PeelPython(unittest.TestCase):
    """a frozen program (PyInstaller's archive format): its script and PYZ modules out as .pyc files that run"""

    def test_pyinstaller(self):
        from vmpfuse import peel
        d = os.path.join(CACHE, "peel_python")
        os.makedirs(d, exist_ok=True)
        exe = os.path.join(d, "frozen.exe")
        tool("pyfreeze.py", os.path.join(DATA, "native", "vmp_target_plain.exe"), exe)
        r = peel.identify(exe)
        self.assertEqual(r["kind"], "frozen Python")
        self.assertEqual(r["info"]["scripts"], ["main"])
        ctx = peel.auto(exe, os.path.join(d, "peeled"), log=lambda *a: None)
        outs = ctx[0]["peel"]["outputs"]
        main = [p for p in outs if p.endswith("main.pyc")][0]
        helper = os.path.join(os.path.dirname(main), "PYZ", "helper.pyc")
        self.assertTrue(os.path.isfile(helper))
        import shutil
        shutil.copyfile(helper, os.path.join(os.path.dirname(main), "helper.pyc"))
        self.assertEqual(run_out([sys.executable, "-E", "-s", main], cwd=os.path.dirname(main))[1].strip(),
                         "frozen main says hello peel from the PYZ")


sys.path.insert(0, TOOLS)
import realtools  # noqa: E402


def methods_named(asm, names):
    md = asm.md
    return {md.string(r[3]): r for r in md.rows[0x06] if md.string(r[3]) in names}


@unittest.skipUnless(os.path.isfile(CSC), "the .NET Framework's csc.exe is needed")
class PeelDotNetProtections(unittest.TestCase):
    """ConfuserEx's constants (an LZMA decoder in IL, a generic Get<T>) and switch-based control flow flattening,
    in programs written as ConfuserEx's output (tests/tools/confuserlike.py, flatten.py) and garbled"""

    def build(self, tool_name, source, name):
        d = os.path.join(CACHE, "peel_protections", name)
        tool(tool_name, d)
        exe = os.path.join(d, name + ".exe")
        subprocess.run([CSC, "-nologo", "-optimize", "-out:" + exe, os.path.join(d, source)], check=True,
                       capture_output=True)
        garbled = os.path.join(d, name + ".garbled.exe")
        tool("netgarble.py", exe, garbled)
        return d, exe, garbled, read_text(os.path.join(d, "expected.txt"))

    def test_confuser_constants(self):
        from vmpfuse import peel
        from vmpfuse.layers import cil, dotnet
        d, exe, garbled, expected = self.build("confuserlike.py", "Protected.cs", "Protected")
        self.assertEqual(run_out([exe])[1], expected)
        self.assertEqual(run_out([garbled])[1], expected)
        r = peel.identify(garbled)
        self.assertIn("constants encryption (ConfuserEx style)", {f["name"] for f in r["findings"]})
        res = peel.peel_once(garbled, os.path.join(d, "peeled"), r, log=lambda *a: None)
        self.assertEqual(len(res["strings"]), 11, "4 strings, 3 ints, 2 longs, 2 doubles")
        self.assertEqual(run_out([res["clean"]])[1], expected, "the peeled assembly runs the same")
        asm = dotnet.Assembly(res["clean"])
        main = methods_named(asm, {"Main"})["Main"]
        generic_calls = [a for _, op, a, _ in cil.decode(asm.method_body(main[0])[0])[0] if op == 0x28 and a >> 24 == 0x2B]
        self.assertEqual(generic_calls, [], "Main calls no Get<T> any more")

    def test_control_flow(self):
        from vmpfuse import peel
        from vmpfuse.layers import cil, dotnet
        d, exe, garbled, expected = self.build("flatten.py", "Flat.cs", "Flat")
        self.assertEqual(run_out([exe])[1], expected)
        r = peel.identify(garbled)
        self.assertIn("control flow flattening", {f["name"] for f in r["findings"]})
        res = peel.peel_once(garbled, os.path.join(d, "peeled"), r, log=lambda *a: None)
        self.assertEqual(len(res["control_flow"]), 3)
        self.assertEqual(run_out([res["clean"]])[1], expected, "the rebuilt assembly runs the same")
        asm = dotnet.Assembly(res["clean"])
        for row in asm.md.rows[0x06]:
            if row[0] and asm.md.string(row[3]) != "Main" and not asm.md.string(row[3]).startswith("."):
                ops = [op for _, op, _, _ in cil.decode(asm.method_body(row[0])[0])[0]]
                self.assertNotIn(0x45, ops, "no dispatcher left")


class PeelMoreScripts(unittest.TestCase):
    """the Windows Script Encoder (VBE / JSE) and javascript-obfuscator's string arrays, rotation, encodings,
    control flow flattening and proxy objects"""

    @unittest.skipUnless(sys.platform == "win32" and which("cscript"), "Windows' Script Encoder and cscript needed")
    def test_script_encoder(self):
        from vmpfuse import peel
        from vmpfuse.layers import scripts
        d = os.path.join(CACHE, "peel_vbe")
        os.makedirs(d, exist_ok=True)
        rnd = random.Random(3)
        alphabet = [chr(c) for c in range(32, 127)] + ["\t", "\r\n", "\n", "é", "<", ">", "@"]
        text = "".join(rnd.choice(alphabet) for _ in range(4000))
        self.assertEqual(scripts.script_decode(realtools.script_encode(text, ".vbs")), text,
                         "the decoder inverts Windows' encoder")
        for name, src, ext in (("t.vbe", 'Dim g\r\ng = "Hello <encoded> @ world"\r\nWScript.Echo g & " " & (6 * 7)\r\n', ".vbs"),
                               ("t.jse", 'var s = "encoded <jscript> @ ok";\r\nWScript.Echo(s + " " + (6 * 7));\r\n', ".js")):
            p = os.path.join(d, name)
            with open(p, "w", encoding="utf-8", newline="") as f:
                f.write(realtools.script_encode(src, ext))
            ran = run_out(["cscript", "//nologo", p])[1]
            r = peel.identify(p)
            self.assertIn("Microsoft Script Encoder", {f["name"] for f in r["findings"]})
            res = peel.peel_once(p, os.path.join(d, "out", name), r, log=lambda *a: None)
            with open(res["clean"], encoding="utf-8", newline="") as f:
                decoded = f.read()
            self.assertEqual(decoded, src)
            plain = os.path.join(d, "plain" + ext)
            write_bytes(plain, decoded.encode())
            self.assertEqual(run_out(["cscript", "//nologo", plain])[1], ran)

    @unittest.skipUnless(which("node"), "Node.js is needed")
    def test_obfuscator_io(self):
        from vmpfuse.layers import scripts
        d = os.path.join(CACHE, "peel_jsobf")
        tool("jsobfio.py", d)
        ref = run_out([which("node"), os.path.join(d, "plain.js")])
        for enc in ("none", "base64", "rc4"):
            with self.subTest(enc):
                path = os.path.join(d, f"obf_{enc}.js")
                self.assertEqual(run_out([which("node"), path]), ref, "the obfuscated program runs")
                r = scripts.peel(read_text(path), "javascript")
                last = r["layers"][-1]["text"]
                out = os.path.join(d, f"peeled_{enc}.js")
                write_bytes(out, last.encode("utf-8"))
                self.assertEqual(run_out([which("node"), out]), ref, "the peeled program runs the same")
                for gone in ("_0x3a9e", "_0x2f1c", "switch", "aBcDe", "parseInt"):
                    self.assertNotIn(gone, last)
                self.assertIn('"Hello, "', last)
                self.assertIn("gamma é", last)


class PeelCrypto(unittest.TestCase):
    """AES against FIPS-197 and SP 800-38A; PyInstaller 3.x - 5.x's encrypted modules (CTR, CFB8), key found"""

    def test_aes_vectors(self):
        from vmpfuse.layers import aes
        block = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(aes.encrypt_block(aes.expand_key(bytes(range(16))), block).hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(aes.encrypt_block(aes.expand_key(bytes(range(24))), block).hex(), "dda97ca4864cdfe06eaf70a0ec0d7191")
        self.assertEqual(aes.encrypt_block(aes.expand_key(bytes(range(32))), block).hex(), "8ea2b7ca516745bfeafc49904b496089")
        k = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        self.assertEqual(aes.ctr(k, bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
                                 bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")).hex(), "874d6191b620e3261bef6864990db6ce")
        self.assertEqual(aes.cfb8_encrypt(k, bytes(range(16)), bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d")).hex(),
                         "3b79424c9c0dd436bace9e0ed4586a4f32b9")

    def test_pyinstaller_encrypted(self):
        from vmpfuse import peel
        import shutil
        for mode in ("ctr", "cfb8"):
            with self.subTest(mode):
                d = os.path.join(CACHE, "peel_pyenc", mode)
                os.makedirs(d, exist_ok=True)
                exe = os.path.join(d, "frozen.exe")
                tool("pyfreeze.py", os.path.join(DATA, "native", "vmp_target_plain.exe"), exe, "s3cret-key", mode)
                r = peel.identify(exe)
                self.assertIn("PyInstaller encrypted modules", {f["name"] for f in r["findings"]})
                ctx = peel.auto(exe, os.path.join(d, "peeled"), log=lambda *a: None)
                main = [p for p in ctx[0]["peel"]["outputs"] if p.endswith("main.pyc")][0]
                here = os.path.dirname(main)
                shutil.copyfile(os.path.join(here, "PYZ", "helper.pyc"), os.path.join(here, "helper.pyc"))
                self.assertEqual(run_out([sys.executable, "-E", "-s", main], cwd=here)[1].strip(),
                                 "frozen main says hello peel from the PYZ")


class PeelRealTools(unittest.TestCase):
    """the real obfuscators and packers, where tests/tools/realtools.py set them up (realtools.py setup ...)"""

    @unittest.skipUnless(realtools.obfuscar_command() and os.path.isfile(CSC), "Obfuscar (realtools.py setup) needed")
    def test_obfuscar(self):
        # Obfuscar's renaming (short, Unicode, Korean names, overloaded by signature) and its string hiding (a
        # getter per string, the data xor-ed in a static constructor): the peeled assembly runs as the original
        from vmpfuse import peel
        from vmpfuse.layers import cil, dotnet
        d = os.path.join(CACHE, "peel_obfuscar")
        sample = os.path.join(d, "Sample.exe")
        os.makedirs(d, exist_ok=True)
        subprocess.run([CSC, "-nologo", "-optimize", "-out:" + sample,
                        os.path.join(ROOT, "tests", "native", "dotnet", "Sample.cs")], check=True, capture_output=True)
        ref = run_out([sample])
        for names in ("plain", "unicode", "korean"):
            with self.subTest(names):
                obf = realtools.obfuscar(sample, os.path.join(d, names), names)
                self.assertEqual(run_out([obf]), ref, "Obfuscar's output runs the same")
                r = peel.identify(obf)
                found = {f["name"] for f in r["findings"]}
                self.assertIn("Obfuscar", found)
                self.assertIn("string encryption", found)
                res = peel.peel_once(obf, os.path.join(d, names + "_peeled"), r, log=lambda *a: None)
                self.assertEqual(run_out([res["clean"]]), ref, "the peeled assembly runs the same")
                asm = dotnet.Assembly(res["clean"])
                md = asm.md
                # the program's methods call no string getter any more; the strings are back in #US
                hidden = {i for i, row in enumerate(md.rows[0x02])
                          if md.string(row[1]).startswith("<PrivateImplementationDetails>{")}
                owner = {}
                for t in range(len(md.rows[0x02])):
                    a, b = dotnet._method_range(md, t)
                    for m in range(a, b):
                        owner[m + 1] = t
                for mrow, row in enumerate(md.rows[0x06], 1):
                    if owner[mrow] in hidden or not row[0]:
                        continue
                    for _, op, arg, _ in cil.decode(asm.method_body(row[0])[0])[0]:
                        if op == 0x28 and arg >> 24 == 0x06:
                            self.assertNotIn(owner[arg & 0xFFFFFF], hidden, md.string(row[3]))
                self.assertIn(" plain text survives", [s for _, s in md.user_strings()])
                defs = [md.string(x[1]) for x in md.rows[0x02]] + [md.string(x[3]) for x in md.rows[0x06]]
                self.assertEqual([n for n in defs if dotnet.garbled(n)], [])

    CONFUSEREX = {
        "constants normal": {"constants": {"mode": "normal", "elements": "SNPI"}},
        "constants dynamic": {"constants": {"mode": "dynamic", "elements": "SNPI"}},
        "constants x86": {"constants": {"mode": "x86", "elements": "SNPI"}},
        "ctrl flow normal": {"ctrl flow": {"predicate": "normal"}},
        "ctrl flow expression": {"ctrl flow": {"predicate": "expression"}},
        "ctrl flow x86": {"ctrl flow": {"predicate": "x86"}},
        "rename": {"rename": {}},
        "anti tamper": {"anti tamper": {"mode": "normal"}},
        # (its output does not run on .NET Framework 4.8: ConfuserEx 1.0's compileMethod hook predates that JIT)
        "anti tamper jit": {"anti tamper": {"mode": "jit"}},
        "maximum": {"anti debug": {}, "anti dump": {}, "anti ildasm": {}, "anti tamper": {"mode": "normal"},
                    "constants": {"mode": "dynamic", "elements": "SNPI"}, "ctrl flow": {"predicate": "expression"},
                    "invalid metadata": {}, "ref proxy": {}, "resources": {}, "rename": {}},
    }

    @unittest.skipUnless(realtools.confuserex_command() and os.path.isfile(CSC), "ConfuserEx (realtools.py setup) needed")
    def test_confuserex(self):
        # ConfuserEx 1.0 itself: constants (its LZMA runtime, dynamic ciphers, x86 native decoders), control flow
        # (normal, expression and x86 predicates), renaming, anti-tamper, and everything together with invalid
        # metadata and reference proxies: the peeled assembly runs as the original
        from vmpfuse import peel
        from vmpfuse.layers import cil, dotnet
        d = os.path.join(CACHE, "peel_confuserex")
        sample = os.path.join(d, "Sample.exe")
        os.makedirs(d, exist_ok=True)
        subprocess.run([CSC, "-nologo", "-optimize", "-out:" + sample,
                        os.path.join(ROOT, "tests", "native", "dotnet", "Sample.cs")], check=True, capture_output=True)
        ref = run_out([sample])
        for name, protections in self.CONFUSEREX.items():
            with self.subTest(name):
                key = name.replace(" ", "_")
                obf = realtools.confuserex(sample, os.path.join(d, key), protections)
                if protections.get("anti tamper", {}).get("mode") != "jit":
                    self.assertEqual(run_out([obf]), ref, "ConfuserEx's output runs the same")
                r = peel.identify(obf)
                self.assertIn("ConfuserEx", {f["name"] for f in r["findings"]})
                res = peel.peel_once(obf, os.path.join(d, key + "_peeled"), r, log=lambda *a: None)
                self.assertEqual(run_out([res["clean"]]), ref, "the peeled assembly runs the same")
                if "constants" in protections:
                    self.assertGreaterEqual(len(res.get("strings", [])), 20, "the constants decrypted")
                    self.assertIn(" plain text survives", [s for _, s in dotnet.Assembly(res["clean"]).md.user_strings()])
                if "ctrl flow" in protections:
                    self.assertTrue(res.get("control_flow"))
                    self.assertNotIn("control flow flattening", {f["name"] for f in dotnet.identify(res["clean"])["findings"]})
                if "anti tamper" in protections:
                    self.assertTrue(res.get("anti_tamper"))
                    if protections["anti tamper"]["mode"] == "jit":
                        # the bodies come from running the hook itself: the methods compiled through it
                        self.assertEqual(res["anti_tamper"].get("mode"), "jit")
                        self.assertEqual(res["anti_tamper"].get("via"), "hook")
                        self.assertGreaterEqual(res["anti_tamper"].get("methods", 0), 20)
                        # when the hook cannot be run, the table it reads gives the same bodies
                        def no_hook(self):
                            raise cil.Unsupported("test: no hook")
                        saved = cil.ClrJit.compile_all
                        cil.ClrJit.compile_all = no_hook
                        try:
                            fallback = os.path.join(d, key + "_table.exe")
                            r2 = cil.remove_anti_tamper(obf, fallback, log=lambda *a: None)
                        finally:
                            cil.ClrJit.compile_all = saved
                        self.assertEqual(r2.get("via"), "table")
                        self.assertEqual(r2["methods"], res["anti_tamper"]["methods"])
                        self.assertEqual(run_out([fallback]), ref)
                    # every method body readable again
                    asm = dotnet.Assembly(res["clean"])
                    for row in asm.md.rows[0x06]:
                        if row[0] and not row[1] & 3:
                            cil.decode(asm.method_body(row[0])[0])

    JSOBF = {
        "default": {},
        "string array": {"--string-array-threshold": 1, "--string-array-rotate": True, "--string-array-encoding": "none"},
        "base64": {"--string-array-threshold": 1, "--string-array-encoding": "base64"},
        "rc4": {"--string-array-threshold": 1, "--string-array-encoding": "rc4"},
        "control flow": {"--string-array-threshold": 1, "--control-flow-flattening": True,
                         "--control-flow-flattening-threshold": 1},
        "calls transform": {"--string-array-threshold": 1, "--transform-object-keys": True,
                            "--string-array-calls-transform": True, "--string-array-calls-transform-threshold": 1},
        "wrappers": {"--string-array-threshold": 1, "--string-array-wrappers-count": 3,
                     "--string-array-wrappers-type": "function", "--string-array-wrappers-chained-calls": True,
                     "--string-array-index-shift": True},
        "split strings": {"--string-array-threshold": 1, "--split-strings": True, "--split-strings-chunk-length": 3},
        "dead code": {"--string-array-threshold": 1, "--dead-code-injection": True,
                      "--dead-code-injection-threshold": 1},
        "high": {"--options-preset": "high-obfuscation"},
    }

    @unittest.skipUnless(realtools.jsobfuscator_command(), "javascript-obfuscator (realtools.py setup) needed")
    def test_javascript_obfuscator(self):
        from vmpfuse.layers import scripts
        d = os.path.join(CACHE, "peel_realjs")
        os.makedirs(d, exist_ok=True)
        tool("jsobfio.py", d)  # its plain.js
        plain = os.path.join(d, "plain.js")
        node = which("node")

        def output(path):
            # (a debug-protected program never exits: what it printed in a few seconds)
            try:
                return subprocess.run([node, path], capture_output=True, timeout=15).stdout
            except subprocess.TimeoutExpired as e:
                return e.stdout or b""
        ref = output(plain)
        for name, options in self.JSOBF.items():
            with self.subTest(name):
                obf = realtools.jsobfuscate(plain, os.path.join(d, name.replace(" ", "_") + ".obf.js"), options)
                obf_out = output(obf)
                if name != "high":
                    self.assertEqual(obf_out, ref)
                r = scripts.peel(read_text(obf), "javascript")
                last = r["layers"][-1]["text"]
                peeled = os.path.join(d, name.replace(" ", "_") + ".peeled.js")
                write_bytes(peeled, last.encode("utf-8"))
                self.assertEqual(output(peeled), obf_out, "the peeled program behaves as the obfuscated one")
                for text in ('"Hello, "', '"alpha"', '"sum/product: "'):
                    self.assertIn(text, last.replace("alpha-beta-gamma", '"alpha"'))
                if name != "high":
                    self.assertLess(len(last), 400, "nothing of the machinery left")

    @unittest.skipUnless(realtools.pyinstaller_available(), "PyInstaller (realtools.py setup) needed")
    def test_pyinstaller(self):
        from vmpfuse import peel
        import shutil
        d = os.path.join(CACHE, "peel_pyinstaller")
        os.makedirs(d, exist_ok=True)
        script = os.path.join(d, "frozen_app.py")
        write_bytes(script, b'import json\nimport helpermod\nprint("real pyinstaller:", helpermod.greet("peel"), '
                            b'json.dumps({"n": 6 * 7}))\n')
        write_bytes(os.path.join(d, "helpermod.py"), b'def greet(who):\n    return "hello " + who + " from a module"\n')
        exe = realtools.pyinstaller(script, os.path.join(d, "build"))
        expected = 'real pyinstaller: hello peel from a module {"n": 42}'
        self.assertEqual(run_out([exe])[1].strip(), expected)
        r = peel.identify(exe)
        self.assertEqual(r["kind"], "frozen Python")
        self.assertIn("frozen_app", r["info"]["scripts"])
        ctx = peel.auto(exe, os.path.join(d, "peeled"), log=lambda *a: None)
        main = [p for p in ctx[0]["peel"]["outputs"] if p.endswith("frozen_app.pyc")][0]
        here = os.path.dirname(main)
        shutil.copyfile(os.path.join(here, "PYZ", "helpermod.pyc"), os.path.join(here, "helpermod.pyc"))
        _, py = realtools.pyinstaller_paths()
        self.assertEqual(run_out([py, "-E", "-s", main], cwd=here)[1].strip(), expected)

    PROGUARD = {
        "default": [],
        "aggressive": ["-optimizationpasses 5", "-overloadaggressively", "-allowaccessmodification",
                       "-repackageclasses ''", "-mergeinterfacesaggressively"],
    }

    @unittest.skipUnless(realtools.proguard_command() and JAVAC and JAVA, "ProGuard (realtools.py setup) and a JDK needed")
    def test_proguard(self):
        # ProGuard (shrinking, optimization - locals merged, code moved -, renaming with overloads) over a program
        # whose strings are encrypted (tests/tools/javastrings.py) and whose methods are flattened (jflatten.py):
        # its strings and control flow still recovered, the peeled jar running the same
        from vmpfuse import peel
        from vmpfuse.layers import java
        import zipfile
        d = os.path.join(CACHE, "peel_proguard")
        src, classes = os.path.join(d, "src"), os.path.join(d, "classes")
        tool("javastrings.py", src)
        tool("jflatten.py", os.path.join(d, "srcf"))
        os.makedirs(classes, exist_ok=True)
        subprocess.run([JAVAC, "--release", "17", "-encoding", "UTF-8", "-d", classes,
                        os.path.join(src, "Main.java"), os.path.join(src, "Strs.java"),
                        os.path.join(d, "srcf", "Flat.java")], check=True, capture_output=True)
        jar = os.path.join(d, "app.jar")
        with zipfile.ZipFile(jar, "w") as z:
            z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nMain-Class: Main\r\n\r\n")
            for n in ("Main.class", "Strs.class", "Flat.class"):
                z.write(os.path.join(classes, n), n)
        expected = read_text(os.path.join(src, "expected.txt"))
        expected_flat = read_text(os.path.join(d, "srcf", "expected.txt"))

        def runs(j):
            return (run_out([JAVA, "-Dstdout.encoding=UTF-8", "-Dsun.stdout.encoding=UTF-8", "-jar", j])[1],
                    run_out([JAVA, "-cp", j, "Flat"])[1])
        for name, options in self.PROGUARD.items():
            with self.subTest(name):
                # (Main keeps its names: its strings are keyed on its own class and method names, Allatori's way)
                pg = realtools.proguard(jar, os.path.join(d, name + ".jar"), ["-keep class Main { *; }"] + options)
                self.assertEqual(runs(pg), (expected, expected_flat), "ProGuard's output runs the same")
                with zipfile.ZipFile(pg) as z:
                    flat = java.ClassFile(z.read("Flat.class"))
                self.assertFalse({"sum", "classify"} & {m.name for m in flat.methods}, "ProGuard renamed them")
                r = peel.identify(pg)
                found = {f["name"] for f in r["findings"]}
                self.assertTrue({"control flow flattening", "string encryption"} <= found, found)
                res = peel.peel_once(pg, os.path.join(d, name + "_peeled"), r, log=lambda *a: None)
                self.assertEqual(len(res["strings"]), 11)
                self.assertEqual(sum(m["gotos"] for m in res["control_flow"]), 12)
                self.assertEqual(sum(m["entries"] for m in res["control_flow"]), 2)
                self.assertEqual(runs(res["clean"]), (expected, expected_flat), "the peeled jar runs the same")

    @unittest.skipUnless(realtools.pyinstaller5_available(), "PyInstaller 5 + its CPython (realtools.py setup) needed")
    def test_pyinstaller5_encrypted(self):
        # PyInstaller 5's --key (modules AES-CTR encrypted by tinyaes, here an extension on Windows' CNG AES): the
        # peeled modules are the plain ones, and run with the Python that froze them
        from vmpfuse import peel
        import shutil
        d = os.path.join(CACHE, "peel_pyinstaller5")
        os.makedirs(d, exist_ok=True)
        script = os.path.join(d, "frozen_app.py")
        write_bytes(script, b'import json\nimport helpermod\nprint("pyinstaller 5:", helpermod.greet("peel"), '
                            b'json.dumps({"n": 6 * 7}))\n')
        write_bytes(os.path.join(d, "helpermod.py"),
                    b'def greet(who):\n    return "hello " + who + " from an encrypted module"\n')
        exe = realtools.pyinstaller5(script, os.path.join(d, "build"), key="vmpfuse-s3cret")
        expected = 'pyinstaller 5: hello peel from an encrypted module {"n": 42}'
        self.assertEqual(run_out([exe])[1].strip(), expected)
        r = peel.identify(exe)
        self.assertIn("PyInstaller encrypted modules", {f["name"] for f in r["findings"]})
        ctx = peel.auto(exe, os.path.join(d, "peeled"), log=lambda *a: None)
        main = [p for p in ctx[0]["peel"]["outputs"] if p.endswith("frozen_app.pyc")][0]
        here = os.path.dirname(main)
        shutil.copyfile(os.path.join(here, "PYZ", "helpermod.pyc"), os.path.join(here, "helpermod.pyc"))
        _, py = realtools.pyinstaller5_paths()
        self.assertEqual(run_out([py, "-E", "-s", main], cwd=here)[1].strip(), expected)


if __name__ == "__main__":
    unittest.main()
