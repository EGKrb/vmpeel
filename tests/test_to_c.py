"""to_c: lowering the LLVM IR vmpeel emits to compilable C (direct-decompilation output).

    .venv\\Scripts\\python.exe -I tests\\test_to_c.py [-v]

Pure unit tests on representative IR (no snapshot or protector); the last one compiles and runs the C if a C
compiler (gcc / clang / cc) is on PATH, else it is skipped.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src", "py"))

from vmpfuse import to_c  # noqa: E402

MBA = """define i32 @devirt(i32 %SymVar_0, i32 %SymVar_1) {
entry:
  %0 = add i32 %SymVar_1, %SymVar_0
  ret i32 %0
}"""

BRANCH = """define i32 @devirt(i32 %SymVar_0) {
entry:
  %c = icmp ult i32 %SymVar_0, 10
  br i1 %c, label %a, label %b
a:
  br label %join
b:
  br label %join
join:
  %r = phi i32 [ 1, %a ], [ 2, %b ]
  ret i32 %r
}"""

FUNNEL = """define i32 @devirt(i32 %SymVar_0, i32 %SymVar_1) {
entry:
  %r = call i32 @llvm.fshl.i32(i32 %SymVar_0, i32 %SymVar_0, i32 %SymVar_1)
  ret i32 %r
}"""


def _cc():
    for c in ("gcc", "clang", "cc"):
        if shutil.which(c):
            return c
    return None


class ToC(unittest.TestCase):
    def test_mba_expression(self):
        c = to_c.function_to_c(MBA)
        self.assertIn("uint32_t devirt(uint32_t arg0, uint32_t arg1)", c)
        self.assertRegex(c, r"arg1\s*\+\s*arg0")   # the recovered sum, x + y
        self.assertIn("return ", c)

    def test_control_flow_uses_labels_and_gotos(self):
        c = to_c.function_to_c(BRANCH)
        self.assertIn("goto", c)
        self.assertIn("if (", c)
        for target in re.findall(r"goto\s+(\S+);", c):      # labels must be valid C identifiers
            self.assertTrue(re.fullmatch(r"[A-Za-z_][0-9A-Za-z_]*", target), target)

    def test_funnel_shift_helper(self):
        c = to_c.function_to_c(FUNNEL)
        self.assertIn("vmp_fshl32(", c)
        self.assertIn("static inline", c)

    def test_unsupported_raises(self):
        with self.assertRaises(to_c.Unsupported):
            to_c.function_to_c("define i32 @devirt(i32 %x) {\nentry:\n  %r = frobnicate i32 %x\n  ret i32 %r\n}")

    @unittest.skipUnless(_cc(), "no C compiler on PATH")
    def test_compiles_and_runs(self):
        with tempfile.TemporaryDirectory() as d:
            src, main, exe = (os.path.join(d, n) for n in ("f.c", "m.c", "t.exe"))
            with open(src, "w") as f:
                f.write(to_c.function_to_c(MBA))
            with open(main, "w") as f:
                f.write("#include <stdint.h>\nuint32_t devirt(uint32_t,uint32_t);\n"
                        "int main(){return (devirt(3,5)==8 && devirt(100,20)==120) ? 0 : 1;}\n")
            subprocess.check_call([_cc(), "-O1", "-w", src, main, "-o", exe])
            self.assertEqual(subprocess.run([exe]).returncode, 0, "devirt(a,b) must equal a+b")


if __name__ == "__main__":
    unittest.main()
