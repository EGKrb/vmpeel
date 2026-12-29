"""Lower the LLVM IR vmpeel produces to readable, compilable C -- a direct-decompilation output.

vmpeel's result for a devirtualized function is always an LLVM function ``@devirt`` (llvmgen / Triton's
liftToLLVM for an expression, vcfg for rebuilt control flow, loops for a loop). This turns that function into C,
so the result is source you can read or feed to a C compiler, without a downstream decompiler (IDA / Ghidra).

The IR is a small, regular subset: integer add/sub/mul/and/or/xor, shl/lshr/ashr, udiv/urem/sdiv/srem, icmp,
select, zext/sext/trunc, funnel shifts (``llvm.fshl``/``llvm.fshr``), phi, br, switch, ret. Control flow is
rendered with labels and ``goto`` (valid C); SSA values become local variables and phis become per-predecessor
copies. Arithmetic is on the natural C widths (8/16/32/64), so C's wrapping matches the IR's.
"""
import re

__all__ = ["function_to_c", "Unsupported"]


class Unsupported(Exception):
    pass


def _cw(bits):
    return 8 if bits <= 8 else 16 if bits <= 16 else 32 if bits <= 32 else 64 if bits <= 64 else None


def _ut(bits):
    w = _cw(bits)
    if w is None:
        raise Unsupported(f"width i{bits} > 64")
    return f"uint{w}_t"


def _st(bits):
    return f"int{_cw(bits)}_t"


def _fit(expr, bits):
    """keep a value within `bits` when the C type is wider (non-standard widths only)"""
    if bits in (8, 16, 32, 64):
        return expr
    return f"(({expr}) & 0x{(1 << bits) - 1:x})"


class _Fn:
    def __init__(self):
        self.ret_bits = 32
        self.params = []          # [(cname, bits)]
        self.pmap = {}            # llvm operand ('%SymVar_0') -> cname
        self.defs = {}            # ssa ident -> bits   (locals to declare)
        self.blocks = []          # [(label, [instr strings...])]


_DEF = re.compile(r"define\s+i(\d+)\s+@(\w+)\s*\(([^)]*)\)")
_PARAM = re.compile(r"i(\d+)\s+(%[\w.]+)")


def _parse(ir, fname):
    fn = _Fn()
    lines = ir.splitlines()
    # ---- signature ----
    for i, ln in enumerate(lines):
        m = _DEF.search(ln)
        if m and ("@" + fname) in ln:
            fn.ret_bits = int(m.group(1))
            for j, p in enumerate(_PARAM.finditer(m.group(3))):
                bits, op = int(p.group(1)), p.group(2)
                cname = f"arg{j}"
                fn.params.append((cname, bits))
                fn.pmap[op] = cname
            body_start = i
            break
    else:
        raise Unsupported(f"no `define i.. @{fname}(` in the IR")
    # ---- body between the first { and the matching } ----
    depth = 0
    body = []
    started = False
    for ln in lines[body_start:]:
        depth += ln.count("{") - ln.count("}")
        if not started and "{" in ln:
            started = True
            continue
        if started and depth <= 0:
            break
        if started:
            body.append(ln)
    # ---- fold multi-line switch bodies into one logical line ----
    folded, i = [], 0
    while i < len(body):
        ln = body[i]
        if "switch" in ln and "[" in ln and "]" not in ln:
            acc = ln
            i += 1
            while i < len(body) and "]" not in body[i]:
                acc += " " + body[i].strip()
                i += 1
            if i < len(body):
                acc += " " + body[i].strip()
            folded.append(acc)
        else:
            folded.append(ln)
        i += 1
    # ---- split into blocks by label ----
    label = "entry"
    cur = []
    fn.blocks.append((label, cur))
    for ln in folded:
        s = ln.strip()
        if not s or s.startswith(";"):
            continue
        m = re.match(r"^([\w.]+):", s)
        if m:
            label = m.group(1)
            cur = []
            fn.blocks.append((label, cur))
            continue
        cur.append(s)
        dm = re.match(r"^(%[\w.]+)\s*=", s)
        if dm:
            fn.defs[dm.group(1)] = _instr_bits(s)
    # drop an empty synthetic entry block if the IR already had an `entry:` label first
    fn.blocks = [(l, ins) for (l, ins) in fn.blocks if ins]
    return fn


def _instr_bits(s):
    """the result width of an assignment instruction"""
    for pat in (r"=\s*\w+\s+i(\d+)", r"to\s+i(\d+)", r"@llvm\.fsh[lr]\.i(\d+)"):
        m = re.search(pat, s)
        if m:
            return int(m.group(1))
    if re.search(r"=\s*icmp", s):
        return 1
    return 64


class _Emit:
    def __init__(self, fn):
        self.fn = fn
        self.helpers = set()
        self.ntmp = 0
        # phi copies per edge: (pred_label, succ_label) -> [(dest_ident, value_token, bits)]
        self.copies = {}
        self._collect_phis()

    def lbl(self, name):
        return "L_" + re.sub(r"[^0-9A-Za-z_]", "_", name)

    def ident(self, op):
        op = op.strip()
        if op in self.fn.pmap:
            return self.fn.pmap[op]
        s = op.lstrip("%")
        s = re.sub(r"[^0-9A-Za-z_]", "_", s)
        return "r_" + s

    def val(self, op, bits, signed=False):
        op = op.strip()
        if op in ("true", "false"):
            return "1" if op == "true" else "0"
        if re.fullmatch(r"-?\d+", op):
            v = int(op) & ((1 << bits) - 1)
            return str(v)
        v = self.ident(op)
        return f"({_st(bits)})({v})" if signed else v

    def _collect_phis(self):
        for label, instrs in self.fn.blocks:
            for s in instrs:
                m = re.match(r"^(%[\w.]+)\s*=\s*phi\s+i(\d+)\s+(.*)$", s)
                if not m:
                    continue
                dest, bits = self.ident(m.group(1)), int(m.group(2))
                for val, pred in re.findall(r"\[\s*([^,]+?)\s*,\s*%([\w.]+)\s*\]", m.group(3)):
                    self.copies.setdefault((pred, label), []).append((dest, val.strip(), bits))

    def _edge(self, pred, succ, out, indent="    "):
        """emit the phi copies on edge pred->succ, then the goto"""
        cps = self.copies.get((pred, succ), [])
        if cps:
            tmps = []
            for dest, val, bits in cps:
                t = f"_p{self._next()}"
                out.append(f"{indent}{_ut(bits)} {t} = {self.val(val, bits)};")
                tmps.append((dest, t))
            for dest, t in tmps:
                out.append(f"{indent}{dest} = {t};")
        out.append(f"{indent}goto {self.lbl(succ)};")

    def _next(self):
        self.ntmp += 1
        return self.ntmp

    def emit(self):
        fn = self.fn
        out = []
        for label, instrs in fn.blocks:
            out.append(f"{self.lbl(label)}:;")
            for s in instrs:
                self._stmt(s, label, out)
        body = "\n".join(out)
        decls = "".join(f"    {_ut(b)} {self.ident(n)} = 0;\n" for n, b in fn.defs.items())
        params = ", ".join(f"{_ut(b)} {c}" for c, b in fn.params) or "void"
        pre = _preamble(self.helpers)
        sig = f"{_ut(fn.ret_bits)} devirt({params})"
        return f"{pre}{sig} {{\n{decls}{body}\n}}\n"

    def _stmt(self, s, label, out):
        I = "    "
        # ---- terminators ----
        m = re.match(r"^ret\s+i(\d+)\s+(.+)$", s)
        if m:
            out.append(f"{I}return {self.val(m.group(2), int(m.group(1)))};")
            return
        m = re.match(r"^br\s+label\s+%([\w.]+)$", s)
        if m:
            self._edge(label, m.group(1), out)
            return
        m = re.match(r"^br\s+i1\s+(\S+),\s*label\s+%([\w.]+),\s*label\s+%([\w.]+)$", s)
        if m:
            out.append(f"{I}if ({self.val(m.group(1), 1)}) {{")
            self._edge(label, m.group(2), out, I + "    ")
            out.append(f"{I}}} else {{")
            self._edge(label, m.group(3), out, I + "    ")
            out.append(f"{I}}}")
            return
        m = re.match(r"^switch\s+i(\d+)\s+(\S+),\s*label\s+%([\w.]+)\s*\[(.*)\]$", s)
        if m:
            bits, v, default, body = int(m.group(1)), m.group(2), m.group(3), m.group(4)
            out.append(f"{I}switch ({self.val(v, bits)}) {{")
            for cv, cl in re.findall(r"i\d+\s+(-?\d+),\s*label\s+%([\w.]+)", body):
                out.append(f"{I}case {int(cv) & ((1 << bits) - 1)}u:")
                self._edge(label, cl, out, I + "    ")
            out.append(f"{I}default:")
            self._edge(label, default, out, I + "    ")
            out.append(f"{I}}}")
            return
        if s.startswith("unreachable"):
            out.append(f"{I}/* unreachable */")
            return
        if re.match(r"^(tail\s+)?call\s+void\s+@llvm\.trap\(\)", s):
            out.append(f"{I}__builtin_trap();")
            return
        # ---- phi: handled as copies on the incoming edges ----
        if re.match(r"^%[\w.]+\s*=\s*phi\b", s):
            return
        # ---- value instructions ----
        m = re.match(r"^(%[\w.]+)\s*=\s*(.+)$", s)
        if not m:
            raise Unsupported(f"instruction: {s}")
        dest, rhs = self.ident(m.group(1)), m.group(2)
        out.append(f"{I}{dest} = {self._rhs(rhs)};")

    def _rhs(self, rhs):
        rhs = re.sub(r"\b(?:nuw|nsw|exact)\b\s*", "", rhs).strip()
        BIN = {"add": "+", "sub": "-", "mul": "*", "and": "&", "or": "|", "xor": "^",
               "shl": "<<", "lshr": ">>", "udiv": "/", "urem": "%"}
        m = re.match(r"^(\w+)\s+i(\d+)\s+(.+),\s*(.+)$", rhs)
        if m and m.group(1) in BIN:
            bits = int(m.group(2))
            a, b = self.val(m.group(3), bits), self.val(m.group(4), bits)
            return _fit(f"{a} {BIN[m.group(1)]} {b}", bits)
        if m and m.group(1) == "ashr":
            bits = int(m.group(2))
            return f"({self.val(m.group(3), bits, signed=True)} >> {self.val(m.group(4), bits)})"
        if m and m.group(1) in ("sdiv", "srem"):
            bits = int(m.group(2))
            a, b = self.val(m.group(3), bits, signed=True), self.val(m.group(4), bits, signed=True)
            return _fit(f"{a} {'/' if m.group(1) == 'sdiv' else '%'} {b}", bits)
        m = re.match(r"^icmp\s+(\w+)\s+i(\d+)\s+(.+),\s*(.+)$", rhs)
        if m:
            pred, bits = m.group(1), int(m.group(2))
            uc = {"eq": "==", "ne": "!=", "ult": "<", "ule": "<=", "ugt": ">", "uge": ">="}
            sc = {"slt": "<", "sle": "<=", "sgt": ">", "sge": ">="}
            if pred in uc:
                return f"({self.val(m.group(3), bits)} {uc[pred]} {self.val(m.group(4), bits)})"
            return f"({self.val(m.group(3), bits, signed=True)} {sc[pred]} {self.val(m.group(4), bits, signed=True)})"
        m = re.match(r"^select\s+i1\s+(\S+),\s*i(\d+)\s+(.+),\s*i\d+\s+(.+)$", rhs)
        if m:
            bits = int(m.group(2))
            return f"({self.val(m.group(1), 1)} ? {self.val(m.group(3), bits)} : {self.val(m.group(4), bits)})"
        m = re.match(r"^(zext|trunc)\s+i(\d+)\s+(.+)\s+to\s+i(\d+)$", rhs)
        if m:
            src, dst = int(m.group(2)), int(m.group(4))
            return _fit(f"({_ut(dst)})({self.val(m.group(3), src)})", dst)
        m = re.match(r"^sext\s+i(\d+)\s+(.+)\s+to\s+i(\d+)$", rhs)
        if m:
            src, dst = int(m.group(1)), int(m.group(3))
            return _fit(f"({_ut(dst)})({_st(dst)})({self.val(m.group(2), src, signed=True)})", dst)
        m = re.match(r"^call\s+i(\d+)\s+@llvm\.(fshl|fshr)\.i\d+\((.+)\)$", rhs)
        if m:
            bits, kind = int(m.group(1)), m.group(2)
            ops = re.findall(r"i\d+\s+([^,]+?)(?:,|$)", m.group(3))
            if len(ops) != 3:
                raise Unsupported(f"funnel shift operands: {rhs}")
            self.helpers.add((kind, _cw(bits)))
            a = self.val(ops[0], bits)
            b = self.val(ops[1], bits)
            c = self.val(ops[2], bits)
            return f"vmp_{kind}{_cw(bits)}({a}, {b}, {c})"
        raise Unsupported(f"operation: {rhs}")


def _preamble(helpers):
    out = ["#include <stdint.h>\n"]
    for kind, w in sorted(helpers):
        if kind == "fshl":
            out.append(f"static inline uint{w}_t vmp_fshl{w}(uint{w}_t a, uint{w}_t b, uint{w}_t c)"
                       f" {{ c &= {w - 1}; return c ? (uint{w}_t)((a << c) | (b >> ({w} - c))) : a; }}\n")
        else:
            out.append(f"static inline uint{w}_t vmp_fshr{w}(uint{w}_t a, uint{w}_t b, uint{w}_t c)"
                       f" {{ c &= {w - 1}; return c ? (uint{w}_t)((a >> c) | (b << ({w} - c))) : b; }}\n")
    return "".join(out) + "\n"


def function_to_c(ir, fname="devirt", header=None):
    """Return C source for the LLVM function `fname` in `ir`. Raises Unsupported on an IR shape not handled."""
    fn = _parse(ir, fname)
    c = _Emit(fn).emit()
    if header:
        c = "/* " + header + " */\n" + c
    return c
