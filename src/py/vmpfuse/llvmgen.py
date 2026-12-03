"""Triton ASTs to LLVM IR instructions, for functions built around them (the loops of loops.py).

Triton's own liftToLLVM turns one expression into one whole function; a devirtualized loop needs several
expressions placed in several blocks (the state before the loop, one iteration, the exit) joined by phis. This
emitter writes the instructions of one expression into a block, the variables mapped to SSA values of that block.
It keeps the SMT-LIB semantics where LLVM's differ: shifts by the width or more, division by zero, and signed
division overflow give the SMT results instead of poison or undefined behaviour.
"""

from triton import AST_NODE


class Unsupported(Exception):
    pass


def ty(bits):
    return f"i{bits}"


def const(value, bits):
    value &= (1 << bits) - 1
    if bits == 1:
        return "true" if value else "false"
    return str(value - (1 << bits) if value >> (bits - 1) else value)


class Function:
    """the text of one LLVM function, with fresh SSA names"""

    def __init__(self):
        self.lines = []
        self.n = 0
        self.declares = set()

    def tmp(self):
        self.n += 1
        return f"%t{self.n}"

    def emit(self, text):
        self.lines.append("  " + text)

    def label(self, name):
        self.lines.append(f"{name}:")


class Block:
    """emits expressions into the current block of `fn`; varmap: variable alias -> (SSA value, bits)"""

    def __init__(self, fn, varmap):
        self.fn = fn
        self.varmap = varmap
        self.memo = {}

    def value(self, node):
        """the SSA value (or constant) of node, emitting what it needs; returns (text, bits)"""
        # iterative post-order: VMProtect's expressions are deep DAGs
        stack = [(node, False)]
        while stack:
            n, ready = stack.pop()
            key = n.getHash()
            if key in self.memo:
                continue
            t = n.getType()
            if t == AST_NODE.REFERENCE:
                inner = n.getSymbolicExpression().getAst()
                ik = inner.getHash()
                if ik in self.memo:
                    self.memo[key] = self.memo[ik]
                elif ready:
                    raise Unsupported("reference cycle")
                else:
                    stack.append((n, True))
                    stack.append((inner, False))
                continue
            kids = [c for c in n.getChildren() if c.getType() != AST_NODE.INTEGER]
            if not ready and any(c.getHash() not in self.memo for c in kids):
                stack.append((n, True))
                for c in kids:
                    if c.getHash() not in self.memo:
                        stack.append((c, False))
                continue
            self.memo[key] = self._emit(n)
        return self.memo[node.getHash()]

    def _v(self, child):
        return self.memo[child.getHash()]

    def _emit(self, n):
        fn = self.fn
        t = n.getType()
        ch = n.getChildren()
        bits = 1 if n.isLogical() else n.getBitvectorSize()

        def op(instr, a, b):
            r = fn.tmp()
            fn.emit(f"{r} = {instr} {ty(a[1])} {a[0]}, {b[0]}")
            return (r, a[1])

        if t == AST_NODE.BV:
            return (const(n.evaluate(), bits), bits)
        if t == AST_NODE.REFERENCE:
            return self._v(n.getSymbolicExpression().getAst())
        if t == AST_NODE.VARIABLE:
            alias = n.getSymbolicVariable().getAlias()
            if alias not in self.varmap:
                raise Unsupported(f"variable {alias} has no value in this block")
            return self.varmap[alias]

        binary = {AST_NODE.BVADD: "add", AST_NODE.BVSUB: "sub", AST_NODE.BVMUL: "mul", AST_NODE.BVAND: "and",
                  AST_NODE.BVOR: "or", AST_NODE.BVXOR: "xor"}
        if t in binary:
            acc = self._v(ch[0])
            for c in ch[1:]:
                acc = op(binary[t], acc, self._v(c))
            return acc
        negated = {AST_NODE.BVNAND: "and", AST_NODE.BVNOR: "or", AST_NODE.BVXNOR: "xor"}
        if t in negated:
            r = op(negated[t], self._v(ch[0]), self._v(ch[1]))
            return op("xor", r, (const(-1, bits), bits))
        if t == AST_NODE.BVNOT:
            return op("xor", self._v(ch[0]), (const(-1, bits), bits))
        if t == AST_NODE.BVNEG:
            return op("sub", (const(0, bits), bits), self._v(ch[0]))
        if t in (AST_NODE.BVSHL, AST_NODE.BVLSHR, AST_NODE.BVASHR):
            a, b = self._v(ch[0]), self._v(ch[1])
            big = fn.tmp()
            fn.emit(f"{big} = icmp uge {ty(bits)} {b[0]}, {bits}")
            name = {AST_NODE.BVSHL: "shl", AST_NODE.BVLSHR: "lshr", AST_NODE.BVASHR: "ashr"}[t]
            raw = op(name, a, b)  # poison when b >= bits, never selected then
            if t == AST_NODE.BVASHR:
                over = op("ashr", a, (const(bits - 1, bits), bits))[0]
            else:
                over = const(0, bits)
            r = fn.tmp()
            fn.emit(f"{r} = select i1 {big}, {ty(bits)} {over}, {ty(bits)} {raw[0]}")
            return (r, bits)
        if t in (AST_NODE.BVUDIV, AST_NODE.BVUREM, AST_NODE.BVSDIV, AST_NODE.BVSREM, AST_NODE.BVSMOD):
            return self._division(t, self._v(ch[0]), self._v(ch[1]), bits)
        if t in (AST_NODE.BVROL, AST_NODE.BVROR):
            a = self._v(ch[0])
            amount = [c for c in ch if c.getType() == AST_NODE.INTEGER]
            # the amount: an integer in Triton's rotate nodes (a bitvector operand is taken as is, fshl / fshr
            # reduce it modulo the width as the rotation does)
            amt = const(amount[0].getInteger() % bits, bits) if amount else self._v(ch[1])[0]
            name = "fshl" if t == AST_NODE.BVROL else "fshr"
            fn.declares.add(f"declare {ty(bits)} @llvm.{name}.{ty(bits)}({ty(bits)}, {ty(bits)}, {ty(bits)})")
            r = fn.tmp()
            fn.emit(f"{r} = call {ty(bits)} @llvm.{name}.{ty(bits)}({ty(bits)} {a[0]}, {ty(bits)} {a[0]}, {ty(bits)} {amt})")
            return (r, bits)
        if t == AST_NODE.CONCAT:
            parts = [self._v(c) for c in ch]
            acc = self._widen("zext", parts[0], bits)
            for p in parts[1:]:
                acc = op("shl", acc, (const(p[1], bits), bits))
                acc = op("or", acc, self._widen("zext", p, bits))
            return acc
        if t == AST_NODE.EXTRACT:
            hi, lo = ch[0].getInteger(), ch[1].getInteger()
            v = self._v(ch[2])
            if lo:
                v = op("lshr", v, (const(lo, v[1]), v[1]))
            return self._narrow(v, hi - lo + 1)
        if t in (AST_NODE.ZX, AST_NODE.SX):
            v = self._v(ch[1])
            return self._widen("zext" if t == AST_NODE.ZX else "sext", v, bits)
        if t == AST_NODE.ITE:
            c, a, b = self._v(ch[0]), self._v(ch[1]), self._v(ch[2])
            r = fn.tmp()
            fn.emit(f"{r} = select i1 {c[0]}, {ty(a[1])} {a[0]}, {ty(b[1])} {b[0]}")
            return (r, a[1])
        cmp = {AST_NODE.EQUAL: "eq", AST_NODE.DISTINCT: "ne", AST_NODE.BVULT: "ult", AST_NODE.BVULE: "ule",
               AST_NODE.BVUGT: "ugt", AST_NODE.BVUGE: "uge", AST_NODE.BVSLT: "slt", AST_NODE.BVSLE: "sle",
               AST_NODE.BVSGT: "sgt", AST_NODE.BVSGE: "sge"}
        if t in cmp:
            a, b = self._v(ch[0]), self._v(ch[1])
            r = fn.tmp()
            fn.emit(f"{r} = icmp {cmp[t]} {ty(a[1])} {a[0]}, {b[0]}")
            return (r, 1)
        if t in (AST_NODE.LAND, AST_NODE.LOR):
            acc = self._v(ch[0])
            for c in ch[1:]:
                acc = op("and" if t == AST_NODE.LAND else "or", acc, self._v(c))
            return acc
        if t == AST_NODE.LNOT:
            return op("xor", self._v(ch[0]), ("true", 1))
        raise Unsupported(f"AST node {t}")

    def _widen(self, how, v, bits):
        if v[1] == bits:
            return v
        r = self.fn.tmp()
        self.fn.emit(f"{r} = {how} {ty(v[1])} {v[0]} to {ty(bits)}")
        return (r, bits)

    def _narrow(self, v, bits):
        if v[1] == bits:
            return v
        r = self.fn.tmp()
        self.fn.emit(f"{r} = trunc {ty(v[1])} {v[0]} to {ty(bits)}")
        return (r, bits)

    def _division(self, t, a, b, bits):
        fn, T = self.fn, ty(bits)
        zero = fn.tmp()
        fn.emit(f"{zero} = icmp eq {T} {b[0]}, 0")
        safe = fn.tmp()
        fn.emit(f"{safe} = select i1 {zero}, {T} 1, {T} {b[0]}")
        signed = t in (AST_NODE.BVSDIV, AST_NODE.BVSREM, AST_NODE.BVSMOD)
        if signed:
            # INT_MIN / -1 overflows in LLVM: divide by 1 instead and fix the result below
            m1 = fn.tmp()
            fn.emit(f"{m1} = icmp eq {T} {b[0]}, -1")
            safe2 = fn.tmp()
            fn.emit(f"{safe2} = select i1 {m1}, {T} 1, {T} {safe}")
            safe = safe2
        name = {AST_NODE.BVUDIV: "udiv", AST_NODE.BVUREM: "urem", AST_NODE.BVSDIV: "sdiv",
                AST_NODE.BVSREM: "srem", AST_NODE.BVSMOD: "srem"}[t]
        r = fn.tmp()
        fn.emit(f"{r} = {name} {T} {a[0]}, {safe}")
        if t == AST_NODE.BVSMOD:
            # the remainder with the sign of the divisor
            fix_needed = fn.tmp()
            fn.emit(f"{fix_needed} = icmp ne {T} {r}, 0")
            rs, bs = fn.tmp(), fn.tmp()
            fn.emit(f"{rs} = icmp slt {T} {r}, 0")
            fn.emit(f"{bs} = icmp slt {T} {safe}, 0")
            diff = fn.tmp()
            fn.emit(f"{diff} = xor i1 {rs}, {bs}")
            both = fn.tmp()
            fn.emit(f"{both} = and i1 {diff}, {fix_needed}")
            added = fn.tmp()
            fn.emit(f"{added} = add {T} {r}, {safe}")
            r2 = fn.tmp()
            fn.emit(f"{r2} = select i1 {both}, {T} {added}, {T} {r}")
            r = r2
        if signed:
            # b == -1: x / -1 = -x (wrapping), x rem -1 = 0
            neg = fn.tmp()
            fn.emit(f"{neg} = sub {T} 0, {a[0]}")
            alt = neg if t == AST_NODE.BVSDIV else "0"
            r2 = fn.tmp()
            fn.emit(f"{r2} = select i1 {m1}, {T} {alt}, {T} {r}")
            r = r2
        # division by zero, as SMT-LIB defines it
        if t == AST_NODE.BVUDIV:
            by_zero = "-1"
        elif t == AST_NODE.BVSDIV:
            neg_a = fn.tmp()
            fn.emit(f"{neg_a} = icmp slt {T} {a[0]}, 0")
            bz = fn.tmp()
            fn.emit(f"{bz} = select i1 {neg_a}, {T} 1, {T} -1")
            by_zero = bz
        else:
            by_zero = a[0]
        out = fn.tmp()
        fn.emit(f"{out} = select i1 {zero}, {T} {by_zero}, {T} {r}")
        return (out, bits)
