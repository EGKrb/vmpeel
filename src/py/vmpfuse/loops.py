"""Loops of a virtualized function, summarized instead of enumerated.

A loop over an argument gives the path explorer one path per iteration count, without end. When the paths show a
virtual branch taken again and again at the same site (the VIP of the deciding handler) with the same target, and
then once with another target, that branch is a loop: the VM comes back to the same decision with its state
changed. One run with a few iterations is cut at those decisions and replayed in three parts:

    prefix   from the call to the first decision, the arguments symbolic   -> S0(args), A0(args)
    body     one iteration, from a decision to the next, the VM state symbolic -> F(state), H(state)
    exit     from the decision that leaves to the return, the state symbolic -> G(state)

The state is the memory the body and the exit read before writing it, in the emulator's stack (the virtual stack
and the VM's register area), as native-size slots. A0 / H are the address the decision reads (the next VIP); the
loop continues while it is the target the repeated decisions took. The function is then

    s = S0(args); vip = A0(args)
    while vip == continue: vip, s = H(s), F(s)
    return G(s)

checked by running it (Triton's evaluation of the expressions) against the emulator on the explored inputs and on
new random ones, and written as LLVM IR with a real loop, which `opt -O3` simplifies (a sum over a counter becomes
its closed form).

What it assumes, each checked by the comparison with the emulator rather than trusted: one loop, no other input-
dependent decision in the paths, the VM's pointer registers the same at every decision, and no loop data carried in
native registers across the decision (VMProtect keeps it in the virtual stack and registers).
"""

import os
import random
import shutil
import subprocess

from triton import MemoryAccess, SOLVER_STATE

from . import llvmgen


class Loop:
    """a loop found in a path: its decisions from index `first` on are at `site`, `cont` taken until `leave`;
    the decisions before (the prefix) are the conditions to reach it (a rotated loop's entry test, ...)"""

    def __init__(self, path, first, site, cont, leave):
        self.path, self.first, self.site, self.cont, self.leave = path, first, site, cont, leave

    @property
    def prefix(self):
        return self.path.branches[:self.first]

    def under_prefix(self, p):
        """p took the same prefix decisions"""
        pre = self.prefix
        return len(p.branches) >= len(pre) and all(
            (a.site, a.value) == (b.site, b.value) for a, b in zip(p.branches, pre))


def find_loop(paths):
    """the loop the paths show (Loop), or None: a path whose decisions end with a run at one site, the same target
    taken at least twice then another one, after decisions at other sites (the prefix)"""
    if any(b.site is None for p in paths for b in p.branches):
        return None  # the site is the VIP of the deciding handler: the VIP must be known
    for p in sorted(paths, key=lambda q: -len(q.branches)):
        bs = p.branches
        if p.reason != "returned" or len(bs) < 3:
            continue
        site = bs[-1].site
        first = len(bs)
        while first > 0 and bs[first - 1].site == site:
            first -= 1
        run = bs[first:]
        if len(run) < 3:
            continue
        cont, leave = run[0].value, run[-1].value
        if leave == cont or any(b.value != cont for b in run[:-1]):
            continue
        loop = Loop(p, first, site, cont, leave)
        # every path under the same prefix must be this loop (decisions at the site only)
        if all(all(b.site == site for b in q.branches[first:]) for q in paths if loop.under_prefix(q)):
            return loop
    return None


def read_before_written(steps, lo, hi):
    """{byte address: value} read in [lo, hi) before being written, over the steps"""
    written, inputs = set(), {}
    for st in steps:
        for addr, size, data in st.reads:
            for i in range(size):
                a = addr + i
                if lo <= a < hi and a not in written and a not in inputs:
                    inputs[a] = data[i]
        for addr, size in st.writes:
            written.update(range(addr, addr + size))
    return inputs


def find_opt():
    for p in (os.environ.get("VMPFUSE_OPT"),
              os.path.join(os.path.expanduser("~"), "remill-deps", "install", "bin", "opt.exe"),
              shutil.which("opt")):
        if p and os.path.isfile(p):
            return p
    return None


class LoopSummary:
    def __init__(self, rep, emu, slot_size, stack_range):
        self.rep = rep
        self.emu = emu
        self.n = slot_size
        self.stack = stack_range

    # ---- the three replays ----

    def _feed(self, steps, symbolize_args, hidden=None):
        """replays steps; with `hidden` (a list), every other decision the symbolic values would make (an address
        or a branch target depending on them) is appended to it: in the body or the exit, such a decision means the
        loop is not this simple one (a branch inside the body, a bound that is not the decision...)"""
        rep, ctx = self.rep, self.rep.ctx
        saved = rep._find_branches

        def watch(inst, step):
            if hidden is None:
                return
            for mem, _ in list(inst.getLoadAccess()) + list(inst.getStoreAccess()):
                lea = mem.getLeaAst()
                if lea is not None and lea.isSymbolized():
                    hidden.append(f"{step.addr:#x}: {inst.getDisassembly()}")
                    return
            if inst.isControlFlow() and ctx.getRegisterAst(rep.pc).isSymbolized():
                hidden.append(f"{step.addr:#x}: {inst.getDisassembly()}")
        rep._find_branches = watch
        try:
            if not symbolize_args:
                rep.started = True
            for st in steps:
                rep.feed(st)
        finally:
            rep._find_branches = saved

    def _symbolize_state(self, head, slots, fixed=None):
        """the slots as their variables (or, for the slots in `fixed`, the given expressions), with the values
        they hold at this head"""
        ctx = self.rep.ctx
        fixed = fixed or {}
        for slot in slots:
            value = int.from_bytes(bytes(head.get(slot + i, 0) for i in range(self.n)), "little")
            mem = MemoryAccess(slot, self.n)
            ctx.setConcreteMemoryValue(mem, value)
            if slot in fixed:
                expr = fixed[slot]
            else:
                ctx.setConcreteVariableValue(self.vars[slot], value)
                expr = self.var_ast[slot]
            ctx.assignSymbolicExpressionToMemory(ctx.newSymbolicExpression(expr, f"state {slot:#x}"), mem)

    def _state_ast(self, slots):
        ctx = self.rep.ctx
        return {slot: ctx.getMemoryAst(MemoryAccess(slot, self.n)) for slot in slots}

    def _unchanged(self, expr, slot):
        """the body leaves the slot as it found it (proven)"""
        ast = self.rep.ast
        _, status, _ = self.rep.ctx.getModel(ast.lnot(ast.equal(expr, self.var_ast[slot])), status=True)
        return status == SOLVER_STATE.UNSAT

    def build(self, loop, steps, others):
        """loop: Loop; others: the explored paths outside its prefix (merged as the other side)"""
        rep, ctx, ast = self.rep, self.rep.ctx, self.rep.ast
        path, cont, leave = loop.path, loop.cont, loop.leave
        d = [b.step for b in path.branches[loop.first:]]
        d0, d1, d2, dx = d[0], d[1], d[2], d[-1]
        body, exit_ = steps[d1:d2], steps[dx:]
        lo, hi = self.stack
        head_body = read_before_written(body, lo, hi)
        head_exit = read_before_written(exit_, lo, hi)
        all_slots = sorted({a & ~(self.n - 1) for a in list(head_body) + list(head_exit)})
        self.vars = {s: ctx.newSymbolicVariable(self.n * 8, f"s_{s:x}") for s in all_slots}
        self.var_ast = {s: ast.variable(v) for s, v in self.vars.items()}
        vip = getattr(ctx.registers, rep.vip_reg)

        # the slots one iteration leaves unchanged are not the loop's state: they keep the value the prefix gave
        # them (an argument the loop reads, a pointer the VM keeps, such as the native stack's), which must stay
        # what it is: a pointer made a variable would turn the VM's memory accesses into unknown addresses
        rep.begin(path.inputs)
        self._symbolize_state(head_body, all_slots)
        self._feed(body, symbolize_args=False)
        first = self._state_ast(all_slots)
        invariant = [s for s in all_slots if self._unchanged(first[s], s)]

        # prefix: from the call to the first decision, with the arguments symbolic
        rep.begin(path.inputs)
        self._feed(steps[:d0], symbolize_args=True)
        s0_all, self.A0 = self._state_ast(all_slots), ctx.getRegisterAst(vip)
        fixed = {s: s0_all[s] for s in invariant}
        self.slots = [s for s in all_slots if s not in fixed]
        self.invariant = invariant
        self.S0 = {s: s0_all[s] for s in self.slots}

        # body: one iteration from the decision d1 (continue taken) to the next one
        rep.begin(path.inputs)
        self.hidden = []
        self._symbolize_state(head_body, all_slots, fixed)
        self._feed(body, symbolize_args=False, hidden=self.hidden)
        self.F, self.H = self._state_ast(self.slots), ctx.getRegisterAst(vip)

        # exit: from the decision that leaves to the return
        rep.begin(path.inputs)
        self._symbolize_state(head_exit, all_slots, fixed)
        self._feed(exit_, symbolize_args=False, hidden=self.hidden)
        self.G = rep.end("loop exit").ret
        self.cont, self.leave = cont, leave
        # the prefix's condition (the exploration's ASTs, on the same variables) and the other side
        pre = [b.cond for b in loop.prefix]
        self.P = None if not pre else (pre[0] if len(pre) == 1 else ast.land(pre))
        self.other = None
        for p in reversed(others):
            if self.other is None:
                self.other = p.ret
            elif p.branches:
                c = [b.cond for b in p.branches]
                self.other = ast.ite(c[0] if len(c) == 1 else ast.land(c), p.ret, self.other)
        self.body_instructions, self.exit_instructions, self.prefix_instructions = len(body), len(exit_), d0

    # ---- running the model ----

    def evaluate(self, args, limit=1_000_000):
        """the model's result for {argument: value}, and its iteration count (None past `limit`)"""
        rep, ctx = self.rep, self.rep.ctx
        for name, v in args.items():
            ctx.setConcreteVariableValue(rep.vars[name], v & ((1 << rep.vars[name].getBitSize()) - 1))
        if self.P is not None and not self.P.evaluate():
            return (self.other.evaluate(), 0) if self.other is not None else (None, None)
        state = {s: e.evaluate() for s, e in self.S0.items()}
        vip, iterations = self.A0.evaluate(), 0
        while vip == self.cont:
            if iterations >= limit:
                return None, None
            for s, v in state.items():
                ctx.setConcreteVariableValue(self.vars[s], v)
            vip = self.H.evaluate()
            state = {s: e.evaluate() for s, e in self.F.items()}
            iterations += 1
        if vip != self.leave:
            return None, iterations  # neither target: the model does not describe this input
        for s, v in state.items():
            ctx.setConcreteVariableValue(self.vars[s], v)
        return self.G.evaluate(), iterations

    def check(self, run_concrete, arg_names, explored, ret_bits, extra=12, small=40, seed=1):
        """the model against the emulator: the explored inputs and `extra` random ones (arguments up to `small`,
        then one argument at a time large, which keeps loops short only when it is not the bound)"""
        rng = random.Random(seed)
        cases = [dict(v) for v in explored]
        cases += [{a: rng.randrange(small + 1) for a in arg_names} for _ in range(extra)]
        for a in arg_names:
            c = {b: rng.randrange(small + 1) for b in arg_names}
            c[a] = rng.randrange(1 << 32)
            cases.append(c)
        mask = (1 << ret_bits) - 1
        results = []
        for c in cases:
            # the emulator first: an input that makes the loop too long for it is skipped before the model runs
            r = run_concrete(c, 600_000)
            if r is None:
                results.append({"inputs": {k: hex(v) for k, v in c.items()}, "skipped": True})
                continue
            got, iterations = self.evaluate(c, limit=20_000)
            if got is None:
                # the program returns and the model does not (it loops on, or leaves to neither target)
                results.append({"inputs": {k: hex(v) for k, v in c.items()}, "emulator": hex(r & mask),
                                "model": None, "ok": False})
                continue
            results.append({"inputs": {k: hex(v) for k, v in c.items()}, "iterations": iterations,
                            "emulator": hex(r & mask), "model": hex(got & mask), "ok": (r & mask) == (got & mask)})
        checked = [x for x in results if not x.get("skipped")]
        return bool(checked) and all(x["ok"] for x in checked), results

    # ---- LLVM IR ----

    def llvm(self, ret_bits):
        rep = self.rep
        fn = llvmgen.Function()
        args = [(n, v.getBitSize()) for n, v in rep.vars.items()]
        vbits = self.A0.getBitvectorSize()
        cont = llvmgen.const(self.cont, vbits)

        fn.label("entry")
        argmap = {n: (f"%{n}", b) for n, b in args}
        if self.P is not None:
            # the prefix's condition: the loop, or the other paths
            pv = llvmgen.Block(fn, argmap).value(self.P)
            fn.emit(f"br i1 {pv[0]}, label %pre, label %other")
            fn.label("other")
            ov = llvmgen.Block(fn, argmap).value(self.other)
            if ov[1] > ret_bits:
                r = fn.tmp()
                fn.emit(f"{r} = trunc i{ov[1]} {ov[0]} to i{ret_bits}")
                ov = (r, ret_bits)
            fn.emit(f"ret i{ret_bits} {ov[0]}")
            fn.label("pre")
        entry_label = "pre" if self.P is not None else "entry"
        entry = llvmgen.Block(fn, argmap)
        s0 = {s: entry.value(e) for s, e in self.S0.items()}
        a0 = entry.value(self.A0)
        c0 = fn.tmp()
        fn.emit(f"{c0} = icmp eq i{vbits} {a0[0]}, {cont}")
        fn.emit(f"br i1 {c0}, label %loop, label %exit")

        fn.label("loop")
        phis_at = len(fn.lines)
        body = llvmgen.Block(fn, {**argmap, **{f"s_{s:x}": (f"%s_{s:x}", self.n * 8) for s in self.slots}})
        f = {s: body.value(e) for s, e in self.F.items()}
        h = body.value(self.H)
        cn = fn.tmp()
        fn.emit(f"{cn} = icmp eq i{vbits} {h[0]}, {cont}")
        fn.emit(f"br i1 {cn}, label %loop, label %exit")
        phis = [f"  %s_{s:x} = phi i{self.n * 8} [ {s0[s][0]}, %{entry_label} ], [ {f[s][0]}, %loop ]"
                for s in self.slots]
        fn.lines[phis_at:phis_at] = phis

        fn.label("exit")
        for s in self.slots:
            fn.emit(f"%e_{s:x} = phi i{self.n * 8} [ {s0[s][0]}, %{entry_label} ], [ {f[s][0]}, %loop ]")
        exit_ = llvmgen.Block(fn, {**argmap, **{f"s_{s:x}": (f"%e_{s:x}", self.n * 8) for s in self.slots}})
        g = exit_.value(self.G)
        if g[1] > ret_bits:
            r = fn.tmp()
            fn.emit(f"{r} = trunc i{g[1]} {g[0]} to i{ret_bits}")
            g = (r, ret_bits)
        fn.emit(f"ret i{ret_bits} {g[0]}")

        params = ", ".join(f"i{b} %{n}" for n, b in args)
        text = ["; vmp-fusion: devirtualized loop (vmpfuse/loops.py)", "",
                f"define i{ret_bits} @devirt({params}) {{"] + fn.lines + ["}", ""] + sorted(fn.declares)
        return "\n".join(text) + "\n"


def optimize(ir_path, out_path):
    """opt -O3 on the IR; returns the optimized text, or None without opt"""
    opt = find_opt()
    if not opt:
        return None
    p = subprocess.run([opt, "-O3", "-S", ir_path, "-o", out_path], capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"opt failed: {p.stderr.strip()[:500]}")
    with open(out_path) as f:
        return f.read()


def summarize(rep, emu, paths, run_concrete, ret_bits, out_base=None, log=print):
    """the loop of `paths`, as a report (dict) and its LLVM IR, or None when the paths show no such loop"""
    loop = find_loop(paths)
    if not loop:
        return None
    path, cont, leave, site = loop.path, loop.cont, loop.leave, loop.site
    others = [p for p in paths if not loop.under_prefix(p)]
    log(f"  loop: site VIP {site:#x}, continue -> {cont:#x}, exit -> {leave:#x}, {len(loop.prefix)} decision(s) "
        f"before it, {len(others)} path(s) outside; from the path {({k: hex(v) for k, v in path.inputs.items()})}")
    steps = []
    r = run_concrete(path.inputs, None, steps)
    if r is None or len(steps) <= path.branches[-1].step:
        return {"ok": False, "error": "the path did not replay the same way"}
    if loop.prefix and not others:
        return {"ok": False, "error": "no explored path covers the other side of the decisions before the loop"}
    stack = (emu.areas["stack"], emu.areas["stack"] + 0x200000)
    ls = LoopSummary(rep, emu, emu.ps, stack)
    ls.build(loop, steps, others)
    if ls.hidden:
        log(f"  loop: not summarized, the body or the exit decides on the state elsewhere ({ls.hidden[0]}, ...)")
        return {"ok": False, "site_vip": hex(site), "error": "the loop body or exit makes other state-dependent "
                "decisions (a branch inside the body, a bound other than the decision)", "hidden": ls.hidden[:10]}
    arg_names = list(rep.vars)
    explored = [p.inputs for p in paths]
    ok, checks = ls.check(lambda c, max_steps: run_concrete(c, max_steps), arg_names, explored, ret_bits)
    report = {"ok": ok, "site_vip": hex(site), "prefix_decisions": len(loop.prefix), "paths_outside": len(others), "continue": hex(cont), "exit": hex(leave),
              "state_slots": [hex(s) for s in ls.slots], "invariant_slots": [hex(s) for s in ls.invariant], "prefix_instructions": ls.prefix_instructions,
              "body_instructions": ls.body_instructions, "exit_instructions": ls.exit_instructions,
              "checks": checks}
    log(f"  loop model: {len(ls.slots)} state slot(s), {sum(1 for c in checks if c.get('ok'))}/"
        f"{sum(1 for c in checks if not c.get('skipped'))} checks against the emulator agree")
    if not ok:
        return report
    try:
        ir = ls.llvm(ret_bits)
    except llvmgen.Unsupported as e:
        report["llvm_error"] = str(e)
        return report
    report["llvm"] = ir
    if out_base:
        raw = out_base + ".loop.ll"
        with open(raw, "w") as f:
            f.write(ir)
        report["ir_unoptimized"] = raw
        try:
            opt_ir = optimize(raw, out_base + ".ll")
            if opt_ir:
                report["llvm"], report["ir"] = opt_ir, out_base + ".ll"
            else:
                report["ir"] = raw
                report["note"] = "opt not found (%VMPFUSE_OPT%): the IR is not optimized"
        except RuntimeError as e:
            report["llvm_error"] = str(e)
            report["ir"] = raw
    report["summary"] = ls
    return report
