"""The control flow of a virtualized function, rebuilt from its runs: decisions as nodes, what happens between two
decisions as edges, branches that join again merged instead of multiplied.

Path exploration enumerates paths; a function with eight independent tests has 256 of them (vmp_check), a loop over
an argument one per iteration count. Both are the same few decisions met again and again. Here each run is cut at
every decision it makes:
  - an input-dependent one (the exploration's virtual branches), and
  - a state-dependent one: once the VM state is symbolic, the loop counter's test or a read through serial[i]
    becomes a decision too.
A decision is a node, keyed by the instruction and the VIP of the virtual instruction executing it; the address or
target it took is the edge. Between two decisions the run is replayed with the VM state as variables (the virtual
stack and registers: what the segments read in the emulator's stack, as native-size slots), which gives the edge's
transfer F(state) and the next decision's address H(state); the first segment gives the state from the arguments,
the last one the result. The same edge met again (a loop's iteration, the same test on another byte) is the same
code: one summary serves every occurrence.

    state = S0(args); h = H0(args); node = first
    while node is not the end: edge = (node, h); state, h, node = F_edge(state), H_edge(state), next(edge)
    return G(state)

Slots holding a pointer into mapped memory (the native stack the VM keeps, its key, the buffer an argument points to)
stay what they are: as variables they would make every access through them a decision.

The graph is closed when no node can take a target that no run took: proven by the solver where the target depends
on the inputs (a VMProtect branch selects between two VIPs), and by dependence where it does not (a counter's test, an
index: input-independent, so every run takes the same ones). It is checked against the emulator on the explored
inputs and random ones, and written as LLVM IR: a block per node switching on its target, a block per edge.
"""

import random

from triton import AST_NODE, MemoryAccess, OPCODE, OPERAND, SOLVER_STATE, Instruction, EXCEPTION

from . import llvmgen
from .loops import optimize
from .symbolic import REGS32, REGS64, _is_indirect_dispatch

ENTRY, END = "entry", "end"


class Edge:
    def __init__(self, src, value, dst, F, H, G, steps):
        self.src, self.value, self.dst = src, value, dst
        self.F, self.H, self.G = F, H, G
        self.steps = steps
        self.hits = 1


class Conflict(Exception):
    pass


class VCFG:
    def __init__(self, rep, slot_size, stack_range, mapped, vm_ranges, memory_inputs):
        """rep: the exploration's Replayer (its variables, its context); mapped: [(lo, hi)] of the memory a pointer
        points into; memory_inputs: [(name, addr, size)] of the inputs in memory outside the stack (buffers)"""
        self.rep, self.ctx, self.ast = rep, rep.ctx, rep.ast
        self.n = slot_size
        self.stack = stack_range
        self.mapped = mapped
        self.vm_ranges = vm_ranges
        self.memory_inputs = memory_inputs
        self.slots, self.pinned = set(), set()
        self.sym, self.observed, self.tainted = {}, {}, {}
        import os as _os
        self.trace = [] if _os.environ.get("VMPFUSE_VCFG_DEBUG") else None
        self.run_index = 0
        self.vars, self.var_ast = {}, {}
        self.edges = {}
        self.names = REGS64 if rep.x64 else REGS32

    # ---- helpers ----

    def _pointer(self, v):
        return v > 0xFFFF and any(lo <= v < hi for lo, hi in self.mapped)

    def _in_stack(self, a):
        return self.stack[0] <= a < self.stack[1]

    def _in_vm(self, a):
        return any(lo <= a < hi for lo, hi in self.vm_ranges)

    def _var(self, slot):
        if slot not in self.vars:
            self.vars[slot] = self.ctx.newSymbolicVariable(self.n * 8, f"s_{slot:x}")
            self.var_ast[slot] = self.ast.variable(self.vars[slot])
        return self.var_ast[slot]

    def _symbolize_slot(self, slot, skip=()):
        """the slot's bytes (but `skip`) as its variable, which takes the slot's current value"""
        ctx, ast = self.ctx, self.ast
        value = ctx.getConcreteMemoryValue(MemoryAccess(slot, self.n))
        var = self._var(slot)
        ctx.setConcreteVariableValue(self.vars[slot], value)
        for i in range(self.n):
            if slot + i in skip:
                continue
            ctx.assignSymbolicExpressionToMemory(
                ctx.newSymbolicExpression(ast.extract(8 * i + 7, 8 * i, var), f"state {slot:#x}+{i}"),
                MemoryAccess(slot + i, 1))

    def _address(self, inst):
        """the AST of the first explicit memory operand's address, before the instruction runs"""
        ctx, ast = self.ctx, self.ast
        if inst.getType() == OPCODE.X86.LEA:
            return None  # no access: the address is data (x64 vmp_sum: lea rax, [rsi + rdi] after the VM exit)
        bits = 64 if self.rep.x64 else 32
        for op in inst.getOperands():
            if op.getType() != OPERAND.MEM:
                continue
            base, index = op.getBaseRegister(), op.getIndexRegister()
            if op.getSegmentRegister().getId():
                continue  # fs: / gs:
            terms = []
            if base.getId():
                if base.getName() in ("rip", "eip"):
                    terms.append(ast.bv(inst.getNextAddress(), bits))
                else:
                    terms.append(ctx.getRegisterAst(ctx.getParentRegister(base)))
            if index.getId():
                scale = op.getScale().getValue()
                terms.append(ast.bvmul(ctx.getRegisterAst(ctx.getParentRegister(index)), ast.bv(scale, bits)))
            terms.append(ast.bv(op.getDisplacement().getValue() & ((1 << bits) - 1), bits))
            acc = terms[0]
            for t in terms[1:]:
                acc = ast.bvadd(acc, t)
            return acc
        return None

    def _reset(self, symbolize):
        """a new segment: everything concrete (values kept), the state slots as their variables, the inputs in
        memory as the inputs"""
        ctx = self.ctx
        ctx.concretizeAllRegister()
        ctx.concretizeAllMemory()
        if symbolize:
            for slot in self.slots:
                self._symbolize_slot(slot)
        rep = self.rep
        for name, addr, size in self.memory_inputs:
            ctx.assignSymbolicExpressionToMemory(ctx.newSymbolicExpression(rep.var_ast[name], f"input {name}"),
                                                 MemoryAccess(addr, size))

    # ---- one run, cut at its decisions ----

    def _slot_symbolic(self, slot):
        ctx = self.ctx
        return any(ctx.isMemorySymbolized(slot + k) for k in range(self.n))

    def replay(self, steps, inputs, record):
        """One run. At each decision the segment ends: the state is observed (values and taint of the stack slots
        at the arrival at the node) and, with `record`, the edge is summarized. The next segment starts with the
        slots of sym[node] as their variables, the others concrete."""
        rep, ctx = self.rep, self.ctx
        rep.begin(inputs)
        state = {"src": ENTRY, "value": None, "start": 0}
        candidates = set()  # the stack slots the run has used so far
        vip, prev = None, None
        vip_reg = rep.vip_reg

        def cut(dst, H, i, G=None):
            tainted = {s for s in candidates if self._slot_symbolic(s)}
            if self.trace is not None and record:
                self.trace.append((self.run_index, state["src"], state["value"], dst, i, len(tainted),
                                   H.evaluate() if H is not None else None))
            if record:
                F = {s: ctx.getMemoryAst(MemoryAccess(s, self.n)) for s in self.slots}
                key = (state["src"], state["value"])
                if key in self.edges:
                    e = self.edges[key]
                    if e.dst != dst:
                        self.conflicts.append({"edge": str(key), "first": str(e.dst), "now": str(dst), "run": self.run_index,
                                               "step": i, "inputs": {k: hex(v) for k, v in inputs.items()}})
                        return
                    e.hits += 1
                else:
                    self.edges[key] = Edge(state["src"], state["value"], dst, F, H, G, i - state["start"])
            if dst == END:
                return
            # what arriving at dst looks like: the slots' values, and which ones carry the inputs
            obs = self.observed.setdefault(dst, {})
            for s in candidates:
                obs.setdefault(s, set()).add(ctx.getConcreteMemoryValue(MemoryAccess(s, self.n)))
            self.tainted.setdefault(dst, set()).update(tainted)
            sym = self.sym.get(dst, set()) | tainted
            if not sym <= self.sym.get(dst, set()):
                self.changed = True
                self.sym[dst] = sym
            # the next segment: everything concrete (values kept) but the node's state, as its variables
            ctx.concretizeAllRegister()
            ctx.concretizeAllMemory()
            for s in sorted(sym):
                self._symbolize_slot(s)
            for name, addr, size in self.memory_inputs:
                ctx.assignSymbolicExpressionToMemory(ctx.newSymbolicExpression(rep.var_ast[name], f"input {name}"),
                                                     MemoryAccess(addr, size))

        for i, st in enumerate(steps):
            # the VIP of the virtual instruction executing (the decision's site)
            if prev is not None and prev.addr + len(prev.code) != st.addr and self._in_vm(prev.addr) \
                    and _is_indirect_dispatch(prev.code, rep.x64) and self._in_vm(st.addr) and vip_reg:
                vip = st.regs[self.names.index(vip_reg)]
            prev = st
            for a, size, *_ in list(st.reads) + [(w[0], w[1]) for w in st.writes]:
                for b in (a, a + size - 1):
                    if self._in_stack(b):
                        candidates.add(b & ~(self.n - 1))
            rep._sync(st)
            if i == 0:
                rep._symbolize_inputs()
            inst = Instruction(st.addr, st.code)
            ctx.disassembly(inst)

            # a decision before the instruction: an address depending on the inputs or the state
            addr = self._address(inst)
            if addr is not None and addr.isSymbolized():
                node = ("mem", st.addr, vip)
                taken = addr.evaluate()  # before the cut: the state variables take the next segment's values
                cut(node, addr, i)
                state.update(src=node, value=taken, start=i)
                rep._sync(st)

            inst = Instruction(st.addr, st.code)
            try:
                ok = ctx.processing(inst) == EXCEPTION.NO_FAULT
            except Exception:
                ok = False
            if not ok:
                continue

            # a decision by the control flow: a target depending on the inputs or the state
            if inst.isControlFlow():
                target = ctx.getRegisterAst(rep.pc)
                if target.isSymbolized():
                    node = ("cf", st.addr, vip)
                    taken = target.evaluate()
                    cut(node, target, i + 1)
                    state.update(src=node, value=taken, start=i + 1)
        end = rep.end("vcfg")
        cut(END, None, len(steps), G=end.ret)
        return end

    # ---- the function ----

    def build(self, runs, log=print):
        """runs: [(inputs, steps)]. Rounds of replays until the state of every node is stable: at a node, a slot is
        state when it carries the inputs there (its value depends on them) or when it does not always hold the
        same value on arriving there (a counter, an accumulator); a slot that always holds the same value at a
        node is a constant there (the VM's temporaries: keys, addresses of its constants), kept concrete, so
        that its reads do not pass for decisions."""
        import time
        t0 = time.time()
        self.sym, self.observed, self.tainted = {}, {}, {}
        for round_ in range(6):
            self.changed = False
            self.observed, self.tainted = {}, {}
            for inputs, steps in runs:
                self.replay(steps, inputs, record=False)
            for node, obs in self.observed.items():
                varying = {s for s, vs in obs.items() if len(vs) > 1}
                sym = varying | self.tainted.get(node, set())
                if sym != self.sym.get(node, set()):
                    self.changed = True
                self.sym[node] = sym
            log(f"  control flow: round {round_ + 1}, {len(self.sym)} node(s), "
                f"{len(set().union(*self.sym.values())) if self.sym else 0} state slot(s), {time.time() - t0:.1f} s")
            if not self.changed:
                break
        self.slots = set().union(*self.sym.values()) if self.sym else set()
        for s in self.slots:
            self._var(s)
        self.edges, self.conflicts = {}, []
        for self.run_index, (inputs, steps) in enumerate(runs):
            self.replay(steps, inputs, record=True)
        if self.trace is not None:
            import os as _os
            with open(_os.environ["VMPFUSE_VCFG_DEBUG"] + ".cuts", "w") as f:
                for t in self.trace:
                    f.write(repr(t) + chr(10))
        if self.conflicts:
            raise Conflict(f"{len(self.conflicts)} edge(s) lead to two nodes: {self.conflicts[:3]}")
        log(f"  control flow: {len(self.edges)} edge(s), {time.time() - t0:.1f} s")
        self.entry = self.edges[(ENTRY, None)]
        self.nodes = sorted({e.dst for e in self.edges.values() if e.dst != END} |
                            {e.src for e in self.edges.values() if e.src != ENTRY}, key=str)

    def targets(self, node):
        return sorted(v for (s, v) in self.edges if s == node)

    def evaluate(self, inputs, limit=200_000):
        rep, ctx = self.rep, self.ctx
        for name, v in inputs.items():
            ctx.setConcreteVariableValue(rep.vars[name], v & ((1 << rep.vars[name].getBitSize()) - 1))
        e = self.entry
        state = {s: f.evaluate() for s, f in e.F.items()}
        h, node, steps = (e.H.evaluate() if e.H is not None else None), e.dst, 0
        while True:
            if node == END:
                return e.G.evaluate()
            e = self.edges.get((node, h))
            if e is None or steps >= limit:
                return None
            for s, v in state.items():
                ctx.setConcreteVariableValue(self.vars[s], v)
            if e.dst == END:
                node = END
                continue
            h = e.H.evaluate()
            state = {s: f.evaluate() for s, f in e.F.items()}
            node, steps = e.dst, steps + 1

    # ---- closure: no target a run did not take ----

    def _vars_of(self, node):
        return {v.getSymbolicVariable().getAlias() for v in self.ast.search(node, AST_NODE.VARIABLE)}

    def closure(self):
        """{node: (closed, why)}. A node's target depends on the inputs or it does not, per arrival: the taint is
        followed along the edges (flow-sensitive: the VM reuses its temporaries, one slot carrying an input byte on
        one edge and a counter on another). Input-dependent targets must be proven limited to the ones the runs
        took (a VMProtect branch selects between two VIPs); input-independent ones are the same in every run (a
        counter's test, an index), so the runs took them all."""
        ast, ctx = self.ast, self.ctx
        inputs = set(self.rep.vars)
        slot_of = {f"s_{s:x}": s for s in self.slots}
        tainted = {}  # node -> slots carrying the inputs on arrival
        changed = True
        while changed:
            changed = False
            for e in self.edges.values():
                if e.dst == END:
                    continue
                src_t = tainted.get(e.src, set())
                dst_t = tainted.setdefault(e.dst, set())
                for s, f in e.F.items():
                    if s in dst_t:
                        continue
                    used = self._vars_of(f)
                    if used & inputs or any(slot_of.get(u) in src_t for u in used):
                        dst_t.add(s)
                        changed = True
        self.tainted_at = tainted
        self.open_inputs = []  # inputs (partial) that would take a target no run took
        result = {}
        for node in self.nodes:
            seen = self.targets(node)
            closed, why = True, "input-independent"
            for e in self.edges.values():
                if e.dst != node or e.H is None:
                    continue
                used = self._vars_of(e.H)
                src_t = tainted.get(e.src, set())
                if not (used & inputs or any(slot_of.get(u) in src_t for u in used)):
                    continue
                others = ast.land([ast.lnot(ast.equal(e.H, ast.bv(v, e.H.getBitvectorSize()))) for v in seen])                     if len(seen) > 1 else ast.lnot(ast.equal(e.H, ast.bv(seen[0], e.H.getBitvectorSize())))
                model, status, _ = ctx.getModel(others, status=True)
                if status != SOLVER_STATE.UNSAT:
                    closed, why = False, f"{e.src} can lead it to a target no run took"
                    # the inputs of the model, when the target reads them directly: a run to take that target
                    by_id = {v.getId(): n for n, v in self.rep.vars.items()}
                    found = {by_id[k]: m.getValue() for k, m in (model or {}).items() if k in by_id}
                    if found:
                        self.open_inputs.append(found)
                    break
                why = "proven"
            result[node] = (closed, why)
        return result

    # ---- LLVM IR ----

    def llvm(self, ret_bits):
        rep = self.rep
        fn = llvmgen.Function()
        args = [(n, v.getBitSize()) for n, v in rep.vars.items()]
        argmap = {n: (f"%{n}", b) for n, b in args}
        slots = sorted(self.slots)
        sb = self.n * 8
        hbits = 64 if rep.x64 else 32
        node_id = {n: i for i, n in enumerate(self.nodes)}
        edge_list = list(self.edges.values())
        edge_id = {id(e): i for i, e in enumerate(edge_list)}
        incoming = {n: [] for n in self.nodes}  # node -> [(block, {slot: value}, h value)]

        def emit_edge(label, e, varmap):
            fn.label(label)
            blk = llvmgen.Block(fn, varmap)
            if e.dst == END:
                g = blk.value(e.G)
                if g[1] > ret_bits:
                    r = fn.tmp()
                    fn.emit(f"{r} = trunc i{g[1]} {g[0]} to i{ret_bits}")
                    g = (r, ret_bits)
                elif g[1] < ret_bits:
                    r = fn.tmp()
                    fn.emit(f"{r} = zext i{g[1]} {g[0]} to i{ret_bits}")
                    g = (r, ret_bits)
                fn.emit(f"ret i{ret_bits} {g[0]}")
                return
            vals = {s: blk.value(e.F[s])[0] for s in slots}
            h = blk.value(e.H)[0]
            fn.emit(f"br label %n{node_id[e.dst]}")
            incoming[e.dst].append((label, vals, h))

        emit_edge("entry", self.entry, argmap)
        for i, e in enumerate(edge_list):
            if e.src == ENTRY:
                continue
            state = {f"s_{s:x}": (f"%v{node_id[e.src]}_{s:x}", sb) for s in slots}
            emit_edge(f"e{i}", e, {**argmap, **state})
        for node in self.nodes:
            k = node_id[node]
            fn.label(f"n{k}")
            for s in slots:
                ins = ", ".join(f"[ {v[s]}, %{b} ]" for b, v, _ in incoming[node])
                fn.emit(f"%v{k}_{s:x} = phi i{sb} {ins}")
            ins = ", ".join(f"[ {h}, %{b} ]" for b, _, h in incoming[node])
            fn.emit(f"%h{k} = phi i{hbits} {ins}")
            cases = " ".join(f"i{hbits} {llvmgen.const(v, hbits)}, label %e{edge_id[id(self.edges[(node, v)])]}"
                             for v in self.targets(node))
            fn.emit(f"switch i{hbits} %h{k}, label %unknown [ {cases} ]")
        fn.label("unknown")
        fn.emit("call void @llvm.trap()")
        fn.emit("unreachable")
        fn.declares.add("declare void @llvm.trap()")
        params = ", ".join(f"i{b} %{n}" for n, b in args)
        text = ["; vmp-fusion: devirtualized control flow (vmpfuse/vcfg.py)", "",
                f"define i{ret_bits} @devirt({params}) {{"] + fn.lines + ["}", ""] + sorted(fn.declares)
        return "\n".join(text) + "\n"


def _pick(paths, max_runs):
    """the paths to replay, up to max_runs: first those that take a decision (site, target) the ones picked before
    did not, the longest first, then the longest others"""
    order = sorted(paths, key=lambda q: -len(q.branches))
    picked, seen = [], set()
    for p in order:
        new = {(b.site, b.value) for b in p.branches} - seen
        if len(picked) < max_runs and (new or not picked):
            picked.append(p)
            seen |= new
    for p in order:
        if len(picked) < max_runs and all(p is not q for q in picked):
            picked.append(p)
    return picked


def summarize(rep, emu, paths, run_concrete, ret_bits, memory_inputs, mapped, out_base=None, log=print,
              max_runs=4, refine=1):
    """the control flow of the explored paths, as a report (dict, with "summary" and "llvm"), or None. When the
    graph does not close or disagrees with the emulator, up to `refine` more rounds: the inputs where the model
    went wrong (an edge no run took, a wrong result) and those the closure's solver gives for a target no run
    took are run, and the graph is rebuilt with them"""
    if not rep.vip_reg:
        return None
    runs = []
    for p in _pick(paths, max_runs):
        steps = []
        if run_concrete(p.inputs, None, steps) is None:
            return {"ok": False, "error": "a path did not replay"}
        runs.append((p.inputs, steps))
    # inputs drawn at random, so that the data varies from run to run (what does not is the VM's)
    rng0 = random.Random(3)
    for _ in range(2):
        c = {n: rng0.randrange(256) if v.getBitSize() <= 8 else rng0.randrange(9) for n, v in rep.vars.items()}
        steps = []
        if run_concrete(c, 600_000, steps) is not None:
            runs.append((c, steps))
    import time
    t0 = time.time()
    stack = (emu.areas["stack"], emu.areas["stack"] + 0x200000)

    rng = random.Random(7)
    names = list(rep.vars)

    def random_case():
        return {n: rng.randrange(1 << min(rep.vars[n].getBitSize(), 32)) if rep.vars[n].getBitSize() <= 8
                else rng.randrange(41) for n in names}
    cases = [dict(p.inputs) for p in paths]
    for _ in range(12):
        cases.append(random_case())
    for p in paths[:4]:
        for n in names:
            c = dict(p.inputs)
            c[n] = rng.randrange(1 << min(rep.vars[n].getBitSize(), 8))
            cases.append(c)
    mask = (1 << ret_bits) - 1
    refined = 0
    while True:
        g = VCFG(rep, emu.ps, stack, mapped, rep.vm_ranges, memory_inputs)
        try:
            g.build(runs, log)
        except Conflict as e:
            log(f"  control flow: not rebuilt ({e})")
            return {"ok": False, "error": str(e), "refined": refined}
        log(f"  control flow: built in {time.time() - t0:.1f} s")
        import os as _os
        if _os.environ.get("VMPFUSE_VCFG_DEBUG"):
            with open(_os.environ["VMPFUSE_VCFG_DEBUG"], "w") as f:
                for (src, val), e in g.edges.items():
                    hv = sorted(g._vars_of(e.H)) if e.H is not None else []
                    f.write(f"{src} --{val if val is None else hex(val)}--> {e.dst} hits={e.hits} steps={e.steps} H vars={hv[:8]}" + chr(10))
        closure = g.closure()
        log(f"  control flow: closure in {time.time() - t0:.1f} s")
        closed = all(c for c, _ in closure.values())
        log(f"  control flow: {len(g.nodes)} decision node(s), {len(g.edges)} edge(s), {len(g.slots)} state slot(s), "
            f"{len(g.pinned)} pointer slot(s) kept; {'closed' if closed else 'NOT closed'}")

        checks, wrong = [], []
        for c in cases:
            r = run_concrete(c, 600_000)
            if r is None:
                checks.append({"inputs": {k: hex(v) for k, v in c.items()}, "skipped": True})
                continue
            got = g.evaluate(c)
            good = got is not None and (got & mask) == (r & mask)
            checks.append({"inputs": {k: hex(v) for k, v in c.items()}, "emulator": hex(r & mask),
                           "model": None if got is None else hex(got & mask), "ok": good})
            if not good:
                wrong.append(c)
        done = [x for x in checks if not x.get("skipped")]
        ok = bool(done) and all(x["ok"] for x in done)
        log(f"  control flow model: {sum(x['ok'] for x in done)}/{len(done)} checks against the emulator agree")
        if (ok and closed) or refined >= refine:
            break
        # another round: the runs the graph lacked, then checked again on new random inputs as well
        extra = wrong + [{**paths[0].inputs, **m} for m in g.open_inputs]
        added = 0
        for c in extra:
            if added >= 3 or any(c == r_ for r_, _ in runs):
                continue
            steps = []
            if run_concrete(c, 600_000, steps) is not None:
                runs.append((c, steps))
                added += 1
        if not added:
            break
        refined += 1
        cases += [random_case() for _ in range(12)]
        log(f"  control flow: {added} run(s) added where the model went wrong or did not close, rebuilt "
            f"(round {refined})")
    report = {"ok": ok, "closed": closed, "nodes": len(g.nodes), "edges": len(g.edges),
              "state_slots": [hex(s) for s in sorted(g.slots)], "pointer_slots": [hex(s) for s in sorted(g.pinned)],
              "closure": {str(n): why for n, (c, why) in closure.items()}, "runs": len(runs), "refined": refined,
              "checks": checks}
    if not ok:
        return report
    try:
        ir = g.llvm(ret_bits)
    except llvmgen.Unsupported as e:
        report["llvm_error"] = str(e)
        return report
    report["llvm"] = ir
    if out_base:
        raw = out_base + ".cfg.ll"
        with open(raw, "w") as f:
            f.write(ir)
        report["ir_unoptimized"] = raw
        try:
            opt_ir = optimize(raw, out_base + ".ll")
            report["ir"] = out_base + ".ll" if opt_ir else raw
            if opt_ir:
                report["llvm"] = opt_ir
        except RuntimeError as e:
            report["llvm_error"] = str(e)
            report["ir"] = raw
    report["summary"] = g
    return report
