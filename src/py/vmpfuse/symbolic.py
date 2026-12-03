"""Triton side of the dynamic engine: replays a stream of Steps symbolically.

The arguments of the call are symbolic variables; everything else is concrete and kept in step with the trace
(registers before each instruction, every memory read). After each instruction the replayer looks for the points
where the inputs decide the control flow:
  - a memory access whose address depends on the inputs: that is how VMProtect branches (it selects the next VIP
    from the virtual stack with an index computed from the flags, or loads it through an input-dependent address);
  - a branch whose target depends on the inputs (native jcc / indirect jmp around or inside the VM).
Each one becomes a path constraint `address == its concrete value` (unless the constraints already imply it, which
the solver checks), and the registers that formed the address are concretized, so that one VM branch is one
constraint. This is the principle of vmp-devirt (J. Salwan) without its per-sample branch address and flag: the
branches are found, not given.

At the end of the path the return register's expression and the path's constraints are the path's result; dyn.py
explores the other sides of the constraints and merges the paths.
"""

from dataclasses import dataclass, field

from triton import TritonContext, ARCH, MODE, Instruction, MemoryAccess, OPERAND, CPUSIZE, SOLVER_STATE, EXCEPTION

REGS64 = ["rax", "rbx", "rcx", "rdx", "rdi", "rsi", "rbp", "rsp",
          "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
REGS32 = ["eax", "ebx", "ecx", "edx", "edi", "esi", "ebp", "esp"]


@dataclass
class Input:
    """One symbolic input: a register (zero-extended into its 64/32-bit parent) or memory."""
    name: str
    size: int            # bytes
    reg: str = None      # e.g. "ecx", "rdx"
    addr: int = None     # memory input


@dataclass
class Branch:
    addr: int            # the instruction where the inputs decide
    handler: int         # the VM handler it belongs to (0 outside the VM)
    kind: str            # "address" (input-dependent memory access) or "target" (input-dependent branch)
    cond: object         # Triton AST: the condition this path took
    text: str = ""
    step: int = -1       # index of the instruction in the path
    site: int = None     # VIP of the handler that decides (the virtual branch instruction), when VIP is known
    value: int = 0       # the address / target this path took
    expr: object = None  # the address / target expression


@dataclass
class PathResult:
    inputs: dict                                   # input name -> concrete value
    ret: object = None                             # Triton AST of the return value
    ret_value: int = 0
    branches: list = field(default_factory=list)   # Branch, in order
    instructions: int = 0
    unsupported: dict = field(default_factory=dict)  # mnemonic -> count (Triton could not process them)
    handlers: list = field(default_factory=list)   # (handler va, instructions, vip) in execution order
    vm_exits: list = field(default_factory=list)   # (from va, to va)
    reason: str = ""
    kept_symbolic: int = 0                         # memory reads whose symbolic cells were not overwritten


def _is_indirect_dispatch(code, x64):
    """jmp r/m or ret (the ways a VMProtect handler leaves for the next one), from the bytes"""
    i = 0
    while i < len(code) and (code[i] in (0x66, 0x67, 0xF2, 0xF3, 0x2E, 0x3E, 0x26, 0x36, 0x64, 0x65)
                             or (x64 and 0x40 <= code[i] <= 0x4F)):
        i += 1
    if i >= len(code):
        return False
    op = code[i]
    if op in (0xC3, 0xC2):
        return True
    return op == 0xFF and i + 1 < len(code) and ((code[i + 1] >> 3) & 7) == 4


class Replayer:
    def __init__(self, x64, inputs, ret_size=4, vm_ranges=(), vip_reg=None, solver_timeout_ms=5000):
        self.x64 = x64
        self.inputs = inputs
        self.ret_size = ret_size
        self.vm_ranges = list(vm_ranges)  # [(begin va, end va)] of the VM sections
        self.vip_reg = vip_reg            # VIP register at the VM entry (from the VMENTER parser), for the handler trace
        ctx = TritonContext(ARCH.X86_64 if x64 else ARCH.X86)
        ctx.setMode(MODE.ALIGNED_MEMORY, True)
        ctx.setMode(MODE.AST_OPTIMIZATIONS, True)
        ctx.setMode(MODE.CONSTANT_FOLDING, True)
        # not MODE.ONLY_ON_SYMBOLIZED: with it the address ASTs of memory accesses are not symbolic, and the VM
        # branches (input-dependent addresses) go unseen
        try:
            ctx.setSolverTimeout(solver_timeout_ms)
        except Exception:
            pass
        self.ctx = ctx
        self.ast = ctx.getAstContext()
        names = REGS64 if x64 else REGS32
        self.trace_regs = [getattr(ctx.registers, n) for n in names]
        self.vars, self.var_ast = {}, {}
        for inp in inputs:
            self.vars[inp.name] = ctx.newSymbolicVariable(inp.size * 8, inp.name)
            # the node exists for the whole session: Triton gives a variable a value only through its nodes
            self.var_ast[inp.name] = self.ast.variable(self.vars[inp.name])
        self.pc = ctx.registers.rip if x64 else ctx.registers.eip
        self.ret_reg = {8: "rax", 4: "eax", 2: "ax", 1: "al"}[ret_size] if x64 else {4: "eax", 2: "ax", 1: "al"}[min(ret_size, 4)]

    def in_vm(self, va):
        return any(b <= va < e for b, e in self.vm_ranges)

    # ---- one path ----

    def begin(self, values):
        """Starts a path with the inputs' concrete values ({name: value})."""
        ctx, ast = self.ctx, self.ast
        ctx.concretizeAllRegister()
        ctx.concretizeAllMemory()
        self.path = PathResult(dict(values))
        # user-mode flags as Windows sets them (IF = 1): pushfq then stores what the CPU stores
        ctx.setConcreteRegisterValue(getattr(ctx.registers, "if"), 1)
        self.started = False
        self.prev = None          # the previous Step
        self.cur_handler = 0
        self.handler_start = 0
        self.handler_count = 0
        self.handler_vip = None
        for inp in self.inputs:
            ctx.setConcreteVariableValue(self.vars[inp.name], values[inp.name] & ((1 << (inp.size * 8)) - 1))

    def _symbolize_inputs(self):
        ctx, ast = self.ctx, self.ast
        for inp in self.inputs:
            var = self.var_ast[inp.name]
            if inp.reg:
                reg = getattr(ctx.registers, inp.reg)
                parent = ctx.getParentRegister(reg)
                width = parent.getBitSize()
                bits = inp.size * 8
                value = self.path.inputs[inp.name] & ((1 << bits) - 1)
                upper = ctx.getConcreteRegisterValue(parent) >> bits
                # the bits above the input keep the value they had (the caller does not always clear them)
                expr = ast.concat([ast.bv(upper, width - bits), var]) if width > bits else var
                ctx.setConcreteRegisterValue(parent, (upper << bits) | value)
                ctx.assignSymbolicExpressionToRegister(ctx.newSymbolicExpression(expr, f"input {inp.name}"), parent)
            else:
                mem = MemoryAccess(inp.addr, inp.size)
                ctx.setConcreteMemoryValue(mem, self.path.inputs[inp.name] & ((1 << (inp.size * 8)) - 1))
                ctx.assignSymbolicExpressionToMemory(ctx.newSymbolicExpression(var, f"input {inp.name}"), mem)

    def _sync(self, step):
        ctx = self.ctx
        for reg, v in zip(self.trace_regs, step.regs):
            if ctx.getConcreteRegisterValue(reg) != v:
                ctx.setConcreteRegisterValue(reg, v)
        for addr, size, data in step.reads:
            mine = ctx.getConcreteMemoryAreaValue(addr, size)
            if mine == data:
                continue
            # The CPU read something else than Triton holds. For a concrete cell, take the CPU's value. For a
            # symbolic cell (setConcreteMemoryAreaValue would drop its expression, and with it every VM comparison:
            # VMProtect pushes the flags of its compares and pops them into a register), the bits where Triton
            # disagrees with the CPU are the ones it models differently (undefined flags after logic / shift
            # instructions, IF, reserved bits): those bits take the CPU's value, the others keep their expression.
            if size in (1, 2, 4, 8) and any(ctx.isMemorySymbolized(addr + i) for i in range(size)):
                self._fix_symbolic_cell(addr, size, int.from_bytes(mine, "little"), int.from_bytes(data, "little"))
                continue
            ctx.setConcreteMemoryAreaValue(addr, data)

    def _fix_symbolic_cell(self, addr, size, mine, real):
        ctx, ast = self.ctx, self.ast
        bits = size * 8
        diff = mine ^ real
        mem = MemoryAccess(addr, size)
        cell = ctx.getMemoryAst(mem)
        fixed = ast.bvor(ast.bvand(cell, ast.bv(~diff & ((1 << bits) - 1), bits)), ast.bv(real & diff, bits))
        ctx.setConcreteMemoryValue(mem, real)  # first: it drops the cell's expression
        ctx.assignSymbolicExpressionToMemory(ctx.newSymbolicExpression(fixed, "cpu-defined bits"), mem)
        self.path.kept_symbolic += 1

    def feed(self, step):
        ctx = self.ctx
        # the handler trace: a dispatch (jmp r/m, ret) from the VM into the VM starts a handler
        prev = self.prev
        if prev is not None and prev.addr + len(prev.code) != step.addr:
            if self.in_vm(prev.addr) and _is_indirect_dispatch(prev.code, self.x64):
                if self.in_vm(step.addr):
                    self._close_handler()
                    self.cur_handler = step.addr
                    self.handler_vip = self._vip_of(step)
            if self.in_vm(prev.addr) and not self.in_vm(step.addr):
                self.path.vm_exits.append((prev.addr, step.addr))
                self._close_handler()
                self.cur_handler = 0
        self.handler_count += 1
        self.prev = step

        self._sync(step)
        if not self.started:
            self.started = True
            self._symbolize_inputs()
        if step.api:
            # a call out (import stub): its result is the 0 the emulator returned, not an expression
            ctx.concretizeRegister(ctx.registers.rax if self.x64 else ctx.registers.eax)

        inst = Instruction(step.addr, step.code)
        try:
            ok = ctx.processing(inst) == EXCEPTION.NO_FAULT
        except Exception:
            ok = False
        self.path.instructions += 1
        if not ok:
            m = inst.getDisassembly().split(" ")[0] if inst.getDisassembly() else step.code.hex()
            self.path.unsupported[m] = self.path.unsupported.get(m, 0) + 1
            return
        # not only when inst.isSymbolized(): a load through a symbolic address yields a concrete value, and such an
        # instruction is not marked symbolized
        self._find_branches(inst, step)

    def _vip_of(self, step):
        if not self.vip_reg:
            return None
        names = REGS64 if self.x64 else REGS32
        return step.regs[names.index(self.vip_reg)] if self.vip_reg in names else None

    def _close_handler(self):
        if self.cur_handler:
            self.path.handlers.append((self.cur_handler, self.handler_count, self.handler_vip))
        self.handler_count = 0

    def _implied(self, cond):
        """True when the path's constraints so far force cond"""
        ast = self.ast
        if not self.path.branches:
            return False
        pc = ast.land([b.cond for b in self.path.branches] + [ast.lnot(cond)])
        _, status, _ = self.ctx.getModel(pc, status=True)
        return status == SOLVER_STATE.UNSAT

    def _find_branches(self, inst, step):
        ctx, ast = self.ctx, self.ast
        found = []
        for mem, _ in list(inst.getLoadAccess()) + list(inst.getStoreAccess()):
            lea = mem.getLeaAst()
            if lea is not None and lea.isSymbolized():
                found.append(("address", lea, mem.getAddress()))
        if inst.isControlFlow():
            target = ctx.getRegisterAst(self.pc)
            if target.isSymbolized():
                found.append(("target", target, target.evaluate()))
        for kind, expr, value in found:
            cond = ast.equal(expr, ast.bv(value, expr.getBitvectorSize()))
            if not self._implied(cond):
                self.path.branches.append(Branch(step.addr, self.cur_handler, kind, cond, str(inst), self.path.instructions - 1,
                                                 self.handler_vip, value, expr))
        if found:
            # one decision, one constraint: the registers that formed the address / target become concrete
            for op in inst.getOperands():
                if op.getType() == OPERAND.MEM:
                    for r in (op.getBaseRegister(), op.getIndexRegister()):
                        if r.getId() and ctx.isRegisterSymbolized(r):
                            ctx.concretizeRegister(r)
            if any(k == "target" for k, _, _ in found):
                ctx.concretizeRegister(self.pc)

    def end(self, reason=""):
        self._close_handler()
        ctx = self.ctx
        reg = getattr(ctx.registers, self.ret_reg)
        if not self.x64 and self.ret_size == 8:
            # a 64-bit result on x86 comes back in edx:eax
            edx, eax = ctx.registers.edx, ctx.registers.eax
            self.path.ret = self.ast.concat([ctx.getRegisterAst(edx), ctx.getRegisterAst(eax)])
            self.path.ret_value = (ctx.getConcreteRegisterValue(edx) << 32) | ctx.getConcreteRegisterValue(eax)
        else:
            self.path.ret = ctx.getRegisterAst(reg)
            self.path.ret_value = ctx.getConcreteRegisterValue(reg)
        self.path.reason = reason
        return self.path
