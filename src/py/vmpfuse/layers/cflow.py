""".NET control flow flattening undone (ConfuserEx's switch mode and the like): a method whose blocks all return to a
dispatcher - a `switch` on an index computed from a state variable - is rebuilt with the blocks linked directly.

The method is explored by abstract interpretation: the locals the dispatcher reads (the state) and the values
carried on the stack between blocks are followed as constants, everything else is unknown. A block is visited once
per state it is reached with; a `switch` (or a conditional branch) whose operand is known has one successor - the
dispatcher dissolves, opaque predicates with it. The method is then emitted again: each visited block, its
branches pointing at the blocks they reach (a resolved switch or branch becomes `pop`s and a `br`). What computed
the state stays, dead. Methods with exception handlers are left as they are.

    deflatten(path, out) -> {"methods": [...], "out": path or None}
"""

import struct

from . import cil, dotnet

TOP = object()  # an unknown value

# stack effects: opcode -> (pops, pushes); calls are computed from their signatures
EFFECT = {}
for _o, _e in {0x00: (0, 0), 0x01: (0, 0), 0x14: (0, 1), 0x25: (1, 2), 0x26: (1, 0), 0x27: (0, 0),
               0x2A: (0, 0), 0x45: (1, 0), 0x70: (2, 0), 0x71: (1, 1), 0x72: (0, 1), 0x74: (1, 1), 0x75: (1, 1),
               0x76: (1, 1), 0x79: (1, 1), 0x7A: (1, 0), 0x7B: (1, 1), 0x7C: (1, 1), 0x7D: (2, 0), 0x7E: (0, 1),
               0x7F: (0, 1), 0x80: (1, 0), 0x81: (2, 0), 0x8C: (1, 1), 0x8D: (1, 1), 0x8E: (1, 1), 0x8F: (2, 1),
               0xA3: (2, 1), 0xA4: (3, 0), 0xA5: (1, 1), 0xC2: (1, 1), 0xC3: (1, 1), 0xC6: (1, 1), 0xD0: (0, 1),
               0xDC: (0, 0), 0xDD: (0, 0), 0xDE: (0, 0), 0xDF: (2, 0), 0xE0: (1, 1),
               0xFE00: (0, 1), 0xFE06: (0, 1), 0xFE07: (1, 1), 0xFE0F: (1, 1), 0xFE11: (1, 0), 0xFE12: (0, 0),
               0xFE13: (0, 0), 0xFE14: (0, 0), 0xFE15: (1, 0), 0xFE16: (0, 0), 0xFE17: (3, 0), 0xFE18: (3, 0),
               0xFE19: (0, 0), 0xFE1A: (0, 0), 0xFE1C: (0, 1), 0xFE1D: (1, 1), 0xFE1E: (0, 0)}.items():
    EFFECT[_o] = _e
for _r, _e in ((range(0x02, 0x0A), (0, 1)), (range(0x0A, 0x0E), (1, 0)), (range(0x15, 0x24), (0, 1)),
               (range(0x2B, 0x2C), (0, 0)), (range(0x2C, 0x2E), (1, 0)), (range(0x2E, 0x38), (2, 0)),
               (range(0x38, 0x39), (0, 0)), (range(0x39, 0x3B), (1, 0)), (range(0x3B, 0x45), (2, 0)),
               (range(0x46, 0x51), (1, 1)), (range(0x51, 0x58), (2, 0)), (range(0x58, 0x65), (2, 1)),
               (range(0x65, 0x6F), (1, 1)), (range(0x82, 0x8C), (1, 1)), (range(0x90, 0x9B), (2, 1)),
               (range(0x9B, 0xA3), (3, 0)), (range(0xB3, 0xBB), (1, 1)), (range(0xD1, 0xD6), (1, 1)),
               (range(0xD6, 0xDC), (2, 1)), (range(0xFE01, 0xFE06), (2, 1))):
    for _o in _r:
        EFFECT[_o] = _e
EFFECT.update({0x0E: (0, 1), 0x0F: (0, 1), 0x10: (1, 0), 0x11: (0, 1), 0x12: (0, 1), 0x13: (1, 0),
               0xFE09: (0, 1), 0xFE0A: (0, 1), 0xFE0B: (1, 0), 0xFE0C: (0, 1), 0xFE0D: (0, 1), 0xFE0E: (1, 0)})
COND1 = {0x2C, 0x2D, 0x39, 0x3A}                  # brfalse / brtrue
COND2 = set(range(0x2E, 0x38)) | set(range(0x3B, 0x45))
UNCOND = {0x2B, 0x38}
ENDS = {0x2A, 0x7A, 0xFE1A, 0x27, 0xDC, 0xFE11}   # ret, throw, rethrow, jmp, endfinally, endfilter
LDLOC = {0x06: 0, 0x07: 1, 0x08: 2, 0x09: 3}
STLOC = {0x0A: 0, 0x0B: 1, 0x0C: 2, 0x0D: 3}


class Abort(Exception):
    pass


def _call_effect(asm, op, token):
    md = asm.md
    tab, idx = token >> 24, token & 0xFFFFFF
    if tab == 0x06:
        sig = md.blob(md.rows[0x06][idx - 1][4])
    elif tab == 0x0A:
        sig = md.blob(md.rows[0x0A][idx - 1][2])
    elif tab == 0x2B:
        mtab, midx = md.coded("MethodDefOrRef", md.rows[0x2B][idx - 1][0])
        sig = md.blob(md.rows[0x06][midx - 1][4]) if mtab == 0x06 else md.blob(md.rows[0x0A][midx - 1][2])
    elif tab == 0x11:
        sig = md.blob(md.rows[0x11][idx - 1][0])
    else:
        raise Abort("call token")
    has_this, params, ret = cil.method_sig(sig)
    pops = len(params) + (1 if has_this and op != 0x73 else 0) + (1 if op == 0x29 else 0)
    pushes = 1 if op == 0x73 or ret != "void" else 0
    return pops, pushes


def _blocks(ins, targets):
    """block leaders (offsets) and, per instruction index, whether it ends a block"""
    leaders = {0} | set(targets)
    for k, (off, op, arg, ln) in enumerate(ins):
        if op in COND1 | COND2 | UNCOND | ENDS | {0x45, 0xDD, 0xDE} and k + 1 < len(ins):
            leaders.add(ins[k + 1][0])
    return leaders


def explore(asm, code, ret_void, max_nodes=4000, clauses=()):
    """the method's blocks as reached with their states: (nodes, entry key) or raises Abort"""
    ins, targets = cil.decode(code)
    at = {off: k for k, (off, _, _, _) in enumerate(ins)}
    leaders = _blocks(ins, targets)
    for c in clauses:
        leaders |= {c[1], c[1] + c[2], c[3], c[3] + c[4]} | ({c[5]} if c[0] == 1 else set())
    # the state: the locals read by the instructions right before a switch (its index computation)
    state = set()
    for k, (off, op, arg, ln) in enumerate(ins):
        if op != 0x45:
            continue
        # back to the start of the switch's block
        for j in range(k - 1, -1, -1):
            o2, op2, a2, _ = ins[j]
            if op2 in LDLOC:
                state.add(LDLOC[op2])
            elif op2 in (0x11, 0xFE0C):
                state.add(a2)
            elif op2 in STLOC or op2 in (0x13, 0xFE0E):
                state.add(STLOC.get(op2, a2))  # (num2 = num ^ key) % n: the stored copy is state too
            if o2 in leaders:
                break
    if not state:
        raise Abort("no state variable")
    nodes = {}
    entry = (0, (), ())
    work = [entry]
    # the handlers: entered with the exception on the stack (catch, filter) or nothing (finally, fault)
    for c in clauses:
        work.append((c[3], (), (TOP,) if c[0] in (0, 1) else ()))
        if c[0] == 1:
            work.append((c[5], (), (TOP,)))
    dispatched = 0
    while work:
        key = work.pop()
        if key in nodes:
            continue
        if len(nodes) >= max_nodes:
            raise Abort("too many states")
        start, env_t, stack_t = key
        env = dict(env_t)
        stack = list(stack_t)
        k = at[start]
        node = {"start": start, "ins": [], "succ": [], "end": None}
        while True:
            off, op, arg, ln = ins[k]
            node["ins"].append(k)
            # the terminator
            if op in ENDS:
                node["end"] = ("end",)
                break
            if op in (0xDD, 0xDE):
                # leave: out of a protected region, the stack emptied
                node["end"] = ("leave",)
                node["succ"] = [(off + ln + arg, _freeze(env), ())]
                break
            if op in UNCOND:
                tgt = off + ln + arg
                node["end"] = ("br",)
                node["succ"] = [(tgt, _freeze(env), tuple(stack))]
                break
            if op in COND1 | COND2:
                n = 1 if op in COND1 else 2
                vals = [stack.pop() if stack else TOP for _ in range(n)][::-1]
                tgt, fall = off + ln + arg, off + ln
                if all(v is not TOP for v in vals):
                    taken = _cond(op, vals)
                    node["end"] = ("resolved", n)
                    node["succ"] = [(tgt if taken else fall, _freeze(env), tuple(stack))]
                else:
                    node["end"] = ("cond",)
                    node["succ"] = [(tgt, _freeze(env), tuple(stack)), (fall, _freeze(env), tuple(stack))]
                break
            if op == 0x45:
                v = stack.pop() if stack else TOP
                if v is TOP:
                    node["end"] = ("switch",)
                    node["succ"] = [(t, _freeze(env), tuple(stack)) for t in arg] + \
                                   [(off + ln, _freeze(env), tuple(stack))]
                else:
                    dispatched += 1
                    tgt = arg[v] if 0 <= v < len(arg) else off + ln
                    node["end"] = ("resolved", 1)
                    node["succ"] = [(tgt, _freeze(env), tuple(stack))]
                break
            _step(asm, op, arg, stack, env, state)
            if k + 1 >= len(ins):
                raise Abort("falls off the end")
            if ins[k + 1][0] in leaders:
                node["end"] = ("fall",)
                node["succ"] = [(ins[k + 1][0], _freeze(env), tuple(stack))]
                break
            k += 1
        # (values the program itself carries across blocks - a ?: operand - stay unknown: only the state must be
        # known for a block to be placed)
        nodes[key] = node
        work.extend(s for s in node["succ"] if s not in nodes)
    if not dispatched:
        raise Abort("no switch resolved")
    return nodes, entry, ins


def _freeze(env):
    return tuple(sorted(env.items()))


def _cond(op, vals):
    c = op - 0x2C if op in (0x2C, 0x2D) else None
    if op in (0x2C, 0x39):
        return not vals[0]
    if op in (0x2D, 0x3A):
        return bool(vals[0])
    a, b = vals
    i = (op - 0x2E) if op <= 0x37 else (op - 0x3B)
    mask = (1 << 64) - 1 if isinstance(a, cil.I8) or isinstance(b, cil.I8) else 0xFFFFFFFF
    ua, ub = a & mask, b & mask
    return (a == b, a >= b, a > b, a <= b, a < b, ua != ub, ua >= ub, ua > ub, ua <= ub, ua < ub)[i]


def _step(asm, op, arg, stack, env, state):
    """one instruction on the abstract state (constants known, everything else TOP)"""
    def pop():
        return stack.pop() if stack else TOP
    if 0x15 <= op <= 0x1E:
        stack.append(op - 0x16)
    elif op in (0x1F, 0x20):
        stack.append(arg)
    elif op == 0x21:
        stack.append(cil.I8(arg))
    elif op in LDLOC or op in (0x11, 0xFE0C):
        i = LDLOC.get(op, arg)
        stack.append(env.get(i, TOP) if i in state else TOP)
    elif op in STLOC or op in (0x13, 0xFE0E):
        i = STLOC.get(op, arg)
        v = pop()
        if i in state:
            if v is TOP:
                raise Abort("the state takes an unknown value")
            env[i] = v
    elif op in (0x12, 0xFE0D):
        if arg in state:
            raise Abort("the state's address taken")
        stack.append(TOP)
    elif op == 0x25:
        v = pop()
        stack += [v, v]
    elif 0x58 <= op <= 0x64:
        b, a = pop(), pop()
        if a is TOP or b is TOP:
            stack.append(TOP)
        else:
            try:
                stack.append(cil.VM.binop(None, op, a, b))
            except cil.Unsupported:
                stack.append(TOP)
    elif op in (0x65, 0x66):
        a = pop()
        stack.append(TOP if a is TOP else (cil.i32(-a) if op == 0x65 else cil.i32(~a)) if not isinstance(a, cil.I8)
                     else (cil.i64(-a) if op == 0x65 else cil.i64(~a)))
    elif op in cil.CONV and op not in (0x6B, 0x6C):
        a = pop()
        stack.append(TOP if a is TOP or isinstance(a, float) else cil.CONV[op](a))
    elif op in (0xFE01, 0xFE02, 0xFE03, 0xFE04, 0xFE05):
        b, a = pop(), pop()
        if a is TOP or b is TOP:
            stack.append(TOP)
        else:
            if op in (0xFE03, 0xFE05):
                mask = (1 << 64) - 1 if isinstance(a, cil.I8) or isinstance(b, cil.I8) else 0xFFFFFFFF
                a, b = a & mask, b & mask
            stack.append(int(a == b) if op == 0xFE01 else int(a > b) if op in (0xFE02, 0xFE03) else int(a < b))
    elif op == 0x28 and arg >> 24 == 0x06 and asm.md.rows[0x06][(arg & 0xFFFFFF) - 1][1] & 3 == 1:
        # a native method of the assembly (ConfuserEx's x86 predicates): run when its arguments are known
        pops, pushes = _call_effect(asm, op, arg)
        args = [pop() for _ in range(pops)][::-1]
        if pushes and all(a is not TOP for a in args):
            try:
                stack.append(cil.run_native(asm, asm.md.rows[0x06][(arg & 0xFFFFFF) - 1][0], args))
            except cil.Unsupported:
                stack.append(TOP)
        else:
            stack.extend([TOP] * pushes)
    else:
        if op in (0x28, 0x6F, 0x73, 0x29):
            pops, pushes = _call_effect(asm, op, arg)
        elif op in EFFECT:
            pops, pushes = EFFECT[op]
        else:
            raise Abort(f"opcode {op:#x}")
        for _ in range(pops):
            pop()
        stack.extend([TOP] * pushes)


def emit(code, nodes, entry, ins, clauses=()):
    """the method's code with every block linked to the blocks it reaches, and its exception clauses moved: the
    blocks are laid out in their original order (the copies of a block next to it), which keeps every protected
    region and handler in one piece"""
    reach, seen = [], set()
    stack = [entry] + [k for k in nodes if k != entry and k[0] in {c[3] for c in clauses} | {c[5] for c in clauses
                                                                                         if c[0] == 1}]
    while stack:
        key = stack.pop()
        if key in seen or key not in nodes:
            continue
        seen.add(key)
        reach.append(key)
        for s in reversed(nodes[key]["succ"]):
            if s not in seen:
                stack.append(s)
    first = {k: i for i, k in enumerate(reach)}
    order = sorted(reach, key=lambda k: (0 if k == entry else 1, k[0], first[k]))
    pieces, size = {}, {}
    for key in order:
        n = nodes[key]
        body = bytearray()
        for k in n["ins"][:-1]:
            off, op, arg, ln = ins[k]
            body += code[off:off + ln]
        kind = n["end"][0]
        if kind in ("fall", "end"):
            off, op, arg, ln = ins[n["ins"][-1]]
            body += code[off:off + ln]
        extra = {"end": 0, "fall": 5, "br": 5, "leave": 5, "cond": 10}.get(kind)
        if kind == "resolved":
            extra = n["end"][1] + 5
        elif kind == "switch":
            extra = 5 + 4 * (len(n["succ"]) - 1) + 5
        pieces[key] = bytes(body)
        size[key] = len(body) + extra
    where, pos = {}, 0
    for key in order:
        where[key] = pos
        pos += size[key]
    out = bytearray()
    for key in order:
        n = nodes[key]
        body = pieces[key]
        out += body
        kind = n["end"][0]
        here = where[key] + len(body)

        def jump(opcode, target, at):
            return bytes([opcode]) + struct.pack("<i", where[target] - (at + 5))
        if kind in ("fall", "br"):
            out += jump(0x38, n["succ"][0], here)
        elif kind == "leave":
            out += jump(0xDD, n["succ"][0], here)
        elif kind == "resolved":
            out += b"\x26" * n["end"][1]
            out += jump(0x38, n["succ"][0], here + n["end"][1])
        elif kind == "cond":
            off, op, arg, ln = ins[n["ins"][-1]]
            out += jump(op + 13 if op < 0x38 else op, n["succ"][0], here)  # short forms -> long ones
            out += jump(0x38, n["succ"][1], here + 5)
        elif kind == "switch":
            targets = n["succ"][:-1]
            end = here + 5 + 4 * len(targets)
            out += b"\x45" + struct.pack("<I", len(targets))
            out += b"".join(struct.pack("<i", where[t] - end) for t in targets)
            out += jump(0x38, n["succ"][-1], end)
        if len(out) != where[key] + size[key]:
            raise Abort("layout")

    def span(a, b):
        inside = [k for k in order if a <= k[0] < b]
        if not inside:
            raise Abort("an empty protected region")
        lo, hi = min(where[k] for k in inside), max(where[k] + size[k] for k in inside)
        # nothing from outside the region may sit between its blocks
        if any(lo <= where[k] < hi for k in order if not a <= k[0] < b):
            raise Abort("a region no longer in one piece")
        return lo, hi
    new_clauses = []
    for flags, t_off, t_len, h_off, h_len, extra in clauses:
        t0, t1 = span(t_off, t_off + t_len)
        h0, h1 = span(h_off, h_off + h_len)
        if flags == 1:
            f0, _ = span(extra, h_off)
            extra = f0
        new_clauses.append((flags, t0, t1 - t0, h0, h1 - h0, extra))
    return bytes(out), len(order), new_clauses


def parse_clauses(asm, rva, header, code_len):
    """the exception clauses of a method body: [(flags, try offset, try length, handler offset, handler length,
    class token or filter offset)]"""
    if header.get("tiny") or not header.get("more"):
        return []
    head = asm.pe.read(rva, 12)
    hsize = (struct.unpack_from("<H", head)[0] >> 12) * 4
    pos = (rva + hsize + code_len + 3) & ~3
    out = []
    while True:
        kind = asm.pe.read(pos, 4)
        if not kind:
            break
        flags = kind[0]
        fat = flags & 0x40
        size = (struct.unpack_from("<I", kind)[0] >> 8) if fat else kind[1]
        n = (size - 4) // (24 if fat else 12)
        for i in range(n):
            if fat:
                out.append(struct.unpack_from("<IIIIII", asm.pe.read(pos + 4 + 24 * i, 24)))
            else:
                out.append(struct.unpack_from("<HHBHBI", asm.pe.read(pos + 4 + 12 * i, 12)))
        if not flags & 0x80:
            break
        pos += size
    return [tuple(c) for c in out]


def fat_body(code, max_stack, locals_token, init_locals, clauses=()):
    flags = 0x3 | (0x10 if init_locals else 0) | (3 << 12) | (0x8 if clauses else 0)
    body = bytearray(struct.pack("<HHII", flags, max_stack, len(code), locals_token) + code)
    if clauses:
        while len(body) % 4:
            body.append(0)
        size = 4 + 24 * len(clauses)
        body += struct.pack("<I", 0x41 | (size << 8))
        for c in clauses:
            body += struct.pack("<IIIIII", *c)
    return bytes(body)


def deflatten(path, out, log=print):
    asm = dotnet.Assembly(path)
    md = asm.md
    report = {"methods": [], "out": None}
    new_bodies = {}
    for mrow, row in enumerate(md.rows.get(0x06, []), 1):
        if not row[0] or row[1] & 3:
            continue
        body = asm.method_body(row[0])
        if not body or body[0] is None:
            continue
        code, _, header = body
        if 0x45 not in code:
            continue
        try:
            clauses = parse_clauses(asm, row[0], header, len(code))
            _, _, ret = cil.method_sig(md.blob(row[4]))
            nodes, entry, ins = explore(asm, code, ret == "void", clauses=clauses)
            new_code, nblocks, new_clauses = emit(code, nodes, entry, ins, clauses)
        except (Abort, cil.Unsupported, IndexError, KeyError, struct.error):
            continue
        flags = 0 if header.get("tiny") else struct.unpack_from("<H", asm.pe.read(row[0], 2))[0]
        new_bodies[mrow] = fat_body(new_code, max(header.get("max_stack", 8), 8), header.get("locals", 0),
                                    bool(flags & 0x10), new_clauses)
        report["methods"].append({"method": md.string(row[3]), "blocks": nblocks, "size": len(code),
                                  "new_size": len(new_code), "exception_clauses": len(new_clauses)})
    if not new_bodies:
        return report
    write_bodies(asm, new_bodies, out)
    report["out"] = out
    log(f"  control flow rebuilt in {len(new_bodies)} method(s)")
    return report


def write_bodies(asm, bodies, out):
    """the assembly with new method bodies (a section of their own) and the methods' RVAs pointing at them"""
    with open(asm.path, "rb") as f:
        data = f.read()
    blob = bytearray()
    offsets = {}
    for mrow, b in bodies.items():
        while len(blob) % 4:
            blob.append(0)
        offsets[mrow] = len(blob)
        blob += b
    data, rva = dotnet.add_section(data, ".vfcode", bytes(blob), 0x60000020)
    tmp = out + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    asm2 = dotnet.Assembly(tmp)
    for mrow, off in offsets.items():
        asm2.md.rows[0x06][mrow - 1][0] = rva + off
    dotnet.write_metadata(asm2, asm2.md.serialize(), out)
    import os
    os.remove(tmp)
