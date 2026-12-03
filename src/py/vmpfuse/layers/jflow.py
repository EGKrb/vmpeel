"""Java control flow flattening undone: in a method whose blocks go back to a dispatcher - a tableswitch /
lookupswitch on an index computed from a state variable - every `goto` that returns to the dispatcher with a known
state is pointed at the block the dispatcher would pick (in place: the new targets are switch targets, which have
stack map frames). The entry, which falls into the dispatcher, gets a jump of its own: the code is laid out again
with, before the dispatcher, the stores it would make (the state locals the cases' frames declare) and a goto to
the case it would pick. Every offset moves with its instruction: branches, switch padding, the exception table,
the StackMapTable frames (deltas re-encoded, Uninitialized offsets), LineNumberTable, LocalVariable(Type)Table. The
inserted code needs no frame of its own (it is reached by falling through, and the dispatcher after its goto keeps
its frame), so the class stays verifiable without recomputing frames.

The method is explored by abstract interpretation: int locals that the dispatcher reads (the state) are followed
as constants, every other value is unknown (with its category, for pop2 / dup2). A goto reached with more than one
state is left as it is.

    deflatten_class(classfile) -> (patches, report, splices)
"""

import struct

from . import jvm
from .java import BRANCH16, instructions

TOP = object()


class Abort(Exception):
    pass


def _cat(desc):
    return 2 if desc in ("J", "D") else 1


def _int(v):
    return jvm.i32(v)


IALU = {0x60: lambda a, b: a + b, 0x64: lambda a, b: a - b, 0x68: lambda a, b: a * b,
        0x7E: lambda a, b: a & b, 0x80: lambda a, b: a | b, 0x82: lambda a, b: a ^ b,
        0x78: lambda a, b: a << (b & 31), 0x7A: lambda a, b: a >> (b & 31),
        0x7C: lambda a, b: (a & 0xFFFFFFFF) >> (b & 31)}


def _step(c, code, pc, op, stack, env, state):
    """one instruction on the abstract state; stack entries are (value or TOP, category)"""
    def pop():
        if not stack:
            raise Abort("stack underflow")
        return stack.pop()

    def push(v, cat=1):
        stack.append((v, cat))

    def u16(o):
        return struct.unpack_from(">H", code, pc + o)[0]
    if op == 0x00:
        return
    if op == 0x01:
        return push(TOP)
    if 0x02 <= op <= 0x08:
        return push(op - 3)
    if op in (0x09, 0x0A):
        return push(TOP, 2)
    if 0x0B <= op <= 0x0D:
        return push(TOP)
    if op in (0x0E, 0x0F):
        return push(TOP, 2)
    if op == 0x10:
        return push(struct.unpack_from(">b", code, pc + 1)[0])
    if op == 0x11:
        return push(struct.unpack_from(">h", code, pc + 1)[0])
    if op in (0x12, 0x13):
        idx = code[pc + 1] if op == 0x12 else u16(1)
        tag, val = c.cp[idx]
        return push(val if tag == 3 else TOP)
    if op == 0x14:
        return push(TOP, 2)
    if op in (0x15, 0x19, 0x17) or 0x1A <= op <= 0x1D or 0x22 <= op <= 0x25 or 0x2A <= op <= 0x2D:
        i = code[pc + 1] if op in (0x15, 0x17, 0x19) else (op - 0x1A) % 4
        return push(env.get(i, TOP) if op in (0x15,) or 0x1A <= op <= 0x1D else TOP)
    if op in (0x16, 0x18) or 0x1E <= op <= 0x29:
        return push(TOP, 2)
    if 0x2E <= op <= 0x35:
        pop(), pop()
        return push(TOP, 2 if op in (0x2F, 0x31) else 1)
    if op in (0x36, 0x37, 0x38, 0x39, 0x3A) or 0x3B <= op <= 0x4E:
        i = code[pc + 1] if op <= 0x3A else (op - 0x3B) % 4
        v, _ = pop()
        is_int = op == 0x36 or 0x3B <= op <= 0x3E
        if i in state:
            if not is_int or v is TOP:
                raise Abort("the state takes an unknown value")
            env[i] = v
        return
    if 0x4F <= op <= 0x56:
        pop(), pop(), pop()
        return
    if op == 0x57:
        pop()
        return
    if op == 0x58:
        v = pop()
        if v[1] == 1:
            pop()
        return
    if op == 0x59:
        v = pop()
        stack.extend([v, v])
        return
    if op == 0x5A:
        a, b = pop(), pop()
        stack.extend([a, b, a])
        return
    if op == 0x5B:
        a, b = pop(), pop()
        if b[1] == 2:
            stack.extend([a, b, a])
        else:
            c3 = pop()
            stack.extend([a, c3, b, a])
        return
    if op == 0x5C:
        a = pop()
        if a[1] == 2:
            stack.extend([a, a])
        else:
            b = pop()
            stack.extend([b, a, b, a])
        return
    if op in (0x5D, 0x5E):
        raise Abort("dup2_x1 / dup2_x2")
    if op == 0x5F:
        a, b = pop(), pop()
        stack.extend([a, b])
        return
    if op in IALU or op in (0x6C, 0x70):
        (b, _), (a, _) = pop(), pop()
        if a is TOP or b is TOP:
            return push(TOP)
        if op in (0x6C, 0x70):
            if b == 0:
                return push(TOP)
            return push(_int(jvm.jdiv(a, b) if op == 0x6C else jvm.jrem(a, b)))
        return push(_int(IALU[op](a, b)))
    if 0x60 <= op <= 0x73:
        pop(), pop()
        return push(TOP, 2 if (op - 0x60) % 4 in (1, 3) else 1)
    if 0x79 <= op <= 0x7D or op in (0x7F, 0x81, 0x83):
        pop(), pop()
        return push(TOP, 2)
    if op == 0x74:
        (a, _) = pop()
        return push(TOP if a is TOP else _int(-a))
    if op in (0x75, 0x77):
        pop()
        return push(TOP, 2)
    if op == 0x76:
        pop()
        return push(TOP)
    if op == 0x84:
        i, d = code[pc + 1], struct.unpack_from(">b", code, pc + 2)[0]
        if i in state:
            if env.get(i, TOP) is TOP:
                raise Abort("the state takes an unknown value")
            env[i] = _int(env[i] + d)
        return
    if 0x85 <= op <= 0x93:
        (a, _) = pop()
        out_cat = 2 if op in (0x85, 0x87, 0x8A, 0x8C, 0x8D, 0x8F) else 1
        if op == 0x91 and a is not TOP:
            return push(((a + 128) & 0xFF) - 128)
        if op == 0x92 and a is not TOP:
            return push(a & 0xFFFF)
        if op == 0x93 and a is not TOP:
            return push(((a + 0x8000) & 0xFFFF) - 0x8000)
        return push(TOP, out_cat)
    if 0x94 <= op <= 0x98:
        pop(), pop()
        return push(TOP)
    if op in (0xB2, 0xB3, 0xB4, 0xB5):
        _, _, desc = c.ref(u16(1))
        if op == 0xB2:
            return push(TOP, _cat(desc))
        if op == 0xB3:
            pop()
            return
        if op == 0xB4:
            pop()
            return push(TOP, _cat(desc))
        pop(), pop()
        return
    if op in (0xB6, 0xB7, 0xB8, 0xB9, 0xBA):
        if op == 0xBA:
            _, _, desc = c.indy(u16(1))
        else:
            _, _, desc = c.ref(u16(1))
        types, ret = jvm.args_of(desc)
        for _ in types:
            pop()
        if op in (0xB6, 0xB7, 0xB9):
            pop()
        if ret != "V":
            push(TOP, _cat(ret))
        return
    if op == 0xBB:
        return push(TOP)
    if op in (0xBC, 0xBD, 0xBE, 0xC0, 0xC1):
        pop()
        return push(TOP)
    if op in (0xC2, 0xC3):
        pop()
        return
    if op == 0xC5:
        for _ in range(code[pc + 3]):
            pop()
        return push(TOP)
    if op == 0xC4:
        sub = code[pc + 1]
        i = struct.unpack_from(">H", code, pc + 2)[0]
        if sub == 0x84:
            d = struct.unpack_from(">h", code, pc + 4)[0]
            if i in state:
                if env.get(i, TOP) is TOP:
                    raise Abort("the state takes an unknown value")
                env[i] = _int(env[i] + d)
            return
        if sub in (0x15, 0x17, 0x19):
            return push(env.get(i, TOP) if sub == 0x15 else TOP)
        if sub in (0x16, 0x18):
            return push(TOP, 2)
        if sub in (0x36, 0x37, 0x38, 0x39, 0x3A):
            v, _ = pop()
            if i in state:
                if sub != 0x36 or v is TOP:
                    raise Abort("the state takes an unknown value")
                env[i] = v
            return
        raise Abort("wide")
    raise Abort(f"opcode {op:#x}")


def _switch_target(code, pc, op, v):
    p = (pc + 4) & ~3
    if op == 0xAA:
        default, low, high = struct.unpack_from(">iii", code, p)
        return pc + (struct.unpack_from(">i", code, p + 12 + 4 * (v - low))[0] if low <= v <= high else default)
    default, n = struct.unpack_from(">ii", code, p)
    for j in range(n):
        key, off = struct.unpack_from(">ii", code, p + 8 + 8 * j)
        if key == v:
            return pc + off
    return pc + default


def _switch_targets(code, pc, op):
    p = (pc + 4) & ~3
    if op == 0xAA:
        default, low, high = struct.unpack_from(">iii", code, p)
        return [pc + default] + [pc + struct.unpack_from(">i", code, p + 12 + 4 * k)[0] for k in range(high - low + 1)]
    default, n = struct.unpack_from(">ii", code, p)
    return [pc + default] + [pc + struct.unpack_from(">ii", code, p + 8 + 8 * j)[1] for j in range(n)]


def deflatten_method(c, m, max_states=5000):
    """{goto pc: new target} for one method"""
    code = m.code
    ins, targets = instructions(code)
    at = {pc: k for k, (pc, _, _) in enumerate(ins)}
    handlers = {h[2] for h in m.handlers}
    leaders = {0} | targets | handlers
    for k, (pc, op, ln) in enumerate(ins):
        if (op in (0xA7, 0xC8, 0xAA, 0xAB, 0xBF) or 0xAC <= op <= 0xB1 or 0x99 <= op <= 0xA6 or op in (0xC6, 0xC7)) \
                and k + 1 < len(ins):
            leaders.add(ins[k + 1][0])
    # the state: the int locals read in a switch's block before the switch
    state = set()
    for k, (pc, op, ln) in enumerate(ins):
        if op not in (0xAA, 0xAB):
            continue
        for j in range(k - 1, -1, -1):
            p2, o2, _ = ins[j]
            if o2 == 0x15:
                state.add(code[p2 + 1])
            elif 0x1A <= o2 <= 0x1D:
                state.add(o2 - 0x1A)
            elif o2 == 0x36:
                state.add(code[p2 + 1])
            elif 0x3B <= o2 <= 0x3E:
                state.add(o2 - 0x3B)
            if p2 in leaders:
                break
    if not state:
        raise Abort("no state")
    seen = {}
    gotos = {}       # goto pc -> set of targets the dispatcher picks from there
    falls = {}       # dispatcher pc reached by falling through -> set of (target, stores) it picks
    dispatched = 0
    work = [(0, (), ())] + [(h, (), ((TOP, 1),)) for h in handlers]
    while work:
        start, env_t, stack_t = work.pop()
        key = (start, env_t, stack_t)
        if key in seen:
            continue
        seen[key] = True
        if len(seen) > max_states:
            raise Abort("too many states")
        env, stack = dict(env_t), list(stack_t)
        k = at.get(start)
        if k is None:
            raise Abort("a target inside an instruction")
        while True:
            pc, op, ln = ins[k]
            if op in (0xA7, 0xC8):
                tgt = pc + (struct.unpack_from(">h", code, pc + 1)[0] if op == 0xA7 else
                            struct.unpack_from(">i", code, pc + 1)[0])
                # where the dispatcher would send this state
                picked = _through_dispatcher(c, code, ins, at, leaders, tgt, env, stack, state)
                # (a path on which the dispatcher's choice is unknown keeps the goto as it is: None in the set)
                gotos.setdefault(pc, set()).add(picked[0] if picked is not None else None)
                dispatched += picked is not None
                work.append((tgt, tuple(sorted(env.items())), tuple(stack)))
                break
            if 0xAC <= op <= 0xB1 or op == 0xBF:
                break
            if 0x99 <= op <= 0xA6 or op in (0xC6, 0xC7):
                n = 2 if 0x9F <= op <= 0xA6 else 1
                for _ in range(n):
                    stack.pop()
                tgt = pc + struct.unpack_from(">h", code, pc + 1)[0]
                fr = (tuple(sorted(env.items())), tuple(stack))
                work.append((tgt,) + fr)
                work.append((pc + ln,) + fr)
                break
            if op in (0xAA, 0xAB):
                v, _ = stack.pop()
                fr = (tuple(sorted(env.items())), tuple(stack))
                if v is TOP:
                    for t in _switch_targets(code, pc, op):
                        work.append((t,) + fr)
                else:
                    work.append((_switch_target(code, pc, op, v),) + fr)
                break
            if op in (0xA8, 0xA9, 0xC9):
                raise Abort("jsr / ret")
            _step(c, code, pc, op, stack, env, state)
            k += 1
            if k >= len(ins):
                raise Abort("falls off the end")
            if ins[k][0] in leaders:
                nxt = ins[k][0]
                picked = _through_dispatcher(c, code, ins, at, leaders, nxt, env, stack, state)
                # (the stack must be empty: the inserted jump lands where the dispatcher would)
                ok = picked is not None and not stack and all(v is not TOP for _, v in picked[1])
                falls.setdefault(nxt, set()).add((picked[0], picked[1]) if ok else None)
                work.append((nxt, tuple(sorted(env.items())), tuple(stack)))
                break
    patches = {}
    for pc, picked in gotos.items():
        if len(picked) != 1 or None in picked:
            continue
        tgt = next(iter(picked))
        op = code[pc]
        if op == 0xA7 and -0x8000 <= tgt - pc < 0x8000:
            patches[pc] = b"\xa7" + struct.pack(">h", tgt - pc)
        elif op == 0xC8:
            patches[pc] = b"\xc8" + struct.pack(">i", tgt - pc)
    # a fall-through into the dispatcher (the entry): the stores it would make, then a jump where it would go
    entries = {pc: next(iter(p)) for pc, p in falls.items() if len(p) == 1 and None not in p}
    return patches, entries


def _through_dispatcher(c, code, ins, at, leaders, start, env, stack, state):
    """(target, ((local, value) it stores, ...)) the dispatcher starting at `start` picks with this state, or None
    (not a dispatcher, or the index unknown)"""
    env, stack = dict(env), list(stack)
    stored = []
    k = at.get(start)
    if k is None:
        return None
    for _ in range(64):
        pc, op, ln = ins[k]
        if op in (0xAA, 0xAB):
            v, _ = stack.pop() if stack else (TOP, 1)
            if v is TOP:
                return None
            return (_switch_target(code, pc, op, v), tuple((i, env.get(i, TOP)) for i in sorted(set(stored))))
        if op in (0xA7, 0xC8) or 0x99 <= op <= 0xA6 or op in (0xC6, 0xC7) or 0xAC <= op <= 0xB1 or op == 0xBF:
            return None
        if op in (0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB):
            return None  # a dispatcher computes its index from the state only
        if op in (0x36, 0x84) or 0x3B <= op <= 0x3E:
            stored.append(code[pc + 1] if op in (0x36, 0x84) else op - 0x3B)
        elif op == 0xC4 and code[pc + 1] in (0x36, 0x84):
            stored.append(struct.unpack_from(">H", code, pc + 2)[0])
        elif 0x37 <= op <= 0x4E or op == 0xC4:
            return None  # a dispatcher that stores something else than ints
        try:
            _step(c, code, pc, op, stack, env, state)
        except Abort:
            return None
        k += 1
        if k >= len(ins):
            return None
    return None


def _push_int(c, v):
    if -1 <= v <= 5:
        return bytes([v + 3])
    if -128 <= v < 128:
        return b"\x10" + struct.pack(">b", v)
    if -0x8000 <= v < 0x8000:
        return b"\x11" + struct.pack(">h", v)
    i = c.add_int(v)
    return b"\x12" + bytes([i]) if i < 0x100 else b"\x13" + struct.pack(">H", i)


def _store_int(i):
    if i <= 3:
        return bytes([0x3B + i])
    if i < 0x100:
        return b"\x36" + bytes([i])
    return b"\xc4\x36" + struct.pack(">H", i)


def deflatten_class(c):
    """{file offset: bytes} for every method of a class, the report, and {file range: bytes} for the methods whose
    code is laid out again (a jump inserted before the dispatcher, for the entry that falls into it)"""
    patches, report, splices = {}, [], {}
    for m in c.methods:
        if m.code is None or not any(b in m.code for b in (b"\xaa", b"\xab")):
            continue
        try:
            p, entries = deflatten_method(c, m)
        except (Abort, struct.error, IndexError, KeyError, ValueError, jvm.Unsupported):
            continue
        if not p and not entries:
            continue
        rec = {"method": m.name, "gotos": len(p), "entries": 0}
        if entries:
            code = bytearray(m.code)
            for pc, b in p.items():
                code[pc:pc + len(b)] = b
            inserts = {}
            n_cp = len(c.new_cp)
            try:
                for pc, (tgt, stores) in entries.items():
                    raw = b"".join(_push_int(c, v) + _store_int(i) for i, v in stores)
                    inserts[pc] = (raw, tgt)
                rng, attr = relayout_code_attr(c, m, bytes(code), inserts)
            except (Abort, struct.error, IndexError, KeyError, ValueError, jvm.Unsupported):
                del c.new_cp[n_cp:]  # (constants for nothing: harmless, but not kept)
                rng = None
            if rng:
                splices[rng] = attr
                rec["entries"] = len(entries)
        for pc, b in p.items():
            patches[m.code_off + pc] = b
        report.append(rec)
    return patches, report, splices


# ---- the code laid out again: offsets, switch padding, exception table, stack map frames, debug tables ----

def _switch_size(op, pos, code, pc):
    p = (pc + 4) & ~3
    pad = (3 - pos) % 4
    if op == 0xAA:
        low, high = struct.unpack_from(">ii", code, p + 4)
        return 1 + pad + 12 + 4 * (high - low + 1)
    n = struct.unpack_from(">i", code, p + 4)[0]
    return 1 + pad + 8 + 8 * n


def relayout(code, inserts):
    """the code with, before the instruction at each old pc of `inserts`, its bytes then a goto to an old pc
    (branches to that pc still reach its instruction, not the inserted code): (new code, new position of every
    old pc and of the end)"""
    ins, _ = instructions(code)
    gsize = {pc: 3 for pc in inserts}
    for _ in range(16):
        newpos, chunk_at, pos = {}, {}, 0
        for pc, op, ln in ins:
            if pc in inserts:
                chunk_at[pc] = pos
                pos += len(inserts[pc][0]) + gsize[pc]
            newpos[pc] = pos
            pos += _switch_size(op, pos, code, pc) if op in (0xAA, 0xAB) else ln
        newpos[len(code)] = pos
        changed = False
        for pc, (raw, tgt) in inserts.items():
            at = chunk_at[pc] + len(raw)
            want = 3 if -0x8000 <= newpos[tgt] - at < 0x8000 else 5
            if want != gsize[pc]:
                gsize[pc], changed = want, True
        if not changed:
            break
    else:
        raise Abort("layout does not settle")
    out = bytearray()
    for pc, op, ln in ins:
        if pc in inserts:
            raw, tgt = inserts[pc]
            out += raw
            rel = newpos[tgt] - len(out)
            out += (b"\xa7" + struct.pack(">h", rel)) if gsize[pc] == 3 else (b"\xc8" + struct.pack(">i", rel))
        npc = len(out)
        assert npc == newpos[pc]
        if op in BRANCH16:
            rel = newpos[pc + struct.unpack_from(">h", code, pc + 1)[0]] - npc
            if not -0x8000 <= rel < 0x8000:
                raise Abort("a branch out of reach")
            out += bytes([op]) + struct.pack(">h", rel)
        elif op in (0xC8, 0xC9):
            out += bytes([op]) + struct.pack(">i", newpos[pc + struct.unpack_from(">i", code, pc + 1)[0]] - npc)
        elif op in (0xAA, 0xAB):
            p = (pc + 4) & ~3
            out += bytes([op]) + b"\0" * ((3 - npc) % 4)
            default = struct.unpack_from(">i", code, p)[0]
            out += struct.pack(">i", newpos[pc + default] - npc)
            if op == 0xAA:
                low, high = struct.unpack_from(">ii", code, p + 4)
                out += struct.pack(">ii", low, high)
                for k in range(high - low + 1):
                    out += struct.pack(">i", newpos[pc + struct.unpack_from(">i", code, p + 12 + 4 * k)[0]] - npc)
            else:
                n = struct.unpack_from(">i", code, p + 4)[0]
                out += struct.pack(">i", n)
                for k in range(n):
                    key, off = struct.unpack_from(">ii", code, p + 8 + 8 * k)
                    out += struct.pack(">ii", key, newpos[pc + off] - npc)
        else:
            out += code[pc:pc + ln]
    assert len(out) == newpos[len(code)]
    return bytes(out), newpos


def _vtype(data, p, newpos):
    tag = data[p]
    if tag == 7:
        return data[p:p + 3], p + 3
    if tag == 8:  # Uninitialized(offset of its `new`)
        return b"\x08" + struct.pack(">H", newpos[struct.unpack_from(">H", data, p + 1)[0]]), p + 3
    return data[p:p + 1], p + 1


def _stack_map(data, newpos):
    """a StackMapTable with its frames moved with their instructions"""
    n = struct.unpack_from(">H", data, 0)[0]
    p, old, prev_new = 2, -1, -1
    out = bytearray(struct.pack(">H", n))
    for _ in range(n):
        ft = data[p]
        if ft < 64:
            delta, p = ft, p + 1
        elif ft < 128:
            delta, p = ft - 64, p + 1
        elif ft < 247:
            raise Abort(f"stack map frame type {ft}")
        else:
            delta = struct.unpack_from(">H", data, p + 1)[0]
            p += 3
        old = old + delta + 1
        new = newpos[old]
        nd = new - prev_new - 1
        prev_new = new
        if ft < 64 or ft == 251:
            out += bytes([nd]) if nd < 64 else b"\xfb" + struct.pack(">H", nd)
        elif ft < 128 or ft == 247:
            out += bytes([64 + nd]) if nd < 64 else b"\xf7" + struct.pack(">H", nd)
            v, p = _vtype(data, p, newpos)
            out += v
        elif ft < 251:
            out += bytes([ft]) + struct.pack(">H", nd)
        elif ft < 255:
            out += bytes([ft]) + struct.pack(">H", nd)
            for _ in range(ft - 251):
                v, p = _vtype(data, p, newpos)
                out += v
        else:
            out += b"\xff" + struct.pack(">H", nd)
            for _ in range(2):
                k = struct.unpack_from(">H", data, p)[0]
                out += data[p:p + 2]
                p += 2
                for _ in range(k):
                    v, p = _vtype(data, p, newpos)
                    out += v
    return bytes(out)


def relayout_code_attr(c, m, code, inserts):
    """((start, end) of the method's Code attribute value in the file, its new value: u4 length + body)"""
    data = c.data
    aoff, aln = next((o, ln) for name, o, ln in m.attrs if name == "Code")
    new_code, newpos = relayout(code, inserts)
    end_new = newpos[len(code)]

    def at(pc):
        return newpos[pc]

    p = m.code_off + len(code)
    nh = struct.unpack_from(">H", data, p)[0]
    body = bytearray(struct.pack(">HHI", m.max_stack, m.max_locals, len(new_code)) + new_code)
    body += struct.pack(">H", nh)
    for k in range(nh):
        s, e, h, t = struct.unpack_from(">HHHH", data, p + 2 + 8 * k)
        body += struct.pack(">HHHH", at(s), at(e), at(h), t)
    p += 2 + 8 * nh
    na = struct.unpack_from(">H", data, p)[0]
    p += 2
    body += struct.pack(">H", na)
    for _ in range(na):
        ni, ln = struct.unpack_from(">HI", data, p)
        name, v = c.utf8(ni), bytes(data[p + 6:p + 6 + ln])
        p += 6 + ln
        if name == "StackMapTable":
            v = _stack_map(v, newpos)
        elif name == "LineNumberTable":
            n = struct.unpack_from(">H", v, 0)[0]
            v = struct.pack(">H", n) + b"".join(
                struct.pack(">HH", at(s), line) for s, line in
                (struct.unpack_from(">HH", v, 2 + 4 * j) for j in range(n)))
        elif name in ("LocalVariableTable", "LocalVariableTypeTable"):
            n = struct.unpack_from(">H", v, 0)[0]
            rows = []
            for j in range(n):
                s, ln_, ni2, di, idx = struct.unpack_from(">HHHHH", v, 2 + 10 * j)
                e = s + ln_
                ns = at(s)
                rows.append(struct.pack(">HHHHH", ns, (at(e) if e in newpos else end_new) - ns, ni2, di, idx))
            v = struct.pack(">H", n) + b"".join(rows)
        else:
            raise Abort(f"code attribute {name} (offsets this does not move)")
        body += struct.pack(">HI", ni, len(v)) + v
    return (aoff - 4, aoff + aln), struct.pack(">I", len(body)) + bytes(body)
