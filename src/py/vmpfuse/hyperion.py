"""Hyperion (Byfron) — first cut of the family: identification, the band dispatch map, the page layout.

What a Hyperion-protected Roblox install exposes (observed here, Roblox builds 2026-12, e.g. dd5930ab197f4590):

    RobloxPlayerBeta.exe                                RobloxPlayerBeta.dll
    ├─ .text      encrypted code, one page = 4 KB       ├─ .byfron   the engine (executable, ~15 MB): the band
    ├─ tempest    4 bytes: a per-build magic            │            dispatch chain, the page cipher (a
    └─ .byfron    "RobloxPlayerBeta.dll", "run", …      │            ChaCha20-like construction), …
                                                        └─ .rdata / .data / .reloc

The EXE's `.text` is cut in 2 MB bands (bases 0x1000, 0x201000, 0x401000, …: `base % 0x200000 == 0x1000`); each
band has its own handler, reached through a test the DLL repeats for every band. Three writings of the same
test are in the wild:

    plain      lea  r, [rX - base]       4c/49 8d modrm disp32   (or add r, -base: 48/49 81 C0..C7 imm32)
               cmp  r, 0x1fffff          48/49 81 F8..FF imm32
               jbe  handler              0F 86 rel32               (the handler is the jump's target)
               — or —
               ja   next                 0F 87 rel32               (the handler falls through, after the ja)

    spaced     the same, with 1..16 bytes of unrelated code between the `add` and the `cmp`
               (e.g. dd59: `add rdx, -0x1000 ; add r8, rax ; cmp rdx, 0x1fffff ; ja`)

    mutated    the base is never written: the compared value is computed at run time from immediates and
               two key slots of the dispatch context (`[rbp+0x158]`, `[rbp+0x188]` in dd59), e.g.
                   mov edx, C1 ; xor edx, C2 ; mov rcx, [rbp+0x158] ; rol edx, cl
                   sub edx, [rbp+0x188] ; imul edx, edx, C3 ; movsxd rdx, edx
                   add rdx, r10 ; cmp rdx, 0x1fffff ; jbe handler          (== `lea rdx, [r10 - base]`)

The October-2026 writeups show the plain form back to back in 20-byte blocks with rdx
(`48 81 C2 … 48 81 FA … 0F 86`): build 70bb has 5 of those, dd59 none (its `add rdx`/`lea rdx` tests are
textbook `_scan_plain` hits, spaced or not). `_scan_plain` reads the plain and spaced forms anywhere; the
mutated tests are decoded by a small straight-line emulator (`_resolve_mutated`): the two key slots are
*solved* from the bytes themselves (the base a test must produce is on the grid 0x1000 + k*0x200000, which
pins the keys down), then every mutated test whose value lands on the grid is kept.

`pages` gives every page of the EXE's `.text` its band (dd59: 26937/26937 covered, 53 bands).

The handlers (`handlers`): a handler is not a bytecode interpreter. The block a band test jumps to is the
entry of a flattened chain: SSE2 arithmetic - `psrlq/psllq/por` rotations, `pxor`, `paddq/psubq`,
`pmuludq` 32x32->64 products, with per-block rotation counts - over the dispatch context's 256-bit state
(`[rbp+0xa0]`, `[rbp+0xb0]`), opaque conditional branches, and a `jmp` to the next block of the chain; the
chain reaches a shared epilogue (dd59: 0x16fdd4 - stores the state back, bookkeeps the stream length,
`call`s the XOR loop at 0x3678c0, loops or exits to 0x17a45a): a ChaCha-like keystream step of the page
cipher. `handlers` profiles every entry block (extent to the first `jmp`/`ret`, instruction mix, context
slots, writes, exits) - dd59: 214 handlers, 21,058 instructions, 16,566 vector (78.7 %), all ending in a
`jmp` (191 distinct targets), 54 straight-line, 1 with a `call` - so a lifter has its input table; `devirt`
writes that state as `"lift": {"implemented": false, ...}` next to the map.

What this module does NOT do: write the handlers' semantics down (a clean cipher model per band, or native
code). `complete` is False everywhere a devirtualization would be reported for VMProtect.
"""

from __future__ import annotations

import json
import os
import re
import struct
from collections import Counter

from . import pe as pelib

BYFRON = ".byfron"
TEMPEST = "tempest"
BAND_SIZE = 0x200000
PAGE_SIZE = 0x1000
DLL_NAME = "RobloxPlayerBeta.dll"
GRID_MAX = 512                     # band bases 0x1000 + k*0x200000, k < GRID_MAX

# cmp r64, imm32 (REX.W 81 /7) ; jbe/ja rel32 — any register
_CMP_JCC = re.compile(rb"([\x48\x49])\x81([\xf8-\xff])(.{4})(\x0f\x86|\x0f\x87)(.{4})", re.S)
# the same, plus the sub-form `cmp rdx, -0x200000 ; jb next` used by the mutated tests
_CMP_ANY = re.compile(rb"([\x48\x49])\x81([\xf8-\xff])(.{4})(\x0f[\x82\x86\x87])(.{4})", re.S)


def entropy(data):
    """Shannon entropy of a byte string (bits per byte)."""
    if not data:
        return 0.0
    n = len(data)
    c = Counter(data)
    from math import log2
    return -sum(v / n * log2(v / n) for v in c.values())


def _sections(pe):
    return {s.name.rstrip("\x00").lower(): s for s in pe.sections}


def _secbytes(pe, s, limit=None):
    n = min(s.rawsize, max(s.vsize, s.rawsize))
    if limit is not None:
        n = min(n, limit)
    if n <= 0 or s.raw + n > len(pe.data):
        return b""
    return pe.data[s.raw:s.raw + n]


def _grid(base):
    """is this a band base of the 2 MB grid (0x1000, 0x201000, 0x401000, ...)?"""
    return PAGE_SIZE <= base <= 0x80000000 and base % BAND_SIZE == PAGE_SIZE


# ---- identification ------------------------------------------------------------------------------

def detect(src):
    """is this PE a Hyperion EXE (tempest + .byfron record) or the Hyperion DLL (huge .byfron)? None if not."""
    pe = pelib.load(src) if isinstance(src, str) else src
    secs = _sections(pe)
    ev = []
    kind = None
    if TEMPEST in secs and BYFRON in secs:
        t = _secbytes(pe, secs[TEMPEST])[:4]
        magic = int.from_bytes(t, "little") if len(t) == 4 else None
        ev.append(f"section {TEMPEST} ({magic:#010x})" if magic is not None else f"section {TEMPEST}")
        bf = _secbytes(pe, secs[BYFRON])
        if DLL_NAME.encode() in bf:
            ev.append(f'{BYFRON} names "{DLL_NAME}"')
        if b"run" in bf:
            ev.append(f'{BYFRON} has "run"')
        kind = "exe"
    elif BYFRON in secs and secs[BYFRON].vsize >= 0x100000:
        s = secs[BYFRON]
        ev.append(f"section {BYFRON}: {s.vsize:#x} bytes, {'executable' if s.executable else 'not executable'}")
        kind = "dll"
    if kind is None:
        return None
    out = {"kind": kind, "arch": pe.arch, "image_base": hex(pe.image_base), "evidence": ev}
    text = secs.get(".text")
    if kind == "exe" and text is not None:
        raw = _secbytes(pe, text, limit=0x20000)
        out["text"] = {"rva": hex(text.rva), "vsize": hex(text.vsize),
                       "pages": (text.vsize + PAGE_SIZE - 1) // PAGE_SIZE,
                       "entropy": round(entropy(raw), 2), "rawsize": text.rawsize}
    return out


# ---- the band dispatch map: the plain and spaced tests -------------------------------------------

def _add_base_candidates(data, cmp_off, reg, win=16):
    """every `add r,-base` / `lea r,[rX-base]` writing `reg` and ending within `win` bytes before cmp_off."""
    out = []
    for s in range(max(0, cmp_off - win - 7), max(0, cmp_off - 6)):
        rex, op = data[s], data[s + 1]
        if op == 0x81 and rex in (0x48, 0x49) and 0xc0 <= data[s + 2] <= 0xc7:
            r = (data[s + 2] & 7) | ((rex & 1) << 3)
            if r == reg and s + 7 <= cmp_off:
                out.append((-struct.unpack_from("<i", data, s + 3)[0] & 0xFFFFFFFF, s))
        elif op == 0x8d and 0x48 <= rex <= 0x4d and 0x80 <= data[s + 2] <= 0xbf:
            modrm = data[s + 2]
            r = ((modrm >> 3) & 7) | ((rex & 4) << 1)
            if r == reg and (modrm & 0xC7) not in (0x85, 0x84) and s + 7 <= cmp_off:   # not rip-relative, no SIB
                out.append((-struct.unpack_from("<i", data, s + 3)[0] & 0xFFFFFFFF, s))
    return out


def _scan_plain(data, base_rva):
    """the plain and spaced band tests of a buffer: base, span, handler, block_rva (start of add/lea), sense."""
    out = []
    for m in _CMP_JCC.finditer(data):
        rex, mod, imm, jc, rel = m.groups()
        span = struct.unpack("<I", imm)[0] + 1
        if not (PAGE_SIZE <= span <= BAND_SIZE):
            continue
        reg = (mod[0] & 7) | ((rex[0] & 1) << 3)
        best = None
        for base, s in _add_base_candidates(data, m.start(), reg):
            if not _grid(base):
                continue
            if best is None or s > best[1]:
                best = (base, s)
        if best is None:
            continue
        cmp_rva = base_rva + m.start()
        if jc == b"\x0f\x86":
            sense, handler = "jbe", cmp_rva + 13 + struct.unpack("<i", rel)[0]
        else:
            sense, handler = "ja", cmp_rva + 13
        out.append({"base": best[0], "span": span, "handler_rva": handler, "block_rva": base_rva + best[1],
                    "sense": sense, "cmp_rva": cmp_rva})
    out.sort(key=lambda b: (b["base"], b["block_rva"]))
    return out


def band_blocks(data, base_rva):
    """every plain/spaced `add|lea r,-base; cmp r,span-1; jbe/ja` block of a buffer."""
    return _scan_plain(data, base_rva)


# ---- mutated band tests: straight-line emulation and key recovery --------------------------------

_MUT_OK = set("mov movsxd add sub xor imul rol ror not and or shl shr sar nop".split())


def _capstone():
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        from capstone import x86 as X
    except ImportError:
        return None, None
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    return md, X


def _back_block(data, hit, md, X, win=72):
    """the straight-line block that ends right at `hit`: longest capstone decode starting at a `mov e, imm`."""
    best = None
    for s in range(max(0, hit - win), hit):
        ins = list(md.disasm(data[s:hit], s))
        if not ins or ins[-1].address + ins[-1].size != hit:
            continue
        if any(i.mnemonic not in _MUT_OK for i in ins):
            continue
        if ins[0].mnemonic != "mov" or len(ins[0].operands) != 2:
            continue
        if ins[0].operands[0].type != X.X86_OP_REG or ins[0].operands[1].type != X.X86_OP_IMM:
            continue
        if best is None or len(ins) > len(best):
            best = ins
    return best


def _rcx_before(ins, j, keys):
    """the low byte a `mov rcx, …` / `mov ecx, …` before ins[j] leaves in cl (None if unknown)."""
    for q in range(j - 1, -1, -1):
        ii = ins[q]
        if ii.mnemonic == "mov" and len(ii.operands) == 2 and ii.operands[0].type == 1 and \
                ii.reg_name(ii.operands[0].reg) in ("rcx", "ecx"):
            s = ii.operands[1]
            if s.type == 2:
                return s.imm & 0xFF
            if s.type == 3 and ii.reg_name(s.mem.base) == "rbp" and not s.mem.index:
                v = keys.get(s.mem.disp & 0xFFFFFFFF)
                return None if v is None else v & 0xFF
            return None
    return None


def _sim(ins, keys, X, stop=None):
    """emulate a straight-line block. `keys` maps a context offset ([rbp+disp]) to its 32-bit value.
    Returns the register state (the compared register is 'page'/'negpage' -> (kind, page_reg, off32))."""
    r = {}
    mask_of = {"eax": 32, "ecx": 32, "edx": 32, "ebx": 32, "esi": 32, "edi": 32}
    for n in range(8, 16):
        mask_of["r%dd" % n] = 32
    for n in ("rax", "rcx", "rdx", "rbx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
              "r14", "r15"):
        mask_of[n] = 64

    def regval(i, op):
        n = i.reg_name(op.reg)
        if n in r:
            return r[n]
        if n == "cl":
            for q in ("rcx", "ecx"):
                if q in r:
                    return r[q] & 0xFF
        return None

    for i in (ins if stop is None else ins[:stop]):
        m, ops = i.mnemonic, i.operands
        if m == "nop":
            continue
        if m == "mov":
            d, s = ops
            if d.type != X.X86_OP_REG:
                return None
            dn = i.reg_name(d.reg)
            bits = mask_of.get(dn)
            if bits is None:
                return None
            if s.type == X.X86_OP_IMM:
                r[dn] = s.imm & ((1 << bits) - 1)
            elif s.type == X.X86_OP_REG:
                sv = regval(i, s)
                if sv is None or isinstance(sv, tuple):
                    return None
                r[dn] = sv & ((1 << bits) - 1)
            elif s.type == X.X86_OP_MEM:
                if i.reg_name(s.mem.base) != "rbp" or s.mem.index:
                    return None
                sv = keys.get(s.mem.disp & 0xFFFFFFFF)
                if sv is None:
                    return None
                r[dn] = sv & ((1 << bits) - 1)
            else:
                return None
        elif m == "movsxd":
            d, s = ops
            dn, sn = i.reg_name(d.reg), i.reg_name(s.reg)
            if sn not in r or isinstance(r[sn], tuple):
                return None
            v = r[sn] & 0xFFFFFFFF
            r[dn] = (v - (1 << 32) if v >= (1 << 31) else v) & ((1 << 64) - 1)
        elif m in ("add", "sub", "xor", "and", "or"):
            d, s = ops
            if d.type != X.X86_OP_REG:
                return None
            dn = i.reg_name(d.reg)
            bits = mask_of.get(dn)
            if bits is None or dn not in r:
                return None
            if s.type == X.X86_OP_IMM:
                sv = s.imm
            elif s.type == X.X86_OP_MEM:
                if i.reg_name(s.mem.base) != "rbp" or s.mem.index:
                    return None
                sv = keys.get(s.mem.disp & 0xFFFFFFFF)
                if sv is None:
                    return None
            elif s.type == X.X86_OP_REG:
                sv = regval(i, s)
                if sv is None:
                    sn = i.reg_name(s.reg)
                    if (m in ("add", "sub")) and s.size == 8 and not isinstance(r[dn], tuple):
                        r[dn] = ("page" if m == "add" else "negpage", sn, r[dn] & 0xFFFFFFFF)
                        continue
                    return None
            else:
                return None
            if isinstance(sv, tuple) or isinstance(r[dn], tuple):
                return None
            mk = (1 << bits) - 1
            cur = r[dn]
            r[dn] = (cur + sv) & mk if m == "add" else (cur - sv) & mk if m == "sub" else \
                (cur ^ sv) & mk if m == "xor" else (cur & sv) & mk if m == "and" else (cur | sv) & mk
        elif m == "imul":
            if len(ops) == 3:
                d, s, im = ops
                dn = i.reg_name(d.reg)
                if s.type == X.X86_OP_REG:
                    sv = regval(i, s)
                elif s.type == X.X86_OP_MEM and i.reg_name(s.mem.base) == "rbp" and not s.mem.index:
                    sv = keys.get(s.mem.disp & 0xFFFFFFFF)
                else:
                    return None
                if sv is None or isinstance(sv, tuple):
                    return None
                r[dn] = (sv * im.imm) & 0xFFFFFFFF
            elif len(ops) == 2:
                d, s = ops
                dn = i.reg_name(d.reg)
                if dn not in r or isinstance(r[dn], tuple):
                    return None
                if s.type == X.X86_OP_IMM:
                    sv = s.imm
                elif s.type == X.X86_OP_REG:
                    sv = regval(i, s)
                elif s.type == X.X86_OP_MEM and i.reg_name(s.mem.base) == "rbp" and not s.mem.index:
                    sv = keys.get(s.mem.disp & 0xFFFFFFFF)
                else:
                    return None
                if sv is None or isinstance(sv, tuple):
                    return None
                r[dn] = (r[dn] * sv) & 0xFFFFFFFF
            else:
                return None
        elif m == "not":
            dn = i.reg_name(ops[0].reg)
            if dn not in r or isinstance(r[dn], tuple):
                return None
            bits = mask_of.get(dn, 32)
            r[dn] = (~r[dn]) & ((1 << bits) - 1)
        elif m in ("rol", "ror"):
            d, s = ops
            dn = i.reg_name(d.reg)
            if dn not in r or isinstance(r[dn], tuple):
                return None
            bits = mask_of.get(dn, 32)
            if s.type == X.X86_OP_IMM:
                cnt = s.imm
            elif s.type == X.X86_OP_REG:
                sv = regval(i, s)
                if sv is None or isinstance(sv, tuple):
                    return None
                cnt = sv
            else:
                return None
            cnt %= bits
            v = r[dn] & ((1 << bits) - 1)
            mk = (1 << bits) - 1
            if cnt:
                v = ((v << cnt) | (v >> (bits - cnt))) & mk if m == "rol" else ((v >> cnt) | (v << (bits - cnt))) & mk
            r[dn] = v
        else:
            return None
    return r


def _cmp_value(state, creg):
    """(base, kind) from the emulated compared register, or (None, None) if the shape is not a band test."""
    v = state.get(creg) if state else None
    if not isinstance(v, tuple):
        return None, None
    kind, _pg, off = v
    off &= 0xFFFFFFFF
    return ((-off) & 0xFFFFFFFF if kind == "page" else (off + 1) & 0xFFFFFFFF), kind


def _cmp_target(kind, base):
    """the 32-bit value the block must compute to match `base`."""
    return (-base) & 0xFFFFFFFF if kind == "page" else (base - 1) & 0xFFFFFFFF


def _roles(ins, X):
    """the context slots a block reads: `cl` = loaded into rcx for a shift count, `op` = direct operands."""
    cl, op = [], []
    for i in ins:
        for oi, o in enumerate(i.operands):
            if o.type == X.X86_OP_MEM and i.reg_name(o.mem.base) == "rbp" and not o.mem.index:
                d = o.mem.disp & 0xFFFFFFFF
                if (i.mnemonic == "mov" and oi == 1 and len(i.operands) == 2
                        and i.reg_name(i.operands[0].reg) == "rcx"):
                    cl.append(d)
                else:
                    op.append(d)
    return cl, op


def _solve_unknown(ins, unknown, target, keys, X):
    """value of the dword read at [rbp+unknown] that makes a block compute `target` (None if not invertible)."""
    k = None
    for idx, i in enumerate(ins):
        for oi, o in enumerate(i.operands):
            if (o.type == X.X86_OP_MEM and i.reg_name(o.mem.base) == "rbp" and not o.mem.index
                    and (o.mem.disp & 0xFFFFFFFF) == unknown):
                if i.mnemonic == "mov" and oi == 1 and len(i.operands) == 2 \
                        and i.reg_name(i.operands[0].reg) == "rcx":
                    continue
                if k is not None:
                    return None
                k = idx
    if k is None:
        return None
    midx = next((j for j, i in enumerate(ins) if i.mnemonic == "movsxd"), None)
    if midx is None or midx <= k:
        return None
    st = _sim(ins, keys, X, stop=k)
    if st is None:
        return None
    i = ins[k]
    if len(i.operands) != 2:
        return None
    dn = i.reg_name(i.operands[0].reg)
    e = st.get(dn)
    if not isinstance(e, int):
        return None
    cur = target
    # invert the arithmetic after the read
    for j in range(midx - 1, k, -1):
        j_ins = ins[j]
        if j_ins.mnemonic in ("nop",):
            continue
        d = j_ins.operands[0]
        if d.type != X.X86_OP_REG or j_ins.reg_name(d.reg) != dn:
            continue
        m = j_ins.mnemonic
        s = j_ins.operands[1] if len(j_ins.operands) > 1 else None
        if m == "imul" and len(j_ins.operands) == 3:
            s, sv = None, j_ins.operands[2].imm
        elif m in ("xor", "add", "sub", "imul", "rol", "ror") and s is not None:
            if s.type == X.X86_OP_IMM:
                sv = s.imm
            elif s.type == X.X86_OP_MEM and j_ins.reg_name(s.mem.base) == "rbp" and not s.mem.index:
                sv = keys.get(s.mem.disp & 0xFFFFFFFF)
                if sv is None:
                    return None
            elif s.type == X.X86_OP_REG:
                sv = _rcx_before(ins, j, keys) if j_ins.reg_name(s.reg) == "cl" else None
                if sv is None:
                    return None
            else:
                return None
        else:
            sv = None
        if m in ("xor", "add", "sub", "imul", "rol", "ror"):
            if m == "xor":
                cur ^= sv
            elif m == "add":
                cur = (cur - sv) & 0xFFFFFFFF
            elif m == "sub":
                cur = (cur + sv) & 0xFFFFFFFF
            elif m == "imul":
                if sv % 2 == 0:
                    return None
                cur = (cur * pow(sv, -1, 1 << 32)) & 0xFFFFFFFF
            else:
                bits = 32
                cnt = sv % bits
                v = cur & 0xFFFFFFFF
                if cnt:
                    v = ((v >> cnt) | (v << (bits - cnt))) & 0xFFFFFFFF if m == "rol" else \
                        ((v << cnt) | (v >> (bits - cnt))) & 0xFFFFFFFF
                cur = v
        elif m == "not":
            cur = (~cur) & 0xFFFFFFFF
        else:
            return None
    # the read itself: dst op= [rbp+unknown]
    m = i.mnemonic
    if m == "add":
        return (cur - e) & 0xFFFFFFFF
    if m == "sub":
        return (e - cur) & 0xFFFFFFFF
    if m == "xor":
        return cur ^ e
    if m == "imul":
        if len(i.operands) == 2:
            if e % 2 == 0:
                return None
            return (cur * pow(e, -1, 1 << 32)) & 0xFFFFFFFF
        if len(i.operands) == 3 and i.operands[2].type == X.X86_OP_IMM:
            im = i.operands[2].imm
            if im % 2 == 0:
                return None
            return (cur * pow(im, -1, 1 << 32)) & 0xFFFFFFFF
    return None


def _resolve_mutated(data, base_rva, plain_cmp_rvas, max_base=None, X=None, md=None):
    """find the mutated band tests, solve the two key slots, return the resolved ones + a summary."""
    if md is None:
        md, X = _capstone()
    if md is None:
        return [], {"sites": 0, "resolved": 0, "keys": {}, "unresolved": [], "note": "capstone missing"}
    max_base = max_base or PAGE_SIZE + (GRID_MAX - 1) * BAND_SIZE
    grid = [PAGE_SIZE + k * BAND_SIZE for k in range(GRID_MAX) if PAGE_SIZE + k * BAND_SIZE <= max_base]
    sites = []
    for m in _CMP_ANY.finditer(data):
        imm = struct.unpack("<I", m.group(3))[0]
        jc = m.group(4)
        if imm == 0x1FFFFF and jc in (b"\x0f\x86", b"\x0f\x87"):
            kind = "page"
        elif imm == 0xFFE00000 and jc == b"\x0f\x82":
            kind = "negpage"
        else:
            continue
        if base_rva + m.start() in plain_cmp_rvas:
            continue
        ins = _back_block(data, m.start(), md, X)
        if not ins:
            continue
        next_rva = base_rva + m.start() + 13 + struct.unpack("<i", m.group(5))[0]
        if kind == "page":
            sense, handler = ("jbe", next_rva) if jc == b"\x0f\x86" else ("ja", base_rva + m.start() + 13)
        else:
            sense, handler = "jb", base_rva + m.start() + 13      # the handler follows the jb
        ci = next(md.disasm(data[m.start():m.start() + 7], m.start()))
        cl, op = _roles(ins, X)
        sites.append({"ins": ins, "kind": kind, "sense": sense, "handler_rva": handler, "cmp_rva": base_rva + m.start(),
                      "block_rva": base_rva + ins[0].address, "creg": ci.reg_name(ci.operands[0].reg),
                      "cl": sorted(set(cl)), "op": sorted(set(op))})
    keys = {}
    # 1) one key slot S (single op slot) against a shift count k (0..31) of its cl slot: solve every block for
    #    every grid base, keep the value that >= 2 blocks agree on
    groups = {}
    for b in sites:
        if len(b["op"]) == 1 and len(b["cl"]) <= 1:
            groups.setdefault((b["op"][0], b["cl"][0] if b["cl"] else None), []).append(b)
    best = None
    for (S, cslot), bl in groups.items():
        if len(bl) < 2:
            continue
        for k in range(32):
            cnt = Counter()
            for b in bl:
                kk = {cslot: k} if cslot is not None else {}
                for B in grid:
                    U = _solve_unknown(b["ins"], S, _cmp_target(b["kind"], B), kk, X)
                    if U is not None:
                        cnt[U] += 1
            if not cnt:
                continue
            U, n = cnt.most_common(1)[0]
            if n >= 2 and (best is None or n > best[0]):
                best = (n, k, S, U, cslot)
    if best is None:
        return [], {"sites": len(sites), "resolved": 0, "keys": {}, "unresolved": [hex(b["cmp_rva"]) for b in sites],
                    "note": "no key pair found (this build's mutation may use other slots or forms)"}
    _hit, k, S, U, A = best
    keys[S] = U
    # 2) the shift key A (full 32 bits): blocks whose only unknown left is A (its cl role is k)
    if A is not None:
        cand = Counter()
        for b in sites:
            if A not in b["op"] or any(o not in (A, S) for o in b["op"]):
                continue
            for B in grid:
                kk = dict(keys)
                kk[A] = k
                Ua = _solve_unknown(b["ins"], A, _cmp_target(b["kind"], B), kk, X)
                if Ua is None or (Ua & 0x1F) != k:
                    continue
                cand[Ua] += 1
        if cand:
            A_val, _n = cand.most_common(1)[0]
            keys[A] = A_val
        if A not in keys:
            keys[A] = k        # only its low 5 bits matter for the cl shift
    out = []
    for b in sites:
        st = _sim(b["ins"], keys, X)
        base, _kind = _cmp_value(st, b["creg"])
        if base is not None and base in grid:
            out.append({"base": base, "span": BAND_SIZE, "handler_rva": b["handler_rva"], "block_rva": b["block_rva"],
                        "sense": b["sense"], "cmp_rva": b["cmp_rva"], "mutated": True})
    done = set(x["cmp_rva"] for x in out)
    summary = {"sites": len(sites), "resolved": len(out), "keys": {"%#x" % d: "%#x" % v for d, v in sorted(keys.items())},
               "unresolved": [hex(b["cmp_rva"]) for b in sites if b["cmp_rva"] not in done]}
    return out, summary


# ---- the table ------------------------------------------------------------------------------------

def band_table(src, resolve=True):
    """the dispatch chain of the DLL: base, span, handlers (plain + spaced + mutated tests)."""
    pe = pelib.load(src) if isinstance(src, str) else src
    sec = _sections(pe).get(BYFRON)
    if sec is None:
        return {"ok": False, "error": f"no {BYFRON} section"}
    data = _secbytes(pe, sec)
    plain = _scan_plain(data, sec.rva)
    mut, msum = ([], None)
    if resolve:
        mut, msum = _resolve_mutated(data, sec.rva, set(b["cmp_rva"] for b in plain),
                                      max((b["base"] for b in plain), default=None))
    blocks = plain + mut
    if not blocks:
        return {"ok": False, "error": "no band test found in the .byfron section", "section": hex(sec.vsize)}
    by = {}
    for b in blocks:
        by.setdefault(b["base"], []).append(b)
    bands = []
    for base in sorted(by):
        v = sorted(by[base], key=lambda x: x["block_rva"])
        bands.append({"base": base, "span": v[0]["span"], "handlers": [x["handler_rva"] for x in v],
                      "sites": [x["block_rva"] for x in v], "senses": [x["sense"] for x in v]})
    out = {"ok": True, "section": {"rva": hex(sec.rva), "vsize": hex(sec.vsize)},
           "blocks": len(blocks), "plain_blocks": len(plain), "bases": len(bands), "band_size": hex(BAND_SIZE),
           "min_base": hex(bands[0]["base"]), "max_base": hex(bands[-1]["base"]),
           "last_span": hex(bands[-1]["span"]), "bands": bands}
    if msum is not None:
        out["mutated"] = msum
    return out


# ---- the handlers: what the band tests jump to ---------------------------------------------------

_ALL_SLOTS = 3          # X86_OP_MEM


def _vec(i):
    """does the instruction touch a vector register (xmm/ymm/zmm)?"""
    return any(o.type == 1 and i.reg_name(o.reg).startswith(("xmm", "ymm", "zmm")) for o in i.operands)


def handlers(src, table=None, limit=600):
    """profile the band handlers statically: linear extent up to the first jmp/ret, instruction mix, context
    slots ([rbp+disp]), stores, exits. dd59: every handler is a straight-line SSE2 block (rotations, xors,
    adds, 32x32->64 products) over the state at [rbp+0xa0]/[rbp+0xb0] that ends in a jmp to a shared epilogue
    (0x16fdd4: stores the state, bookkeeps the stream length, calls the XOR loop) - a keystream step of the
    page cipher, not a bytecode interpreter."""
    pe = pelib.load(src) if isinstance(src, str) else src
    sec = _sections(pe).get(BYFRON)
    if sec is None:
        return {"ok": False, "error": f"no {BYFRON} section"}
    m = table if table is not None else band_table(pe)
    if not m.get("ok"):
        return {"ok": False, "error": m.get("error", "no band table")}
    md, X = _capstone()
    if md is None:
        return {"ok": False, "error": "capstone missing"}
    data = _secbytes(pe, sec)
    band_of = {}
    for b in m["bands"]:
        for h in b["handlers"]:
            band_of.setdefault(h, b["base"])
    prof = []
    for h in sorted(band_of):
        off = h - sec.rva
        if off < 0 or off >= len(data):
            prof.append({"rva": h, "band": band_of[h], "error": "outside " + BYFRON})
            continue
        ins = []
        for i in md.disasm(data[off:off + 0x2000], h):
            ins.append(i)
            if i.mnemonic in ("jmp", "ret", "iret", "int3") or len(ins) >= limit:
                break
        if not ins:
            prof.append({"rva": h, "band": band_of[h], "error": "undecodable"})
            continue
        vec = sum(1 for i in ins if _vec(i))
        calls = [i.operands[0].imm for i in ins
                 if i.mnemonic == "call" and i.operands and i.operands[0].type == 2]
        br = [i for i in ins if i.mnemonic.startswith(("j", "call", "loop"))]
        slots, writes = set(), set()
        for i in ins:
            for oi, o in enumerate(i.operands):
                if o.type == _ALL_SLOTS and i.reg_name(o.mem.base) == "rbp" and not o.mem.index:
                    d = o.mem.disp & 0xFFFFFFFF
                    slots.add(d)
                    if oi == 0:
                        writes.add(d)
        last = ins[-1]
        tgt = last.operands[0].imm if last.mnemonic == "jmp" and last.operands \
            and last.operands[0].type == 2 else None
        prof.append({"rva": h, "band": band_of[h], "insns": len(ins), "simd": vec,
                     "straight": not any(i.mnemonic not in ("jmp", "ret") for i in br) and not calls,
                     "slots": sorted(slots), "writes": sorted(writes), "calls": calls,
                     "end": {"op": last.mnemonic, "target": tgt}})
    ok = [p for p in prof if "error" not in p]
    ends = Counter((p["end"]["op"] + (" %#x" % p["end"]["target"] if p["end"]["target"] is not None else ""))
                   for p in ok)
    return {"ok": True, "handlers": len(prof), "bands": m["bases"], "insns": sum(p["insns"] for p in ok),
            "simd": sum(p["simd"] for p in ok), "straight": sum(1 for p in ok if p["straight"]),
            "calls": sum(1 for p in ok if p["calls"]), "ends": dict(ends.most_common(8)), "profiles": prof}


# ---- the layout: EXE pages -----------------------------------------------------------------------

def pages(exe, dll=None):
    """the .text pages of a Hyperion EXE: count, entropy, band (from the DLL's dispatch chain)."""
    pe = pelib.load(exe) if isinstance(exe, str) else exe
    secs = _sections(pe)
    text = secs.get(".text")
    if text is None:
        return {"ok": False, "error": "no .text section"}
    raw = _secbytes(pe, text)
    n = (text.vsize + PAGE_SIZE - 1) // PAGE_SIZE
    ent = []
    for k in range(n):
        chunk = raw[k * PAGE_SIZE:(k + 1) * PAGE_SIZE]
        ent.append(entropy(chunk) if chunk else 0.0)
    high = sum(1 for e in ent if e >= 7.5)
    bands = None
    if dll is not None:
        m = band_table(dll)
        if m.get("ok"):
            bands = m["bands"]
    counted = {}          # band base -> pages
    sample = []
    for k in range(n):
        rva = text.rva + k * PAGE_SIZE
        b = None
        if bands:
            for x in bands:
                if x["base"] <= rva < x["base"] + x["span"]:
                    b = x
                    break
        if b is not None:
            counted[b["base"]] = counted.get(b["base"], 0) + 1
        if k in (0, 1, n // 2, n - 1):
            sample.append({"page": k, "rva": hex(rva), "entropy": round(ent[k], 2),
                           "band": (hex(b["base"]) if b else None),
                           "handler": (hex(b["handlers"][0]) if b else None)})
    out = {"ok": True, "text": {"rva": hex(text.rva), "vsize": hex(text.vsize), "pages": n,
                                "pages_per_band": BAND_SIZE // PAGE_SIZE,
                                "entropy_high_pages": high, "entropy_mean": round(sum(ent) / max(n, 1), 2)},
           "sample": sample}
    if bands:
        out["bands"] = {"count": len(bands), "pages_matched": sum(counted.values()),
                        "pages_outside": n - sum(counted.values()),
                        "unmatched_first": hex(text.rva) if text.rva not in counted else None,
                        "per_band": {"%#x" % k: v for k, v in sorted(counted.items())}}
    return out


# ---- the `devirt` branch and the CLI -------------------------------------------------------------

def _sibling_dll(image):
    folder = os.path.dirname(os.path.abspath(image))
    for name in os.listdir(folder) if os.path.isdir(folder) else []:
        if name.lower() == DLL_NAME.lower():
            return os.path.join(folder, name)
    return None


def _print_table(m):
    if not m.get("ok"):
        print(f"hyperion: {m.get('error')}")
        return
    mut = m.get("mutated") or {}
    extra = ""
    if mut.get("sites"):
        extra = f" ({mut.get('resolved', 0)}/{mut['sites']} mutated test(s) resolved"
        extra += ", keys " + ", ".join(f"{k}={v}" for k, v in mut.get("keys", {}).items()) + ")" if mut.get("keys") else ")"
    print(f"hyperion: {BYFRON} rva {m['section']['rva']}, {m['section']['vsize']} bytes - "
          f"{m['blocks']} test(s){extra}, {m['bases']} band(s), {m['band_size']} bytes per band")
    for b in m["bands"][:12]:
        hs = ", ".join(f"{h:#x}" for h in b["handlers"])
        print(f"  band {b['base']:#010x}  span {b['span']:#x}  handler {hs}")
    if len(m["bands"]) > 12:
        print(f"  ... {len(m['bands']) - 12} more (bases {m['min_base']} .. {m['max_base']})")


def _lift_status(dll_pe, m):
    """the honest state of the lifting: the handlers are profiled, their semantics are not written down."""
    st = {"implemented": False,
          "reason": "the handlers are entry blocks of a flattened SSE2 keystream chain over the dispatch context "
                    "(state at [rbp+0xa0]/[rbp+0xb0], opaque branches, chain to a shared epilogue), not a bytecode "
                    "dispatch: their semantics are not lifted; `hyperion handlers` profiles each one for the lifter"}
    if dll_pe is not None and m and m.get("ok"):
        h = handlers(dll_pe, m)
        if h.get("ok"):
            st.update({"handlers": h["handlers"], "insns": h["insns"], "simd": h["simd"],
                       "straight": h["straight"], "ends": h["ends"]})
    return st


def _print_lift(st):
    if not st:
        return
    if "handlers" in st:
        print(f"hyperion: lifting not implemented - {st['handlers']} handler(s) profiled ({st['insns']} insns, "
              f"{st['simd']} vector, {st['straight']} straight-line; ends: "
              + ", ".join(f"{k} x{v}" for k, v in st["ends"].items()) + ")")
    else:
        print("hyperion: lifting not implemented")


def devirt_report(image, pe=None, out_dir=None, json_path=None, dll=None):
    """what `vmpfuse.py devirt` does on a Hyperion image: identify, read the DLL's dispatch chain, write the map."""
    pe = pe or pelib.load(image)
    info = detect(pe)
    if not info:
        print("hyperion: not a Hyperion image")
        return 3
    if info["kind"] == "dll":
        m = band_table(pe)
        lift = _lift_status(pe, m)
        if json_path:
            with open(json_path, "w") as f:
                json.dump({"image": os.path.abspath(image),
                           "hyperion": {"detection": info, "map": m, "lift": lift, "complete": False}}, f, indent=1)
        _print_table(m)
        _print_lift(lift)
        return 0 if m.get("ok") else 3
    print("devirt: Hyperion (Byfron) image - vmpeel's VMProtect path (scan/VMENTER) does not apply")
    text = info.get("text") or {}
    if text:
        print(f"  EXE: .text rva {text['rva']}, {text['pages']} page(s), entropy {text['entropy']} "
              f"(raw {text['rawsize']})")
    dllp = dll or _sibling_dll(image)
    dll_pe = pelib.load(dllp) if dllp and os.path.isfile(dllp) else None
    m = band_table(dll_pe) if dll_pe is not None else None
    lift = _lift_status(dll_pe, m) if dll_pe is not None else None
    out = {"image": os.path.abspath(image), "hyperion": {"detection": info, "map": m, "lift": lift, "complete": False}}
    if m and m.get("ok"):
        _print_table(m)
    elif dllp is None:
        print(f"  no {DLL_NAME} next to the image: give it with --dll")
    else:
        print(f"  {os.path.basename(dllp)}: {m.get('error') if m else 'unreadable'}")
    js = json_path or os.path.join(out_dir or os.path.dirname(os.path.abspath(image)), "hyperion.json")
    os.makedirs(os.path.dirname(js) or ".", exist_ok=True)
    with open(js, "w") as f:
        json.dump(out, f, indent=1)
    print(f"hyperion: map written to {js}")
    _print_lift(lift)
    return 0 if (m and m.get("ok")) else 3


def cmd_hyperion(a):
    if a.hyperion_cmd == "identify":
        try:
            info = detect(a.file)
        except ValueError as e:
            print(f"hyperion: {e}")
            return 2
        if a.json:
            print(json.dumps(info, indent=1))
        elif info is None:
            print(f"{a.file}: not a Hyperion image")
        else:
            print(f"hyperion: {a.file} - {info['kind']} ({info['arch']}, base {info['image_base']})")
            for ev in info["evidence"]:
                print(f"  {ev}")
            if "text" in info:
                print(f"  .text: {info['text']['pages']} page(s), entropy {info['text']['entropy']}")
        return 0 if info else 1
    if a.hyperion_cmd == "map":
        m = band_table(a.file)
        if a.json:
            print(json.dumps(m, indent=1))
        else:
            _print_table(m)
        return 0 if m.get("ok") else 1
    if a.hyperion_cmd == "handlers":
        r = handlers(a.file)
        if a.json:
            print(json.dumps(r, indent=1))
        elif not r.get("ok"):
            print(f"hyperion: {r.get('error')}")
        else:
            print(f"hyperion: {r['handlers']} handler(s) over {r['bands']} band(s): {r['insns']} insns, "
                  f"{r['simd']} vector, {r['straight']} straight-line, {r['calls']} with a call")
            print("  ends: " + ", ".join(f"{k} x{v}" for k, v in r["ends"].items()))
            for p in r["profiles"][:8]:
                if "error" in p:
                    print(f"  {p['rva']:#x}  band {p['band']:#x}  {p['error']}")
                    continue
                e = p["end"]
                print(f"  {p['rva']:#x}  band {p['band']:#x}  {p['insns']:3d} insns  {p['simd']:3d} vector  "
                      f"slots {', '.join(hex(s) for s in p['slots'])}  -> {e['op']} "
                      + (f"{e['target']:#x}" if e["target"] is not None else ""))
        return 0 if r.get("ok") else 1
    if a.hyperion_cmd == "pages":
        r = pages(a.file, a.dll)
        if a.json:
            print(json.dumps(r, indent=1))
        elif not r.get("ok"):
            print(f"hyperion: {r.get('error')}")
        else:
            t = r["text"]
            print(f"hyperion: .text rva {t['rva']}, {t['pages']} page(s), {t['entropy_high_pages']} high-entropy "
                  f"(mean {t['entropy_mean']}), {t['pages_per_band']} page(s) per band")
            if "bands" in r:
                b = r["bands"]
                print(f"  bands: {b['count']}, {b['pages_matched']} page(s) in a band, {b['pages_outside']} outside"
                      f" (first rva {t['rva']}: {'unmatched' if b['unmatched_first'] else 'matched'})")
            for s in r["sample"]:
                print(f"  page {s['page']:5d} rva {s['rva']} ent {s['entropy']} band {s['band']} handler {s['handler']}")
        return 0 if r.get("ok") else 1
    return 2


def add_parsers(sub):
    p = sub.add_parser("hyperion", help="Hyperion (Byfron): identification, band dispatch map, pages")
    ps = p.add_subparsers(dest="hyperion_cmd", required=True)
    i = ps.add_parser("identify", help="is the image a Hyperion EXE or the Hyperion DLL?")
    i.add_argument("file")
    i.add_argument("--json", action="store_true")
    m = ps.add_parser("map", help="the DLL's dispatch chain: bands, spans, handler RVAs")
    m.add_argument("file")
    m.add_argument("--json", action="store_true")
    g = ps.add_parser("pages", help="the EXE's .text pages: entropy, band, handler")
    g.add_argument("file")
    g.add_argument("--dll", help=f"{DLL_NAME} (for the bands)")
    g.add_argument("--json", action="store_true")
    h = ps.add_parser("handlers", help="profile the band handlers: extent to the first jmp, instruction mix, slots")
    h.add_argument("file")
    h.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_hyperion)
