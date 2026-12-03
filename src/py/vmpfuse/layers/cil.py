"""A CIL interpreter for the string decryptors of .NET obfuscators, in Python: it runs a static method of the
assembly on constant arguments (and the static constructors it depends on), on a whitelist of base class library
methods (String, StringBuilder, Encoding, Convert, Array, Buffer, BitConverter, RuntimeHelpers.InitializeArray);
anything else stops it (Unsupported) and the call site stays as it was.

    decrypt_strings(path, out) -> the assembly with each decryption site replaced by `ldstr "text"` + nops
"""

import base64
import struct

from . import dotnet


class Unsupported(Exception):
    pass


def i32(v):
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v & 0x80000000 else v


class I8(int):
    """an int64 on the evaluation stack"""


def i64(v):
    v &= (1 << 64) - 1
    return I8(v - (1 << 64) if v & (1 << 63) else v)


class Arr:
    __slots__ = ("elem", "data")

    def __init__(self, elem, data):
        self.elem, self.data = elem, data


class Ref:
    """a managed pointer (ldelema, ldloca, ldarga): a container and a key"""
    __slots__ = ("box", "key", "elem")

    def __init__(self, box, key, elem=None):
        self.box, self.key, self.elem = box, key, elem

    def get(self):
        return self.box[self.key] if not isinstance(self.box, dict) else self.box.get(self.key, 0)

    def set(self, v):
        self.box[self.key] = VM.store_conv(self.elem, v) if self.elem else v


class Raw:
    """a value type read from native memory (ldobj): its bytes"""
    __slots__ = ("data",)

    def __init__(self, data):
        self.data = bytes(data)


class Obj:
    """an object: cls is a TypeDef row (0-based) for the assembly's classes and value types (vt), or a name for
    the BCL objects this interpreter models ("sb", "ms", "encoding", "delegate", ...)"""
    __slots__ = ("cls", "fields", "vt")

    def __init__(self, cls, fields=None, vt=False):
        self.cls, self.fields, self.vt = cls, fields if fields is not None else {}, vt


ELEM_SIZE = {"i1": 1, "u1": 1, "bool": 1, "char": 2, "i2": 2, "u2": 2, "i4": 4, "u4": 4, "i8": 8, "u8": 8,
             "r4": 4, "r8": 8}
ELEM_FMT = {"i1": "b", "u1": "B", "bool": "B", "char": "H", "i2": "h", "u2": "H", "i4": "i", "u4": "I", "i8": "q",
            "u8": "Q", "r4": "f", "r8": "d"}
ETYPE = {0x01: "void", 0x02: "bool", 0x03: "char", 0x04: "i1", 0x05: "u1", 0x06: "i2", 0x07: "u2", 0x08: "i4",
         0x09: "u4", 0x0A: "i8", 0x0B: "u8", 0x0C: "r4", 0x0D: "r8", 0x0E: "string", 0x18: "i", 0x19: "u",
         0x1C: "object"}


def parse_type(sig, pos):
    """(type name, next position) of a type in a signature (enough of it to dispatch on)"""
    t = sig[pos]
    pos += 1
    if t in ETYPE:
        return ETYPE[t], pos
    if t == 0x1D:
        inner, pos = parse_type(sig, pos)
        return inner + "[]", pos
    if t in (0x11, 0x12):
        _, pos = dotnet.decode_compressed(sig, pos)
        return "class", pos
    if t in (0x0F, 0x10):  # pointer, byref
        inner, pos = parse_type(sig, pos)
        return inner + "&", pos
    if t == 0x15:  # generic instance
        _, pos = parse_type(sig, pos)
        n, pos = dotnet.decode_compressed(sig, pos)
        for _ in range(n):
            _, pos = parse_type(sig, pos)
        return "generic", pos
    if t in (0x13, 0x1E):  # generic parameters: !n of the type, !!n of the method
        n, pos = dotnet.decode_compressed(sig, pos)
        return ("!!" if t == 0x1E else "!") + str(n), pos
    if t == 0x1F or t == 0x20:  # modifiers
        _, pos = dotnet.decode_compressed(sig, pos)
        return parse_type(sig, pos)
    raise Unsupported(f"signature element {t:#x}")


def method_sig(sig):
    """(has this, [param types], return type)"""
    conv = sig[0]
    pos = 1
    if conv & 0x10:
        _, pos = dotnet.decode_compressed(sig, pos)
    n, pos = dotnet.decode_compressed(sig, pos)
    ret, pos = parse_type(sig, pos)
    params = []
    for _ in range(n):
        p, pos = parse_type(sig, pos)
        params.append(p)
    return bool(conv & 0x20), params, ret


# operand kinds: 0 none, 1 int8, 2 int16 (var), 4 int32 / token, 8 int64 / double, 'r4' float, 's' switch
OPS1 = {0x0E: 1, 0x0F: 1, 0x10: 1, 0x11: 1, 0x12: 1, 0x13: 1, 0x1F: 1, 0x20: 4, 0x21: 8, 0x22: 4, 0x23: 8, 0x27: 4,
        0x28: 4, 0x29: 4, 0x45: "s", 0x6F: 4, 0x70: 4, 0x71: 4, 0x72: 4, 0x73: 4, 0x74: 4, 0x75: 4, 0x79: 4, 0x7B: 4,
        0x7C: 4, 0x7D: 4, 0x7E: 4, 0x7F: 4, 0x80: 4, 0x81: 4, 0x8C: 4, 0x8D: 4, 0x8F: 4, 0xA3: 4, 0xA4: 4, 0xA5: 4,
        0xC2: 4, 0xC6: 4, 0xD0: 4, 0xDD: 4, 0xDE: 1}
for _o in range(0x2B, 0x38):
    OPS1[_o] = 1
for _o in range(0x38, 0x45):
    OPS1[_o] = 4
OPS2 = {0x06: 4, 0x07: 4, 0x09: 2, 0x0A: 2, 0x0B: 2, 0x0C: 2, 0x0D: 2, 0x0E: 2, 0x12: 1, 0x15: 4, 0x16: 4, 0x19: 1,
        0x1C: 4}


def decode(code):
    """[(offset, opcode, operand, length)] (two-byte opcodes as 0xFExx) and the branch targets"""
    out, targets, pc = [], set(), 0
    while pc < len(code):
        op = code[pc]
        start = pc
        if op == 0xFE:
            op = 0xFE00 | code[pc + 1]
            kind = OPS2.get(code[pc + 1], 0)
            pc += 2
        else:
            kind = OPS1.get(op, 0)
            pc += 1
        if kind == "s":
            n = struct.unpack_from("<I", code, pc)[0]
            offs = struct.unpack_from(f"<{n}i", code, pc + 4)
            pc += 4 + 4 * n
            operand = [pc + o for o in offs]
            targets.update(operand)
        elif kind == 1:
            operand = struct.unpack_from("<b", code, pc)[0] if op not in (0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0xFE12, 0xFE19) \
                else code[pc]
            pc += 1
        elif kind == 2:
            operand = struct.unpack_from("<H", code, pc)[0]
            pc += 2
        elif kind == 4:
            operand = struct.unpack_from("<f" if op == 0x22 else "<i", code, pc)[0]
            pc += 4
        elif kind == 8:
            operand = struct.unpack_from("<d" if op == 0x23 else "<q", code, pc)[0]
            pc += 8
        else:
            operand = None
        if 0x2B <= op <= 0x37 or op == 0xDE:
            targets.add(pc + operand)
        elif 0x38 <= op <= 0x44 or op == 0xDD:
            targets.add(pc + operand)
        out.append((start, op, operand, pc - start))
    return out, targets


class VM:
    """runs methods of the assembly: static and instance methods, objects and value types of its own classes (as
    obfuscators' runtimes are written: a decompressor's classes and structs), generic methods through MethodSpec,
    and the whitelisted BCL methods"""

    def __init__(self, asm, max_steps=3_000_000):
        self.asm = asm
        self.md = asm.md
        self.max_steps = max_steps
        self.steps = 0
        self.statics = {}
        self.cctor_done = set()
        self.depth = 0
        self.generic = [[]]   # the instantiations of the generic methods being run (!!0 ...)
        self.static_writes = set()  # the static fields a site's evaluation assigned
        md = self.md
        types = md.rows.get(0x02, [])
        self.field_owner, self.method_owner = {}, {}
        for t in range(len(types)):
            a, b = dotnet._field_range(md, t)
            for f in range(a, b):
                self.field_owner[f + 1] = t
            a, b = dotnet._method_range(md, t)
            for m in range(a, b):
                self.method_owner[m + 1] = t
        self.field_rva = {row[1]: row[0] for row in md.rows.get(0x1D, [])}
        # value types: TypeDefs extending System.ValueType (or System.Enum)
        self.value_type = set()
        for t, row in enumerate(types):
            tab, idx = md.coded("TypeDefOrRef", row[3])
            if tab == 0x01 and 0 < idx <= len(md.rows.get(0x01, [])):
                r = md.rows[0x01][idx - 1]
                if md.string(r[2]) == "System" and md.string(r[1]) in ("ValueType", "Enum"):
                    self.value_type.add(t)
        self._field_types = {}

    # ---- metadata ----
    def type_name_of(self, tab, idx):
        md = self.md
        if tab == 0x01:
            r = md.rows[0x01][idx - 1]
            return f"{md.string(r[2])}.{md.string(r[1])}" if md.string(r[2]) else md.string(r[1])
        if tab == 0x02:
            return self.asm.type_name(md.rows[0x02][idx - 1])
        if tab == 0x1B:
            # a generic instance (Nullable<uint>): its generic type's name
            sig = md.blob(md.rows[0x1B][idx - 1][0])
            if len(sig) > 2 and sig[0] == 0x15 and sig[1] in (0x11, 0x12):
                coded, _ = dotnet.decode_compressed(sig, 2)
                t = (0x02, 0x01, 0x1B)[coded & 3]
                if t != 0x1B:
                    return self.type_name_of(t, coded >> 2)
        return "?"

    def member(self, token):
        """("def", row, instantiation) or ("ref", type name, name, sig)"""
        tab, idx = token >> 24, token & 0xFFFFFF
        md = self.md
        if tab == 0x06:
            return ("def", idx, None)
        if tab == 0x0A:
            row = md.rows[0x0A][idx - 1]
            ptab, pidx = md.coded("MemberRefParent", row[0])
            return ("ref", self.type_name_of(ptab, pidx), md.string(row[1]), md.blob(row[2]))
        if tab == 0x2B:
            mtab, midx = md.coded("MethodDefOrRef", md.rows[0x2B][idx - 1][0])
            inst = self.instantiation(md.blob(md.rows[0x2B][idx - 1][1]))
            if mtab == 0x06:
                return ("def", midx, inst)
            # a generic method of the base class library (Marshal.GetFunctionPointerForDelegate<T>)
            row = md.rows[0x0A][midx - 1]
            ptab, pidx = md.coded("MemberRefParent", row[0])
            return ("ref", self.type_name_of(ptab, pidx), md.string(row[1]), md.blob(row[2]))
        raise Unsupported(f"method token {token:#x}")

    def instantiation(self, blob):
        if not blob or blob[0] != 0x0A:
            raise Unsupported("method instantiation")
        n, pos = dotnet.decode_compressed(blob, 1)
        out = []
        for _ in range(n):
            t, pos = parse_type(blob, pos)
            out.append(self.resolve_generic(t))
        return out

    def resolve_generic(self, t):
        if t.startswith("!!"):
            ctx = self.generic[-1]
            i = int(t[2:])
            return ctx[i] if i < len(ctx) else "object"
        return t

    def type_kind(self, token):
        """the element kind of a type token: a primitive's name, 'vt:<typedef>' for the assembly's value types,
        'object' otherwise"""
        tab, idx = token >> 24, token & 0xFFFFFF
        if tab == 0x02 and idx - 1 in self.value_type:
            return f"vt:{idx - 1}"
        if tab == 0x1B:
            t, _ = parse_type(self.md.blob(self.md.rows[0x1B][idx - 1][0]), 0)
            return self.resolve_generic(t)
        name = self.type_name_of(tab, idx) if tab in (0x01, 0x02) else "?"
        return {"System.Byte": "u1", "System.SByte": "i1", "System.Char": "char", "System.Int16": "i2",
                "System.UInt16": "u2", "System.Int32": "i4", "System.UInt32": "u4", "System.Int64": "i8",
                "System.UInt64": "u8", "System.Boolean": "bool", "System.String": "string", "System.Single": "r4",
                "System.Double": "r8", "System.IntPtr": "i", "System.UIntPtr": "u"}.get(name, "object")

    elem_type = type_kind

    def default(self, kind):
        if kind.startswith("vt:"):
            return Obj(int(kind[3:]), {}, True)
        if kind in ("i8", "u8"):
            return I8(0)
        if kind in ("r4", "r8"):
            return 0.0
        if kind in ("i1", "u1", "i2", "u2", "i4", "u4", "char", "bool", "i", "u"):
            return 0
        return None

    def field_kind(self, fidx):
        k = self._field_types.get(fidx)
        if k is None:
            sig = self.md.blob(self.md.rows[0x04][fidx - 1][2])
            pos = 1
            t = sig[pos]
            if t == 0x11:  # valuetype TypeDefOrRef
                coded, _ = dotnet.decode_compressed(sig, pos + 1)
                k = f"vt:{(coded >> 2) - 1}" if coded & 3 == 0 and (coded >> 2) - 1 in self.value_type else "object"
            else:
                try:
                    k, _ = parse_type(sig, pos)
                except Unsupported:
                    k = "object"
            self._field_types[fidx] = k
        return k

    # ---- native memory (pointers: what an anti-tamper initializer reads and writes) ----
    # a 32-bit process: the image as the loader maps it, and the blocks the code allocates (AllocHGlobal,
    # stackalloc) or the host provides (a native library's structures, its functions' addresses)
    mem = None
    mem_base = 0
    mem_dirty = None
    regions = None      # [(base, bytearray)] other than the image
    heap_next = 0x20000000

    def map_image(self):
        """the assembly as the loader maps it (headers, then each section at its RVA); its base address"""
        if self.mem is None:
            pe = self.asm.pe
            size = (pe.size_of_image + 0xFFF) & ~0xFFF
            mem = bytearray(size)
            head = min(len(pe.data), pe.sections[0].raw if pe.sections else 0x1000, size)
            mem[:head] = pe.data[:head]
            for s in pe.sections:
                raw = pe.data[s.raw:s.raw + min(s.rawsize, max(s.vsize, s.rawsize))]
                mem[s.rva:s.rva + len(raw)] = raw
            self.mem, self.mem_base, self.mem_dirty = mem, pe.image_base, set()
        return self.mem_base

    def alloc(self, size, fill=0):
        """a new block (a heap allocation, a stackalloc, a structure of the host): its address"""
        if not 0 <= size <= 1 << 26:
            raise Unsupported("allocation size")
        if self.regions is None:
            self.regions = []
        base = self.heap_next
        self.heap_next = (base + size + 0x1F) & ~0xF   # a gap between blocks: an overrun faults
        self.regions.append((base, bytearray([fill]) * max(size, 1)))
        return base

    def _region(self, addr, size):
        """(buffer, offset, in the image) of the size bytes at addr"""
        a = addr & 0xFFFFFFFF
        if self.mem is not None:
            off = a - self.mem_base
            if 0 <= off <= len(self.mem) - size:
                return self.mem, off, True
        for base, buf in reversed(self.regions or ()):
            if base <= a and a + size <= base + len(buf):
                return buf, a - base, False
        raise Unsupported("a native pointer" if self.mem is None and not self.regions
                          else "a native pointer outside the mapped memory")

    def mem_bytes(self, addr, size):
        buf, off, _ = self._region(addr, size)
        return bytes(buf[off:off + size])

    def mem_put(self, addr, data):
        buf, off, image = self._region(addr, len(data))
        buf[off:off + len(data)] = data
        if image:
            self.mem_dirty.update(range(off, off + len(data)))

    def mem_read(self, addr, size, signed):
        if not isinstance(addr, int):
            raise Unsupported("a native pointer")
        buf, off, _ = self._region(addr, size)
        v = int.from_bytes(buf[off:off + size], "little", signed=signed)
        return i64(v) if size == 8 else i32(v) if size == 4 else v

    def mem_write(self, addr, size, v):
        if not isinstance(v, int) or not isinstance(addr, int):
            raise Unsupported("a native pointer")
        self.mem_put(addr, (v & ((1 << (8 * size)) - 1)).to_bytes(size, "little"))

    def c_string(self, addr):
        buf, off, _ = self._region(addr, 1)
        end = buf.index(0, off)
        return buf[off:end].decode("latin-1")

    # ---- native code: the host's functions, managed delegates handed out as function pointers ----
    natives = None   # address -> python function (vm, args)
    thunks = None    # address -> delegate

    def native(self, fn):
        """the address of a host function"""
        if self.natives is None:
            self.natives, self.thunks = {}, {}
        addr = self.alloc(16, 0xCC)
        self.natives[addr] = fn
        return addr

    def thunk(self, d):
        """Marshal.GetFunctionPointerForDelegate: an address that runs the delegate"""
        if self.natives is None:
            self.natives, self.thunks = {}, {}
        for addr, x in self.thunks.items():
            if x is d:
                return addr
        addr = self.alloc(16, 0xCC)
        self.thunks[addr] = d
        return addr

    def call_ptr(self, addr, args):
        """a call through a function pointer: a host function, a managed delegate's thunk, or a stub that jumps
        to one (`mov eax, imm32; jmp eax`, its x64 form `mov rax, imm64; jmp rax`, as hooks' trampolines are)"""
        for _ in range(8):
            addr &= 0xFFFFFFFF
            if self.natives and addr in self.natives:
                return self.natives[addr](self, args)
            if self.thunks and addr in self.thunks:
                return self.invoke(self.thunks[addr], args)
            code = self.mem_bytes(addr, 7)
            if code[0] == 0xB8 and code[5:7] == b"\xFF\xE0":
                addr = struct.unpack_from("<I", code, 1)[0]
                continue
            code = self.mem_bytes(addr, 12)
            if code[:2] == b"\x48\xB8" and code[10:12] == b"\xFF\xE0":
                addr = struct.unpack_from("<Q", code, 2)[0]
                continue
            break
        raise Unsupported(f"a call to native code at {addr:#x}")

    def invoke(self, d, args):
        """a delegate's Invoke: its method (on its target), or the native function it wraps"""
        if not isinstance(d, Obj) or d.cls != "delegate":
            raise Unsupported("invoke of a non-delegate")
        if "native" in d.fields:
            return self.call_ptr(d.fields["native"], list(args))
        mrow = d.fields["ftn"]
        has_this, _, _ = method_sig(self.md.blob(self.md.rows[0x06][mrow - 1][4]))
        return self.call_def(mrow, [d.fields["target"]] + list(args) if has_this else list(args))

    # ---- native structures: fields through pointers ----
    def kind_size(self, kind):
        """(size, alignment) of a field's kind in a 32-bit process"""
        if kind.startswith("vt:"):
            return self.type_layout(int(kind[3:]))[1:]
        size = {"i1": 1, "u1": 1, "bool": 1, "i2": 2, "u2": 2, "char": 2, "i4": 4, "u4": 4, "r4": 4,
                "i8": 8, "u8": 8, "r8": 8}.get(kind, 4)   # native ints, pointers, references
        return size, size

    def type_layout(self, t):
        """({field: (offset, kind)}, size, alignment) of a TypeDef's instance fields, sequential or explicit, with
        its packing and its ClassLayout size"""
        cache = self.__dict__.setdefault("_layouts", {})
        if t in cache:
            return cache[t]
        md = self.md
        pack, class_size = 8, 0
        for row in md.rows.get(0x0F, []):
            if row[2] == t + 1:
                pack, class_size = row[0] or 8, row[1]
        explicit = {row[1]: row[0] for row in md.rows.get(0x10, [])} \
            if md.rows[0x02][t][0] & 0x18 == 0x10 else None
        fields, cur, align = {}, 0, 1
        a, b = dotnet._field_range(md, t)
        for f in range(a, b):
            if md.rows[0x04][f][0] & 0x10:   # static
                continue
            kind = self.field_kind(f + 1)
            size, al = self.kind_size(kind)
            al = min(al, pack)
            off = explicit.get(f + 1, 0) if explicit is not None else (cur + al - 1) & ~(al - 1)
            fields[f + 1] = (off, kind)
            cur = max(cur, off + size)
            align = max(align, al)
        size = max((cur + align - 1) & ~(align - 1), class_size, 1)
        cache[t] = (fields, size, align)
        return cache[t]

    def type_size(self, token):
        """sizeof: a primitive, a pointer, or one of the assembly's value types"""
        tab, idx = token >> 24, token & 0xFFFFFF
        if tab == 0x02:
            return self.type_layout(idx - 1)[1]
        kind = self.type_kind(token)
        if kind.startswith("vt:"):
            return self.type_layout(int(kind[3:]))[1]
        if kind == "object" and tab == 0x01:
            raise Unsupported(f"sizeof {self.type_name_of(tab, idx)}")
        return self.kind_size(kind)[0]

    def load_kind(self, addr, kind):
        if kind.startswith("vt:"):
            return Raw(self.mem_bytes(addr, self.kind_size(kind)[0]))
        if kind in ("r4", "r8"):
            return struct.unpack("<f" if kind == "r4" else "<d", self.mem_bytes(addr, 4 if kind == "r4" else 8))[0]
        return self.mem_read(addr, self.kind_size(kind)[0], kind in ("i1", "i2", "i4", "i8"))

    def store_kind(self, addr, kind, v):
        if isinstance(v, Raw):
            self.mem_put(addr, v.data)
        elif kind in ("r4", "r8"):
            self.mem_put(addr, struct.pack("<f" if kind == "r4" else "<d", v))
        else:
            self.mem_write(addr, self.kind_size(kind)[0], v if v is not None else 0)

    def field_at(self, fidx):
        """(offset, kind) of an instance field in its type's native layout"""
        t = self.field_owner.get(fidx)
        if t is None:
            raise Unsupported("field of another assembly")
        return self.type_layout(t)[0][fidx]

    # ---- objects ----
    @staticmethod
    def deref(x):
        return x.get() if isinstance(x, Ref) else x

    def copy(self, v):
        """value types are copied when stored"""
        if isinstance(v, Obj) and v.vt:
            return Obj(v.cls, {k: self.copy(x) for k, x in v.fields.items()}, True)
        return v

    def field_get(self, obj, fidx):
        if not isinstance(obj, Obj):
            raise Unsupported("field of a non-object")
        if fidx not in obj.fields:
            obj.fields[fidx] = self.default(self.field_kind(fidx))
        return obj.fields[fidx]

    # ---- running ----
    def call_def(self, mrow, args, inst=None):
        md = self.md
        row = md.rows[0x06][mrow - 1]
        if row[1] & 3 == 1 and row[0]:
            # native code in the assembly (ConfuserEx's x86 mode: int f(int) assembled into the image)
            return run_native(self.asm, row[0], args)
        if row[2] & 0x2000:
            return self.pinvoke(mrow, args)
        if row[1] & 0x1000 or row[1] & 0x4 or not row[0]:   # internal call, unmanaged, no body
            raise Unsupported("a method without IL")
        body = self.asm.method_body(row[0])
        if body is None or body[0] is None:
            raise Unsupported("no body")
        code, _, header = body
        clauses = ()
        if header.get("more"):
            from . import cflow
            clauses = cflow.parse_clauses(self.asm, row[0], header, len(code))
        self.ensure_cctor(self.method_owner.get(mrow))
        self.depth += 1
        if self.depth > 64:
            self.depth -= 1
            raise Unsupported("recursion")
        self.generic.append(inst if inst is not None else self.generic[-1])
        try:
            return self.run(code, args, clauses)
        finally:
            self.generic.pop()
            self.depth -= 1

    lenient_frame = -1

    def skip_call(self, op, token, st):
        """a call left out: its arguments popped, a default value for its result"""
        tab, idx = token >> 24, token & 0xFFFFFF
        md = self.md
        if tab == 0x06:
            sig = md.blob(md.rows[0x06][idx - 1][4])
        elif tab == 0x0A:
            sig = md.blob(md.rows[0x0A][idx - 1][2])
        elif tab == 0x2B:
            mtab, midx = md.coded("MethodDefOrRef", md.rows[0x2B][idx - 1][0])
            sig = md.blob(md.rows[0x06][midx - 1][4]) if mtab == 0x06 else md.blob(md.rows[0x0A][midx - 1][2])
        else:
            raise Unsupported("call token")
        has_this, params, ret = method_sig(sig)
        for _ in range(len(params) + (1 if has_this and op != 0x73 else 0)):
            if st:
                st.pop()
        if op == 0x73:
            return Obj("object")
        return NOTHING if ret == "void" else self.default(ret if not ret.startswith("!") else "object")

    module_handle = None   # the module's native handle (a Module* of the runtime)
    libraries = None   # the native libraries the host provides: name (lower case) -> {export: address}

    def pinvoke(self, mrow, args):
        """the platform calls an initializer makes: VirtualProtect on memory it maps or allocates (the old
        protection: read and execute, as the loader maps code), and LoadLibrary / GetProcAddress of the libraries
        the host provides (the JIT, for a hook on it)"""
        md = self.md
        name = None
        for row in md.rows.get(0x1C, []):
            tab, idx = md.coded("MemberForwarded", row[1])
            if tab == 0x06 and idx == mrow:
                name = md.string(row[2])
        if name == "VirtualProtect" and len(args) == 4:
            if self.mem is None:
                raise Unsupported("VirtualProtect before the image is known")
            self._region(args[0], 1)
            if isinstance(args[3], Ref):
                args[3].set(0x20)  # PAGE_EXECUTE_READ
            return 1
        if name in ("LoadLibrary", "LoadLibraryA", "LoadLibraryW") and len(args) == 1:
            lib = (self.libraries or {}).get(str(args[0]).lower())
            if lib is None:
                raise Unsupported(f"LoadLibrary {args[0]!r}")
            if "@handle" not in lib:
                lib["@handle"] = self.alloc(16)
            return lib["@handle"]
        if name == "GetProcAddress" and len(args) == 2:
            for lib in (self.libraries or {}).values():
                if lib.get("@handle") == args[0] & 0xFFFFFFFF and args[1] in lib:
                    return lib[args[1]]
            raise Unsupported(f"GetProcAddress {args[1]!r}")
        raise Unsupported(f"platform call {name}")

    def ensure_cctor(self, t):
        if t is None or t in self.cctor_done:
            return
        self.cctor_done.add(t)
        md = self.md
        a, b = dotnet._method_range(md, t)
        for m in range(a, b):
            if md.string(md.rows[0x06][m][3]) != ".cctor":
                continue
            saved = self.steps, self.max_steps, self.static_writes, self.lenient_frame
            self.steps, self.max_steps = 0, max(self.max_steps, 60_000_000)
            self.static_writes = set()  # (what static initialization assigns is no site's doing)
            self.lenient_frame = self.depth + 1
            try:
                self.call_def(m + 1, [])
            except (Unsupported, IndexError, KeyError, TypeError, ValueError, ZeroDivisionError, AttributeError):
                # a static constructor made of calls to initializers (ConfuserEx's <Module>..cctor: anti-debug,
                # anti-tamper, constants...): each one alone, so that one this interpreter cannot run (a thread,
                # the debugger) does not stop the others; what each set stays
                self._each_initializer(m + 1)
            finally:
                self.steps, self.max_steps, self.static_writes, self.lenient_frame = saved

    def _each_initializer(self, mrow):
        body = self.asm.method_body(self.md.rows[0x06][mrow - 1][0])
        if not body or body[0] is None:
            return
        ins, _ = decode(body[0])
        for _, op, arg, _ in ins:
            if op not in (0x28, 0x2A, 0x00):
                return
        for _, op, arg, _ in ins:
            if op == 0x28 and arg >> 24 == 0x06:
                try:
                    self.steps = 0
                    self.call_def(arg & 0xFFFFFF, [])
                except (Unsupported, IndexError, KeyError, TypeError, ValueError, ZeroDivisionError, AttributeError):
                    pass

    def ldsfld(self, token):
        idx = token & 0xFFFFFF
        if token >> 24 != 0x04:
            raise Unsupported("static field of another assembly")
        self.ensure_cctor(self.field_owner.get(idx))
        if idx not in self.statics:
            kind = self.field_kind(idx)
            if kind.startswith("vt:") or kind.endswith("&") or kind in (
                    "i1", "u1", "i2", "u2", "i4", "u4", "char", "bool", "i8", "u8", "i", "u", "r4", "r8"):
                self.statics[idx] = self.default(kind)
            else:
                raise Unsupported("static field not set")
        return self.statics[idx]

    def run(self, code, args, clauses=()):
        """runs a method body; with its exception clauses, leave runs the finally handlers it exits (an exception
        thrown is not modeled: it stops the run)"""
        ins, _ = decode(code)
        at = {off: k for k, (off, _, _, _) in enumerate(ins)}
        leaving = []   # [finally handlers still to run, the leave's target]
        local = {}
        st = []
        push, pop = st.append, st.pop
        copy = self.copy
        k = 0
        while True:
            self.steps += 1
            if self.steps > self.max_steps:
                raise Unsupported("step limit")
            off, op, arg, ln = ins[k]
            nxt = off + ln
            jump = None
            if op == 0x00:
                pass
            elif 0x02 <= op <= 0x05:
                push(args[op - 0x02])
            elif 0x06 <= op <= 0x09:
                push(local.get(op - 0x06, 0))
            elif 0x0A <= op <= 0x0D:
                local[op - 0x0A] = copy(pop())
            elif op in (0x0E, 0xFE09):
                push(args[arg])
            elif op in (0x10, 0xFE0B):
                args[arg] = copy(pop())
            elif op in (0x11, 0xFE0C):
                push(local.get(arg, 0))
            elif op in (0x13, 0xFE0E):
                local[arg] = copy(pop())
            elif op == 0x14:
                push(None)
            elif 0x15 <= op <= 0x1E:
                push(op - 0x16)
            elif op in (0x1F, 0x20):
                push(arg)
            elif op == 0x21:
                push(I8(arg))
            elif op in (0x22, 0x23):
                push(float(arg))
            elif op == 0x25:
                push(st[-1])
            elif op == 0x26:
                pop()
            elif op in (0x28, 0x6F, 0x73):
                if self.lenient_frame == self.depth:
                    # a static constructor's own call this interpreter cannot follow (an anti-debug check, a
                    # thread): skipped, as when the check finds nothing; what the others set still comes
                    depth_before, saved_stack = self.depth, list(st)
                    try:
                        r = self.call(op, arg, st)
                    except (Unsupported, IndexError, KeyError, TypeError, ValueError, ZeroDivisionError,
                            AttributeError, RecursionError, struct.error):
                        self.depth = depth_before
                        st[:] = saved_stack
                        r = self.skip_call(op, arg, st)
                else:
                    r = self.call(op, arg, st)
                if r is not NOTHING:
                    push(r)
            elif op == 0x2A:
                return pop() if st else None
            elif op in (0x2B, 0x38, 0xDE, 0xDD):
                jump = nxt + arg
                if op in (0xDE, 0xDD):
                    st.clear()
                    handlers = [c[3] for c in clauses if c[0] & 2 and c[1] <= off < c[1] + c[2]
                                and not c[1] <= jump < c[1] + c[2]]
                    if handlers:
                        leaving.append([handlers[1:], jump])
                        jump = handlers[0]
            elif op == 0xDC:   # endfinally: the next handler the leave exits, then its target
                if leaving:
                    if leaving[-1][0]:
                        jump = leaving[-1][0].pop(0)
                    else:
                        jump = leaving.pop()[1]
            elif op in (0x2C, 0x39):
                if not pop():
                    jump = nxt + arg
            elif op in (0x2D, 0x3A):
                if pop():
                    jump = nxt + arg
            elif 0x2E <= op <= 0x37 or 0x3B <= op <= 0x44:
                b, a = pop(), pop()
                c = (op - 0x2E) if op <= 0x37 else (op - 0x3B)
                if c >= 5 and isinstance(a, int) and isinstance(b, int):
                    mask = (1 << 64) - 1 if isinstance(a, I8) or isinstance(b, I8) else 0xFFFFFFFF
                    ua, ub = a & mask, b & mask
                else:
                    ua, ub = a, b
                t = (a == b, a >= b, a > b, a <= b, a < b, ua != ub, ua >= ub, ua > ub, ua <= ub, ua < ub)[c]
                if t:
                    jump = nxt + arg
            elif op == 0x45:
                v = pop()
                if 0 <= v < len(arg):
                    jump = arg[v]
            elif 0x58 <= op <= 0x64:
                b, a = pop(), pop()
                push(self.binop(op, a, b))
            elif op == 0x65:
                a = pop()
                push(i64(-a) if isinstance(a, I8) else -a if isinstance(a, float) else i32(-a))
            elif op == 0x66:
                a = pop()
                push(i64(~a) if isinstance(a, I8) else i32(~a))
            elif op in CONV:
                push(CONV[op](pop()))
            elif op == 0x76:
                a = pop()
                push(float(a & ((1 << 64) - 1 if isinstance(a, I8) else 0xFFFFFFFF)))
            elif op == 0x72:
                push(self.md.user_string(arg & 0xFFFFFF))
            elif op == 0x7E:
                push(self.ldsfld(arg))
            elif op == 0x7F:
                self.ldsfld(arg) if (arg & 0xFFFFFF) not in self.statics else None
                push(Ref(self.statics, arg & 0xFFFFFF))
            elif op == 0x80:
                if arg >> 24 != 0x04:
                    raise Unsupported("stsfld")
                self.statics[arg & 0xFFFFFF] = copy(pop())
                self.static_writes.add(arg & 0xFFFFFF)
            elif op == 0x7B:
                if arg >> 24 != 0x04:
                    raise Unsupported("ldfld of another assembly")
                obj = self.deref(pop())
                if isinstance(obj, int) and not isinstance(obj, bool):
                    o, kind = self.field_at(arg & 0xFFFFFF)
                    push(self.load_kind(obj + o, kind))
                else:
                    push(self.field_get(obj, arg & 0xFFFFFF))
            elif op == 0x7C:
                obj = self.deref(pop())
                if isinstance(obj, int) and arg >> 24 == 0x04:
                    push(obj + self.field_at(arg & 0xFFFFFF)[0])
                else:
                    self.field_get(obj, arg & 0xFFFFFF)
                    push(Ref(obj.fields, arg & 0xFFFFFF))
            elif op == 0x7D:
                v, obj = pop(), self.deref(pop())
                if isinstance(obj, int) and arg >> 24 == 0x04:
                    o, kind = self.field_at(arg & 0xFFFFFF)
                    self.store_kind(obj + o, kind, v)
                elif not isinstance(obj, Obj) or arg >> 24 != 0x04:
                    raise Unsupported("stfld")
                else:
                    obj.fields[arg & 0xFFFFFF] = copy(v)
            elif op == 0x8D:
                n = pop()
                if not 0 <= n <= 1 << 24:
                    raise Unsupported("array size")
                e = self.type_kind(arg)
                if e.startswith("vt:"):
                    push(Arr(e, [self.default(e) for _ in range(n)]))
                else:
                    push(Arr(e, [self.default(e)] * n))
            elif op == 0x8E:
                a = pop()
                push(len(a.data))
            elif 0x90 <= op <= 0x9A or op == 0xA3:
                i, a = pop(), pop()
                if a is None or not 0 <= i < len(a.data):
                    raise Unsupported("index")
                push(a.data[i])
            elif 0x9B <= op <= 0xA2 or op == 0xA4:
                v, i, a = pop(), pop(), pop()
                if a is None or not 0 <= i < len(a.data):
                    raise Unsupported("index")
                a.data[i] = copy(self.store_conv(a.elem, v))
            elif op == 0x8F:
                i, a = pop(), pop()
                if a is None or not 0 <= i < len(a.data):
                    raise Unsupported("index")
                push(Ref(a.data, i, a.elem))
            elif op in (0x12, 0xFE0D):
                push(Ref(local, arg))
            elif op in (0x0F, 0xFE0A):
                push(Ref(args, arg))
            elif op == 0x71 or 0x46 <= op <= 0x50:
                r = pop()
                if isinstance(r, int) and op in MEM_LOAD:
                    push(self.mem_read(r, *MEM_LOAD[op]))  # a native pointer
                elif isinstance(r, int) and op == 0x71:
                    push(self.load_kind(r, self.type_kind(arg) if arg >> 24 != 0x02 else f"vt:{(arg & 0xFFFFFF) - 1}"))
                elif not isinstance(r, Ref):
                    raise Unsupported("indirect load")
                else:
                    push(r.get())
            elif op == 0x81 or 0x51 <= op <= 0x57 or op == 0xDF:
                v, r = pop(), pop()
                if isinstance(r, int) and op in MEM_STORE:
                    self.mem_write(r, MEM_STORE[op], v)
                elif isinstance(r, int) and op == 0x81:
                    self.store_kind(r, self.type_kind(arg) if arg >> 24 != 0x02 else f"vt:{(arg & 0xFFFFFF) - 1}", v)
                elif not isinstance(r, Ref):
                    raise Unsupported("indirect store")
                else:
                    r.set(copy(v))
            elif op == 0xFE15:
                r = pop()
                if not isinstance(r, Ref):
                    raise Unsupported("initobj")
                r.set(self.default(self.type_kind(arg)))
            elif op == 0xD0:
                push(("token", arg))
            elif op in (0x8C, 0xA5, 0x74, 0x75, 0x79):
                pass  # box / unbox.any / castclass / isinst / unbox: values stay as they are
            elif op == 0xFE01:
                b, a = pop(), pop()
                push(int(a == b))
            elif op in (0xFE02, 0xFE03, 0xFE04, 0xFE05):
                b, a = pop(), pop()
                if op in (0xFE03, 0xFE05) and isinstance(a, int) and isinstance(b, int):
                    mask = (1 << 64) - 1 if isinstance(a, I8) or isinstance(b, I8) else 0xFFFFFFFF
                    a, b = a & mask, b & mask
                push(int(a > b) if op in (0xFE02, 0xFE03) else int(a < b))
            elif op in (0xFE16, 0xFE13, 0xFE14, 0xFE1E):
                pass  # constrained., volatile., tail., readonly.
            elif op == 0xFE06:   # ldftn
                if arg >> 24 != 0x06:
                    raise Unsupported("ldftn of another assembly")
                push(("ftn", arg & 0xFFFFFF))
            elif op == 0xFE0F:   # localloc (stackalloc)
                push(self.alloc(int(pop()) & 0xFFFFFFFF))
            elif op == 0xFE1C:   # sizeof
                push(self.type_size(arg))
            else:
                raise Unsupported(f"opcode {op:#x}")
            if jump is not None:
                if jump not in at:
                    raise Unsupported("jump into an instruction")
                k = at[jump]
            else:
                k += 1
                if k >= len(ins):
                    raise Unsupported("fell off the end")

    def binop(self, op, a, b):
        if isinstance(a, float) or isinstance(b, float):
            if op == 0x58:
                return a + b
            if op == 0x59:
                return a - b
            if op == 0x5A:
                return a * b
            if op == 0x5B:
                return a / b if b else float("nan")
            raise Unsupported("float operation")
        if not isinstance(a, int) or not isinstance(b, int):
            raise Unsupported("arithmetic on objects")
        wide = isinstance(a, I8) or isinstance(b, I8)
        fix = i64 if wide else i32
        mask = (1 << 64) - 1 if wide else 0xFFFFFFFF
        if op == 0x58:
            return fix(a + b)
        if op == 0x59:
            return fix(a - b)
        if op == 0x5A:
            return fix(a * b)
        if op in (0x5B, 0x5D):
            if b == 0:
                raise Unsupported("division by zero")
            q = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
            return fix(q if op == 0x5B else a - q * b)
        if op in (0x5C, 0x5E):
            ua, ub = a & mask, b & mask
            if ub == 0:
                raise Unsupported("division by zero")
            return fix(ua // ub if op == 0x5C else ua % ub)
        if op == 0x5F:
            return fix(a & b)
        if op == 0x60:
            return fix(a | b)
        if op == 0x61:
            return fix(a ^ b)
        s = b & (63 if wide else 31)
        if op == 0x62:
            return fix(a << s)
        if op == 0x63:
            return fix(a >> s)
        if op == 0x64:
            return fix((a & mask) >> s)
        raise Unsupported(f"operation {op:#x}")

    @staticmethod
    def store_conv(elem, v):
        if not isinstance(v, int) or elem is None:
            return v
        if elem in ("u1", "bool"):
            return v & 0xFF
        if elem == "i1":
            return ((v + 128) & 0xFF) - 128
        if elem in ("char", "u2"):
            return v & 0xFFFF
        if elem == "i2":
            return ((v + 0x8000) & 0xFFFF) - 0x8000
        if elem in ("i4", "u4"):
            return i32(v)  # on the evaluation stack, a uint32 is int32 bits
        if elem in ("i8", "u8", "i", "u"):
            return i64(v)
        return v

    def call(self, op, token, st):
        m = self.member(token)
        md = self.md
        if m[0] == "def":
            mrow, inst = m[1], m[2]
            row = md.rows[0x06][mrow - 1]
            has_this, params, ret = method_sig(md.blob(row[4]))
            args = [st.pop() for _ in params][::-1]
            if row[1] & 3 == 3 and not row[0]:
                # a delegate type of the assembly: its constructor and Invoke are the runtime's
                name = md.string(row[3])
                if op == 0x73 and name == ".ctor" and len(args) == 2:
                    target, ftn = args
                    if not (isinstance(ftn, tuple) and ftn[0] == "ftn"):
                        raise Unsupported("a delegate of a function pointer")
                    return Obj("delegate", {"target": target, "ftn": ftn[1]})
                if name == "Invoke" and has_this:
                    r = self.invoke(self.deref(st.pop()), args)
                    return NOTHING if ret == "void" else r
                raise Unsupported(f"delegate {name}")
            if op == 0x73:
                t = self.method_owner[mrow]
                obj = Obj(t, {}, t in self.value_type)
                self.call_def(mrow, [obj] + args, inst)
                return obj
            if has_this:
                this = st.pop()
                if op == 0x6F:
                    mrow = self.virtual_target(this, mrow)
                r = self.call_def(mrow, [this] + args, inst)
            else:
                r = self.call_def(mrow, args, inst)
            return NOTHING if ret == "void" else r
        _, tname, name, sig = m
        has_this, params, ret = method_sig(sig)
        args = [st.pop() for _ in params][::-1]
        if op == 0x73:
            return self.construct(tname, params, args)
        this = st.pop() if has_this else None
        if name == ".ctor" and tname in BY_ADDRESS and isinstance(this, Ref):
            this.set(BY_ADDRESS[tname](self, args))
            return NOTHING
        f = BCL.get((tname, name, len(params)))
        if f is None and tname == "System.IO.Stream":
            f = BCL.get(("System.IO.MemoryStream", name, len(params)))
        if f is None:
            raise Unsupported(f"{tname}::{name}/{len(params)}")
        r = f(self, self.deref(this) if isinstance(this, Ref) else this, params, args)
        return NOTHING if ret == "void" else r

    def virtual_target(self, this, mrow):
        """the override of a virtual method in the object's own class"""
        obj = self.deref(this)
        md = self.md
        row = md.rows[0x06][mrow - 1]
        if not (row[2] & 0x40) or not isinstance(obj, Obj) or not isinstance(obj.cls, int):
            return mrow
        name, sig = md.string(row[3]), md.blob(row[4])
        t = obj.cls
        for _ in range(16):
            a, b = dotnet._method_range(md, t)
            for m in range(a, b):
                r = md.rows[0x06][m]
                if md.string(r[3]) == name and md.blob(r[4]) == sig and r[0]:
                    return m + 1
            tab, idx = md.coded("TypeDefOrRef", md.rows[0x02][t][3])
            if tab != 0x02:
                break
            t = idx - 1
        return mrow

    def construct(self, tname, params, args):
        if tname == "System.String":
            if params == ["char[]"]:
                return "".join(map(chr, args[0].data))
            if params == ["char[]", "i4", "i4"]:
                return "".join(map(chr, args[0].data[args[1]:args[1] + args[2]]))
            if params == ["char", "i4"]:
                return chr(args[0]) * args[1]
            if params == ["i1&"]:   # new string(sbyte*): a C string in native memory
                return self.c_string(args[0])
        if tname == "System.Text.StringBuilder":
            sb = Obj("sb", {"chars": []})
            if params == ["string"]:
                sb.fields["chars"].extend(args[0] or "")
            return sb
        if tname == "System.IO.MemoryStream":
            if not params:
                return Obj("ms", {"buf": Arr("u1", []), "pos": 0, "len": 0, "grow": True})
            if params[0] == "u1[]":
                return Obj("ms", {"buf": args[0], "pos": 0, "len": len(args[0].data), "grow": False,
                                  "fixed": len(params) > 1})
            if params == ["i4"]:
                return Obj("ms", {"buf": Arr("u1", []), "pos": 0, "len": 0, "grow": True})
        if tname == "System.Object":
            return Obj("object")
        if tname in BY_ADDRESS:
            return BY_ADDRESS[tname](self, args)
        raise Unsupported(f"new {tname}")


NOTHING = object()

# ldind / stind through a native pointer: (size, signed) and size (a native int is 32-bit here)
MEM_LOAD = {0x46: (1, True), 0x47: (1, False), 0x48: (2, True), 0x49: (2, False), 0x4A: (4, True), 0x4B: (4, False),
            0x4C: (8, True), 0x4D: (4, True)}
MEM_STORE = {0x52: 1, 0x53: 2, 0x54: 4, 0x55: 8, 0xDF: 4}


def run_native(asm, rva, args):
    """a native method of the assembly (x86 code at its RVA) run by Unicorn in 32-bit mode: its int32 arguments on
    the stack, its result in eax (as ConfuserEx's x86 encodings are called: their prologue takes the argument from
    the stack on x86, from ecx on x64)"""
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UcError
    from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_EAX, UC_X86_REG_ECX
    if any(not isinstance(a, int) for a in args):
        raise Unsupported("native call with objects")
    code = None
    for size in (0x1000, 0x400, 0x100, 0x40):
        code = asm.pe.read(rva, size)
        if code:
            break
    if not code:
        raise Unsupported("native code outside the file")
    cache = asm.__dict__.setdefault("_native_cache", {})
    key = (rva, tuple(args))
    if key in cache:
        return cache[key]
    base, stack, done = 0x10000000, 0x20000000, 0x30000000
    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    uc.mem_map(base, 0x2000)
    uc.mem_map(stack, 0x10000)
    uc.mem_map(done, 0x1000)
    uc.mem_write(base, bytes(code))
    uc.mem_write(done, b"\xC3")
    sp = stack + 0x8000
    for a in reversed(args):
        sp -= 4
        uc.mem_write(sp, struct.pack("<I", a & 0xFFFFFFFF))
    sp -= 4
    uc.mem_write(sp, struct.pack("<I", done))
    uc.reg_write(UC_X86_REG_ESP, sp)
    uc.reg_write(UC_X86_REG_ECX, (args[0] if args else 0) & 0xFFFFFFFF)
    try:
        uc.emu_start(base, done, count=200_000)
    except UcError as e:
        raise Unsupported(f"native code: {e}")
    v = i32(uc.reg_read(UC_X86_REG_EAX))
    cache[key] = v
    return v


def _conv(kind):
    def f(v):
        if isinstance(v, float):
            v = int(v)
        if kind == "i1":
            return ((v + 128) & 0xFF) - 128
        if kind == "u1":
            return v & 0xFF
        if kind == "i2":
            return ((v + 0x8000) & 0xFFFF) - 0x8000
        if kind == "u2":
            return v & 0xFFFF
        if kind == "i4":
            return i32(v)
        if kind == "u4":
            return i32(v & 0xFFFFFFFF)
        if kind in ("i8", "i"):
            return i64(v)
        if kind in ("u8", "u"):
            # an int32 is zero-extended ((ulong)someUint), an int64 kept
            return i64(v & ((1 << 64) - 1)) if isinstance(v, I8) else i64(v & 0xFFFFFFFF)
        return v
    return f


CONV = {0x67: _conv("i1"), 0x68: _conv("i2"), 0x69: _conv("i4"), 0x6A: _conv("i8"), 0x6D: _conv("u4"),
        0x6E: _conv("u8"), 0xD1: _conv("u2"), 0xD2: _conv("u1"), 0xD3: _conv("i"), 0xE0: _conv("u"),
        0x6B: float, 0x6C: float,
        # the overflow-checked conversions (no overflow in what decryptors compute)
        0xB3: _conv("i1"), 0xB4: _conv("u1"), 0xB5: _conv("i2"), 0xB6: _conv("u2"), 0xB7: _conv("i4"),
        0xB8: _conv("u4"), 0xB9: _conv("i8"), 0xBA: _conv("u8"), 0x82: _conv("i1"), 0x83: _conv("i2"),
        0x84: _conv("i4"), 0x85: _conv("i8"), 0x86: _conv("u1"), 0x87: _conv("u2"), 0x88: _conv("u4"),
        0x89: _conv("u8"), 0xD4: _conv("i"), 0xD5: _conv("u")}

ENCODINGS = {"get_UTF8": "utf-8", "get_ASCII": "ascii", "get_Unicode": "utf-16-le", "get_BigEndianUnicode": "utf-16-be",
             "get_UTF32": "utf-32-le", "get_Default": "utf-8", "get_Latin1": "latin-1"}


def _bytes(a):
    return bytes(x & 0xFF for x in a.data)


def _barr(b):
    return Arr("u1", list(b))


def _str_of(v):
    if v is None:
        return ""
    if isinstance(v, str):
        return v
    if isinstance(v, bool):
        return "True" if v else "False"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, Obj) and v.cls == "sb":
        return "".join(v.fields["chars"])
    raise Unsupported("ToString of an object")


def _sb_append(vm, sb, params, args):
    v = args[0]
    if params[0] == "char":
        sb.fields["chars"].append(chr(v))
    elif params[0] == "char[]":
        sb.fields["chars"].extend(map(chr, v.data))
    else:
        sb.fields["chars"].extend(_str_of(v))
    return sb


BCL = {
    ("System.String", "get_Length", 0): lambda vm, s, p, a: len(s),
    ("System.String", "get_Chars", 1): lambda vm, s, p, a: ord(s[a[0]]),
    ("System.String", "ToCharArray", 0): lambda vm, s, p, a: Arr("char", [ord(c) for c in s]),
    ("System.String", "Substring", 1): lambda vm, s, p, a: s[a[0]:],
    ("System.String", "Substring", 2): lambda vm, s, p, a: s[a[0]:a[0] + a[1]],
    ("System.String", "Intern", 1): lambda vm, s, p, a: a[0],
    ("System.String", "IsInterned", 1): lambda vm, s, p, a: a[0],
    ("System.String", "Concat", 1): lambda vm, s, p, a: "".join(_str_of(x) for x in a[0].data),
    ("System.String", "Concat", 2): lambda vm, s, p, a: "".join(map(_str_of, a)),
    ("System.String", "Concat", 3): lambda vm, s, p, a: "".join(map(_str_of, a)),
    ("System.String", "Concat", 4): lambda vm, s, p, a: "".join(map(_str_of, a)),
    ("System.String", "op_Equality", 2): lambda vm, s, p, a: int(a[0] == a[1]),
    ("System.String", "Replace", 2): lambda vm, s, p, a: s.replace(chr(a[0]), chr(a[1])) if p[0] == "char"
    else s.replace(a[0], a[1]),
    ("System.String", "ToUpper", 0): lambda vm, s, p, a: s.upper(),
    ("System.String", "ToLower", 0): lambda vm, s, p, a: s.lower(),
    ("System.String", "Trim", 0): lambda vm, s, p, a: s.strip(),
    ("System.String", "IndexOf", 1): lambda vm, s, p, a: s.find(chr(a[0]) if p[0] == "char" else a[0]),
    ("System.String", "ToString", 0): lambda vm, s, p, a: s,
    ("System.Text.StringBuilder", "Append", 1): _sb_append,
    ("System.Text.StringBuilder", "ToString", 0): lambda vm, sb, p, a: "".join(sb.fields["chars"]),
    ("System.Text.StringBuilder", "get_Length", 0): lambda vm, sb, p, a: len(sb.fields["chars"]),
    ("System.Text.StringBuilder", "get_Chars", 1): lambda vm, sb, p, a: ord(sb.fields["chars"][a[0]]),
    ("System.Text.StringBuilder", "set_Chars", 2): lambda vm, sb, p, a: sb.fields["chars"].__setitem__(a[0], chr(a[1])),
    ("System.Text.StringBuilder", "Insert", 2): lambda vm, sb, p, a: sb.fields["chars"].__setitem__(
        slice(a[0], a[0]), list(_str_of(a[1]) if p[1] != "char" else chr(a[1]))) or sb,
    ("System.Text.Encoding", "GetString", 1): lambda vm, e, p, a: _bytes(a[0]).decode(e.fields["enc"], "replace"),
    ("System.Text.Encoding", "GetString", 3): lambda vm, e, p, a: _bytes(a[0])[a[1]:a[1] + a[2]].decode(e.fields["enc"],
                                                                                                    "replace"),
    ("System.Text.Encoding", "GetBytes", 1): lambda vm, e, p, a: _barr(a[0].encode(e.fields["enc"], "replace")),
    ("System.Convert", "FromBase64String", 1): lambda vm, s, p, a: _barr(base64.b64decode(a[0])),
    ("System.Convert", "ToBase64String", 1): lambda vm, s, p, a: base64.b64encode(_bytes(a[0])).decode(),
    ("System.Convert", "ToChar", 1): lambda vm, s, p, a: a[0] & 0xFFFF,
    ("System.Convert", "ToInt32", 1): lambda vm, s, p, a: i32(int(a[0])),
    ("System.Char", "ToString", 1): lambda vm, s, p, a: chr(a[0]),
    ("System.Char", "ToString", 0): lambda vm, s, p, a: chr(s) if isinstance(s, int) else _str_of(s),
    ("System.Int32", "ToString", 0): lambda vm, s, p, a: str(s),
    ("System.Array", "Reverse", 1): lambda vm, s, p, a: a[0].data.reverse(),
    ("System.Array", "Copy", 3): lambda vm, s, p, a: a[1].data.__setitem__(slice(0, a[2]), a[0].data[:a[2]]),
    ("System.Array", "Copy", 5): lambda vm, s, p, a: a[2].data.__setitem__(slice(a[3], a[3] + a[4]), a[0].data[a[1]:a[1] + a[4]]),
    ("System.Buffer", "BlockCopy", 5): lambda vm, s, p, a: _block_copy(*a),
    ("System.BitConverter", "ToInt32", 2): lambda vm, s, p, a: struct.unpack_from("<i", _bytes(a[0]), a[1])[0],
    ("System.Runtime.CompilerServices.RuntimeHelpers", "InitializeArray", 2):
        lambda vm, s, p, a: _initialize_array(vm, a[0], a[1]),
    ("System.Object", ".ctor", 0): lambda vm, s, p, a: None,
    ("System.ValueType", ".ctor", 0): lambda vm, s, p, a: None,
    # the module and its image, for initializers that work on their own image (anti-tamper)
    ("System.Type", "GetTypeFromHandle", 1): lambda vm, s, p, a: Obj("type", {"token": a[0]}),
    ("System.Type", "get_Module", 0): lambda vm, s, p, a: Obj("module"),
    ("System.Reflection.MemberInfo", "get_Module", 0): lambda vm, s, p, a: Obj("module"),
    ("System.Reflection.Module", "get_FullyQualifiedName", 0): lambda vm, s, p, a: vm.asm.path,
    ("System.Runtime.InteropServices.Marshal", "GetHINSTANCE", 1): lambda vm, s, p, a: vm.map_image(),
    ("System.IntPtr", "op_Explicit", 1): lambda vm, s, p, a: a[0] if isinstance(a[0], int) else 0,
    ("System.IntPtr", "ToPointer", 0): lambda vm, s, p, a: s,
    ("System.IntPtr", "ToInt32", 0): lambda vm, s, p, a: i32(s),
    ("System.IntPtr", "ToInt64", 0): lambda vm, s, p, a: i64(s),
    ("System.IntPtr", "op_Addition", 2): lambda vm, s, p, a: a[0] + a[1],
    ("System.IntPtr", "get_Size", 0): lambda vm, s, p, a: 4,
    ("System.IntPtr", "op_Equality", 2): lambda vm, s, p, a: int((a[0] & 0xFFFFFFFF) == (a[1] & 0xFFFFFFFF)),
    ("System.IntPtr", "op_Inequality", 2): lambda vm, s, p, a: int((a[0] & 0xFFFFFFFF) != (a[1] & 0xFFFFFFFF)),
    # native memory, function pointers and delegates (a hook's plumbing)
    ("System.Runtime.InteropServices.Marshal", "AllocHGlobal", 1): lambda vm, s, p, a: vm.alloc(int(a[0])),
    ("System.Runtime.InteropServices.Marshal", "FreeHGlobal", 1): lambda vm, s, p, a: None,
    ("System.Runtime.InteropServices.Marshal", "WriteIntPtr", 2): lambda vm, s, p, a: vm.mem_write(a[0], 4, a[1]),
    ("System.Runtime.InteropServices.Marshal", "WriteIntPtr", 3):
        lambda vm, s, p, a: vm.mem_write(a[0] + a[1], 4, a[2]),
    ("System.Runtime.InteropServices.Marshal", "ReadIntPtr", 1): lambda vm, s, p, a: vm.mem_read(a[0], 4, True),
    ("System.Runtime.InteropServices.Marshal", "ReadIntPtr", 2):
        lambda vm, s, p, a: vm.mem_read(a[0] + a[1], 4, True),
    ("System.Runtime.InteropServices.Marshal", "GetDelegateForFunctionPointer", 2):
        lambda vm, s, p, a: Obj("delegate", {"native": a[0] & 0xFFFFFFFF}),
    ("System.Runtime.InteropServices.Marshal", "GetFunctionPointerForDelegate", 1):
        lambda vm, s, p, a: vm.thunk(vm.deref(a[0])),
    ("System.Runtime.CompilerServices.RuntimeHelpers", "PrepareDelegate", 1): lambda vm, s, p, a: None,
    ("System.Runtime.CompilerServices.RuntimeHelpers", "PrepareMethod", 1): lambda vm, s, p, a: None,
    ("System.Delegate", "DynamicInvoke", 1): lambda vm, s, p, a: vm.invoke(s, a[0].data if a[0] else []),
    # the runtime it runs on: .NET Framework 4.8 (4.0.30319.42000), its module's native handle
    ("System.Environment", "get_Version", 0): lambda vm, s, p, a: Obj("version", {"v": (4, 0, 30319, 42000)}),
    ("System.Version", "get_Major", 0): lambda vm, s, p, a: s.fields["v"][0],
    ("System.Version", "get_Minor", 0): lambda vm, s, p, a: s.fields["v"][1],
    ("System.Version", "get_Build", 0): lambda vm, s, p, a: s.fields["v"][2],
    ("System.Version", "get_Revision", 0): lambda vm, s, p, a: s.fields["v"][3],
    ("System.Reflection.Module", "get_ModuleHandle", 0): lambda vm, s, p, a: Obj("modulehandle", {"module": s}),
    ("System.Object", "GetType", 0): lambda vm, s, p, a: Obj("type", {"of": s}),
    ("System.Type", "GetField", 2): lambda vm, s, p, a: Obj("fieldinfo", {"name": a[0], "type": s}),
    ("System.Reflection.FieldInfo", "GetValue", 1): lambda vm, s, p, a: _runtime_field(vm, s, a[0]),
    # Nullable<T> (null: no value)
    ("System.Nullable`1", "get_HasValue", 0): lambda vm, s, p, a: int(s is not None),
    ("System.Nullable`1", "get_Value", 0): lambda vm, s, p, a: _nullable_value(s),
    ("System.Nullable`1", "GetValueOrDefault", 0): lambda vm, s, p, a: s.fields["v"] if s is not None else 0,
    ("System.IO.MemoryStream", "ReadByte", 0): lambda vm, s, p, a: _ms_read_byte(s),
    ("System.IO.MemoryStream", "Read", 3): lambda vm, s, p, a: _ms_read(s, *a),
    ("System.IO.MemoryStream", "Write", 3): lambda vm, s, p, a: _ms_write(s, *a),
    ("System.IO.MemoryStream", "WriteByte", 1): lambda vm, s, p, a: _ms_write_byte(s, a[0]),
    ("System.IO.MemoryStream", "ToArray", 0): lambda vm, s, p, a: Arr("u1", list(s.fields["buf"].data[:s.fields["len"]])),
    ("System.IO.MemoryStream", "get_Length", 0): lambda vm, s, p, a: I8(s.fields["len"]),
    ("System.IO.MemoryStream", "get_Position", 0): lambda vm, s, p, a: I8(s.fields["pos"]),
    ("System.IO.MemoryStream", "set_Position", 1): lambda vm, s, p, a: s.fields.__setitem__("pos", int(a[0])),
    ("System.IO.MemoryStream", "Flush", 0): lambda vm, s, p, a: None,
    ("System.IO.MemoryStream", "Close", 0): lambda vm, s, p, a: None,
    ("System.IO.MemoryStream", "Dispose", 0): lambda vm, s, p, a: None,
    ("System.IDisposable", "Dispose", 0): lambda vm, s, p, a: None,
    ("System.Math", "Max", 2): lambda vm, s, p, a: _unsigned_max(p, a[0], a[1], lambda x, y: x >= y),
    ("System.Math", "Min", 2): lambda vm, s, p, a: _unsigned_max(p, a[0], a[1], lambda x, y: x <= y),
    ("System.Math", "Abs", 1): lambda vm, s, p, a: abs(a[0]),
    ("System.BitConverter", "ToUInt32", 2): lambda vm, s, p, a: struct.unpack_from("<i", _bytes(a[0]), a[1])[0],
    ("System.BitConverter", "ToInt64", 2): lambda vm, s, p, a: I8(struct.unpack_from("<q", _bytes(a[0]), a[1])[0]),
    ("System.BitConverter", "ToDouble", 2): lambda vm, s, p, a: struct.unpack_from("<d", _bytes(a[0]), a[1])[0],
    ("System.BitConverter", "ToSingle", 2): lambda vm, s, p, a: struct.unpack_from("<f", _bytes(a[0]), a[1])[0],
}
for _name, _enc in ENCODINGS.items():
    BCL[("System.Text.Encoding", _name, 0)] = (lambda enc: lambda vm, s, p, a: Obj("encoding", {"enc": enc}))(_enc)


# value types built at an address (`call instance void Nullable<uint>::.ctor(!0)` on a local)
BY_ADDRESS = {"System.Nullable`1": lambda vm, args: Obj("nullable", {"v": args[0]})}


def _nullable_value(s):
    if s is None:
        raise Unsupported("Nullable without a value")
    return s.fields["v"]


def _runtime_field(vm, field, obj):
    """FieldInfo.GetValue of the runtime's own objects: a module's native handle (RuntimeModule.m_pData)"""
    if isinstance(obj, Obj) and obj.cls == "module" and field.fields["name"] == "m_pData":
        if vm.module_handle is None:
            vm.module_handle = vm.alloc(64)
        return vm.module_handle
    raise Unsupported(f"reflection on {field.fields['name']!r}")


def _raw(arr):
    """an array of primitives as its bytes"""
    if arr.elem not in ELEM_FMT:
        raise Unsupported("bytes of an array of objects")
    fmt = ELEM_FMT[arr.elem]
    if fmt in "fd":
        return struct.pack(f"<{len(arr.data)}{fmt}", *arr.data)
    bits = 8 * ELEM_SIZE[arr.elem]
    # the values as their unsigned bits, whatever their sign here
    return struct.pack(f"<{len(arr.data)}{fmt.upper()}", *[int(v) & ((1 << bits) - 1) for v in arr.data])


def _block_copy(src, so, dst, do, n):
    """Buffer.BlockCopy: offsets and count in bytes, any primitive arrays"""
    raw = bytearray(_raw(dst))
    raw[do:do + n] = _raw(src)[so:so + n]
    size, fmt = ELEM_SIZE[dst.elem], ELEM_FMT[dst.elem]
    dst.data[:] = list(struct.unpack(f"<{len(dst.data)}{fmt}", bytes(raw[:size * len(dst.data)])))
    if dst.elem in ("i8", "u8"):
        dst.data[:] = [I8(v) if dst.elem == "i8" else i64(v) for v in dst.data]
    elif dst.elem == "u4":
        dst.data[:] = [i32(v) for v in dst.data]


def _ms_read_byte(ms):
    f = ms.fields
    if f["pos"] >= f["len"]:
        return -1
    f["pos"] += 1
    return f["buf"].data[f["pos"] - 1] & 0xFF


def _ms_read(ms, buf, off, n):
    f = ms.fields
    n = max(0, min(n, f["len"] - f["pos"]))
    buf.data[off:off + n] = f["buf"].data[f["pos"]:f["pos"] + n]
    f["pos"] += n
    return n


def _ms_write(ms, buf, off, n):
    f = ms.fields
    end = f["pos"] + n
    data = f["buf"].data
    if end > len(data):
        if not f.get("grow"):
            raise Unsupported("MemoryStream full")
        data.extend([0] * (end - len(data)))
    data[f["pos"]:end] = [b & 0xFF for b in buf.data[off:off + n]]
    f["pos"] = end
    f["len"] = max(f["len"], end)


def _ms_write_byte(ms, b):
    _ms_write(ms, Arr("u1", [b & 0xFF]), 0, 1)


def _unsigned_max(p, a, b, pick):
    if p and p[0] in ("u4", "u8"):
        m = 0xFFFFFFFF if p[0] == "u4" else (1 << 64) - 1
        x = a if pick(a & m, b & m) else b
    else:
        x = a if pick(a, b) else b
    return x


def _initialize_array(vm, arr, handle):
    if not (isinstance(handle, tuple) and handle[0] == "token" and handle[1] >> 24 == 0x04):
        raise Unsupported("InitializeArray handle")
    fidx = handle[1] & 0xFFFFFF
    rva = vm.field_rva.get(fidx)
    if not rva or arr.elem not in ELEM_SIZE:
        raise Unsupported("InitializeArray data")
    size = ELEM_SIZE[arr.elem]
    raw = vm.asm.pe.read(rva, size * len(arr.data))
    if raw is None:
        raise Unsupported("InitializeArray data outside the file")
    arr.data[:] = list(struct.unpack(f"<{len(arr.data)}{ELEM_FMT[arr.elem]}", raw))
    if arr.elem == "u4":
        arr.data[:] = [i32(v) for v in arr.data]
    elif arr.elem in ("i8", "u8"):
        arr.data[:] = [i64(v) for v in arr.data]


# ---- the sites ----

def const_arg(ins, k, md):
    """(type, value) of the constant instruction k pushes, or None"""
    off, op, arg, ln = ins[k]
    if 0x15 <= op <= 0x1E:
        return "i4", op - 0x16
    if op in (0x1F, 0x20):
        return "i4", arg
    if op == 0x72:
        return "string", md.user_string(arg & 0xFFFFFF)
    if op == 0x21:
        return "i8", I8(arg)
    return None


def _sig_type_end(b, pos):
    """the end of a type in a signature (any element: arrays, function pointers, modifiers, pinned...)"""
    t = b[pos]
    pos += 1
    if 0x01 <= t <= 0x0E or t in (0x16, 0x18, 0x19, 0x1C):
        return pos
    if t in (0x0F, 0x10, 0x1D, 0x45, 0x41):   # pointer, byref, szarray, pinned, sentinel
        return _sig_type_end(b, pos)
    if t in (0x11, 0x12, 0x13, 0x1E):
        return dotnet.decode_compressed(b, pos)[1]
    if t in (0x1F, 0x20):   # custom modifier
        return _sig_type_end(b, dotnet.decode_compressed(b, pos)[1])
    if t == 0x15:   # generic instance
        pos = _sig_type_end(b, pos)
        n, pos = dotnet.decode_compressed(b, pos)
        for _ in range(n):
            pos = _sig_type_end(b, pos)
        return pos
    if t == 0x14:   # array: type, rank, sizes, lower bounds
        pos = _sig_type_end(b, pos)
        _, pos = dotnet.decode_compressed(b, pos)
        for _ in range(2):
            n, pos = dotnet.decode_compressed(b, pos)
            for _ in range(n):
                _, pos = dotnet.decode_compressed(b, pos)
        return pos
    if t == 0x1B:   # function pointer: a method signature
        conv = b[pos]
        pos += 1
        if conv & 0x10:
            _, pos = dotnet.decode_compressed(b, pos)
        n, pos = dotnet.decode_compressed(b, pos)
        for _ in range(n + 1):
            pos = _sig_type_end(b, pos)
        return pos
    raise Unsupported(f"signature element {t:#x}")


def local_sig_length(b):
    """the length of a LOCAL_SIG blob at the start of b"""
    if not b or b[0] != 0x07:
        raise Unsupported("not a locals signature")
    n, pos = dotnet.decode_compressed(b, 1)
    for _ in range(n):
        pos = _sig_type_end(b, pos)
    return pos


class ClrJit:
    """clrjit.dll for an initializer that hooks it (ConfuserEx's anti-tamper in JIT mode), as on .NET Framework
    4.8 in a 32-bit process: getJit returns the ICorJitCompiler, whose first vtable slot is compileMethod.

    Once the initializer ran, the runtime compiles the module's methods: compile_all calls whatever compileMethod
    the slot holds then (the hook) for each method, with the CORINFO_METHOD_INFO the runtime gives (the body in the
    file: ConfuserEx's `ldnull; throw` stubs) and an ICorJitInfo. What reaches the real compileMethod, this class's,
    is the body the JIT compiles: the IL and the header fields the hook wrote into the method info, the locals'
    signature it put in the CORINFO_SIG_INFO, and the exception clauses the JIT reads through ICorJitInfo's
    getEHinfo (which the hook replaces in the vtable for the method's compilation)"""

    # CORINFO_METHOD_INFO in a 32-bit process, as the JIT-EE interface of CLR 4 builds after 17020 lays it out:
    # ftn, scope, ILCode, ILCodeSize, then maxStack, EHcount, options, (regionKind, padding), args and locals
    # (CORINFO_SIG_INFO: callConv, retTypeClass, retTypeSigClass, retType, flags, numArgs, sigInst (16 bytes),
    # args, pSig, scope, token)
    FTN, SCOPE, IL_CODE, IL_SIZE, MAX_STACK, EH_COUNT, OPTIONS = 0, 4, 8, 12, 16, 20, 24
    ARGS, SIG_INFO_SIZE = 36, 48
    LOCALS = ARGS + SIG_INFO_SIZE
    SIG_NUM_ARGS, SIG_ARGS, SIG_PSIG = 14, 32, 36
    # ICorJitInfo's vtable: getEHinfo, getMethodDefFromMethod
    GET_EH_INFO, GET_METHOD_DEF = 8, 0x64
    JIT_INFO_SLOTS = 0xC0

    def __init__(self, vm):
        self.vm = vm
        self.compiled = {}
        self.current = None
        self.compile = vm.native(self._compile_method)
        self.vtable = vm.alloc(4 * 8)
        vm.mem_write(self.vtable, 4, self.compile)
        for i in range(1, 8):
            vm.mem_write(self.vtable + 4 * i, 4, vm.native(self._unsupported("ICorJitCompiler", i)))
        self.compiler = vm.alloc(4)
        vm.mem_write(self.compiler, 4, self.vtable)
        get_jit = vm.native(lambda vm, args: self.compiler)
        vm.libraries = dict(vm.libraries or {})
        for lib in ("clrjit.dll", "mscorjit.dll"):
            vm.libraries[lib] = {"getJit": get_jit}

    @staticmethod
    def _unsupported(what, i):
        def f(vm, args):
            raise Unsupported(f"{what} slot {i:#x}")
        return f

    def hooked(self):
        return self.vm.mem_read(self.vtable, 4, False) != self.compile

    def compile_all(self):
        """{method row: {"il", "max_stack", "options", "sig", "clauses"}} of the methods whose body the hook
        replaced, or None when the initializer hooked nothing"""
        from . import cflow
        vm, asm, md = self.vm, self.vm.asm, self.vm.md
        if not self.hooked():
            return None
        hooked = vm.mem_read(self.vtable, 4, False)
        if vm.module_handle is None:
            vm.module_handle = vm.alloc(64)
        methods = md.rows.get(0x06, [])
        self.ftn_base = vm.alloc(4 * len(methods))
        self.clauses_of = {}
        # ICorJitInfo: a vtable pointer (and a vbptr), the slots the hook calls
        table = vm.alloc(4 * self.JIT_INFO_SLOTS)
        for i in range(self.JIT_INFO_SLOTS):
            fn = {self.GET_EH_INFO: self._get_eh_info, self.GET_METHOD_DEF: self._get_method_def}.get(i)
            vm.mem_write(table + 4 * i, 4, vm.native(fn or self._unsupported("ICorJitInfo", i)))
        comp = vm.alloc(16)
        vm.mem_write(comp, 4, table)
        for mrow, row in enumerate(methods, 1):
            if not row[0] or row[1] & 3:
                continue
            body = asm.method_body(row[0])
            if not body or body[0] is None:
                continue
            code, _, header = body
            clauses = cflow.parse_clauses(asm, row[0], header, len(code))
            self.clauses_of[mrow] = clauses
            ftn = self.ftn_base + 4 * (mrow - 1)
            info = vm.alloc(0x100)
            il = vm.alloc(len(code))
            vm.mem_put(il, code)
            vm.mem_write(info + self.FTN, 4, ftn)
            vm.mem_write(info + self.SCOPE, 4, vm.module_handle)
            vm.mem_write(info + self.IL_CODE, 4, il)
            vm.mem_write(info + self.IL_SIZE, 4, len(code))
            vm.mem_write(info + self.MAX_STACK, 4, header["max_stack"])
            vm.mem_write(info + self.EH_COUNT, 4, len(clauses))
            fat = not header.get("tiny")
            vm.mem_write(info + self.OPTIONS, 4, 0x10 if fat and asm.pe.read(row[0], 1)[0] & 0x10 else 0)
            if header.get("locals") and header["locals"] >> 24 == 0x11:
                sig = md.blob(md.rows[0x11][(header["locals"] & 0xFFFFFF) - 1][0])
                at = vm.alloc(len(sig))
                vm.mem_put(at, sig)
                vm.mem_write(info + self.LOCALS + self.SIG_PSIG, 4, at)
            entry, size = vm.alloc(4), vm.alloc(4)
            self.current = (mrow, il)
            vm.steps = 0
            vm.call_ptr(hooked, [self.compiler, comp, info, 0, entry, size])
        return self.compiled

    def _get_method_def(self, vm, args):
        return 0x06000000 | (((args[1] & 0xFFFFFFFF) - self.ftn_base) // 4 + 1)

    def _get_eh_info(self, vm, args):
        """the runtime's getEHinfo: the clause of the method's body in the file"""
        _, ftn, n, clause = args
        mrow = ((ftn & 0xFFFFFFFF) - self.ftn_base) // 4 + 1
        vm.mem_put(clause, struct.pack("<6I", *self.clauses_of[mrow][n]))

    def _compile_method(self, vm, args):
        """the JIT's compileMethod: records the body it is given when it is not the one in the file"""
        _, comp, info, _, entry, size = args
        mrow, il_orig = self.current
        read = lambda o: vm.mem_read(info + o, 4, False)
        il_at = read(self.IL_CODE)
        vm.mem_write(entry, 4, 0)
        vm.mem_write(size, 4, 0)
        if il_at == il_orig:
            return 0
        il = vm.mem_bytes(il_at, read(self.IL_SIZE))
        sig = b""
        sig_at = read(self.LOCALS + self.SIG_PSIG)
        if sig_at:
            buf, off, _ = vm._region(sig_at, 1)
            sig = bytes(buf[off:off + local_sig_length(bytes(buf[off:off + 0x10000]))])
        clauses = []
        get_eh = vm.mem_read(vm.mem_read(comp, 4, False) + 4 * self.GET_EH_INFO, 4, False)
        for n in range(read(self.EH_COUNT)):
            at = vm.alloc(24)
            vm.call_ptr(get_eh, [comp, read(self.FTN), n, at])
            clauses.append(struct.unpack("<6I", vm.mem_bytes(at, 24)))
        self.compiled[mrow] = {"il": il, "max_stack": read(self.MAX_STACK), "options": read(self.OPTIONS),
                               "sig": sig, "clauses": clauses}
        return 0


def remove_anti_tamper(path, out, log=print):
    """method bodies an initializer of the module decrypts in its own image at start-up (ConfuserEx's anti-tamper):
    each initializer the module's static constructor calls is run alone on the image as the loader maps it; the
    one that rewrites sections has its sections written back into the file, decrypted, and its call removed (it would
    decrypt them again). Returns the report, or None"""
    asm = dotnet.Assembly(path)
    md = asm.md
    if not md.rows.get(0x02):
        return None
    a, b = dotnet._method_range(md, 0)
    cctor = next((m + 1 for m in range(a, b) if md.string(md.rows[0x06][m][3]) == ".cctor"), None)
    if cctor is None:
        return None
    body = asm.method_body(md.rows[0x06][cctor - 1][0])
    if not body or body[0] is None:
        return None
    ins, _ = decode(body[0])
    for off, op, arg, ln in ins:
        if op != 0x28 or arg >> 24 != 0x06:
            continue
        vm = VM(asm, max_steps=50_000_000)
        vm.cctor_done.add(0)  # the initializer alone, not the module's constructor again
        jit = ClrJit(vm)
        failed = None
        try:
            vm.call_def(arg & 0xFFFFFF, [])
        except ERRORS as e:
            failed = e
        if vm.mem is None or not vm.mem_dirty:
            continue
        with open(path, "rb") as f:
            data = bytearray(f.read())
        sections, written = [], []
        for s in asm.pe.sections:
            n = min(s.rawsize, max(s.vsize, s.rawsize))
            if any(s.rva <= o < s.rva + n for o in vm.mem_dirty):
                data[s.raw:s.raw + n] = vm.mem[s.rva:s.rva + n]
                sections.append(s.name)
                written.append(s)
        if not sections:
            continue  # it wrote the headers only (anti-dump): not this one
        call_at = asm.file_offset(body[1]) + off
        data[call_at:call_at + ln] = b"\x00" * ln
        name = md.string(md.rows[0x06][(arg & 0xFFFFFF) - 1][3])
        bodies = None
        if failed is None and jit.hooked():
            # JIT mode: the initializer hooked compileMethod; the runtime compiling each method through it hands
            # the JIT the real bodies
            try:
                bodies = jit.compile_all()
            except ERRORS as e:
                failed = e
        if bodies:
            _write_jit_bodies(asm, data, {"bodies": bodies}, out)
            log(f"  {len(bodies)} method bodies restored by compiling the methods through the initializer's hook "
                f"on clrjit's compileMethod, the initializer's call removed")
            return {"out": out, "sections": sections, "initializer": name, "bytes": len(vm.mem_dirty),
                    "mode": "jit", "via": "hook", "methods": len(bodies)}
        if failed is not None:
            # the hook could not be run: the table it reads, decrypted in the section the initializer wrote
            table = None
            for s in written:
                table = _jit_bodies(asm, vm.mem, s)
                if table:
                    break
            if table:
                _write_jit_bodies(asm, data, table, out)
                log(f"  {len(table['bodies'])} method bodies restored from the encrypted table in {s.name!r} (the "
                    f"hook could not be run: {failed}; per-token keys, layout {table['layout']}), the "
                    f"initializer's call removed")
                return {"out": out, "sections": sections, "initializer": name, "bytes": len(vm.mem_dirty),
                        "mode": "jit", "via": "table", "methods": len(table["bodies"])}
            continue
        with open(out, "wb") as f:
            f.write(data)
        log(f"  method bodies decrypted in {', '.join(repr(x) for x in sections)} (an initializer run, its call removed)")
        return {"out": out, "sections": sections, "initializer": name, "bytes": len(vm.mem_dirty), "mode": "normal"}
    return None


JIT_FIELDS = ("code", "max_stack", "eh", "locals", "options", "seed")


def _jit_decrypt(words, token, key):
    """a body of ConfuserEx's JIT table: each word xor a state that the plain words advance"""
    state = (token * key) & 0xFFFFFFFF
    counter = state
    out = []
    for w in words:
        p = w ^ state
        out.append(p)
        state = (state + (p ^ counter)) & 0xFFFFFFFF
        counter ^= ((state >> 5) | (state << 27)) & 0xFFFFFFFF
    return out


def _jit_fields(plain, n_words, layout):
    """the body's header read with a field layout, or None when it is not consistent with the body's size"""
    f = dict(zip(layout, plain[:6]))
    code, eh, loc, opt = f["code"], f["eh"], f["locals"], f["options"]
    if not 0 < code < 0x1000000 or eh > 0x10000 or loc > 0x10000 or f["max_stack"] > 0xFFFF:
        return None
    if opt & ~0x98 or bool(opt & 0x08) != bool(eh):
        return None
    size = 24 + code + loc + 24 * eh
    if size + 4 - (size & 3) != n_words * 4:
        return None
    raw = b"".join(struct.pack("<I", w) for w in plain)
    if loc and raw[24 + code] != 0x07:  # LOCAL_SIG
        return None
    f["il"] = raw[24:24 + code]
    f["sig"] = raw[24 + code:24 + code + loc]
    eh_at = 24 + code + loc
    f["clauses"] = [struct.unpack_from("<6I", raw, eh_at + 24 * k) for k in range(eh)]
    return f


def _jit_bodies(asm, mem, sec):
    """ConfuserEx's anti-tamper in JIT mode: the methods' bodies are replaced by `ldnull; throw`, and a hook on
    clrjit's compileMethod hands the JIT the real ones, from a table in a section the initializer decrypts: 16
    random bytes, the count, (token, offset) pairs sorted by token, then per body its length in words and the
    words encrypted with token * a key of the hook (a constant of the injected code). The header's six fields are
    shuffled per build: the layout is the one that fits every body's size, with the key, tried among the
    module's constants. Returns {"bodies": {method row: fields}, "layout"} or None"""
    md = asm.md
    u = sec.rva
    end = sec.rva + max(sec.vsize, sec.rawsize)

    def word(o):
        return struct.unpack_from("<I", mem, o)[0]

    count = word(u + 16)
    methods = len(md.rows.get(0x06, []))
    if not 0 < count <= methods:
        return None
    ptr = u + 20
    entries = []
    for k in range(count):
        tok, rel = word(ptr + 8 * k), word(ptr + 8 * k + 4)
        at = ptr + 4 * rel
        if tok >> 24 != 0x06 or not 0 < tok & 0xFFFFFF <= methods or not ptr <= at < end:
            return None
        n = word(at)
        if at + 4 + 4 * n > end or n < 7:
            return None
        entries.append((tok, [word(at + 4 + 4 * i) for i in range(n)]))
    if [t for t, _ in entries] != sorted(t for t, _ in entries):
        return None
    # the key: a 32-bit constant of the module's own code
    keys = []
    for row in md.rows[0x06]:
        b = asm.method_body(row[0]) if row[0] else None
        if not b or b[0] is None:
            continue
        try:
            ins, _ = decode(b[0])
        except (struct.error, IndexError, KeyError, ValueError):
            continue
        for _, op, a, _ in ins:
            if op == 0x20 and isinstance(a, int) and (a & 0xFFFFFFFF) not in keys:
                keys.append(a & 0xFFFFFFFF)
    import itertools
    layouts = list(itertools.permutations(JIT_FIELDS))
    tok0, words0 = min(entries, key=lambda e: len(e[1]))
    for key in keys:
        plain0 = _jit_decrypt(words0, tok0, key)
        for layout in layouts:
            if not _jit_fields(plain0, len(words0), layout):
                continue
            bodies = {}
            for tok, words in entries:
                f = _jit_fields(_jit_decrypt(words, tok, key), len(words), layout)
                if f is None:
                    break
                try:
                    decode(f["il"])
                except (struct.error, IndexError, KeyError, ValueError):
                    break
                bodies[tok & 0xFFFFFF] = f
            else:
                return {"bodies": bodies, "layout": "/".join(layout), "key": key}
    return None


def _write_jit_bodies(asm, data, jit, out):
    """the restored bodies in a section of their own, their locals' signatures as StandAloneSig rows"""
    from . import cflow
    import os

    def sig_tokens(md):
        md.rows.setdefault(0x11, [])
        index = {bytes(md.blob(r[0])): i for i, r in enumerate(md.rows[0x11], 1)}
        tokens = {}
        for mrow, f in jit["bodies"].items():
            if f["sig"]:
                sig = bytes(f["sig"])
                if sig not in index:
                    md.rows[0x11].append([md.add_blob(sig)])
                    index[sig] = len(md.rows[0x11])
                tokens[mrow] = 0x11000000 | index[sig]
        return tokens

    tokens = sig_tokens(dotnet.Assembly(asm.path).md)
    blob, offsets = bytearray(), {}
    for mrow, f in sorted(jit["bodies"].items()):
        while len(blob) % 4:
            blob.append(0)
        offsets[mrow] = len(blob)
        blob += cflow.fat_body(bytes(f["il"]), f["max_stack"], tokens.get(mrow, 0), f["options"] & 0x10,
                               f["clauses"])
    data, rva = dotnet.add_section(bytes(data), ".jitcode", bytes(blob), 0x60000020)
    tmp = out + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
    asm2 = dotnet.Assembly(tmp)
    assert sig_tokens(asm2.md) == tokens
    for mrow, off in offsets.items():
        asm2.md.rows[0x06][mrow - 1][0] = rva + off
    dotnet.write_metadata(asm2, asm2.md.serialize(), out)
    os.remove(tmp)


ERRORS = (Unsupported, IndexError, KeyError, TypeError, ValueError, ZeroDivisionError, AttributeError, RecursionError,
          struct.error)

# what replaces a decrypted constant: (its length, its encoding)
LOAD_CONST = {
    "string": (5, None),
    "i4": (5, lambda v: b"\x20" + struct.pack("<i", i32(v))),
    "u4": (5, lambda v: b"\x20" + struct.pack("<i", i32(v))),
    "i2": (5, lambda v: b"\x20" + struct.pack("<i", i32(v))),
    "u2": (5, lambda v: b"\x20" + struct.pack("<i", i32(v))),
    "i1": (5, lambda v: b"\x20" + struct.pack("<i", i32(v))),
    "u1": (5, lambda v: b"\x20" + struct.pack("<i", i32(v))),
    "char": (5, lambda v: b"\x20" + struct.pack("<i", i32(v))),
    "bool": (5, lambda v: b"\x20" + struct.pack("<i", i32(v))),
    "i8": (9, lambda v: b"\x21" + struct.pack("<q", i64(v))),
    "u8": (9, lambda v: b"\x21" + struct.pack("<q", i64(v))),
    "r4": (5, lambda v: b"\x22" + struct.pack("<f", v)),
    "r8": (9, lambda v: b"\x23" + struct.pack("<d", v)),
}


def decrypt_strings(path, out, log=print):
    asm = dotnet.Assembly(path)
    md = asm.md
    vm = VM(asm)
    with open(path, "rb") as f:
        data = bytearray(f.read())
    found, patches = [], []
    statics_written = _statics_written(asm)
    decryptor_memo = {}
    for mrow, row in enumerate(md.rows.get(0x06, []), 1):
        body = asm.method_body(row[0])
        if not body or body[0] is None:
            continue
        code, code_rva, header = body
        try:
            ins, targets = decode(code)
        except (struct.error, IndexError):
            continue
        targets |= _handler_bounds(asm, row[0], header, len(code))
        for k, (off, op, arg, ln) in enumerate(ins):
            site = None
            if op == 0x28 and arg >> 24 in (0x06, 0x2B):
                inst = None
                try:
                    if arg >> 24 == 0x2B:
                        # a generic method (ConfuserEx's Get<T>(uint)): its instantiation gives the result's type
                        kind, mdef, inst = vm.member(arg)
                        callee_row = mdef
                    else:
                        callee_row = arg & 0xFFFFFF
                    callee = md.rows[0x06][callee_row - 1]
                    has_this, params, ret = method_sig(md.blob(callee[4]))
                    if inst is not None:
                        ret = inst[int(ret[2:])] if ret.startswith("!!") else ret
                        params = [inst[int(p[2:])] if p.startswith("!!") else p for p in params]
                except (Unsupported, IndexError, ValueError):
                    continue
                # strings; numbers only from generic decoders (a plain function of constants may have effects)
                if has_this or k < len(params) or callee_row == mrow:
                    continue
                if ret != "string" and not ((inst is not None or _relay(asm, callee_row)) and ret in LOAD_CONST):
                    continue
                # (no parameter: a getter per string, as Obfuscar's; the site is the call alone)
                if not params and not _string_getter(asm, callee, statics_written):
                    continue
                # a decryptor, not any function of the program that happens to take constants
                if inst is None and not _decryptor_like(asm, callee_row, decryptor_memo):
                    continue
                vals = []
                for j, t in enumerate(params):
                    c = const_arg(ins, k - len(params) + j, md)
                    if c is None or (c[0] != t and not (t in ("char", "i2", "u2", "u1", "i1", "u4", "bool") and c[0] == "i4")):
                        break
                    vals.append(c[1])
                else:
                    start = ins[k - len(params)][0]
                    site = (start, off + ln,
                            lambda c=callee_row, v=vals, i=inst: vm.call_def(c, list(v), i), ret)
            elif op in (0x9A, 0xA3) and k >= 2:
                # ldsfld string[] f ; ldc.i4 i ; ldelem.ref
                o1, op1, arg1, _ = ins[k - 2]
                c = const_arg(ins, k - 1, md)
                if op1 == 0x7E and arg1 >> 24 == 0x04 and c and c[0] == "i4" and not statics_written.get(arg1 & 0xFFFFFF):
                    def fetch(tok=arg1, i=c[1]):
                        a = vm.ldsfld(tok)
                        if not isinstance(a, Arr) or not 0 <= i < len(a.data):
                            raise Unsupported("array")
                        return a.data[i]
                    site = (o1, off + ln, fetch, "string")
            if site is None:
                continue
            start, end, run, kind = site
            if end - start < LOAD_CONST[kind][0] or any(start < t < end for t in targets):
                continue
            vm.steps = 0
            vm.static_writes = set()
            try:
                value = run()
                # what the program's own code assigns (not a decryptor's cache) must not change behind its back
                if vm.static_writes & {f for f, w in statics_written.items() if w}:
                    continue
            except (Unsupported, IndexError, KeyError, TypeError, ValueError, AttributeError, ZeroDivisionError,
                    RecursionError, struct.error, OverflowError):
                continue
            if kind == "string" and not isinstance(value, str) or \
                    kind != "string" and not isinstance(value, (int, float)):
                continue
            patches.append((asm.file_offset(code_rva) + start, end - start, kind, value))
            found.append({"method": md.string(row[3]), "offset": start, "text": value if kind == "string" else None,
                          "value": value if kind != "string" else None, "type": kind})
    report = {"strings": found, "out": None}
    if not patches:
        return report
    for file_off, length, kind, value in patches:
        if kind == "string":
            code = b"\x72" + struct.pack("<I", 0x70000000 | md.add_user_string(value))
        else:
            code = LOAD_CONST[kind][1](value)
        data[file_off:file_off + length] = code + b"\x00" * (length - len(code))
    tmp = out + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    asm2 = dotnet.Assembly(tmp)
    asm2.md.us = md.us
    if "#US" in asm2.md.streams:
        asm2.md.streams["#US"] = md.us
    dotnet.write_metadata(asm2, asm2.md.serialize(), out)
    import os
    os.remove(tmp)
    report["out"] = out
    log(f"  {len(found)} string(s) decrypted")
    return report


DECODING = {"GetString", "GetBytes", "FromBase64String", "ToCharArray", "BlockCopy", "InitializeArray", "Reverse",
            "get_Chars", "Decompress"}


def _decryptor_like(asm, mrow, memo, depth=0):
    """whether a method (or one it calls) works the way decryptors do: xor, decoding calls, static data"""
    if mrow in memo:
        return memo[mrow]
    memo[mrow] = False
    md = asm.md
    row = md.rows[0x06][mrow - 1]
    body = asm.method_body(row[0]) if row[0] else None
    if not body or body[0] is None:
        return False
    try:
        ins, _ = decode(body[0])
    except (struct.error, IndexError):
        return False
    ok = False
    ops = {op for _, op, _, _ in ins}
    # xor on data (array elements: chars, bytes, words), not a dispatcher's xor on its state
    if 0x61 in ops and ops & (set(range(0x90, 0x9B)) | set(range(0x9B, 0xA5)) | {0x8F}):
        ok = True
    for _, op, arg, _ in ins:
        if ok:
            break
        if op in (0x28, 0x6F, 0x73):
            if arg >> 24 == 0x0A and md.string(md.rows[0x0A][(arg & 0xFFFFFF) - 1][1]) in DECODING:
                ok = True
            elif arg >> 24 == 0x06 and depth < 2 and _decryptor_like(asm, arg & 0xFFFFFF, memo, depth + 1):
                ok = True
            elif arg >> 24 == 0x2B and _generic_decoder(asm, arg):
                ok = True  # a relay to a generic decoder (ConfuserEx's reference proxies in front of Get<T>)
        if ok:
            break
    memo[mrow] = ok
    return ok


def _generic_decoder(asm, token):
    """whether a MethodSpec instantiates a static T M<T>(uint / int) that reads static data (ConfuserEx's Get<T>)"""
    md = asm.md
    mtab, midx = md.coded("MethodDefOrRef", md.rows[0x2B][(token & 0xFFFFFF) - 1][0])
    if mtab != 0x06:
        return False
    row = md.rows[0x06][midx - 1]
    try:
        _, params, ret = method_sig(md.blob(row[4]))
        body = asm.method_body(row[0])
        ops = {op for _, op, _, _ in decode(body[0])[0]} if body and body[0] else set()
    except (Unsupported, struct.error, IndexError):
        return False
    return ret.startswith("!!") and params in (["u4"], ["i4"]) and 0x7E in ops


def _relay(asm, mrow):
    """whether a small method only passes its arguments on to a generic decoder (a reference proxy)"""
    md = asm.md
    body = asm.method_body(md.rows[0x06][mrow - 1][0])
    if not body or body[0] is None:
        return False
    try:
        ins, _ = decode(body[0])
    except (struct.error, IndexError):
        return False
    return len(ins) <= 12 and any(op == 0x28 and a >> 24 == 0x2B and _generic_decoder(asm, a) for _, op, a, _ in ins)


def _string_getter(asm, row, statics_written):
    """whether a parameterless static method returning a string computes it from static data (a decryptor's
    getter) rather than from the program's state: no instance fields, calls outside the assembly only to decoding
    methods, and the static fields it reads assigned nowhere but in static constructors"""
    body = asm.method_body(row[0])
    if not body or body[0] is None:
        return False
    try:
        ins, _ = decode(body[0])
    except (struct.error, IndexError):
        return False
    if len(ins) > 400:
        return False
    for _, op, arg, _ in ins:
        if op in (0x7B, 0x7C, 0x7D):
            return False
        if op in (0x28, 0x6F, 0x73) and arg >> 24 == 0x0A and not _decoding_call(asm, arg):
            return False
        if op == 0x7E and arg >> 24 == 0x04 and statics_written.get(arg & 0xFFFFFF):
            return False
    return any(op in (0x7E, 0x72) for _, op, _, _ in ins)


def _decoding_call(asm, token):
    md = asm.md
    row = md.rows[0x0A][(token & 0xFFFFFF) - 1]
    tab, idx = md.coded("MemberRefParent", row[0])
    name = md.string(row[1])
    if tab != 0x01:
        return False
    r = md.rows[0x01][idx - 1]
    tname = f"{md.string(r[2])}.{md.string(r[1])}"
    return (tname, name, len(method_sig(md.blob(row[2]))[1])) in BCL or \
        (tname in ("System.String", "System.Text.StringBuilder") and name == ".ctor")


def _statics_written(asm):
    """static fields assigned outside their type's static constructor"""
    md = asm.md
    vm_owner = {}
    for t in range(len(md.rows.get(0x02, []))):
        a, b = dotnet._method_range(md, t)
        for m in range(a, b):
            vm_owner[m + 1] = t
    field_owner = {}
    for t in range(len(md.rows.get(0x02, []))):
        a, b = dotnet._field_range(md, t)
        for f in range(a, b):
            field_owner[f + 1] = t
    written = {}
    for mrow, row in enumerate(md.rows.get(0x06, []), 1):
        body = asm.method_body(row[0])
        if not body or body[0] is None:
            continue
        try:
            ins, _ = decode(body[0])
        except (struct.error, IndexError):
            continue
        is_cctor = md.string(row[3]) == ".cctor"
        for _, op, arg, _ in ins:
            if op in (0x80, 0x7F) and arg >> 24 == 0x04:
                f = arg & 0xFFFFFF
                if not (is_cctor and field_owner.get(f) == vm_owner.get(mrow)):
                    written[f] = True
    return written


def _handler_bounds(asm, rva, header, code_len):
    """the offsets exception clauses start and end at (no site may straddle them)"""
    if header.get("tiny") or not header.get("more"):
        return set()
    head = asm.pe.read(rva, 12)
    hsize = (struct.unpack_from("<H", head)[0] >> 12) * 4
    pos = rva + hsize + code_len
    pos = (pos + 3) & ~3
    out = set()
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
                _, to, tl, ho, hl = struct.unpack_from("<IIIII", asm.pe.read(pos + 4 + 24 * i, 20))
            else:
                _, to, tl, ho, hl = struct.unpack_from("<HHBHB", asm.pe.read(pos + 4 + 12 * i, 8))
            out |= {to, to + tl, ho, ho + hl}
        if not flags & 0x80:
            break
        pos += size
    return out
