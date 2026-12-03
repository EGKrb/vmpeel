"""A JVM bytecode interpreter for the string decryptors of Java obfuscators: written in Python, it runs a static
method of a class file on constant arguments and returns its result. Nothing of the program reaches a real JVM:
only bytecode instructions and a whitelist of JDK methods on strings, arrays, string builders, stack traces
(through which decryptors key themselves on their caller), Base64 and charsets are implemented; anything else
stops the run (Unsupported) and the call site is left as it was.
"""

import base64
import struct


class Unsupported(Exception):
    pass


MASK32, MASK64 = 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF


def i32(v):
    v &= MASK32
    return v - (1 << 32) if v & 0x80000000 else v


class JLong(int):
    """a long: one stack slot here, two for the JVM (pop2 / dup2 tell them apart)"""


class JDouble(float):
    """a double (see JLong)"""


def i64(v):
    v &= MASK64
    return JLong(v - (1 << 64) if v & (1 << 63) else v)


def is_wide(v):
    return isinstance(v, (JLong, JDouble))


def jdiv(a, b):
    if b == 0:
        raise Unsupported("division by zero (ArithmeticException)")
    q = abs(a) // abs(b)
    return q if (a < 0) == (b < 0) else -q


def jrem(a, b):
    if b == 0:
        raise Unsupported("division by zero (ArithmeticException)")
    return a - jdiv(a, b) * b


class JArray:
    __slots__ = ("kind", "data")

    def __init__(self, kind, data):
        self.kind, self.data = kind, data


class JObject:
    __slots__ = ("cls", "fields")

    def __init__(self, cls, fields=None):
        self.cls, self.fields = cls, fields if fields is not None else {}


class Frame:
    __slots__ = ("cls", "method")

    def __init__(self, cls, method):
        self.cls, self.method = cls, method


def mutf8_decode(b):
    """Java's modified UTF-8"""
    out, i = [], 0
    while i < len(b):
        c = b[i]
        if c < 0x80:
            out.append(c)
            i += 1
        elif c & 0xE0 == 0xC0:
            out.append(((c & 0x1F) << 6) | (b[i + 1] & 0x3F))
            i += 2
        else:
            out.append(((c & 0x0F) << 12) | ((b[i + 1] & 0x3F) << 6) | (b[i + 2] & 0x3F))
            i += 3
    # UTF-16 code units, as Java strings are
    return "".join(map(chr, out))


def mutf8_encode(s):
    out = bytearray()
    for ch in s:
        for c in ([ord(ch)] if ord(ch) < 0x10000 else
                  [0xD800 + ((ord(ch) - 0x10000) >> 10), 0xDC00 + ((ord(ch) - 0x10000) & 0x3FF)]):
            if 0 < c < 0x80:
                out.append(c)
            elif c < 0x800:
                out += bytes([0xC0 | (c >> 6), 0x80 | (c & 0x3F)])
            else:
                out += bytes([0xE0 | (c >> 12), 0x80 | ((c >> 6) & 0x3F), 0x80 | (c & 0x3F)])
    return bytes(out)


def jstr_units(s):
    """a Python string as Java's UTF-16 code units (strings here hold one unit per character)"""
    return s


def args_of(desc):
    """the argument types of a method descriptor: ['I', 'Ljava/lang/String;', '[C', ...] and the return type"""
    i, out = 1, []
    while desc[i] != ")":
        j = i
        while desc[j] == "[":
            j += 1
        if desc[j] == "L":
            j = desc.index(";", j)
        out.append(desc[i:j + 1])
        i = j + 1
    return out, desc[i + 1:]


def wide(t):
    return t in ("J", "D")


CHARSETS = {"UTF-8": "utf-8", "UTF8": "utf-8", "ISO-8859-1": "latin-1", "US-ASCII": "ascii", "UTF-16LE": "utf-16-le",
            "UTF-16BE": "utf-16-be", "UTF-16": "utf-16"}


def _bytes(arr):
    return bytes(b & 0xFF for b in arr.data)


def _barr(data):
    return JArray("B", [b - 256 if b > 127 else b for b in data])


def _charset(v):
    name = v.fields.get("name") if isinstance(v, JObject) else v
    enc = CHARSETS.get(str(name).upper())
    if not enc:
        raise Unsupported(f"charset {name}")
    return enc


def _decode(arr, enc):
    s = _bytes(arr).decode(enc, "replace")
    return "".join(c if ord(c) < 0x10000 else chr(0xD800 + ((ord(c) - 0x10000) >> 10)) +
                   chr(0xDC00 + ((ord(c) - 0x10000) & 0x3FF)) for c in s)


def _encode(s, enc):
    return _barr(s.encode(enc, "surrogatepass" if enc.startswith("utf") else "replace"))


class StringBuilder(JObject):
    def __init__(self, cls):
        super().__init__(cls)
        self.chars = []


class VM:
    """runs static methods of the classes it is given (name -> ClassFile of java.py)"""

    def __init__(self, classes, max_steps=2_000_000):
        self.classes = classes
        self.statics = {}       # class -> {field: value}
        self.initialized = {}   # class -> True (done) / False (failed, partial)
        self.max_steps = max_steps
        self.steps = 0
        self.frames = []
        self.natives = self._natives()

    # ---- the entry ----
    def call(self, cls, name, desc, args, caller=None):
        """the result of cls.name(desc)(*args); caller = (class, method) of the call site, for stack traces"""
        self.steps = 0
        self.frames = [Frame(*caller)] if caller else []
        return self.invoke(cls, name, desc, list(args))

    def invoke(self, cls, name, desc, args):
        c = self.classes.get(cls)
        key = f"{cls}.{name}{desc}"
        if key in self.natives:
            return self.natives[key](*args)
        if c is None:
            raise Unsupported(f"call to {key}")
        m = c.find_method(name, desc)
        if m is None or m.code is None:
            raise Unsupported(f"no code for {key}")
        self.ensure_init(cls)
        self.frames.append(Frame(cls, name))
        if len(self.frames) > 64:
            raise Unsupported("recursion")
        try:
            return self.run(c, m, args)
        finally:
            self.frames.pop()

    def ensure_init(self, cls):
        if cls in self.initialized or cls not in self.classes:
            return
        self.initialized[cls] = True
        self.statics.setdefault(cls, {})
        c = self.classes[cls]
        for f in c.fields:
            if f.access & 0x8 and f.constant is not None:
                self.statics[cls][f.name] = f.constant
        m = c.find_method("<clinit>", "()V")
        if m is not None and m.code is not None:
            saved = self.frames, self.steps
            self.frames = [Frame(cls, "<clinit>")]
            self.steps = 0
            try:
                self.run(c, m, [])
            except Unsupported:
                # what it set before it stopped stays (obfuscators decrypt their strings first)
                self.initialized[cls] = False
            finally:
                self.frames, self.steps = saved

    def getstatic(self, cls, name):
        self.ensure_init(cls)
        st = self.statics.get(cls, {})
        if name not in st:
            raise Unsupported(f"static {cls}.{name}")
        return st[name]

    # ---- the interpreter ----
    def run(self, c, m, args):
        code = m.code
        cp = c.cp
        local = [None] * max(m.max_locals, 1)
        k = 0
        for a, t in zip(args, args_of(m.desc)[0]):
            local[k] = a
            k += 2 if wide(t) else 1
        stack = []
        push, pop = stack.append, stack.pop
        pc = 0
        while True:
            self.steps += 1
            if self.steps > self.max_steps:
                raise Unsupported("step limit")
            op = code[pc]
            if op == 0x00:
                pc += 1
            elif op == 0x01:
                push(None); pc += 1
            elif 0x02 <= op <= 0x08:
                push(op - 3); pc += 1
            elif op in (0x09, 0x0A):
                push(JLong(op - 0x09)); pc += 1
            elif 0x0B <= op <= 0x0D:
                push(float(op - 0x0B)); pc += 1
            elif op in (0x0E, 0x0F):
                push(JDouble(op - 0x0E)); pc += 1
            elif op == 0x10:
                push(struct.unpack_from(">b", code, pc + 1)[0]); pc += 2
            elif op == 0x11:
                push(struct.unpack_from(">h", code, pc + 1)[0]); pc += 3
            elif op in (0x12, 0x13, 0x14):
                idx = code[pc + 1] if op == 0x12 else struct.unpack_from(">H", code, pc + 1)[0]
                push(self.constant(c, idx)); pc += 2 if op == 0x12 else 3
            elif 0x15 <= op <= 0x19:
                push(local[code[pc + 1]]); pc += 2
            elif 0x1A <= op <= 0x2D:
                push(local[(op - 0x1A) % 4]); pc += 1
            elif 0x2E <= op <= 0x35:
                i, arr = pop(), pop()
                if arr is None:
                    raise Unsupported("null array")
                if not 0 <= i < len(arr.data):
                    raise Unsupported("array index out of bounds")
                push(arr.data[i]); pc += 1
            elif 0x36 <= op <= 0x3A:
                local[code[pc + 1]] = pop(); pc += 2
            elif 0x3B <= op <= 0x4E:
                local[(op - 0x3B) % 4] = pop(); pc += 1
            elif 0x4F <= op <= 0x56:
                v, i, arr = pop(), pop(), pop()
                if arr is None or not 0 <= i < len(arr.data):
                    raise Unsupported("array store out of bounds")
                if op == 0x54:
                    v = ((v + 128) & 0xFF) - 128 if isinstance(v, int) else v
                elif op == 0x55:
                    v &= 0xFFFF
                elif op == 0x56:
                    v = ((v + 0x8000) & 0xFFFF) - 0x8000
                arr.data[i] = v; pc += 1
            elif op == 0x57:
                pop(); pc += 1
            elif op == 0x58:
                # pop2: one wide value or two narrow ones
                if not is_wide(pop()):
                    pop()
                pc += 1
            elif op == 0x59:
                push(stack[-1]); pc += 1
            elif op == 0x5A:
                v1, v2 = pop(), pop(); push(v1); push(v2); push(v1); pc += 1
            elif op == 0x5B:
                v1, v2 = pop(), pop()
                if is_wide(v2):
                    push(v1); push(v2); push(v1)
                else:
                    v3 = pop(); push(v1); push(v3); push(v2); push(v1)
                pc += 1
            elif op == 0x5C:
                if is_wide(stack[-1]):
                    push(stack[-1])
                else:
                    stack.extend(stack[-2:])
                pc += 1
            elif op == 0x5D:
                v1 = pop()
                if is_wide(v1):
                    v2 = pop(); push(v1); push(v2); push(v1)
                else:
                    v2, v3 = pop(), pop(); push(v2); push(v1); push(v3); push(v2); push(v1)
                pc += 1
            elif op == 0x5E:
                raise Unsupported("dup2_x2")
            elif op == 0x5F:
                v1, v2 = pop(), pop(); push(v1); push(v2); pc += 1
            elif 0x60 <= op <= 0x83:
                pc = self.arith(op, stack, pc)
            elif op == 0x84:
                local[code[pc + 1]] = i32(local[code[pc + 1]] + struct.unpack_from(">b", code, pc + 2)[0]); pc += 3
            elif 0x85 <= op <= 0x93:
                v = pop()
                if op == 0x85:
                    v = JLong(v)
                elif op in (0x86, 0x89, 0x90):
                    v = float(v)
                elif op in (0x87, 0x8A, 0x8D):
                    v = JDouble(v)
                elif op == 0x88:
                    v = i32(v)
                elif op in (0x8B, 0x8E):
                    v = i32(max(-2 ** 31, min(2 ** 31 - 1, int(v)))) if v == v else 0
                elif op in (0x8C, 0x8F):
                    v = i64(max(-2 ** 63, min(2 ** 63 - 1, int(v)))) if v == v else JLong(0)
                elif op == 0x91:
                    v = ((v + 128) & 0xFF) - 128
                elif op == 0x92:
                    v &= 0xFFFF
                elif op == 0x93:
                    v = ((v + 0x8000) & 0xFFFF) - 0x8000
                push(v); pc += 1
            elif 0x94 <= op <= 0x98:
                b, a = pop(), pop()
                if op in (0x95, 0x97) and (a != a or b != b):
                    push(-1)
                elif op in (0x96, 0x98) and (a != a or b != b):
                    push(1)
                else:
                    push((a > b) - (a < b))
                pc += 1
            elif 0x99 <= op <= 0xA6 or op in (0xC6, 0xC7):
                off = struct.unpack_from(">h", code, pc + 1)[0]
                if op <= 0x9E:
                    v = pop()
                    t = (v == 0, v != 0, v < 0, v >= 0, v > 0, v <= 0)[op - 0x99]
                elif op <= 0xA4:
                    b, a = pop(), pop()
                    t = (a == b, a != b, a < b, a >= b, a > b, a <= b)[op - 0x9F]
                elif op <= 0xA6:
                    b, a = pop(), pop()
                    t = (a is b) if op == 0xA5 else (a is not b)
                else:
                    v = pop()
                    t = (v is None) if op == 0xC6 else (v is not None)
                pc = pc + off if t else pc + 3
            elif op == 0xA7:
                pc += struct.unpack_from(">h", code, pc + 1)[0]
            elif op == 0xC8:
                pc += struct.unpack_from(">i", code, pc + 1)[0]
            elif op == 0xAA:
                base = pc
                p = (pc + 4) & ~3
                default, low, high = struct.unpack_from(">iii", code, p)
                v = pop()
                if low <= v <= high:
                    pc = base + struct.unpack_from(">i", code, p + 12 + 4 * (v - low))[0]
                else:
                    pc = base + default
            elif op == 0xAB:
                base = pc
                p = (pc + 4) & ~3
                default, n = struct.unpack_from(">ii", code, p)
                v = pop()
                pc = base + default
                for j in range(n):
                    key, off = struct.unpack_from(">ii", code, p + 8 + 8 * j)
                    if key == v:
                        pc = base + off
                        break
            elif 0xAC <= op <= 0xB0:
                return pop()
            elif op == 0xB1:
                return None
            elif op == 0xB2:
                cls, name, desc = c.ref(struct.unpack_from(">H", code, pc + 1)[0])
                push(self.static_value(cls, name, desc)); pc += 3
            elif op == 0xB3:
                cls, name, desc = c.ref(struct.unpack_from(">H", code, pc + 1)[0])
                if cls not in self.classes:
                    raise Unsupported(f"putstatic {cls}.{name}")
                self.ensure_init(cls)
                self.statics.setdefault(cls, {})[name] = pop(); pc += 3
            elif op == 0xB4:
                cls, name, desc = c.ref(struct.unpack_from(">H", code, pc + 1)[0])
                obj = pop()
                if not isinstance(obj, JObject) or name not in obj.fields:
                    raise Unsupported(f"getfield {cls}.{name}")
                push(obj.fields[name]); pc += 3
            elif op == 0xB5:
                cls, name, desc = c.ref(struct.unpack_from(">H", code, pc + 1)[0])
                v, obj = pop(), pop()
                if not isinstance(obj, JObject) or obj.cls not in self.classes:
                    raise Unsupported(f"putfield {cls}.{name}")
                obj.fields[name] = v; pc += 3
            elif op in (0xB6, 0xB7, 0xB8, 0xB9):
                cls, name, desc = c.ref(struct.unpack_from(">H", code, pc + 1)[0])
                n = len(args_of(desc)[0])
                a = [pop() for _ in range(n)][::-1]
                if op != 0xB8:
                    a = [pop()] + a
                r = self.call_method(op, cls, name, desc, a)
                if op == 0xB7 and name == "<init>" and cls == "java/lang/String":
                    # the String placeholder is now its text, wherever it was copied
                    obj, text = a[0], a[0].fields["value"]
                    stack[:] = [text if x is obj else x for x in stack]
                    local[:] = [text if x is obj else x for x in local]
                elif args_of(desc)[1] != "V":
                    push(r)
                pc += 5 if op == 0xB9 else 3
            elif op == 0xBA:
                idx = struct.unpack_from(">H", code, pc + 1)[0]
                push(self.indy(c, idx, stack)); pc += 5
            elif op == 0xBB:
                cls = c.class_name(struct.unpack_from(">H", code, pc + 1)[0])
                push(self.new(cls)); pc += 3
            elif op == 0xBC:
                n = pop()
                if not 0 <= n <= 1 << 24:
                    raise Unsupported("array size")
                kind = {4: "Z", 5: "C", 6: "F", 7: "D", 8: "B", 9: "S", 10: "I", 11: "J"}[code[pc + 1]]
                push(JArray(kind, [0.0 if kind in "FD" else 0] * n)); pc += 2
            elif op == 0xBD:
                n = pop()
                if not 0 <= n <= 1 << 24:
                    raise Unsupported("array size")
                push(JArray("L", [None] * n)); pc += 3
            elif op == 0xBE:
                arr = pop()
                if arr is None:
                    raise Unsupported("null array")
                push(len(arr.data)); pc += 1
            elif op == 0xBF:
                raise Unsupported("athrow")
            elif op == 0xC0:
                pc += 3
            elif op == 0xC1:
                cls = c.class_name(struct.unpack_from(">H", code, pc + 1)[0])
                v = pop()
                push(int(isinstance(v, str) and cls in ("java/lang/String", "java/lang/Object")
                         or isinstance(v, JObject) and v.cls == cls)); pc += 3
            elif op in (0xC2, 0xC3):
                pop(); pc += 1
            elif op == 0xC4:
                sub = code[pc + 1]
                idx = struct.unpack_from(">H", code, pc + 2)[0]
                if sub == 0x84:
                    local[idx] = i32(local[idx] + struct.unpack_from(">h", code, pc + 4)[0]); pc += 6
                elif 0x15 <= sub <= 0x19:
                    push(local[idx]); pc += 4
                elif 0x36 <= sub <= 0x3A:
                    local[idx] = pop(); pc += 4
                else:
                    raise Unsupported("wide")
            elif op == 0xC5:
                raise Unsupported("multianewarray")
            else:
                raise Unsupported(f"opcode {op:#x}")

    def arith(self, op, stack, pc):
        b = stack.pop()
        if op in (0x74, 0x75, 0x76, 0x77):  # neg
            stack.append(i32(-b) if op == 0x74 else i64(-b) if op == 0x75 else JDouble(-b) if op == 0x77 else -b)
            return pc + 1
        a = stack.pop()
        base = (op - 0x60) // 4
        kind = (op - 0x60) % 4  # i l f d
        if op >= 0x78:
            # shifts and bitwise
            if op <= 0x7D:
                which = (op - 0x78) // 2
                if op % 2 == 0:  # int
                    s = b & 31
                    r = (a << s, a >> s, (a & MASK32) >> s)[which]
                    stack.append(i32(r))
                else:
                    s = b & 63
                    r = (a << s, a >> s, (a & MASK64) >> s)[which]
                    stack.append(i64(r))
            else:
                which = (op - 0x7E) // 2
                r = (a & b, a | b, a ^ b)[which]
                stack.append(i32(r) if op % 2 == 0 else i64(r))
            return pc + 1
        if kind in (2, 3):
            if base == 0:
                r = a + b
            elif base == 1:
                r = a - b
            elif base == 2:
                r = a * b
            elif base == 3:
                r = a / b if b else float("inf") if a > 0 else float("-inf") if a < 0 else float("nan")
            else:
                import math
                r = math.fmod(a, b) if b else float("nan")
            stack.append(JDouble(r) if kind == 3 else r)
            return pc + 1
        fix = i32 if kind == 0 else i64
        if base == 0:
            r = a + b
        elif base == 1:
            r = a - b
        elif base == 2:
            r = a * b
        elif base == 3:
            r = jdiv(a, b)
        else:
            r = jrem(a, b)
        stack.append(fix(r))
        return pc + 1

    def constant(self, c, idx):
        tag, v = c.cp[idx]
        if tag == 8:
            return c.utf8(v)
        if tag in (3, 4):
            return v
        if tag == 5:
            return JLong(v)
        if tag == 6:
            return JDouble(v)
        if tag == 7:
            return JObject("java/lang/Class", {"name": c.utf8(v)})
        raise Unsupported(f"constant tag {tag}")

    def static_value(self, cls, name, desc):
        if cls == "java/nio/charset/StandardCharsets":
            return JObject("java/nio/charset/Charset", {"name": name.replace("_", "-")})
        if cls in self.classes:
            return self.getstatic(cls, name)
        raise Unsupported(f"getstatic {cls}.{name}")

    def new(self, cls):
        if cls in ("java/lang/StringBuilder", "java/lang/StringBuffer"):
            return StringBuilder(cls)
        if cls in ("java/lang/Exception", "java/lang/Throwable", "java/lang/RuntimeException", "java/lang/Error"):
            # its stack trace: where it is created, then the callers
            return JObject(cls, {"trace": [(f.cls, f.method) for f in reversed(self.frames)]})
        if cls == "java/lang/String":
            return JObject(cls, {"pending": True})
        if cls in self.classes:
            return JObject(cls)
        raise Unsupported(f"new {cls}")

    def indy(self, c, idx, stack):
        bsm_index, name, desc = c.indy(idx)
        handle, bsm_args = c.bootstrap(bsm_index)
        if not (handle[0] == "java/lang/invoke/StringConcatFactory" and handle[1] == "makeConcatWithConstants"):
            raise Unsupported(f"invokedynamic {handle[0]}.{handle[1]}")
        types, _ = args_of(desc)
        vals = [stack.pop() for _ in types][::-1]
        recipe = c.constant_value(bsm_args[0])
        consts = [c.constant_value(a) for a in bsm_args[1:]]
        out, vi, ci = [], 0, 0
        for ch in recipe:
            if ch == "\x01":
                out.append(self.to_string(vals[vi], types[vi])); vi += 1
            elif ch == "\x02":
                out.append(str(consts[ci])); ci += 1
            else:
                out.append(ch)
        return "".join(out)

    def to_string(self, v, t="Ljava/lang/Object;"):
        if v is None:
            return "null"
        if t == "C":
            return chr(v)
        if t == "Z":
            return "true" if v else "false"
        if isinstance(v, str):
            return v
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, int):
            return str(v)
        if isinstance(v, StringBuilder):
            return "".join(v.chars)
        raise Unsupported("toString of an object")

    def call_method(self, op, cls, name, desc, a):
        key = f"{cls}.{name}{desc}"
        if key in self.natives:
            return self.natives[key](*a)
        # the same methods through StringBuffer, through Object / CharSequence receivers
        if op != 0xB8 and a and isinstance(a[0], str):
            alt = f"java/lang/String.{name}{desc}"
            if alt in self.natives:
                return self.natives[alt](*a)
        if op != 0xB8 and a and isinstance(a[0], StringBuilder):
            alt = f"java/lang/StringBuilder.{name}{desc}".replace("Ljava/lang/StringBuffer;", "Ljava/lang/StringBuilder;")
            if alt in self.natives:
                return self.natives[alt](*a)
        if op == 0xB7 and name == "<init>":
            obj = a[0]
            if isinstance(obj, JObject) and obj.cls in self.classes:
                return self.invoke(obj.cls, name, desc, a)
            if cls == "java/lang/Object":
                return None
            raise Unsupported(f"constructor {key}")
        if op == 0xB8:
            return self.invoke(cls, name, desc, a)
        if a and isinstance(a[0], JObject) and a[0].cls in self.classes:
            return self.invoke(a[0].cls, name, desc, a)
        raise Unsupported(f"call to {key}")

    # ---- the JDK methods decryptors use ----
    def _natives(self):
        S = "java/lang/String."
        SB = "java/lang/StringBuilder."
        n = {}

        def string_init(obj, *args):
            raise Unsupported("String constructor out of place")
        n[S + "length()I"] = lambda s: len(s)
        n[S + "charAt(I)C"] = lambda s, i: ord(s[i]) if 0 <= i < len(s) else self._oob()
        n[S + "toCharArray()[C"] = lambda s: JArray("C", [ord(ch) for ch in s])
        n[S + "intern()Ljava/lang/String;"] = lambda s: s
        n[S + "toString()Ljava/lang/String;"] = lambda s: s
        n[S + "hashCode()I"] = lambda s: i32(sum(ord(ch) * pow(31, len(s) - 1 - k, 1 << 32) for k, ch in enumerate(s)))
        n[S + "equals(Ljava/lang/Object;)Z"] = lambda s, o: int(s == o)
        n[S + "concat(Ljava/lang/String;)Ljava/lang/String;"] = lambda s, o: s + o
        n[S + "substring(I)Ljava/lang/String;"] = lambda s, i: s[i:]
        n[S + "substring(II)Ljava/lang/String;"] = lambda s, i, j: s[i:j]
        n[S + "indexOf(I)I"] = lambda s, c: s.find(chr(c))
        n[S + "indexOf(Ljava/lang/String;)I"] = lambda s, o: s.find(o)
        n[S + "trim()Ljava/lang/String;"] = lambda s: s.strip(" \t\n\r\x0b\x0c\x00")
        n[S + "replace(CC)Ljava/lang/String;"] = lambda s, a, b: s.replace(chr(a), chr(b))
        n[S + "getBytes()[B"] = lambda s: _encode(s, "utf-8")
        n[S + "getBytes(Ljava/lang/String;)[B"] = lambda s, cs: _encode(s, _charset(cs))
        n[S + "getBytes(Ljava/nio/charset/Charset;)[B"] = lambda s, cs: _encode(s, _charset(cs))
        n[S + "valueOf([C)Ljava/lang/String;"] = lambda arr: "".join(map(chr, arr.data))
        n[S + "valueOf(C)Ljava/lang/String;"] = lambda ch: chr(ch)
        n[S + "valueOf(I)Ljava/lang/String;"] = lambda v: str(v)
        n[S + "valueOf(Ljava/lang/Object;)Ljava/lang/String;"] = lambda v: self.to_string(v)
        n[S + "copyValueOf([C)Ljava/lang/String;"] = lambda arr: "".join(map(chr, arr.data))
        n[S + "isEmpty()Z"] = lambda s: int(not s)
        for d in ("([C)V", "([CII)V", "([B)V", "([BLjava/lang/String;)V", "([BLjava/nio/charset/Charset;)V",
                  "(Ljava/lang/String;)V", "([BI)V", "([III)V"):
            n[S + "<init>" + d] = self._string_ctor(d)
        n[SB + "<init>()V"] = lambda sb: None
        n[SB + "<init>(I)V"] = lambda sb, cap: None
        n[SB + "<init>(Ljava/lang/String;)V"] = lambda sb, s: sb.chars.extend(s) or None
        n[SB + "append(C)Ljava/lang/StringBuilder;"] = lambda sb, ch: sb.chars.append(chr(ch)) or sb
        n[SB + "append(I)Ljava/lang/StringBuilder;"] = lambda sb, v: sb.chars.extend(str(v)) or sb
        n[SB + "append(J)Ljava/lang/StringBuilder;"] = lambda sb, v: sb.chars.extend(str(v)) or sb
        n[SB + "append(Ljava/lang/String;)Ljava/lang/StringBuilder;"] = \
            lambda sb, s: sb.chars.extend("null" if s is None else s) or sb
        n[SB + "append(Ljava/lang/Object;)Ljava/lang/StringBuilder;"] = \
            lambda sb, o: sb.chars.extend(self.to_string(o)) or sb
        n[SB + "append([C)Ljava/lang/StringBuilder;"] = lambda sb, arr: sb.chars.extend(map(chr, arr.data)) or sb
        n[SB + "append(Ljava/lang/CharSequence;)Ljava/lang/StringBuilder;"] = \
            lambda sb, s: sb.chars.extend(self.to_string(s)) or sb
        n[SB + "toString()Ljava/lang/String;"] = lambda sb: "".join(sb.chars)
        n[SB + "length()I"] = lambda sb: len(sb.chars)
        n[SB + "charAt(I)C"] = lambda sb, i: ord(sb.chars[i])
        n[SB + "setCharAt(IC)V"] = lambda sb, i, ch: sb.chars.__setitem__(i, chr(ch))
        n[SB + "setLength(I)V"] = lambda sb, k: sb.chars.__delitem__(slice(k, None)) if k <= len(sb.chars) else \
            sb.chars.extend("\0" * (k - len(sb.chars)))
        n[SB + "reverse()Ljava/lang/StringBuilder;"] = lambda sb: sb.chars.reverse() or sb
        n[SB + "insert(IC)Ljava/lang/StringBuilder;"] = lambda sb, i, ch: sb.chars.insert(i, chr(ch)) or sb
        n[SB + "insert(ILjava/lang/String;)Ljava/lang/StringBuilder;"] = \
            lambda sb, i, s: sb.chars.__setitem__(slice(i, i), list(s)) or sb
        for k in list(n):
            if k.startswith(SB):
                n[k.replace("StringBuilder", "StringBuffer")] = n[k]
        for exc in ("java/lang/Exception", "java/lang/Throwable", "java/lang/RuntimeException", "java/lang/Error"):
            n[exc + ".<init>()V"] = lambda e: None
            n[exc + ".getStackTrace()[Ljava/lang/StackTraceElement;"] = \
                lambda e: JArray("L", [JObject("java/lang/StackTraceElement", {"cls": c, "method": m})
                                       for c, m in e.fields["trace"]])
        n["java/lang/Thread.currentThread()Ljava/lang/Thread;"] = lambda: JObject("java/lang/Thread")
        n["java/lang/Thread.getStackTrace()[Ljava/lang/StackTraceElement;"] = \
            lambda t: JArray("L", [JObject("java/lang/StackTraceElement", {"cls": "java/lang/Thread",
                                                                            "method": "getStackTrace"})] +
                             [JObject("java/lang/StackTraceElement", {"cls": f.cls, "method": f.method})
                              for f in reversed(self.frames)])
        n["java/lang/StackTraceElement.getClassName()Ljava/lang/String;"] = lambda e: e.fields["cls"].replace("/", ".")
        n["java/lang/StackTraceElement.getMethodName()Ljava/lang/String;"] = lambda e: e.fields["method"]
        n["java/lang/Object.<init>()V"] = lambda o: None
        n["java/lang/Integer.parseInt(Ljava/lang/String;)I"] = lambda s: i32(int(s))
        n["java/lang/Integer.parseInt(Ljava/lang/String;I)I"] = lambda s, r: i32(int(s, r))
        n["java/lang/Integer.valueOf(I)Ljava/lang/Integer;"] = lambda v: v
        n["java/lang/Integer.intValue()I"] = lambda v: v
        n["java/lang/Integer.toString(I)Ljava/lang/String;"] = lambda v: str(v)
        n["java/lang/Character.valueOf(C)Ljava/lang/Character;"] = lambda v: v
        n["java/lang/Character.charValue()C"] = lambda v: v
        n["java/lang/Math.abs(I)I"] = lambda v: i32(abs(v))
        n["java/lang/Math.max(II)I"] = max
        n["java/lang/Math.min(II)I"] = min
        n["java/lang/System.arraycopy(Ljava/lang/Object;ILjava/lang/Object;II)V"] = self._arraycopy
        n["java/lang/Class.getName()Ljava/lang/String;"] = lambda k: k.fields["name"].replace("/", ".")
        n["java/lang/Object.getClass()Ljava/lang/Class;"] = \
            lambda o: JObject("java/lang/Class", {"name": "java/lang/String" if isinstance(o, str) else o.cls})
        n["java/util/Base64.getDecoder()Ljava/util/Base64$Decoder;"] = lambda: JObject("java/util/Base64$Decoder")
        n["java/util/Base64$Decoder.decode(Ljava/lang/String;)[B"] = lambda d, s: _barr(base64.b64decode(s))
        n["java/util/Base64$Decoder.decode([B)[B"] = lambda d, b: _barr(base64.b64decode(_bytes(b)))
        n["java/util/Base64.getEncoder()Ljava/util/Base64$Encoder;"] = lambda: JObject("java/util/Base64$Encoder")
        n["java/util/Base64$Encoder.encodeToString([B)Ljava/lang/String;"] = \
            lambda e, b: base64.b64encode(_bytes(b)).decode()
        n["java/nio/charset/Charset.forName(Ljava/lang/String;)Ljava/nio/charset/Charset;"] = \
            lambda s: JObject("java/nio/charset/Charset", {"name": s})
        return n

    def _oob(self):
        raise Unsupported("string index out of bounds")

    def _arraycopy(self, src, sp, dst, dp, n):
        if src is None or dst is None or sp < 0 or dp < 0 or n < 0 or sp + n > len(src.data) or dp + n > len(dst.data):
            raise Unsupported("arraycopy bounds")
        dst.data[dp:dp + n] = src.data[sp:sp + n]

    def _string_ctor(self, d):
        # `new String; dup; args; invokespecial <init>`: the String object on the stack becomes the text. The
        # interpreter's strings are immutable Python strings, so the placeholder object takes the value and the
        # caller's copy (dup) is replaced: see _finish_string
        def ctor(obj, *a):
            if d == "([C)V":
                text = "".join(map(chr, a[0].data))
            elif d == "([CII)V":
                text = "".join(map(chr, a[0].data[a[1]:a[1] + a[2]]))
            elif d == "([B)V":
                text = _decode(a[0], "utf-8")
            elif d == "([BI)V":
                text = "".join(chr((a[1] << 8) | (b & 0xFF)) for b in a[0].data)
            elif d in ("([BLjava/lang/String;)V", "([BLjava/nio/charset/Charset;)V"):
                text = _decode(a[0], _charset(a[1]))
            elif d == "([III)V":
                text = "".join(map(chr, a[0].data[a[1]:a[1] + a[2]]))
            else:
                text = a[0]
            obj.fields["value"] = text
            obj.fields.pop("pending", None)
            return None
        return ctor


def resolve_strings(v):
    """String placeholders (new String(...)) replaced by their text, in a value returned by the interpreter"""
    if isinstance(v, JObject) and v.cls == "java/lang/String":
        if "value" not in v.fields:
            raise Unsupported("unfinished String")
        return v.fields["value"]
    return v
