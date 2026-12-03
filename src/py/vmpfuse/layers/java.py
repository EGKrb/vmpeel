"""Java: class files read and written back, jars, programs wrapped in an exe (Launch4j, exe4j, JSmooth...), the
obfuscators that leave marks, and string encryption undone.

    identify(path)               class, jar, or exe wrapping a jar -> findings
    unwrap(path, out_dir)        the jar an exe wraps, the jars a jar nests (Spring Boot, One-JAR...)
    decrypt_strings(path, out)   the class / jar with its encrypted strings replaced by their text

Strings: an obfuscator replaces `ldc "text"` by a call that computes the text at run time - `ldc "x"; [ldc / push
int...]; invokestatic C.m(...)Ljava/lang/String;`, or `getstatic C.arr; push i; aaload` on an array its static
initializer decrypts. jvm.py runs the method (or the initializer) on those constants, in Python, and the site
becomes `ldc_w "text"` padded with nops: the code keeps its length and its offsets, stack map frames included.
"""

import io
import os
import re
import struct
import zipfile

from . import jvm


# ---- class files ----

class Member:
    __slots__ = ("access", "name", "desc", "attrs", "code", "code_off", "max_locals", "max_stack", "constant",
                 "handlers")

    def __init__(self):
        self.code = None
        self.constant = None
        self.handlers = []


class ClassFile:
    def __init__(self, data):
        self.data = data
        if data[:4] != b"\xca\xfe\xba\xbe":
            raise ValueError("not a class file")
        self.minor, self.major, n = struct.unpack_from(">HHH", data, 4)
        self.cp = [None] * n
        off = 10
        i = 1
        while i < n:
            tag = data[off]
            if tag == 1:
                ln = struct.unpack_from(">H", data, off + 1)[0]
                self.cp[i] = (1, bytes(data[off + 3:off + 3 + ln]))
                off += 3 + ln
            elif tag in (3, 4):
                fmt = ">i" if tag == 3 else ">f"
                self.cp[i] = (tag, struct.unpack_from(fmt, data, off + 1)[0])
                off += 5
            elif tag in (5, 6):
                fmt = ">q" if tag == 5 else ">d"
                self.cp[i] = (tag, struct.unpack_from(fmt, data, off + 1)[0])
                off += 9
                i += 1
            elif tag in (7, 8, 16, 19, 20):
                self.cp[i] = (tag, struct.unpack_from(">H", data, off + 1)[0])
                off += 3
            elif tag in (9, 10, 11, 12, 17, 18):
                self.cp[i] = (tag, struct.unpack_from(">HH", data, off + 1))
                off += 5
            elif tag == 15:
                self.cp[i] = (tag, (data[off + 1], struct.unpack_from(">H", data, off + 2)[0]))
                off += 4
            else:
                raise ValueError(f"constant pool tag {tag}")
            i += 1
        self.cp_end = off
        self.access, self.this, self.super = struct.unpack_from(">HHH", data, off)
        off += 6
        ni = struct.unpack_from(">H", data, off)[0]
        self.interfaces = [self.class_name(x) for x in struct.unpack_from(f">{ni}H", data, off + 2)]
        off += 2 + 2 * ni
        self.fields, off = self._members(off)
        self.methods, off = self._members(off)
        self.attrs, off = self._attrs(off)
        self.name = self.class_name(self.this)
        self.super_name = self.class_name(self.super) if self.super else None
        self.new_cp = []

    def _attrs(self, off):
        n = struct.unpack_from(">H", self.data, off)[0]
        off += 2
        out = []
        for _ in range(n):
            name, ln = struct.unpack_from(">HI", self.data, off)
            out.append((self.utf8(name), off + 6, ln))
            off += 6 + ln
        return out, off

    def _members(self, off):
        n = struct.unpack_from(">H", self.data, off)[0]
        off += 2
        out = []
        for _ in range(n):
            m = Member()
            m.access, ni, di = struct.unpack_from(">HHH", self.data, off)
            m.name, m.desc = self.utf8(ni), self.utf8(di)
            m.attrs, off = self._attrs(off + 6)
            for aname, aoff, aln in m.attrs:
                if aname == "Code":
                    m.max_stack, m.max_locals, clen = struct.unpack_from(">HHI", self.data, aoff)
                    m.code_off = aoff + 8
                    m.code = bytes(self.data[m.code_off:m.code_off + clen])
                    hoff = m.code_off + clen
                    nh = struct.unpack_from(">H", self.data, hoff)[0]
                    m.handlers = [struct.unpack_from(">HHHH", self.data, hoff + 2 + 8 * k) for k in range(nh)]
                elif aname == "ConstantValue":
                    m.constant = self.constant_value(struct.unpack_from(">H", self.data, aoff)[0])
            out.append(m)
        return out, off

    # constant pool
    def utf8(self, i):
        e = self.cp[i]
        return jvm.mutf8_decode(e[1]) if e and e[0] == 1 else ""

    def class_name(self, i):
        e = self.cp[i]
        return self.utf8(e[1]) if e and e[0] == 7 else ""

    def ref(self, i):
        """(class, name, descriptor) of a field / method reference"""
        _, (ci, nti) = self.cp[i]
        _, (ni, di) = self.cp[nti]
        return self.class_name(ci), self.utf8(ni), self.utf8(di)

    def indy(self, i):
        _, (bsm, nti) = self.cp[i]
        _, (ni, di) = self.cp[nti]
        return bsm, self.utf8(ni), self.utf8(di)

    def bootstrap(self, k):
        for name, off, ln in self.attrs:
            if name == "BootstrapMethods":
                n = struct.unpack_from(">H", self.data, off)[0]
                p = off + 2
                for j in range(n):
                    mh, na = struct.unpack_from(">HH", self.data, p)
                    args = struct.unpack_from(f">{na}H", self.data, p + 4)
                    if j == k:
                        _, (kind, ref) = self.cp[mh]
                        cls, name_, desc = self.ref(ref)
                        return (cls, name_, desc), list(args)
                    p += 4 + 2 * na
        raise jvm.Unsupported("bootstrap method")

    def constant_value(self, i):
        tag, v = self.cp[i]
        if tag == 8:
            return self.utf8(v)
        if tag == 1:
            return jvm.mutf8_decode(v)
        if tag in (3, 4, 5, 6):
            return v
        if tag == 7:
            return self.utf8(v)
        raise jvm.Unsupported(f"constant {tag}")

    def find_method(self, name, desc):
        for m in self.methods:
            if m.name == name and m.desc == desc:
                return m
        return None

    def strings(self):
        return [self.utf8(v) for e in self.cp if e and e[0] == 8 for v in [e[1]]]

    # writing back
    def add_string(self, text):
        """a String constant (and its Utf8) appended to the pool: its index"""
        base = len(self.cp) + len(self.new_cp)
        u = jvm.mutf8_encode(text)
        if len(u) > 0xFFFF or base + 2 > 0xFFFF:
            raise jvm.Unsupported("constant pool full")
        self.new_cp.append(b"\x01" + struct.pack(">H", len(u)) + u)
        self.new_cp.append(b"\x08" + struct.pack(">H", base))
        return base + 1

    def add_int(self, value):
        """an Integer constant (an existing one reused): its index"""
        for i, e in enumerate(self.cp):
            if e and e[0] == 3 and e[1] == value:
                return i
        base = len(self.cp) + len(self.new_cp)
        if base + 1 > 0xFFFF:
            raise jvm.Unsupported("constant pool full")
        self.new_cp.append(b"\x03" + struct.pack(">i", value))
        return base

    def write(self, patches, splices=None):
        """the class file with the new constants, the code patches ({file offset: bytes} of the same length) and the
        splices ({(start, end) file range: new bytes}, which may change its length: a method's new Code attribute)"""
        out = bytearray(self.data[:8])
        out += struct.pack(">H", len(self.cp) + len(self.new_cp))
        out += self.data[10:self.cp_end]
        for e in self.new_cp:
            out += e
        rest = bytearray(self.data[self.cp_end:])
        for off, b in patches.items():
            if not any(s <= off < e for s, e in splices or ()):
                rest[off - self.cp_end:off - self.cp_end + len(b)] = b
        for (s, e), b in sorted((splices or {}).items(), reverse=True):
            rest[s - self.cp_end:e - self.cp_end] = b
        return bytes(out + rest)


# ---- bytecode layout ----

OPLEN = {}
for _op in range(0x00, 0x10):
    OPLEN[_op] = 1
OPLEN.update({0x10: 2, 0x11: 3, 0x12: 2, 0x13: 3, 0x14: 3})
for _op in range(0x15, 0x1A):
    OPLEN[_op] = 2
for _op in range(0x1A, 0x36):
    OPLEN[_op] = 1
for _op in range(0x36, 0x3B):
    OPLEN[_op] = 2
for _op in range(0x3B, 0x84):
    OPLEN[_op] = 1
OPLEN[0x84] = 3
for _op in range(0x85, 0x99):
    OPLEN[_op] = 1
for _op in range(0x99, 0xA9):
    OPLEN[_op] = 3
OPLEN.update({0xA9: 2, 0xAC: 1, 0xAD: 1, 0xAE: 1, 0xAF: 1, 0xB0: 1, 0xB1: 1, 0xB2: 3, 0xB3: 3, 0xB4: 3, 0xB5: 3,
              0xB6: 3, 0xB7: 3, 0xB8: 3, 0xB9: 5, 0xBA: 5, 0xBB: 3, 0xBC: 2, 0xBD: 3, 0xBE: 1, 0xBF: 1, 0xC0: 3,
              0xC1: 3, 0xC2: 1, 0xC3: 1, 0xC5: 4, 0xC6: 3, 0xC7: 3, 0xC8: 5, 0xC9: 5})
BRANCH16 = set(range(0x99, 0xA9)) | {0xC6, 0xC7}


def instructions(code):
    """[(offset, opcode, length)] and the branch targets"""
    out, targets = [], set()
    pc = 0
    while pc < len(code):
        op = code[pc]
        if op == 0xAA:
            p = (pc + 4) & ~3
            default, low, high = struct.unpack_from(">iii", code, p)
            targets.add(pc + default)
            for k in range(high - low + 1):
                targets.add(pc + struct.unpack_from(">i", code, p + 12 + 4 * k)[0])
            ln = p + 12 + 4 * (high - low + 1) - pc
        elif op == 0xAB:
            p = (pc + 4) & ~3
            default, n = struct.unpack_from(">ii", code, p)
            targets.add(pc + default)
            for k in range(n):
                targets.add(pc + struct.unpack_from(">i", code, p + 12 + 8 * k)[0])
            ln = p + 8 + 8 * n - pc
        elif op == 0xC4:
            ln = 6 if code[pc + 1] == 0x84 else 4
        else:
            ln = OPLEN.get(op)
            if ln is None:
                raise ValueError(f"opcode {op:#x} at {pc}")
            if op in BRANCH16:
                targets.add(pc + struct.unpack_from(">h", code, pc + 1)[0])
            elif op in (0xC8, 0xC9):
                targets.add(pc + struct.unpack_from(">i", code, pc + 1)[0])
        out.append((pc, op, ln))
        pc += ln
    return out, targets


def int_push(code, pc, op):
    """the int an instruction pushes, or None"""
    if 0x02 <= op <= 0x08:
        return op - 3
    if op == 0x10:
        return struct.unpack_from(">b", code, pc + 1)[0]
    if op == 0x11:
        return struct.unpack_from(">h", code, pc + 1)[0]
    return None


def const_push(c, code, pc, op):
    """(type, value) of a constant an instruction pushes, or None"""
    v = int_push(code, pc, op)
    if v is not None:
        return "I", v
    if op in (0x12, 0x13):
        idx = code[pc + 1] if op == 0x12 else struct.unpack_from(">H", code, pc + 1)[0]
        tag, val = c.cp[idx]
        if tag == 8:
            return "Ljava/lang/String;", c.utf8(val)
        if tag == 3:
            return "I", val
    if op == 0x14:
        idx = struct.unpack_from(">H", code, pc + 1)[0]
        tag, val = c.cp[idx]
        if tag == 5:
            return "J", jvm.JLong(val)
    if op in (0x09, 0x0A):
        return "J", jvm.JLong(op - 0x09)
    return None


ARG_OK = {"I": ("I", "C", "S", "B", "Z"), "Ljava/lang/String;": ("Ljava/lang/String;", "Ljava/lang/Object;"),
          "J": ("J",)}


def decrypt_class(c, vm, log=None):
    """the string decryption sites of one class replaced; returns (patches, [(method, offset, text)])"""
    patches, found = {}, []
    for m in c.methods:
        if m.code is None:
            continue
        try:
            ins, targets = instructions(m.code)
        except ValueError:
            continue
        targets |= {h[2] for h in m.handlers} | {h[0] for h in m.handlers} | {h[1] for h in m.handlers}
        code = m.code
        for k, (pc, op, ln) in enumerate(ins):
            site = None
            if op == 0xB8:
                cls, name, desc = c.ref(struct.unpack_from(">H", code, pc + 1)[0])
                types, ret = jvm.args_of(desc)
                if ret != "Ljava/lang/String;" or not types or k < len(types) or cls not in vm.classes:
                    continue
                if not decryptor_like(vm, cls, name, desc):
                    continue  # a function of the program that takes constants, not a decryptor
                args = []
                for j, t in enumerate(types):
                    ppc, pop_, _ = ins[k - len(types) + j]
                    cp_ = const_push(c, code, ppc, pop_)
                    if cp_ is None or cp_[0] not in ARG_OK.get(t, ()) and not (t == "C" and cp_[0] == "I"):
                        break
                    args.append(cp_[1])
                else:
                    start = ins[k - len(types)][0]
                    site = (start, pc + 3, lambda cls=cls, name=name, desc=desc, args=args:
                            vm.call(cls, name, desc, args, caller=(c.name, m.name)))
            elif op == 0x32 and k >= 2:
                # getstatic C.f [Ljava/lang/String; ; push i ; aaload
                gpc, gop, _ = ins[k - 2]
                ipc, iop, _ = ins[k - 1]
                i = int_push(code, ipc, iop)
                if gop == 0xB2 and i is not None:
                    cls, name, desc = c.ref(struct.unpack_from(">H", code, gpc + 1)[0])
                    if desc == "[Ljava/lang/String;" and cls in vm.classes and not written_outside_init(vm, cls, name):
                        def fetch(cls=cls, name=name, i=i):
                            arr = vm.getstatic(cls, name)
                            if not isinstance(arr, jvm.JArray) or not 0 <= i < len(arr.data):
                                raise jvm.Unsupported("array")
                            return arr.data[i]
                        site = (gpc, pc + 1, fetch)
            if site is None:
                continue
            start, end, run = site
            if any(start < t < end for t in targets) or end - start < 3:
                continue
            try:
                text = jvm.resolve_strings(run())
            except jvm.Unsupported:
                continue
            except (RecursionError, IndexError, KeyError, TypeError, ValueError, AttributeError, ZeroDivisionError):
                continue
            if not isinstance(text, str):
                continue
            idx = c.add_string(text)
            new = b"\x13" + struct.pack(">H", idx) + b"\x00" * (end - start - 3)
            patches[m.code_off + start] = new
            found.append((m.name, start, text))
    return patches, found


JAVA_DECODING = {"toCharArray", "charAt", "getBytes", "decode", "getStackTrace", "reverse", "setCharAt"}


def decryptor_like(vm, cls, name, desc, depth=0):
    """whether a method (or one it calls in its class) works as decryptors do: xor on array elements or characters,
    decoding calls"""
    memo = vm.__dict__.setdefault("_decryptor_memo", {})
    key = (cls, name, desc)
    if key in memo:
        return memo[key]
    memo[key] = False
    c = vm.classes.get(cls)
    m = c.find_method(name, desc) if c else None
    if m is None or m.code is None:
        return False
    try:
        ins, _ = instructions(m.code)
    except ValueError:
        return False
    ops = {op for _, op, _ in ins}
    ok = 0x82 in ops and bool(ops & {0x2E, 0x33, 0x34, 0x4F, 0x54, 0x55})  # ixor with [ibc]aload / [ibc]astore
    for pc, op, _ in ins:
        if ok:
            break
        if op in (0xB6, 0xB7, 0xB8, 0xB9):
            rc, rn, rd = c.ref(struct.unpack_from(">H", m.code, pc + 1)[0])
            if rn in JAVA_DECODING or (rc in vm.classes and depth < 2 and decryptor_like(vm, rc, rn, rd, depth + 1)):
                ok = True
    memo[key] = ok
    return ok


def written_outside_init(vm, cls, field):
    """whether a static field is assigned anywhere but in its class's static initializer"""
    cache = getattr(vm, "_written", None)
    if cache is None:
        cache = vm._written = {}
        for c in vm.classes.values():
            for m in c.methods:
                if m.code is None:
                    continue
                try:
                    ins, _ = instructions(m.code)
                except ValueError:
                    continue
                for pc, op, _ in ins:
                    if op == 0xB3:
                        fc, fn, _ = c.ref(struct.unpack_from(">H", m.code, pc + 1)[0])
                        if not (m.name == "<clinit>" and c.name == fc):
                            cache[(fc, fn)] = True
    return cache.get((cls, field), False)


def decrypt_strings(path, out, log=print):
    """the class or jar at path with its string decryption sites replaced, written to out; returns a report"""
    with open(path, "rb") as f:
        data = f.read()
    entries = {}
    is_jar = data[:2] == b"PK"
    if is_jar:
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                entries[info.filename] = (info, z.read(info))
    else:
        entries[os.path.basename(path)] = (None, data)
    classes = {}
    for name, (_, blob) in entries.items():
        if name.endswith(".class") or not is_jar:
            try:
                c = ClassFile(blob)
            except (ValueError, struct.error, IndexError):
                continue
            classes[c.name] = c
    vm = jvm.VM(classes)
    report = {"classes": len(classes), "strings": [], "out": None}
    new_blobs = {}
    for name, (_, blob) in entries.items():
        if not (name.endswith(".class") or not is_jar):
            continue
        try:
            c = ClassFile(blob)
        except (ValueError, struct.error, IndexError):
            continue
        c = classes.get(c.name, c)
        patches, found = decrypt_class(c, vm)
        if patches:
            new_blobs[name] = c.write(patches)
            report["strings"] += [{"class": c.name, "method": m, "offset": o, "text": t} for m, o, t in found]
    if not new_blobs:
        return report
    if is_jar:
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for name, (info, blob) in entries.items():
                # a signature no longer matches the classes
                if re.match(r"META-INF/[^/]+\.(SF|RSA|DSA|EC)$", name, re.I):
                    continue
                z.writestr(info, new_blobs.get(name, blob))
    else:
        with open(out, "wb") as f:
            f.write(next(iter(new_blobs.values())))
    report["out"] = out
    log(f"  {len(report['strings'])} string(s) decrypted in {len(new_blobs)} class(es)")
    return report


def _each_class(path):
    """(entries, is_jar): {name: (zip info or None, bytes)}"""
    with open(path, "rb") as f:
        data = f.read()
    entries = {}
    is_jar = data[:2] == b"PK"
    if is_jar:
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                entries[info.filename] = (info, z.read(info))
    else:
        entries[os.path.basename(path)] = (None, data)
    return entries, is_jar


def deflatten(path, out, log=print):
    """the class or jar with its flattened methods relinked (layers/jflow.py), written to out"""
    from . import jflow
    entries, is_jar = _each_class(path)
    report = {"methods": [], "out": None}
    new_blobs = {}
    for name, (info, blob) in entries.items():
        if is_jar and not name.endswith(".class"):
            continue
        try:
            c = ClassFile(blob)
        except (ValueError, struct.error, IndexError):
            continue
        patches, rep, splices = jflow.deflatten_class(c)
        if patches or splices:
            new_blobs[name] = c.write(patches, splices)
            report["methods"] += [dict(r, cls=c.name) for r in rep]
    if not new_blobs:
        return report
    if is_jar:
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for name, (info, blob) in entries.items():
                if re.match(r"META-INF/[^/]+\.(SF|RSA|DSA|EC)$", name, re.I):
                    continue
                z.writestr(info, new_blobs.get(name, blob))
    else:
        with open(out, "wb") as f:
            f.write(next(iter(new_blobs.values())))
    report["out"] = out
    log(f"  control flow relinked in {len(report['methods'])} method(s)")
    return report


def flattened_methods(classes):
    from . import jflow
    out = []
    for c in classes:
        for m in c.methods:
            if m.code is None or not any(b in m.code for b in (b"\xaa", b"\xab")):
                continue
            try:
                if any(jflow.deflatten_method(c, m)):
                    out.append(f"{c.name}.{m.name}")
            except (jflow.Abort, struct.error, IndexError, KeyError, ValueError, jvm.Unsupported):
                continue
    return out


# ---- what marks an obfuscator ----

MARKS = [
    (rb"ALLATORIxDEMO|Allatori", "obfuscator", "Allatori"),
    (rb"Zelix KlassMaster|ZKM\d", "obfuscator", "Zelix KlassMaster"),
    (rb"DashO|PreEmptive", "obfuscator", "DashO"),
    (rb"yGuard", "obfuscator", "yGuard"),
    (rb"[Ss]tringer", "obfuscator", "Stringer"),
    (rb"[Pp]aramorphism", "obfuscator", "Paramorphism"),
    (rb"[Bb]ranchlock", "obfuscator", "Branchlock"),
    (rb"[Ss]kidfuscator", "obfuscator", "Skidfuscator"),
    (rb"[Rr]adon[ _]?[Oo]bfuscator|by Radon", "obfuscator", "Radon"),
    (rb"[Bb]ozar", "obfuscator", "Bozar"),
    (rb"[Cc]aesium", "obfuscator", "Caesium"),
    (rb"qProtect", "obfuscator", "qProtect"),
    (rb"JNIC|jnic\.", "protector", "JNIC (native methods)"),
    (rb"Binscure", "obfuscator", "Binscure"),
]
WRAPPERS = [
    (rb"launch4j|Launch4j", "Launch4j"),
    (rb"exe4j", "exe4j"),
    (rb"JSmooth|jsmooth", "JSmooth"),
    (rb"Jar2Exe|jar2exe", "Jar2Exe"),
    (rb"JarToExe", "JarToExe"),
    (rb"install4j", "install4j"),
]


def wrapped_jar(data):
    """(offset, end) of a jar inside an exe (appended or embedded), or None"""
    end = data.rfind(b"PK\x05\x06")
    if end < 0:
        return None
    cd_size, cd_off = struct.unpack_from("<II", data, end + 12)
    comment = struct.unpack_from("<H", data, end + 20)[0]
    start = end - cd_size - cd_off
    if start < 0 or data[start:start + 4] != b"PK\x03\x04":
        # offsets relative to the file (the zip was appended and fixed): look for the first entry
        start = data.find(b"PK\x03\x04")
        if start < 0:
            return None
    return start, end + 22 + comment


def identify_classes(classes, raw_blobs):
    findings = {}

    def find(kind, name, conf, evidence):
        f = findings.setdefault(name, {"kind": kind, "name": name, "confidence": 0, "evidence": []})
        f["confidence"] = min(100, f["confidence"] + conf)
        if evidence not in f["evidence"] and len(f["evidence"]) < 5:
            f["evidence"].append(evidence)

    for blob, where in raw_blobs:
        for pattern, kind, name in MARKS:
            m = re.search(pattern, blob)
            if m:
                find(kind, name, 40, f"'{m.group().decode('latin-1')}' in {where}")
    names, short, unprintable = 0, 0, 0
    calls_to_string_methods = 0
    zkm_like = 0
    for c in classes:
        parts = [c.name.split("/")[-1].split("$")[-1]] + [m.name for m in c.methods if not m.name.startswith("<")] + \
                [f.name for f in c.fields]
        for p in parts:
            names += 1
            if len(p) <= 2:
                short += 1
            if any(not ch.isprintable() or ord(ch) > 0x2000 for ch in p) or p in ("do", "if", "for", "int"):
                unprintable += 1
        uses_chars = any(e and e[0] == 1 and e[1] in (b"toCharArray", b"getStackTrace") for e in c.cp)
        for m in c.methods:
            if uses_chars and m.desc.endswith(")Ljava/lang/String;") and m.access & 0x8 and m.code \
                    and m.desc.startswith("(Ljava/lang/String;"):
                calls_to_string_methods += 1
        if any(f.name in ("z", "Z") and f.desc in ("[Ljava/lang/String;", "Ljava/lang/String;") for f in c.fields):
            zkm_like += 1
    if names and short / names > 0.5 and names > 10:
        find("obfuscator", "renamed (ProGuard / R8 style)", min(80, int(100 * short / names)),
             f"{short} of {names} class / method / field names of 1-2 characters")
    if unprintable >= 3:
        find("obfuscator", "renamed (unprintable / keyword names)", 60,
             f"{unprintable} names unprintable or Java keywords")
    if calls_to_string_methods:
        find("obfuscator", "string encryption", 50,
             f"{calls_to_string_methods} static String-returning method(s) working on char arrays")
    if zkm_like:
        find("obfuscator", "Zelix KlassMaster", 30, f"{zkm_like} class(es) with a static String array 'z'")
    flat = flattened_methods(classes)
    if flat:
        find("obfuscator", "control flow flattening", min(90, 50 + 5 * len(flat)),
             f"{len(flat)} method(s) dispatching on a state variable: {', '.join(flat[:3])}")
    return sorted(findings.values(), key=lambda f: -f["confidence"])


def identify(path):
    with open(path, "rb") as f:
        data = f.read()
    info, raw, classes = {}, [], []
    fmt = "java class"
    if data[:2] == b"MZ":
        fmt = "exe wrapping a jar"
        w = wrapped_jar(data)
        info["jar_offset"] = hex(w[0]) if w else None
        findings = []
        for pattern, name in WRAPPERS:
            m = re.search(pattern, data)
            if m:
                findings.append({"kind": "packer", "name": f"{name} (Java wrapper)", "confidence": 80,
                                 "evidence": [f"'{m.group().decode('latin-1')}' in the exe"] +
                                             ([f"a jar at {hex(w[0])}"] if w else [])})
        if not findings and w:
            findings.append({"kind": "packer", "name": "jar in an exe", "confidence": 60,
                             "evidence": [f"a jar at {hex(w[0])}"]})
        return {"format": fmt, "info": info, "findings": findings, "compiler": []}
    if data[:2] == b"PK":
        fmt = "jar"
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            info["entries"] = len(names)
            info["classes"] = sum(n.endswith(".class") for n in names)
            if "META-INF/MANIFEST.MF" in names:
                mf = z.read("META-INF/MANIFEST.MF")
                raw.append((mf, "the manifest"))
                m = re.search(rb"Main-Class:\s*(\S+)", mf)
                info["main_class"] = m.group(1).decode("latin-1") if m else None
            info["nested_jars"] = [n for n in names if n.endswith(".jar")][:50]
            for n in names:
                if n.endswith(".class"):
                    blob = z.read(n)
                    raw.append((blob, n))
                    try:
                        classes.append(ClassFile(blob))
                    except (ValueError, struct.error, IndexError):
                        pass
    else:
        c = ClassFile(data)
        classes.append(c)
        raw.append((data, c.name))
        info["class"] = c.name
        info["version"] = c.major
    findings = identify_classes(classes, raw)
    if info.get("nested_jars"):
        findings.append({"kind": "packer", "name": "nested jars", "confidence": 40,
                         "evidence": [f"{len(info['nested_jars'])} jar(s) inside: {', '.join(info['nested_jars'][:3])}"]})
    versions = sorted({c.major for c in classes})
    compiler = [{"name": f"Java class version {v} (Java {v - 44})", "evidence": "class files"} for v in versions[-2:]]
    if any(c.find_method("<clinit>", "()V") and any(s.startswith("kotlin/") for s in c.strings()) for c in classes) or \
            any(c.name.startswith("kotlin/") for c in classes):
        compiler.append({"name": "Kotlin", "evidence": "kotlin runtime classes / metadata"})
    return {"format": fmt, "info": info, "findings": findings, "compiler": compiler}


def unwrap(path, out_dir, log=print):
    with open(path, "rb") as f:
        data = f.read()
    os.makedirs(out_dir, exist_ok=True)
    out = []
    if data[:2] == b"MZ":
        w = wrapped_jar(data)
        if w:
            p = os.path.join(out_dir, os.path.splitext(os.path.basename(path))[0] + ".jar")
            with open(p, "wb") as f:
                f.write(data[w[0]:w[1]])
            out.append({"path": p, "what": "jar wrapped in the exe"})
            log(f"  jar at {hex(w[0])} ({w[1] - w[0]} bytes)")
        return out
    if data[:2] == b"PK":
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if n.endswith(".jar") or n.endswith(".dex"):
                    p = os.path.join(out_dir, *[re.sub(r"[^\w.\-]+", "_", x) for x in n.split("/") if x not in ("", "..")])
                    os.makedirs(os.path.dirname(p), exist_ok=True)
                    with open(p, "wb") as f:
                        f.write(z.read(n))
                    out.append({"path": p, "what": f"nested {os.path.splitext(n)[1][1:]}"})
    return out


# ---- Android ----

ANDROID_PACKERS = [
    (r"libjiagu", "Jiagu (360)"), (r"libsecexe|libsecmain|libSecShell", "Bangcle"),
    (r"libDexHelper", "SecNeo"), (r"libexec(main)?\.so", "Ijiami"), (r"libtup\.so|libshell[a-z]?\.so|liblegu", "Tencent Legu"),
    (r"libbaiduprotect", "Baidu"), (r"libnqshield", "NQ Shield"), (r"libmobisec|libsgmain", "Alibaba"),
    (r"libkwscmm", "Kiwisec"), (r"libapssec", "APKProtect"), (r"libprotectClass", "Qihoo"), (r"libitsec", "Itsec"),
    (r"libdexjni|libdexload", "dex loader"), (r"libarmeabi|libddog", "Dingxiang"),
]


def identify_apk(path):
    findings, info = [], {}
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        info["dex"] = [n for n in names if re.match(r"classes\d*\.dex$", n)]
        info["native_libs"] = sorted({n.split("/")[-1] for n in names if n.endswith(".so")})[:40]
        for pattern, name in ANDROID_PACKERS:
            hits = [n for n in names if re.search(pattern, n)]
            if hits:
                findings.append({"kind": "packer", "name": name, "confidence": 80, "evidence": hits[:3]})
        assets_dex = [n for n in names if n.startswith("assets/") and (n.endswith(".dex") or n.endswith(".jar"))]
        if assets_dex:
            findings.append({"kind": "packer", "name": "dex in assets (loaded at run time)", "confidence": 50,
                             "evidence": assets_dex[:3]})
    return {"format": "apk", "info": info, "findings": findings, "compiler": []}


def unwrap_apk(path, out_dir, log=print):
    out = []
    os.makedirs(out_dir, exist_ok=True)
    with zipfile.ZipFile(path) as z:
        for n in z.namelist():
            if re.match(r"classes\d*\.dex$", n) or (n.startswith("assets/") and n.endswith((".dex", ".jar", ".apk"))):
                p = os.path.join(out_dir, n.replace("/", "_"))
                with open(p, "wb") as f:
                    f.write(z.read(n))
                out.append({"path": p, "what": "dex" if n.endswith(".dex") else "embedded package"})
    return out


def identify_dex(path):
    with open(path, "rb") as f:
        data = f.read(0x70)
    n_strings, _, n_types, _, n_protos, _, n_fields, _, n_methods, _, n_classes = \
        struct.unpack_from("<11I", data, 0x38)
    return {"format": "dex", "info": {"version": data[4:7].decode("latin-1"), "strings": n_strings, "types": n_types,
                                      "methods": n_methods, "classes": n_classes},
            "findings": [], "compiler": []}
