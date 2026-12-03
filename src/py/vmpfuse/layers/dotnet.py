""".NET assemblies: their metadata (ECMA-335 partition II) read and written back, the obfuscators and packers that
leave marks in it, what they wrap (embedded assemblies, Costura, single-file bundles) and the names they garbled.

    identify(path)                    -> {"format": ".NET assembly", "findings": [...], "info": {...}}
    unwrap(path, out_dir)             -> the files an assembly carries (resources, Costura, bundle entries)
    rename(path, out)                 -> the assembly with readable names in place of the garbled ones

The renaming keeps every relation the runtime resolves by name: one name per (kind, garbled name), so overrides,
interface implementations and member references stay matched. The new metadata goes into a section of its own.
"""

import os
import re
import struct
import zlib

from .. import pe as pelib

# ---- the tables (ECMA-335 II.22) ----

# coded indexes: (tag bits, tables)
CODED = {
    "TypeDefOrRef": (2, [0x02, 0x01, 0x1B]),
    "HasConstant": (2, [0x04, 0x08, 0x17]),
    "HasCustomAttribute": (5, [0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B,
                               0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B]),
    "HasFieldMarshal": (1, [0x04, 0x08]),
    "HasDeclSecurity": (2, [0x02, 0x06, 0x20]),
    "MemberRefParent": (3, [0x02, 0x01, 0x1A, 0x06, 0x1B]),
    "HasSemantics": (1, [0x14, 0x17]),
    "MethodDefOrRef": (1, [0x06, 0x0A]),
    "MemberForwarded": (1, [0x04, 0x06]),
    "Implementation": (2, [0x26, 0x23, 0x27]),
    "CustomAttributeType": (3, [None, None, 0x06, 0x0A, None]),
    "ResolutionScope": (2, [0x00, 0x1A, 0x23, 0x01]),
    "TypeOrMethodDef": (1, [0x02, 0x06]),
}

S, G, B = "str", "guid", "blob"


def T(t):
    return ("idx", t)


def C(k):
    return ("coded", k)


TABLES = {
    0x00: ("Module", [("Generation", 2), ("Name", S), ("Mvid", G), ("EncId", G), ("EncBaseId", G)]),
    0x01: ("TypeRef", [("ResolutionScope", C("ResolutionScope")), ("Name", S), ("Namespace", S)]),
    0x02: ("TypeDef", [("Flags", 4), ("Name", S), ("Namespace", S), ("Extends", C("TypeDefOrRef")),
                       ("FieldList", T(0x04)), ("MethodList", T(0x06))]),
    0x03: ("FieldPtr", [("Field", T(0x04))]),
    0x04: ("Field", [("Flags", 2), ("Name", S), ("Signature", B)]),
    0x05: ("MethodPtr", [("Method", T(0x06))]),
    0x06: ("MethodDef", [("RVA", 4), ("ImplFlags", 2), ("Flags", 2), ("Name", S), ("Signature", B),
                         ("ParamList", T(0x08))]),
    0x07: ("ParamPtr", [("Param", T(0x08))]),
    0x08: ("Param", [("Flags", 2), ("Sequence", 2), ("Name", S)]),
    0x09: ("InterfaceImpl", [("Class", T(0x02)), ("Interface", C("TypeDefOrRef"))]),
    0x0A: ("MemberRef", [("Class", C("MemberRefParent")), ("Name", S), ("Signature", B)]),
    0x0B: ("Constant", [("Type", 1), ("Pad", 1), ("Parent", C("HasConstant")), ("Value", B)]),
    0x0C: ("CustomAttribute", [("Parent", C("HasCustomAttribute")), ("Type", C("CustomAttributeType")),
                               ("Value", B)]),
    0x0D: ("FieldMarshal", [("Parent", C("HasFieldMarshal")), ("NativeType", B)]),
    0x0E: ("DeclSecurity", [("Action", 2), ("Parent", C("HasDeclSecurity")), ("PermissionSet", B)]),
    0x0F: ("ClassLayout", [("PackingSize", 2), ("ClassSize", 4), ("Parent", T(0x02))]),
    0x10: ("FieldLayout", [("Offset", 4), ("Field", T(0x04))]),
    0x11: ("StandAloneSig", [("Signature", B)]),
    0x12: ("EventMap", [("Parent", T(0x02)), ("EventList", T(0x14))]),
    0x13: ("EventPtr", [("Event", T(0x14))]),
    0x14: ("Event", [("Flags", 2), ("Name", S), ("EventType", C("TypeDefOrRef"))]),
    0x15: ("PropertyMap", [("Parent", T(0x02)), ("PropertyList", T(0x17))]),
    0x16: ("PropertyPtr", [("Property", T(0x17))]),
    0x17: ("Property", [("Flags", 2), ("Name", S), ("Type", B)]),
    0x18: ("MethodSemantics", [("Semantics", 2), ("Method", T(0x06)), ("Association", C("HasSemantics"))]),
    0x19: ("MethodImpl", [("Class", T(0x02)), ("MethodBody", C("MethodDefOrRef")),
                          ("MethodDeclaration", C("MethodDefOrRef"))]),
    0x1A: ("ModuleRef", [("Name", S)]),
    0x1B: ("TypeSpec", [("Signature", B)]),
    0x1C: ("ImplMap", [("MappingFlags", 2), ("MemberForwarded", C("MemberForwarded")), ("ImportName", S),
                       ("ImportScope", T(0x1A))]),
    0x1D: ("FieldRVA", [("RVA", 4), ("Field", T(0x04))]),
    0x1E: ("ENCLog", [("Token", 4), ("FuncCode", 4)]),
    0x1F: ("ENCMap", [("Token", 4)]),
    0x20: ("Assembly", [("HashAlgId", 4), ("Major", 2), ("Minor", 2), ("Build", 2), ("Revision", 2), ("Flags", 4),
                        ("PublicKey", B), ("Name", S), ("Culture", S)]),
    0x21: ("AssemblyProcessor", [("Processor", 4)]),
    0x22: ("AssemblyOS", [("PlatformId", 4), ("Major", 4), ("Minor", 4)]),
    0x23: ("AssemblyRef", [("Major", 2), ("Minor", 2), ("Build", 2), ("Revision", 2), ("Flags", 4),
                           ("PublicKeyOrToken", B), ("Name", S), ("Culture", S), ("HashValue", B)]),
    0x24: ("AssemblyRefProcessor", [("Processor", 4), ("AssemblyRef", T(0x23))]),
    0x25: ("AssemblyRefOS", [("PlatformId", 4), ("Major", 4), ("Minor", 4), ("AssemblyRef", T(0x23))]),
    0x26: ("File", [("Flags", 4), ("Name", S), ("HashValue", B)]),
    0x27: ("ExportedType", [("Flags", 4), ("TypeDefId", 4), ("Name", S), ("Namespace", S),
                            ("Implementation", C("Implementation"))]),
    0x28: ("ManifestResource", [("Offset", 4), ("Flags", 4), ("Name", S), ("Implementation", C("Implementation"))]),
    0x29: ("NestedClass", [("NestedClass", T(0x02)), ("EnclosingClass", T(0x02))]),
    0x2A: ("GenericParam", [("Number", 2), ("Flags", 2), ("Owner", C("TypeOrMethodDef")), ("Name", S)]),
    0x2B: ("MethodSpec", [("Method", C("MethodDefOrRef")), ("Instantiation", B)]),
    0x2C: ("GenericParamConstraint", [("Owner", T(0x2A)), ("Constraint", C("TypeDefOrRef"))]),
}
TID = {name: tid for tid, (name, _) in TABLES.items()}


def blob_len(data, off):
    """(length, header size) of a compressed length (II.23.2)"""
    b = data[off]
    if b & 0x80 == 0:
        return b, 1
    if b & 0xC0 == 0x80:
        return ((b & 0x3F) << 8) | data[off + 1], 2
    return ((b & 0x1F) << 24) | (data[off + 1] << 16) | (data[off + 2] << 8) | data[off + 3], 4


def blob_head(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x4000:
        return bytes([0x80 | (n >> 8), n & 0xFF])
    return bytes([0xC0 | (n >> 24), (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF])


class MetadataError(Exception):
    pass


class Metadata:
    """the metadata root and its streams; tables as lists of rows (lists of column values, indexes 1-based)"""

    def __init__(self, raw):
        if raw[:4] != b"BSJB":
            raise MetadataError("no metadata signature (BSJB)")
        self.major, self.minor = struct.unpack_from("<HH", raw, 4)
        n = struct.unpack_from("<I", raw, 12)[0]
        self.version = raw[16:16 + n].split(b"\0")[0].decode("latin-1")
        off = 16 + n
        self.flags, nstreams = struct.unpack_from("<HH", raw, off)
        off += 4
        self.streams = {}
        self.stream_order = []
        for _ in range(nstreams):
            so, size = struct.unpack_from("<II", raw, off)
            end = raw.index(b"\0", off + 8)
            name = raw[off + 8:end].decode("latin-1")
            off = (end + 4) & ~3
            # the runtime reads the first stream of a name; later ones (ConfuserEx's invalid metadata adds
            # 1-byte #Strings / #Blob, a #GUID, a #Schema) are kept as they are, under keys of their own
            key = name if name not in self.streams else f"{name}\0{len(self.stream_order)}"
            self.streams[key] = bytearray(raw[so:so + size])
            self.stream_order.append(key)
        self.strings = self.streams.get("#Strings", bytearray(b"\0"))
        self.blobs = self.streams.get("#Blob", bytearray(b"\0"))
        self.guids = self.streams.get("#GUID", bytearray())
        self.us = self.streams.get("#US", bytearray(b"\0"))
        self.table_stream = "#~" if "#~" in self.streams else "#-"
        if self.table_stream not in self.streams:
            raise MetadataError("no table stream")
        self._read_tables(self.streams[self.table_stream])
        self._string_cache = {}

    # heaps
    def string(self, i):
        if i >= len(self.strings):
            return ""
        end = self.strings.index(0, i)
        return self.strings[i:end].decode("utf-8", "replace")

    def add_string(self, s):
        if s in self._string_cache:
            return self._string_cache[s]
        off = len(self.strings)
        self.strings += s.encode("utf-8") + b"\0"
        self._string_cache[s] = off
        return off

    def blob(self, i):
        if i >= len(self.blobs):
            return b""
        n, h = blob_len(self.blobs, i)
        return bytes(self.blobs[i + h:i + h + n])

    def add_blob(self, data):
        """a #Blob entry (an existing equal one is reused): its offset"""
        data = bytes(data)
        i = 1
        while i < len(self.blobs):
            n, h = blob_len(self.blobs, i)
            if n == len(data) and self.blobs[i + h:i + h + n] == data:
                return i
            i += h + n
        off = len(self.blobs)
        self.blobs += blob_head(len(data)) + data
        return off

    def user_string(self, i):
        n, h = blob_len(self.us, i)
        return bytes(self.us[i + h:i + h + n - 1]).decode("utf-16-le", "replace") if n else ""

    def add_user_string(self, s):
        """a #US entry (the operand of ldstr is 0x70000000 | offset)"""
        data = s.encode("utf-16-le", "surrogatepass")
        # the final byte (II.24.2.4): 1 when a character has a high byte, or a low byte in 01-08, 0E-1F, 27, 2D, 7F
        special = any(data[1::2]) or any(0x01 <= c <= 0x08 or 0x0E <= c <= 0x1F or c in (0x27, 0x2D, 0x7F)
                                         for c in data[::2])
        off = len(self.us)
        self.us += blob_head(len(data) + 1) + data + bytes([1 if special else 0])
        if len(self.us) >= 1 << 24:
            raise MetadataError("#US heap full")
        return off

    def user_strings(self):
        """every #US entry: [(offset, text)]"""
        out, i = [], 1
        while i < len(self.us):
            n, h = blob_len(self.us, i)
            if n == 0:
                i += 1
                continue
            out.append((i, bytes(self.us[i + h:i + h + n - 1]).decode("utf-16-le", "replace")))
            i += h + n
        return out

    # tables
    def _sizes(self):
        heap = self.heap_sizes
        self.sz_str = 4 if heap & 1 else 2
        self.sz_guid = 4 if heap & 2 else 2
        self.sz_blob = 4 if heap & 4 else 2

    def col_size(self, ctype):
        if isinstance(ctype, int):
            return ctype
        if ctype == S:
            return self.sz_str
        if ctype == G:
            return self.sz_guid
        if ctype == B:
            return self.sz_blob
        if ctype[0] == "idx":
            return 2 if self.counts.get(ctype[1], 0) < 0x10000 else 4
        bits, tabs = CODED[ctype[1]]
        most = max(self.counts.get(t, 0) for t in tabs if t is not None)
        return 2 if most < (1 << (16 - bits)) else 4

    def _read_tables(self, ts):
        self.ts_major, self.ts_minor, self.heap_sizes = ts[4], ts[5], ts[6]
        valid, self.sorted_mask = struct.unpack_from("<QQ", ts, 8)
        off = 24
        self.counts = {}
        for tid in range(64):
            if valid >> tid & 1:
                self.counts[tid] = struct.unpack_from("<I", ts, off)[0]
                off += 4
        if self.heap_sizes & 0x40:
            off += 4  # extra data
        unknown = [t for t in self.counts if t not in TABLES]
        if unknown:
            raise MetadataError(f"tables this reader does not know: {', '.join(hex(t) for t in unknown)}")
        self._sizes()
        self.rows = {}
        for tid in sorted(self.counts):
            cols = TABLES[tid][1]
            sizes = [self.col_size(c) for _, c in cols]
            rows = []
            for _ in range(self.counts[tid]):
                row = []
                for s in sizes:
                    row.append(ts[off] if s == 1 else struct.unpack_from("<H" if s == 2 else "<I", ts, off)[0])
                    off += s
                rows.append(row)
            self.rows[tid] = rows

    def table(self, name):
        return self.rows.get(TID[name], [])

    def col(self, name, col):
        return [c for c, _ in TABLES[TID[name]][1]].index(col)

    def coded(self, kind, value):
        """(table id, row) of a coded index"""
        bits, tabs = CODED[kind]
        tag = value & ((1 << bits) - 1)
        return (tabs[tag] if tag < len(tabs) else None), value >> bits

    def serialize(self):
        """the metadata, with the heaps and tables as they are now"""
        heap = self.heap_sizes & ~0x47
        if len(self.strings) >= 0x10000:
            heap |= 1
        if len(self.guids) // 16 >= 0x10000:
            heap |= 2
        if len(self.blobs) >= 0x10000:
            heap |= 4
        self.heap_sizes = heap
        self.counts = {t: len(r) for t, r in self.rows.items() if r or t in self.counts}
        self._sizes()
        ts = bytearray(struct.pack("<IBBBB", 0, self.ts_major, self.ts_minor, heap, 1))
        valid = sum(1 << t for t in self.counts)
        ts += struct.pack("<QQ", valid, self.sorted_mask)
        for t in sorted(self.counts):
            ts += struct.pack("<I", self.counts[t])
        for t in sorted(self.counts):
            sizes = [self.col_size(c) for _, c in TABLES[t][1]]
            for row in self.rows[t]:
                for v, s in zip(row, sizes):
                    ts += bytes([v]) if s == 1 else struct.pack("<H" if s == 2 else "<I", v)
        while len(ts) % 4:
            ts.append(0)
        self.streams[self.table_stream] = ts
        for name, heap_data in (("#Strings", self.strings), ("#Blob", self.blobs), ("#US", self.us),
                                ("#GUID", self.guids)):
            if name in self.streams:
                self.streams[name] = heap_data
            elif len(heap_data) > 1:
                # a heap the assembly had none of (ConfuserEx leaves no #US: every string is in its data)
                self.streams[name] = heap_data
                self.stream_order.insert(self.stream_order.index("#Strings") + 1
                                         if "#Strings" in self.stream_order else len(self.stream_order), name)
        version = self.version.encode() + b"\0"
        version += b"\0" * (-len(version) % 4)
        header_len = 16 + len(version) + 4
        for name in self.stream_order:
            header_len += 8 + ((len(name.split("\0")[0]) + 1 + 3) & ~3)
        out = bytearray()
        offs = {}
        pos = header_len
        for name in self.stream_order:
            data = bytes(self.streams[name])
            data += b"\0" * (-len(data) % 4)
            offs[name] = (pos, len(data))
            pos += len(data)
        out += struct.pack("<IHHII", 0x424A5342, self.major, self.minor, 0, len(version)) + version
        out += struct.pack("<HH", self.flags, len(self.stream_order))
        for name in self.stream_order:
            nm = name.split("\0")[0].encode() + b"\0"
            nm += b"\0" * (-len(nm) % 4)
            out += struct.pack("<II", *offs[name]) + nm
        for name in self.stream_order:
            data = bytes(self.streams[name])
            out += data + b"\0" * (-len(data) % 4)
        return bytes(out)


# ---- the assembly in its PE file ----

class Assembly:
    def __init__(self, path):
        self.path = path
        self.pe = pelib.load(path)
        rva, size = self.pe.dirs[14]
        if not rva:
            raise MetadataError("no CLR header")
        cor = self.pe.read(rva, 72)
        self.cor_rva = rva
        (self.cb, self.rt_major, self.rt_minor, self.md_rva, self.md_size, self.cor_flags, self.entry_token,
         self.res_rva, self.res_size) = struct.unpack_from("<IHHIIIIII", cor)
        self.native_header = struct.unpack_from("<II", cor, 64)
        raw = self.pe.read(self.md_rva, self.md_size)
        if raw is None:
            raise MetadataError("metadata outside the file's data")
        self.md = Metadata(raw)

    @property
    def name(self):
        a = self.md.table("Assembly")
        return self.md.string(a[0][self.md.col("Assembly", "Name")]) if a else None

    def resources(self):
        """[(name, bytes or None (in another file), flags)]"""
        md, out = self.md, []
        for row in md.table("ManifestResource"):
            off, flags, name, impl = row
            data = None
            if impl == 0 and self.res_rva:
                head = self.pe.read(self.res_rva + off, 4)
                if head:
                    n = struct.unpack("<I", head)[0]
                    data = self.pe.read(self.res_rva + off + 4, n)
            out.append((md.string(name), data, flags))
        return out

    def type_name(self, row):
        md = self.md
        name, ns = md.string(row[1]), md.string(row[2])
        return f"{ns}.{name}" if ns else name

    def method_body(self, rva):
        """(code bytes, file offset of the code, header) of a method body, or None"""
        if not rva:
            return None
        head = self.pe.read(rva, 12)
        if not head:
            return None
        if head[0] & 3 == 2:
            size = head[0] >> 2
            return self.pe.read(rva + 1, size), rva + 1, {"tiny": True, "max_stack": 8, "locals": 0}
        flags_size, max_stack, size, locals_tok = struct.unpack_from("<HHII", head)
        hsize = (flags_size >> 12) * 4
        return (self.pe.read(rva + hsize, size), rva + hsize,
                {"tiny": False, "max_stack": max_stack, "locals": locals_tok, "more": bool(flags_size & 8)})

    def file_offset(self, rva):
        s = self.pe.section_of(rva)
        return s.raw + rva - s.rva if s else None


def add_section(data, name, payload, characteristics=0x40000040):
    """the PE file with one more section holding payload; returns (new bytes, rva of the payload)"""
    img = bytearray(data)
    nt = struct.unpack_from("<I", img, 0x3C)[0]
    nsec = struct.unpack_from("<H", img, nt + 6)[0]
    optsize = struct.unpack_from("<H", img, nt + 20)[0]
    opt = nt + 24
    salign, falign = struct.unpack_from("<II", img, opt + 32)
    sh = opt + optsize
    first_raw = min((struct.unpack_from("<I", img, sh + 40 * k + 20)[0] or 1 << 30) for k in range(nsec))
    secs = [struct.unpack_from("<IIII", img, sh + 40 * k + 8) for k in range(nsec)]  # vsize, rva, rawsize, raw
    last = max(range(nsec), key=lambda k: secs[k][1])
    raw_end = max(r + rs for _, _, rs, r in secs)
    # the overlay (data after the sections: signatures, appended archives) goes after the new data
    overlay = bytes(img[raw_end:])
    del img[raw_end:]
    if sh + 40 * (nsec + 1) <= first_raw:
        last_end = max(rva + max(vs, rs) for vs, rva, rs, _ in secs)
        rva = (last_end + salign - 1) & ~(salign - 1)
        raw = (len(img) + falign - 1) & ~(falign - 1)
        img += b"\0" * (raw - len(img))
        rawsize = (len(payload) + falign - 1) & ~(falign - 1)
        img += payload + b"\0" * (rawsize - len(payload))
        struct.pack_into("<8sIIIIIIHHI", img, sh + 40 * nsec, name.encode()[:8].ljust(8, b"\0"), len(payload), rva,
                         rawsize, raw, 0, 0, 0, 0, characteristics)
        struct.pack_into("<H", img, nt + 6, nsec + 1)
        end = rva + len(payload)
    else:
        # no room for one more section header: the last section grows (its data first, then the payload)
        vs, srva, rs, sraw = secs[last]
        if sraw + rs != raw_end:
            raise MetadataError("no room for a section header, and the last section is not last in the file")
        off = (max(vs, rs) + 15) & ~15
        rva = srva + off
        img += b"\0" * (sraw + off - len(img))
        img += payload
        new_rs = (off + len(payload) + falign - 1) & ~(falign - 1)
        img += b"\0" * (sraw + new_rs - len(img))
        ch = struct.unpack_from("<I", img, sh + 40 * last + 36)[0]
        struct.pack_into("<IIII", img, sh + 40 * last + 8, off + len(payload), srva, new_rs, sraw)
        struct.pack_into("<I", img, sh + 40 * last + 36, (ch | 0x40000040) & ~0x02000000)  # readable, not discardable
        end = rva + len(payload)
    struct.pack_into("<I", img, opt + 56, (end + salign - 1) & ~(salign - 1))
    # the checksum and the certificate no longer hold
    struct.pack_into("<I", img, opt + 64, 0)
    dirs = opt + (112 if struct.unpack_from("<H", img, opt)[0] == 0x20B else 96)
    cert_off, cert_size = struct.unpack_from("<II", img, dirs + 8 * 4)
    if cert_size:
        struct.pack_into("<II", img, dirs + 8 * 4, 0, 0)
        overlay = b""
    return bytes(img) + overlay, rva


def write_metadata(asm, md_bytes, out):
    """the assembly with its metadata replaced (a new section), written to out"""
    with open(asm.path, "rb") as f:
        data = f.read()
    data, rva = add_section(data, ".vfmeta", md_bytes)
    img = bytearray(data)
    cor_off = asm.file_offset(asm.cor_rva)
    struct.pack_into("<II", img, cor_off + 8, rva, len(md_bytes))
    # a strong name no longer matches: the flag goes (.NET Framework would refuse the assembly otherwise)
    flags = struct.unpack_from("<I", img, cor_off + 16)[0]
    struct.pack_into("<I", img, cor_off + 16, flags & ~0x8)
    with open(out, "wb") as f:
        f.write(img)
    return out


# ---- what marks an obfuscator or a packer ----

MARKS = [
    # (regex on type / attribute / module ref / resource / string names, kind, name)
    (r"^ConfusedByAttribute$", "obfuscator", "ConfuserEx"),
    (r"ConfuserEx v[\d.]+", "obfuscator", "ConfuserEx"),
    (r"^DotfuscatorAttribute$", "obfuscator", "Dotfuscator"),
    (r"^SmartAssembly\.", "obfuscator", "SmartAssembly"),
    (r"^PoweredByAttribute$", "obfuscator", "SmartAssembly"),
    (r"^BabelAttribute$|^BabelObfuscatorAttribute$", "obfuscator", "Babel"),
    (r"^Xenocode\.Client\.Attributes", "obfuscator", "Xenocode"),
    (r"^ObfuscatedByGoliath$", "obfuscator", "Goliath .NET"),
    (r"^NineRays\.Obfuscator", "obfuscator", "Spices.Net"),
    (r"^YanoAttribute$", "obfuscator", "Yano"),
    (r"CryptoObfuscator|ProtectedWithCryptoObfuscatorAttribute", "obfuscator", "Crypto Obfuscator"),
    (r"ObfuscatedByAgileDotNetAttribute|^SecureTeam\.", "obfuscator", "Agile.NET"),
    (r"^ObfuscatedByCliSecureAttribute$", "obfuscator", "CliSecure"),
    (r"^Eazfuscator|EazfuscatorNet", "obfuscator", "Eazfuscator.NET"),
    (r"^Protect(32|64)\.dll$", "protector", "ILProtector"),
    (r"^HVMRuntm\.dll$|^DNGuard", "protector", "DNGuard"),
    (r"^MaxtoCode|^MTC\.", "protector", "MaxtoCode"),
    (r"^__\.NET Reactor|^\.NETReactor|^ReactorAttribute$", "protector", ".NET Reactor"),
    (r"^ObfuscarAttribute$|^Obfuscar", "obfuscator", "Obfuscar"),
    (r"^Costura\.AssemblyLoader$|^ProcessedByFody$", "packer", "Costura.Fody"),
    (r"^costura\.", "packer", "Costura.Fody"),
    (r"^ILMerge|^ILRepack", "packer", "ILMerge / ILRepack"),
    (r"^BoxedAppSDK|^BoxedApp", "packer", "BoxedApp"),
]
COMPILER_MARKS = [
    (r"^Microsoft\.VisualBasic$", "Visual Basic .NET"),
    (r"^FSharp\.Core$", "F#"),
    (r"^Microsoft\.CSharp$", "C#"),
]

IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_`]*$")


def garbled(name):
    """a definition name no compiler gives: empty, unprintable or invisible characters, not ASCII"""
    if name.startswith("<") or name in (".ctor", ".cctor", "value__"):
        return False
    # what compilers name in <PrivateImplementationDetails> (array initializers) and C++/CLI's helpers
    if name.startswith("__StaticArrayInitTypeSize=") or re.fullmatch(r"[0-9A-F]{16,128}", name) or \
            name.startswith("$$method0x") or name.startswith("$ArrayType$"):
        return False
    if not name:
        return True
    if any(not c.isprintable() or c in "​‌‍‎‏‪‫‬‭‮﻿"
           or "" <= c <= "" for c in name):
        return True
    base = name.split("`")[0]
    # accessors and explicit implementations keep their dotted / prefixed form
    for p in ("get_", "set_", "add_", "remove_", "op_"):
        if base.startswith(p):
            base = base[len(p):]
    base = base.split(".")[-1]
    return not IDENT.match(base or "_")


def short_name(name):
    """a one- or two-character name (not a compiler's, not a common short one)"""
    base = name
    for p in ("get_", "set_", "add_", "remove_"):
        if base.startswith(p):
            base = base[len(p):]
    return 0 < len(base) <= 2 and not name.startswith("<") and base not in ("X", "Y", "Z", "W", "id", "Id", "ID",
                                                                             "i", "j", "k", "n", "x", "y", "z")


def identify(path):
    asm = Assembly(path)
    md = asm.md
    findings = {}

    def find(kind, name, conf, evidence):
        f = findings.setdefault(name, {"kind": kind, "name": name, "confidence": 0, "evidence": []})
        f["confidence"] = min(100, f["confidence"] + conf)
        if evidence not in f["evidence"]:
            f["evidence"].append(evidence)

    names = [("type", asm.type_name(r)) for r in md.table("TypeDef")]
    names += [("type ref", asm.type_name(r)) for r in md.table("TypeRef")]
    names += [("module ref", md.string(r[0])) for r in md.table("ModuleRef")]
    names += [("assembly ref", md.string(r[md.col("AssemblyRef", "Name")])) for r in md.table("AssemblyRef")]
    resources = asm.resources()
    names += [("resource", n) for n, _, _ in resources]
    for kind, n in names:
        short = n.split(".")[-1] if kind in ("type", "type ref") else n
        for pattern, fkind, fname in MARKS:
            if re.search(pattern, short) or re.search(pattern, n):
                find(fkind, fname, 60, f"{kind} {n}")
    for off, s in md.user_strings():
        for pattern, fkind, fname in MARKS:
            if fname in ("ConfuserEx",) and re.search(pattern, s):
                find(fkind, fname, 40, f"string '{s[:60]}'")

    # names: the share of the program's own definitions no compiler would have named so
    defs = []
    defs += [md.string(r[1]) for r in md.table("TypeDef")]
    defs += [md.string(r[3]) for r in md.table("MethodDef")]
    defs += [md.string(r[1]) for r in md.table("Field")]
    bad = [n for n in defs if garbled(n)]
    info = {"assembly": asm.name, "runtime": md.version, "clr_header": f"{asm.rt_major}.{asm.rt_minor}",
            "il_only": bool(asm.cor_flags & 1), "strong_name": bool(asm.cor_flags & 8),
            "types": len(md.table("TypeDef")), "methods": len(md.table("MethodDef")),
            "garbled_names": len(bad), "definitions": len(defs),
            "resources": [{"name": n, "size": len(d) if d is not None else None} for n, d, _ in resources]}
    if bad and len(bad) >= max(3, 0.1 * len(defs)):
        find("obfuscator", "renamed definitions", min(90, 30 + int(100 * len(bad) / max(1, len(defs)))),
             f"{len(bad)} of {len(defs)} names unprintable or invalid (e.g. {bad[0]!r})")
    # renamed to the shortest names (Obfuscar's and others' default: A, a, B...), overloaded by signature
    short = [n for n in defs if short_name(n)]
    if len(defs) >= 10 and len(short) >= 0.4 * len(defs):
        find("obfuscator", "renamed definitions (short names)", min(85, int(100 * len(short) / len(defs))),
             f"{len(short)} of {len(defs)} names of one or two characters ({', '.join(sorted(set(short))[:6])}...)")
    # Obfuscar's string hiding: <PrivateImplementationDetails>{GUID} with a getter per string, its data in a
    # struct 1{GUID}
    # (the old csc names its array initializers' type <PrivateImplementationDetails>{GUID} too: Obfuscar's own mark
    # is the struct of its data, namespace 1{GUID}, name 2)
    for r in md.table("TypeDef"):
        nm, ns = md.string(r[1]), md.string(r[2])
        m = re.fullmatch(r"1\{([0-9A-F-]{36})\}", ns)
        if m and nm == "2":
            find("obfuscator", "Obfuscar", 80, f"type {ns}.{nm} (the data of its string hiding)")
            find("obfuscator", "string encryption", 50, f"<PrivateImplementationDetails>{{{m.group(1)}}}: a getter per "
                 "hidden string")
    if not asm.cor_flags & 1:
        find("format", "mixed-mode assembly", 50, "the CLR header is not IL-only (native code inside)")
    # an assembly inside a resource (loaded at run time from memory)
    for n, d, _ in resources:
        if d and d[:2] == b"MZ":
            find("packer", "embedded assembly", 50, f"resource {n} is a PE file")
        elif d and n.lower().endswith(".compressed"):
            find("packer", "embedded assembly", 30, f"resource {n} (compressed)")
    # string decryptors: static (string | int [, ...]) -> string methods that xor
    from . import cil
    decryptors = []
    for row in md.rows.get(0x06, []):
        if not row[2] & 0x10 or not row[0]:
            continue
        try:
            _, params, ret = cil.method_sig(md.blob(row[4]))
            if ret != "string" or not params or params[0] not in ("string", "i4"):
                continue
            body = asm.method_body(row[0])
            ops = {op for _, op, _, _ in cil.decode(body[0])[0]} if body and body[0] else set()
        except (cil.Unsupported, struct.error, IndexError):
            continue
        if 0x61 in ops:
            decryptors.append(md.string(row[3]))
    if decryptors:
        find("obfuscator", "string encryption", 40 + 10 * min(4, len(decryptors)),
             f"{len(decryptors)} static method(s) returning a string they xor: {', '.join(decryptors[:3])!r}")
    # anti-tamper: an initializer that unprotects its own image (VirtualProtect on Marshal.GetHINSTANCE's base) to
    # decrypt method bodies in place
    imports = {md.string(r[2]) for r in md.rows.get(0x1C, [])}
    refs = {md.string(r[1]) for r in md.rows.get(0x0A, [])}
    if "VirtualProtect" in imports and "GetHINSTANCE" in refs:
        find("protector", "anti-tamper (method bodies decrypted at start-up)", 70,
             "P/Invoke VirtualProtect on the module's own image (Marshal.GetHINSTANCE)")
    # control flow flattening: a switch whose index is a state variable xor-ed and reduced modulo (rem.un)
    flat = []
    for row in md.rows.get(0x06, []):
        body = asm.method_body(row[0]) if row[0] else None
        if not body or body[0] is None or 0x45 not in body[0]:
            continue
        try:
            ops = [op for _, op, _, _ in cil.decode(body[0])[0]]
        except (struct.error, IndexError):
            continue
        for i, op in enumerate(ops):
            window = ops[max(0, i - 8):i]
            # (state ^ key) % n, or native(key) % n (ConfuserEx's x86 predicates)
            if op == 0x45 and 0x5E in window and (0x61 in window or 0x28 in window):
                flat.append(md.string(row[3]))
                break
    if flat:
        find("obfuscator", "control flow flattening", min(90, 50 + 5 * len(flat)),
             f"{len(flat)} method(s) dispatching on a state variable (switch on (state ^ key) % n): "
             f"{', '.join(repr(n) for n in flat[:3])}")
    # ConfuserEx's constants: a static generic T Get<T>(uint) reading a static byte[] (decompressed at start-up)
    for row in md.rows.get(0x06, []):
        sig = md.blob(row[4])
        if not row[2] & 0x10 or not sig or not sig[0] & 0x10:
            continue
        try:
            _, params, ret = cil.method_sig(sig)
            body = asm.method_body(row[0])
            ops = [op for _, op, _, _ in cil.decode(body[0])[0]] if body and body[0] else []
        except (cil.Unsupported, struct.error, IndexError):
            continue
        if ret.startswith("!!") and params in (["u4"], ["i4"]) and 0x7E in ops and (0x91 in ops or 0x90 in ops):
            find("obfuscator", "constants encryption (ConfuserEx style)", 70,
                 f"generic decoder {md.string(row[3])!r}<T>({params[0]}) reading static data")
            find("obfuscator", "string encryption", 40, f"constants decoded by {md.string(row[3])!r}<T>")
            break
    # the module initializer: run before anything else, where packers and string decryptors start
    mod_type = md.table("TypeDef")[0] if md.table("TypeDef") else None
    if mod_type is not None:
        first, last = _method_range(md, 0)
        for i in range(first, last):
            if md.string(md.rows[0x06][i][3]) == ".cctor":
                info["module_initializer"] = True
    compilers = []
    for kind, n in names:
        for pattern, cname in COMPILER_MARKS:
            if kind == "assembly ref" and re.search(pattern, n):
                compilers.append({"name": cname, "evidence": f"reference to {n}"})
    return {"format": ".NET assembly", "info": info, "compiler": compilers,
            "findings": sorted(findings.values(), key=lambda f: -f["confidence"])}


def decode_compressed(data, off):
    """(value, next offset) of a compressed unsigned integer of a signature"""
    n, h = blob_len(data, off)
    return n, off + h


def internal_parent(md, parent):
    """whether a MemberRef's parent is the program's own: one of its types or methods, or an instance of one of its
    generic types (a TypeSpec GENERICINST of a TypeDef)"""
    def own_typeref(i):
        # a TypeRef whose resolution scope is this module (some obfuscators reference their own types so)
        rows = md.rows.get(0x01, [])
        return 0 < i <= len(rows) and md.coded("ResolutionScope", rows[i - 1][0])[0] == 0x00

    tab, idx = md.coded("MemberRefParent", parent)
    if tab in (0x02, 0x06):
        return True
    if tab == 0x01:
        return own_typeref(idx)
    if tab != 0x1B or not 0 < idx <= len(md.rows.get(0x1B, [])):
        return False
    sig = md.blob(md.rows[0x1B][idx - 1][0])
    if len(sig) < 3 or sig[0] != 0x15 or sig[1] not in (0x11, 0x12):
        return False
    coded, _ = decode_compressed(sig, 2)
    # TypeDefOrRefEncoded: tag 0 = TypeDef, 1 = TypeRef
    return coded & 3 == 0 or (coded & 3 == 1 and own_typeref(coded >> 2))


def _method_range(md, type_index):
    """[first, last) MethodDef rows (0-based) of a TypeDef row (0-based)"""
    types = md.rows.get(0x02, [])
    first = types[type_index][5] - 1
    last = types[type_index + 1][5] - 1 if type_index + 1 < len(types) else len(md.rows.get(0x06, []))
    return first, last


def _field_range(md, type_index):
    types = md.rows.get(0x02, [])
    first = types[type_index][4] - 1
    last = types[type_index + 1][4] - 1 if type_index + 1 < len(types) else len(md.rows.get(0x04, []))
    return first, last


# ---- renaming ----

def rename(path, out, log=print, short=False):
    """readable names for the garbled definitions (and the one- or two-character ones, short=True); returns the
    report"""

    def obf(name):
        return garbled(name) or (short and short_name(name))
    asm = Assembly(path)
    md = asm.md
    if 0x03 in md.rows or 0x05 in md.rows or 0x07 in md.rows:
        raise MetadataError("uncompressed tables with pointer tables (#-): not handled")
    mapping = {}   # (kind, old name) -> new name
    counters = {}

    def new(kind, old, prefix):
        key = (kind, old)
        if key not in mapping:
            counters[prefix] = counters.get(prefix, 0) + 1
            mapping[key] = f"{prefix}{counters[prefix]}"
        return mapping[key]

    # what each type is, for its new name
    type_refs = {i + 1: asm.type_name(r) for i, r in enumerate(md.table("TypeRef"))}

    def type_prefix(row):
        flags, ext = row[0], row[3]
        if flags & 0x20:
            return "Interface"
        tab, idx = md.coded("TypeDefOrRef", ext)
        base = type_refs.get(idx, "") if tab == 0x01 else ""
        return {"System.Enum": "Enum", "System.ValueType": "Struct", "System.MulticastDelegate": "Delegate",
                "System.Attribute": "Attribute"}.get(base, "Class")

    renamed = {"types": 0, "namespaces": 0, "methods": 0, "fields": 0, "params": 0, "properties": 0, "events": 0,
               "generic_params": 0, "member_refs": 0}
    for row in md.rows.get(0x02, []):
        name, ns = md.string(row[1]), md.string(row[2])
        base, tick, arity = name.partition("`")
        if obf(base if tick and arity.isdigit() else name):
            # a generic type keeps its arity suffix (`1), which reflection and the runtime's names show
            new_name = new("type", name, type_prefix(row)) + (tick + arity if tick and arity.isdigit() else "")
            mapping[("type", name)] = new_name
            row[1] = md.add_string(new_name)
            renamed["types"] += 1
        if ns and any(obf(p) for p in ns.split(".")):
            row[2] = md.add_string(new("namespace", ns, "Namespace"))
            renamed["namespaces"] += 1
    for row in md.rows.get(0x06, []):
        name = md.string(row[3])
        if obf(name) and not row[2] & 0x1000:  # RTSpecialName stays
            prefix = "method_"
            for p in ("get_", "set_", "add_", "remove_"):
                if name.startswith(p):
                    prefix = p + "Prop"
            row[3] = md.add_string(new("method", name, prefix))
            renamed["methods"] += 1
    for row in md.rows.get(0x04, []):
        name = md.string(row[1])
        if obf(name) and not row[0] & 0x400:
            row[1] = md.add_string(new("field", name, "field_"))
            renamed["fields"] += 1
    for row in md.rows.get(0x08, []):
        name = md.string(row[2])
        if name and obf(name):
            row[2] = md.add_string(f"arg{row[1]}")
            renamed["params"] += 1
    for row in md.rows.get(0x17, []):
        name = md.string(row[1])
        if obf(name):
            row[1] = md.add_string(new("property", name, "Prop"))
            renamed["properties"] += 1
    for row in md.rows.get(0x14, []):
        name = md.string(row[1])
        if obf(name):
            row[1] = md.add_string(new("event", name, "Event"))
            renamed["events"] += 1
    for row in md.rows.get(0x2A, []):
        name = md.string(row[3])
        if obf(name):
            row[3] = md.add_string(f"T{row[0]}")
            renamed["generic_params"] += 1
    # references to the program's own members (generic instances, varargs): the same new names
    for row in md.rows.get(0x0A, []):
        if internal_parent(md, row[0]):
            name = md.string(row[1])
            sig = md.blob(row[2])
            kind = "field" if sig[:1] == b"\x06" else "method"
            if (kind, name) in mapping:
                row[1] = md.add_string(mapping[(kind, name)])
                renamed["member_refs"] += 1
    for row in md.rows.get(0x01, []):
        tab, _ = md.coded("ResolutionScope", row[0])
        # references to the module's own types (some obfuscators write them): name and namespace as the types'
        if tab == 0x00:
            if ("type", md.string(row[1])) in mapping:
                row[1] = md.add_string(mapping[("type", md.string(row[1]))])
            if ("namespace", md.string(row[2])) in mapping:
                row[2] = md.add_string(mapping[("namespace", md.string(row[2]))])
    total = sum(renamed.values())
    if not total:
        return {"renamed": renamed, "out": None}
    write_metadata(asm, md.serialize(), out)
    log(f"  renamed {total} name(s): " + ", ".join(f"{v} {k}" for k, v in renamed.items() if v))
    return {"renamed": renamed, "out": out,
            "mapping": [{"kind": k, "old": o, "new": n} for (k, o), n in list(mapping.items())[:2000]]}


# ---- what an assembly carries ----

BUNDLE_SIGNATURE = bytes.fromhex("8b1202b96a61203872 7b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae".replace(" ", ""))


def _read_dotnet_string(data, off):
    """a string with a 7-bit encoded length (BinaryWriter)"""
    n = shift = 0
    while True:
        b = data[off]
        off += 1
        n |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            break
    return data[off:off + n].decode("utf-8", "replace"), off + n


def bundle_entries(data):
    """the files of a .NET single-file bundle (apphost with the application appended), or None"""
    at = data.find(BUNDLE_SIGNATURE)
    if at < 8:
        return None
    header = struct.unpack_from("<q", data, at - 8)[0]
    if not 0 < header < len(data):
        return None
    major, minor, count = struct.unpack_from("<IIi", data, header)
    _, off = _read_dotnet_string(data, header + 12)
    if major >= 2:
        off += 8 * 4 + 8  # deps.json, runtimeconfig.json (offset, size), flags
    entries = []
    for _ in range(count):
        offset, size = struct.unpack_from("<qq", data, off)
        off += 16
        compressed = 0
        if major >= 6:
            compressed = struct.unpack_from("<q", data, off)[0]
            off += 8
        kind = data[off]
        off += 1
        name, off = _read_dotnet_string(data, off)
        blob = data[offset:offset + (compressed or size)]
        if compressed:
            blob = zlib.decompress(blob, -15)
        entries.append({"name": name, "type": kind, "data": blob})
    return {"version": f"{major}.{minor}", "entries": entries}


def _safe_name(name):
    name = name.replace("\\", "/").split("/")
    return os.path.join(*[re.sub(r"[^\w.\-]+", "_", p) or "_" for p in name if p not in ("", ".", "..")])


def unwrap(path, out_dir, log=print):
    """the files an assembly carries: [{"path", "what"}]"""
    os.makedirs(out_dir, exist_ok=True)
    out = []
    with open(path, "rb") as f:
        data = f.read()
    b = bundle_entries(data)
    if b:
        for e in b["entries"]:
            p = os.path.join(out_dir, "bundle", _safe_name(e["name"]))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(e["data"])
            out.append({"path": p, "what": f".NET single-file bundle {b['version']} entry"})
        log(f"  .NET single-file bundle {b['version']}: {len(b['entries'])} file(s)")
        return out
    try:
        asm = Assembly(path)
    except MetadataError:
        return out
    for name, blob, flags in asm.resources():
        if blob is None:
            continue
        what = "resource"
        lname = name.lower()
        if lname.startswith("costura") and lname.endswith(".compressed"):
            try:
                blob = zlib.decompress(blob, -15)
                name = name[:-len(".compressed")]
                what = "Costura.Fody embedded assembly"
            except zlib.error:
                pass
        elif lname.startswith("costura"):
            what = "Costura.Fody embedded file"
        p = os.path.join(out_dir, "resources", _safe_name(name))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(blob)
        out.append({"path": p, "what": what})
    if out:
        log(f"  {len(out)} resource(s) extracted")
    return out
