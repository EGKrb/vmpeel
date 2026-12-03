"""A small PE32 / PE32+ reader: what the emulator needs to map an image and find its functions."""

import struct
from dataclasses import dataclass, field


@dataclass
class Section:
    name: str
    rva: int
    vsize: int
    raw: int
    rawsize: int
    characteristics: int

    @property
    def executable(self):
        return bool(self.characteristics & 0x20000000)

    def contains(self, rva):
        return self.rva <= rva < self.rva + max(self.vsize, self.rawsize)


@dataclass
class Import:
    dll: str
    name: str        # "ordinal#n" for an import by ordinal
    thunk_rva: int   # the IAT slot


@dataclass
class PE:
    data: bytes
    pe64: bool
    image_base: int
    size_of_image: int
    size_of_headers: int
    entry_rva: int
    sections: list
    dirs: list                               # (rva, size) of the 16 data directories
    exports: dict = field(default_factory=dict)  # name -> rva
    forwarders: dict = field(default_factory=dict)  # name -> "dll.function" (or "dll.#ordinal")
    ordinals: dict = field(default_factory=dict)  # ordinal -> rva (forwarders excluded)
    export_name: str = ""
    relocs: list = field(default_factory=list)  # (rva, type) of the base relocations
    imports: list = field(default_factory=list)
    functions: list = field(default_factory=list)  # x64 .pdata (begin, end) rvas

    @property
    def arch(self):
        return "x64" if self.pe64 else "x86"

    @property
    def ptr_size(self):
        return 8 if self.pe64 else 4

    def section_of(self, rva):
        for s in self.sections:
            if s.contains(rva):
                return s
        return None

    def read(self, rva, size):
        """bytes of the file at an rva (None outside the raw data)"""
        if self.sections and rva < self.sections[0].rva:
            return self.data[rva:rva + size] if rva + size <= len(self.data) else None
        s = self.section_of(rva)
        if s is None or rva - s.rva + size > s.rawsize:
            return None
        off = s.raw + rva - s.rva
        return self.data[off:off + size]

    def cstr(self, rva, limit=256):
        """the zero-terminated string at an rva ("?" outside the raw data), read up to the end of its section"""
        for n in (limit, 64, 16, 1):
            d = self.read(rva, n)
            if d:
                break
        else:
            return "?"
        while d and b"\0" not in d:
            more = self.read(rva + len(d), 1)
            if not more or len(d) >= limit:
                break
            d += more
        return d.split(b"\0")[0].decode("latin-1")

    def function_of(self, rva):
        """the .pdata function containing rva (x64), else None"""
        for b, e in self.functions:
            if b <= rva < e:
                return b, e
        return None

    def export_at_or_before(self, rva, slack=0x40):
        """the exported function that starts at most `slack` bytes before rva"""
        best = None
        for name, erva in self.exports.items():
            if erva <= rva < erva + slack and (best is None or erva > best[1]):
                best = (name, erva)
        return best


def _cstr(data, off):
    end = data.index(b"\0", off)
    return data[off:end].decode("latin-1")


def load(path):
    with open(path, "rb") as f:
        data = f.read()
    if data[:2] != b"MZ":
        raise ValueError(f"{path}: not a PE file (no MZ)")
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    if data[nt:nt + 4] != b"PE\0\0":
        raise ValueError(f"{path}: not a PE file (no PE signature)")
    nsec, = struct.unpack_from("<H", data, nt + 6)
    optsize, = struct.unpack_from("<H", data, nt + 20)
    opt = nt + 24
    magic, = struct.unpack_from("<H", data, opt)
    pe64 = magic == 0x20B
    entry, = struct.unpack_from("<I", data, opt + 16)
    image_base = struct.unpack_from("<Q", data, opt + 24)[0] if pe64 else struct.unpack_from("<I", data, opt + 28)[0]
    size_of_image, size_of_headers = struct.unpack_from("<II", data, opt + 56)
    ndirs_off = opt + (108 if pe64 else 92)
    ndirs, = struct.unpack_from("<I", data, ndirs_off)
    dirs = [struct.unpack_from("<II", data, ndirs_off + 4 + 8 * i) for i in range(min(ndirs, 16))]
    dirs += [(0, 0)] * (16 - len(dirs))
    sections = []
    sh = opt + optsize
    for i in range(nsec):
        o = sh + 40 * i
        name = data[o:o + 8].rstrip(b"\0").decode("latin-1")
        vsize, rva, rawsize, raw = struct.unpack_from("<IIII", data, o + 8)
        ch, = struct.unpack_from("<I", data, o + 36)
        sections.append(Section(name, rva, vsize, raw, rawsize, ch))
    pe = PE(data, pe64, image_base, size_of_image, size_of_headers, entry, sections, dirs)
    _parse_exports(pe)
    _parse_imports(pe)
    _parse_pdata(pe)
    _parse_relocs(pe)
    return pe


def _parse_relocs(pe):
    rva, size = pe.dirs[5]
    raw = pe.read(rva, size) if rva else None
    if not raw:
        return
    off = 0
    while off + 8 <= len(raw):
        page, block = struct.unpack_from("<II", raw, off)
        if block < 8:
            break
        for k in range(8, min(block, len(raw) - off) - 1, 2):
            e = struct.unpack_from("<H", raw, off + k)[0]
            if e >> 12:
                pe.relocs.append((page + (e & 0xFFF), e >> 12))
        off += block


def _parse_exports(pe):
    rva, size = pe.dirs[0]
    hdr = pe.read(rva, 40) if rva else None
    if not hdr:
        return
    nfuncs, nnames, funcs, names, ords = struct.unpack_from("<IIIII", hdr, 20)
    base_ord = struct.unpack_from("<I", hdr, 16)[0]
    pe.export_name = pe.cstr(struct.unpack_from("<I", hdr, 12)[0])
    for i in range(nfuncs):
        e = pe.read(funcs + 4 * i, 4)
        if not e:
            break
        frva = struct.unpack("<I", e)[0]
        if frva and not (rva <= frva < rva + size):
            pe.ordinals[base_ord + i] = frva
    for i in range(nnames):
        name_rva = struct.unpack("<I", pe.read(names + 4 * i, 4))[0]
        ordinal = struct.unpack("<H", pe.read(ords + 2 * i, 2))[0]
        frva = struct.unpack("<I", pe.read(funcs + 4 * ordinal, 4))[0]
        # (names near the end of their section: read up to it)
        name = pe.cstr(name_rva)
        if name == "?":
            continue
        if rva <= frva < rva + size:  # a forwarder: "dll.function"
            fwd = pe.cstr(frva)
            if fwd != "?":
                pe.forwarders[name] = fwd
        else:
            pe.exports[name] = frva


def _parse_imports(pe):
    rva, _ = pe.dirs[1]
    if not rva:
        return
    ps = pe.ptr_size
    while True:
        d = pe.read(rva, 20)
        if not d or d == b"\0" * 20:
            break
        oft, _, _, name_rva, ft = struct.unpack("<IIIII", d)
        dll = pe.cstr(name_rva)
        lookup = oft or ft
        i = 0
        while True:
            e = pe.read(lookup + ps * i, ps)
            if not e:
                break
            v = struct.unpack("<Q" if ps == 8 else "<I", e)[0]
            if v == 0:
                break
            if v >> (ps * 8 - 1):
                name = f"ordinal#{v & 0xFFFF}"
            else:
                name = pe.cstr((v & 0x7FFFFFFF) + 2)
            pe.imports.append(Import(dll, name, ft + ps * i))
            i += 1
        rva += 20


def _parse_pdata(pe):
    if not pe.pe64:
        return
    rva, size = pe.dirs[3]
    raw = pe.read(rva, size) if rva else None
    if not raw:
        return
    for i in range(0, len(raw) - 11, 12):
        b, e, _ = struct.unpack_from("<III", raw, i)
        if b and e > b:
            pe.functions.append((b, e))
