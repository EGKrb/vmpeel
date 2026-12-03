"""Frozen Python programs: PyInstaller archives (the CArchive appended to its bootloader, and the PYZ of the
program's modules), py2exe, cx_Freeze, Nuitka, PyOxidizer and PyArmor marks, and .pyc files.

The archive's tables are read with a marshal reader of its own (tuples, lists, dicts, strings, bytes, numbers:
what PyInstaller writes there), never with marshal.loads; the modules come out as .pyc files with the header of
the Python version that froze them, for a decompiler of that version.
"""

import os
import re
import struct
import zlib

COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
# pyc magic numbers by Python version (the PYZ archive carries the right one; this is for archives without it)
PYC_MAGIC = {37: 3394, 38: 3413, 39: 3425, 310: 3439, 311: 3495, 312: 3531, 313: 3571, 314: 3627}


class MarshalError(Exception):
    pass


def unmarshal(data, pos=0):
    """(value, next position) of the simple marshal types; code objects and the rest raise MarshalError"""
    refs = []

    def r(pos):
        t = data[pos]
        flag = t & 0x80
        t &= 0x7F
        pos += 1
        slot = None
        if flag:
            slot = len(refs)
            refs.append(None)

        def keep(v):
            if slot is not None:
                refs[slot] = v
            return v
        c = chr(t)
        if c == "N":
            return keep(None), pos
        if c in "TF":
            return keep(c == "T"), pos
        if c == "i":
            return keep(struct.unpack_from("<i", data, pos)[0]), pos + 4
        if c == "l":
            n = struct.unpack_from("<i", data, pos)[0]
            pos += 4
            v = 0
            for k in range(abs(n)):
                v |= struct.unpack_from("<H", data, pos + 2 * k)[0] << (15 * k)
            return keep(-v if n < 0 else v), pos + 2 * abs(n)
        if c in "s":
            n = struct.unpack_from("<i", data, pos)[0]
            return keep(bytes(data[pos + 4:pos + 4 + n])), pos + 4 + n
        if c in "uatA":
            n = struct.unpack_from("<i", data, pos)[0]
            raw = bytes(data[pos + 4:pos + 4 + n])
            return keep(raw.decode("utf-8" if c == "u" else "latin-1", "surrogatepass")), pos + 4 + n
        if c in "zZ":
            n = data[pos]
            return keep(bytes(data[pos + 1:pos + 1 + n]).decode("latin-1")), pos + 1 + n
        if c in "()[<>":
            if c == ")":
                n = data[pos]
                pos += 1
            else:
                n = struct.unpack_from("<i", data, pos)[0]
                pos += 4
            items = []
            for _ in range(n):
                v, pos = r(pos)
                items.append(v)
            return keep(tuple(items) if c in "()" else items), pos
        if c == "{":
            d = {}
            keep(d)
            while data[pos] != ord("0"):
                k, pos = r(pos)
                v, pos = r(pos)
                d[k] = v
            return d, pos + 1
        if c == "r":
            i = struct.unpack_from("<I", data, pos)[0]
            return refs[i], pos + 4
        raise MarshalError(f"marshal type {c!r}")
    return r(pos)


def find_cookie(data):
    pos = data.rfind(COOKIE)
    if pos < 0:
        return None
    # PyInstaller >= 2.1: magic, package length, TOC offset, TOC length, Python version, Python library name
    if pos + 88 <= len(data):
        magic, pkglen, toc, toclen, pyver, pylib = struct.unpack_from("!8sIIii64s", data, pos)
        end = pos + 88
        name = pylib.split(b"\0")[0].decode("latin-1", "replace")
    else:
        magic, pkglen, toc, toclen, pyver = struct.unpack_from("!8siiii", data, pos)
        end, name = pos + 24, None
    start = end - pkglen
    if start < 0 or toc + toclen > pkglen:
        return None
    return {"start": start, "end": end, "toc": toc, "toclen": toclen, "pyver": pyver, "pylib": name}


def carchive(data):
    """the entries of a PyInstaller CArchive: [{name, type, data}] and the cookie"""
    c = find_cookie(data)
    if not c:
        return None
    entries = []
    pos = c["start"] + c["toc"]
    end = pos + c["toclen"]
    while pos < end:
        size, off, clen, ulen, compressed, typ = struct.unpack_from("!iIIIBc", data, pos)
        if size <= 18:
            break
        name = data[pos + 18:pos + size].split(b"\0")[0].decode("utf-8", "replace")
        blob = data[c["start"] + off:c["start"] + off + clen]
        if compressed:
            try:
                blob = zlib.decompress(blob)
            except zlib.error:
                pass
        entries.append({"name": name, "type": typ.decode("latin-1"), "data": blob})
        pos += size
    return {"cookie": c, "entries": entries}


def pyz(blob):
    """the modules of a PYZ archive: (pyc magic, [{name, package, code}])"""
    if blob[:4] != b"PYZ\0":
        return None
    magic = blob[4:8]
    toc_pos = struct.unpack_from("!i", blob, 8)[0]
    toc, _ = unmarshal(blob, toc_pos)
    items = toc.items() if isinstance(toc, dict) else toc
    out = []
    for name, entry in items:
        ispkg, pos, length = entry[:3]
        raw = blob[pos:pos + length]
        try:
            code = zlib.decompress(raw)
        except zlib.error:
            code = raw  # encrypted (PyInstaller < 6 --key): left as it is
        out.append({"name": name, "package": ispkg == 1, "code": code, "encrypted": code is raw})
    return magic, out


def key_candidates(blob):
    """the short strings of a marshalled module (pyimod00_crypto_key's: key = '...'), without unmarshalling it"""
    out, i = [], 0
    while i < len(blob) - 2:
        t = blob[i] & 0x7F
        if t in (ord("z"), ord("Z")):
            n = blob[i + 1]
            s = blob[i + 2:i + 2 + n]
            if 1 <= n <= 64 and len(s) == n and all(32 <= c < 127 for c in s):
                out.append(s.decode("ascii"))
        elif t in (ord("a"), ord("A"), ord("u"), ord("t")) and i + 5 <= len(blob):
            n = struct.unpack_from("<I", blob, i + 1)[0]
            s = blob[i + 5:i + 5 + n]
            if 1 <= n <= 64 and len(s) == n and all(32 <= c < 127 for c in s):
                out.append(s.decode("ascii"))
        i += 1
    skip = {"key", "pyimod00_crypto_key", "<module>", "__name__", "__doc__"}
    return [s for s in dict.fromkeys(out) if s not in skip and not s.endswith(".py")]


def decrypt_entry(raw, key):
    """an encrypted PYZ entry (PyInstaller 3.x - 5.x: a 16-byte IV, then AES of the zlib data) inflated, or None"""
    from . import aes
    k = (key[:16] if len(key) > 16 else key.zfill(16)).encode()
    iv, body = raw[:16], raw[16:]
    for mode in (aes.ctr, aes.cfb8_decrypt):  # 4.x - 5.x (tinyaes CTR), 3.x (PyCrypto CFB)
        try:
            return zlib.decompress(mode(k, iv, body))
        except zlib.error:
            continue
    return None


def find_key(archive, pyz_entries):
    """the key of encrypted PYZ entries: tried from pyimod00_crypto_key's strings on the first encrypted entry"""
    blobs = [e["data"] for e in archive["entries"] if "crypto_key" in e["name"]]
    blobs += [m["code"] for m in pyz_entries if "crypto_key" in m["name"]]
    sample = next((m["code"] for m in pyz_entries if m["encrypted"]), None)
    if sample is None:
        return None
    for blob in blobs:
        for cand in key_candidates(blob):
            if decrypt_entry(sample, cand) is not None:
                return cand
    return None


def pyc_header(magic):
    """the 16-byte header of a .pyc (3.7+): magic, flags 0, no source date / size"""
    return magic + b"\0" * 12


def identify(path, data=None):
    if data is None:
        with open(path, "rb") as f:
            data = f.read()
    findings, info = [], {}
    a = carchive(data)
    if a:
        c = a["cookie"]
        v = c["pyver"]
        info.update({"python": f"{v // 100}.{v % 100}" if v >= 100 else f"{v // 10}.{v % 10}", "pylib": c["pylib"],
                     "entries": len(a["entries"]),
                     "scripts": [e["name"] for e in a["entries"] if e["type"] == "s"][:20]})
        findings.append({"kind": "packer", "name": "PyInstaller", "confidence": 95,
                         "evidence": [f"CArchive cookie at {hex(c['end'] - 88)}, Python {info['python']}"]})
        names = [e["name"] for e in a["entries"]]
        if any("pyarmor" in n.lower() or "pytransform" in n.lower() for n in names):
            findings.append({"kind": "protector", "name": "PyArmor", "confidence": 80,
                             "evidence": [n for n in names if "pyarmor" in n.lower() or "pytransform" in n.lower()][:3]})
        if any("crypto_key" in n for n in names) or any(
                (p := pyz(e["data"])) and any(m["encrypted"] for m in p[1]) for e in a["entries"] if e["type"] in "zZ"):
            findings.append({"kind": "protector", "name": "PyInstaller encrypted modules", "confidence": 80,
                             "evidence": ["pyimod00_crypto_key / PYZ entries that do not inflate (AES)"]})
    marks = [(rb"PYTHONSCRIPT", "py2exe", "packer"), (rb"py2exe", "py2exe", "packer"),
             (rb"cx_Freeze|__startup__", "cx_Freeze", "packer"), (rb"NUITKA_ONEFILE|Nuitka|__nuitka", "Nuitka", "compiler"),
             (rb"pyoxidizer|pyembed", "PyOxidizer", "packer"), (rb"__pyarmor__|pytransform", "PyArmor", "protector")]
    for pattern, name, kind in marks:
        m = re.search(pattern, data)
        if m and not any(f["name"] == name for f in findings):
            findings.append({"kind": kind if kind != "compiler" else "packer", "name": name, "confidence": 60,
                             "evidence": [f"'{m.group().decode('latin-1')}' in the file"]})
    return {"format": "frozen Python program" if findings else None, "info": info, "findings": findings}


def _safe(name):
    return [re.sub(r"[^\w.\-]+", "_", p) or "_" for p in re.split(r"[\\/]", name) if p not in ("", ".", "..")]


def unwrap(path, out_dir, log=print):
    with open(path, "rb") as f:
        data = f.read()
    a = carchive(data)
    out = []
    if not a:
        # py2exe and others keep a zip of modules appended to the program
        end = data.rfind(b"PK\x05\x06")
        if end > 0 and data[:2] == b"MZ":
            start = data.find(b"PK\x03\x04")
            p = os.path.join(out_dir, "library.zip")
            os.makedirs(out_dir, exist_ok=True)
            with open(p, "wb") as f:
                f.write(data[start:end + 22 + struct.unpack_from("<H", data, end + 20)[0]])
            out.append({"path": p, "what": "zip of Python modules"})
        return out
    v = a["cookie"]["pyver"]
    ver = v if v >= 100 else v
    magic = None
    for e in a["entries"]:
        if e["type"] in "zZ":
            p = pyz(e["data"])
            if p:
                magic = p[0]
    if magic is None and ver in PYC_MAGIC:
        magic = struct.pack("<H", PYC_MAGIC[ver]) + b"\r\n"
    for e in a["entries"]:
        parts = _safe(e["name"])
        if not parts:
            continue
        if e["type"] == "s":
            # the program's scripts: marshalled code objects, given a .pyc header
            p = os.path.join(out_dir, *parts) + ".pyc"
            blob = (pyc_header(magic) if magic else b"") + e["data"]
            what = "PyInstaller script (code object)"
        elif e["type"] in "mM":
            p = os.path.join(out_dir, *parts) + ".pyc"
            blob = e["data"] if e["data"][2:4] == b"\r\n" else (pyc_header(magic) if magic else b"") + e["data"]
            what = "PyInstaller module"
        elif e["type"] in "zZ":
            p = os.path.join(out_dir, *parts)
            blob = e["data"]
            what = "PYZ archive"
            mods = pyz(e["data"])
            if mods and any(m["encrypted"] for m in mods[1]):
                key = find_key(a, mods[1])
                if key:
                    n = 0
                    for m in mods[1]:
                        if m["encrypted"]:
                            plain = decrypt_entry(m["code"], key)
                            if plain is not None:
                                m["code"], m["encrypted"] = plain, False
                                n += 1
                    log(f"  PYZ modules decrypted: {n} (key {key!r})")
                else:
                    log("  PYZ modules encrypted, key not found")
            if mods:
                for mod in mods[1]:
                    mp = os.path.join(out_dir, "PYZ", *_safe(mod["name"].replace(".", "/")))
                    mp += ("/__init__" if mod["package"] else "") + (".pyc.encrypted" if mod["encrypted"] else ".pyc")
                    os.makedirs(os.path.dirname(mp), exist_ok=True)
                    with open(mp, "wb") as f:
                        f.write(mod["code"] if mod["encrypted"] else pyc_header(mods[0]) + mod["code"])
                log(f"  PYZ: {len(mods[1])} module(s)")
        elif e["type"] in "bxdn":
            p = os.path.join(out_dir, *parts)
            blob = e["data"]
            what = "PyInstaller file"
        else:
            continue
        os.makedirs(os.path.dirname(p) or out_dir, exist_ok=True)
        with open(p, "wb") as f:
            f.write(blob)
        if e["type"] in "smzZ":
            out.append({"path": p, "what": what})
    log(f"  PyInstaller archive: {len(a['entries'])} entr(ies), scripts: "
        f"{', '.join(e['name'] for e in a['entries'] if e['type'] == 's') or '-'}")
    return out


def identify_pyc(path):
    with open(path, "rb") as f:
        data = f.read()
    magic = struct.unpack("<H", data[:2])[0]
    version = next((f"{v // 100}.{v % 100}" for v, m in PYC_MAGIC.items() if abs(m - magic) < 10 and m >= magic - 9),
                   None)
    findings = []
    if b"__pyarmor__" in data or b"pytransform" in data or b"pyarmor_runtime" in data:
        findings.append({"kind": "protector", "name": "PyArmor", "confidence": 90, "evidence": ["__pyarmor__ in the code"]})
    return {"format": "pyc", "info": {"magic": magic, "python": version}, "findings": findings}
