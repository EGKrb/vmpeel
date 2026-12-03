"""What a file is, from its bytes (magic numbers, structure) and, for text, its content (the extension only breaks
ties)."""

import os
import re
import struct
import zipfile

SCRIPT_EXT = {".ps1": "powershell", ".psm1": "powershell", ".psd1": "powershell", ".js": "javascript",
              ".jse": "javascript", ".mjs": "javascript", ".vbs": "vbscript", ".vbe": "vbscript", ".bas": "vbscript",
              ".vba": "vbscript", ".bat": "batch", ".cmd": "batch", ".py": "python", ".pyw": "python",
              ".sh": "shell", ".hta": "hta", ".wsf": "wsf"}

PY_MAGIC_MIN, PY_MAGIC_MAX = 3000, 4000  # the magic numbers of CPython 3.x .pyc files


def _text(data):
    """the file decoded as text, or None (binary)"""
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            return None
    if b"\0" in data[:4096]:
        # UTF-16 without its mark (PowerShell output)
        if len(data) > 8 and data[1:8:2] == b"\0\0\0\0":
            try:
                return data.decode("utf-16-le")
            except UnicodeDecodeError:
                return None
        return None
    for enc in ("utf-8-sig", "latin-1"):
        try:
            t = data.decode(enc)
        except UnicodeDecodeError:
            continue
        printable = sum(c.isprintable() or c in "\r\n\t" for c in t[:8192])
        return t if printable >= 0.95 * min(len(t), 8192) else None
    return None


SCRIPT_SIGNS = {
    "powershell": [r"(?i)\$[a-z_]\w*\s*=", r"(?i)\b(invoke-expression|iex|write-host|write-output|get-\w+|set-\w+)\b",
                   r"(?i)\[(char|string|convert|system\.\w+)\]", r"(?i)-(join|split|replace|f|bxor)\b"],
    "javascript": [r"\bfunction\s*\w*\s*\(", r"\b(var|let|const)\s+\w+\s*=", r"\beval\s*\(",
                   r"String\.fromCharCode", r"\bdocument\.|\bwindow\.|\bconsole\.log"],
    "vbscript": [r"(?i)^\s*dim\s+\w+", r"(?i)\b(chr|chrw|asc|mid|strreverse)\s*\(", r"(?i)\bexecute(global)?\b",
                 r"(?i)\bcreateobject\s*\(", r"(?i)^\s*(sub|function|end sub|end function)\b"],
    "batch": [r"(?i)^\s*@?echo\s+(off|on)", r"(?i)^\s*set\s+\w+=", r"%~?\w+(:~[-\d,]+)?%", r"(?i)^\s*goto\s+:?\w+",
              r"(?i)^\s*:\w+\s*$"],
    "python": [r"^\s*(import|from)\s+\w+", r"^\s*def\s+\w+\s*\(.*\)\s*:", r"\bexec\s*\(", r"\bprint\s*\(",
               r"__name__\s*==\s*['\"]__main__['\"]"],
    "shell": [r"^#!\s*/bin/(ba|z|da)?sh", r"\$\{?\w+\}?", r"^\s*(if|then|fi|done|esac)\b"],
}


def guess_script(text, ext=""):
    """the script language of a text, by its marks (the extension adds to them)"""
    scores = {}
    for lang, signs in SCRIPT_SIGNS.items():
        scores[lang] = sum(bool(re.search(s, text, re.M)) for s in signs)
    if text.startswith("#!"):
        first = text.split("\n", 1)[0]
        for lang, word in (("python", "python"), ("shell", "sh"), ("javascript", "node")):
            if word in first:
                scores[lang] += 3
    if ext in SCRIPT_EXT:
        scores[SCRIPT_EXT[ext]] = scores.get(SCRIPT_EXT[ext], 0) + 3
    best = max(scores, key=scores.get)
    return best if scores[best] >= 2 else None


def sniff(path, data=None):
    """{"format": ..., "detail": ...}; formats: pe (native / .NET in pe.py's hands), elf, macho, java-class, jar,
    apk, dex, zip, gzip, bzip2, xz, 7z, cab, ole, pyc, script (with "language"), text, data"""
    if data is None:
        with open(path, "rb") as f:
            data = f.read()
    ext = os.path.splitext(path)[1].lower()
    if data[:2] == b"MZ":
        return {"format": "pe"}
    if data[:4] == b"\x7fELF":
        return {"format": "elf", "detail": {1: "32-bit", 2: "64-bit"}.get(data[4], "?")}
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return {"format": "macho"}
    if data[:4] == b"\xca\xfe\xba\xbe":
        # Java classes and Mach-O fat binaries share the magic: a class has its version there
        major = struct.unpack(">H", data[6:8])[0] if len(data) >= 8 else 0
        if 45 <= major <= 80:
            return {"format": "java-class", "detail": f"class file version {major} (Java {major - 44 if major > 48 else '1.' + str(major - 44)})"}
        return {"format": "macho", "detail": "fat binary"}
    if data[:4] == b"dex\n":
        return {"format": "dex", "detail": data[4:7].decode("latin-1")}
    if data[:4] == b"PK\x03\x04" or data[:4] == b"PK\x05\x06":
        try:
            with zipfile.ZipFile(path) as z:
                names = z.namelist()
        except Exception:
            return {"format": "zip", "detail": "damaged"}
        if "AndroidManifest.xml" in names or "classes.dex" in names:
            return {"format": "apk"}
        if any(n.endswith(".class") for n in names) or "META-INF/MANIFEST.MF" in names:
            return {"format": "jar"}
        return {"format": "zip"}
    if data[:2] == b"\x1f\x8b":
        return {"format": "gzip"}
    if data[:3] == b"BZh":
        return {"format": "bzip2"}
    if data[:6] == b"\xfd7zXZ\x00":
        return {"format": "xz"}
    if data[:6] == b"7z\xbc\xaf\x27\x1c":
        return {"format": "7z"}
    if data[:4] == b"MSCF":
        return {"format": "cab"}
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return {"format": "ole", "detail": "OLE compound file (MSI, Office 97-2003 document)"}
    if len(data) >= 16 and data[2:4] == b"\r\n" and PY_MAGIC_MIN <= struct.unpack("<H", data[:2])[0] < PY_MAGIC_MAX:
        return {"format": "pyc", "detail": f"magic {struct.unpack('<H', data[:2])[0]}"}
    text = _text(data)
    if text is not None:
        if "#@~^" in text[:65536]:
            # the Script Encoder's output: its language is the extension's, or what it decodes to
            from .scripts import script_decode
            lang = {".vbe": "vbscript", ".jse": "javascript"}.get(ext) or guess_script(script_decode(text), ext)
            return {"format": "script", "language": lang or "vbscript", "detail": "Script Encoder"}
        lang = guess_script(text, ext)
        if lang:
            return {"format": "script", "language": lang}
        return {"format": "text"}
    return {"format": "data"}
