"""Scripts: PowerShell, JavaScript, VBScript, batch, Python, shell, and the HTML / HTA / WSF that carry them.

Their obfuscation is undone statically, layer by layer: constant expressions are evaluated where they stand
(concatenations, format strings, character codes, reversals, replacements, Base64, compression, known automatic
variables...) and a constant handed to an evaluator (Invoke-Expression, eval, Execute, exec, cmd /c,
powershell -EncodedCommand, `| bash`...) becomes the next layer. Nothing is run: the rewriting only folds
expressions whose value does not depend on the machine (Python's through its own `ast`, on a whitelist of pure
functions).

    peel(text, language) -> {"layers": [{"language", "text"}...], "binaries": [(what, bytes)], "findings": [...]}
"""

import ast
import base64
import binascii
import bz2
import codecs
import gzip
import lzma
import re
import urllib.parse
import zlib

from .formats import guess_script

MAX_ROUNDS = 200
MAX_LAYERS = 32


# ---- shared helpers ----

def _decompress(data):
    """data inflated if it is compressed (gzip, zlib, raw deflate, bzip2, xz), else None"""
    for f in (gzip.decompress, zlib.decompress, lambda d: zlib.decompress(d, -15), bz2.decompress, lzma.decompress):
        try:
            out = f(data)
            if out:
                return out
        except Exception:
            continue
    return None


def _as_text(data):
    """bytes as text (UTF-16 with or without its mark, UTF-8), or None when they are binary"""
    if not data:
        return None
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            return None
    if len(data) > 3 and data[1:6:2] == b"\0\0\0" and data[0] != 0:
        try:
            return data.decode("utf-16-le")
        except UnicodeDecodeError:
            pass
    try:
        t = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(c.isprintable() or c in "\r\n\t" for c in t)
    return t if printable >= 0.97 * len(t) else None


BINARY_MAGIC = [(b"MZ", "PE file"), (b"PK\x03\x04", "zip"), (b"\x7fELF", "ELF file"), (b"%PDF", "PDF"),
                (b"\xca\xfe\xba\xbe", "Java class"), (b"\xd0\xcf\x11\xe0", "OLE file")]


def _b64(s):
    s = re.sub(r"\s+", "", s)
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def blob_layers(text, language):
    """long Base64 / hex literals that decode to a program or an archive, or to a script: [(kind, value)]"""
    out = []
    for m in re.finditer(r"[A-Za-z0-9+/]{120,}={0,2}", text):
        data = _b64(m.group())
        if not data:
            continue
        inflated = _decompress(data)
        for cand in ([inflated] if inflated else []) + [data]:
            for magic, what in BINARY_MAGIC:
                if cand.startswith(magic):
                    out.append(("binary", (what + " (Base64" + (", compressed" if cand is inflated else "") + ")", cand)))
                    break
            else:
                continue
            break
    return out


def protect(text, language):
    """comments (and JavaScript's templates and regular expressions) set aside, so that an apostrophe in them is
    not taken for a string: (text with placeholders, restore function)"""
    kept = []

    def hold(piece):
        kept.append(piece)
        return f"\x00{len(kept) - 1}\x00"
    out, i, n = [], 0, len(text)
    last = ""  # the last significant character of code, for JavaScript's regular expressions
    js_str = re.compile(JS_STR, re.S)
    ps_str = re.compile(PowerShell.STRING, re.S)
    vb_str = re.compile(VB_STR)
    while i < n:
        c = text[i]
        if language == "javascript":
            if text.startswith("//", i) or text.startswith("/*", i):
                j = text.find("\n", i) if text[i + 1] == "/" else text.find("*/", i + 2)
                j = n if j < 0 else (j if text[i + 1] == "/" else j + 2)
                out.append(hold(text[i:j]))
                i = j
                continue
            if c in "\"'":
                m = js_str.match(text, i)
                if m:
                    out.append(m.group())
                    i, last = m.end(), c
                    continue
            if c == "`":
                j = i + 1
                while j < n and text[j] != "`":
                    j += 2 if text[j] == "\\" else 1
                out.append(hold(text[i:j + 1]))
                i, last = j + 1, "`"
                continue
            if c == "/" and (not last or last in "(,=:[!&|?{};+-*%<>~^"):
                j, in_class = i + 1, False
                while j < n and text[j] != "\n":
                    if text[j] == "\\":
                        j += 2
                        continue
                    if text[j] == "[":
                        in_class = True
                    elif text[j] == "]":
                        in_class = False
                    elif text[j] == "/" and not in_class:
                        break
                    j += 1
                if j < n and text[j] == "/":
                    j += 1
                    while j < n and text[j].isalpha():
                        j += 1
                    out.append(hold(text[i:j]))
                    i, last = j, "/"
                    continue
        elif language == "powershell":
            if text.startswith("<#", i):
                j = text.find("#>", i + 2)
                j = n if j < 0 else j + 2
                out.append(hold(text[i:j]))
                i = j
                continue
            if c == "#" and (i == 0 or text[i - 1] in " \t\r\n;({}|"):
                j = text.find("\n", i)
                j = n if j < 0 else j
                out.append(hold(text[i:j]))
                i = j
                continue
            if c in "'\"@":
                m = ps_str.match(text, i)
                if m:
                    out.append(m.group())
                    i = m.end()
                    continue
        elif language == "vbscript":
            if c == '"':
                m = vb_str.match(text, i)
                if m:
                    out.append(m.group())
                    i = m.end()
                    continue
            if c == "'" or (text[i:i + 4].lower() == "rem " and (i == 0 or text[i - 1] in " \t\n:")):
                j = text.find("\n", i)
                j = n if j < 0 else j
                out.append(hold(text[i:j]))
                i = j
                continue
        out.append(c)
        if not c.isspace():
            last = "a" if (c.isalnum() or c in "_$") else c
        i += 1

    def restore(t):
        for _ in range(4):
            t2 = re.sub(r"\x00(\d+)\x00", lambda m: kept[int(m.group(1))], t)
            if t2 == t:
                break
            t = t2
        return t
    return "".join(out), restore


class Peeler:
    """one language's rewriting. Its string literals become tokens (\\x01n\\x01, their values in a table) before any
    rule runs, so that rules see only code and whole literals, never the inside of one; fold() simplifies,
    unwrap() finds the texts handed to an evaluator, render() writes the literals back."""

    language = None
    STRING = None
    L = r"\x01\d+\x01"

    def __init__(self):
        self.findings = {}
        self.binaries = []
        self.values = []
        self.opaque = []

    def find(self, kind, name, conf, evidence):
        f = self.findings.setdefault(name, {"kind": kind, "name": name, "confidence": 0, "evidence": []})
        f["confidence"] = min(100, f["confidence"] + conf)
        if evidence not in f["evidence"] and len(f["evidence"]) < 4:
            f["evidence"].append(evidence)

    # literals as tokens
    def tok(self, value):
        self.values.append(value)
        return f"\x01{len(self.values) - 1}\x01"

    def v(self, token):
        return self.values[int(token.strip("\x01 \t"))]

    def items(self, text):
        """the values of the tokens of a list"""
        return [self.v(t) for t in re.findall(self.L, text)]

    def toks(self, values):
        return "(" + ",".join(self.tok(x) for x in values) + ")"

    def literal_value(self, piece):
        return None

    def literal(self, value):
        return repr(value)

    def tokenize(self, text):
        def one(m):
            val = self.literal_value(m.group())
            if val is None:
                self.opaque.append(m.group())
                return f"\x02{len(self.opaque) - 1}\x02"
            return self.tok(val)
        return re.sub(self.STRING, one, text, flags=re.S)

    def render(self, text):
        for _ in range(64):
            new = re.sub(r"\x01(\d+)\x01", lambda m: self.literal(self.values[int(m.group(1))]), text)
            new = re.sub(r"\x02(\d+)\x02", lambda m: self.opaque[int(m.group(1))], new)
            if new == text:
                break
            text = new
        return text

    def apply(self, rules, text, flags=0):
        for _ in range(MAX_ROUNDS):
            before = text
            for pattern, repl in rules:
                text = re.sub(pattern, repl, text, flags=flags)
            text = self.after_rules(text)
            if text == before:
                break
        return text

    def after_rules(self, text):
        return text

    def fold(self, text):
        return text

    def unwrap(self, text):
        """[(language, text)] of the layers a text (with tokens) hands to an evaluator"""
        return []

    def unwrap_rendered(self, text):
        """the same, from the rendered text (command lines inside literals)"""
        return []

    def detect(self, text):
        pass

    def process(self, text):
        t = self.tokenize(text) if self.STRING else text
        t = self.fold(t)
        inner = self.unwrap(t)
        out = self.render(t) if self.STRING else t
        return out, inner + self.unwrap_rendered(out)


# ---- PowerShell ----

PS_AUTOMATIC = {
    "shellid": "Microsoft.PowerShell",
    "pshome": r"C:\Windows\System32\WindowsPowerShell\v1.0",
    "env:comspec": r"C:\WINDOWS\system32\cmd.exe",
    "env:public": r"C:\Users\Public",
    "env:windir": r"C:\WINDOWS",
    "env:systemroot": r"C:\WINDOWS",
    "env:programfiles": r"C:\Program Files",
    "env:programdata": r"C:\ProgramData",
    "env:psmodulepath": r"C:\Program Files\WindowsPowerShell\Modules;C:\WINDOWS\system32\WindowsPowerShell\v1.0\Modules",
    "verbosepreference": "SilentlyContinue",
    "debugpreference": "SilentlyContinue",
    "erroractionpreference": "Continue",
    "warningpreference": "Continue",
    "progresspreference": "Continue",
    "confirmpreference": "High",
    "informationpreference": "SilentlyContinue",
    "maximumdrivecount": "4096",
    "ofs": " ",
}
PS_BACKTICK = {"0": "\0", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
               "v": "\v"}
NUM = r"(?:0x[0-9a-fA-F]+|\d+)"


def ps_lit(s):
    return "'" + s.replace("'", "''") + "'"


class PowerShell(Peeler):
    language = "powershell"
    STRING = r"@'\r?\n.*?\r?\n'@|@\"\r?\n.*?\r?\n\"@|'(?:[^']|'')*'|\"(?:[^\"`]|`.|\"\")*\""

    def literal_value(self, s):
        if s.startswith("@'"):
            return re.sub(r"^@'\r?\n|\r?\n'@$", "", s)
        if s.startswith("'"):
            return s[1:-1].replace("''", "'")
        body = re.sub(r'^@"\r?\n|\r?\n"@$', "", s) if s.startswith('@"') else s[1:-1].replace('""', '"')
        if re.search(r"(?<!`)\$[\w{(:]", body):
            return None  # expands variables or sub-expressions: not a constant
        return re.sub(r"`(.)", lambda m: PS_BACKTICK.get(m.group(1), m.group(1)), body)

    def literal(self, value):
        return ps_lit(value)

    def fold(self, text):
        # outside strings, backticks that escape nothing go (I`N`V`o`K`e)
        text = re.sub(r"`([^\r\n0abefnrtuv`'\"$\x01\x02])", r"\1", text)
        L, V = self.L, self.v
        LIST = L + r"(?:\s*,\s*" + L + r")+"
        rules = [
            (r"\[\s*char\s*\]\s*\(?\s*(" + NUM + r")\s*\)?", lambda m: self.tok(chr(int(m.group(1), 0)))),
            (r"\$\{?(env:\w+|\w+)\}?(?:\.ToString\(\))?\s*\[\s*(-?\d+(?:\s*,\s*-?\d+)*)\s*\]", self._auto_index),
            (r"(?<![\w\]\)\.$])\(\s*(" + L + r")\s*\)", lambda m: m.group(1)),
            (r"\(\s*\(\s*(" + LIST + r")\s*\)\s*\)", lambda m: "(" + m.group(1) + ")"),
            (r"(" + L + r")\s*\+\s*(" + L + r")", lambda m: self.tok(V(m.group(1)) + V(m.group(2)))),
            (r"(" + L + r")\s*-f\s*((?:" + L + r"|" + NUM + r")(?:\s*,\s*(?:" + L + r"|" + NUM + r"))*)"
             r"(?=\s*[)\];|}]|\s*$)", self._format),
            (r"(" + L + r")\s*\.\s*replace\s*\(\s*(" + L + r")\s*,\s*(" + L + r")\s*\)",
             lambda m: self.tok(V(m.group(1)).replace(V(m.group(2)), V(m.group(3))))),
            (r"(" + L + r")\s*-(c|i)?replace\s*(" + L + r")\s*,\s*(" + L + r")", self._replace),
            (r"-join\s*\(?\s*(" + L + r")\s*\[\s*-1\s*\.\.\s*-\s*\(?\s*(?:\d+|" + L + r"\s*\.\s*length)\s*\)?\s*\]\s*\)?",
             lambda m: self.tok(V(m.group(1))[::-1])),
            (r"\(?\s*(" + L + r")\s*\[\s*-1\s*\.\.\s*-\s*\(?\s*(?:\d+|" + L + r"\s*\.\s*length)\s*\)?\s*\]\s*\)?\s*-join\s*("
             + L + r")", lambda m: self.tok(V(m.group(2)).join(V(m.group(1))[::-1]))),
            (r"-join\s*\(\s*(" + L + r"(?:\s*,\s*" + L + r")*)\s*\)", lambda m: self.tok("".join(self.items(m.group(1))))),
            (r"\(\s*(" + LIST + r")\s*\)\s*-join\s*(" + L + r")",
             lambda m: self.tok(V(m.group(2)).join(self.items(m.group(1))))),
            (r"\[\s*string\s*\]\s*::\s*join\s*\(\s*(" + L + r")\s*,\s*\(?\s*(" + L + r"(?:\s*,\s*" + L + r")*)\s*\)?\s*\)",
             lambda m: self.tok(V(m.group(1)).join(self.items(m.group(2))))),
            (r"\[\s*string\s*\]\s*::\s*concat\s*\(\s*(" + L + r"(?:\s*,\s*" + L + r")*)\s*\)",
             lambda m: self.tok("".join(self.items(m.group(1))))),
            (r"\[\s*char\s*\[\s*\]\s*\]\s*\(\s*(" + NUM + r"(?:\s*,\s*" + NUM + r")*)\s*\)",
             lambda m: self.toks(chr(int(x, 0)) for x in re.split(r"\s*,\s*", m.group(1).strip()))),
            (r"(?:\(\s*)?(" + NUM + r"(?:\s*,\s*" + NUM + r")+|" + L + r"\s*-split\s*" + L + r")\s*(?:\)\s*)?\|\s*"
             r"(?:%|foreach-object|foreach)\s*\{\s*([^{}]*?)\s*\}", self._char_pipeline),
            (r"\[\s*(?:system\.)?text\.encoding\s*\]\s*::\s*(unicode|utf8|ascii|utf32|bigendianunicode|default|utf7)"
             r"\s*\.\s*getstring\s*\(\s*\[\s*(?:system\.)?convert\s*\]\s*::\s*frombase64string\s*\(\s*(" + L + r")\s*\)\s*\)",
             self._b64_string),
        ]
        return self.apply(rules, text, re.I | re.S)

    def after_rules(self, text):
        return self._variables(text)

    def _auto_index(self, m):
        val = PS_AUTOMATIC.get(m.group(1).lower())
        if val is None:
            return m.group()
        try:
            chars = [val[int(i)] for i in re.split(r"\s*,\s*", m.group(2))]
        except IndexError:
            return m.group()
        self.find("obfuscator", "Invoke-Obfuscation style", 15, f"automatic variable indexed: {m.group()[:40]}")
        return self.tok(chars[0]) if len(chars) == 1 else self.toks(chars)

    def _format(self, m):
        fmt = self.v(m.group(1))
        args = [self.v(x) if x.startswith("\x01") else str(int(x, 0))
                for x in re.findall(self.L + r"|0x[0-9a-fA-F]+|\d+", m.group(2))]
        try:
            out = re.sub(r"\{(\d+)(?:,[^}]*)?\}", lambda k: args[int(k.group(1))].replace("\\", "\\\\"),
                         fmt.replace("{{", "\0").replace("}}", "\1"))
        except IndexError:
            return m.group()
        self.find("obfuscator", "Invoke-Obfuscation style", 15, "format-operator reordering")
        return self.tok(out.replace("\0", "{").replace("\1", "}"))

    def _replace(self, m):
        s, case, pat, rep = self.v(m.group(1)), m.group(2), self.v(m.group(3)), self.v(m.group(4))
        rep = re.sub(r"\$(\d+)", r"\\g<\1>", rep.replace("\\", "\\\\"))
        try:
            return self.tok(re.sub(pat, rep, s, flags=0 if (case or "").lower() == "c" else re.I))
        except re.error:
            return m.group()

    def _char_pipeline(self, m):
        src, body = m.group(1), m.group(2).strip()
        if src.lstrip().startswith("\x01"):
            text, sep = self.items(src)
            items = [x for x in re.split("[" + re.escape(sep) + "]" if len(sep) > 1 else re.escape(sep), text) if x]
        else:
            items = re.split(r"\s*,\s*", src.strip())
        b = body.lower().replace(" ", "")
        try:
            if re.fullmatch(r"\[char\](\[int\])?\$_", b):
                chars = [chr(int(x, 0)) for x in items]
            elif re.fullmatch(r"\[char\]\((\[int\])?\$_-bxor(0x[0-9a-f]+|\d+)\)", b):
                k = int(re.search(r"-bxor(0x[0-9a-f]+|\d+)", b).group(1), 0)
                chars = [chr(int(x, 0) ^ k) for x in items]
            elif re.fullmatch(r"\[char\]\(\[convert\]::toint(16|32)\(\(?\$_(\.tostring\(\))?\)?,(\d+)\)\)", b):
                base = int(re.search(r",(\d+)\)\)$", b).group(1))
                chars = [chr(int(x, base)) for x in items]
            else:
                return m.group()
        except (ValueError, OverflowError):
            return m.group()
        self.find("obfuscator", "Invoke-Obfuscation style", 15, "characters encoded as codes")
        return self.toks(chars)

    def _b64_string(self, m):
        data = _b64(self.v(m.group(2)))
        if data is None:
            return m.group()
        enc = {"unicode": "utf-16-le", "utf8": "utf-8", "ascii": "ascii", "utf32": "utf-32-le",
               "bigendianunicode": "utf-16-be", "default": "latin-1", "utf7": "utf-7"}[m.group(1).lower()]
        try:
            return self.tok(data.decode(enc))
        except UnicodeDecodeError:
            return m.group()

    def _variables(self, text):
        """$x = 'constant' assigned once: its uses become the constant"""
        counts = {}
        for name in re.findall(r"\$\{?(\w+)\}?\s*(?:[+\-*/]?=)(?!=)", text):
            counts[name.lower()] = counts.get(name.lower(), 0) + 1
        for m in re.finditer(r"(?im)^[ \t;]*\$\{?(\w+)\}?\s*=\s*(" + self.L + r")\s*;?[ \t]*$", text):
            name, lit = m.group(1), m.group(2)
            if counts.get(name.lower()) != 1:
                continue
            text = re.sub(r"\$\{?" + re.escape(name) + r"\}?(?![\w:])(?!\s*=[^=])", lambda _: lit, text, flags=re.I)
        return text

    IEX = r"(?<![\w$-])(?:iex|invoke-expression|\x01IEXTOK\x01)(?![\w-])"

    def unwrap(self, text):
        L = self.L
        # 'iex' as a literal (&('iex'), .('iex')) counts as the command
        iex_toks = [f"\x01{i}\x01" for i, v in enumerate(self.values) if str(v).lower() in ("iex", "invoke-expression")]
        iex = self.IEX.replace(r"\x01IEXTOK\x01", "|".join(re.escape(t) for t in iex_toks) or "(?!)")
        layers = []
        pats = [
            r"(?:&|\.)?\s*\(?\s*" + iex + r"\s*\)?\s*\(?\s*(" + L + r")",
            r"(" + L + r")\s*\)?\s*\|\s*(?:&|\.)?\s*\(?\s*" + iex,
            r"\[\s*scriptblock\s*\]\s*::\s*create\s*\(\s*(" + L + r")\s*\)",
        ]
        for p in pats:
            for m in re.finditer(p, text, re.I | re.S):
                layers.append(("powershell", self.v(m.group(1))))
        if re.search(r"(?i)(deflatestream|gzipstream|compression\.)", text):
            for m in re.finditer(r"(?i)frombase64string\s*\(\s*(" + L + r")\s*\)", text):
                data = _b64(self.v(m.group(1)))
                inflated = _decompress(data) if data else None
                t = _as_text(inflated) if inflated else None
                if t:
                    layers.append(("powershell", t))
                    self.find("obfuscator", "compressed payload", 30, "Base64 of a Deflate / GZip stream")
        return layers

    def unwrap_rendered(self, text):
        return command_lines(text)

    def detect(self, text):
        if len(re.findall(r"\w`\w", text)) > 5:
            self.find("obfuscator", "Invoke-Obfuscation style", 20, "backtick-escaped identifiers")
        if re.search(r"(?i)\$shellid\[\d+\]|\$pshome\[\d+\]|\$env:comspec\[", text):
            self.find("obfuscator", "Invoke-Obfuscation style", 30, "Invoke-Expression spelled from automatic variables")


def command_lines(text):
    """powershell -EncodedCommand / -Command, cmd /c, mshta in a text: [(language, text)]"""
    layers = []
    enc = r"(?i)(?:powershell|pwsh)(?:\.exe)?\b[^\r\n|]*?\s[-/]e(?:c|n|nc|nco|ncod|ncode|ncoded|ncodedc|ncodedco|" \
          r"ncodedcom|ncodedcomm|ncodedcomma|ncodedcomman|ncodedcommand)?\s+['\"]?([A-Za-z0-9+/=]{8,})"
    for m in re.finditer(enc, text):
        data = _b64(m.group(1))
        if data:
            try:
                layers.append(("powershell", data.decode("utf-16-le")))
            except UnicodeDecodeError:
                pass
    for m in re.finditer(r"(?i)(?:powershell|pwsh)(?:\.exe)?\b[^\r\n|]*?\s-c(?:ommand)?\s+(\"(?:[^\"]|\"\")+\"|'(?:[^']|'')+')",
                         text):
        layers.append(("powershell", m.group(1)[1:-1]))
    return layers


# ---- JavaScript ----

JS_ESC = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
JS_STR = r"\"(?:[^\"\\\n]|\\.|\\\n)*\"|'(?:[^'\\\n]|\\.|\\\n)*'"


def js_val(lit):
    body = lit[1:-1]

    def esc(m):
        e = m.group(1)
        if e[0] == "x":
            return chr(int(e[1:], 16))
        if e[0] == "u":
            return chr(int(e[2:-1] if e[1] == "{" else e[1:], 16))
        if e[0] in JS_ESC:
            return JS_ESC[e[0]]
        if e[0] in "\r\n":
            return ""
        return e
    return re.sub(r"\\(x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|.|\n)", esc, body, flags=re.S)


def js_lit(s):
    out = []
    for c in s:
        if c in "\"\\":
            out.append("\\" + c)
        elif c == "\n":
            out.append("\\n")
        elif c == "\r":
            out.append("\\r")
        elif c == "\t":
            out.append("\\t")
        elif ord(c) < 0x20 or 0x7F <= ord(c) < 0xA0:
            out.append(f"\\x{ord(c):02x}")
        else:
            out.append(c)
    return '"' + "".join(out) + '"'


def _js_unbase(word, base):
    digits = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if base > 62:
        return None
    n = 0
    for ch in word:
        d = digits.find(ch)
        if d < 0 or d >= base:
            return None
        n = n * base + d
    return n


class JavaScript(Peeler):
    language = "javascript"
    STRING = JS_STR

    def literal_value(self, s):
        return js_val(s)

    def literal(self, value):
        return js_lit(value)

    def fold(self, text):
        L, V = self.L, self.v
        rules = [
            (r"(" + L + r")\s*\+\s*(" + L + r")", lambda m: self.tok(V(m.group(1)) + V(m.group(2)))),
            (r"(?<![\w$\])])\(\s*(" + L + r")\s*\)", lambda m: m.group(1)),
            (r"String\s*\.\s*fromCharCode\s*\(\s*(" + NUM + r"(?:\s*,\s*" + NUM + r")*)\s*\)",
             lambda m: self.tok("".join(chr(int(x, 0)) for x in re.split(r"\s*,\s*", m.group(1).strip())))),
            (r"(?:window\s*\.\s*)?atob\s*\(\s*(" + L + r")\s*\)", self._atob),
            (r"(?:unescape|decodeURIComponent|decodeURI)\s*\(\s*(" + L + r")\s*\)",
             lambda m: self.tok(urllib.parse.unquote(V(m.group(1))))),
            (r"(" + L + r")\s*\.\s*split\s*\(\s*(" + L + r")\s*\)\s*\.\s*reverse\s*\(\s*\)\s*\.\s*join\s*\(\s*(" + L + r")\s*\)",
             lambda m: self.tok(V(m.group(3)).join(self._split(V(m.group(1)), V(m.group(2)))[::-1]))),
            (r"(" + L + r")\s*\.\s*split\s*\(\s*(" + L + r")\s*\)\s*\.\s*join\s*\(\s*(" + L + r")\s*\)",
             lambda m: self.tok(V(m.group(3)).join(self._split(V(m.group(1)), V(m.group(2)))))),
            (r"(" + L + r")\s*\.\s*replace\s*\(\s*(" + L + r")\s*,\s*(" + L + r")\s*\)",
             lambda m: self.tok(V(m.group(1)).replace(V(m.group(2)), V(m.group(3)), 1))),
            (r"\[\s*(" + L + r"(?:\s*,\s*" + L + r")*)\s*\]\s*\.\s*join\s*\(\s*(" + L + r")?\s*\)",
             lambda m: self.tok((V(m.group(2)) if m.group(2) else ",").join(self.items(m.group(1))))),
            # obj["name"] -> obj.name (a property access, not an array of one string)
            (r"(?<=[\w$)\]\x01])\s*\[\s*(" + L + r")\s*\]",
             lambda m: "." + V(m.group(1)) if re.fullmatch(r"[A-Za-z_$][\w$]*", V(m.group(1))) else m.group()),
        ]
        from . import jsobf
        for _ in range(MAX_ROUNDS):
            before = text
            text = self._packer(text)
            text = jsobf.fold_numbers(text)
            text = jsobf.string_array(self, text)
            text = jsobf.proxy_objects(self, text)
            text = jsobf.control_flow(self, text)
            text = self.apply(rules, text)
            text = self._arrays(text)
            if text == before:
                break
        return text

    @staticmethod
    def _split(s, sep):
        return list(s) if sep == "" else s.split(sep)

    def _atob(self, m):
        data = _b64(self.v(m.group(1)))
        if data is None:
            return m.group()
        return self.tok(data.decode("latin-1"))

    def _arrays(self, text):
        """var a = ["x", "y"]; ... a[1] -> "y" (the array never assigned again)"""
        L = self.L
        for m in re.finditer(r"(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*\[\s*(" + L + r"(?:\s*,\s*" + L + r")*)\s*\]",
                             text):
            name, items = m.group(1), re.findall(L, m.group(2))
            if len(re.findall(r"(?<![\w$.])" + re.escape(name) + r"\s*(?:\[[^\]]*\])?\s*=[^=]", text)) > 1 or \
                    re.search(re.escape(name) + r"\s*\.\s*(push|shift|pop|unshift|splice|reverse|sort)\b", text):
                continue
            if re.match(r"_0x[0-9a-f]{3,}", name):
                self.find("obfuscator", "obfuscator.io / javascript-obfuscator", 30, f"string array {name}")

            def sub(k):
                i = int(k.group(1), 0)
                return items[i] if 0 <= i < len(items) else k.group()
            text = re.sub(r"(?<![\w$.])" + re.escape(name) + r"\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]", sub, text)
        return text

    def _packer(self, text):
        """Dean Edwards' packer: eval(function(p,a,c,k,e,d){...}('payload',a,c,'w|w'.split('|'),0,{}))"""
        L = self.L
        m = re.search(r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)\s*\{.*?\}\s*\(\s*"
                      r"(" + L + r")\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(" + L + r")\s*\.\s*split\s*\(\s*(" + L + r")\s*\)",
                      text, re.S)
        if not m:
            return text
        payload, base = self.v(m.group(1)), int(m.group(2))
        words = self.v(m.group(4)).split(self.v(m.group(5)))

        def word(w):
            n = _js_unbase(w.group(), base)
            if n is None or n >= len(words) or not words[n]:
                return w.group()
            return words[n]
        unpacked = re.sub(r"\b\w+\b", word, payload)
        self.find("packer", "Dean Edwards packer", 90, "eval(function(p,a,c,k,e,d)...)")
        end = _balanced_end(text, m.start())
        return text[:m.start()] + self.tokenize(unpacked) + text[end:]

    def unwrap(self, text):
        L = self.L
        layers = []
        for p in (r"(?<![\w$.])(?:window\s*\.\s*)?eval\s*\(\s*(" + L + r")\s*\)",
                  r"(?:new\s+)?Function\s*\(\s*(" + L + r")\s*\)\s*\(",
                  r"set(?:Timeout|Interval)\s*\(\s*(" + L + r")"):
            for m in re.finditer(p, text):
                layers.append(("javascript", self.v(m.group(1))))
        for m in re.finditer(r"document\s*\.\s*write(?:ln)?\s*\(\s*(" + L + r")\s*\)", text):
            layers.append(("html", self.v(m.group(1))))
        return layers

    def detect(self, text):
        if len(re.findall(r"_0x[0-9a-f]{4,6}", text)) > 10:
            self.find("obfuscator", "obfuscator.io / javascript-obfuscator", 50, "_0x… identifiers")
        if re.fullmatch(r"[\s\[\]()!+;]+", text[:2000]) and len(text) > 200:
            self.find("obfuscator", "JSFuck", 90, "only []()!+ characters")
        if "\uff9f\u03c9\uff9f" in text or "\uff9f\u0414\uff9f" in text:
            self.find("obfuscator", "aaencode", 90, "aaencode emoticons")
        if re.search(r"\$=~\[\];\$=\{", text):
            self.find("obfuscator", "jjencode", 90, "jjencode prologue")
        if "#@~^" in text[:200]:
            self.find("obfuscator", "Microsoft Script Encoder (JScript.Encode)", 90, "#@~^ marker")


def _balanced_end(text, start):
    """the end of the call starting at `start` (string literals are tokens there: parentheses balance)"""
    depth, seen = 0, False
    for i in range(start, len(text)):
        if text[i] == "(":
            depth += 1
            seen = True
        elif text[i] == ")":
            depth -= 1
            if seen and depth == 0:
                j = i + 1
                while j < len(text) and text[j] in " ;\t":
                    j += 1
                return j
    return len(text)


# ---- VBScript / VBA ----

VB_STR = r"\"(?:[^\"\n]|\"\")*\""


def vb_lit(s):
    parts, cur = [], ""
    for c in s:
        if ord(c) < 0x20 and c != "\t":
            if cur:
                parts.append('"' + cur.replace('"', '""') + '"')
                cur = ""
            parts.append(f"Chr({ord(c)})")
        else:
            cur += c
    if cur or not parts:
        parts.append('"' + cur.replace('"', '""') + '"')
    return " & ".join(parts)


VB_NUM = r"(?:&[hH][0-9a-fA-F]+|&[oO][0-7]+|\d+)"


def _vb_num(s):
    s = s.lower()
    return int(s[2:], 16) if s.startswith("&h") else int(s[2:], 8) if s.startswith("&o") else int(s)


def _vb_arith(expr):
    """the value of n op n op n (+ - * \\ / evaluated left to right with * \\ / first), or None"""
    toks = re.findall(VB_NUM + r"|[-+*\\/]", expr)
    if not toks:
        return None
    vals, ops = [_vb_num(toks[0])], []
    for op, n in zip(toks[1::2], toks[2::2]):
        n = _vb_num(n)
        if op in "*\\/":
            vals[-1] = vals[-1] * n if op == "*" else (vals[-1] // n if n else 0)
        else:
            vals.append(n)
            ops.append(op)
    out = vals[0]
    for op, v in zip(ops, vals[1:]):
        out = out + v if op == "+" else out - v
    return out


class VBScript(Peeler):
    language = "vbscript"
    STRING = VB_STR

    def literal_value(self, s):
        return s[1:-1].replace('""', '"')

    def literal(self, value):
        return vb_lit(value)

    def fold(self, text):
        text = re.sub(r"\s+_\r?\n\s*", " ", text)  # line continuations
        L, V = self.L, self.v

        def char(m):
            v = _vb_arith(m.group(1))
            return self.tok(chr(v)) if v is not None and 0 <= v < 0x110000 else m.group()
        rules = [
            (r"(?:Chr|ChrW|ChrB)\$?\s*\(\s*(" + VB_NUM + r"(?:\s*[-+*\\/]\s*" + VB_NUM + r")*)\s*\)", char),
            (r"(" + L + r")\s*[&+]\s*(" + L + r")", lambda m: self.tok(V(m.group(1)) + V(m.group(2)))),
            (r"(?<![\w)])\(\s*(" + L + r")\s*\)", lambda m: m.group(1)),
            (r"StrReverse\s*\(\s*(" + L + r")\s*\)", lambda m: self.tok(V(m.group(1))[::-1])),
            (r"Replace\s*\(\s*(" + L + r")\s*,\s*(" + L + r")\s*,\s*(" + L + r")\s*\)",
             lambda m: self.tok(re.sub(re.escape(V(m.group(2))), lambda _: V(m.group(3)), V(m.group(1)), flags=re.I))),
            (r"(LCase|UCase)\s*\(\s*(" + L + r")\s*\)",
             lambda m: self.tok(V(m.group(2)).lower() if m.group(1).lower() == "lcase" else V(m.group(2)).upper())),
            (r"Mid\s*\(\s*(" + L + r")\s*,\s*(\d+)\s*(?:,\s*(\d+))?\s*\)",
             lambda m: self.tok(V(m.group(1))[int(m.group(2)) - 1:
                                              (int(m.group(2)) - 1 + int(m.group(3))) if m.group(3) else None])),
        ]
        return self.apply(rules, text, re.I)

    def unwrap(self, text):
        layers = []
        for m in re.finditer(r"(?im)^[ \t]*(?:Execute|ExecuteGlobal)\s*\(?\s*(" + self.L + r")\s*\)?[ \t]*$", text):
            layers.append(("vbscript", self.v(m.group(1))))
        for m in re.finditer(r"(?i)\bEval\s*\(\s*(" + self.L + r")\s*\)", text):
            layers.append(("vbscript", self.v(m.group(1))))
        return layers

    def unwrap_rendered(self, text):
        return command_lines(text)

    def detect(self, text):
        if "#@~^" in text[:200]:
            self.find("obfuscator", "Microsoft Script Encoder (VBScript.Encode)", 90, "#@~^ marker")
        n = len(re.findall(r"(?i)\bchrw?\s*\(", text))
        if n > 30:
            self.find("obfuscator", "character-code strings", min(80, n), f"{n} Chr() calls")


# ---- batch ----

BATCH_ENV = {"comspec": r"C:\WINDOWS\system32\cmd.exe", "public": r"C:\Users\Public", "windir": r"C:\WINDOWS",
             "systemroot": r"C:\WINDOWS", "programfiles": r"C:\Program Files", "programdata": r"C:\ProgramData",
             "allusersprofile": r"C:\ProgramData", "commonprogramfiles": r"C:\Program Files\Common Files",
             "pathext": ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
             "processor_architecture": "AMD64", "os": "Windows_NT", "systemdrive": "C:"}


class Batch(Peeler):
    language = "batch"

    def fold(self, text):
        env = dict(BATCH_ENV)
        out_lines = []
        for line in text.splitlines():
            # carets escape the next character outside quotes
            line = self._uncaret(line)
            line = self._expand(line, env)
            # set "name=value" (quotes bound the value) / set name=value (trailing spaces belong to it)
            m = re.match(r"(?i)^\s*@?set\s+\"([^=\"]+)=(.*)\"\s*$", line) or \
                re.match(r"(?i)^\s*@?set\s+([^=\"\s/][^=\"\s]*)=(.*)$", line)
            if m:
                env[m.group(1).lower()] = m.group(2)
            out_lines.append(line)
        return "\n".join(out_lines)

    @staticmethod
    def _uncaret(line):
        out, quoted, i = [], False, 0
        while i < len(line):
            c = line[i]
            if c == '"':
                quoted = not quoted
            if c == "^" and not quoted and i + 1 < len(line):
                out.append(line[i + 1])
                i += 2
                continue
            out.append(c)
            i += 1
        return "".join(out)

    def _expand(self, line, env):
        def var(m):
            name, op = m.group(1).lower(), m.group(2)
            if name not in env:
                return m.group()
            v = env[name]
            if not op:
                return v
            sm = re.fullmatch(r":~\s*(-?\d+)(?:\s*,\s*(-?\d+))?", op)
            if sm:
                start = int(sm.group(1))
                start = max(0, len(v) + start) if start < 0 else start
                if sm.group(2) is None:
                    return v[start:]
                n = int(sm.group(2))
                end = len(v) + n if n < 0 else start + n
                self.find("obfuscator", "Invoke-DOSfuscation style", 10, "variable substrings")
                return v[start:end]
            rm = re.fullmatch(r":(\*?)([^=]*)=(.*)", op, re.S)
            if rm:
                pat = re.escape(rm.group(2))
                if rm.group(1):
                    pat = r"^.*?" + pat
                return re.sub(pat, lambda _: rm.group(3), v, flags=re.I)
            return m.group()
        for _ in range(8):
            new = re.sub(r"%([^%:\s]+)(:[^%]*)?%", var, line)
            if new == line:
                break
            line = new
        return line

    def unwrap(self, text):
        layers = command_lines(text)
        for m in re.finditer(r"(?i)\bcmd(?:\.exe)?\s+/[ck]\s+\"((?:[^\"]|\"\")+)\"", text):
            layers.append(("batch", m.group(1)))
        for m in re.finditer(r"(?i)\bmshta(?:\.exe)?\s+\"?(vbscript|javascript):(.+?)\"?\s*$", text, re.M):
            layers.append(("vbscript" if m.group(1).lower() == "vbscript" else "javascript", m.group(2)))
        return layers


# ---- Python ----

def _py_eval(node, names):
    """the value of a constant expression, on a whitelist of pure functions; raises ValueError"""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple)):
        return [_py_eval(e, names) for e in node.elts]
    if isinstance(node, ast.Name):
        if node.id in names:
            return names[node.id]
        raise ValueError(node.id)
    if isinstance(node, ast.BinOp):
        a, b = _py_eval(node.left, names), _py_eval(node.right, names)
        if isinstance(node.op, ast.Add) and type(a) is type(b) and isinstance(a, (str, bytes, int, list)):
            return a + b
        if isinstance(node.op, ast.Mult) and isinstance(a, (str, bytes)) and isinstance(b, int) and b < 1 << 16:
            return a * b
        if isinstance(a, int) and isinstance(b, int):
            ops = {ast.BitXor: lambda: a ^ b, ast.Sub: lambda: a - b, ast.Mult: lambda: a * b, ast.Mod: lambda: a % b,
                   ast.BitAnd: lambda: a & b, ast.BitOr: lambda: a | b}
            if type(node.op) in ops:
                return ops[type(node.op)]()
        raise ValueError("operator")
    if isinstance(node, ast.Subscript):
        v = _py_eval(node.value, names)
        sl = node.slice
        if isinstance(sl, ast.Slice):
            parts = [None if p is None else _py_eval(p, names) for p in (sl.lower, sl.upper, sl.step)]
            return v[slice(*parts)]
        return v[_py_eval(sl, names)]
    if isinstance(node, ast.GeneratorExp) or isinstance(node, ast.ListComp):
        if len(node.generators) != 1 or node.generators[0].ifs or not isinstance(node.generators[0].target, ast.Name):
            raise ValueError("comprehension")
        g = node.generators[0]
        out = []
        for item in _py_eval(g.iter, names):
            out.append(_py_eval(node.elt, dict(names, **{g.target.id: item})))
        return out
    if isinstance(node, ast.Call):
        fn = _py_callee(node.func)
        args = [_py_eval(a, names) for a in node.args]
        kw = {k.arg: _py_eval(k.value, names) for k in node.keywords}
        if fn in PY_PURE:
            return PY_PURE[fn](*args, **kw)
        if isinstance(node.func, ast.Attribute):
            obj = _py_eval(node.func.value, names)
            meth = node.func.attr
            if isinstance(obj, (str, bytes)) and meth in ("decode", "encode", "join", "replace", "strip", "split",
                                                           "lower", "upper", "translate", "hex"):
                if meth == "join":
                    return obj.join(args[0])
                return getattr(obj, meth)(*args, **kw)
        raise ValueError(f"call {fn}")
    raise ValueError(type(node).__name__)


def _py_callee(f):
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Call) and _py_callee(f.func) in ("__import__", "importlib.import_module") and f.args             and isinstance(f.args[0], ast.Constant):
        return f.args[0].value
    if isinstance(f, ast.Attribute):
        inner = _py_callee(f.value)
        return f"{inner}.{f.attr}" if inner else None
    return None


def _rot13(s, enc="rot13"):
    return codecs.decode(s, enc)


PY_PURE = {}
for _mod in ("base64.", ""):
    PY_PURE.update({_mod + "b64decode": lambda s, *a, **k: base64.b64decode(s),
                    _mod + "b32decode": lambda s, *a, **k: base64.b32decode(s),
                    _mod + "b16decode": lambda s, *a, **k: base64.b16decode(s, casefold=True),
                    _mod + "b85decode": lambda s: base64.b85decode(s),
                    _mod + "a85decode": lambda s: base64.a85decode(s),
                    _mod + "urlsafe_b64decode": lambda s: base64.urlsafe_b64decode(s),
                    _mod + "decodebytes": lambda s: base64.decodebytes(s)})
for _mod in ("zlib.", ""):
    PY_PURE[_mod + "decompress"] = lambda d, *a: _decompress(d) or (_ for _ in ()).throw(ValueError("data"))
PY_PURE.update({"bz2.decompress": bz2.decompress, "lzma.decompress": lzma.decompress, "gzip.decompress": gzip.decompress,
                "codecs.decode": lambda s, enc="utf-8", *a: codecs.decode(s, enc), "bytes.fromhex": bytes.fromhex,
                "binascii.unhexlify": binascii.unhexlify, "binascii.a2b_base64": binascii.a2b_base64,
                "chr": chr, "ord": ord, "str": str, "bytes": lambda *a: bytes(*a), "bytearray": lambda *a: bytes(*a),
                "list": list, "reversed": lambda x: list(reversed(x)), "int": int, "len": len,
                "''.join": "".join})


class Python(Peeler):
    language = "python"

    def _constants(self, tree):
        """module-level names bound once to a constant"""
        names, counts = {}, {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    if isinstance(t, ast.Name):
                        counts[t.id] = counts.get(t.id, 0) + 1
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                    and counts.get(node.targets[0].id) == 1:
                try:
                    names[node.targets[0].id] = _py_eval(node.value, names)
                except Exception:
                    pass
        return names

    def unwrap(self, text):
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            return []
        names = self._constants(tree)
        layers = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _py_callee(node.func) in ("exec", "eval", "compile") and node.args:
                try:
                    v = _py_eval(node.args[0], names)
                except Exception:
                    continue
                if isinstance(v, bytes):
                    if v[:1] in (b"\xe3", b"c") and len(v) > 16 and not _as_text(v):
                        self.binaries.append(("marshalled Python code object", v))
                        continue
                    v = _as_text(v)
                if isinstance(v, str) and v.strip():
                    layers.append(("python", v))
            elif isinstance(node, ast.Call) and _py_callee(node.func) in ("marshal.loads", "loads") and node.args:
                try:
                    v = _py_eval(node.args[0], names)
                except Exception:
                    continue
                if isinstance(v, bytes):
                    self.binaries.append(("marshalled Python code object", v))
                    self.find("obfuscator", "marshalled code", 40, "marshal.loads of a constant")
        return layers

    def detect(self, text):
        if "__pyarmor__" in text or "pytransform" in text or "PyArmor" in text:
            self.find("protector", "PyArmor", 90, "__pyarmor__ / pytransform")
        if re.search(r"exec\s*\(\s*(?:__import__\(['\"])?(?:base64|zlib|marshal|lzma|bz2)", text):
            self.find("obfuscator", "encoded exec layers", 40, "exec of decoded data")


# ---- shell ----

class Shell(Peeler):
    language = "shell"

    def unwrap(self, text):
        layers = []
        for m in re.finditer(r"echo\s+(?:-n\s+)?['\"]?([A-Za-z0-9+/=]{16,})['\"]?\s*\|\s*base64\s+(?:-d|--decode)\b", text):
            data = _b64(m.group(1))
            t = _as_text(data) if data else None
            if t:
                layers.append(("shell", t))
        return layers


# ---- HTML / HTA / WSF ----

def html_scripts(text):
    out = []
    for m in re.finditer(r"(?is)<script\b([^>]*)>(.*?)</script\s*>", text):
        attrs, body = m.group(1).lower(), m.group(2)
        lang = "vbscript" if "vbscript" in attrs or "vbs" in attrs else "javascript"
        if body.strip():
            out.append((lang, body))
    return out


# ---- the Microsoft Script Encoder (VBScript.Encode / JScript.Encode: .vbe, .jse, encoded script blocks) ----
#
# Each character below 0x80 goes through one of three substitution tables, chosen by its position in a 64-long
# sequence; < > @ CR LF are escaped (@! @* @$ @# @&) but count in the sequence, characters above 0x7F pass as
# they are and do not count. The tables and the
# sequence were read off Windows' own encoder (scrrun.dll's Scripting.Encoder) by encoding every character at
# every position (tests/tools/realtools.py script_encode re-checks them against it).
SE_SEQ = "0120121221210212021200122102122100212120200120210212001220012021"
SE_PLAIN = "\t" + "".join(chr(c) for c in range(32, 127))
SE_TABLES = ['7~ZE:yY\'vcbMQSR &Tq+f*X\x7f{01lI<x>_@)$/93o!u(BFJ\\H6K}]jPi#\tpet,wD?m|C8^[nWL4r%VshUG25.dO;-Aaz"`kN=',
             'i,er[fuLEv*C3B cJZ8y2Wl+FRO=p<{>Q@z~;GAwV_&xndtg}h5"U:`jqoI\\]\'Y%|#m(19\x7f6T4bN0^s\tKa$MkD!7SXH.P-)?',
             'dP"Ja^][B`#e_~ORz!F &c*vG%,)i<\'>g@bAZf2sMCq9|SH1rnpI?Kj.\x7f(5}$-T7{=l4mN+0otkL3V:xWw;D/YE\\h6Xy\tu8U']
SE_DECODE = [{e: p for p, e in zip(SE_PLAIN, t)} for t in SE_TABLES]
SE_ESC = {"&": "\n", "#": "\r", "*": ">", "!": "<", "$": "@"}
SE_BLOCK = re.compile(r"#@~\^([A-Za-z0-9+/]{6})==(.*?)([A-Za-z0-9+/]{6})==\^#~@", re.S)


def script_decode_block(body):
    out, i, k = [], 0, 0
    while i < len(body):
        c = body[i]
        if c == "@" and i + 1 < len(body) and body[i + 1] in SE_ESC:
            out.append(SE_ESC[body[i + 1]])
            k += 1  # an escaped character takes its place in the sequence too
            i += 2
            continue
        if ord(c) < 0x80:
            out.append(SE_DECODE[int(SE_SEQ[k % 64])].get(c, c))
            k += 1
        else:
            out.append(c)
        i += 1
    return "".join(out)


def script_decode(text):
    """the text with its Script Encoder blocks decoded (and the language markers made plain)"""
    out = SE_BLOCK.sub(lambda m: script_decode_block(m.group(2)), text)
    return re.sub(r"(?i)(language\s*=\s*[\"']?)(vbscript|jscript|javascript)\.encode", r"\1\2", out)


PEELERS = {"powershell": PowerShell, "javascript": JavaScript, "vbscript": VBScript, "batch": Batch,
           "python": Python, "shell": Shell}


def peel(text, language, max_layers=MAX_LAYERS):
    """the layers of a script, outermost first"""
    layers, binaries, findings = [], [], {}
    queue = [(language, text)]
    seen = set()
    while queue and len(layers) < max_layers:
        lang, t = queue.pop(0)
        if (lang, t) in seen:
            continue
        seen.add((lang, t))
        if "#@~^" in t:
            decoded = script_decode(t)
            if decoded != t:
                layers.append({"language": lang or "encoded script", "text": t})
                findings.setdefault("Microsoft Script Encoder", {
                    "kind": "obfuscator", "name": "Microsoft Script Encoder", "confidence": 95,
                    "evidence": [f"{len(SE_BLOCK.findall(t))} #@~^ ... ^#~@ block(s) (VBScript.Encode / JScript.Encode)"]})
                queue.insert(0, (guess_script(decoded) or lang, decoded))
                continue
        if lang in ("html", "hta", "wsf"):
            layers.append({"language": lang, "text": t})
            queue.extend(html_scripts(t))
            continue
        cls = PEELERS.get(lang)
        if cls is None:
            guessed = guess_script(t)
            cls = PEELERS.get(guessed)
            if cls is None:
                layers.append({"language": lang or "text", "text": t})
                continue
            lang = guessed
        p = cls()
        p.detect(t)
        held, restore = protect(t, lang)
        out, inner = p.process(held)
        folded = restore(out)
        layers.append({"language": lang, "text": folded})
        for kind, value in blob_layers(folded, lang):
            binaries.append(value)
        binaries.extend(p.binaries)
        for f in p.findings.values():
            g = findings.setdefault(f["name"], dict(f, evidence=list(f["evidence"])))
            if g is not f:
                g["confidence"] = max(g["confidence"], f["confidence"])
        for ilang, itext in inner:
            if ilang not in PEELERS and ilang not in ("html",):
                ilang = guess_script(itext) or ilang
            # a layer whose language its own content contradicts (eval of PowerShell in JS...) takes its own
            g = guess_script(itext)
            if g and g != ilang and ilang != "html":
                ilang = g
            queue.append((ilang, itext))
    if len(layers) > 1:
        findings.setdefault("layered script", {"kind": "obfuscator", "name": "layered script", "confidence": 60,
                                               "evidence": [f"{len(layers)} layers: " +
                                                            " > ".join(x["language"] for x in layers[:6])]})
    return {"layers": layers, "binaries": binaries, "findings": sorted(findings.values(), key=lambda f: -f["confidence"])}
