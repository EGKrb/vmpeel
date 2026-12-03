"""A JavaScript program in the shape javascript-obfuscator (obfuscator.io) gives its output, for the tests (the tool
itself is not installed here): a string array behind a function, rotated - the IIFE shifts it until a checksum of
parseInt()s of numeric-prefixed entries equals a constant -, an accessor with an index offset and the tool's
runtime decoders (Base64 with its alphabet, RC4 with a key per call), aliases of the accessor, control flow
flattened into a '2|0|1'.split('|') switch, and proxy objects for operators and strings.

    python jsobfio.py <out dir>     writes plain.js and obf_<none|base64|rc4>.js
"""

import base64
import os
import random
import struct
import sys

PLAIN = """function greet(name) { return "Hello, " + name + "!"; }
function compute(a, b) { var s = a + b; var p = a * b; return s * 10 + p; }
console.log(greet("peel"));
console.log("sum/product: " + compute(6, 7));
console.log(["alpha", "beta", "gamma \\u00e9"].join("-"));
"""
STRINGS = ["Hello, ", "!", "log", "2|0|1", "split", "sum/product: ", "alpha", "beta", "gamma é", "join", "-", "peel"]
CUSTOM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="
STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="


def b64(s):
    return base64.b64encode(s.encode("utf-8")).decode().translate(str.maketrans(STD, CUSTOM)).rstrip("=")


def rc4(s, key):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + ord(key[i % len(key)])) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = []
    for ch in s:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(chr(ord(ch) ^ S[(S[i] + S[j]) % 256]))
    return "".join(out)


def js_str(s):
    return "'" + "".join(c if 0x20 <= ord(c) < 0x7F and c not in "'\\" else
                         (f"\\x{ord(c):02x}" if ord(c) < 0x100 else f"\\u{ord(c):04x}") for c in s) + "'"


def js_num(v):
    """JavaScript's double arithmetic, as Python floats"""
    return float(v)


def make(encoding, seed=11):
    rnd = random.Random(seed)
    off = 0x1a0
    junk = [f"{rnd.randrange(10 ** 5, 10 ** 7)}{''.join(rnd.choice('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP') for _ in range(6))}"
            for _ in range(6)]
    final = STRINGS + junk
    rnd.shuffle(final)
    keys = {s: "".join(rnd.choice("abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#$%") for _ in range(4))
            for s in final}

    def enc(s):
        if encoding == "base64":
            return b64(s)
        if encoding == "rc4":
            return b64(rc4(s, keys[s]))
        return s

    def call(alias, s):
        idx = hex(final.index(s) + off)
        return f"{alias}({idx},{js_str(keys[s])})" if encoding == "rc4" else f"{alias}({idx})"
    # the checksum, computed with JavaScript's doubles on the final order
    jidx = [final.index(j) for j in junk]
    import re

    def pint(s):
        return float(int(re.match(r"\d+", s).group()))
    terms = [(1, 0x1), (-1, 0x2), (1, 0x3), (1, 0x4), (-1, 0x5), (1, 0x6)]
    v = 0.0
    expr_parts = []
    for (sign, div), j in zip(terms, junk):
        t = pint(j) / div
        v = v + t if sign > 0 else v - t
        expr_parts.append(("+" if sign > 0 else "+-") + f"parseInt({call('_0xc', j)})/{hex(div)}")
    expr = "".join(expr_parts)[1:]
    target = v
    k = rnd.randrange(3, len(final) - 2)
    shipped = final[-k:] + final[:-k]
    arr = ",".join(js_str(enc(s)) for s in shipped)
    decoder = ""
    if encoding in ("base64", "rc4"):
        decoder = ("if(_0x3a9e['qWeRtY']===undefined){var _0x7=function(_0x8){var _0x9='" + CUSTOM + "';var _0xa='',_0xb='';"
                   "for(var _0xc1=0x0,_0xd,_0xe,_0xf=0x0;_0xe=_0x8['charAt'](_0xf++);~_0xe&&(_0xd=_0xc1%0x4?_0xd*0x40+_0xe:_0xe,"
                   "_0xc1++%0x4)?_0xa+=String['fromCharCode'](0xff&_0xd>>(-0x2*_0xc1&0x6)):0x0){_0xe=_0x9['indexOf'](_0xe);}"
                   "for(var _0x10=0x0,_0x11=_0xa['length'];_0x10<_0x11;_0x10++){_0xb+='%'+('00'+_0xa['charCodeAt'](_0x10)"
                   "['toString'](0x10))['slice'](-0x2);}return decodeURIComponent(_0xb);};")
        if encoding == "rc4":
            decoder += ("var _0x12=function(_0x13,_0x14){var _0x15=[],_0x16=0x0,_0x17,_0x18='';_0x13=_0x7(_0x13);var _0x19;"
                        "for(_0x19=0x0;_0x19<0x100;_0x19++){_0x15[_0x19]=_0x19;}for(_0x19=0x0;_0x19<0x100;_0x19++){_0x16="
                        "(_0x16+_0x15[_0x19]+_0x14['charCodeAt'](_0x19%_0x14['length']))%0x100;_0x17=_0x15[_0x19];_0x15[_0x19]"
                        "=_0x15[_0x16];_0x15[_0x16]=_0x17;}_0x19=0x0;_0x16=0x0;for(var _0x1a=0x0;_0x1a<_0x13['length'];_0x1a++)"
                        "{_0x19=(_0x19+0x1)%0x100;_0x16=(_0x16+_0x15[_0x19])%0x100;_0x17=_0x15[_0x19];_0x15[_0x19]=_0x15[_0x16];"
                        "_0x15[_0x16]=_0x17;_0x18+=String['fromCharCode'](_0x13['charCodeAt'](_0x1a)^_0x15[(_0x15[_0x19]+"
                        "_0x15[_0x16])%0x100]);}return _0x18;};_0x3a9e['aSdFgH']=_0x12;")
        else:
            decoder += "_0x3a9e['aSdFgH']=_0x7;"
        decoder += "_0x3a9e['qWeRtY']=!![];}"
        use = "_0x6=_0x3a9e['aSdFgH'](_0x6" + (",_0x5" if encoding == "rc4" else "") + ");"
    else:
        use = ""
    T = lambda s: call("_0x11", s)  # noqa: E731
    U = lambda s: call("_0x22", s)  # noqa: E731
    out = (
        "function _0x2f1c(){var _0x5b=[" + arr + "];_0x2f1c=function(){return _0x5b;};return _0x2f1c();}\n"
        "function _0x3a9e(_0x1,_0x2){var _0x3=_0x2f1c();return _0x3a9e=function(_0x4,_0x5){_0x4=_0x4-" + hex(off) +
        ";var _0x6=_0x3[_0x4];" + decoder + use + "return _0x6;},_0x3a9e(_0x1,_0x2);}\n"
        "(function(_0xa,_0xb){var _0xc=_0x3a9e,_0xd=_0xa();while(!![]){try{var _0xe=" + expr + ";if(_0xe===_0xb)break;"
        "else _0xd['push'](_0xd['shift']());}catch(_0xf){_0xd['push'](_0xd['shift']());}}}(_0x2f1c," + repr_num(target) + "));\n"
        "function greet(_0x10){var _0x11=_0x3a9e,_0x12={'aBcDe':function(_0x13,_0x14){return _0x13+_0x14;},'fGhIj':" +
        T("Hello, ") + "};return _0x12['aBcDe'](_0x12['aBcDe'](_0x12['fGhIj'],_0x10)," + T("!") + ");}\n"
        "function compute(_0x20,_0x21){var _0x22=_0x3a9e,_0x23=" + U("2|0|1") + "[" + U("split") + "]('|'),_0x24=0x0;"
        "while(!![]){switch(_0x23[_0x24++]){case'0':var _0x25=_0x20*_0x21;continue;case'1':return _0x26*0xa+_0x25;"
        "case'2':var _0x26=_0x20+_0x21;continue;}break;}}\n"
        "var _0x30=_0x3a9e;console[" + call("_0x30", "log") + "](greet(" + call("_0x30", "peel") + "));\n"
        "console[" + call("_0x30", "log") + "](" + call("_0x30", "sum/product: ") + "+compute(0x6,0x7));\n"
        "console[" + call("_0x30", "log") + "]([" + call("_0x30", "alpha") + "," + call("_0x30", "beta") + "," +
        call("_0x30", "gamma é") + "][" + call("_0x30", "join") + "](" + call("_0x30", "-") + "));\n")
    return out


def repr_num(v):
    if v == int(v) and abs(v) < 2 ** 53:
        return hex(int(v)) if v >= 0 else "-" + hex(int(-v))
    return repr(v)


def main(out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "plain.js"), "w", encoding="utf-8") as f:
        f.write(PLAIN)
    for enc in ("none", "base64", "rc4"):
        with open(os.path.join(out, f"obf_{enc}.js"), "w", encoding="utf-8") as f:
            f.write(make(enc))


if __name__ == "__main__":
    main(sys.argv[1])
