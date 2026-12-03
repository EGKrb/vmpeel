"""Obfuscated scripts for the tests, built the ways script obfuscators build them (Invoke-Obfuscation's tokens,
encodings and launchers, Dean Edwards' packer, eval layers, Chr() strings, DOSfuscation, Python exec layers).
Each comes with its innermost, plain payload: peel must find it.

    python scriptobf.py <out dir>     writes the samples and samples.json ({file: payload})
"""

import base64
import json
import os
import random
import sys
import zlib

PS_PAYLOAD = "Write-Output 'peeled powershell payload'; Write-Output (6*7)"
JS_PAYLOAD = 'console.log("peeled javascript payload " + (6 * 7));'
VB_PAYLOAD = 'WScript.Echo "peeled vbscript payload"'
PY_PAYLOAD = "print('peeled python payload', 6 * 7)"
BAT_PAYLOAD = "echo peeled batch payload"


def ps_sq(s):
    return "'" + s.replace("'", "''") + "'"


def ps_layers():
    rnd = random.Random(7)
    # layer 1: the payload as character codes xor-ed, joined and invoked
    k = 0x23
    codes = ",".join(str(ord(c) ^ k) for c in PS_PAYLOAD)
    l1 = f"-join (({codes}) | ForEach-Object {{[char]($_ -bxor 0x{k:x})}}) | &( $ShellId[1]+$ShellId[13]+'x')"
    # layer 2: layer 1 as a reordered format string, concatenations and backticks, through Invoke-Expression
    pieces = [l1[i:i + 9] for i in range(0, len(l1), 9)]
    order = list(range(len(pieces)))
    rnd.shuffle(order)
    fmt = "".join("{" + str(order.index(i)) + "}" for i in range(len(pieces)))
    args = ",".join(ps_sq(pieces[i]) for i in order)
    # ticks only before letters that are no escapes (`0 `a `b `e `f `n `r `t `u `v are), as Invoke-Obfuscation
    ticked = "".join(("`" + c) if c.isalpha() and c.lower() not in "abefnrtuv" else c for c in "InVoKe-ExPrEsSiOn")
    l2 = f"{ticked} ((\"{fmt}\" -f {args}))"
    # layer 3: layer 2 compressed (raw deflate) in Base64, inflated by a DeflateStream and invoked
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    blob = base64.b64encode(comp.compress(l2.encode()) + comp.flush()).decode()
    l3 = ("# launcher: don't run this\n"
          "$s = New-Object IO.MemoryStream(,[Convert]::FromBase64String('" + blob + "'))\n"
          "IEX (New-Object IO.StreamReader(New-Object IO.Compression.DeflateStream($s,"
          "[IO.Compression.CompressionMode]::Decompress))).ReadToEnd()\n")
    # layer 4: layer 3 as an encoded command
    l4 = "@echo off\r\npowershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand " + \
         base64.b64encode(l3.encode("utf-16-le")).decode() + "\r\n"
    return {"ps_layers.ps1": l3, "ps_launcher.bat": l4}


def js_pack(code):
    """Dean Edwards' packer (base 36 here): words replaced by their index"""
    words = []
    for w in sorted(set(__import__("re").findall(r"\b\w+\b", code)), key=lambda x: -code.count(x)):
        words.append(w)
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"

    def enc(n):
        s = ""
        while True:
            s = digits[n % 36] + s
            n //= 36
            if not n:
                return s
    keys = {w: enc(i) for i, w in enumerate(words)}
    k = [""] * len(words)
    for w, e in keys.items():
        k[int(e, 36)] = w if w != e else ""
    payload = __import__("re").sub(r"\b\w+\b", lambda m: keys[m.group()], code)
    payload = payload.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n")
    return ("eval(function(p,a,c,k,e,d){e=function(c){return c.toString(36)};if(!''.replace(/^/,String)){while(c--)"
            "{d[c.toString(a)]=k[c]||c.toString(a)}k=[function(e){return d[e]}];e=function(){return'\\\\w+'};c=1};"
            "while(c--){if(k[c]){p=p.replace(new RegExp('\\\\b'+e(c)+'\\\\b','g'),k[c])}}return p}"
            f"('{payload}',36,{len(words)},'{'|'.join(k)}'.split('|'),0,{{}}))")


def js_layers():
    # layer 1: the payload in a string array (obfuscator.io's way), characters as codes
    l1 = ("var _0x4f2a = [\"\\x63\\x6f\\x6e\\x73\\x6f\\x6c\\x65\", \"log\", \"peeled javascript \" + \"payload \"];\n"
          "this[_0x4f2a[0]] ? 0 : 0;\n"
          "eval(String.fromCharCode(" + ",".join(str(ord(c)) for c in JS_PAYLOAD) + "));\n")
    # layer 2: layer 1 packed
    l2 = "// packed: don't edit\n" + js_pack(l1) + "\n"
    # layer 3: layer 2 in Base64, through eval(atob())
    l3 = "var x = /it's a regex/g;\neval(atob(\"" + base64.b64encode(l2.encode()).decode() + "\"));\n"
    return {"js_layers.js": l3}


def vb_layers():
    l1 = "Execute " + " & ".join(f"Chr({ord(c)})" for c in VB_PAYLOAD)
    l2 = "' it's encoded\nDim s\nExecute StrReverse(\"" + l1[::-1].replace('"', '""') + "\")\n"
    return {"vb_layers.vbs": l2}


def bat_layers():
    # DOSfuscation: the command spelled from substrings of a variable, carets
    alphabet = "abcdefghijklmnopqrstuvwxyz "
    spelled = "".join(f"%al:~{alphabet.index(c)},1%" if c in alphabet else c for c in BAT_PAYLOAD)
    return {"bat_layers.bat": "@e^c^h^o off\r\nset al=" + alphabet + "\r\ncmd /c \"" + spelled + "\"\r\n"}


def py_layers():
    l1 = "exec(''.join(chr(c) for c in [" + ",".join(str(ord(c)) for c in PY_PAYLOAD) + "]))"
    l2 = "import base64, zlib\nexec(zlib.decompress(base64.b64decode(" + \
         repr(base64.b64encode(zlib.compress(l1.encode())).decode()) + ")))\n"
    l3 = "exec(__import__('codecs').decode(" + repr(__import__("codecs").encode(l2, "rot13")) + ", 'rot13'))\n"
    return {"py_layers.py": l3}


def main(out):
    os.makedirs(out, exist_ok=True)
    samples = {}
    for maker, payload in ((ps_layers, PS_PAYLOAD), (js_layers, JS_PAYLOAD), (vb_layers, VB_PAYLOAD),
                           (bat_layers, BAT_PAYLOAD), (py_layers, PY_PAYLOAD)):
        for name, text in maker().items():
            with open(os.path.join(out, name), "w", encoding="utf-8", newline="") as f:
                f.write(text)
            samples[name] = payload
    with open(os.path.join(out, "samples.json"), "w") as f:
        json.dump(samples, f, indent=1)
    return samples


if __name__ == "__main__":
    main(sys.argv[1])
