"""A C# program whose strings are encrypted the ways .NET obfuscators encrypt them, for the tests (no obfuscator
could be installed here):

  * D("..."): each character xor-ed with a key that depends on its position;
  * G(id): SmartAssembly's way, an index into a static byte blob (an array initializer: InitializeArray), xor-ed,
    decoded as UTF-8;
  * Z[i]: a static string array the static constructor decrypts from Base64.

    python netstrings.py <out dir>     writes StrSample.cs and expected.txt
"""

import base64
import os
import sys

TEXTS_D = ["position-keyed xor", "second D string", "unicode é中 ok"]
TEXTS_G = ["blob string zero", "blob string one", "blob: üñ"]
TEXTS_Z = ["cctor string A", "cctor string B"]


def enc_d(s):
    return "".join(chr(ord(c) ^ ((0x5A + 7 * i) & 0xFF)) for i, c in enumerate(s))


def cs_lit(s):
    return '"' + "".join(c if 0x20 <= ord(c) < 0x7F and c not in '"\\' else f"\\u{ord(c):04x}" for c in s) + '"'


def main(out):
    os.makedirs(out, exist_ok=True)
    blob, offs = bytearray(), [0]
    for t in TEXTS_G:
        blob += bytes(b ^ 0x33 for b in t.encode("utf-8"))
        offs.append(len(blob))
    zenc = [base64.b64encode(bytes(b ^ 0x5C for b in t.encode("utf-8"))).decode() for t in TEXTS_Z]
    lines, expected = [], []
    for t in TEXTS_D:
        lines.append(f"            Console.WriteLine(S.D({cs_lit(enc_d(t))}));")
        expected.append(t)
    for i, t in enumerate(TEXTS_G):
        lines.append(f"            Console.WriteLine(\"[\" + S.G({i}) + \"]\");")
        expected.append(f"[{t}]")
    for i, t in enumerate(TEXTS_Z):
        lines.append(f"            Console.WriteLine(S.Z[{i}]);")
        expected.append(t)
    lines.append("            Console.WriteLine(\"plain \" + 42);")
    expected.append("plain 42")
    src = f"""using System;
using System.Text;

static class S
{{
    static readonly byte[] blob = new byte[] {{ {", ".join(str(b) for b in blob)} }};
    static readonly int[] offs = new int[] {{ {", ".join(str(o) for o in offs)} }};
    public static readonly string[] Z;

    static S()
    {{
        string[] e = new string[] {{ {", ".join(cs_lit(z) for z in zenc)} }};
        Z = new string[e.Length];
        for (int j = 0; j < e.Length; j++)
        {{
            byte[] b = Convert.FromBase64String(e[j]);
            for (int i = 0; i < b.Length; i++) b[i] = (byte)(b[i] ^ 0x5C);
            Z[j] = Encoding.UTF8.GetString(b);
        }}
    }}

    public static string D(string s)
    {{
        char[] c = s.ToCharArray();
        for (int i = 0; i < c.Length; i++) c[i] = (char)(c[i] ^ ((0x5A + 7 * i) & 0xFF));
        return new string(c);
    }}

    public static string G(int id)
    {{
        int start = offs[id], len = offs[id + 1] - start;
        byte[] b = new byte[len];
        Buffer.BlockCopy(blob, start, b, 0, len);
        for (int i = 0; i < len; i++) b[i] ^= 0x33;
        return Encoding.UTF8.GetString(b);
    }}
}}

static class Program
{{
    static int Main()
    {{
        Console.OutputEncoding = Encoding.UTF8;
{chr(10).join(lines)}
        return 0;
    }}
}}
"""
    with open(os.path.join(out, "StrSample.cs"), "w", encoding="utf-8") as f:
        f.write(src)
    with open(os.path.join(out, "expected.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(expected) + "\n")
    return expected


if __name__ == "__main__":
    main(sys.argv[1])
