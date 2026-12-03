"""A Java program whose strings are encrypted the ways Java obfuscators encrypt them, for the tests (no obfuscator
could be installed here):

  * Allatori's way: `a("...")`, keyed on the caller's class and method names, read from a stack trace;
  * an int-keyed XOR: `b("...", key)`;
  * Zelix KlassMaster's way: a static String[] z decrypted by the static initializer (a key per index modulo 5,
    switch-selected), the strings read as z[i].

    python javastrings.py <out dir>      writes Main.java (and Strs.java) and the expected output, expected.txt
"""

import os
import sys

TEXTS_A = ["Allatori-style secret", "keyed on its caller", "unicode é中 ok"]
TEXTS_B = ["int-keyed xor", "second string", ""]
TEXTS_Z = ["zkm string one", "zkm string two", "zkm: üñî"]
ZKM_KEYS = [0x21, 0x4C, 0x13, 0x5A, 0x37]


def enc_a(text, cls, method):
    key = cls + method
    return "".join(chr(ord(ch) ^ (ord(key[i % len(key)]) & 0x3F) ^ (i & 0x7)) for i, ch in enumerate(text))


def enc_b(text, k):
    return "".join(chr(ord(ch) ^ ((k + 3 * i) & 0xFF)) for i, ch in enumerate(text))[::-1]


def enc_z(text):
    return "".join(chr(ord(ch) ^ ZKM_KEYS[i % 5]) for i, ch in enumerate(text))


def java_lit(s):
    # \u escapes are translated before Java lexes the source (\u000a would end the line): octal below 0x100
    return '"' + "".join(c if 0x20 <= ord(c) < 0x7F and c not in '"\\' else
                         f"\\{ord(c):03o}" if ord(c) < 0x100 else f"\\u{ord(c):04x}" for c in s) + '"'


def main(out):
    os.makedirs(out, exist_ok=True)
    calls = []
    expected = []
    for i, t in enumerate(TEXTS_A):
        calls.append(f'        System.out.println(Strs.a({java_lit(enc_a(t, "Main", "main"))}));')
        expected.append(t)
    for i, t in enumerate(TEXTS_B):
        k = 17 + 40 * i
        calls.append(f'        System.out.println("[" + Strs.b({java_lit(enc_b(t, k))}, {k}) + "]");')
        expected.append(f"[{t}]")
    calls.append("        helper();")
    expected.append(TEXTS_A[1] + "|" + TEXTS_B[1])
    for i, t in enumerate(TEXTS_Z):
        calls.append(f"        System.out.println(z[{i}]);")
        expected.append(t)
    calls.append('        System.out.println("plain " + 42);')
    expected.append("plain 42")
    zarr = ", ".join(java_lit(enc_z(t)) for t in TEXTS_Z)
    main_java = f"""public class Main {{
    static final String[] z;
    static {{
        String[] enc = new String[] {{ {zarr} }};
        String[] dec = new String[enc.length];
        for (int j = 0; j < enc.length; j++) {{
            char[] c = enc[j].toCharArray();
            for (int i = 0; i < c.length; i++) {{
                int key;
                switch (i % 5) {{
                    case 0: key = {ZKM_KEYS[0]}; break;
                    case 1: key = {ZKM_KEYS[1]}; break;
                    case 2: key = {ZKM_KEYS[2]}; break;
                    case 3: key = {ZKM_KEYS[3]}; break;
                    default: key = {ZKM_KEYS[4]};
                }}
                c[i] ^= key;
            }}
            dec[j] = new String(c).intern();
        }}
        z = dec;
    }}

    static void helper() {{
        System.out.println(Strs.a({java_lit(enc_a(TEXTS_A[1], "Main", "helper"))}) + "|" + Strs.b({java_lit(enc_b(TEXTS_B[1], 99))}, 99));
    }}

    public static void main(String[] args) {{
{chr(10).join(calls)}
    }}
}}
"""
    strs_java = """public class Strs {
    // Allatori's way: the key is the caller's class and method names
    static String a(String s) {
        StackTraceElement caller = new Exception().getStackTrace()[1];
        String key = caller.getClassName() + caller.getMethodName();
        char[] c = new char[s.length()];
        for (int i = 0; i < c.length; i++) {
            c[i] = (char) (s.charAt(i) ^ (key.charAt(i % key.length()) & 0x3F) ^ (i & 0x7));
        }
        return new String(c);
    }

    // an int-keyed xor, reversed
    static String b(String s, int k) {
        StringBuilder sb = new StringBuilder(s).reverse();
        for (int i = 0; i < sb.length(); i++) {
            sb.setCharAt(i, (char) (sb.charAt(i) ^ ((k + 3 * i) & 0xFF)));
        }
        return sb.toString();
    }
}
"""
    with open(os.path.join(out, "Main.java"), "w", encoding="utf-8") as f:
        f.write(main_java)
    with open(os.path.join(out, "Strs.java"), "w", encoding="utf-8") as f:
        f.write(strs_java)
    with open(os.path.join(out, "expected.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(expected) + "\n")
    return expected


if __name__ == "__main__":
    main(sys.argv[1])
