"""A Java program whose methods have their control flow flattened (no Java obfuscator is installed here: the
sources are written as flattening obfuscators' output decompiles), for the tests:

    int num = KEY_entry;
    while (true) {
        int num2;
        switch (((num2 = num ^ X) & 0x7fffffff) % N) {
        case c: ...; num = num2 * M ^ C; continue;      // C chosen so that num is the next block's key
        ...
        }
    }

    python jflatten.py <out dir>     writes Flat.java and expected.txt
"""

import os
import random
import sys

X, M = 0x5E21A35B, 0x2D1F04C3


def i32(v):
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v & 0x80000000 else v


def flattened(name, params, ret, decl, blocks, entry, n_cases, rnd):
    labels = list(blocks)
    cases = list(range(n_cases))
    rnd.shuffle(cases)
    case_of = {lab: cases[i] for i, lab in enumerate(labels)}
    key = {}
    for lab in labels:
        while True:
            k = i32(rnd.randrange(1 << 32))
            if ((k ^ X) & 0x7FFFFFFF) % n_cases == case_of[lab] and k not in key.values():
                key[lab] = k
                break

    def to(src, dst):
        c = i32(i32((key[src] ^ X) * M) ^ key[dst])
        return f"num = num2 * {M} ^ {c}; continue;"
    out = [f"    static {ret} {name}({params}) {{", f"        {decl}", f"        int num = {key[entry]};",
           "        while (true) {", "            int num2;",
           f"            switch (((num2 = num ^ {X}) & 0x7fffffff) % {n_cases}) {{"]
    for lab in sorted(labels, key=lambda lb: case_of[lb]):
        stmts, tr = blocks[lab]
        out.append(f"            case {case_of[lab]}:")
        if stmts:
            out.append(f"                {stmts}")
        if tr[0] == "go":
            out.append(f"                {to(lab, tr[1])}")
        elif tr[0] == "if":
            out.append(f"                if ({tr[1]}) {{ {to(lab, tr[2])} }}")
            out.append(f"                {to(lab, tr[3])}")
        else:
            out.append(f"                return {tr[1]};")
    out += ["            default:", "                throw new IllegalStateException();", "            }", "        }",
            "    }"]
    return "\n".join(out)


def main(out):
    os.makedirs(out, exist_ok=True)
    rnd = random.Random(29)
    m1 = flattened("sum", "int n", "int", "int acc = 0, i = 0;", {
        "init": ("acc = 1; i = 0;", ("go", "cond")),
        "cond": ("", ("if", "i < n", "body", "exit")),
        "body": ("acc = acc * 3 + i; i++;", ("go", "cond")),
        "exit": ("", ("ret", "acc ^ 0x55")),
    }, "init", 4, rnd)
    m2 = flattened("classify", "int v", "String", "String s = \"\";", {
        "start": ("s = \"v=\" + v;", ("if", "v < 0", "neg", "pos")),
        "neg": ("s += \" negative\";", ("go", "parity")),
        "pos": ("s += v == 0 ? \" zero\" : \" positive\";", ("go", "parity")),
        "parity": ("", ("if", "(v & 1) == 0", "even", "odd")),
        "even": ("s += \" even\";", ("go", "done")),
        "odd": ("s += \" odd\";", ("go", "done")),
        "done": ("", ("ret", "s")),
    }, "start", 9, rnd)
    calls = ["sum(0)", "sum(7)", "classify(-3)", "classify(0)", "classify(10)"]

    def py_sum(n):
        acc, i = 1, 0
        while i < n:
            acc = i32(acc * 3 + i)
            i += 1
        return acc ^ 0x55

    def py_classify(v):
        s = f"v={v}" + (" negative" if v < 0 else " zero" if v == 0 else " positive")
        return s + (" even" if v % 2 == 0 else " odd")
    expected = [str(py_sum(0)), str(py_sum(7)), py_classify(-3), py_classify(0), py_classify(10)]
    src = "public class Flat {\n" + "\n\n".join([m1, m2]) + "\n\n    public static void main(String[] args) {\n" + \
          "\n".join(f"        System.out.println({c});" for c in calls) + "\n    }\n}\n"
    with open(os.path.join(out, "Flat.java"), "w", encoding="utf-8") as f:
        f.write(src)
    with open(os.path.join(out, "expected.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(expected) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
