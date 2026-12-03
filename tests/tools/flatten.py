"""A C# program whose methods have their control flow flattened the way ConfuserEx's switch mode does it (the tool
itself is not installed here: the sources are written as ConfuserEx's output decompiles), for the tests:

    uint num = KEY_entry;
    for (;;) {
        uint num2;
        switch ((num2 = num ^ X) % N) {
        case c: ...; num = num2 * M ^ C; continue;      // C chosen so that num is the next block's key
        ...
        }
    }

Every block has one key (its state when reached), conditionals choose between two keys, loops go back through the
dispatcher.

    python flatten.py <out dir>     writes Flat.cs and expected.txt
"""

import os
import random
import sys

X, M = 0x7E21A35B, 0x2D1F04C3


def flattened(name, params, ret, decl, blocks, entry, n_cases, rnd):
    """blocks: {label: (statements, transition)} where transition is ("go", label), ("if", cond, label, label) or
    ("ret", expr); returns the C# method"""
    labels = list(blocks)
    cases = list(range(n_cases))
    rnd.shuffle(cases)
    case_of = {lab: cases[i] for i, lab in enumerate(labels)}
    key = {}
    for lab in labels:
        while True:
            k = rnd.randrange(1 << 32)
            if ((k ^ X) & 0xFFFFFFFF) % n_cases == case_of[lab] and k not in key.values():
                key[lab] = k
                break

    def to(src, dst):
        c = ((((key[src] ^ X) * M) & 0xFFFFFFFF) ^ key[dst])
        return f"num = num2 * 0x{M:08X}u ^ 0x{c:08X}u; continue;"
    out = [f"    static {ret} {name}({params})", "    {", f"        {decl}", f"        uint num = 0x{key[entry]:08X}u;",
           "        for (;;)", "        {", "            uint num2;",
           f"            switch ((num2 = num ^ 0x{X:08X}u) % {n_cases}u)", "            {"]
    for lab in sorted(labels, key=lambda lb: case_of[lb]):
        stmts, tr = blocks[lab]
        out.append(f"            case {case_of[lab]}u:")
        if stmts:
            out.append(f"                {stmts}")
        if tr[0] == "go":
            out.append(f"                {to(lab, tr[1])}")
        elif tr[0] == "if":
            out.append(f"                if ({tr[1]}) {{ {to(lab, tr[2])} }}")
            out.append(f"                {to(lab, tr[3])}")
        else:
            out.append(f"                return {tr[1]};")
    used = set(case_of.values())
    for c in range(n_cases):
        if c not in used:
            out.append(f"            case {c}u:")
            out.append("                goto default;")
    out += ["            default:", "                throw new InvalidOperationException();", "            }",
            "        }", "    }"]
    return "\n".join(out)


def main(out):
    os.makedirs(out, exist_ok=True)
    rnd = random.Random(23)
    m1 = flattened("Sum", "int n", "int", "int acc = 0, i = 0;", {
        "init": ("acc = 1; i = 0;", ("go", "cond")),
        "cond": ("", ("if", "i < n", "body", "exit")),
        "body": ("acc = acc * 3 + i; i++;", ("go", "cond")),
        "exit": ("", ("ret", "acc ^ 0x55")),
    }, "init", 4, rnd)
    m2 = flattened("Classify", "int v", "string", "string s = \"\";", {
        "start": ("s = \"v=\" + v;", ("if", "v < 0", "neg", "pos")),
        "neg": ("s += \" negative\";", ("go", "parity")),
        "pos": ("s += v == 0 ? \" zero\" : \" positive\";", ("go", "parity")),
        "parity": ("", ("if", "(v & 1) == 0", "even", "odd")),
        "even": ("s += \" even\";", ("go", "done")),
        "odd": ("s += \" odd\";", ("go", "done")),
        "done": ("", ("ret", "s")),
    }, "start", 9, rnd)
    m3 = flattened("Collatz", "long x", "int", "int steps = 0;", {
        "loop": ("", ("if", "x != 1", "step", "end")),
        "step": ("steps++;", ("if", "x % 2 == 0", "half", "triple")),
        "half": ("x /= 2;", ("go", "loop")),
        "triple": ("x = 3 * x + 1;", ("go", "loop")),
        "end": ("", ("ret", "steps")),
    }, "loop", 5, rnd)
    calls = ["Sum(0)", "Sum(7)", "Classify(-3)", "Classify(0)", "Classify(10)", "Collatz(27)", "Collatz(1)"]
    expected = []

    def py_sum(n):
        acc, i = 1, 0
        while i < n:
            acc = acc * 3 + i
            i += 1
            acc = ((acc + 2 ** 31) % 2 ** 32) - 2 ** 31
        return acc ^ 0x55

    def py_classify(v):
        s = f"v={v}" + (" negative" if v < 0 else " zero" if v == 0 else " positive")
        return s + (" even" if v % 2 == 0 else " odd")

    def py_collatz(x):
        n = 0
        while x != 1:
            n += 1
            x = x // 2 if x % 2 == 0 else 3 * x + 1
        return n
    expected = [str(py_sum(0)), str(py_sum(7)), py_classify(-3), py_classify(0), py_classify(10), str(py_collatz(27)),
                str(py_collatz(1))]
    src = "using System;\n\nstatic class Program\n{\n" + "\n\n".join([m1, m2, m3]) + """

    static int Main()
    {
""" + "\n".join(f"        Console.WriteLine({c});" for c in calls) + "\n        return 0;\n    }\n}\n"
    with open(os.path.join(out, "Flat.cs"), "w", encoding="utf-8") as f:
        f.write(src)
    with open(os.path.join(out, "expected.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(expected) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
