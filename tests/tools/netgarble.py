"""A .NET renaming obfuscator for the tests (no real one could be installed here): the program's own definitions
get names made of invisible, right-to-left and private-use characters, as ConfuserEx's and others' renamers give
them. One garbled name per (kind, name), so that the runtime's resolutions by name still hold; virtual methods
that may override a framework method keep their names, as every renamer must.

    python netgarble.py <in.exe> <out.exe>
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src", "py"))
from vmpfuse.layers import dotnet  # noqa: E402

ALPHABET = "​‌‍‎‪‫‬‭‮"


def garbled_name(n):
    s = ""
    n += 1
    while n:
        n, d = divmod(n, len(ALPHABET))
        s += ALPHABET[d]
    return "‮" + s + ""


def main(src, dst):
    asm = dotnet.Assembly(src)
    md = asm.md
    mapping = {}

    def new(kind, old):
        return mapping.setdefault((kind, old), garbled_name(len(mapping)))

    # the methods of the program's own interfaces may be renamed (with every implementation of them)
    iface_methods = set()
    types = md.rows[0x02]
    for t, row in enumerate(types):
        if row[0] & 0x20:
            first, last = dotnet._method_range(md, t)
            iface_methods |= {md.string(md.rows[0x06][i][3]) for i in range(first, last)}
    for t, row in enumerate(types):
        if t == 0 or md.string(row[1]).startswith("<"):
            continue
        row[1] = md.add_string(new("type", md.string(row[1])))
        if md.string(row[2]):
            row[2] = md.add_string(new("namespace", md.string(row[2])))
    for row in md.rows.get(0x06, []):
        name, flags = md.string(row[3]), row[2]
        if name.startswith("<") or name.startswith(".") or name == "Main":
            continue
        if flags & 0x40 and name not in iface_methods:
            # virtual: may override a framework method; abstract and overriding ones of the program's own
            # classes are renamed below with their base, when the base is the program's
            if name in ("ToString", "Equals", "GetHashCode", "Finalize", "Invoke", "BeginInvoke", "EndInvoke"):
                continue
        if name in ("Invoke", "BeginInvoke", "EndInvoke"):
            continue
        row[3] = md.add_string(new("method", name))
    for row in md.rows.get(0x04, []):
        name = md.string(row[1])
        if not name.startswith("<") and name != "value__":
            row[1] = md.add_string(new("field", name))
    for row in md.rows.get(0x08, []):
        if md.string(row[2]):
            row[2] = md.add_string(new("param", md.string(row[2])))
    for tid, col in ((0x17, 1), (0x14, 1)):
        for row in md.rows.get(tid, []):
            row[col] = md.add_string(new("member", md.string(row[col])))
    for row in md.rows.get(0x0A, []):
        if dotnet.internal_parent(md, row[0]):
            sig = md.blob(row[2])
            kind = "field" if sig[:1] == b"\x06" else "method"
            if (kind, md.string(row[1])) in mapping:
                row[1] = md.add_string(mapping[(kind, md.string(row[1]))])
    dotnet.write_metadata(asm, md.serialize(), dst)
    print(f"{len(mapping)} names garbled -> {dst}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
