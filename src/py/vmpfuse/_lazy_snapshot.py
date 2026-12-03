"""Emulated snapshot through vmp-lazy-unpack (run by `vmpfuse snapshot --emulate`, in a Python that has
vmp-lazy-unpack's dependencies: pefile, capstone, unicorn).

    python _lazy_snapshot.py <vmp-lazy-unpack dir> <exe> <out.snap> [--32bit]

vmp-lazy-unpack emulates VMProtect's loader in Unicorn (a simulated Windows process) until execution enters the
restored code. At that point its Unicorn instance holds the whole emulated process: the unpacked image at its
preferred base and the memory the loader allocated (the VMs keep pointers to it). This script stops it there, before
its own reconstruction, and writes that memory as a vmp-fusion snapshot (snapshot.py's format) plus the image as a PE
file. vmp-lazy-unpack is not part of vmp-fusion: it is used from where it is (--lazy-unpack).
"""

import json
import os
import sys
import zipfile
from pathlib import Path


class _Reached(Exception):
    pass


def main():
    lazy_dir, exe, out = sys.argv[1], Path(sys.argv[2]).resolve(), sys.argv[3]
    arch32 = "--32bit" in sys.argv
    sys.path.insert(0, lazy_dir)
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    os.chdir(lazy_dir)  # its catalog is looked up from the working directory
    import unpack.tracer as T
    from vmpfuse.snapshot import as_pe_file

    state = {}

    def stop_here(uc, pe):
        state["uc"], state["pe"] = uc, pe
        raise _Reached()

    T.summarize_mapped_sections = stop_here
    arch = T.MODE32 if arch32 else T.MODE64
    work = Path(out).resolve().parent / (Path(out).stem + ".lazy")
    work.mkdir(parents=True, exist_ok=True)
    try:
        T.run(exe, work / (exe.stem + "_unpacked" + exe.suffix), work, lambda m: print(f"  lazy-unpack: {m}"),
              None, arch)
    except _Reached:
        pass
    if "uc" not in state:
        raise SystemExit("vmp-lazy-unpack did not reach the unpacked entry")
    uc, pe = state["uc"], state["pe"]
    base = pe.OPTIONAL_HEADER.ImageBase
    size = pe.OPTIONAL_HEADER.SizeOfImage
    meta = {"exe": str(exe), "args": [], "emulated": True, "pe64": not arch32, "image_base": base,
            "size_of_image": size, "regions": [],
            # the TEB / PEB the loader saw (its OS version, its process state): the VMs read them again
            "teb": arch.teb_base, "peb": arch.peb_base}
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for i, (begin, end, perms) in enumerate(uc.mem_regions()):
            data = bytes(uc.mem_read(begin, end - begin + 1))
            name = f"{i:04d}.bin"
            z.writestr(name, data)
            meta["regions"].append({"addr": begin, "size": len(data), "protect": perms, "blob": name,
                                    "kind": "image" if base <= begin < base + size else "private"})
        z.writestr("regions.json", json.dumps(meta, indent=1))
    image = bytes(uc.mem_read(base, (size + 0xFFF) & ~0xFFF))[:size]
    dump = os.path.splitext(out)[0] + ".dump.exe"
    with open(dump, "wb") as f:
        f.write(as_pe_file(image, base))
    total = sum(r["size"] for r in meta["regions"])
    print(f"snapshot (emulated): {exe} at base {base:#x}, {len(meta['regions'])} region(s), {total // 1024} KiB")
    print(f"  {out}\n  {dump}")


if __name__ == "__main__":
    main()
