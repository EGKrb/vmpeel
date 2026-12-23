"""`vmpfuse peel`: what wraps a program, and the layers taken off one after the other.

    vmpfuse peel identify <file> [--json]           format, compiler, packers, protectors, obfuscators, with evidence
    vmpfuse peel unpack <file> [--out path]         one layer off (whatever the format)
    vmpfuse peel auto <file> [--out dir] [--max-layers 8]
                                                    every layer off, down to what is left (or VMProtect's VMs)

vmp-fusion's replacement for Disrobe in its pipeline, written for vmp-fusion and independent of Disrobe (none of its
code, data or output is used). What it takes:

  native programs (PE)   packers and protectors identified by section names, layout, entropy, strings, the
                         VMENTER parser; unpacked by the emulated loader (unpack.py / winproc.py), which needs no
                         knowledge of the packer: OEP, dump, rebuilt imports
  .NET assemblies        obfuscators and packers by their marks (layers/dotnet.py); single-file bundles,
                         Costura, embedded assemblies extracted; garbled names renamed; encrypted strings decrypted
                         by a CIL interpreter (layers/cil.py)
  Java                   classes, jars, jars wrapped in an exe (Launch4j, exe4j, JSmooth...), nested jars;
                         obfuscators by their marks; encrypted strings decrypted by a bytecode interpreter
                         (layers/java.py, layers/jvm.py); Android packages and dex (identified, dex extracted)
  frozen Python          PyInstaller (scripts and PYZ modules out as .pyc), py2exe, cx_Freeze, Nuitka, PyArmor
  scripts                PowerShell, JavaScript, VBScript, batch, Python, shell, HTML / HTA: layers of
                         obfuscation undone statically (layers/scripts.py)
  archives               zip, gzip, bzip2, xz: their files

Nothing of the file is run: native programs run in the emulator, .NET and Java decryptors in Python interpreters
of their bytecode, scripts are rewritten, not executed.
"""

import bz2
import gzip
import json
import lzma
import math
import os
import re
import shutil
import struct
import subprocess
import zipfile

from . import pe as pelib
from .layers import formats

# ---- native programs ----

# packers / protectors known by their section names (case-insensitive): name -> (kind, family)
SECTION_NAMES = {
    "upx0": ("packer", "UPX"), "upx1": ("packer", "UPX"), "upx2": ("packer", "UPX"),
    ".mpress1": ("packer", "MPRESS"), ".mpress2": ("packer", "MPRESS"),
    ".aspack": ("packer", "ASPack"), ".adata": ("packer", "ASPack"),
    "pec2": ("packer", "PECompact"), "pec2to": ("packer", "PECompact"), "pec2mo": ("packer", "PECompact"),
    ".petite": ("packer", "Petite"),
    ".nsp0": ("packer", "NsPack"), ".nsp1": ("packer", "NsPack"), ".nsp2": ("packer", "NsPack"),
    "mew": ("packer", "MEW"),
    ".kkrunch": ("packer", "kkrunchy"),
    ".themida": ("protector", "Themida/WinLicense"), ".winlice": ("protector", "Themida/WinLicense"),
    ".enigma1": ("protector", "Enigma Protector"), ".enigma2": ("protector", "Enigma Protector"),
    ".vmp0": ("protector", "VMProtect"), ".vmp1": ("protector", "VMProtect"), ".vmp2": ("protector", "VMProtect"),
    ".aspr": ("protector", "ASProtect"), ".obsidium": ("protector", "Obsidium"), ".pelock": ("protector", "PELock"),
    ".yp": ("protector", "Yoda's Protector"), ".y0da": ("protector", "Yoda's Crypter"),
}
STRINGS = [
    (rb"UPX!", "packer", "UPX", 30),
    (rb"PECompact2", "packer", "PECompact", 40),
    (rb"kkrunchy", "packer", "kkrunchy", 50),
    (rb"VMProtect", "protector", "VMProtect", 20),
    (rb"Themida", "protector", "Themida/WinLicense", 30),
    (rb"WinLicense", "protector", "Themida/WinLicense", 30),
    (rb"Enigma protector", "protector", "Enigma Protector", 30),
    (rb"ASProtect", "protector", "ASProtect", 30),
    (rb"PELock", "protector", "PELock", 20),
]
STANDARD_SECTIONS = {".text", ".rdata", ".data", ".pdata", ".idata", ".edata", ".rsrc", ".reloc", ".tls", ".bss",
                     ".crt", ".fptable", ".didat", ".gfids", ".giats", ".00cfg", ".xdata", "code", "data", ".code",
                     ".textbss", "init", "page", ".sxdata", ".gehcont", ".retplne", ".vfimp", ".vfmeta", ".sdata",
                     ".cormeta", ".rodata", ".eh_fram", ".idata$2", "/4", "/19", "/31", "/45", "/57", "/70", "/81",
                     "/92", ".buildid"}
LAYER_KINDS = ("packer", "protector", "obfuscator")


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def rich_header(data):
    """the Rich header's entries (MSVC tools: (product id, build, count)), or None"""
    end = data.find(b"Rich", 0x40, 0x400)
    if end < 0:
        return None
    key = data[end + 4:end + 8]
    start = None
    for off in range(end - 4, 0x40, -4):
        v = bytes(a ^ b for a, b in zip(data[off:off + 4], key))
        if v == b"DanS":
            start = off
            break
    if start is None:
        return None
    entries = []
    for off in range(start + 16, end, 8):
        comp = struct.unpack("<I", bytes(a ^ b for a, b in zip(data[off:off + 4], key)))[0]
        count = struct.unpack("<I", bytes(a ^ b for a, b in zip(data[off + 4:off + 8], key)))[0]
        entries.append((comp >> 16, comp & 0xFFFF, count))
    return entries


def find_vtil(pe):
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
    for name in (("vmpfuse-vtil.exe",) if pe.pe64 else ("vmpfuse-vtil32.exe", "vmpfuse-vtil.exe")):
        for d in ("dist", "build", "build32"):
            p = os.path.join(root, d, name)
            if os.path.isfile(p):
                return p
    return None


def identify_native(path, pe=None):
    pe = pe or pelib.load(path)
    data = pe.data
    findings = {}

    def find(kind, name, confidence, evidence):
        f = findings.setdefault(name, {"kind": kind, "name": name, "confidence": 0, "evidence": []})
        f["confidence"] = min(100, f["confidence"] + confidence)
        f["evidence"].append(evidence)

    sections = []
    for s in pe.sections:
        raw = data[s.raw:s.raw + s.rawsize] if s.rawsize else b""
        ent = entropy(raw[:1 << 20])
        sections.append({"name": s.name, "rva": hex(s.rva), "vsize": hex(s.vsize), "rawsize": hex(s.rawsize),
                         "entropy": round(ent, 2), "exec": s.executable, "write": bool(s.characteristics & 0x80000000)})
        key = s.name.lower()
        if key in SECTION_NAMES:
            kind, fam = SECTION_NAMES[key]
            find(kind, fam, 60, f"section {s.name}")
    head = data[:0x1000]
    for pattern, kind, fam, conf in STRINGS:
        where = "headers" if pattern in head else ("file" if pattern in data else None)
        if where:
            find(kind, fam, conf if where == "file" else conf + 20, f"'{pattern.decode()}' in the {where}")

    # the layout of a packed program
    entry_s = pe.section_of(pe.entry_rva)
    packed = []
    # the deciding sign: a loader of its own, run before the program (the entry point outside the program's code);
    # the others only support it (an unpacked dump keeps a writable code section, odd section names...)
    foreign_entry = bool(entry_s) and entry_s.name.lower() not in STANDARD_SECTIONS
    if foreign_entry:
        packed.append(f"the entry point is in {entry_s.name}, not the program's code")
    if any(s.rawsize == 0 and s.vsize > 0x1000 and s.executable for s in pe.sections):
        packed.append("an executable section with no data in the file (filled at run time)")
    if any(s.executable and s.characteristics & 0x80000000 for s in pe.sections):
        packed.append("an executable section that is writable")
    hi = [x for x in sections if x["exec"] and x["entropy"] > 7.2]
    if hi:
        packed.append(f"high entropy code: {', '.join(x['name'] + ' ' + str(x['entropy']) for x in hi)}")
    if len(pe.imports) < 8:
        packed.append(f"{len(pe.imports)} import(s)")
    odd = [s.name for s in pe.sections if s.name.lower() not in STANDARD_SECTIONS and s.name.lower() not in SECTION_NAMES]
    if odd:
        packed.append(f"sections with unusual names: {', '.join(odd)}")

    # VMProtect: the VM entries and their family (the VMENTER parser)
    vtil = find_vtil(pe)
    vms = None
    if vtil:
        try:
            out = subprocess.run([vtil, "vmenter", path, "-json"], capture_output=True, text=True, timeout=120).stdout
            vms = json.loads(out[out.index("{"):])["vmenters"]
        except Exception:
            vms = None
    if vms:
        families = sorted({v["family"] for v in vms if v.get("family")})
        ok = [v for v in vms if v.get("ok")]
        if ok:
            find("protector", "VMProtect", 80, f"{len(ok)} VM entr{'y' if len(ok) == 1 else 'ies'} parsed "
                 f"(VMProtect {', '.join(families)})")

    # Hyperion (Byfron): tempest + .byfron record (EXE), or the large .byfron section (the DLL)
    try:
        from . import hyperion
        h = hyperion.detect(pe)
    except Exception:
        h = None
    if h:
        ev = "; ".join(h["evidence"])
        if "text" in h:
            ev += f"; .text {h['text']['pages']} page(s), entropy {h['text']['entropy']}"
        find("protector", "Hyperion (Byfron)", 90 if h["kind"] == "exe" else 80, ev)
    if foreign_entry and not any(f["kind"] in ("packer", "protector") for f in findings.values()):
        conf = min(90, 20 * len(packed))
        find("packer", "unknown packer", conf, "; ".join(packed))
    elif packed:
        for f in findings.values():
            if f["kind"] in ("packer", "protector"):
                f["layout"] = packed

    # the compiler
    compiler = []
    rich = rich_header(data)
    if rich:
        builds = sorted({b for p, b, c in rich if b})
        compiler.append({"name": "Microsoft Visual C++", "evidence": f"Rich header, tool builds {builds[-3:]}"})
    if b"Go build ID:" in data or b"runtime.main" in data:
        compiler.append({"name": "Go", "evidence": "Go build ID / runtime symbols"})
    if re.search(rb"/rustc/[0-9a-f]{40}", data) or b"rust_panic" in data:
        compiler.append({"name": "Rust", "evidence": "rustc paths / panic machinery"})
    if b"GCC: (" in data or b"libgcc" in data:
        compiler.append({"name": "GCC / MinGW", "evidence": "GCC version strings"})
    if b"Embarcadero" in data or b"Borland" in data:
        compiler.append({"name": "Delphi / C++Builder", "evidence": "Borland / Embarcadero strings"})

    return {"file": os.path.abspath(path), "format": "PE32+" if pe.pe64 else "PE32", "arch": pe.arch,
            "entry_rva": hex(pe.entry_rva), "image_base": hex(pe.image_base), "imports": len(pe.imports),
            "sections": sections, "compiler": compiler,
            "findings": sorted(findings.values(), key=lambda f: -f["confidence"]),
            "vm_entries": vms or []}


# ---- every format ----

def _merge(report, other, kind_of_format=None):
    if not other:
        return report
    names = {f["name"] for f in report["findings"]}
    for f in other.get("findings", []):
        if f["name"] not in names:
            report["findings"].append(f)
    if other.get("info"):
        report.setdefault("info", {}).update(other["info"])
    report.setdefault("compiler", [])
    report["compiler"] += [c for c in other.get("compiler", []) if c not in report["compiler"]]
    if kind_of_format:
        report["kind"] = kind_of_format
    report["findings"].sort(key=lambda f: -f["confidence"])
    return report


def identify(path):
    """{"file", "format", "kind", "findings", "compiler", "info", ...} for any file"""
    from .layers import dotnet, java, pyfrozen, scripts
    with open(path, "rb") as f:
        data = f.read()
    sn = formats.sniff(path, data)
    fmt = sn["format"]
    base = {"file": os.path.abspath(path), "format": fmt, "kind": fmt, "findings": [], "compiler": [], "info": {},
            "vm_entries": []}
    if fmt == "pe":
        pe = pelib.load(path)
        if pe.dirs[14][0]:
            r = _merge(dict(base, format="PE32+" if pe.pe64 else "PE32", arch=pe.arch), None, ".NET")
            try:
                _merge(r, dotnet.identify(path), ".NET")
            except dotnet.MetadataError as e:
                r["info"]["metadata_error"] = str(e)
            bundle = None
        else:
            r = identify_native(path, pe)
            r["kind"] = "native"
            bundle = dotnet.bundle_entries(data)
        if bundle:
            r["kind"] = ".NET single-file bundle"
            r["findings"].insert(0, {"kind": "packer", "name": ".NET single-file bundle", "confidence": 95,
                                     "evidence": [f"bundle {bundle['version']}, {len(bundle['entries'])} file(s): " +
                                                  ", ".join(e["name"] for e in bundle["entries"][:5])]})
        frozen = pyfrozen.identify(path, data)
        if frozen["findings"]:
            _merge(r, frozen, "frozen Python")
            r["findings"] = [f for f in r["findings"] if f["name"] != "unknown packer"]
        wrapped = java.wrapped_jar(data)
        if wrapped and not frozen["findings"] and _is_jar(data[wrapped[0]:wrapped[1]]):
            _merge(r, java.identify(path), "Java wrapper")
            r["findings"] = [f for f in r["findings"] if f["name"] != "unknown packer"]
        return r
    if fmt in ("java-class", "jar"):
        return _merge(base, java.identify(path), "Java")
    if fmt == "apk":
        return _merge(base, java.identify_apk(path), "Android")
    if fmt == "dex":
        return _merge(base, java.identify_dex(path), "Android")
    if fmt == "pyc":
        return _merge(base, pyfrozen.identify_pyc(path), "Python bytecode")
    if fmt == "script":
        lang = sn["language"]
        text = formats._text(data)
        r = scripts.peel(text, lang)
        base.update(format=f"{lang} script", kind="script", language=lang)
        base["findings"] = r["findings"]
        base["info"] = {"layers": [x["language"] for x in r["layers"]], "embedded_binaries": [w for w, _ in r["binaries"]]}
        return base
    if fmt in ("zip", "gzip", "bzip2", "xz"):
        base["kind"] = "archive"
        if fmt == "zip":
            with zipfile.ZipFile(path) as z:
                base["info"]["entries"] = len(z.namelist())
        base["findings"].append({"kind": "packer", "name": f"{fmt} archive", "confidence": 100,
                                 "evidence": [sn.get("detail") or "its magic number"]})
        return base
    if fmt in ("elf", "macho"):
        if b"UPX!" in data:
            base["findings"].append({"kind": "packer", "name": "UPX", "confidence": 80, "evidence": ["'UPX!' in the file"]})
        base["info"]["detail"] = sn.get("detail")
        return base
    base["info"]["detail"] = sn.get("detail")
    return base


def _is_jar(blob):
    import io
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            names = z.namelist()
    except (zipfile.BadZipFile, ValueError, OSError):
        return False
    return any(n.endswith(".class") for n in names) or "META-INF/MANIFEST.MF" in names


def layers(report):
    return [f for f in report["findings"] if f["kind"] in LAYER_KINDS]


def print_identify(r):
    head = f"format: {r['format']}"
    if r.get("arch"):
        head += f" ({r['arch']})"
    if r.get("entry_rva"):
        head += f", entry rva {r['entry_rva']}, {r['imports']} import(s)"
    if r.get("kind") and r["kind"] not in (r["format"], "native"):
        head += f"  [{r['kind']}]"
    print(head)
    for k, v in (r.get("info") or {}).items():
        if v not in (None, [], {}, ""):
            text = json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v
            print(f"  {k}: {text[:160]}")
    for c in r.get("compiler", []):
        print(f"compiler   {c['name']}  ({c['evidence']})")
    for f in r["findings"]:
        print(f"{f['kind']:<10} {f['name']}  ({f['confidence']}%)")
        for e in f["evidence"] + f.get("layout", []):
            print(f"             - {e}")
    if not r["findings"]:
        print("no packer, protector or obfuscator found")


# ---- one layer off ----

def peel_once(path, out_dir, report=None, log=print):
    """takes one layer off a file: {"action", "outputs": [paths], "children": [paths to look at next], ...}"""
    from . import unpack
    from .layers import cil, dotnet, java, pyfrozen, scripts
    r = report or identify(path)
    os.makedirs(out_dir, exist_ok=True)
    stem = os.path.splitext(os.path.basename(path))[0]
    kind = r.get("kind")
    names = {f["name"] for f in r["findings"]}
    res = {"action": None, "outputs": [], "children": []}

    if kind == "native":
        if r["vm_entries"] and "VMProtect" in names:
            families = sorted({v.get("family") for v in r["vm_entries"] if v.get("family")})
            res["action"] = "devirtualize"
            res["next"] = (f"{len(r['vm_entries'])} VMProtect VM(s) ({', '.join(families)}): `vmpfuse devirt "
                           f"{{source}} --args n ...` devirtualizes them (the dynamic engine needs each function's "
                           "arguments)")
            return res
        if not layers(r):
            return res
        u = unpack.unpack(path, os.path.join(out_dir, f"{stem}.snap"), log=log)
        res["action"] = "unpack (emulated loader)"
        res["unpack"] = {k: v for k, v in u.items() if k != "events"}
        if u["ok"]:
            res["outputs"] = [u["dump"]]
            res["children"] = [u["dump"]]
            res["snapshot"] = u["snapshot"]
        else:
            res["error"] = u["stop"]
        return res

    if kind == ".NET single-file bundle" or kind == ".NET":
        out = dotnet.unwrap(path, os.path.join(out_dir, f"{stem}.files"), log=log)
        res["children"] += [o["path"] for o in out if _worth(o["path"])]
        res["outputs"] += [o["path"] for o in out]
        if kind == ".NET":
            current = path
            if "anti-tamper (method bodies decrypted at start-up)" in names:
                # first: the other steps read the method bodies
                p = os.path.join(out_dir, f"{stem}.untampered{os.path.splitext(path)[1]}")
                try:
                    tr = cil.remove_anti_tamper(current, p, log=log)
                    if tr:
                        current = p
                        res["outputs"].append(p)
                        res["anti_tamper"] = {k: v for k, v in tr.items() if k != "out"}
                        # what the encrypted bodies hid (constants, flattening) shows now
                        names |= {f["name"] for f in dotnet.identify(current)["findings"]}
                except (dotnet.MetadataError, cil.Unsupported) as e:
                    res.setdefault("error", str(e))
            if "renamed definitions" in names or "renamed definitions (short names)" in names:
                p = os.path.join(out_dir, f"{stem}.renamed{os.path.splitext(path)[1]}")
                try:
                    rr = dotnet.rename(current, p, log=log, short="renamed definitions (short names)" in names)
                    if rr["out"]:
                        current = p
                        res["outputs"].append(p)
                        res["renamed"] = rr["renamed"]
                except dotnet.MetadataError as e:
                    res["error"] = str(e)
            if "string encryption" in names or any(f["kind"] in ("obfuscator", "protector") for f in r["findings"]):
                p = os.path.join(out_dir, f"{stem}.strings{os.path.splitext(path)[1]}")
                try:
                    sr = cil.decrypt_strings(current, p, log=log)
                    if sr["out"]:
                        current = p
                        res["outputs"].append(p)
                        res["strings"] = sr["strings"][:200]
                except (dotnet.MetadataError, cil.Unsupported) as e:
                    res.setdefault("error", str(e))
            if "control flow flattening" in names:
                from .layers import cflow
                p = os.path.join(out_dir, f"{stem}.flow{os.path.splitext(path)[1]}")
                try:
                    fr = cflow.deflatten(current, p, log=log)
                    if fr["out"]:
                        current = p
                        res["outputs"].append(p)
                        res["control_flow"] = fr["methods"]
                except (dotnet.MetadataError, cil.Unsupported) as e:
                    res.setdefault("error", str(e))
            if current != path:
                final = os.path.join(out_dir, f"{stem}.clean{os.path.splitext(path)[1]}")
                shutil.copyfile(current, final)
                res["outputs"].append(final)
                res["clean"] = final
        res["action"] = "extract / rename / decrypt strings"
        return res

    if kind == "frozen Python":
        out = pyfrozen.unwrap(path, os.path.join(out_dir, f"{stem}.frozen"), log=log)
        res["action"] = "extract the frozen program"
        res["outputs"] = [o["path"] for o in out]
        res["children"] = [o["path"] for o in out if o["path"].endswith(".zip")]
        return res

    if kind in ("Java wrapper", "Java", "Android"):
        if kind == "Java wrapper":
            out = java.unwrap(path, out_dir, log=log)
        elif kind == "Android":
            out = java.unwrap_apk(path, os.path.join(out_dir, f"{stem}.files"), log=log) if r["format"] == "apk" else []
        else:
            out = java.unwrap(path, os.path.join(out_dir, f"{stem}.nested"), log=log) if r["format"] == "jar" else []
            current = path
            p = os.path.join(out_dir, f"{stem}.strings{os.path.splitext(path)[1]}")
            sr = java.decrypt_strings(current, p, log=log)
            if sr["out"]:
                current = p
                res["outputs"].append(p)
                res["strings"] = sr["strings"][:200]
            if "control flow flattening" in names:
                p = os.path.join(out_dir, f"{stem}.flow{os.path.splitext(path)[1]}")
                fr = java.deflatten(current, p, log=log)
                if fr["out"]:
                    current = p
                    res["outputs"].append(p)
                    res["control_flow"] = fr["methods"]
            if current != path:
                final = os.path.join(out_dir, f"{stem}.clean{os.path.splitext(path)[1]}")
                shutil.copyfile(current, final)
                res["outputs"].append(final)
                res["clean"] = final
        res["outputs"] += [o["path"] for o in out]
        res["children"] = [o["path"] for o in out]
        res["action"] = "extract / decrypt strings"
        return res

    if kind == "script":
        lang = r["language"]
        with open(path, "rb") as f:
            text = formats._text(f.read())
        sr = scripts.peel(text, lang)
        ext = {"powershell": ".ps1", "javascript": ".js", "vbscript": ".vbs", "batch": ".bat", "python": ".py",
               "shell": ".sh", "html": ".html"}
        for i, layer in enumerate(sr["layers"]):
            p = os.path.join(out_dir, f"{stem}.layer{i}{ext.get(layer['language'], '.txt')}")
            with open(p, "w", encoding="utf-8", newline="") as f:
                f.write(layer["text"])
            res["outputs"].append(p)
        for i, (what, blob) in enumerate(sr["binaries"]):
            p = os.path.join(out_dir, f"{stem}.embedded{i}" + (".exe" if blob[:2] == b"MZ" else ".bin"))
            with open(p, "wb") as f:
                f.write(blob)
            res["outputs"].append(p)
            res["children"].append(p)
        res["layers"] = [x["language"] for x in sr["layers"]]
        if sr["layers"]:
            res["clean"] = res["outputs"][len(sr["layers"]) - 1]
        res["action"] = "peel script layers"
        return res

    if kind == "archive":
        d = os.path.join(out_dir, f"{stem}.contents")
        os.makedirs(d, exist_ok=True)
        fmt = r["format"]
        if fmt == "zip":
            with zipfile.ZipFile(path) as z:
                for info in z.infolist()[:2000]:
                    if info.is_dir():
                        continue
                    parts = [re.sub(r"[^\w.\-]+", "_", p) for p in info.filename.split("/") if p not in ("", "..")]
                    p = os.path.join(d, *parts)
                    os.makedirs(os.path.dirname(p), exist_ok=True)
                    with open(p, "wb") as f:
                        f.write(z.read(info))
                    res["outputs"].append(p)
        else:
            opener = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}[fmt]
            p = os.path.join(d, re.sub(r"\.(gz|bz2|xz|tgz)$", "", os.path.basename(path)) or "data")
            with opener(path, "rb") as fi, open(p, "wb") as fo:
                shutil.copyfileobj(fi, fo)
            res["outputs"].append(p)
        res["children"] = [p for p in res["outputs"] if _worth(p)]
        res["action"] = "extract"
        return res
    return res


def _worth(path):
    """whether a file taken out of a layer is worth looking into (programs, archives, scripts, bytecode)"""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError:
        return False
    sn = formats.sniff(path, head + (b"" if len(head) < 4096 else b""))
    return sn["format"] not in ("text", "data")


def auto(path, out_dir, max_layers=8, log=print):
    """every layer taken off, depth first; returns the context (what each step found and did)"""
    os.makedirs(out_dir, exist_ok=True)
    context = []
    queue = [(path, 0, None)]
    seen = set()
    while queue:
        current, depth, snapshot = queue.pop(0)
        key = os.path.abspath(current)
        if key in seen or len(context) >= 64:
            continue
        seen.add(key)
        r = identify(current)
        found = layers(r)
        step = {"file": current, "depth": depth, "identify": r}
        context.append(step)
        log(f"{'  ' * depth}layer {depth}: {os.path.basename(current)} [{r.get('kind')}]: "
            f"{', '.join(f['name'] for f in found) or 'nothing to take off'}")
        if depth >= max_layers:
            continue
        res = peel_once(current, os.path.join(out_dir, f"layer{depth + 1}"), r,
                        log=lambda *a: log("  " * (depth + 1) + " ".join(str(x) for x in a)))
        if res.get("next"):
            step["next"] = res["next"].replace("{source}", snapshot or current)
            log("  " * (depth + 1) + step["next"])
        if res.get("action"):
            step["peel"] = {k: v for k, v in res.items() if k != "next"}
        if res.get("error"):
            log("  " * (depth + 1) + f"not taken off: {res['error']}")
        for child in res.get("children", []):
            queue.append((child, depth + 1, res.get("snapshot")))
    with open(os.path.join(out_dir, "context.json"), "w") as f:
        json.dump(context, f, indent=1, default=str)
    log(f"context: {os.path.join(out_dir, 'context.json')}")
    return context


def cmd_peel(a):
    import sys
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")  # names in any script, on any console
        except (AttributeError, ValueError):
            pass
    if a.peel_cmd == "identify":
        r = identify(a.file)
        if a.json:
            print(json.dumps(r, indent=1, ensure_ascii=False))
        else:
            print_identify(r)
        return 0
    if a.peel_cmd == "unpack":
        r = identify(a.file)
        if r.get("kind") == "native":
            from . import unpack
            out = a.out or os.path.splitext(a.file)[0] + ".unpacked.exe"
            u = unpack.unpack(a.file, os.path.splitext(out)[0] + ".snap")
            if u["ok"]:
                os.replace(u["dump"], out)
                print(f"unpacked: {out} (entry rva {u['oep_rva']})")
            return 0 if u["ok"] else 1
        res = peel_once(a.file, a.out or os.path.splitext(a.file)[0] + ".peeled", r)
        for p in res["outputs"]:
            print(p)
        if res.get("clean"):
            print(f"clean: {res['clean']}")
        return 0 if res["outputs"] else 1
    if a.peel_cmd == "auto":
        auto(a.file, a.out or os.path.splitext(a.file)[0] + ".peeled", a.max_layers)
        return 0
    return 2


def add_parsers(sub):
    p = sub.add_parser("peel", help="identify and take off the layers of a program, an assembly, a jar, a script... "
                                    "(vmp-fusion's Disrobe replacement)")
    ps = p.add_subparsers(dest="peel_cmd", required=True)
    i = ps.add_parser("identify")
    i.add_argument("file")
    i.add_argument("--json", action="store_true")
    u = ps.add_parser("unpack")
    u.add_argument("file")
    u.add_argument("--out")
    au = ps.add_parser("auto")
    au.add_argument("file")
    au.add_argument("--out")
    au.add_argument("--max-layers", type=int, default=8)
    p.set_defaults(func=cmd_peel)
