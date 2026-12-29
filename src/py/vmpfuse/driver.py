"""`vmpfuse devirt`: every VM of an image through the engine that fits it, with automatic fallback.

    vmpfuse devirt <image | .snap> [--vms rva...] [--engine auto|novmp|mog|dyn] [--chain e1,e2,...]
                   [--args n --arg-size 4 --values ... --buffer ... --ret-size 4 --max-paths 16]   (dynamic engine)
                   [--mog-args "--args 2 --continue ..."] [--timeout s] [--out dir] [--json report.json]

1. `vmpfuse-vtil scan -json` lists the VM entries and the VMProtect family of each (the VMENTER parser).
2. Each VM goes through a chain of engines until one succeeds:
     VMProtect 3.0 - 3.5     novmp -> mog (x86 only) -> dyn
     VMProtect 3.6 - 3.12    dyn -> mog (x86 only, last resort)
     family unknown          dyn -> mog (x86 only)
   NoVmp and MogVMP are static and handle 3.0 - 3.5; on a 3.6 - 3.12 VM NoVmp refuses the entry (its VMENTER is not
   3.0 - 3.5) and MogVMP stops before the VMEXIT (a partial IR, reported as a failure). The dynamic engine does not
   depend on the VM's layout but needs to know how to call the function (--args, --arg-size, --buffer ...).
   --engine runs one engine only; --chain replaces the default chains (e.g. --chain dyn,novmp).
3. A report (--json, default <out>\\devirt.json) gives, per VM, the family, every attempt and the result.

A .snap (vmpfuse snapshot) stands for a packed program: the static engines read its dump (<name>.dump.exe), the
dynamic engine emulates from the snapshot itself.
"""

import argparse
import json
import os
import shlex
import subprocess
import sys
import time

from . import pe as pelib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def find_exe(name):
    for d in ("dist", "build", "build32", "build-mog"):
        p = os.path.join(ROOT, d, name)
        if os.path.isfile(p):
            return p
    import shutil
    return shutil.which(name)


def vtil_for(arch):
    exe = find_exe("vmpfuse-vtil.exe" if arch == "x64" else "vmpfuse-vtil32.exe")
    if not exe:
        raise SystemExit(f"devirt: {'vmpfuse-vtil.exe' if arch == 'x64' else 'vmpfuse-vtil32.exe'} not found: "
                         f"build it with build.ps1 -Target {arch}")
    return exe


def default_chain(family, arch):
    mog = ["mog"] if arch == "x86" else []
    if family == "3.0-3.5":
        return ["novmp"] + mog + ["dyn"]
    return ["dyn"] + mog


def run_tool(cmd, timeout):
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
        return p.returncode, p.stdout + p.stderr, round(time.time() - t0, 1)
    except subprocess.TimeoutExpired:
        return None, f"timed out after {timeout} s", round(time.time() - t0, 1)


def attempt_novmp(a, ctx, vm):
    js = os.path.join(ctx["out"], f"{vm['rva']:08x}.novmp.json")
    cmd = [ctx["vtil"], "novmp", ctx["image"], "-vms", f"{vm['rva']:x}", "-out", ctx["out"], "-json", js]
    if ctx["arch"] == "x64" and a.reduce:
        cmd.append("-reduce")
    code, out, secs = run_tool(cmd, a.timeout)
    res = {"engine": "novmp", "seconds": secs}
    try:
        r = json.load(open(js))["vms"][0]
        res.update(ok=r["ok"], error=r.get("error"), output=r.get("optimized"), details=js)
    except Exception:
        res.update(ok=False, error=(out.strip().splitlines() or ["no report"])[-1])
    return res


def attempt_mog(a, ctx, vm):
    js = os.path.join(ctx["out"], f"{vm['rva']:08x}.mog.json")
    vtil = find_exe("vmpfuse-vtil32.exe") or ctx["vtil"]
    cmd = [vtil, "mog", ctx["image"], "-vms", f"{vm['rva']:x}", "-out", ctx["out"], "-json", js]
    if a.timeout:
        cmd += ["-timeout", str(a.timeout)]
    mog_args = shlex.split(a.mog_args) if a.mog_args else ["--args", str(a.args)]
    cmd += ["--"] + mog_args
    code, out, secs = run_tool(cmd, (a.timeout or 0) + 60 if a.timeout else None)
    res = {"engine": "mog", "seconds": secs}
    try:
        r = json.load(open(js))["vms"][0]
        res.update(ok=r["ok"], error=r.get("error"), output=r.get("ir"), details=js)
        if r.get("partial"):
            res["partial"] = True
    except Exception:
        res.update(ok=False, error=(out.strip().splitlines() or ["no report"])[-1])
    return res


def start_behind_stub(image, vm):
    """the function to call when scan's site reaches the VMENTER through a JMP stub (its rel32 does not land on the
    PUSH, so dyn's own site search finds nothing): the function of that site, as dyn picks it; None otherwise"""
    import struct
    from . import dyn
    site = vm.get("site_rva")
    if not site:
        return None
    site = int(site, 16) if isinstance(site, str) else site
    pe = pelib.load(image)
    raw = pe.read(site, 5)
    if not raw:
        return None
    if raw[0] in (0xE8, 0xE9) and (site + 5 + struct.unpack_from("<i", raw, 1)[0]) & 0xFFFFFFFF == vm["rva"]:
        return None
    return dyn.start_of(pe, site)[0]


def attempt_dyn(a, ctx, vm):
    from . import dyn
    js = os.path.join(ctx["out"], f"{vm['rva']:08x}.dyn.json")
    argv = ["dyn", a.image, "--vm", f"{vm['rva']:x}", "--args", str(a.args), "--arg-size", str(a.arg_size),
            "--ret-size", str(a.ret_size), "--max-paths", str(a.max_paths), "--out", ctx["out"], "--json", js]
    if a.values:
        argv += ["--values", a.values]
    for b in a.buffer or []:
        argv += ["--buffer", b]
    for b in a.symbolic_buffer or []:
        argv += ["--symbolic-buffer", str(b)]
    if a.start:
        argv += ["--start", a.start]
    else:
        start = start_behind_stub(ctx["image"], vm)
        if start is not None:
            argv += ["--start", f"{start:x}"]
    t0 = time.time()
    res = {"engine": "dyn"}
    try:
        dyn.main(argv)
        r = json.load(open(js))
        res.update(ok=r["ok"], error=r.get("error"), output=r.get("ir"), details=js,
                   complete=r.get("complete"), expression=(r.get("expression") or "")[:300])
        if r["ok"] and not r.get("complete"):
            res["note"] = "exploration stopped by --max-paths: the expression covers the paths run"
    except SystemExit as e:
        res.update(ok=False, error=str(e))
    except Exception as e:
        res.update(ok=False, error=f"{type(e).__name__}: {e}")
    res["seconds"] = round(time.time() - t0, 1)
    return res


ATTEMPTS = {"novmp": attempt_novmp, "mog": attempt_mog, "dyn": attempt_dyn}


def no_entry_hint(pe, image):
    """why `scan` may have found nothing: it reads the file, where a packed program's code is not there yet"""
    empty = [s.name for s in pe.sections if s.executable and s.rawsize == 0 and s.vsize > 0x1000]
    if empty:
        snap = os.path.splitext(image)[0] + ".snap"
        return (f"  the file looks packed: no data on disk for {', '.join(empty)} (filled at run time). Unpack it first:\n"
                f"    vmpfuse.py unpack \"{image}\" --out \"{snap}\"\n"
                f"    vmpfuse.py devirt \"{snap}\"")
    return ("  the scan looks for a jmp / call to `push imm32; call rel32` in another executable section, or to a jmp\n"
            "  stub / push imm32 the VMENTER parser reads to a dispatch (VMProtect 3.0 - 3.12; later versions are\n"
            "  untested). The program may have no virtualized function, be protected by\n"
            "  another version or tool, or be packed: `vmpfuse.py peel identify <image>` tells what it recognizes")


def cmd_devirt(a):
    t0 = time.time()
    image = a.image
    if image.lower().endswith(".snap"):
        image = os.path.splitext(image)[0] + ".dump.exe"
        if not os.path.isfile(image):
            raise SystemExit(f"devirt: {image} (the snapshot's dump) is missing")
    pe = pelib.load(image)
    out = os.path.abspath(a.out or os.path.join(os.path.dirname(os.path.abspath(image)), "vms"))
    os.makedirs(out, exist_ok=True)
    # Hyperion (Byfron): no VMProtect VMENTER to scan for; the family's map is the DLL's band dispatch chain
    from . import hyperion
    if hyperion.detect(pe):
        return hyperion.devirt_report(image, pe, out_dir=out, json_path=a.json, dll=a.dll)
    vtil = vtil_for(pe.arch)
    ctx = {"image": image, "arch": pe.arch, "vtil": vtil, "out": out}

    def _scan(img):
        _, so, _ = run_tool([vtil, "scan", img, "-json"], 120)
        try:
            sc = json.loads(so[so.index("{"):])
        except Exception:
            raise SystemExit(f"devirt: scan failed:\n{so}")
        return [{"rva": int(e["vmenter_rva"], 16), "site_rva": e["site_rva"], "family": e.get("family") or ""}
                for e in sc["vm_entries"]]

    entries = _scan(image)
    # a packed program's VMENTERs live in sections that are empty on disk (filled by the loader at run time), so
    # scan finds nothing until the image is unpacked. Do it automatically, then scan the dumped image and go on.
    if not entries and getattr(a, "auto_unpack", True) and not image.lower().endswith(".dump.exe"):
        empty = [s.name for s in pe.sections if s.executable and s.rawsize == 0 and s.vsize > 0x1000]
        if empty:
            print(f"devirt: 0 VM entries on disk ({', '.join(empty)} empty \u2014 the image is packed); unpacking first ...",
                  flush=True)
            from . import unpack as _unpack
            snap_out = os.path.join(out, os.path.splitext(os.path.basename(image))[0] + ".snap")
            try:
                rep = _unpack.unpack(image, out=snap_out, timeout_s=600, log=lambda m: print("  " + m, flush=True))
            except Exception as e:
                rep = {"ok": False, "error": repr(e)}
            dump = rep.get("dump")
            if rep.get("ok") and dump and os.path.isfile(dump):
                image, pe = dump, pelib.load(dump)
                ctx["image"], a.image = dump, rep.get("snapshot") or a.image
                entries = _scan(image)
                print(f"devirt: unpacked to {os.path.basename(dump)} \u2014 {len(entries)} VM(s) found")
            else:
                print(f"devirt: auto-unpack did not help ({rep.get('error') or 'still no VM entry'})")
    if a.vms:
        wanted = [int(v, 16) for v in a.vms]
        known = {e["rva"]: e for e in entries}
        entries = [known.get(r, {"rva": r, "site_rva": None, "family": ""}) for r in wanted]
    if not entries:
        print("devirt: no VM entry found")
        print(no_entry_hint(pe, image))
        return 3

    print(f"devirt: {pe.arch} image, {len(entries)} VM(s)")
    report = {"image": os.path.abspath(a.image), "arch": pe.arch, "vms": []}
    for vm in entries:
        if a.engine != "auto":
            chain = [a.engine]
        elif a.chain:
            chain = [e for e in a.chain.split(",") if e]
        else:
            chain = default_chain(vm["family"], pe.arch)
        chain = [e for e in chain if not (e == "mog" and pe.arch != "x86")]
        print(f"\nVM {vm['rva']:#x} (VMProtect {vm['family'] or '?'}): {' -> '.join(chain)}")
        entry = {"vmenter_rva": hex(vm["rva"]), "family": vm["family"], "chain": chain, "attempts": []}
        for engine in chain:
            print(f"  {engine} ...", flush=True)
            r = ATTEMPTS[engine](a, ctx, vm)
            entry["attempts"].append(r)
            if r["ok"]:
                print(f"  {engine}: ok ({r['seconds']} s) {r.get('output') or ''}")
                entry["engine"], entry["output"] = engine, r.get("output")
                break
            print(f"  {engine}: failed ({r['seconds']} s): {r.get('error')}")
        entry["ok"] = "engine" in entry
        report["vms"].append(entry)

    report["seconds"] = round(time.time() - t0, 1)
    js = a.json or os.path.join(out, "devirt.json")
    with open(js, "w") as f:
        json.dump(report, f, indent=1)
    done = sum(v["ok"] for v in report["vms"])
    print(f"\ndevirt: {done}/{len(report['vms'])} VM(s) devirtualized, report {js}")
    return 0 if done == len(report["vms"]) else (1 if done == 0 else 4)


def main(argv=None):
    from . import dyn, hyperion, peel, snapshot, unpack
    p = argparse.ArgumentParser(prog="vmpfuse", description="vmp-fusion (Python side)")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("devirt", help="every VM through the right engine, with automatic fallback")
    d.add_argument("image", help="the PE file, or a .snap (vmpfuse snapshot)")
    d.add_argument("--vms", nargs="+", help="VMENTER rvas (hex); default: all the entries `scan` finds")
    d.add_argument("--engine", default="auto", choices=("auto", "novmp", "mog", "dyn", "hyperion"))
    d.add_argument("--dll", dest="dll", help=f"Hyperion: {hyperion.DLL_NAME} (default: next to the image)")
    d.add_argument("--chain", help="engines to try in order, e.g. dyn,novmp (replaces the default chains)")
    d.add_argument("--args", type=int, default=2, help="the function's arguments (dyn, mog)")
    d.add_argument("--arg-size", type=int, default=4, choices=(1, 2, 4, 8))
    d.add_argument("--values")
    d.add_argument("--buffer", action="append")
    d.add_argument("--symbolic-buffer", action="append", type=int)
    d.add_argument("--start", help="dyn: rva (hex) of the function to call")
    d.add_argument("--ret-size", type=int, default=4, choices=(1, 2, 4, 8))
    d.add_argument("--max-paths", type=int, default=16)
    d.add_argument("--mog-args", help="MogVMP's options, quoted (default: --args <n>)")
    d.add_argument("--reduce", action="store_true", help="novmp x64: thresh's reduction too")
    d.add_argument("--timeout", type=int, default=1800, help="seconds per static engine run")
    d.add_argument("--out")
    d.add_argument("--json")
    d.add_argument("--no-auto-unpack", dest="auto_unpack", action="store_false",
                   help="do not auto-unpack a packed image when scan finds no VM entry (default: unpack and retry)")
    d.set_defaults(func=cmd_devirt)

    dyn.add_parsers(sub)
    snapshot.add_parsers(sub)
    unpack.add_parsers(sub)
    peel.add_parsers(sub)
    hyperion.add_parsers(sub)
    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
