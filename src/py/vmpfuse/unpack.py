"""vmp-fusion's unpacker: a protected program's loader run in an emulated Windows process (winproc.py) up to the
program's own code, then its memory written out.

    vmpfuse unpack <exe> [--out file.snap] [--timeout s] [--max-instructions n]

Writes:
    <out>.snap          the emulated process (snapshot.py's format, with its TEB / PEB): `dyn` emulates the
                        program's functions from it, where the loader's allocations and keys are
    <out>.dump.exe      the unpacked image as a PE file (raw offsets = rvas), for the static tools
    <out>.unpack.json   what happened: the entry the program's code was reached at (OEP), the APIs the loader
                        resolved, its direct system calls, the files it read, the import slots found in the image

It stands where vmp-lazy-unpack stood (an external tool, used from its directory): same purpose, written for vmp-fusion,
with this machine's system DLLs rather than a catalog of exports.
"""

import json
import os
import struct
import time
import zipfile

from .snapshot import as_pe_file
from .winproc import Process, align


def import_slots(proc):
    """pointer-sized values of the image that are API entries: the import address table the loader filled"""
    exports = proc.api_at
    data = proc.rd(proc.image, align(proc.pe.size_of_image))
    ps, fmt = proc.ps, ("<Q" if proc.ps == 8 else "<I")
    slots = []
    for off in range(0, len(data) - ps + 1, ps):
        v = struct.unpack_from(fmt, data, off)[0]
        if v in exports:
            module, name = exports[v]
            slots.append({"rva": hex(off), "module": module, "name": name})
    return slots


STANDARD_CODE = {".text", "code", ".code", "text", ".textbss", "init", ".init", "page"}


def recover_import_calls(proc, max_instructions=400):
    """Protected import calls: VMProtect turns `call [iat]` in the program's code into `call stub` (+ one junk
    byte, or not), the stub computing the API's address. Each `call` / `jmp rel32` from the program's code into the
    protector's sections (VM entries excepted) is run alone, from a throw-away stack, until it reaches an API: that
    API, and where it would return to (the call's end, one byte after it, or the caller's caller: a jump), say what
    the site was. Returns [{"site", "kind", "length", "module", "name"}]."""
    uc, pe = proc.uc, proc.pe
    code = [s for s in pe.sections if s.name.lower() in STANDARD_CODE and s.executable] or pe.sections[:1]
    prot = [(proc.image + s.rva, proc.image + s.rva + align(max(s.vsize, s.rawsize)))
            for s in pe.sections if s.executable and s not in code]
    found = []
    sentinel = proc.exit_stub + 0x100
    # the program's code, and the protector's sections too for calls only: its mutated copies of the program's
    # code (VMProtect moves the start-up code there) call stubs as well; its own jumps (handler to handler) are not
    # import sites
    scan = [(s, True) for s in code] + [(s, False) for s in pe.sections if s.executable and s not in code]
    pc_reg = "rip" if proc.x64 else "eip"
    sp_reg = "rsp" if proc.x64 else "esp"
    for s, program in scan:
        base = proc.image + s.rva
        data = proc.rd(base, align(max(s.vsize, s.rawsize)))
        for i in range(len(data) - 5):
            op = data[i]
            if op not in (0xE8, 0xE9) or (op == 0xE9 and not program):
                continue
            target = (base + i + 5 + struct.unpack_from("<i", data, i + 1)[0]) & ((1 << (8 * proc.ps)) - 1)
            if not any(lo <= target < hi for lo, hi in prot):
                continue
            head = proc.rd(target, 6)
            if head[0] == 0x68 and head[5] == 0xE8:
                continue  # a VM entry (push imm32; call), not an import stub
            site = base + i
            # `jmp [iat]` becomes `push r; call stub` (the stub pops r back and jumps to the API with the caller's
            # return address on the stack): the site starts at the push, which the run must include. A REX prefix
            # of the push stays out of the site: rewritten, it prefixes `jmp [rip + x]` (48 FF 25: the original form)
            # (a byte 50-57 before the call may also end the previous instruction: then the run from the call is
            # the one that makes sense)
            starts = ([site - 1] if op == 0xE8 and i >= 1 and 0x50 <= data[i - 1] <= 0x57 else []) + [site]
            for start in starts:
                api, kind, length = _probe_site(proc, op, site, start, sentinel, sp_reg, max_instructions)
                if api:
                    found.append({"site": start if kind == "jmp" else site,
                                  "kind": kind, "length": length, "module": api[0], "name": api[1]})
                    break
    return found


def _probe_site(proc, op, site, start, sentinel, sp_reg, max_instructions):
    """runs a protected site alone, from `start`, up to the API its stub reaches: (api, kind, length) or (None,)*3"""
    uc = proc.uc
    ctx = uc.context_save()
    sp = (proc.stack + proc.stack_size // 2) & ~0xF
    proc.wrp(sp, sentinel)  # a `jmp` site's "caller"
    proc.setreg(sp_reg, sp)
    proc.probe = {}
    try:
        uc.emu_start(start, 0, count=max_instructions)
    except Exception:
        pass
    probe, proc.probe = proc.probe, None
    uc.context_restore(ctx)
    if not probe.get("api"):
        return None, None, None
    ret = probe["return"]
    if op == 0xE8 and ret in (site + 5, site + 6):
        # a call (an argument pushed before it, on x86, is the program's own push)
        return probe["api"], "call", ret - site
    if op == 0xE8 and ret == sentinel:
        # a jump: `push r; call stub` (6 bytes, from the push), or `call stub` whose stub drops its own return
        # address (`ret 8`: the 7-byte `48 FF 25` becomes `48 E8 rel32` + a junk byte), rewritten through a thunk;
        # the REX byte before it then prefixes `jmp rel32`, which ignores it
        return probe["api"], "jmp", site + 5 - start
    if op == 0xE9 and ret == sentinel:
        return probe["api"], "jmp", 5
    return None, None, None


def rebuild_imports(proc, image, calls, slots):
    """the image with an import table of its own (a new last section): the protected calls rewritten to go through
    it (call / jmp [slot] in place, or through a thunk when the site has 5 bytes only), the plain import slots kept
    where they are. Returns (new image bytes, report)."""
    ps, x64, base = proc.ps, proc.x64, proc.image
    img = bytearray(image)
    nt = struct.unpack_from("<I", img, 0x3C)[0]
    nsec = struct.unpack_from("<H", img, nt + 6)[0]
    optsize = struct.unpack_from("<H", img, nt + 20)[0]
    opt = nt + 24
    salign = struct.unpack_from("<I", img, opt + 32)[0]
    dirs = opt + (112 if x64 else 96)
    sh = opt + optsize
    first_raw = min(struct.unpack_from("<I", img, sh + 40 * k + 20)[0] or 1 << 30 for k in range(nsec))
    if sh + 40 * (nsec + 1) > first_raw:
        return image, {"error": "no room for one more section header"}
    rva0 = align(len(img), salign)

    # the APIs, grouped by module; one IAT array per module
    apis = {}
    for c in calls:
        apis.setdefault(c["module"].lower(), {}).setdefault(c["name"], None)
    layout = bytearray()

    def put(data, a=1):
        while len(layout) % a:
            layout.append(0)
        off = len(layout)
        layout.extend(data)
        return rva0 + off

    iat_start = len(layout)
    slot_rva = {}
    for mod, names in apis.items():
        for n in names:
            slot_rva[(mod, n)] = put(b"\0" * ps, ps)
        put(b"\0" * ps, ps)  # end of this module's array
    iat_size = len(layout) - iat_start
    # the plain slots already in the image, by runs of one module
    runs = []
    for s in sorted(slots, key=lambda s: int(s["rva"], 16)):
        rva = int(s["rva"], 16)
        if runs and runs[-1]["module"] == s["module"].lower() and rva == runs[-1]["end"]:
            runs[-1]["names"].append(s["name"])
            runs[-1]["end"] = rva + ps
        else:
            runs.append({"module": s["module"].lower(), "start": rva, "end": rva + ps, "names": [s["name"]]})
    # names, hint/name entries, lookup arrays
    name_rva = {}
    for mod in list(apis) + [r["module"] for r in runs]:
        if mod not in name_rva:
            name_rva[mod] = put(mod.encode() + b"\0")
    hint = {}
    for mod, names in list(apis.items()) + [(r["module"], r["names"]) for r in runs]:
        for n in names:
            if (mod, n) not in hint and not n.startswith("#"):
                hint[(mod, n)] = put(b"\0\0" + n.encode() + b"\0", 2)

    def lookup_array(mod, names):
        arr = bytearray()
        for n in names:
            v = (int(n[1:]) | (1 << (8 * ps - 1))) if n.startswith("#") else hint[(mod, n)]
            arr += v.to_bytes(ps, "little")
        return put(bytes(arr) + b"\0" * ps, ps)

    descriptors = []
    for mod, names in apis.items():
        descriptors.append((lookup_array(mod, list(names)), name_rva[mod], slot_rva[(mod, list(names)[0])]))
    for r in runs:
        descriptors.append((lookup_array(r["module"], r["names"]), name_rva[r["module"]], r["start"]))
    desc = bytearray()
    for oft, nm, ft in descriptors:
        desc += struct.pack("<IIIII", oft, 0, 0, nm, ft)
    desc += b"\0" * 20
    desc_rva = put(bytes(desc), 4)

    # the sites
    thunk = {}
    patched = 0
    for c in calls:
        slot = slot_rva[(c["module"].lower(), c["name"])]
        site_rva = c["site"] - base
        if c["length"] >= 6:
            # call / jmp [slot] in place
            op2 = b"\xFF\x15" if c["kind"] == "call" else b"\xFF\x25"
            if x64:
                code = op2 + struct.pack("<i", slot - (site_rva + 6))
            else:
                code = op2 + struct.pack("<I", base + slot)
            code += b"\xCC" * (c["length"] - 6)
        else:
            if slot not in thunk:
                jmp = b"\xFF\x25" + (struct.pack("<i", 0) if x64 else struct.pack("<I", base + slot))
                t = put(jmp, 2)
                if x64:
                    layout[t - rva0 + 2:t - rva0 + 6] = struct.pack("<i", slot - (t + 6))
                thunk[slot] = t
            code = (b"\xE8" if c["kind"] == "call" else b"\xE9") + struct.pack("<i", thunk[slot] - (site_rva + 5))
        img[site_rva:site_rva + len(code)] = code
        patched += 1

    # the section, its header, the directories
    vsize = len(layout)
    raw_size = align(vsize, 0x200)
    img += b"\0" * (rva0 - len(img)) + bytes(layout) + b"\0" * (raw_size - vsize)
    struct.pack_into("<8sIIIIIIHHI", img, sh + 40 * nsec, b".vfimp\0\0", vsize, rva0, raw_size, rva0, 0, 0, 0, 0,
                     0xE0000060)
    struct.pack_into("<H", img, nt + 6, nsec + 1)
    struct.pack_into("<I", img, opt + 56, align(rva0 + vsize, salign))
    struct.pack_into("<II", img, dirs + 8 * 1, desc_rva, len(desc))
    struct.pack_into("<II", img, dirs + 8 * 12, rva0 + iat_start, iat_size)
    return bytes(img), {"apis": sum(len(v) for v in apis.values()), "modules": sorted(apis), "sites": patched,
                        "thunks": len(thunk), "plain_slot_runs": len(runs)}


def unpack(exe, out=None, timeout_s=600, max_instructions=0, log=print, cpuid="host", rebuild=True):
    out = os.path.abspath(out or os.path.splitext(exe)[0] + ".snap")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    t0 = time.time()
    proc = Process(exe, log=log, cpuid=cpuid)
    log(f"unpack: {proc.pe.arch} {os.path.basename(exe)}, entry rva {proc.pe.entry_rva:#x}, "
        f"{len(proc.modules) - 1} system DLL(s) mapped, {len(proc.syscalls)} system calls numbered")
    reached = proc.run(max_instructions, timeout_s)
    log(f"  {proc.stop_reason}" + (f" at {proc.oep:#x} (rva {proc.oep - proc.image:#x})" if reached else "")
        + f", {proc.api_calls} API call(s), {time.time() - t0:.1f} s")
    report = {"exe": os.path.abspath(exe), "arch": proc.pe.arch, "ok": reached, "stop": proc.stop_reason,
              "oep": hex(proc.oep) if reached else None,
              "oep_rva": hex(proc.oep - proc.image) if reached else None,
              "api_calls": proc.api_calls, "seconds": round(time.time() - t0, 1),
              "events": proc.events[-2000:]}
    if not reached:
        with open(os.path.splitext(out)[0] + ".unpack.json", "w") as f:
            json.dump(report, f, indent=1)
        return report

    uc = proc.uc
    meta = {"exe": os.path.abspath(exe), "args": [], "emulated": True, "emulator": "vmpfuse.unpack",
            "pe64": proc.x64, "image_base": proc.image, "size_of_image": proc.pe.size_of_image,
            "teb": proc.teb, "peb": proc.peb, "oep_rva": proc.oep - proc.image, "cpuid": proc.cpuid, "regions": []}
    if proc.cpuid == "host":
        # Record this machine's CPUID so the snapshot devirtualizes the same on any machine or OS (VMProtect
        # folds CPUID into its VM keys): without it, replaying where the real processor cannot be queried (Linux)
        # presents different CPUID and the keys diverge. See emu.capture_cpuid_map / Emulator.cpuid_map.
        from .emu import capture_cpuid_map
        cm = capture_cpuid_map()
        if cm:
            meta["cpuid_map"] = cm
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for i, (begin, end, perms) in enumerate(uc.mem_regions()):
            data = bytes(uc.mem_read(begin, end - begin + 1))
            name = f"{i:04d}.bin"
            z.writestr(name, data)
            kind = "image" if proc.image <= begin < proc.image_end else "private"
            meta["regions"].append({"addr": begin, "size": len(data), "protect": perms, "blob": name, "kind": kind})
        z.writestr("regions.json", json.dumps(meta, indent=1))
    image = proc.rd(proc.image, align(proc.pe.size_of_image))[:proc.pe.size_of_image]
    dump = as_pe_file(image, proc.image, entry_rva=proc.oep - proc.image)
    report["import_slots"] = import_slots(proc)
    # the imports the protector hid behind stubs, probed after the snapshot was written (it keeps no trace of them)
    if rebuild:
        t1 = time.time()
        calls = recover_import_calls(proc)
        dump, rb = rebuild_imports(proc, dump, calls, report["import_slots"])
        report["imports"] = rb
        report["import_calls"] = [dict(c, site=hex(c["site"])) for c in calls]
        log(f"  imports: {sum(c['kind'] == 'call' for c in calls)} protected call(s), "
            f"{sum(c['kind'] == 'jmp' for c in calls)} jump(s) to {rb.get('apis', 0)} API(s) of "
            f"{len(rb.get('modules', []))} module(s), rebuilt ({time.time() - t1:.1f} s)")
    dump_path = os.path.splitext(out)[0] + ".dump.exe"
    with open(dump_path, "wb") as f:
        f.write(dump)
    report["snapshot"], report["dump"] = out, dump_path
    with open(os.path.splitext(out)[0] + ".unpack.json", "w") as f:
        json.dump(report, f, indent=1)
    log(f"  {out}\n  {dump_path}\n  {len(report['import_slots'])} import slot(s) in the image")
    return report


def cmd_unpack(a):
    r = unpack(a.exe, a.out, a.timeout, a.max_instructions, cpuid=a.cpuid)
    return 0 if r["ok"] else 1


def add_parsers(sub):
    u = sub.add_parser("unpack", help="run a protected program's loader in an emulated Windows process")
    u.add_argument("exe")
    u.add_argument("--out")
    u.add_argument("--timeout", type=int, default=600, help="seconds")
    u.add_argument("--max-instructions", type=int, default=0)
    u.add_argument("--cpuid", choices=("host", "clean"), default="host",
                   help="this machine's CPUID (the program as run here) or Unicorn's CPU (as vmp-lazy-unpack)")
    u.set_defaults(func=cmd_unpack)
