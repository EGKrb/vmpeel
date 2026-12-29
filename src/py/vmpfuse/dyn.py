"""vmp-fusion's dynamic engine: Unicorn runs the protected function, Triton replays it with symbolic arguments.

    vmpfuse dyn <image> (--vm <vmenter rva> | --start <rva> | --export <name>) [--args n] [--arg-size 4]
                [--values v,...] [--buffer i=<text>|hex:<bytes>] [--symbolic-buffer i] [--ret-size 4|8]
                [--max-paths 16] [--max-steps n] [--stdcall name=bytes,...] [--out dir] [--json file] [--trace]
    vmpfuse replay <trace> [<trace>...] --symsize 1|2|4|8 [--args 2] [--json file] [--out dir]

The engine does not depend on how the VM is built, which is why it takes the VMProtect 3.6 - 3.12 VMs the static
engines do not (and any 3.x VM): it executes the function, records each VM handler as the dispatches reach it, and
turns the run into the expression of the return value in terms of the arguments. When that expression depends on a
virtual branch (symbolic.py finds them), the solver gives inputs for the other side; up to --max-paths paths are run
and merged into one expression (an ite chain over the path conditions), checked against every run's concrete
result, simplified (Triton's synthesis), and lifted to LLVM IR (optimized).

Scope, as for vmp-devirt: functions whose result depends on their arguments (and on buffers given with --buffer)
and that return; a loop over a symbolic bound has as many paths as iterations, so the result is "complete": false
when --max-paths stops the exploration first. Calls to imports return 0 and are listed.

`replay` runs the symbolic half on trace files in vmp-devirt's format (its samples' Pin traces, or this engine's
--trace output): each file is one path, the arguments rdi / rsi (System V), as vmp-devirt's attack_vmp.py.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import time

from triton import SOLVER_STATE

from . import loops
from . import vcfg
from . import pe as pelib
from .emu import Emulator, TraceWriter, read_trace
from .symbolic import Input, Replayer

STANDARD_SECTIONS = {".text", ".rdata", ".data", ".pdata", ".idata", ".edata", ".rsrc", ".reloc", ".tls", ".bss",
                     ".fptable", ".CRT", ".didat", ".gfids", ".giats", ".00cfg"}


# ---- helpers ----

def find_vtil(arch):
    """vmpfuse-vtil(.exe) for the VMENTER parser: dist\\ next to the source tree, then the PATH"""
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
    for name in ("vmpfuse-vtil.exe", "vmpfuse-vtil32.exe"):
        for d in (os.path.join(root, "dist"), os.path.join(root, "build"), os.path.join(root, "build32")):
            p = os.path.join(d, name)
            if os.path.isfile(p):
                return p
        p = shutil.which(name)
        if p:
            return p
    return None


def parse_vmenter(image, vmenter_rva, vtil=None):
    """the VMENTER parser's view of one entry (vmenter.cpp), or None"""
    vtil = vtil or find_vtil(None)
    if not vtil:
        return None
    try:
        out = subprocess.run([vtil, "vmenter", image, "-vms", f"{vmenter_rva:x}", "-json"], capture_output=True,
                             text=True, timeout=60).stdout
        return json.loads(out)["vmenters"][0]
    except Exception:
        return None


def vm_ranges_of(pe, rvas):
    """the sections holding the VM (those of the given rvas), as VA ranges"""
    out = []
    for rva in rvas:
        s = pe.section_of(rva)
        if s:
            r = (pe.image_base + s.rva, pe.image_base + s.rva + max(s.vsize, s.rawsize))
            if r not in out:
                out.append(r)
    return out


def start_of(pe, site_rva):
    """where to call the function whose code jumps into the VM at site_rva: its .pdata begin (x64), the export
    it belongs to, else the site itself"""
    f = pe.function_of(site_rva)
    if f:
        return f[0], "pdata"
    e = pe.export_at_or_before(site_rva)
    if e:
        return e[1], f"export {e[0]}"
    return site_rva, "site"


def site_of(pe, vmenter_rva):
    """the jmp / call rel32 into the VMENTER (the shared discovery's site)"""
    import struct
    target_sec = pe.section_of(vmenter_rva)
    for s in pe.sections:
        if not s.executable or s is target_sec:
            continue
        raw = pe.data[s.raw:s.raw + min(s.rawsize, s.vsize or s.rawsize)]
        for i in range(len(raw) - 5):
            if raw[i] in (0xE9, 0xE8):
                rel = struct.unpack_from("<i", raw, i + 1)[0]
                if (s.rva + i + 5 + rel) & 0xFFFFFFFF == vmenter_rva:
                    return s.rva + i
    return None


def parse_value(text):
    return int(text, 0)


def parse_buffer(text):
    """i=<text> or i=hex:<bytes>"""
    idx, _, val = text.partition("=")
    data = bytes.fromhex(val[4:]) if val.startswith("hex:") else val.encode("latin-1")
    return int(idx), data


# ---- exploration ----

class Explorer:
    def __init__(self, rep, run_path, max_paths):
        self.rep = rep
        self.run_path = run_path      # values -> PathResult
        self.max_paths = max_paths
        self.paths = []
        self.pending = []
        self.stop_when = lambda paths: False

    def explore(self, initial):
        self.pending = [(initial, 0)]
        self.tried = set()
        return self.resume()

    def resume(self):
        """goes on with the paths still to run (after stop_when stopped it)"""
        ctx, ast = self.rep.ctx, self.rep.ast
        by_id = {v.getId(): name for name, v in self.rep.vars.items()}
        tried = self.tried
        while self.pending and len(self.paths) < self.max_paths and not self.stop_when(self.paths):
            values, bound = self.pending.pop(0)
            path = self.run_path(values)
            self.paths.append(path)
            conds = [b.cond for b in path.branches]
            for k in range(bound, len(conds)):
                key = (tuple(str(c) for c in conds[:k]), str(conds[k]))
                if key in tried:
                    continue
                tried.add(key)
                pc = ast.land(conds[:k] + [ast.lnot(conds[k])]) if k else ast.lnot(conds[k])
                model = self.solve(pc, values)
                if model is None:
                    continue
                new = dict(values)
                for vid, m in model.items():
                    if vid in by_id:
                        new[by_id[vid]] = m.getValue()
                self.pending.append((new, k + 1))
        return self.paths, not self.pending

    def solve(self, pc, values):
        """A model of pc, small inputs first: the solver is free to pick any value, and flipping the condition
        of a loop over an argument would otherwise run it billions of times. Each input is first kept at most
        max(2 x its current value, 64); without a model that way, unbounded."""
        ctx, ast = self.rep.ctx, self.rep.ast
        bounds = []
        for name, var in self.rep.vars.items():
            bits = var.getBitSize()
            limit = min(max(2 * values.get(name, 0), 64), (1 << bits) - 1)
            bounds.append(ast.bvule(self.rep.var_ast[name], ast.bv(limit, bits)))
        for cond in ([ast.land([pc] + bounds)] if bounds else []) + [pc]:
            model, status, _ = ctx.getModel(cond, status=True)
            if status == SOLVER_STATE.SAT:
                return model
        return None

    def merged(self):
        ast = self.rep.ast
        expr = self.paths[-1].ret
        for p in reversed(self.paths[:-1]):
            if p.branches:
                cond = ast.land([b.cond for b in p.branches]) if len(p.branches) > 1 else p.branches[0].cond
                expr = ast.ite(cond, p.ret, expr)
        return expr


def finish(rep, explorer, complete, ret_bits, out_base, report):
    """merge, check, simplify, lift; fills the report and writes <out_base>.ll"""
    ctx, ast = rep.ctx, rep.ast
    paths = explorer.paths
    expr = explorer.merged()

    # the merged expression must give every run's concrete result
    mask = (1 << ret_bits) - 1
    checks = []
    for p in paths:
        for name, v in p.inputs.items():
            ctx.setConcreteVariableValue(rep.vars[name], v & ((1 << rep.vars[name].getBitSize()) - 1))
        checks.append((expr.evaluate() & mask) == (p.ret_value & mask))
    report["self_check"] = all(checks)

    simplified = None
    try:
        s = ctx.synthesize(expr)
        if s is not None:
            simplified = s
    except Exception:
        pass
    final = simplified if simplified is not None else expr
    report["synthesized"] = simplified is not None
    text = str(ast.unroll(final))
    report["expression"] = text if len(text) <= 4000 else text[:4000] + " ..."
    report["complete"] = complete
    report["inputs"] = [{"name": n, "bits": v.getBitSize()} for n, v in rep.vars.items()]
    report["paths"] = [{
        "inputs": {k: hex(v) for k, v in p.inputs.items()},
        "return": hex(p.ret_value & mask),
        "reason": p.reason,
        "instructions": p.instructions,
        "branches": [{"addr": hex(b.addr), "handler": hex(b.handler), "kind": b.kind, "instruction": b.text}
                     for b in p.branches],
        "unsupported": p.unsupported,
        "handlers": len(p.handlers),
        "vm_exits": [[hex(a), hex(b)] for a, b in p.vm_exits],
    } for p in paths]

    try:
        ir = ctx.liftToLLVM(final, fname="devirt", optimize=True)
    except Exception as e:
        ir = None
        report["llvm_error"] = str(e)
    if ir and out_base:
        with open(out_base + ".ll", "w") as f:
            f.write(ir)
        report["ir"] = out_base + ".ll"
    report["llvm"] = ir
    return final


def _ir_body(ir):
    """the instructions of @devirt, on one line"""
    lines, inside = [], False
    for line in ir.splitlines():
        if line.startswith("define") and "@devirt" in line:
            inside = True
        elif inside and line.startswith("}"):
            break
        elif inside and line.strip() and not line.strip().startswith(";"):
            lines.append(line.strip())
    return " | ".join(lines)


def handler_report(paths, image_base):
    """the handlers of the first path, in order, and the unique ones over all paths"""
    first = paths[0].handlers if paths else []
    unique = {}
    for p in paths:
        for va, n, vip in p.handlers:
            u = unique.setdefault(va, {"handler": hex(va), "rva": hex(va - image_base), "hits": 0, "instructions": n})
            u["hits"] += 1
    return {
        "dispatches": len(first),
        "unique": len(unique),
        "sequence": [{"handler": hex(va), "instructions": n, **({"vip": hex(vip)} if vip is not None else {})}
                     for va, n, vip in first],
        "table": sorted(unique.values(), key=lambda u: -u["hits"]),
    }


# ---- commands ----

# the last cmd_dyn's replayer, final expression and report, for the tests (tests/dyn/test_dyn.py)
last_result = {}


def cmd_dyn(a):
    t0 = time.time()
    last_result.clear()
    snap = None
    image = a.image  # the PE file the static tools read
    if a.image.lower().endswith(".snap"):
        from . import snapshot as snaplib
        snap = snaplib.load(a.image)
        image = os.path.splitext(a.image)[0] + ".dump.exe"
    pe = pelib.load(image)
    stdcall = {}
    for item in (a.stdcall or "").split(","):
        if "=" in item:
            k, v = item.split("=")
            stdcall[k] = int(v, 0)
    emu = Emulator(pe, stdcall, snap)

    vmenter = None
    vm_rvas = []
    if a.vm is not None:
        vmenter = parse_vmenter(image, a.vm, a.vtil)
        vm_rvas.append(a.vm)
        if vmenter and vmenter.get("first_handler_rva"):
            vm_rvas.append(int(vmenter["first_handler_rva"], 16))
    if a.start is not None:
        start, how = a.start, "given"
    elif a.export:
        if a.export not in pe.exports:
            sys.exit(f"dyn: no export {a.export}")
        start, how = pe.exports[a.export], f"export {a.export}"
    elif a.vm is not None:
        site = site_of(pe, a.vm)
        if site is None:
            sys.exit(f"dyn: no jmp/call into the VMENTER at {a.vm:#x}; give --start")
        start, how = start_of(pe, site)
    else:
        sys.exit("dyn: give --vm, --start or --export")
    if not vm_rvas:
        # no VM entry given: the VM sections are the non-standard executable ones
        vm_rvas = [s.rva for s in pe.sections if s.executable and s.name not in STANDARD_SECTIONS]
    vm_ranges = vm_ranges_of(pe, vm_rvas)

    buffers = dict(parse_buffer(b) for b in (a.buffer or []))
    values = [parse_value(v) for v in a.values.split(",")] if a.values else [i + 1 for i in range(a.args)]
    values += [i + 1 for i in range(len(values), a.args)]
    call_args = [("buf", sorted(buffers).index(i)) if i in buffers else values[i] for i in range(a.args)]
    buf_list = [buffers[i] for i in sorted(buffers)]
    rsp, locs, buf_addrs = emu.layout_call(call_args, buf_list)

    inputs, initial = [], {}
    for i in range(a.args):
        if i in buffers:
            continue
        name = f"arg{i}"
        if "reg" in locs[i]:
            reg = {8: {"rcx": "rcx", "rdx": "rdx", "r8": "r8", "r9": "r9"},
                   4: {"rcx": "ecx", "rdx": "edx", "r8": "r8d", "r9": "r9d"},
                   2: {"rcx": "cx", "rdx": "dx", "r8": "r8w", "r9": "r9w"},
                   1: {"rcx": "cl", "rdx": "dl", "r8": "r8b", "r9": "r9b"}}[a.arg_size][locs[i]["reg"]]
            inputs.append(Input(name, a.arg_size, reg=reg))
        else:
            inputs.append(Input(name, min(a.arg_size, emu.ps), addr=locs[i]["mem"]))
        initial[name] = values[i]
    for i in a.symbolic_buffer or []:
        if i not in buffers:
            sys.exit(f"dyn: --symbolic-buffer {i} without --buffer {i}=...")
        base = buf_addrs[sorted(buffers).index(i)]
        for j, byte in enumerate(buffers[i]):
            inputs.append(Input(f"buf{i}_{j}", 1, addr=base + j))
            initial[f"buf{i}_{j}"] = byte

    rep = Replayer(pe.pe64, inputs, a.ret_size, vm_ranges, vmenter.get("vip") if vmenter else None)
    out_dir = a.out or os.path.join(os.path.dirname(os.path.abspath(a.image)), "vms")
    os.makedirs(out_dir, exist_ok=True)
    name = f"{a.vm:08x}" if a.vm is not None else f"{start:08x}"
    out_base = os.path.join(out_dir, name + ".dyn")
    run_infos = []

    def make_call(vals):
        call = list(call_args)
        bufs = [bytearray(b) for b in buf_list]
        for i in range(a.args):
            if i not in buffers:
                call[i] = vals[f"arg{i}"]
        for i in a.symbolic_buffer or []:
            k = sorted(buffers).index(i)
            for j in range(len(bufs[k])):
                bufs[k][j] = vals[f"buf{i}_{j}"] & 0xFF
        return call, bufs

    def run_concrete(vals, max_steps=None, steps=None):
        """the emulator alone: the return value (None when the run does not return), the steps into `steps`"""
        call, bufs = make_call(vals)
        r = emu.call(pe.image_base + start, call, bufs, steps.append if steps is not None else None,
                     max_steps or a.max_steps)
        return r.retval if r.reason == "returned" else None

    def run_path(vals):
        call, bufs = make_call(vals)
        rep.begin(vals)
        writer = TraceWriter(f"{out_base}.path{len(run_infos)}.trace.gz") if a.trace else None

        def on_step(step):
            rep.feed(step)
            if writer:
                writer(step)
        r = emu.call(pe.image_base + start, call, bufs, on_step, a.max_steps)
        if writer:
            writer.close()
        run_infos.append(r)
        p = rep.end(r.reason)
        print(f"  path {len(run_infos)}: {r.reason}, {r.steps} instructions, {len(p.handlers)} handlers, "
              f"{len(p.branches)} virtual branch(es), returns {r.retval & ((1 << (8 * a.ret_size)) - 1):#x}", flush=True)
        return p

    print(f"dyn: {pe.arch} image, start rva {start:#x} ({how}), {len(inputs)} symbolic input(s), "
          f"VM sections {[hex(b) for b, _ in vm_ranges]}", flush=True)
    explorer = Explorer(rep, run_path, a.max_paths)
    summarizing = rep.vip_reg and not a.no_loops
    if summarizing:
        # the same decision met again (a loop, a test repeated on several bytes): the paths multiply from there,
        # and the control flow is rebuilt from a few of them instead
        def repeated(ps):
            if len(ps) < 3:
                return False
            if any(len({b.site for b in p.branches}) < len(p.branches) for p in ps):
                return True
            # decisions at distinct sites that multiply (independent tests: 2^n paths for n sites), not a chain of
            # exclusive ones (n + 1 paths): the runs so far and the flips still to run outnumber the sites
            sites = {b.site for p in ps for b in p.branches}
            return len(sites) >= 3 and len(ps) + len(explorer.pending) > len(sites) + 1
        explorer.stop_when = repeated
    paths, complete = explorer.explore(initial)
    complete = complete and all(r.reason == "returned" for r in run_infos)
    loop = cfg = None
    returned = lambda: paths and all(r.reason == "returned" for r in run_infos)  # noqa: E731
    if not complete and summarizing and returned():
        memory_inputs = [(i.name, i.addr, i.size) for i in inputs
                         if i.addr is not None and not (emu.areas["stack"] <= i.addr < emu.areas["stack"] + 0x200000)]
        mapped = [(pe.image_base, pe.image_base + pe.size_of_image)] + \
                 [(v, v + 0x1000000) for v in emu.areas.values()] + \
                 ([(addr, addr + len(d)) for addr, d in snap[1]] if snap else [])
        cfg = vcfg.summarize(rep, emu, paths, run_concrete, a.ret_size * 8, memory_inputs, mapped, out_base)
        if not (cfg and cfg.get("ok") and cfg.get("closed") and cfg.get("llvm")):
            loop = loops.summarize(rep, emu, paths, run_concrete, a.ret_size * 8, out_base)
            if not (loop and loop.get("ok")) and explorer.pending and len(paths) < a.max_paths:
                # neither: the paths, up to --max-paths
                explorer.stop_when = lambda ps: False
                before = len(paths)
                paths, complete = explorer.resume()
                complete = complete and all(r.reason == "returned" for r in run_infos)
                if not complete and returned() and len(paths) > before and cfg and "error" not in cfg:
                    # the graph was built but did not close or check: once more, from the paths enumerated since
                    print(f"  control flow: again from {len(paths)} path(s)", flush=True)
                    cfg = vcfg.summarize(rep, emu, paths, run_concrete, a.ret_size * 8, memory_inputs, mapped,
                                         out_base, refine=0)

    report = {"engine": "dyn", "arch": pe.arch, "image": os.path.abspath(a.image), "snapshot": bool(snap), "start_rva": hex(start),
              "start": how, "vmenter_rva": hex(a.vm) if a.vm is not None else None,
              "family": vmenter.get("family") if vmenter else None,
              "api_calls": sorted({c for r in run_infos for c in r.api_calls})}
    ok = bool(paths) and all(r.reason == "returned" for r in run_infos)
    if ok and cfg and cfg.get("ok") and cfg.get("closed") and cfg.get("llvm"):
        # the rebuilt control flow, closed and checked against the emulator, stands for the function
        summary = cfg.pop("summary")
        report["llvm"] = cfg.pop("llvm")
        report["cfg"] = cfg
        report["ir"] = cfg.get("ir")
        report["complete"] = complete = True
        report["self_check"] = True
        report["inputs"] = [{"name": n, "bits": v.getBitSize()} for n, v in rep.vars.items()]
        report["expression"] = "control flow: " + _ir_body(report["llvm"])
        report["paths"] = [{"inputs": {k: hex(v) for k, v in p.inputs.items()},
                            "return": hex(p.ret_value & ((1 << (8 * a.ret_size)) - 1)),
                            "branches": len(p.branches), "instructions": p.instructions} for p in paths]
        last_result.update(replayer=rep, expression=None, cfg=summary, report=report, paths=paths)
    elif ok and loop and loop.get("ok") and loop.get("llvm"):
        # the loop's model, checked against the emulator, stands for the function
        summary = loop.pop("summary")
        report["llvm"] = loop.pop("llvm")
        report["loop"] = loop
        report["ir"] = loop.get("ir")
        report["complete"] = True
        complete = True
        report["self_check"] = True
        report["inputs"] = [{"name": n, "bits": v.getBitSize()} for n, v in rep.vars.items()]
        report["expression"] = "loop: " + _ir_body(report["llvm"])
        report["paths"] = [{"inputs": {k: hex(v) for k, v in p.inputs.items()},
                            "return": hex(p.ret_value & ((1 << (8 * a.ret_size)) - 1)),
                            "branches": len(p.branches), "instructions": p.instructions} for p in paths]
        last_result.update(replayer=rep, expression=None, loop=summary, report=report, paths=paths)
    elif ok:
        final = finish(rep, explorer, complete, a.ret_size * 8, out_base, report)
        ok = report.get("self_check", False)
        if loop is not None:
            report["loop"] = {k: v for k, v in loop.items() if k not in ("summary", "llvm")}
        if cfg is not None:
            report["cfg"] = {k: v for k, v in cfg.items() if k not in ("summary", "llvm")}
        last_result.update(replayer=rep, expression=final, report=report, paths=paths)
    else:
        report["error"] = run_infos[-1].reason if run_infos else "no run"
    report["handlers"] = handler_report(paths, pe.image_base)
    report["ok"] = ok
    # direct decompilation: lower the devirtualized LLVM function to C (expression, control flow or loop)
    if ok and report.get("llvm") and out_base:
        try:
            from . import to_c
            hdr = f"vmpeel devirt: VM {report.get('vmenter_rva') or '?'} (VMProtect {report.get('family') or '?'})"
            with open(out_base + ".c", "w") as f:
                f.write(to_c.function_to_c(report["llvm"], header=hdr))
            report["c"] = out_base + ".c"
        except Exception as e:
            report["c_note"] = f"no C emitted ({type(e).__name__}: {e})"
    report["seconds"] = round(time.time() - t0, 1)
    js = a.json or out_base + ".json"
    with open(js, "w") as f:
        json.dump({k: v for k, v in report.items() if k != "llvm"}, f, indent=1)

    print(f"dyn: {len(paths)} path(s){'' if complete else ' (exploration incomplete)'}, "
          f"{report['handlers']['unique']} unique handler(s), self-check "
          f"{'ok' if report.get('self_check') else 'FAILED'}" if ok or 'self_check' in report else f"dyn: failed: {report.get('error')}")
    if report.get("expression"):
        print(f"  result = {report['expression'][:300]}")
    if report.get("ir"):
        print(f"  {report['ir']}")
    if report.get("c"):
        print(f"  {report['c']}")
    print(f"  {js}")
    return 0 if ok else 1


def replay_traces(traces, symsize=4, args=2, ret_size=4, out_base=None, quiet=False):
    """vmp-devirt traces (x64, System V: rdi, rsi) through the symbolic half; one trace per path.
    Returns (replayer, final expression, report)."""
    regs = {1: ("dil", "sil"), 2: ("di", "si"), 4: ("edi", "esi"), 8: ("rdi", "rsi")}[symsize]
    names = ["x", "y"][:args]
    rep = Replayer(True, [Input(n, symsize, reg=r) for n, r in zip(names, regs)], ret_size)
    order = {"rdi": 4, "rsi": 5}
    paths = []
    traces = list(traces)

    def run_path(_vals):
        path_file = traces[len(paths)]
        steps = read_trace(path_file)
        first = next(steps)
        vals = {n: first.regs[order[r]] & ((1 << (8 * symsize)) - 1) for n, r in zip(names, ("rdi", "rsi"))}
        rep.begin(vals)
        rep.feed(first)
        for st in steps:
            rep.feed(st)
        p = rep.end("returned")
        paths.append(p)
        if not quiet:
            print(f"  {os.path.basename(path_file)}: {p.instructions} instructions, {len(p.branches)} input-dependent "
                  f"decision(s), returns {p.ret_value & ((1 << (8 * ret_size)) - 1):#x}", flush=True)
        return p

    class Fixed(Explorer):
        def explore(self, initial):
            for _ in traces:
                self.paths.append(self.run_path(None))
            return self.paths, True

    ex = Fixed(rep, run_path, len(traces))
    ex.explore(None)
    report = {"engine": "dyn-replay", "traces": [os.path.abspath(t) for t in traces]}
    final = finish(rep, ex, True, ret_size * 8, out_base, report)
    report["ok"] = report.get("self_check", False)
    return rep, final, report


def cmd_replay(a):
    out_base = None
    if a.out:
        os.makedirs(a.out, exist_ok=True)
        out_base = os.path.join(a.out, os.path.basename(a.traces[0]).split(".")[0] + ".dyn")
    _, _, report = replay_traces(a.traces, a.symsize, a.args, a.ret_size, out_base)
    if a.json:
        with open(a.json, "w") as f:
            json.dump({k: v for k, v in report.items() if k != "llvm"}, f, indent=1)
    print(f"  result = {report['expression'][:300]}")
    if a.print_ir and report.get("llvm"):
        print(report["llvm"])
    return 0 if report["ok"] else 1


def add_parsers(sub):
    d = sub.add_parser("dyn", help="dynamic engine (Unicorn + Triton) on a protected function")
    d.add_argument("image", help="the PE file, or a .snap of the running program (vmpfuse snapshot)")
    d.add_argument("--vm", type=lambda x: int(x, 16), help="VMENTER rva (hex), as `scan` gives it")
    d.add_argument("--start", type=lambda x: int(x, 16), help="rva (hex) to call instead of the function found from --vm")
    d.add_argument("--export", help="exported function to call")
    d.add_argument("--args", type=int, default=2)
    d.add_argument("--arg-size", type=int, default=4, choices=(1, 2, 4, 8))
    d.add_argument("--values", help="initial argument values, comma separated (default 1, 2, ...)")
    d.add_argument("--buffer", action="append", help="pointer argument: i=<text> or i=hex:<bytes>")
    d.add_argument("--symbolic-buffer", action="append", type=int, help="make the bytes of buffer i symbolic")
    d.add_argument("--ret-size", type=int, default=4, choices=(1, 2, 4, 8))
    d.add_argument("--max-paths", type=int, default=16)
    d.add_argument("--max-steps", type=int, default=5_000_000)
    d.add_argument("--stdcall", help="x86: bytes the stub of an import pops, name=bytes,...")
    d.add_argument("--out")
    d.add_argument("--json")
    d.add_argument("--trace", action="store_true", help="also write each path's trace (vmp-devirt format, .gz)")
    d.add_argument("--vtil", help="vmpfuse-vtil executable for the VMENTER parser")
    d.add_argument("--no-loops", action="store_true", help="enumerate the paths of a loop instead of summarizing it")
    d.set_defaults(func=cmd_dyn)

    r = sub.add_parser("replay", help="symbolic replay of vmp-devirt traces (x64, args rdi/rsi)")
    r.add_argument("traces", nargs="+")
    r.add_argument("--symsize", type=int, default=4, choices=(1, 2, 4, 8))
    r.add_argument("--args", type=int, default=2, choices=(1, 2))
    r.add_argument("--ret-size", type=int, default=4, choices=(1, 2, 4, 8))
    r.add_argument("--out")
    r.add_argument("--json")
    r.add_argument("--print-ir", action="store_true")
    r.set_defaults(func=cmd_replay)


def main(argv=None):
    p = argparse.ArgumentParser(prog="vmpfuse")
    sub = p.add_subparsers(dest="cmd", required=True)
    add_parsers(sub)
    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
