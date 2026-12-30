# vmpeel

**English** · [Français](README.fr.md) · [Site](https://egkrb.github.io/vmpeel/)

Devirtualization of VMProtect 3.x, by several engines behind one front end, and the tools to get at the protected
code first (the project is called vmp-fusion inside: its commands are `vmpfuse.py` and `vmpfuse-vtil`):

| Engine / tool | Kind | VMProtect | Arch | Output |
|---|---|---|---|---|
| NoVmp (`vmpfuse-vtil novmp`) | static, VTIL | 3.0 – 3.5 | x64, x86 | `.vtil` |
| thresh (`thresh`, `reduce`) | static, VTIL passes | — | x64 | reduced `.vtil` |
| MogVMP (`vmpfuse-vtil mog`) | static, remill / LLVM | 3.0 – 3.5 | x86 | LLVM IR |
| dynamic engine (`vmpfuse.py dyn`) | Unicorn + Triton | 3.0 – 3.12 | x86, x64 | expression or control flow, LLVM IR |
| unpacker (`vmpfuse.py unpack`) | emulated Windows loader | any | x86, x64 | snapshot, unpacked PE with its imports |
| peel (`vmpfuse.py peel`, `vmpfuse-vtil peel`) | identify / unpack / auto | any | native, .NET, Java, Python, scripts | layers, evidence, clean files |
| Hyperion (`vmpfuse.py hyperion`) | static, on-disk map | — (Byfron) | x64 | band dispatch map, handler profiles, page layout (no lifting yet) |

`vmpfuse.py devirt` scans an image, reads the VMProtect family of each VM entry and sends each VM through the
engines that handle it, falling back from one to the next. A Hyperion (Byfron) image is recognized and takes the
`hyperion` branch instead (its band dispatch map; see below).

vmpeel is also part of [Fathom](https://github.com/EGKrb/Fathom), the x64dbg-based debugger (as its `vmpeel`
submodule, shipped in its release): `vmpeel.scan`, `vmpeel.devirt`, `vmpeel.identify` and `vmpeel.peel` work on
the module being debugged, read from memory.

## Installing a release

The [releases](https://github.com/EGKrb/vmpeel/releases) hold `vmpeel_<version>.zip` (Windows x64): the native
engines in `dist\` (`vmpfuse-vtil.exe` x64, `vmpfuse-vtil32.exe` x86, `vmpfuse-mog.exe` and its remill semantics)
and the Python side (`vmpfuse.py`, `src\py\`). Extract it, then create its Python environment (Python 3.10 or
later; `vmpfuse-vtil peel` uses `.venv` next to `dist\`, or `%VMPFUSE_PYTHON%`):

```powershell
py -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe vmpfuse.py devirt <image>
dist\vmpfuse-vtil.exe scan <image> -json
```

The dynamic engine's LLVM steps (optimizing the IR, compiling the checks) look for LLVM 17's `opt` and `clang` in
`%VMPFUSE_OPT%` / `%VMPFUSE_CLANG%`, `~\remill-deps\install\bin` or the `PATH`; without them the expressions and
control flow are still recovered.

`tools\make-release.ps1 -Version <v> -RemillDeps <superbuild>` builds such a release: the three engines are built
again from a substituted drive, `vmpfuse-vtil` x64 and x86 without the source tree's path compiled in, and
`vmpfuse-mog.exe` against the remill superbuild given, which should itself have been built under a path that
names no user (its LLVM and remill paths are compiled in: fathom-remill's `build.ps1` run from a substituted
drive). The script then checks that no executable holds the user profile's path.

## Building

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1 -Target x64       # dist\vmpfuse-vtil.exe
powershell -ExecutionPolicy Bypass -File build.ps1 -Target x86       # dist\vmpfuse-vtil32.exe
powershell -ExecutionPolicy Bypass -File build.ps1 -Target mog       # dist\vmpfuse-mog.exe (+ semantics\)
powershell -ExecutionPolicy Bypass -File build.ps1 -Target mog-test  # MogVMP + its golden tests, run by ctest
```

Visual Studio 2022, CMake 3.24+, Ninja; MogVMP needs fathom-remill's LLVM 17 / remill superbuild (`-RemillDeps`),
whose `opt` and `clang` the dynamic engine also uses (`%VMPFUSE_OPT%`, `%VMPFUSE_CLANG%`). The Python side runs in
`.venv` (`unicorn`, `triton-library`; `pefile`, `capstone` for the optional vmp-lazy-unpack).

### Building on Linux

vmp-fusion also builds and runs on a 64-bit GNU/Linux toolchain (developed with GCC 14, tested under WSL / Ubuntu).

The Python engine and `vmpfuse-vtil` — the `scan`, `novmp`, `vmenter`, `dump`, `peel`, `thresh` and `reduce`
commands — build straight from the top-level `CMakeLists.txt`:

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --target vmpfuse-vtil        # -> build/vmpfuse-vtil
```

Run the Python side in a virtualenv (`unicorn`, `triton-library`, `z3-solver`, `capstone`, `keystone-engine`); the
native recursion in NoVmp and the engine wants `ulimit -s unlimited`. (`thresh`/`reduce` reduce a routine to the same
structure as on Windows; the final optimizer pass may leave a handful of instructions more or fewer, an iteration
-order difference, not a correctness one.)

`mog` is built on its own, because it links remill and LLVM 17, which are built from source first:

```sh
scripts/build-mog-linux.sh           # builds LLVM 17 + remill (hours, ~25-40 GB) then -> dist/vmpfuse-mog
scripts/build-mog-linux.sh --help    # --jobs, --work, --remill, --deps-only, --mog-only, --rebuild-deps
```

It needs `gcc-14`/`g++-14` (GCC 15 does not build LLVM 17), CMake, Ninja, git and xz. The dependency superbuild is
the long, once-only part; the LLVM build is memory-hungry, so the script keeps to two parallel jobs by default (raise
with `--jobs` if you have the RAM) and is incremental, so a run that is killed can simply be run again. mog links a
remill built from source as a subdirectory (`mog/CMakeLists.txt`'s GNU branch, `-DREMILL_DIR=`), the shape MogVMP
itself uses on Linux.

## Commands

```text
vmpfuse-vtil scan    <image> [-json]                 VM entries and their family (3.0-3.5 / 3.6-3.12)
vmpfuse-vtil vmenter <image> [-vms rva...] [-json]   the layout of each VM entry (any 3.x, x86 or x64, either build)
vmpfuse-vtil novmp   <image> [...]                   NoVmp (3.6+ entries are refused with their family)
vmpfuse-vtil mog     <image> [...] -- <MogVMP opts>  MogVMP (x86); a partial IR is reported as a failure
vmpfuse-vtil peel    identify|unpack|auto <file>     the Python peel, from the native front end

python vmpfuse.py devirt   <image | .snap> [--vms rva...] [--engine auto|novmp|mog|dyn|hyperion] [--chain e1,e2] [--dll dll]
                           [--args n --arg-size 4 --values ... --buffer i=text --ret-size 4 --max-paths 16]
python vmpfuse.py dyn      <image | .snap> --vm <rva> [--args n ...] [--trace] [--no-loops]
python vmpfuse.py unpack   <exe> [--out f.snap] [--cpuid host|clean]   the loader run up to the program
python vmpfuse.py snapshot <exe> --emulate [--engine builtin|lazy]     the same, as a snapshot
python vmpfuse.py snapshot <exe> -- <args>                             a running program (native)
python vmpfuse.py peel     identify|unpack|auto <file>                 packers, protectors, obfuscators, layer by layer
python vmpfuse.py replay   <trace>... --symsize 4                      the symbolic half on vmp-devirt traces
python vmpfuse.py hyperion identify|map|pages|handlers <file> [--dll dll] [--json]  Hyperion (Byfron): image, band map, pages, handler profiles
```

## The VMENTER parser (VMProtect 3.0 – 3.12)

`src/vtil/vmenter.cpp` interprets the VM entry abstractly from its `push imm32` to the dispatch, following
`jmp` / `call rel32`. Registers and stack slots hold an unknown value, an original register, a constant, an offset
from the entry RSP or the saved flags; the junk VMProtect interleaves only writes dead registers. It does not match
shapes, so it reads both families:

* **3.0 – 3.5**: the context is a run of `push r` / `pushf`, the relocation delta is pushed last, the next handler
  is computed with the rolling key;
* **3.6 – 3.12**: part of the context is stored with `mov [rsp + off], r` over the slots of the encrypted VIP
  and the return address (`r12` and `rbp` in the x64 samples), the bytecode is fetched one byte at a time and the
  handler comes from a table of 32-bit offsets (`lea r, [table]`).

It reports the context (`VSP + offset → register / flags / reloc`), VSP, VIP and its direction, the decrypted
bytecode start, the handler table and the first handler, and the family (`table` dispatch = 3.6 – 3.12).
`scan` gives the family of each entry, `novmp` refuses a 3.6 – 3.12 entry instead of failing deep in its lifter.
Because the parser reads the entry by meaning rather than by a per-build signature, a newer table-dispatch build is
read by the same path; the upper bound in the family label (`3.6-3.12`, in `src/vtil/vmenter.hpp`) is what the tool
claims to recognize, not a shape it matches against.

## NoVmp on x86

NoVmp's x86 port (from Fathom) now devirtualizes VMProtect 3.0.9 x86 (devirtualizeme32: its three VMs chained by
their native calls, 1054 VTIL instructions optimized to 247, the same on every run). What it took:

* VM entry: the relocation delta loaded as `mov r32, 0` with a base relocation; the self-reference
  `lea r32, [own address]`; the rolling key updated in place (`xor r, key` / `xor key, r`);
* handlers: `lea vsp, [vsp ± n]` as a stack shift (it was taken for a stack access, and not accepted as a shift);
  the VM's registers as 4-byte slots on x86 (NoVmp cut the context in 8-byte slots);
* the deobfuscator: its liveness keyed registers by their 64-bit names but started from the 32-bit ones (`ebp`,
  `esp`), so on x86 the writes to VSP looked dead and `lea ebp, [ebp + 4]` was dropped — the pop-to-register
  handler then matched nothing and 25 of the 64 virtual instructions were emitted as native code;
* VTIL: its symbolic bit vectors are 64-bit, but were capped at the host's pointer size (32 on x86), which the
  64-bit products of the x86 VMs exceed.
* VTIL's pointer distances: two symbolic pointers are a constant apart only if their x values (the expressions
  evaluated on a few values per variable, derived from the variable's hash) differ by the same amount; those of a
  32-bit pointer are truncated to 32 bits, so `x - 0x14` wrapped for a small x and the distance looked unknown. The
  hashes are random (a block hashes its address and a random epoch), so about one run in ten lost a memory trace:
  the return address of a VM exit was not found, the exit not taken for a native call, and the lifting stopped
  (235 or 849 instructions instead of 1054), and the optimized size varied (252 to 270). The deltas are now
  compared modulo the pointer's size (`VTIL-Architecture/symex/pointer.cpp`).

`NOVMP_TRACE=1` lists the virtual instructions as they are translated and prints the call stack of an error (rvas
of `vmpfuse-vtil32.exe`, named by `build32\vmpfuse-vtil32.map`; the x86 build keeps frame pointers for that).

## The dynamic engine

`src/py/vmpfuse/`: Unicorn executes the protected function; every instruction (registers before it, memory it
read and wrote) is streamed to Triton one instruction behind, which replays it with the arguments as symbolic
variables. A memory access or branch whose address depends on the inputs is a virtual branch: it becomes a path
constraint (`address == its value`), the solver gives inputs for the other side (small values first), and for
straight-line functions the paths are merged into one expression, checked against every run's concrete result,
simplified (Triton's synthesis: an MBA becomes `x + y`) and lifted to LLVM IR. A 64-bit result on x86 is read from
`edx:eax`.

**Control flow** (`vcfg.py`). Paths multiply: eight independent byte tests give 256, a loop over an argument one per
iteration count. When a decision is met again, the engine stops exploring and rebuilds the control flow from a few
runs instead: each run is cut at every decision — input-dependent ones, and state-dependent ones once the VM state
is symbolic (a counter's test, a read through `serial[i]`). A decision is a node (the instruction and the VIP of the
virtual instruction), the target it took an edge, and what runs between two decisions the edge's transfer
`F(state)` and next address `H(state)`. At a node, a stack slot is state when it carries the inputs there or does
not always hold the same value on arriving there; the VM's temporaries that do (keys, addresses of its constants)
stay concrete, so their reads do not pass for decisions — rounds of replays settle these sets. The graph is closed
when no node can take a target no run took: proven by the solver where the target depends on the inputs (taint
followed along the edges), by dependence where it does not. It is checked against the emulator on explored and
random inputs and written as LLVM IR (a block per node switching on its target, a block per edge), which `opt -O3`
(remill superbuild, `%VMPFUSE_OPT%`) simplifies: `vmp_sum` (Σ i·k for i < n) becomes its closed form, `vmp_check`
(8 byte tests, 256 paths) comes from 3 runs. `loops.py` (one loop summarized from one run) remains the fallback,
and `nativeir.py` compiles such IR into a DLL (clang + link.exe), which the tests call.

**C output** (`to_c.py`). The devirtualized LLVM function is also lowered to compilable C beside the `.ll`
(`<rva>.dyn.c`): SSA values become variables, control flow becomes labels and `goto`, phis per-predecessor copies,
so the result is readable source without a downstream decompiler — `vmp_mba` → `return arg1 + arg0;`, `vmp_sum`
its closed form, `vmp_check` the eight byte tests. Arithmetic is on the natural C widths (8/16/32/64), so C's
wrapping matches the IR; a shape it does not render leaves a `c_note` in the report and the `.ll` as the fallback.

Things that matter with VMProtect, each found on the 3.11 samples:

* **Packed programs need their loader's memory.** The VMs keep pointers into memory the loader allocated: an
  unpacked dump alone faults. The emulated snapshot keeps the whole emulated process (below).
* **The VMs read what the loader saw**: the TEB / PEB (OS build number), CPUID as it was answered (the demo binds a
  program to its machine through it, read on each processor in turn), and a time stamp counter that does not race.
* **Flags.** VMProtect pushes the flags of its comparisons and pops them; where Triton's concrete flags differ from
  the CPU's (undefined flags, IF), only those bits take the CPU's value — the rest stays symbolic.

Scope: functions whose result depends on their arguments (and `--buffer` contents) and that return. Calls out
return 0 and are listed.

## The unpacker (`unpack.py`, `winproc.py`)

A protected program's loader run in an emulated Windows process up to the program's own code — vmp-fusion's
replacement for vmp-lazy-unpack (still usable: `snapshot --emulate --engine lazy`). The system DLLs are this
machine's (System32, SysWOW64 for x86), mapped and relocated with their export tables; no DLL code runs: each
export is a trap answered in Python, and the system calls the loader makes itself (x64 `syscall`, the x86 WOW64
gateway) are numbered from the mapped ntdll's stubs. Unicorn runs at its own speed between those hooks. The process
is a plain one, not debugged, with this machine's OS version and CPUID (`--cpuid clean` for Unicorn's CPU). The
end is the first execution of code the loader wrote outside its own section, `ret` gadgets excepted (VMProtect
leaves its VMs through lone `ret`s planted in the program).

It writes the snapshot (`dyn` emulates from it), the unpacked image as a PE file with its entry point, and rebuilds
the imports VMProtect hid behind stubs: every `call` / `jmp rel32` from the program's code (and the calls of the
code VMProtect moved into its sections) into the protector's sections is run alone until it reaches an API, and is
rewritten to `call` / `jmp [slot]` of a new import table (through a thunk when the site has 5 bytes only). A tail
call `jmp [iat]` becomes either `push r; call stub` (the stub pops r back) or `call stub` + a junk byte (the stub
drops its own return address with `ret 8`): both are recognized by where the API would return. On the 3.11
samples: every import of the program (79 / 79 on x64, 75 / 75 on x86, the SDK's two markers aside), 4 – 5 s per
program. What the loader wrote is found by comparing a page with its first content when code runs in it, not by a
write hook: a memory hook would send every access through Unicorn's slow path, and VMProtect's loader writes
millions of times (it halved the time).

## peel (`peel.py`, `layers/`)

vmp-fusion's replacement for Disrobe in its pipeline, written for vmp-fusion and independent of Disrobe (none of its
code, data or output is used). `identify` names the format, the compiler and every packer, protector and
obfuscator it finds, each with its evidence and a confidence; `unpack` takes one layer off; `auto` takes them all
off, depth first, and writes `context.json`. Nothing of the file is run:

| Format | Identified | Taken off |
|---|---|---|
| native PE | packers and protectors by section names, layout (entry point outside the program's code, code filled at run time), entropy, strings; VMProtect by the VMENTER parser; Hyperion (Byfron) by `tempest` + `.byfron` (`hyperion.py`); compiler by the Rich header | the emulated loader (unpack.py), whatever the packer: OEP, dump, imports; VMProtect's VMs left to `devirt` |
| .NET | ConfuserEx (its constants, anti-tamper, flattening, invalid metadata), Obfuscar (its string hiding), Dotfuscator, SmartAssembly, Babel, Eazfuscator, .NET Reactor, Agile.NET, Crypto Obfuscator, ILProtector, DNGuard, Costura, ILMerge... by their marks; garbled or one-letter names; string decryptors; switch-based control flow flattening; single-file bundles; mixed mode | bundle entries, resources, Costura's assemblies (inflated); method bodies an initializer decrypts in its own image (anti-tamper: the initializer run on the image as the loader maps it, the sections written back, its call removed; in ConfuserEx's JIT mode, whose bodies a compileMethod hook hands the JIT, the hook itself run: the interpreter gives the initializer a clrjit.dll of its own (getJit, the ICorJitCompiler vtable, native memory, function pointers and delegates, try/finally), then compiles each method through whatever compileMethod the vtable holds, and what reaches the real one - the IL, header fields, locals' signature and the clauses read through ICorJitInfo::getEHinfo - is written back; if the hook cannot be run, its decrypted table is read instead, per-token keys and the shuffled header layout found from the bodies' sizes); names renamed (one per garbled name and kind, so overrides and references hold, references the module makes to its own types included; new metadata in a section of its own, `layers/dotnet.py`; duplicate streams read as the runtime reads them); strings and numeric constants decrypted by a CIL interpreter (`layers/cil.py`: classes, structs, generic methods, MemoryStream, native x86 decoders run by Unicorn, reference proxies followed, static constructors whose anti-debug calls are skipped) and the sites rewritten to `ldstr` / `ldc`; control flow rebuilt (`layers/cflow.py`: the dispatcher's state followed by abstract interpretation, native predicates run, the method emitted again with its blocks linked and its exception clauses moved) |
| Java | Allatori, Zelix KlassMaster, DashO, Stringer, ProGuard / R8 renaming, Paramorphism, Branchlock... ; switch-based control flow flattening; jars in an exe (Launch4j, exe4j, JSmooth, Jar2Exe); nested jars | the jar out of the exe, nested jars; strings decrypted by a JVM bytecode interpreter (`layers/jvm.py`: stack-trace keys, static initializers, string concatenation by invokedynamic) and the sites rewritten to `ldc_w`, code length and stack maps unchanged; flattened methods relinked (`layers/jflow.py`: every goto back to the dispatcher pointed at the block it picks; the entry, which falls into the dispatcher, given the stores the dispatcher would make and a goto to its case, the code laid out again - branches, switch padding, exception table, StackMapTable deltas, line and local variable tables moved with their instructions - so the class stays verifiable without new frames) |
| Android | packers by their libraries (Jiagu, Bangcle, SecNeo, Ijiami, Legu, Baidu, Alibaba...), dex in assets | the dex files |
| frozen Python | PyInstaller (encrypted modules too), py2exe, cx_Freeze, Nuitka, PyOxidizer, PyArmor | PyInstaller's scripts and PYZ modules as .pyc with their Python's header (tables read by a marshal reader of its own, never `marshal.loads`); PyInstaller 3.x - 5.x's encrypted modules (`--key`: AES-CTR, AES-CFB8) decrypted, the key found in pyimod00_crypto_key (`layers/aes.py`) |
| scripts | PowerShell (Invoke-Obfuscation's tokens and launchers), JavaScript (javascript-obfuscator / obfuscator.io, Dean Edwards' packer, JSFuck, aaencode, jjencode), VBScript (Chr strings), the Microsoft Script Encoder (VBE, JSE), batch (DOSfuscation), Python (exec layers, PyArmor), shell, HTML / HTA | every layer: constant expressions folded where they stand, string literals held as tokens so that no rule reaches inside one; what an evaluator receives (Invoke-Expression, -EncodedCommand, eval, Execute, exec, cmd /c...) becomes the next layer; Python through its own `ast`, on a whitelist of pure functions; javascript-obfuscator's string array (its rotation evaluated, Base64 / RC4 encodings, aliases, chained wrappers, indexes moved into objects, numbers turned into expressions), control flow flattening and proxy objects (`layers/jsobf.py`), checked against javascript-obfuscator 5 itself; the Script Encoder decoded with the tables read off Windows' own encoder |
| archives | zip, gzip, bzip2, xz | their files |

The interpreters run only what decryptors need and stop on anything else: the site then stays as it was. Only
decryptors are folded - a call whose method xors array elements or calls decoding methods (or a generic decoder) -
and a call that would assign a static field the program itself assigns is left alone.

## Hyperion (Byfron)

`hyperion.py` is the family's first cut: it reads a Hyperion-protected Roblox install as it is on disk, without
running anything.

* the EXE (`RobloxPlayerBeta.exe`): a `.text` of encrypted code in 4 KB pages, a `tempest` section (a 4-byte
  per-build magic, `0x83e11343` in build `dd5930ab197f4590`), a `.byfron` record naming the DLL and `run`;
* the DLL (`RobloxPlayerBeta.dll`): the engine itself, in an executable `.byfron` section (~15 MB).

`hyperion identify` tells the EXE from the DLL and prints the evidence; `peel identify` reports both as
Hyperion (Byfron). `hyperion map <dll>` reads the DLL's band dispatch chain: the EXE's `.text` is cut in 2 MB
bands and the DLL repeats one test per band, in three writings:

```text
plain    add r, -band_base | lea r, [rX - band_base]   cmp r, span - 1   jbe handler   (or: ja next, the handler falls through)
spaced   the same, with 1..16 bytes of unrelated code between the add and the cmp
mutated  the compared value is computed at run time from immediates and two key slots of the dispatch
         context ([rbp+0x158], [rbp+0x188] in dd59): mov/xor/rol/sub/imul/movsxd, then add r, <page src>;
         cmp r, 0x1fffff; jbe handler - the base is never written
```

`map` returns every band (base, span, handler RVAs, the tests' sites and jump sense) and the mutated tests'
solver summary (sites, resolved, the two solved keys). `hyperion pages <exe> --dll <dll>` gives every `.text` page
its entropy, its band and the band's first handler, and the pages no band covers. `hyperion handlers <dll>`
profiles the handlers: a handler is not a bytecode interpreter, it is the entry of a flattened SSE2 chain
(rotations, xors, adds, 32x32->64 products over the state at `[rbp+0xa0]`/`[rbp+0xb0]`, opaque branches, `jmp`
to the next block) that reaches a shared epilogue (state store, stream length, call to the XOR loop) - a
ChaCha-like keystream step of the page cipher; the profile gives each entry's extent, instruction mix, context
slots, writes and exit. `devirt` on a Hyperion image identifies, reads the map and writes `hyperion.json` with
`"complete": false` and `"lift": {"implemented": false, ...}`: the handlers are profiled, their semantics are
not lifted. On build `dd5930ab197f4590` the chain has 214 tests (207 plain/spaced + 7 mutated ones solved out of
31, keys `[rbp+0x158]=0xb7d93b82`, `[rbp+0x188]=0x8953606c`), 53 bands, and covers 26,937 of the 26,937 pages (the
first band 0x1000 and the band at 0x5a01000 included); the 214 handlers are 21,058 instructions, 78.7 % vector,
all ending in a `jmp`.

## Fallback (`vmpfuse.py devirt`)

| Family | Chain |
|---|---|
| 3.0 – 3.5 | `novmp` → `mog` (x86) → `dyn` |
| 3.6 – 3.12 | `dyn` → `mog` (x86, last resort) |
| unknown | `dyn` → `mog` (x86) |
| Hyperion (Byfron) | `hyperion`: the band dispatch map and handler profiles, no lifting yet (`complete: false`) |

`devirt` reads the image as it is on disk. When the file is packed its code is not there yet, so `scan` finds no
VM entry — `devirt` then **unpacks it automatically** (its emulated loader) and scans the dumped image, so a packed
`.exe` works directly: `devirt <packed.exe>`. `--no-auto-unpack` keeps the old behaviour, and
`vmpfuse.py unpack <exe> --out <name>.snap` then `devirt <name>.snap` still works. VMProtect 3.12 is covered: it is the
same table-dispatch VM as 3.6 – 3.11 (`tests/data/vmp312/`, below). VMProtect 3.13 and later are untested.

MogVMP on a 3.11 VM stops before the VMEXIT and still writes a partial IR with exit code 0; `vmpfuse-vtil mog`
reports it as `"partial": true`, a failure, so the chain moves on. `--engine` runs one engine, `--chain` replaces
the chains. The report (`devirt.json`) lists every attempt.

## Tests

```powershell
.venv\Scripts\python.exe -I tests\test_vmpfuse.py -v       # parser, NoVmp32, dynamic engine, unpacker, peel, driver
.venv\Scripts\python.exe -I tests\test_hyperion.py -v      # Hyperion: identify, band map, mutated keys, handler profiles, pages
powershell -ExecutionPolicy Bypass -File build.ps1 -Target mog-test
```

The CI (`.github/workflows/ci.yml`) builds `vmpfuse-vtil` x64 and x86, runs the emulator test and
`tests/test_vmpfuse.py` on a Windows runner; the tests that need the real obfuscators (`realtools.py setup`) or
MogVMP are skipped there.

* `tests/test_vmpfuse.py`: the VMENTER parser on 3.0.9 x86 and 3.11 x86 / x64 from both builds; NoVmp32 on 3.0.9;
  vmp-devirt's six samples replayed, each expression **proven** equal to its C source by the solver; 3.11 `vmp_mba`
  proven equal to `x + y` (x64, x86); `vmp_sum` rebuilt and its IR compiled and run against `n (n - 1) / 2 * k` up
  to n = 123457 (x64, and x86 with its 64-bit result); `vmp_check` rebuilt from 3 runs and its IR run on 22,000
  serials against the C source; the unpacker on the toy packer of `tests/tools/xorpack.py` (entry point and code
  byte for byte, x64 and x86) and on VMProtect 3.11 (every import recovered); VMProtect 3.12 (x64, x86: unpacked,
  scanned as `3.6-3.12`, `vmp_mba` devirtualized to `x + y`); a native snapshot; the driver;
  peel - every rewritten assembly, jar and script run and compared with the original:
  * with the real tools, built from their sources by `tests/tools/realtools.py setup --obfuscar <src>
    --pyinstaller <src> --python <a Python with PyInstaller's dependencies> --confuserex <src> --jsobfuscator <src>
    --proguard <src> --proguard-jdk <JDK 21> --pyinstaller5 <src> --python-src <CPython 3.12 src> --pyi5-deps <dir>`:
    Obfuscar's output (short, Unicode and Korean names, string hiding) renamed and its strings recovered;
    ConfuserEx 1.0 in ten configurations (constants normal / dynamic / x86, control flow normal / expression /
    x86, renaming, anti-tamper normal and JIT - whose own output does not run on .NET Framework 4.8, its hook
    predating that JIT, while the peeled one does -, and its maximum with invalid metadata and reference proxies)
    taken off;
    javascript-obfuscator 5 in ten (string array none / Base64 / RC4, rotation, wrappers, calls transform, split
    strings, dead code, control flow flattening, the high-obfuscation preset) peeled - each peeled program run and
    compared; ProGuard (default and aggressive: 5 optimization passes, aggressive overloading, repackaging) over
    a program with encrypted strings and flattened methods: strings, control flow and entries recovered, the jar
    run; a PyInstaller one-file program extracted and its script run; PyInstaller 5.13's `--key` encryption, on a
    CPython 3.12.16 built from its sources, with `tests/tools/tinyaes_cng/tinyaes.c` (tinyaes's interface on
    Windows' CNG AES, checked against SP 800-38A) standing in for the tinyaes extension: its modules decrypted and
    run; the Windows Script Encoder's VBE / JSE
    decoded (and a random text round trip);
  * with samples written as the tools' output (`tests/tools/`, for the tools that are not here): .NET renaming
    (`netgarble.py`), string encryption (`netstrings.py`), ConfuserEx's constants with its LZMA decoder
    (`confuserlike.py`), switch-based control flow flattening (`flatten.py`), Costura; Java string encryption
    (`javastrings.py`), Java control flow flattening (`jflatten.py`), a jar in an exe; script layers (`scriptobf.py`), javascript-obfuscator's string array,
    rotation, Base64 / RC4, flattening and proxies (`jsobfio.py`); PyInstaller's archive, plain and encrypted
    (`pyfreeze.py`); AES against FIPS-197 and SP 800-38A; a zip.
* `tests/test_hyperion.py`: Hyperion on synthetic images built in the test (an EXE with `tempest` / `.byfron`, a DLL
  with band tests in the plain, spaced, October and mutated forms and a tiny SSE2 handler): identify, band blocks,
  band table, mutated key solving, handler profiles, pages, the CLI and the `devirt` branch (with its `lift` status).
* `tests/mog/lifter_golden_test.cpp`: MogVMP's golden tests on Windows, run twice by ctest — MogVMP directly and
  through `vmpfuse-vtil32 mog`.

Test data: `tests/data/vmp311/` is `vmp_target.c` protected with the VMProtect 3.11 demo (x86, x64; the demo's
programs only run on the machine that protected them, emulation is unaffected), and its unpacked dumps;
`tests/data/vmp312/` is the same source protected with the VMProtect 3.12 demo (Ultimate 3.12.0 build 2903), rebuilt
by `tests/protect_vmp_target.ps1`; it unpacks, scans as `3.6-3.12`, and devirtualizes `vmp_mba` to `x + y` the same;
`tests/data/native/` is the same source built without VMProtect (`tests/native/build_plain.cmd`). The programs of
`tests/tools/` stand in for the packers and obfuscators that are not on this machine (UPX, Java obfuscators that
encrypt strings or flatten control flow): each builds its samples the way the
real ones lay them out, and the tests build them into `tests/.cache` (the .NET and Java ones from
`tests/native/dotnet/Sample.cs` and generated sources, with this machine's `csc` and JDK). Obfuscar, ConfuserEx,
javascript-obfuscator, ProGuard, PyInstaller and PyInstaller 5 themselves are used where `realtools.py setup` built
them (PyInstaller 5.7 needs a Python 3.11 or older: it does not know 3.12's bytecode).

## Licenses

vmp-fusion's own code and its NoVmp parts are GPL-3.0 (`LICENSE.GPL-3.0`), as NoVmp
([can1357/NoVmp](https://github.com/can1357/NoVmp), GPL-3.0, through Fathom's x86 port). Third-party code keeps
its license and its authors' copyright:

| Component | Where | Origin | License |
|---|---|---|---|
| VTIL-Core | `third_party/VTIL-Core` | [vtil-project/VTIL-Core](https://github.com/vtil-project/VTIL-Core), Can Bölük | BSD-3-Clause |
| NoVmp | `third_party/NoVmp` | [can1357/NoVmp](https://github.com/can1357/NoVmp), Can Bölük | GPL-3.0 |
| thresh | `third_party/thresh` (built into `vmpfuse-vtil.exe` x64) | [godfearingman/thresh](https://github.com/godfearingman/thresh) | none published |
| MogVMP | `third_party/MogVMP`, `mog/`, `tests/mog/` (`vmpfuse-mog.exe`) | [eversinc33/MogVMP](https://github.com/eversinc33/MogVMP) | none published |
| VMProtect-devirtualization | `third_party/vmp-devirt`, `tests/data/vmp-devirt/` | [JonathanSalwan/VMProtect-devirtualization](https://github.com/JonathanSalwan/VMProtect-devirtualization), Jonathan Salwan | none published |
| devirtualizeme32 | `tests/data/mogvmp/` | [Tuts4You DevirtualizeMe VMProtect 3.0.9](https://forum.tuts4you.com/topic/39481-devirtualizeme-vmprotect-309/) | none published |

thresh, MogVMP, VMProtect-devirtualization and devirtualizeme32 are published by their authors without a license:
they remain theirs, all rights reserved, and are included here unchanged (or adapted as the files under `src/`,
`mog/` and `tests/` say) to build and test vmpeel against them; the GPL-3.0 of this repository does not cover
them. vmp-lazy-unpack (no license) is not included: it is optional and used from where it is. The samples in
`tests/data/vmp311` are vmpeel's own program (`vmp_target.c`) protected with the VMProtect demo, and those in
`tests/data/native` the same program unprotected.
