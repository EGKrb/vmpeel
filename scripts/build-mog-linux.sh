#!/usr/bin/env bash
# Build vmpfuse-mog (MogVMP's VMProtect 3.0-3.5 x86 devirtualizer) on GNU/Linux.
#
# vmp-fusion's other tools (the Python engine, and the C++ vmpfuse-vtil: scan/novmp/vmenter/dump/peel/thresh/reduce)
# build on Linux straight from the top CMakeLists.txt. mog is separate because it links remill + LLVM 17, which must
# be built from source first. This script does that and then builds mog through mog/CMakeLists.txt's GNU branch.
#
# What it does:
#   1. gets remill (lifting-bits/remill, the commit MogVMP pins) by cloning MogVMP --recurse-submodules, unless
#      --remill points at an existing remill source tree;
#   2. builds remill's dependency superbuild -- LLVM 17.0.6, XED, glog, gflags, sleigh -- into
#      <remill>/dependencies/install (SEVERAL HOURS the first time, ~25-40 GB, downloads the LLVM source tarball);
#   3. configures and builds mog/CMakeLists.txt with -DREMILL_DIR=<remill>, producing vmpfuse-mog.
#
# Gotchas baked in (learned the hard way):
#   * GCC 15 cannot build LLVM 17 (libstdc++-15 breaks LLVM's SmallVector/range headers). Use gcc-14/g++-14
#     (`sudo apt install -y gcc-14 g++-14`); their c++/14 headers compile it cleanly. Override with CC/CXX.
#   * The LLVM build is memory-hungry: >2 parallel heavy compiles OOM an 11 GiB machine. Jobs default to 2
#     (CMAKE_BUILD_PARALLEL_LEVEL); raise with --jobs N if you have the RAM. The build is incremental, so if it is
#     killed (OOM, or a host memory-pressure reaper) just run again -- it resumes.
#   * remill, left to itself, fetches a second copy of sleigh whose targets collide with the prefix's; mog's
#     CMakeLists passes -DREMILL_FETCH_SLEIGH=OFF to use the one installed in the prefix.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${HOME}/vmpeel-mog"
REMILL_DIR=""
JOBS="${JOBS:-2}"
DO_DEPS=1
DO_MOG=1
REBUILD_DEPS=0
CC_BIN="${CC:-gcc-14}"
CXX_BIN="${CXX:-g++-14}"

usage() {
    cat <<USAGE
usage: $0 [options]
  --work DIR        working directory for the remill clone and mog build (default: $WORK)
  --remill DIR      use this remill source tree instead of cloning (must hold dependencies/ ; its
                    dependencies/install is reused if already built)
  --jobs N          parallel compile jobs (default: $JOBS; the LLVM build OOMs above ~2 per 8 GiB)
  --deps-only       build only remill's dependency superbuild, not mog
  --mog-only        skip the superbuild, build only mog (its deps must already be installed)
  --rebuild-deps    rebuild the dependency superbuild even if it looks already installed
  -h, --help        this help
Environment: CC/CXX override the compiler (default gcc-14/g++-14), JOBS overrides --jobs.
USAGE
}

while [ $# -gt 0 ]; do
    case "$1" in
        --work) WORK="$2"; shift 2;;
        --remill) REMILL_DIR="$2"; shift 2;;
        --jobs) JOBS="$2"; shift 2;;
        --deps-only) DO_MOG=0; shift;;
        --mog-only) DO_DEPS=0; shift;;
        --rebuild-deps) REBUILD_DEPS=1; shift;;
        -h|--help) usage; exit 0;;
        *) echo "unknown option: $1" >&2; usage; exit 2;;
    esac
done

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing tool: $1" >&2; exit 1; }; }
need cmake; need ninja; need git; need xz
if ! command -v "$CC_BIN" >/dev/null 2>&1 || ! command -v "$CXX_BIN" >/dev/null 2>&1; then
    echo "need $CC_BIN / $CXX_BIN (GCC 15 cannot build LLVM 17)." >&2
    echo "install them with:  sudo apt install -y gcc-14 g++-14" >&2
    echo "or point CC/CXX at another compiler whose standard library builds LLVM 17." >&2
    exit 1
fi

export CMAKE_BUILD_PARALLEL_LEVEL="$JOBS"
ulimit -s unlimited 2>/dev/null || true
mkdir -p "$WORK"

# ---- 1. remill source ---------------------------------------------------------------------------------------
if [ -z "$REMILL_DIR" ]; then
    REMILL_DIR="$WORK/MogVMP/remill"
    if [ ! -f "$REMILL_DIR/CMakeLists.txt" ]; then
        echo ">> cloning MogVMP (for the remill commit it pins) into $WORK/MogVMP"
        rm -rf "$WORK/MogVMP"
        git clone --recurse-submodules --shallow-submodules --depth 1 \
            https://github.com/eversinc33/MogVMP "$WORK/MogVMP"
    fi
fi
[ -f "$REMILL_DIR/CMakeLists.txt" ] || { echo "no remill at $REMILL_DIR" >&2; exit 1; }
[ -d "$REMILL_DIR/dependencies" ] || { echo "$REMILL_DIR has no dependencies/ superbuild" >&2; exit 1; }
echo ">> remill: $REMILL_DIR"
echo ">> compiler: $CC_BIN / $CXX_BIN ; jobs: $JOBS"

# ---- 2. dependency superbuild (LLVM 17, XED, glog, gflags, sleigh) ------------------------------------------
INSTALL="$REMILL_DIR/dependencies/install"
if [ "$DO_DEPS" = 1 ]; then
    if [ "$REBUILD_DEPS" = 0 ] && [ -d "$INSTALL/lib/cmake/llvm" ]; then
        echo ">> dependency superbuild already installed in $INSTALL -- skipping (use --rebuild-deps to force)"
    else
        echo ">> building remill's dependency superbuild (LLVM 17 etc.) -- this takes HOURS the first time"
        cmake -S "$REMILL_DIR/dependencies" -B "$REMILL_DIR/dependencies/build" -G Ninja \
            -DCMAKE_BUILD_TYPE=Release -DENABLE_SLEIGH=ON \
            -DCMAKE_C_COMPILER="$CC_BIN" -DCMAKE_CXX_COMPILER="$CXX_BIN" \
            -DCMAKE_INSTALL_PREFIX="$INSTALL"
        cmake --build "$REMILL_DIR/dependencies/build"
        echo ">> dependency superbuild installed in $INSTALL"
    fi
fi

# ---- 3. mog ----------------------------------------------------------------------------------------------------
if [ "$DO_MOG" = 1 ]; then
    [ -d "$INSTALL/lib/cmake/llvm" ] || { echo "no dependency superbuild in $INSTALL -- run without --mog-only" >&2; exit 1; }
    MOGBUILD="$WORK/mog-build"
    echo ">> building vmpfuse-mog from $REPO/mog"
    cmake -S "$REPO/mog" -B "$MOGBUILD" -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_C_COMPILER="$CC_BIN" -DCMAKE_CXX_COMPILER="$CXX_BIN" \
        -DREMILL_DIR="$REMILL_DIR"
    # build everything, not just vmpfuse-mog: remill's per-arch semantics bitcode (the *.bc the lifter loads at
    # run time) is produced by separate targets that the executable does not depend on, so a --target build would
    # leave them out and the lifter would abort with "Cannot find path to x86 semantics bitcode file".
    cmake --build "$MOGBUILD"
    BIN="$MOGBUILD/vmpfuse-mog"
    [ -x "$BIN" ] || BIN="$(find "$MOGBUILD" -maxdepth 2 -name vmpfuse-mog -type f | head -1)"
    [ -n "$BIN" ] && [ -x "$BIN" ] || { echo "vmpfuse-mog was not produced" >&2; exit 1; }
    mkdir -p "$REPO/dist"
    cp "$BIN" "$REPO/dist/vmpfuse-mog"
    echo ">> done: $REPO/dist/vmpfuse-mog"
    file "$REPO/dist/vmpfuse-mog"
fi
