# Builds vmp-fusion's native engines into dist\:
#   x64 -> build\vmpfuse-vtil.exe      NoVmp + thresh + reduce (VTIL x64)
#   x86 -> build32\vmpfuse-vtil32.exe  NoVmp32 (VTIL x86)
#   mog -> build-mog\vmpfuse-mog.exe   MogVMP (remill / LLVM 17, clang-cl), needs the remill superbuild of
#          fathom-remill (-RemillDeps, default ~\remill-deps: install\ for LLVM, remill-build\ for remill)
#
#   mog-test -> builds MogVMP and its golden tests (tests\mog\lifter_golden_test.cpp) and runs them with ctest:
#          MogVMP directly, then through `vmpfuse-vtil32 mog` (needs dist\vmpfuse-vtil32.exe; ~7 min each)
#
#   powershell -ExecutionPolicy Bypass -File build.ps1 [-Target all|x64|x86|mog|mog-test] [-RemillDeps <dir>]
#
# Needs Visual Studio 2022 (C++), CMake 3.24+, Ninja and git.
param(
    [ValidateSet('all', 'x64', 'x86', 'mog', 'mog-test')] [string] $Target = 'all',
    [string] $RemillDeps = (Join-Path $env:USERPROFILE 'remill-deps'),
    [string] $VsPath = ''
)
$ErrorActionPreference = 'Stop'

if (-not $VsPath) {
    # VS 2022 first: VTIL, NoVmp and remill's superbuild were built and tested with it
    $candidates = @(
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Professional",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Enterprise",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\BuildTools")
    $VsPath = $candidates | Where-Object { Test-Path "$_\VC\Auxiliary\Build\vcvarsall.bat" } | Select-Object -First 1
    if (-not $VsPath) {
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
        $VsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    }
}
$vcvarsall = Join-Path $VsPath 'VC\Auxiliary\Build\vcvarsall.bat'
if (-not (Test-Path $vcvarsall)) { throw 'no Visual Studio with the C++ tools' }

function Invoke-InVcEnv([string] $vcarch, [string[]] $commands, [string] $what) {
    $script = Join-Path ([IO.Path]::GetTempPath()) "vmp-fusion-$what.cmd"
    # no `|| exit /b 1` after vcvarsall: it can report a harmless "vswhere not found"
    $lines = @("@call `"$vcvarsall`" $vcarch >nul") + ($commands | ForEach-Object { "@$_ || exit /b 1" })
    Set-Content -Encoding ascii $script $lines
    cmd /c "`"$script`""
    $code = $LASTEXITCODE
    Remove-Item $script -ErrorAction SilentlyContinue
    if ($code -ne 0) { throw "the $what build failed" }
}

$root = $PSScriptRoot
$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force $dist | Out-Null

if ($Target -in 'all', 'x64') {
    $b = Join-Path $root 'build'
    Invoke-InVcEnv 'x64' @(
        "cmake -S `"$root`" -B `"$b`" -G Ninja -DCMAKE_BUILD_TYPE=Release",
        "cmake --build `"$b`" --target vmpfuse-vtil emulator_test") 'x64'
    Copy-Item "$b\vmpfuse-vtil.exe" $dist
    "built $b\vmpfuse-vtil.exe"
}

if ($Target -in 'all', 'x86') {
    $b = Join-Path $root 'build32'
    $deps = Join-Path $root 'build\_deps'
    $extra = ''
    if (Test-Path (Join-Path $deps 'capstone-src')) {
        # reuse the sources the x64 build fetched
        $extra = "-DFETCHCONTENT_SOURCE_DIR_CAPSTONE=`"$deps\capstone-src`" " +
                 "-DFETCHCONTENT_SOURCE_DIR_KEYSTONE=`"$deps\keystone-src`" " +
                 "-DFETCHCONTENT_SOURCE_DIR_LINUXPE=`"$deps\linuxpe-src`""
    }
    Invoke-InVcEnv 'x64_x86' @(
        "cmake -S `"$root`" -B `"$b`" -G Ninja -DCMAKE_BUILD_TYPE=Release $extra",
        "cmake --build `"$b`" --target vmpfuse-vtil emulator_test") 'x86'
    Copy-Item "$b\vmpfuse-vtil32.exe" $dist
    "built $b\vmpfuse-vtil32.exe"
}

if ($Target -in 'all', 'mog', 'mog-test') {
    $install = Join-Path $RemillDeps 'install'
    $remillBuild = Join-Path $RemillDeps 'remill-build'
    $clangcl = Join-Path $install 'bin\clang-cl.exe'
    if (-not (Test-Path $clangcl) -or -not (Test-Path "$remillBuild\remillConfig.cmake")) {
        Write-Warning "MogVMP skipped: no remill superbuild in $RemillDeps (build it with fathom-remill's build.ps1)"
    } else {
        $b = Join-Path $root 'build-mog'
        $remillSrc = (Get-Content "$remillBuild\CMakeCache.txt" | Select-String '^CMAKE_HOME_DIRECTORY:INTERNAL=(.*)$').Matches[0].Groups[1].Value
        # parentheses: in PowerShell the comma binds tighter than +, which would glue both commands together
        $configure = ("cmake -S `"$root\mog`" -B `"$b`" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=`"$install`" " +
            "-DREMILL_BUILD_DIR=`"$remillBuild`" -DREMILL_SOURCE_DIR=`"$remillSrc`" " +
            "-DCMAKE_C_COMPILER=`"$clangcl`" -DCMAKE_CXX_COMPILER=`"$clangcl`" " +
            "`"-DCMAKE_CXX_FLAGS=-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH /EHsc`"")
        $targets = if ($Target -eq 'mog-test') { 'vmpfuse-mog mog_golden_test' } else { 'vmpfuse-mog' }
        Invoke-InVcEnv 'x64' @($configure, "cmake --build `"$b`" --target $targets") 'mog'
        Copy-Item "$b\vmpfuse-mog.exe" $dist
        # remill's x86 semantics next to the executable (remill's patched search path: semantics\ beside the exe)
        New-Item -ItemType Directory -Force "$dist\semantics" | Out-Null
        foreach ($arch in 'x86', 'x86_avx', 'x86_avx512') {
            Copy-Item "$remillBuild\lib\Arch\X86\Runtime\$arch.bc" "$dist\semantics"
        }
        "built $b\vmpfuse-mog.exe"
        if ($Target -eq 'mog-test') {
            # the tests are registered in the build tree; vmpfuse-mog.exe and its semantics run from dist\
            Invoke-InVcEnv 'x64' @("ctest --test-dir `"$b`" --output-on-failure") 'mog-test'
        }
    }
}
