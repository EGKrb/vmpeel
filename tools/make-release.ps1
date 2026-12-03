# Builds a release of vmpeel: dist\vmpeel_<version>.zip and dist\SHA256SUMS.txt
#
#   powershell -ExecutionPolicy Bypass -File tools\make-release.ps1 -Version 1.0.0 [-Drive R:] [-RemillDeps <dir>]
#
# vmpfuse-vtil.exe and vmpfuse-vtil32.exe are built again for the release, in build-rel\ and build32-rel\:
#   - from a substituted drive (subst), so that the paths compiled into them (__FILE__, the PDB's) are the drive's
#     and not the source tree's;
#   - without VMPFUSE_SOURCE_DIR: they find vmpfuse.py and .venv one level above their own folder (dist\).
# vmpfuse-mog.exe and its semantics\ are taken from dist\ as build.ps1 -Target mog left them (MogVMP needs the
# remill superbuild).
#
# The zip holds vmpeel_<version>\: vmpfuse.py, src\py\, dist\ (the executables, semantics\), README.md,
# LICENSE.GPL-3.0, requirements.txt.
param(
    [Parameter(Mandatory = $true)] [string] $Version,
    [string] $Drive = 'R:',
    [string] $VsPath = ''
)
$ErrorActionPreference = 'Stop'

$root = Split-Path $PSScriptRoot -Parent
if (Test-Path "$Drive\") { throw "$Drive is in use: pass another free drive letter with -Drive" }

if (-not $VsPath) {
    $candidates = @(
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Professional",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Enterprise",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\BuildTools")
    $VsPath = $candidates | Where-Object { Test-Path "$_\VC\Auxiliary\Build\vcvarsall.bat" } | Select-Object -First 1
}
$vcvarsall = Join-Path $VsPath 'VC\Auxiliary\Build\vcvarsall.bat'
if (-not (Test-Path $vcvarsall)) { throw 'no Visual Studio 2022 with the C++ tools' }

function Invoke-InVcEnv([string] $vcarch, [string[]] $commands, [string] $what) {
    $script = Join-Path ([IO.Path]::GetTempPath()) "vmpeel-release-$what.cmd"
    $lines = @("@call `"$vcvarsall`" $vcarch >nul") + ($commands | ForEach-Object { "@$_ || exit /b 1" })
    Set-Content -Encoding ascii $script $lines
    cmd /c "`"$script`""
    $code = $LASTEXITCODE
    Remove-Item $script -ErrorAction SilentlyContinue
    if ($code -ne 0) { throw "the $what build failed" }
}

foreach ($f in 'vmpfuse-mog.exe', 'semantics\x86.bc') {
    if (-not (Test-Path "$root\dist\$f")) { throw "dist\$f missing: build it first (build.ps1 -Target mog)" }
}

subst $Drive $root
if ($LASTEXITCODE -ne 0) { throw "subst $Drive failed" }
try {
    $common = '-G Ninja -DCMAKE_BUILD_TYPE=Release -DVMPFUSE_EMBED_SOURCE_DIR=OFF'
    Invoke-InVcEnv 'x64' @(
        "cmake -S $Drive\ -B $Drive\build-rel $common",
        "cmake --build $Drive\build-rel --target vmpfuse-vtil") 'x64'
    $deps = "$Drive\build-rel\_deps"
    # parentheses: in PowerShell the comma binds tighter than +, which would glue both commands together
    Invoke-InVcEnv 'x64_x86' @(
        ("cmake -S $Drive\ -B $Drive\build32-rel $common -DFETCHCONTENT_SOURCE_DIR_CAPSTONE=$deps\capstone-src " +
            "-DFETCHCONTENT_SOURCE_DIR_KEYSTONE=$deps\keystone-src -DFETCHCONTENT_SOURCE_DIR_LINUXPE=$deps\linuxpe-src"),
        "cmake --build $Drive\build32-rel --target vmpfuse-vtil") 'x86'
} finally {
    subst $Drive /D | Out-Null
}

$name = "vmpeel_$Version"
$stage = Join-Path $root "dist\release\$name"
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force "$stage\dist\semantics", "$stage\src" | Out-Null
Copy-Item "$root\build-rel\vmpfuse-vtil.exe", "$root\build32-rel\vmpfuse-vtil32.exe", "$root\dist\vmpfuse-mog.exe" "$stage\dist"
Copy-Item "$root\dist\semantics\*.bc" "$stage\dist\semantics"
Copy-Item -Recurse "$root\src\py" "$stage\src\py"
Get-ChildItem -Recurse -Directory -Filter __pycache__ "$stage\src" | Remove-Item -Recurse -Force
Copy-Item "$root\vmpfuse.py", "$root\README.md", "$root\LICENSE.GPL-3.0", "$root\requirements.txt" $stage

$zip = Join-Path $root "dist\$name.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
# Windows' tar (bsdtar): Compress-Archive of Windows PowerShell 5 writes `\` as the separator in the entries' names
Push-Location (Split-Path $stage -Parent)
try {
    & "$env:SystemRoot\System32\tar.exe" -a -c -f $zip $name   # not Git's GNU tar, if it comes first in the PATH
    if ($LASTEXITCODE -ne 0) { throw 'tar failed' }
} finally {
    Pop-Location
}
$hash = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLower()
# LF: `sha256sum -c` reads a CR as part of the file name
[IO.File]::WriteAllText((Join-Path $root 'dist\SHA256SUMS.txt'), "$hash  $name.zip`n")
"built $zip"
"sha256 $hash"
