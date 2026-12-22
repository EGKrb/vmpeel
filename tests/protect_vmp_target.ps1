<#
  Rebuilds the VMProtect test data: compiles tests\data\<out>\vmp_target.c with the REAL VMProtect SDK markers
  (x64 and x86), protects each with the VMProtect demo's console tool, and (optionally) unpacks the result with
  vmp-fusion's own loader emulation, exactly as tests\data\vmp311 and tests\data\vmp312 were made.

    powershell -ExecutionPolicy Bypass -File tests\protect_vmp_target.ps1 `
        [-VmProtect "C:\Program Files\VMProtect Demo"] [-Out tests\data\vmp312] [-NoUnpack] [-VsPath ...]

  The SDK (Include\C\VMProtectSDK.h, Lib\Windows\VMProtectSDK{32,64}.{lib,dll}) ships inside the demo install. The
  markers in vmp_target.c (VMProtectBeginVirtualization / VMProtectEnd) tell the protector which functions to
  virtualize; the console tool picks them up from the import of VMProtectSDK and removes them from the output. The
  protected program only runs on the machine that protected it, but vmp-fusion emulates it, so that does not matter.
  The version is whatever demo is installed: 3.12 (Ultimate 3.12.0 build 2903) at tests\data\vmp312, 3.11 before it.
#>
param(
    [string] $VmProtect = "$env:ProgramFiles\VMProtect Demo",
    [string] $Out = (Join-Path $PSScriptRoot 'data\vmp312'),
    [switch] $NoUnpack,
    [string] $VsPath = ''
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent

$con = Join-Path $VmProtect 'VMProtect_Con.exe'
$sdkInc = Join-Path $VmProtect 'Include\C'
$sdkLib = Join-Path $VmProtect 'Lib\Windows'
foreach ($p in $con, (Join-Path $sdkInc 'VMProtectSDK.h'), (Join-Path $sdkLib 'VMProtectSDK64.lib')) {
    if (-not (Test-Path $p)) { throw "not found: $p (install the VMProtect demo, or pass -VmProtect)" }
}

if (-not $VsPath) {
    $candidates = @(
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Professional",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Enterprise",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\BuildTools")
    $VsPath = $candidates | Where-Object { Test-Path "$_\VC\Auxiliary\Build\vcvarsall.bat" } | Select-Object -First 1
}
$vcvarsall = Join-Path $VsPath 'VC\Auxiliary\Build\vcvarsall.bat'
if (-not (Test-Path $vcvarsall)) { throw 'no Visual Studio 2022 with the C++ tools (pass -VsPath)' }

New-Item -ItemType Directory -Force $Out | Out-Null
$src = Join-Path $Out 'vmp_target.c'
if (-not (Test-Path $src)) { Copy-Item (Join-Path $PSScriptRoot 'data\vmp311\vmp_target.c') $src }
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('vmp_target_' + [IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Force $tmp | Out-Null

function Invoke-InVcEnv([string] $vcarch, [string[]] $commands) {
    $script = Join-Path $tmp "build-$vcarch.cmd"
    # no `|| exit /b` after vcvarsall: it can print a harmless "vswhere not found" yet still set the environment
    Set-Content -Encoding ascii $script (@("@call `"$vcvarsall`" $vcarch >nul") + ($commands | ForEach-Object { "@$_ || exit /b 1" }))
    cmd /c "`"$script`""
    if ($LASTEXITCODE -ne 0) { throw "the $vcarch build failed" }
}

# vmp_target.c with the real SDK markers, one build per architecture (plain, pre-protection)
Invoke-InVcEnv 'x64' @("cl /nologo /O2 /GS- /I `"$sdkInc`" `"$src`" /Fe`"$tmp\vmp_target64.exe`" /Fo`"$tmp\x64_`" /link /LIBPATH:`"$sdkLib`" /DYNAMICBASE")
Invoke-InVcEnv 'x64_x86' @("cl /nologo /O2 /GS- /I `"$sdkInc`" `"$src`" /Fe`"$tmp\vmp_target32.exe`" /Fo`"$tmp\x86_`" /link /LIBPATH:`"$sdkLib`" /DYNAMICBASE")

# protect each with the installed demo (the markers select the functions; default settings = virtualize + pack)
foreach ($a in '64', '32') {
    & $con "$tmp\vmp_target$a.exe" (Join-Path $Out "vmp_target$a.vmp.exe")
    if ($LASTEXITCODE -ne 0) { throw "VMProtect_Con failed on vmp_target$a.exe" }
}
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue

# the unpacked dumps the tests scan (vmp-fusion's loader emulation; needs the .venv)
if (-not $NoUnpack) {
    $py = Join-Path $root '.venv\Scripts\python.exe'
    if (-not (Test-Path $py)) { $py = 'python' }
    foreach ($a in '64', '32') {
        & $py (Join-Path $root 'vmpfuse.py') unpack (Join-Path $Out "vmp_target$a.vmp.exe") --out (Join-Path $Out "vmp_target$a.snap")
        if ($LASTEXITCODE -ne 0) { throw "unpack failed on vmp_target$a.vmp.exe" }
        Move-Item -Force (Join-Path $Out "vmp_target$a.dump.exe") (Join-Path $Out "vmp_target$a.vmp_unpacked.exe")
        Remove-Item (Join-Path $Out "vmp_target$a.snap") -ErrorAction SilentlyContinue
    }
}
"protected $Out"
Get-ChildItem $Out | Select-Object Name, Length
