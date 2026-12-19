$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$src = Join-Path $root "src"
$dist = Join-Path $root "dist"
$icon = Join-Path $root "assets\wormhunter.ico"
if (!(Test-Path $dist)) { New-Item -ItemType Directory -Path $dist | Out-Null }
$csc = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (!(Test-Path $csc)) {
    $csc = Join-Path $env:WINDIR "Microsoft.NET\Framework\v4.0.30319\csc.exe"
}
if (!(Test-Path $csc)) { throw "csc.exe not found (.NET Framework 4.x required)" }
$fw = Split-Path -Parent $csc
$files = Get-ChildItem -Path $src -Filter "*.cs" | ForEach-Object { $_.FullName }
$refs = @(
    "System.dll",
    "System.Core.dll",
    "System.Xml.dll",
    "System.Management.dll",
    "System.IO.Compression.dll",
    "System.Windows.Forms.dll",
    "System.Drawing.dll"
) | ForEach-Object { "/r:" + (Join-Path $fw $_) }

# Primary single-file program: GUI, double-click to open (no console window).
$gui = Join-Path $dist "WormHunter.exe"
$guiArgs = @("/nologo", "/optimize+", "/unsafe+", "/platform:x64", "/target:winexe", "/main:WormHunter.GuiProgram", "/out:$gui")
if (Test-Path $icon) { $guiArgs += "/win32icon:$icon" }
& $csc ($guiArgs + $refs + $files)
if ($LASTEXITCODE -ne 0) { throw "GUI build failed (exit $LASTEXITCODE)" }

# Optional secondary CLI for scripting/tests.
$cli = Join-Path $dist "WormHunterCLI.exe"
& $csc (@("/nologo", "/optimize+", "/unsafe+", "/platform:x64", "/target:exe", "/main:WormHunter.Program", "/out:$cli") + $refs + $files)
if ($LASTEXITCODE -ne 0) { throw "CLI build failed (exit $LASTEXITCODE)" }

Write-Host "[+] built: $gui"
Write-Host "[+] built: $cli"
