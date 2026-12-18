param(
    [string]$Exe = "",
    [string]$DataDir = ""
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if ([string]::IsNullOrEmpty($Exe)) {
    $srcExe = Join-Path $root "dist\WormHunter.exe"
    $stage = Join-Path $env:LOCALAPPDATA "WormHunterTest"
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    $Exe = Join-Path $stage "WormHunter.exe"
    Copy-Item -Force $srcExe $Exe
}
if ([string]::IsNullOrEmpty($DataDir)) { $DataDir = Join-Path $root ".testdata\data" }
$fixtures = Join-Path $root ".testdata\fixtures"
$reports = Join-Path $root ".testdata\reports"

function Assert-True($condition, $message) {
    if (-not $condition) { throw "ASSERT FAILED: $message" }
    Write-Host "[PASS] $message"
}

if (Test-Path $fixtures) { Remove-Item -Recurse -Force $fixtures }
if (Test-Path $reports) { Remove-Item -Recurse -Force $reports }
New-Item -ItemType Directory -Path $fixtures | Out-Null
New-Item -ItemType Directory -Path $reports | Out-Null

$quarantineDir = Join-Path $DataDir "quarantine"
if ($DataDir -like (Join-Path $root ".testdata*") -and (Test-Path $quarantineDir)) {
    Remove-Item -Recurse -Force $quarantineDir
}
$customFile = Join-Path $DataDir "db\custom-hashes.txt"
$customBackup = $null
if (Test-Path $customFile) {
    $kept = @(Get-Content $customFile | Where-Object { $_ -notmatch "SyntheticFixture" })
    $customBackup = ($kept -join "`r`n")
}

# --- 0) Signature database lookup (EICAR hashes are in the ClamAV index) ---
$lookup = & $Exe lookup 44d88612fea8a8f36de82e1278abb02f --data $DataDir 2>&1 | Out-String
Assert-True ($LASTEXITCODE -eq 0 -and $lookup -match "Found") "ClamAV MD5 index contains EICAR test hash"

# --- 1) Build harmless synthetic fixtures ---
$knownBad = Join-Path $fixtures "known_bad.com"
[IO.File]::WriteAllText($knownBad, "WORMHUNTER_SYNTHETIC_HASH_FIXTURE_v1 harmless", [Text.Encoding]::ASCII)
$knownMd5 = (Get-FileHash -Algorithm MD5 $knownBad).Hash.ToLowerInvariant()
if ($null -eq $customBackup) { $customBackup = "" }
[IO.File]::WriteAllText($customFile, $customBackup + "`r`n" + $knownMd5 + " SyntheticFixture`r`n", [Text.Encoding]::ASCII)

$fakeExe = "MZ" + [char]0 + "harmless synthetic fixture: autorun.inf CopyFileA GetDriveTypeA SetFileAttributesA"
$wormExe = Join-Path $fixtures "worm.exe"
[IO.File]::WriteAllText($wormExe, $fakeExe, [Text.Encoding]::ASCII)
[IO.File]::SetAttributes($wormExe, [IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System)

$autorun = Join-Path $fixtures "autorun.inf"
[IO.File]::WriteAllText($autorun, "[autorun]`r`nopen=worm.exe`r`naction=Open folder`r`n", [Text.Encoding]::ASCII)

$doubleExt = Join-Path $fixtures "invoice.pdf.exe"
[IO.File]::WriteAllText($doubleExt, "MZ harmless synthetic double extension fixture", [Text.Encoding]::ASCII)
[IO.File]::SetAttributes($doubleExt, [IO.FileAttributes]::Hidden)

$vbs = Join-Path $fixtures "worm.vbs"
$vbsContent = @'
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")
For Each d In fso.Drives
  If d.DriveType = 1 Or d.DriveType = 2 Then
    fso.CopyFile WScript.ScriptFullName, d.Path & "\worm.vbs", True
  End If
Next
sh.Run "powershell -enc SQBFAFgAUEsDBBQAAAAI", 0, False
'@
[IO.File]::WriteAllText($vbs, $vbsContent, [Text.Encoding]::ASCII)
[IO.File]::SetAttributes($vbs, [IO.FileAttributes]::Hidden)

Copy-Item (Join-Path $env:WINDIR "System32\notepad.exe") (Join-Path $fixtures "notepad_copy.exe")
Copy-Item $Exe (Join-Path $fixtures "another_copy.exe")
[IO.File]::WriteAllText((Join-Path $fixtures "readme.txt"), "benign text file", [Text.Encoding]::ASCII)

$originalHashes = @{}
foreach ($f in @("known_bad.com", "invoice.pdf.exe", "worm.exe", "worm.vbs", "autorun.inf")) {
    $originalHashes[$f] = (Get-FileHash -Algorithm SHA256 (Join-Path $fixtures $f)).Hash
}

# --- 2) Detection-only scan ---
$report1 = Join-Path $reports "scan.json"
& $Exe scan $fixtures --data $DataDir --no-persistence --json $report1 | Out-Host
$j1 = Get-Content -Raw -Encoding UTF8 $report1 | ConvertFrom-Json
Assert-True ($j1.detections.Count -ge 5) "scan finds at least 5 synthetic threats"
$rules1 = ($j1.detections | ForEach-Object { $_.rule }) -join " | "
Assert-True ($rules1 -match "Hash\.MD5|Hash\.SHA256") "hash signature database match works"
Assert-True ($rules1 -match "DoubleExtension") "double extension heuristic works"
Assert-True ($rules1 -match "WormPropagation\.FSO") "worm script propagation heuristic works"
Assert-True ($rules1 -match "Autorun\.Target") "autorun target heuristic works"
Assert-True ($rules1 -match "Autorun\.Inf") "autorun.inf heuristic works"
Assert-True (Test-Path $knownBad) "detection-only scan does not delete files"
Assert-True (-not ($rules1 -match "notepad_copy")) "signed system executable copy is not flagged"
Assert-True (-not ($rules1 -match "another_copy")) "a copied WormHunter binary is not self-flagged"

# --- 3) Clean and quarantine ---
& $Exe clean $fixtures --data $DataDir --no-persistence | Out-Host
foreach ($f in @("known_bad.com", "invoice.pdf.exe", "worm.exe", "worm.vbs", "autorun.inf")) {
    Assert-True (-not (Test-Path (Join-Path $fixtures $f))) "clean quarantines $f"
}
Assert-True (Test-Path (Join-Path $fixtures "notepad_copy.exe")) "clean keeps benign signed exe"
Assert-True (Test-Path (Join-Path $fixtures "readme.txt")) "clean keeps benign text file"

$manifest = Join-Path $DataDir "quarantine\manifest.tsv"
$entryCount = @(Get-Content $manifest | Where-Object { $_.Trim().Length -gt 0 }).Count
Assert-True ($entryCount -ge 5) "quarantine manifest lists entries"

# --- 4) Restore and verify bytes ---
& $Exe restore all --data $DataDir | Out-Host
foreach ($f in @("known_bad.com", "invoice.pdf.exe", "worm.exe", "worm.vbs", "autorun.inf")) {
    $p = Join-Path $fixtures $f
    Assert-True (Test-Path $p) "restore brings back $f"
    $h = (Get-FileHash -Algorithm SHA256 $p).Hash
    Assert-True ($h -eq $originalHashes[$f]) "restored file matches original SHA256: $f"
}
$entryCount2 = @(Get-Content $manifest -ErrorAction SilentlyContinue | Where-Object { $_.Trim().Length -gt 0 }).Count
Assert-True ($entryCount2 -eq 0) "quarantine manifest is empty after restore all"

# --- 5) Registry Run detection (scan only; test value removed in finally) ---
$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$testValueName = "WormHunterSelfTest"
try {
    New-ItemProperty -Path $runKey -Name $testValueName -Value 'powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgAUEsDBBQAAAAI C:\Users\pc\AppData\Local\Temp\worm.ps1' -PropertyType String -Force | Out-Null
    $report2 = Join-Path $reports "registry.json"
    & $Exe scan $fixtures --data $DataDir --no-heuristics --json $report2 | Out-Host
    $j2 = Get-Content -Raw -Encoding UTF8 $report2 | ConvertFrom-Json
    $regHit = $j2.detections | Where-Object { $_.category -eq "Registry" -and $_.target -like "*$testValueName*" } | Select-Object -First 1
    Assert-True ($null -ne $regHit) "registry Run value is detected"
    Assert-True ($regHit.score -ge 5) "encoded PowerShell Run value is high confidence"
    Assert-True ($regHit.action -eq "") "scan-only leaves registry untouched"
}
finally {
    Remove-ItemProperty -Path $runKey -Name $testValueName -ErrorAction SilentlyContinue
}

# --- 6) Auto-clean registry persistence using a scoped re-scan (only our test value exists) ---
try {
    New-ItemProperty -Path $runKey -Name $testValueName -Value 'powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgAUEsDBBQAAAAI C:\Users\pc\AppData\Local\Temp\worm.ps1' -PropertyType String -Force | Out-Null
    $before = (Get-ItemProperty -Path $runKey -Name $testValueName).$testValueName
    $r = & $Exe clean $fixtures --data $DataDir 2>&1 | Out-String
    $afterExists = $null -ne (Get-ItemProperty -Path $runKey -Name $testValueName -ErrorAction SilentlyContinue)
    Assert-True ($before -match "EncodedCommand") "test Run value was created"
    Assert-True (-not $afterExists) "clean removes malicious registry Run value"
}
finally {
    Remove-ItemProperty -Path $runKey -Name $testValueName -ErrorAction SilentlyContinue
}

# Restore custom hash file so test data stays clean.
if (Test-Path $fixtures) { Remove-Item -Recurse -Force $fixtures }
if ($null -eq $customBackup -or $customBackup.Trim().Length -eq 0) {
    Remove-Item -Force $customFile -ErrorAction SilentlyContinue
} else {
    [IO.File]::WriteAllText($customFile, $customBackup, [Text.Encoding]::ASCII)
}

Write-Host ""
Write-Host "ALL TESTS PASSED"
