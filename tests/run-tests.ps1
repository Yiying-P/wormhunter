param(
    [string]$Exe = "",
    [string]$DataDir = ""
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if ([string]::IsNullOrEmpty($Exe)) {
    $srcExe = Join-Path $root "dist\WormHunterCLI.exe"
    $stage = Join-Path $env:LOCALAPPDATA "WormHunterTest"
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    $Exe = Join-Path $stage "WormHunterCLI.exe"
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

# --- 0) Signature database sanity ---
$lookup = & $Exe lookup 44d88612fea8a8f36de82e1278abb02f --data $DataDir 2>&1 | Out-String
Assert-True ($LASTEXITCODE -eq 0 -and $lookup -match "Found") "ClamAV MD5 index contains EICAR test hash"

# --- 1) Harmless synthetic fixtures (including false-positive regressions) ---
$knownBad = Join-Path $fixtures "known_bad.com"
[IO.File]::WriteAllText($knownBad, "WORMHUNTER_SYNTHETIC_HASH_FIXTURE_v1 harmless", [Text.Encoding]::ASCII)
$knownMd5 = (Get-FileHash -Algorithm MD5 $knownBad).Hash.ToLowerInvariant()
if ($null -eq $customBackup) { $customBackup = "" }
[IO.File]::WriteAllText($customFile, $customBackup + "`r`n" + $knownMd5 + " SyntheticFixture`r`n", [Text.Encoding]::ASCII)

# Strong-context suspicious samples (should be Medium "review", never auto-quarantined)
$fakeExe = "MZ" + [char]0 + "harmless synthetic fixture: autorun.inf CopyFileA GetDriveTypeA SetFileAttributesA"
$wormExe = Join-Path $fixtures "worm.exe"
[IO.File]::WriteAllText($wormExe, $fakeExe, [Text.Encoding]::ASCII)
[IO.File]::SetAttributes($wormExe, [IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System)

$autorun = Join-Path $fixtures "autorun.inf"
[IO.File]::WriteAllText($autorun, "[autorun]`r`nopen=worm.exe`r`naction=Open folder`r`n", [Text.Encoding]::ASCII)
[IO.File]::SetAttributes($autorun, [IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System)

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

# False-positive regression files: strong-looking strings but benign context.
$cleanTool = Join-Path $fixtures "clean_tool.ps1"
$cleanToolContent = @'
# Documentation/helper text. This is NOT a self-replicating script.
Set fso = CreateObject("Scripting.FileSystemObject")
sh.Run "powershell -enc SQBFAFgAUEsDBBQAAAAI", 0, False
# CERTUTIL -urlcache http://example.invalid/a
# CreateRemoteThread WriteProcessMemory VirtualAllocEx
# autorun.inf CopyFileA GetDriveTypeA SetFileAttributesA
'@
[IO.File]::WriteAllText($cleanTool, $cleanToolContent, [Text.Encoding]::ASCII)

$normalDouble = Join-Path $fixtures "normal.pdf.exe"
[IO.File]::WriteAllText($normalDouble, "MZ harmless non-hidden file", [Text.Encoding]::ASCII)

$normalVbs = Join-Path $fixtures "normal_backup.vbs"
$normalVbsContent = @'
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")
For Each d In fso.Drives
  fso.CopyFile "C:\data\a.txt", d.Path & "\a.txt", True
Next
'@
[IO.File]::WriteAllText($normalVbs, $normalVbsContent, [Text.Encoding]::ASCII)

$normalMenu = Join-Path $fixtures "normal_menu"
New-Item -ItemType Directory -Path $normalMenu | Out-Null
[IO.File]::WriteAllText((Join-Path $normalMenu "autorun.inf"), "[autorun]`r`nopen=launcher.exe`r`n", [Text.Encoding]::ASCII)
[IO.File]::WriteAllText((Join-Path $normalMenu "launcher.exe"), "MZ harmless signed-like menu launcher", [Text.Encoding]::ASCII)

Copy-Item (Join-Path $env:WINDIR "System32\notepad.exe") (Join-Path $fixtures "notepad_copy.exe")
Copy-Item $Exe (Join-Path $fixtures "another_copy.exe")
[IO.File]::WriteAllText((Join-Path $fixtures "readme.txt"), "benign text file", [Text.Encoding]::ASCII)

$originalHashes = @{}
foreach ($f in @("known_bad.com", "invoice.pdf.exe", "worm.exe", "worm.vbs", "autorun.inf")) {
    $originalHashes[$f] = (Get-FileHash -Algorithm SHA256 (Join-Path $fixtures $f)).Hash
}

# --- 2) Default precision scan ---
$report1 = Join-Path $reports "scan.json"
& $Exe scan $fixtures --data $DataDir --no-persistence --json $report1 | Out-Host
$j1 = Get-Content -Raw -Encoding UTF8 $report1 | ConvertFrom-Json
$allTargets1 = ($j1.detections | ForEach-Object { $_.target }) -join " | "
$allRules1 = ($j1.detections | ForEach-Object { $_.rule }) -join " | "
Assert-True ($allRules1 -match "Hash\.MD5") "hash-confirmed fixture is detected"
Assert-True ($allRules1 -match "DoubleExtension\.Hidden") "hidden double-extension suspicious hint works"
Assert-True ($allRules1 -match "Autorun\.InfHiddenTarget") "hidden autorun.inf hint works"
Assert-True ($allRules1 -match "Autorun\.HiddenTarget") "hidden autorun target hint works"
Assert-True ($allRules1 -match "WormScript\.SelfReplicating") "self-replicating VBS hint works"

$hashHit = $j1.detections | Where-Object { $_.rule -match "Hash\." } | Select-Object -First 1
Assert-True ($hashHit.severity -eq "High") "hash hit is High (confirmed)"
$heuristicHits = @($j1.detections | Where-Object { $_.rule -notmatch "Hash\." })
Assert-True ($heuristicHits.Count -ge 4) "strong-context heuristics are reported for review"
Assert-True (@($heuristicHits | Where-Object { $_.severity -ne "Medium" }).Count -eq 0) "all precision heuristics are Medium (suspect only)"

# False-positive regressions
foreach ($benign in @("clean_tool.ps1", "normal.pdf.exe", "normal_backup.vbs", "normal_menu", "notepad_copy.exe", "another_copy.exe", "readme.txt")) {
    Assert-True (-not ($allTargets1 -match [Regex]::Escape($benign))) "no false positive on $benign"
}
Assert-True (Test-Path $knownBad) "detection-only scan does not delete files"

# --- 3) Hash-only mode ---
$reportHashOnly = Join-Path $reports "hashonly.json"
& $Exe scan $fixtures --data $DataDir --hash-only --json $reportHashOnly | Out-Host
$jHashOnly = Get-Content -Raw -Encoding UTF8 $reportHashOnly | ConvertFrom-Json
Assert-True ($jHashOnly.detections.Count -eq 1) "hash-only mode reports exactly one confirmed item"
Assert-True ($jHashOnly.detections[0].rule -match "Hash\.MD5") "hash-only hit is the known_bad fixture"

# --- 4) Clean only removes hash-confirmed items ---
& $Exe clean $fixtures --data $DataDir --no-persistence | Out-Host
Assert-True (-not (Test-Path $knownBad)) "clean quarantines hash-confirmed file"
foreach ($f in @("invoice.pdf.exe", "worm.exe", "worm.vbs", "autorun.inf", "clean_tool.ps1", "normal.pdf.exe", "normal_backup.vbs")) {
    Assert-True (Test-Path (Join-Path $fixtures $f)) "clean never auto-removes suspected heuristic item: $f"
}
Assert-True (Test-Path (Join-Path $fixtures "notepad_copy.exe")) "clean keeps benign signed exe"
Assert-True (Test-Path (Join-Path $fixtures "readme.txt")) "clean keeps benign text file"

$manifest = Join-Path $DataDir "quarantine\manifest.tsv"
$entryCount = @(Get-Content $manifest | Where-Object { $_.Trim().Length -gt 0 }).Count
Assert-True ($entryCount -eq 1) "quarantine contains exactly one confirmed item"

# --- 5) Restore and byte-compare ---
& $Exe restore all --data $DataDir | Out-Host
Assert-True (Test-Path $knownBad) "restore brings back hash-confirmed file"
$h = (Get-FileHash -Algorithm SHA256 $knownBad).Hash
Assert-True ($h -eq $originalHashes["known_bad.com"]) "restored file matches original SHA256"
$entryCount2 = @(Get-Content $manifest -ErrorAction SilentlyContinue | Where-Object { $_.Trim().Length -gt 0 }).Count
Assert-True ($entryCount2 -eq 0) "quarantine manifest is empty after restore all"

# --- 6) Persistence precision: hash-confirmed Run value cleaned, heuristic Run value preserved ---
$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$confirmedName = "WormHunterSelfTest"
$suspectName = "WormHunterSuspectTest"
try {
    New-ItemProperty -Path $runKey -Name $confirmedName -Value ('"' + $knownBad + '"') -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $runKey -Name $suspectName -Value 'powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgAUEsDBBQAAAAI C:\Users\pc\AppData\Local\Temp\worm.ps1' -PropertyType String -Force | Out-Null

    $report2 = Join-Path $reports "persistence.json"
    & $Exe scan $fixtures --data $DataDir --json $report2 | Out-Host
    $j2 = Get-Content -Raw -Encoding UTF8 $report2 | ConvertFrom-Json
    $confirmedHit = $j2.detections | Where-Object { $_.category -eq "Registry" -and $_.target -like "*$confirmedName*" } | Select-Object -First 1
    $suspectHit = $j2.detections | Where-Object { $_.category -eq "Registry" -and $_.target -like "*$suspectName*" } | Select-Object -First 1
    Assert-True ($null -ne $confirmedHit) "Run value pointing to hash-confirmed file is detected"
    Assert-True ($confirmedHit.severity -eq "High" -and $confirmedHit.score -ge 100) "hash-confirmed Run value is High"
    Assert-True ($null -ne $suspectHit) "encoded PowerShell Run value is shown as a review hint"
    Assert-True ($suspectHit.severity -eq "Medium" -and $suspectHit.score -lt 100) "encoded PowerShell Run value is Medium (not confirmed)"

    & $Exe clean $fixtures --data $DataDir | Out-Host
    $confirmedExists = $null -ne (Get-ItemProperty -Path $runKey -Name $confirmedName -ErrorAction SilentlyContinue)
    $suspectExists = $null -ne (Get-ItemProperty -Path $runKey -Name $suspectName -ErrorAction SilentlyContinue)
    Assert-True (-not $confirmedExists) "clean removes Run value pointing to hash-confirmed malware"
    Assert-True ($suspectExists) "clean preserves heuristic-only Run value (no false-positive deletion)"
    Assert-True (-not (Test-Path $knownBad)) "clean quarantines hash-confirmed file referenced by Run value"
    Assert-True (Test-Path (Join-Path $fixtures "invoice.pdf.exe")) "clean still preserves heuristic-only files"
}
finally {
    Remove-ItemProperty -Path $runKey -Name $confirmedName -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $runKey -Name $suspectName -ErrorAction SilentlyContinue
}

# Cleanup quarantine generated by the persistence test.
& $Exe restore all --data $DataDir | Out-Host
$entryCount3 = @(Get-Content $manifest -ErrorAction SilentlyContinue | Where-Object { $_.Trim().Length -gt 0 }).Count
Assert-True ($entryCount3 -eq 0) "quarantine manifest is empty after final restore"

# Restore custom hash file and remove fixtures.
if (Test-Path $fixtures) { Remove-Item -Recurse -Force $fixtures }
if ($null -eq $customBackup -or $customBackup.Trim().Length -eq 0) {
    Remove-Item -Force $customFile -ErrorAction SilentlyContinue
} else {
    [IO.File]::WriteAllText($customFile, $customBackup, [Text.Encoding]::ASCII)
}

Write-Host ""
Write-Host "ALL TESTS PASSED"
