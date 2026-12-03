# Tests for verify-release.ps1 on a fake release folder (no build needed).
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/test-verify-release.ps1
$ErrorActionPreference = "Stop"
$verify = Join-Path $PSScriptRoot "verify-release.ps1"
$failures = 0

# Minimal PE: MZ, e_lfanew=0x40 at 0x3C, "PE" at 0x40, machine (u16 LE) at 0x44.
function New-FakeExe([int]$machine) {
    $b = New-Object byte[] 0x60
    $b[0] = 0x4D; $b[1] = 0x5A
    $b[0x3C] = 0x40
    $b[0x40] = 0x50; $b[0x41] = 0x45
    $b[0x44] = $machine -band 0xFF; $b[0x45] = ($machine -shr 8) -band 0xFF
    return ,$b
}

function Write-Sums([string]$dir, [string]$sumsName = "SHA256SUMS.txt") {
    $lines = Get-ChildItem $dir -File | Where-Object Name -ne $sumsName | Sort-Object Name | ForEach-Object {
        "$((Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower())  $($_.Name)"
    }
    [IO.File]::WriteAllText((Join-Path $dir $sumsName), (($lines -join "`n") + "`n"))
}

function New-FakeRelease([string]$arch = "x64", [int]$machine = -1, [byte[]]$exeBytes = $null) {
    if ($machine -lt 0) { $machine = if ($arch -eq "arm64") { 0xAA64 } else { 0x8664 } }
    $suffix = if ($arch -eq "arm64") { "-arm64" } else { "" }
    $dir = Join-Path ([IO.Path]::GetTempPath()) ("rak-verify-" + [guid]::NewGuid())
    New-Item -ItemType Directory $dir | Out-Null
    foreach ($l in "en-US", "de-DE", "fr-FR", "es-ES", "it-IT") {
        Set-Content -Path (Join-Path $dir "RAK_1.0.0_${arch}_$l.msi") -Value "msi $l"
    }
    $stage = Join-Path $dir "stage"
    New-Item -ItemType Directory $stage | Out-Null
    if (-not $exeBytes) { $exeBytes = New-FakeExe $machine }
    [IO.File]::WriteAllBytes((Join-Path $stage "RAK.exe"), $exeBytes)
    Set-Content (Join-Path $stage "portable.flag") ""
    Compress-Archive -Path (Join-Path $stage "*") -DestinationPath (Join-Path $dir "RAK_1.0.0_${arch}_portable.zip")
    Remove-Item -Recurse $stage
    $sbom = '{"bomFormat":"CycloneDX","components":[{"name":"a","licenses":[{"expression":"MIT OR Apache-2.0"}]},{"name":"b","licenses":[{"license":{"id":"BSD-3-Clause"}}]}]}'
    Set-Content (Join-Path $dir "sbom-rust$suffix.cdx.json") $sbom
    if ($arch -eq "x64") { Set-Content (Join-Path $dir "sbom-npm.cdx.json") $sbom }
    Write-Sums $dir "SHA256SUMS$suffix.txt"
    return $dir
}

function Test-Case([string]$name, [scriptblock]$prepare, [bool]$shouldPass, [string]$arch = "x64", [int]$machine = -1, [byte[]]$exeBytes = $null) {
    $dir = New-FakeRelease $arch $machine $exeBytes
    try {
        & $prepare $dir
        $ErrorActionPreference = "Continue"
        & powershell -NoProfile -ExecutionPolicy Bypass -File $verify -Dir $dir -Arch $arch *> $null
        $ErrorActionPreference = "Stop"
        $passed = ($LASTEXITCODE -eq 0)
        if ($passed -ne $shouldPass) {
            Write-Host "FAIL $name (exit $LASTEXITCODE)"; $script:failures++
        } else { Write-Host "ok   $name" }
    } finally { Remove-Item -Recurse -Force $dir }
}

Test-Case "valid_release_passes" { param($d) } $true
Test-Case "tampered_file_fails" { param($d) Add-Content (Join-Path $d "RAK_1.0.0_x64_de-DE.msi") "x" } $false
Test-Case "unlisted_file_fails" { param($d) Set-Content (Join-Path $d "extra.txt") "x" } $false
Test-Case "missing_language_fails" { param($d) Remove-Item (Join-Path $d "RAK_1.0.0_x64_it-IT.msi") } $false
Test-Case "zip_without_portable_flag_fails" { param($d)
    $zip = Join-Path $d "RAK_1.0.0_x64_portable.zip"
    $stage = Join-Path $d "s"; New-Item -ItemType Directory $stage | Out-Null
    Set-Content (Join-Path $stage "RAK.exe") "exe"
    Remove-Item $zip; Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip; Remove-Item -Recurse $stage
    $lines = Get-ChildItem $d -File | Where-Object Name -ne "SHA256SUMS.txt" | Sort-Object Name | ForEach-Object {
        "$((Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower())  $($_.Name)" }
    [IO.File]::WriteAllText((Join-Path $d "SHA256SUMS.txt"), (($lines -join "`n") + "`n"))
} $false
Test-Case "forbidden_license_fails" { param($d)
    Set-Content (Join-Path $d "sbom-npm.cdx.json") '{"components":[{"name":"x","licenses":[{"license":{"id":"GPL-3.0-only"}}]}]}'
    $lines = Get-ChildItem $d -File | Where-Object Name -ne "SHA256SUMS.txt" | Sort-Object Name | ForEach-Object {
        "$((Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower())  $($_.Name)" }
    [IO.File]::WriteAllText((Join-Path $d "SHA256SUMS.txt"), (($lines -join "`n") + "`n"))
} $false
Test-Case "dual_license_with_one_allowed_passes" { param($d)
    Set-Content (Join-Path $d "sbom-npm.cdx.json") '{"components":[{"name":"x","licenses":[{"expression":"(GPL-2.0-only OR MIT)"}]}]}'
    $lines = Get-ChildItem $d -File | Where-Object Name -ne "SHA256SUMS.txt" | Sort-Object Name | ForEach-Object {
        "$((Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower())  $($_.Name)" }
    [IO.File]::WriteAllText((Join-Path $d "SHA256SUMS.txt"), (($lines -join "`n") + "`n"))
} $true

Test-Case "forbidden_and_with_allowed_choice_fails" { param($d)
    Set-Content (Join-Path $d "sbom-npm.cdx.json") '{"components":[{"name":"x","licenses":[{"expression":"GPL-3.0-only AND (MIT OR Apache-2.0)"}]}]}'
    $lines = Get-ChildItem $d -File | Where-Object Name -ne "SHA256SUMS.txt" | Sort-Object Name | ForEach-Object {
        "$((Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower())  $($_.Name)" }
    [IO.File]::WriteAllText((Join-Path $d "SHA256SUMS.txt"), (($lines -join "`n") + "`n"))
} $false
Test-Case "nested_expression_with_allowed_path_passes" { param($d)
    Set-Content (Join-Path $d "sbom-npm.cdx.json") '{"components":[{"name":"x","licenses":[{"expression":"(MIT OR Apache-2.0) AND Unicode-3.0"}]},{"name":"y","licenses":[{"expression":"Apache-2.0 WITH LLVM-exception OR GPL-2.0-only"}]}]}'
    $lines = Get-ChildItem $d -File | Where-Object Name -ne "SHA256SUMS.txt" | Sort-Object Name | ForEach-Object {
        "$((Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower())  $($_.Name)" }
    [IO.File]::WriteAllText((Join-Path $d "SHA256SUMS.txt"), (($lines -join "`n") + "`n"))
} $true

# --- ARM64 -------------------------------------------------------------------
Test-Case "arm64_release_passes" { param($d) } $true "arm64"
Test-Case "x64_exe_in_arm64_zip_fails" { param($d) } $false "arm64" 0x8664
Test-Case "arm64_exe_in_x64_zip_fails" { param($d) } $false "x64" 0xAA64
Test-Case "arm64_release_without_its_sbom_fails" { param($d)
    Remove-Item (Join-Path $d "sbom-rust-arm64.cdx.json")
    Write-Sums $d "SHA256SUMS-arm64.txt"
} $false "arm64"
Test-Case "non_pe_exe_fails" { param($d) } $false "x64" -1 ([Text.Encoding]::ASCII.GetBytes("exe"))

if ($failures -gt 0) { Write-Host "$failures failed"; exit 1 }
Write-Host "all passed"
