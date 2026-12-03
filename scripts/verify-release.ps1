# Checks a release folder made by release.ps1:
#  - SHA256SUMS.txt (SHA256SUMS-arm64.txt for -Arch arm64) lists every other file, and every hash matches;
#  - one MSI per language (en-US, de-DE, fr-FR, es-ES, it-IT);
#  - the portable ZIP contains RAK.exe (PE machine 0x8664 for x64, 0xAA64 for arm64) and portable.flag;
#  - every component in the SBOMs (x64: sbom-rust + sbom-npm; arm64: sbom-rust-arm64) has a licence from deny.toml's allow list.
# Exit code 0 = all good, 1 = at least one problem (each one is printed).
param(
    [string]$Dir,
    [ValidateSet("x64", "arm64")][string]$Arch = "x64",
    [string]$DenyToml = (Join-Path $PSScriptRoot "..\deny.toml")
)
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "pe-machine.ps1")
$suffix = if ($Arch -eq "arm64") { "-arm64" } else { "" }
if (-not $Dir) {
    $conf = Get-Content -Raw (Join-Path $PSScriptRoot "..\src-tauri\tauri.conf.json") | ConvertFrom-Json
    $Dir = Join-Path $PSScriptRoot "..\dist-release\$($conf.version)$suffix"
}
$problems = New-Object System.Collections.Generic.List[string]

# --- checksums -------------------------------------------------------------
$sumsName = "SHA256SUMS$suffix.txt"
$sums = Join-Path $Dir $sumsName
if (-not (Test-Path $sums)) { $problems.Add("$sumsName missing") } else {
    $listed = @{}
    foreach ($line in (Get-Content $sums | Where-Object { $_.Trim() })) {
        if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { $problems.Add("bad line in ${sumsName}: $line"); continue }
        $listed[$Matches[2]] = $Matches[1]
    }
    foreach ($f in Get-ChildItem $Dir -File | Where-Object Name -ne $sumsName) {
        if (-not $listed.ContainsKey($f.Name)) { $problems.Add("not in ${sumsName}: $($f.Name)"); continue }
        $actual = (Get-FileHash -Algorithm SHA256 $f.FullName).Hash.ToLower()
        if ($actual -ne $listed[$f.Name]) { $problems.Add("checksum mismatch: $($f.Name)") }
        $listed.Remove($f.Name)
    }
    foreach ($name in $listed.Keys) { $problems.Add("listed but missing: $name") }
}

# --- MSI per language --------------------------------------------------------
foreach ($lang in "en-US", "de-DE", "fr-FR", "es-ES", "it-IT") {
    if (-not (Get-ChildItem $Dir -Filter "RAK_*_${Arch}_$lang.msi" -File)) { $problems.Add("MSI missing: $lang") }
}

# --- portable ZIP ------------------------------------------------------------
$zip = Get-ChildItem $Dir -Filter "RAK_*_${Arch}_portable.zip" -File | Select-Object -First 1
if (-not $zip) { $problems.Add("portable ZIP missing") } else {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($zip.FullName)
    try {
        $names = $archive.Entries | ForEach-Object { $_.FullName }
        foreach ($need in "RAK.exe", "portable.flag") {
            if ($names -notcontains $need) { $problems.Add("ZIP lacks $need") }
        }
        $entry = $archive.Entries | Where-Object { $_.FullName -eq "RAK.exe" } | Select-Object -First 1
        if ($entry) {
            $ms = New-Object IO.MemoryStream
            $st = $entry.Open()
            try { $st.CopyTo($ms) } finally { $st.Dispose() }
            $want = if ($Arch -eq "arm64") { 0xAA64 } else { 0x8664 }
            try {
                $got = Get-PeMachine $ms.ToArray()
                if ($got -ne $want) { $problems.Add(("RAK.exe in ZIP has machine 0x{0:X4}, expected 0x{1:X4} ({2})" -f $got, $want, $Arch)) }
            } catch { $problems.Add("RAK.exe in ZIP: $($_.Exception.Message)") }
        }
    } finally { $archive.Dispose() }
}

# --- SBOM licences -----------------------------------------------------------
$deny = Get-Content -Raw $DenyToml
$allowBlock = [regex]::Match($deny, '(?s)\[licenses\].*?allow\s*=\s*\[(.*?)\]').Groups[1].Value
$allowed = [regex]::Matches(($allowBlock -replace '#[^\r\n]*', ''), '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value }

# SPDX expression: can the product use it with allowed licences only? Grammar:
#   or := and ("OR" and)* ; and := atom ("AND" atom)* ; atom := "(" or ")" | id ["WITH" id]
# OR needs one allowed side, AND needs both. Old-style "A/B" counts as "A OR B".
function Test-LicenseExpression([string]$expr) {
    $spaced = $expr -replace '\(', ' ( ' -replace '\)', ' ) ' -replace '/', ' OR '
    $script:tok = @($spaced -split '\s+' | Where-Object { $_ })
    $script:pos = 0
    try {
        $ok = Read-Or
        if ($script:pos -ne $script:tok.Count) { return $false }
        return $ok
    } catch { return $false }
}
function Read-Or {
    $ok = Read-And
    while ($script:pos -lt $script:tok.Count -and $script:tok[$script:pos] -eq "OR") {
        $script:pos++; $right = Read-And; $ok = $ok -or $right
    }
    return $ok
}
function Read-And {
    $ok = Read-Atom
    while ($script:pos -lt $script:tok.Count -and $script:tok[$script:pos] -eq "AND") {
        $script:pos++; $right = Read-Atom; $ok = $ok -and $right
    }
    return $ok
}
function Read-Atom {
    if ($script:pos -ge $script:tok.Count) { throw "unexpected end" }
    $t = $script:tok[$script:pos]; $script:pos++
    if ($t -eq "(") {
        $ok = Read-Or
        if ($script:tok[$script:pos] -ne ")") { throw "missing )" }
        $script:pos++
        return $ok
    }
    if ($t -in "OR", "AND", ")", "WITH") { throw "unexpected $t" }
    if ($script:pos -lt $script:tok.Count -and $script:tok[$script:pos] -eq "WITH") {
        $t = "$t WITH $($script:tok[$script:pos + 1])"; $script:pos += 2
    }
    return ($allowed -contains $t)
}

$sboms = if ($Arch -eq "arm64") { @("sbom-rust-arm64.cdx.json") } else { @("sbom-rust.cdx.json", "sbom-npm.cdx.json") }
foreach ($sbomName in $sboms) {
    $path = Join-Path $Dir $sbomName
    if (-not (Test-Path $path)) { $problems.Add("$sbomName missing"); continue }
    $bom = Get-Content -Raw $path | ConvertFrom-Json
    foreach ($c in @($bom.components)) {
        if (-not $c) { continue }
        $exprs = @($c.licenses | ForEach-Object {
            if ($_.expression) { $_.expression }
            elseif ($_.license.id) { $_.license.id }
            elseif ($_.license.name) { $_.license.name }
        })
        if ($exprs.Count -eq 0) { $problems.Add("${sbomName}: $($c.name) $($c.version) has no licence"); continue }
        # several entries in one component mean all of them apply
        foreach ($e in $exprs) {
            if (-not (Test-LicenseExpression $e)) { $problems.Add("${sbomName}: $($c.name) $($c.version) licence not allowed: $e") }
        }
    }
}

if ($problems.Count -gt 0) {
    $problems | ForEach-Object { Write-Host "PROBLEM: $_" }
    exit 1
}
Write-Host "release $Dir verified"
exit 0
