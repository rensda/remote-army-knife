# Builds a release from a clean checkout into dist-release/<version>/:
#   RAK_<v>_x64_<lang>.msi (en-US, de-DE, fr-FR, es-ES, it-IT)
#   RAK_<v>_x64_portable.zip (RAK.exe + portable.flag + licences + README)
#   sbom-rust.cdx.json, sbom-npm.cdx.json (CycloneDX)
#   SHA256SUMS.txt (sha256sum format)
# Stops at the first error. Needs: cargo-audit, cargo-deny, cargo-cyclonedx, tauri-cli.
# Run: npm run release   (or: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release.ps1) [-AllowDirty]
param(
    [switch]$AllowDirty,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest
)
$ErrorActionPreference = "Stop"

# A test build (feature update-test: local http update server, test keys) must never become
# a release. Checked before anything else runs.
$why = @()
if ($env:RAK_UPDATE_TEST_URL) { $why += "RAK_UPDATE_TEST_URL is set" }
if ($env:CARGO_FEATURES -match "update-test") { $why += "CARGO_FEATURES mentions update-test" }
Get-ChildItem env: | Where-Object { $_.Name -like "TAURI_*" -and $_.Value -match "update-test" } |
    ForEach-Object { $why += "$($_.Name) mentions update-test" }
if (($Rest -join " ") -match "update-test") { $why += "an argument mentions update-test" }
if ($why) {
    [Console]::Error.WriteLine("refusing to build a release with update-test: $($why -join '; ')")
    exit 1
}
if ($Rest) { throw "unknown argument(s): $($Rest -join ' ')" }
$root = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $root

# Native tools print progress on stderr; only their exit code counts.
function Invoke-Step([string]$what, [scriptblock]$cmd) {
    Write-Host "==> $what"
    $ErrorActionPreference = "Continue"
    & $cmd 2>&1 | ForEach-Object { "$_" } | Out-Host
    $code = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($code -ne 0) { throw "$what failed (exit $code)" }
}

if (-not $AllowDirty) {
    $dirty = git status --porcelain
    if ($dirty) { throw "working tree not clean:`n$dirty" }
}
$conf = Get-Content -Raw "src-tauri\tauri.conf.json" | ConvertFrom-Json
$version = $conf.version
$out = Join-Path $root "dist-release\$version"
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory $out | Out-Null
Write-Host "RAK $version -> $out"

Invoke-Step "npm ci" { npm ci }
Invoke-Step "checks (tests, audits, licences, clippy)" { npm run check }
Invoke-Step "tauri build (MSI x5)" { cargo tauri build }

# --- MSI ---------------------------------------------------------------------
$msiDir = Join-Path $root "target\release\bundle\msi"
foreach ($lang in "en-US", "de-DE", "fr-FR", "es-ES", "it-IT") {
    $msi = Get-ChildItem $msiDir -Filter "*_${version}_x64_$lang.msi" | Select-Object -First 1
    if (-not $msi) { throw "MSI for $lang not built" }
    Copy-Item $msi.FullName (Join-Path $out "RAK_${version}_x64_$lang.msi")
}

# --- portable ZIP ------------------------------------------------------------
$exe = Join-Path $root "target\release\RAK.exe"
if (-not (Test-Path $exe)) { throw "target\release\RAK.exe not found" }
$stage = Join-Path ([IO.Path]::GetTempPath()) ("rak-portable-" + [guid]::NewGuid())
New-Item -ItemType Directory $stage | Out-Null
try {
    Copy-Item $exe $stage
    New-Item -ItemType File (Join-Path $stage "portable.flag") | Out-Null
    Copy-Item LICENSE-MIT, LICENSE-APACHE, README.md $stage
    Compress-Archive -Path (Join-Path $stage "*") -DestinationPath (Join-Path $out "RAK_${version}_x64_portable.zip")
} finally { Remove-Item -Recurse -Force $stage }

# --- SBOMs -------------------------------------------------------------------
Invoke-Step "Rust SBOM" {
    cargo cyclonedx --manifest-path src-tauri\Cargo.toml --format json --override-filename sbom-rust
}
Move-Item -Force "src-tauri\sbom-rust.json" (Join-Path $out "sbom-rust.cdx.json")
# cargo-cyclonedx also writes one per workspace member; the app's SBOM already lists them.
Get-ChildItem crates, tools -Recurse -Filter "sbom-rust.json" | Remove-Item
Invoke-Step "npm SBOM" {
    npx --yes @cyclonedx/cyclonedx-npm@7.0.1 --omit dev --output-format JSON --output-file (Join-Path $out "sbom-npm.cdx.json")
}

# --- checksums ---------------------------------------------------------------
$lines = Get-ChildItem $out -File | Sort-Object Name | ForEach-Object {
    "$((Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower())  $($_.Name)"
}
[IO.File]::WriteAllText((Join-Path $out "SHA256SUMS.txt"), (($lines -join "`n") + "`n"))

Write-Host "done:"
Get-ChildItem $out | Format-Table Name, Length -AutoSize | Out-Host
