# Builds a release from a clean checkout into dist-release/<version>/:
#   RAK_<v>_x64_<lang>.msi (en-US, de-DE, fr-FR, es-ES, it-IT)
#   RAK_<v>_x64_portable.zip (RAK.exe + portable.flag + licences + README)
#   sbom-rust.cdx.json, sbom-npm.cdx.json (CycloneDX)
#   SHA256SUMS.txt (sha256sum format)
# With -Arch arm64 (native Windows ARM64 build) the folder is dist-release/<version>-arm64/:
#   RAK_<v>_arm64_<lang>.msi, RAK_<v>_arm64_portable.zip, sbom-rust-arm64.cdx.json (no npm SBOM),
#   SHA256SUMS-arm64.txt. Needs clang (VS component "C++ Clang Compiler for Windows").
# Stops at the first error. Needs: cargo-audit, cargo-deny, cargo-cyclonedx, tauri-cli.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release.ps1 [-Arch x64|arm64] [-AllowDirty]
#      not with `npm run`: that looks in node_modules/.bin first, also for the `node` of the check below
param(
    [ValidateSet("x64", "arm64")][string]$Arch = "x64",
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
$triple = if ($Arch -eq "arm64") { "aarch64-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" }
$suffix = if ($Arch -eq "arm64") { "-arm64" } else { "" }
$root = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $root
. (Join-Path $PSScriptRoot "pe-machine.ps1")
. (Join-Path $PSScriptRoot "use-clang.ps1")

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
$out = Join-Path $root "dist-release\$version$suffix"
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory $out | Out-Null
Write-Host "RAK $version ($Arch) -> $out"

# Before npm ci and with node itself: `npm run` would take a `node` that a package installed.
Invoke-Step "npm lock files" { node scripts/check-lockfiles.mjs package-lock.json e2e/package-lock.json }
Invoke-Step "npm ci" { npm ci --ignore-scripts }
# Right after npm ci: nothing of a package may run before this, so no `npm run` and no `npx`.
Invoke-Step "installed npm packages against the lock file" { node scripts/check-lockfiles.mjs --installed package-lock.json }
Invoke-Step "checks (tests, audits, licences, clippy)" { npm run check }
if ($Arch -eq "arm64") { Use-Clang }
Invoke-Step "tauri build $triple (MSI x5)" { cargo tauri build --target $triple }

# --- MSI ---------------------------------------------------------------------
$releaseDir = Join-Path $root "target\$triple\release"
$msiDir = Join-Path $releaseDir "bundle\msi"
foreach ($lang in "en-US", "de-DE", "fr-FR", "es-ES", "it-IT") {
    $msi = Get-ChildItem $msiDir -Filter "*_${version}_${Arch}_$lang.msi" | Select-Object -First 1
    if (-not $msi) { throw "MSI for $lang not built" }
    Copy-Item $msi.FullName (Join-Path $out "RAK_${version}_${Arch}_$lang.msi")
}

# --- portable ZIP ------------------------------------------------------------
$exe = Join-Path $releaseDir "RAK.exe"
if (-not (Test-Path $exe)) { throw "$exe not found" }
$want = if ($Arch -eq "arm64") { 0xAA64 } else { 0x8664 }
$got = Get-PeMachine ([IO.File]::ReadAllBytes($exe))
if ($got -ne $want) { throw ("RAK.exe has PE machine 0x{0:X4}, expected 0x{1:X4} for {2}" -f $got, $want, $Arch) }
$stage = Join-Path ([IO.Path]::GetTempPath()) ("rak-portable-" + [guid]::NewGuid())
New-Item -ItemType Directory $stage | Out-Null
try {
    Copy-Item $exe $stage
    New-Item -ItemType File (Join-Path $stage "portable.flag") | Out-Null
    Copy-Item LICENSE-MIT, LICENSE-APACHE, README.md $stage
    Compress-Archive -Path (Join-Path $stage "*") -DestinationPath (Join-Path $out "RAK_${version}_${Arch}_portable.zip")
} finally { Remove-Item -Recurse -Force $stage }

# --- SBOMs -------------------------------------------------------------------
Invoke-Step "Rust SBOM" {
    cargo cyclonedx --manifest-path src-tauri\Cargo.toml --target $triple --format json --override-filename sbom-rust
}
Move-Item -Force "src-tauri\sbom-rust.json" (Join-Path $out "sbom-rust$suffix.cdx.json")
# cargo-cyclonedx also writes one per workspace member; the app's SBOM already lists them.
Get-ChildItem crates, tools -Recurse -Filter "sbom-rust.json" | Remove-Item
if ($Arch -eq "x64") {
    # The npm dependencies are the same for every arch: only the x64 release carries the SBOM.
    # cyclonedx-npm is an exact devDependency, so npm ci above installed it and all of its own
    # dependencies from package-lock.json (integrity-checked); --no-install never fetches a
    # version from the registry at release time.
    Invoke-Step "npm SBOM" {
        npx --no-install cyclonedx-npm --omit dev --output-format JSON --output-file (Join-Path $out "sbom-npm.cdx.json")
    }
}

# --- checksums ---------------------------------------------------------------
$lines = Get-ChildItem $out -File | Sort-Object Name | ForEach-Object {
    "$((Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower())  $($_.Name)"
}
[IO.File]::WriteAllText((Join-Path $out "SHA256SUMS$suffix.txt"), (($lines -join "`n") + "`n"))

Write-Host "done:"
Get-ChildItem $out | Format-Table Name, Length -AutoSize | Out-Host

Invoke-Step "verify release" {
    powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "verify-release.ps1") -Dir $out -Arch $Arch
}
