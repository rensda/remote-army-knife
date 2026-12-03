# Install acceptance for the Windows MSIs (plan 17, spec section 9). Runs on a CI runner,
# NOT on a developer PC: it installs and uninstalls RAK system-wide.
#
#   accept-windows-msi.ps1 -OldMsi <p> -OldSha256 <hex> -NewArm64Msi <p> [-NewX64Msi <p>] -ExpectVersion <x.y.z>
#
# Steps: 1 install the old x64 MSI, 2 install the new ARM64 MSI over it, 3 exactly one product
# with the new version and an ARM64 RAK.exe, 4 (only with -NewX64Msi) same-version switch
# x64 then ARM64, 5 start test (RAK.exe still running after 20 s), 6 uninstall.
# Every failure prints one line "ACCEPT FAIL: <step>: <detail>" and exits 1; success prints
# "ACCEPT OK". Logs go to $env:RUNNER_TEMP\accept-logs (temp folder if RUNNER_TEMP is unset).
param(
    [Parameter(Mandatory = $true)][string]$OldMsi,
    [Parameter(Mandatory = $true)][string]$OldSha256,
    [Parameter(Mandatory = $true)][string]$NewArm64Msi,
    [string]$NewX64Msi = "",
    [Parameter(Mandatory = $true)][string]$ExpectVersion
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot "pe-machine.ps1")

function Fail([string]$step, [string]$detail) {
    Write-Host "ACCEPT FAIL: ${step}: $detail"
    exit 1
}

$conf = Get-Content -Raw -Encoding UTF8 (Join-Path $repoRoot "src-tauri\tauri.conf.json") | ConvertFrom-Json
$upgradeCode = ("{" + $conf.bundle.windows.wix.upgradeCode + "}").ToUpperInvariant()
$exe = Join-Path $env:ProgramFiles "Remote Army Knife\RAK.exe"

$logRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$logDir = Join-Path $logRoot "accept-logs"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null

# Runs msiexec; returns nothing. Exit code 0 and 3010 are success (3010 only gets a note),
# any other exit code calls Fail, which exits the script.
function Invoke-Msi([string]$step, [string[]]$msiArgs, [string]$logName) {
    $log = Join-Path $logDir $logName
    $argList = @($msiArgs) + @("/qn", "/l*v", ('"' + $log + '"'))
    $p = Start-Process -FilePath "msiexec.exe" -ArgumentList $argList -Wait -PassThru
    if ($p.ExitCode -eq 3010) {
        Write-Host "note: ${step}: msiexec returned 3010 (restart required), treated as success"
    } elseif ($p.ExitCode -ne 0) {
        Fail $step "msiexec exit code $($p.ExitCode), log $log"
    }
}

function Install-Msi([string]$step, [string]$path, [string]$logName) {
    if (-not (Test-Path -LiteralPath $path)) { Fail $step "file not found: $path" }
    Invoke-Msi $step @("/i", ('"' + (Resolve-Path -LiteralPath $path).Path + '"')) $logName
}

# Product codes registered for the upgrade code, with their versions.
function Get-Products {
    $inst = New-Object -ComObject WindowsInstaller.Installer
    $found = @()
    foreach ($code in $inst.RelatedProducts($upgradeCode)) {
        $found += [pscustomobject]@{ Code = $code; Version = $inst.ProductInfo($code, "VersionString") }
    }
    return , $found
}

function Assert-OneProduct([string]$step) {
    $products = Get-Products
    if ($products.Count -ne 1) {
        Fail $step "expected exactly 1 product for upgrade code $upgradeCode, found $($products.Count)"
    }
    if ($products[0].Version -ne $ExpectVersion) {
        Fail $step "product version is $($products[0].Version), expected $ExpectVersion"
    }
    return $products[0]
}

function Assert-Arm64Exe([string]$step) {
    if (-not (Test-Path -LiteralPath $exe)) { Fail $step "installed file not found: $exe" }
    $machine = Get-PeMachine ([IO.File]::ReadAllBytes($exe))
    if ($machine -ne 0xAA64) { Fail $step ("RAK.exe machine is 0x{0:X4}, expected 0xAA64" -f $machine) }
}

# Step 1: hash-check and install the old version.
if (-not (Test-Path -LiteralPath $OldMsi)) { Fail "1 install old" "file not found: $OldMsi" }
$oldHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $OldMsi).Hash
if ($oldHash.ToLowerInvariant() -ne $OldSha256.Trim().ToLowerInvariant()) {
    Fail "1 install old" "SHA-256 of the old MSI is $oldHash, expected $OldSha256"
}
Install-Msi "1 install old" $OldMsi "1-install-old.log"
# The old product must be registered under the upgrade code from tauri.conf.json, or the
# later "one product" checks would prove nothing (a second product could sit beside it).
$old = Get-Products
if ($old.Count -ne 1) {
    Fail "1 install old" "expected exactly 1 product for upgrade code $upgradeCode after installing the old MSI, found $($old.Count)"
}
if ($old[0].Version -ne "1.6.1") {
    Fail "1 install old" "old product version is $($old[0].Version), expected 1.6.1"
}
$oldCode = $old[0].Code
Write-Host "step 1 ok: old MSI installed"

# Step 2: ARM64 MSI over it.
Install-Msi "2 upgrade to arm64" $NewArm64Msi "2-install-arm64.log"
Write-Host "step 2 ok: ARM64 MSI installed over the old version"

# Step 3: one product, new version, ARM64 binary.
$product = Assert-OneProduct "3 check result"
$state = (New-Object -ComObject WindowsInstaller.Installer).ProductState($oldCode)
if ($state -eq 5) { Fail "3 old product removed" "old product $oldCode is still installed" }
Assert-Arm64Exe "3 check result"
Write-Host "step 3 ok: one product $($product.Code) version $($product.Version), RAK.exe is ARM64"

# Step 4: manual switch at the same version, only when the x64 MSI is given.
if ($NewX64Msi) {
    Install-Msi "4 same version" $NewX64Msi "4-install-x64.log"
    Install-Msi "4 same version" $NewArm64Msi "4-install-arm64-again.log"
    $product = Assert-OneProduct "4 same version"
    Assert-Arm64Exe "4 same version"
    Write-Host "step 4 ok: x64 then ARM64 of the same version, still one product"
} else {
    Write-Host "step 4 skipped: no -NewX64Msi"
}

# Step 5: start test.
if (-not (Test-Path -LiteralPath $exe)) { Fail "5 start test" "installed file not found: $exe" }
$proc = Start-Process -FilePath $exe -PassThru
Start-Sleep -Seconds 20
$proc.Refresh()
if ($proc.HasExited) { Fail "5 start test" "RAK.exe exited within 20 s with code $($proc.ExitCode)" }
Stop-Process -Id $proc.Id -Force
$proc.WaitForExit(10000) | Out-Null
Write-Host "step 5 ok: RAK.exe was still running after 20 s"

# Step 6: uninstall.
Invoke-Msi "6 uninstall" @("/x", $product.Code) "6-uninstall.log"
$left = Get-Products
if ($left.Count -ne 0) { Fail "6 uninstall" "$($left.Count) product(s) still registered" }
Write-Host "step 6 ok: no product registered"

Write-Host "ACCEPT OK"
exit 0
