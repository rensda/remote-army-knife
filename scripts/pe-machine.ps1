# Dot-source: . scripts/pe-machine.ps1
# Get-PeMachine: returns the COFF machine field of a PE image (0x8664 = x64, 0xAA64 = ARM64).
# Throws if the bytes are not a PE image.
function Get-PeMachine([byte[]]$bytes) {
    if (-not $bytes -or $bytes.Length -lt 0x40) { throw "not a PE file: too short" }
    $lfanew = [BitConverter]::ToUInt32($bytes, 0x3C)
    if ($lfanew -gt ($bytes.Length - 6)) { throw "not a PE file: bad e_lfanew" }
    $o = [int]$lfanew
    if ($bytes[$o] -ne 0x50 -or $bytes[$o + 1] -ne 0x45 -or $bytes[$o + 2] -ne 0 -or $bytes[$o + 3] -ne 0) {
        throw "not a PE file: missing PE signature"
    }
    return [int][BitConverter]::ToUInt16($bytes, $o + 4)
}
