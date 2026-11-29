# Renders design/icon/rak.svg to a transparent 1024x1024 PNG with Edge headless,
# then lets the Tauri CLI produce every icon size (src-tauri/icons).
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Resolve-Path (Join-Path $here "..\..")
$edge = @(
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $edge) { throw "Microsoft Edge not found" }

$svg = Get-Content -Raw (Join-Path $here "rak.svg")
$html = Join-Path $env:TEMP "rak-icon-render.html"
$png = Join-Path $here "rak-1024.png"
"<!doctype html><html><body style='margin:0;background:transparent'>$($svg -replace '<svg ', '<svg width=""1024"" height=""1024"" ')</body></html>" |
    Set-Content -Encoding utf8 $html
if (Test-Path $png) { Remove-Item $png }
$profileDir = Join-Path $env:TEMP "rak-icon-edge"
# Edge and cargo report progress on stderr; Windows PowerShell would treat that as an error.
$ErrorActionPreference = "Continue"
& $edge --headless=new --disable-gpu --hide-scrollbars --user-data-dir="$profileDir" `
    --default-background-color=00000000 --window-size=1024,1024 `
    --screenshot="$png" "file:///$($html -replace '\\','/')" | Out-Null
for ($i = 0; $i -lt 50 -and -not (Test-Path $png); $i++) { Start-Sleep -Milliseconds 200 }
if (-not (Test-Path $png)) { throw "Edge did not write $png" }
Remove-Item $html

Push-Location (Join-Path $root "src-tauri")
try {
    cargo tauri icon $png 2>&1 | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "cargo tauri icon failed" }
    # tauri-build does not watch the icon files: make the next build re-embed icon.ico.
    (Get-Item build.rs).LastWriteTime = Get-Date
    Remove-Item -Recurse -Force icons\android, icons\ios -ErrorAction SilentlyContinue
} finally { Pop-Location }
