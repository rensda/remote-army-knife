# Finishes a release that GitHub Actions (release.yml) built, attested and left as a DRAFT.
# Runs on the maintainer's Windows PC; the signing key never leaves it.
#   1. clean tree, HEAD at tag v<v>, tag on origin the same, tag commit on origin/main
#   2. the draft holds exactly the 12 expected files (no manifest yet)
#   3. download to dist-release/<v>/ (Windows) and dist-release/<v>-macos/ (macOS)
#   4. gh attestation verify for every file: repo, release.yml, refs/tags/v<v>, tag commit
#   5. re-hash every file against SHA256SUMS.txt / SHA256SUMS-macos.txt
#   6. show the release run and the DMG SHA-256, then run rak-sign (password typed here)
#   7. upload update-manifest.json(.sig) to the draft, publish only after "ja"
# Stops at the first problem.
# Run: npm.cmd run release:finish -- <v>
#   (or: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release-finish.ps1 <v>)
# Tests inject -SignCommand and -ReadAnswer (scripts/test-release-finish.ps1).
param(
    [Parameter(Mandatory = $true, Position = 0)][string]$Version,
    [scriptblock]$SignCommand = { param($v) & npm.cmd run release:sign -- $v },
    [scriptblock]$ReadAnswer = { Read-Host "Veröffentlichen? (ja/nein)" }
)
$ErrorActionPreference = "Stop"

$Repo = "rensda/remote-army-knife"
$SignerWorkflow = "$Repo/.github/workflows/release.yml"

function Stop-Finish([string]$msg) {
    [Console]::Error.WriteLine("FEHLER: $msg")
    exit 1
}

# Runs a native tool; returns its exit code, stdout lines and stderr text. Never throws.
function Invoke-Tool([string]$exe, [string[]]$toolArgs) {
    $ErrorActionPreference = "Continue"
    $all = & $exe @toolArgs 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    $out = @($all | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] } | ForEach-Object { "$_" })
    $err = (@($all | Where-Object { $_ -is [Management.Automation.ErrorRecord] } | ForEach-Object { "$_" }) -join "`n")
    [pscustomobject]@{ Code = $code; Out = $out; Err = $err; Text = (($out -join "`n") + "`n" + $err).Trim() }
}

function Invoke-Checked([string]$what, [string]$exe, [string[]]$toolArgs) {
    $r = Invoke-Tool $exe $toolArgs
    if ($r.Code -ne 0) { Stop-Finish "$what fehlgeschlagen (exit $($r.Code)):`n$($r.Text)" }
    return $r
}

if ($Version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') {
    Stop-Finish "Version muss X.Y.Z sein, nicht '$Version'"
}
$tag = "v$Version"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $root

# The exact draft contents. Names are compared case-sensitively.
$winFiles = @(foreach ($l in "en-US", "de-DE", "fr-FR", "es-ES", "it-IT") { "RAK_${Version}_x64_$l.msi" }) +
    @("RAK_${Version}_x64_portable.zip", "sbom-rust.cdx.json", "sbom-npm.cdx.json", "SHA256SUMS.txt")
$macFiles = @("RAK_${Version}_universal.dmg", "sbom-rust-macos.cdx.json", "SHA256SUMS-macos.txt")
$allFiles = $winFiles + $macFiles
$manifestFiles = @("update-manifest.json", "update-manifest.json.sig")

function Test-SameSet([string[]]$actual, [string[]]$expected) {
    $a = @($actual | Sort-Object -CaseSensitive)
    $e = @($expected | Sort-Object -CaseSensitive)
    if ($a.Count -ne $e.Count) { return $false }
    for ($i = 0; $i -lt $a.Count; $i++) { if ($a[$i] -cne $e[$i]) { return $false } }
    return $true
}

# --- 1. provenance of the local checkout -----------------------------------------
Write-Host "==> Arbeitskopie und Tag $tag"
$dirty = Invoke-Checked "git status" git @("status", "--porcelain")
if ($dirty.Out -join "") { Stop-Finish "Arbeitskopie nicht sauber:`n$($dirty.Out -join "`n")" }
Invoke-Checked "git fetch origin" git @("fetch", "--no-tags", "origin") | Out-Null

$local = Invoke-Tool git @("rev-parse", "--verify", "--quiet", "refs/tags/$tag^{commit}")
if ($local.Code -ne 0 -or -not $local.Out) { Stop-Finish "Tag $tag gibt es lokal nicht" }
$commit = $local.Out[0].Trim()
$head = (Invoke-Checked "git rev-parse HEAD" git @("rev-parse", "HEAD")).Out[0].Trim()
if ($head -cne $commit) { Stop-Finish "HEAD ($head) steht nicht auf $tag ($commit)" }

# The tag on origin must point at the same commit (peeled value for an annotated tag).
$remote = Invoke-Checked "git ls-remote" git @("ls-remote", "--tags", "origin", "refs/tags/$tag", "refs/tags/$tag^{}")
$refs = @{}
foreach ($line in $remote.Out) {
    if ($line -cmatch '^([0-9a-f]{40,64})\s+(\S+)$') { $refs[$Matches[2]] = $Matches[1] }
}
$remoteCommit = if ($refs.ContainsKey("refs/tags/$tag^{}")) { $refs["refs/tags/$tag^{}"] } else { $refs["refs/tags/$tag"] }
if (-not $remoteCommit) { Stop-Finish "Tag $tag gibt es auf origin nicht" }
if ($remoteCommit -cne $commit) { Stop-Finish "Tag $tag zeigt auf origin auf $remoteCommit, lokal auf $commit" }

$anc = Invoke-Tool git @("merge-base", "--is-ancestor", $commit, "refs/remotes/origin/main")
if ($anc.Code -ne 0) { Stop-Finish "Tag-Commit $commit liegt nicht auf origin/main" }
Write-Host "    $tag = $commit, liegt auf origin/main"

# --- 2. the draft ----------------------------------------------------------------
$winDir = Join-Path $root "dist-release\$Version"
$macDir = Join-Path $root "dist-release\$Version-macos"
foreach ($d in $winDir, $macDir) {
    if ((Test-Path -LiteralPath $d) -and @(Get-ChildItem -LiteralPath $d -Force).Count -gt 0) {
        Stop-Finish "$d ist nicht leer (alter lokaler Build?). Ordner löschen und neu starten."
    }
}

function Get-Draft {
    $r = Invoke-Checked "gh release view" gh @("release", "view", $tag, "--repo", $Repo, "--json", "tagName,isDraft,assets")
    try { return ($r.Out -join "`n") | ConvertFrom-Json } catch { Stop-Finish "Antwort von gh release view nicht lesbar" }
}

Write-Host "==> Entwurf $tag"
$draft = Get-Draft
if ($draft.tagName -cne $tag) { Stop-Finish "Release-Tag ist '$($draft.tagName)', nicht $tag" }
if ($draft.isDraft -ne $true) { Stop-Finish "$tag ist kein Entwurf (schon veröffentlicht?)" }
$names = @($draft.assets | ForEach-Object { [string]$_.name })
if (-not (Test-SameSet $names $allFiles)) {
    Stop-Finish "Der Entwurf hat nicht genau die 12 erwarteten Dateien:`n  $(($names | Sort-Object) -join "`n  ")"
}

# --- 3. download ------------------------------------------------------------------
Write-Host "==> Herunterladen nach $winDir"
New-Item -ItemType Directory -Force $winDir, $macDir | Out-Null
Invoke-Checked "gh release download" gh @("release", "download", $tag, "--repo", $Repo, "--dir", $winDir) | Out-Null
$got = @(Get-ChildItem -LiteralPath $winDir -Force | ForEach-Object { $_.Name })
$notFiles = @(Get-ChildItem -LiteralPath $winDir -Force | Where-Object { $_.PSIsContainer })
if ($notFiles.Count -gt 0 -or -not (Test-SameSet $got $allFiles)) {
    Stop-Finish "Heruntergeladen wurde nicht genau die 12 erwarteten Dateien:`n  $(($got | Sort-Object) -join "`n  ")"
}
foreach ($n in $macFiles) { Move-Item -LiteralPath (Join-Path $winDir $n) -Destination (Join-Path $macDir $n) }

function Get-FilePath([string]$name) {
    if ($macFiles -ccontains $name) { return (Join-Path $macDir $name) }
    return (Join-Path $winDir $name)
}

# --- 4. attestations --------------------------------------------------------------
Write-Host "==> Attestationen (Workflow release.yml, $tag, $commit)"
foreach ($n in $allFiles) {
    $r = Invoke-Tool gh @("attestation", "verify", (Get-FilePath $n), "--repo", $Repo,
        "--signer-workflow", $SignerWorkflow, "--source-ref", "refs/tags/$tag",
        "--source-digest", $commit, "--deny-self-hosted-runners")
    if ($r.Code -ne 0) { Stop-Finish "Attestation von $n ungültig, nichts signiert:`n$($r.Text)" }
    Write-Host "    ok  $n"
}

# --- 5. hashes --------------------------------------------------------------------
Write-Host "==> SHA-256 gegen SHA256SUMS"
$sums = @{}
foreach ($pair in @(@{ File = "SHA256SUMS.txt"; Names = ($winFiles | Where-Object { $_ -cne "SHA256SUMS.txt" }) },
                    @{ File = "SHA256SUMS-macos.txt"; Names = ($macFiles | Where-Object { $_ -cne "SHA256SUMS-macos.txt" }) })) {
    $listed = @{}
    $lines = @([IO.File]::ReadAllText((Get-FilePath $pair.File)) -split "`n" | Where-Object { $_ -ne "" })
    foreach ($line in $lines) {
        if ($line -cnotmatch '^([0-9a-f]{64})  (\S+)$') { Stop-Finish "$($pair.File): ungültige Zeile '$line'" }
        if ($listed.ContainsKey($Matches[2])) { Stop-Finish "$($pair.File): $($Matches[2]) doppelt" }
        $listed[$Matches[2]] = $Matches[1]
    }
    if (-not (Test-SameSet @($listed.Keys) @($pair.Names))) { Stop-Finish "$($pair.File) listet nicht genau die erwarteten Dateien" }
    foreach ($n in $pair.Names) {
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath (Get-FilePath $n)).Hash.ToLowerInvariant()
        if ($actual -cne $listed[$n]) { Stop-Finish "SHA-256 von $n passt nicht zu $($pair.File), nichts signiert" }
        $sums[$n] = $actual
    }
}
Write-Host "    alle 10 Dateien passen"

# --- 6. sign ----------------------------------------------------------------------
$runs = Invoke-Tool gh @("run", "list", "--repo", $Repo, "--workflow", "release.yml", "--branch", $tag,
    "--json", "url,databaseId,conclusion,headSha", "--limit", "20")
$shown = $false
if ($runs.Code -eq 0) {
    try {
        foreach ($run in @(($runs.Out -join "`n") | ConvertFrom-Json)) {
            if ($run.headSha -ceq $commit) { Write-Host "Release-Lauf: $($run.url) ($($run.conclusion))"; $shown = $true }
        }
    } catch { }
}
if (-not $shown) { Write-Host "WARNUNG: kein release.yml-Lauf für $tag gefunden; DMG-Prüfsumme in der Lauf-Zusammenfassung selbst nachsehen." }
Write-Host ""
Write-Host "DMG SHA-256 (attestiert, SHA256SUMS-macos.txt):"
Write-Host "    $($sums["RAK_${Version}_universal.dmg"])"
Write-Host "rak-sign zeigt gleich denselben Wert; mit der Lauf-Zusammenfassung vergleichen."
Write-Host ""

# rak-sign reads the password and its "ja" from this terminal: no capture, no redirection.
$global:LASTEXITCODE = 0
& $SignCommand $Version
$signCode = $LASTEXITCODE
$manifest = Join-Path $winDir $manifestFiles[0]
$sig = Join-Path $winDir $manifestFiles[1]
if ($signCode -ne 0) { Stop-Finish "Signieren fehlgeschlagen (exit $signCode)" }
if (-not (Test-Path -LiteralPath $manifest) -or -not (Test-Path -LiteralPath $sig)) {
    Stop-Finish "Signieren hat kein update-manifest.json(.sig) erzeugt"
}

# --- 7. upload and publish --------------------------------------------------------
Write-Host "==> Manifest in den Entwurf hochladen"
Invoke-Checked "gh release upload" gh @("release", "upload", $tag, $manifest, $sig, "--repo", $Repo) | Out-Null

# The draft must still hold exactly what was verified: 12 files of the same size plus the manifest.
$draft = Get-Draft
if ($draft.isDraft -ne $true) { Stop-Finish "$tag ist kein Entwurf mehr" }
$names = @($draft.assets | ForEach-Object { [string]$_.name })
if (-not (Test-SameSet $names ($allFiles + $manifestFiles))) {
    Stop-Finish "Der Entwurf hat sich verändert:`n  $(($names | Sort-Object) -join "`n  ")"
}
foreach ($a in $draft.assets) {
    $p = if ($manifestFiles -ccontains $a.name) { Join-Path $winDir $a.name } else { Get-FilePath $a.name }
    if ([int64]$a.size -ne (Get-Item -LiteralPath $p).Length) { Stop-Finish "$($a.name) im Entwurf hat eine andere Größe als geprüft" }
}

$answer = & $ReadAnswer
if ($answer -cne "ja") {
    Write-Host "Nicht veröffentlicht. Der Entwurf $tag bleibt mit Manifest liegen."
    exit 0
}
Invoke-Checked "gh release edit" gh @("release", "edit", $tag, "--draft=false", "--latest", "--repo", $Repo) | Out-Null
Write-Host "$tag veröffentlicht."
exit 0
