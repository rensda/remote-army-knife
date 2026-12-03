# Finishes a release that GitHub Actions (release.yml) built, attested and left as a DRAFT.
# Runs on the maintainer's Windows PC; the signing key never leaves it.
#   1. origin is the GitHub repo, clean tree, HEAD at tag v<v>, the tag on origin is the
#      same commit, and that commit is on origin/main
#   2. the draft holds exactly the 20 expected files, all fully uploaded. A manifest (or
#      half of it, in any upload state) left by an earlier run is deleted after a question.
#   3. download to dist-release/<v>/ (Windows x64), dist-release/<v>-arm64/ (Windows ARM64)
#      and dist-release/<v>-macos/ (macOS arm64). A previous download of this version is
#      deleted after a question.
#   4. gh attestation verify for every file: repo, release.yml, refs/tags/v<v>, tag commit
#   5. re-hash every file against SHA256SUMS.txt / SHA256SUMS-arm64.txt / SHA256SUMS-macos.txt
#   6. show the release run and the DMG SHA-256, then run rak-sign (password typed here)
#   7. upload update-manifest.json(.sig); publish only after "ja", and only if every asset
#      in the draft still has the SHA-256 checked here
# Stops at the first problem. Never publish a draft by hand: re-run this script instead.
# Run: npm.cmd run release:finish -- <v>
#   (or: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release-finish.ps1 <v>)
# Tests inject -SignCommand and -ReadAnswer (scripts/test-release-finish.ps1).
param(
    [Parameter(Mandatory = $true, Position = 0)][string]$Version,
    [scriptblock]$SignCommand = { param($v) & npm.cmd run release:sign -- $v },
    # Gets the question, returns the answer. Only an exact "ja" counts as yes.
    [scriptblock]$ReadAnswer = { param($question) Read-Host $question }
)
$ErrorActionPreference = "Stop"

$Repo = "rensda/remote-army-knife"
$SignerWorkflow = "$Repo/.github/workflows/release.yml"

function Stop-Finish([string]$msg) {
    [Console]::Error.WriteLine("FEHLER: $msg")
    exit 1
}

function Test-Yes([string]$question) {
    $answer = & $ReadAnswer $question
    return ($answer -ceq "ja")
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
$armFiles = @(foreach ($l in "en-US", "de-DE", "fr-FR", "es-ES", "it-IT") { "RAK_${Version}_arm64_$l.msi" }) +
    @("RAK_${Version}_arm64_portable.zip", "sbom-rust-arm64.cdx.json", "SHA256SUMS-arm64.txt")
$macFiles = @("RAK_${Version}_arm64.dmg", "sbom-rust-macos.cdx.json", "SHA256SUMS-macos.txt")
$allFiles = $winFiles + $armFiles + $macFiles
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
# The configured URL, not `git remote get-url` (that expands url.*.insteadOf, which the
# tests use to point the real URL at a local repo; a rewrite in the maintainer's own git
# config is trusted like the rest of this PC).
$url = (Invoke-Tool git @("config", "--get", "remote.origin.url")).Out -join ""
if ($url -cnotmatch '^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)rensda/remote-army-knife(\.git)?$') {
    Stop-Finish "origin zeigt nicht auf github.com/$Repo, sondern auf '$url'"
}
$dirty = Invoke-Checked "git status" git @("status", "--porcelain")
if ($dirty.Out -join "") { Stop-Finish "Arbeitskopie nicht sauber:`n$($dirty.Out -join "`n")" }

$local = Invoke-Tool git @("rev-parse", "--verify", "--quiet", "refs/tags/$tag^{commit}")
if ($local.Code -ne 0 -or -not $local.Out) { Stop-Finish "Tag $tag gibt es lokal nicht" }
$commit = $local.Out[0].Trim()
$head = (Invoke-Checked "git rev-parse HEAD" git @("rev-parse", "HEAD")).Out[0].Trim()
if ($head -cne $commit) { Stop-Finish "HEAD ($head) steht nicht auf $tag ($commit)" }

Invoke-Checked "git fetch origin" git @("fetch", "--no-tags", "origin") | Out-Null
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

# --- 2. local folders --------------------------------------------------------------
# Only a previous download of this version (or a part of it) may be there; it is deleted
# after a question. Anything else stops: nothing from an old local build gets mixed in.
$winDir = Join-Path $root "dist-release\$Version"
$armDir = Join-Path $root "dist-release\$Version-arm64"
$macDir = Join-Path $root "dist-release\$Version-macos"
# Per folder: its own release files (the Windows folder also gets the signed manifest).
$folders = @(
    @{ Dir = $winDir; Label = "dist-release\$Version"; Allowed = ($allFiles + $manifestFiles) },  # all 20 land here first, then ARM64/macOS files move out
    @{ Dir = $armDir; Label = "dist-release\$Version-arm64"; Allowed = $armFiles },
    @{ Dir = $macDir; Label = "dist-release\$Version-macos"; Allowed = $macFiles }
)
$known = $true
$list = @()
foreach ($f in $folders) {
    $items = @(if (Test-Path -LiteralPath $f.Dir) { Get-ChildItem -LiteralPath $f.Dir -Force })
    foreach ($i in $items) {
        $list += "$($f.Label)\$($i.Name)"
        if ($i.PSIsContainer -or $f.Allowed -cnotcontains $i.Name) { $known = $false }
    }
}
if ($list.Count -gt 0) {
    if (-not $known) {
        Stop-Finish "dist-release\$Version(-arm64, -macos) ist nicht leer und enthält Fremdes:`n  $($list -join "`n  ")`nOrdner prüfen, löschen und neu starten."
    }
    Write-Host "Ein früherer Download von $tag liegt noch da:`n  $($list -join "`n  ")"
    if (-not (Test-Yes "Diese Dateien in dist-release löschen und neu herunterladen? (ja/nein)")) {
        Stop-Finish "dist-release\$Version nicht gelöscht; nichts getan"
    }
    foreach ($d in $winDir, $armDir, $macDir) { if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force } }
}

# --- 3. the draft ------------------------------------------------------------------
# A manifest asset may be half uploaded (an earlier upload failed): with $allowHalfManifest
# only those two names may be in any state; every release file must be fully uploaded.
function Get-Draft([switch]$allowHalfManifest) {
    $r = Invoke-Checked "gh release view" gh @("release", "view", $tag, "--repo", $Repo, "--json", "tagName,isDraft,assets")
    try { $d = ($r.Out -join "`n") | ConvertFrom-Json } catch { Stop-Finish "Antwort von gh release view nicht lesbar" }
    if ($d.tagName -cne $tag) { Stop-Finish "Release-Tag ist '$($d.tagName)', nicht $tag" }
    if ($d.isDraft -ne $true) { Stop-Finish "$tag ist kein Entwurf (schon veröffentlicht?)" }
    foreach ($a in $d.assets) {
        if ($allowHalfManifest -and ($manifestFiles -ccontains [string]$a.name)) { continue }
        if ($a.state -cne "uploaded") { Stop-Finish "$($a.name) im Entwurf ist nicht vollständig hochgeladen (state '$($a.state)')" }
    }
    return $d
}
function Get-Names($draft) { return @($draft.assets | ForEach-Object { [string]$_.name }) }

Write-Host "==> Entwurf $tag"
$draft = Get-Draft -allowHalfManifest
$names = Get-Names $draft
$oldManifest = @($names | Where-Object { $manifestFiles -ccontains $_ })
if ($oldManifest.Count -gt 0 -and (Test-SameSet @($names | Where-Object { $manifestFiles -cnotcontains $_ }) $allFiles)) {
    # An earlier run uploaded the manifest (or part of it) and stopped: answer "nein", an
    # error, or a failed upload. Whatever state it is in, it is deleted and signed again.
    Write-Host "Der Entwurf enthält schon $($oldManifest -join " und ") von einem früheren Lauf."
    if (-not (Test-Yes "Altes oder halbes Manifest im Entwurf löschen und neu signieren? (ja/nein)")) {
        Stop-Finish "altes Manifest nicht gelöscht; nichts getan. Nie von Hand veröffentlichen."
    }
    foreach ($n in $oldManifest) {
        Invoke-Checked "gh release delete-asset $n" gh @("release", "delete-asset", $tag, $n, "--repo", $Repo, "--yes") | Out-Null
    }
    $draft = Get-Draft
    $names = Get-Names $draft
}
if (-not (Test-SameSet $names $allFiles)) {
    Stop-Finish "Der Entwurf hat nicht genau die 20 erwarteten Dateien:`n  $(($names | Sort-Object) -join "`n  ")"
}

# --- 4. download ------------------------------------------------------------------
Write-Host "==> Herunterladen nach $winDir"
New-Item -ItemType Directory -Force $winDir, $armDir, $macDir | Out-Null
$dlArgs = @("release", "download", $tag, "--repo", $Repo, "--dir", $winDir)
foreach ($n in $allFiles) { $dlArgs += "--pattern", $n }
Invoke-Checked "gh release download" gh $dlArgs | Out-Null
$got = @(Get-ChildItem -LiteralPath $winDir -Force | ForEach-Object { $_.Name })
$notFiles = @(Get-ChildItem -LiteralPath $winDir -Force | Where-Object { $_.PSIsContainer })
if ($notFiles.Count -gt 0 -or -not (Test-SameSet $got $allFiles)) {
    Stop-Finish "Heruntergeladen wurde nicht genau die 20 erwarteten Dateien:`n  $(($got | Sort-Object) -join "`n  ")"
}
foreach ($n in $armFiles) { Move-Item -LiteralPath (Join-Path $winDir $n) -Destination (Join-Path $armDir $n) }
foreach ($n in $macFiles) { Move-Item -LiteralPath (Join-Path $winDir $n) -Destination (Join-Path $macDir $n) }

function Get-FilePath([string]$name) {
    if ($macFiles -ccontains $name) { return (Join-Path $macDir $name) }
    if ($armFiles -ccontains $name) { return (Join-Path $armDir $name) }
    return (Join-Path $winDir $name)
}
function Get-Sha256([string]$path) { return (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant() }

# --- 5. attestations --------------------------------------------------------------
Write-Host "==> Attestationen (Workflow release.yml, $tag, $commit)"
$verified = @{}
foreach ($n in $allFiles) {
    $p = Get-FilePath $n
    $r = Invoke-Tool gh @("attestation", "verify", $p, "--repo", $Repo,
        "--signer-workflow", $SignerWorkflow, "--source-ref", "refs/tags/$tag",
        "--source-digest", $commit, "--deny-self-hosted-runners")
    if ($r.Code -ne 0) { Stop-Finish "Attestation von $n ungültig, nichts signiert:`n$($r.Text)" }
    $verified[$n] = Get-Sha256 $p
    Write-Host "    ok  $n"
}

# --- 6. hashes --------------------------------------------------------------------
Write-Host "==> SHA-256 gegen SHA256SUMS"
foreach ($pair in @(@{ File = "SHA256SUMS.txt"; Names = ($winFiles | Where-Object { $_ -cne "SHA256SUMS.txt" }) },
                    @{ File = "SHA256SUMS-arm64.txt"; Names = ($armFiles | Where-Object { $_ -cne "SHA256SUMS-arm64.txt" }) },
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
        if ((Get-Sha256 (Get-FilePath $n)) -cne $listed[$n] -or $verified[$n] -cne $listed[$n]) {
            Stop-Finish "SHA-256 von $n passt nicht zu $($pair.File), nichts signiert"
        }
    }
}
Write-Host "    alle 17 Dateien passen"

# --- 7. sign ----------------------------------------------------------------------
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
if (-not $shown) { Write-Host "WARNUNG: kein release.yml-Lauf für $tag gefunden; die Zeile `„DMG SHA-256`“ im Log des Jobs build-macos selbst nachsehen." }
Write-Host ""
Write-Host "DMG SHA-256 (attestiert, SHA256SUMS-macos.txt):"
Write-Host "    $($verified["RAK_${Version}_arm64.dmg"])"
Write-Host "rak-sign fragt gleich nach demselben Wert; mit der Zeile `„DMG SHA-256`“ im Log des Jobs build-macos des Release-Laufs vergleichen."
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
foreach ($n in $manifestFiles) { $verified[$n] = Get-Sha256 (Join-Path $winDir $n) }

# --- 8. upload and publish --------------------------------------------------------
Write-Host "==> Manifest in den Entwurf hochladen"
$up = Invoke-Tool gh @("release", "upload", $tag, $manifest, $sig, "--repo", $Repo)
if ($up.Code -ne 0) {
    Stop-Finish "Hochladen des Manifests fehlgeschlagen. Skript erneut starten; es bietet an, das halbe Manifest zu löschen. Nie von Hand veröffentlichen.`n$($up.Text)"
}

# The draft must hold exactly the 22 files checked here: same names, sizes and SHA-256.
function Assert-DraftAsChecked {
    $d = Get-Draft
    $n = Get-Names $d
    if (-not (Test-SameSet $n ($allFiles + $manifestFiles))) {
        Stop-Finish "Der Entwurf hat sich verändert, nicht veröffentlicht:`n  $(($n | Sort-Object) -join "`n  ")"
    }
    foreach ($a in $d.assets) {
        $p = if ($manifestFiles -ccontains $a.name) { Join-Path $winDir $a.name } else { Get-FilePath $a.name }
        if ([int64]$a.size -ne (Get-Item -LiteralPath $p).Length) {
            Stop-Finish "$($a.name) im Entwurf hat eine andere Größe als geprüft, nicht veröffentlicht"
        }
        if ([string]$a.digest -cne ("sha256:" + $verified[$a.name])) {
            Stop-Finish "$($a.name) im Entwurf hat eine andere SHA-256 als geprüft ('$($a.digest)'), nicht veröffentlicht"
        }
    }
}
Assert-DraftAsChecked

$recover = "Zum Fertigstellen dieses Skript erneut starten; nie von Hand veröffentlichen."
if (-not (Test-Yes "Veröffentlichen? (ja/nein)")) {
    Write-Host "Nicht veröffentlicht. Der Entwurf $tag bleibt mit Manifest liegen. $recover"
    exit 0
}
# Checked again right before publishing: the time since the first check includes signing.
Assert-DraftAsChecked
Invoke-Checked "gh release edit" gh @("release", "edit", $tag, "--draft=false", "--latest", "--repo", $Repo) | Out-Null
Write-Host "$tag veröffentlicht."
exit 0
