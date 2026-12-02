# Tests for release-finish.ps1 with a fake `gh` (no GitHub, no rak-sign, no key).
# Each case builds a throwaway git repo with a local bare "origin", copies the script into
# it, serves a fake draft from a temp folder and runs the script in a child PowerShell.
# The sign step is injected with -SignCommand, the publish answer with -ReadAnswer
# (a scriptblock: reliable in PowerShell 5.1, unlike piping into Read-Host).
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/test-release-finish.ps1
$ErrorActionPreference = "Stop"
$script = Join-Path $PSScriptRoot "release-finish.ps1"
$failures = 0
$v = "1.2.3"

# The fake gh: logs every call as one JSON line, serves the draft from FAKE_GH_SERVE.
$fakeGh = @'
const fs = require("fs"), path = require("path");
const a = process.argv.slice(2);
fs.appendFileSync(process.env.FAKE_GH_LOG, JSON.stringify(a) + "\n");
const serve = process.env.FAKE_GH_SERVE;
const opt = (n) => { const i = a.indexOf(n); return i >= 0 ? a[i + 1] : undefined; };
const files = () => fs.readdirSync(serve).map((n) => ({ name: n, size: fs.statSync(path.join(serve, n)).size }));
const k = a.slice(0, 2).join(" ");
if (k === "release view") {
  console.log(JSON.stringify({ tagName: a[2], isDraft: !fs.existsSync(process.env.FAKE_GH_LOG + ".published"), assets: files() }));
} else if (k === "release download") {
  const dir = opt("--dir"); fs.mkdirSync(dir, { recursive: true });
  for (const f of files()) fs.copyFileSync(path.join(serve, f.name), path.join(dir, f.name));
} else if (k === "attestation verify") {
  if (path.basename(a[2]) === process.env.FAKE_GH_FAIL_ATTEST) { console.error("verification failed"); process.exit(1); }
  console.log("Verification succeeded!");
} else if (k === "run list") {
  console.log(JSON.stringify([{ url: "https://github.com/rensda/remote-army-knife/actions/runs/42", databaseId: 42, conclusion: "success", headSha: process.env.FAKE_GH_SHA }]));
} else if (k === "release upload") {
  for (const f of a.slice(3).filter((x) => !x.startsWith("-") && x !== opt("--repo"))) fs.copyFileSync(f, path.join(serve, path.basename(f)));
} else if (k === "release edit") {
  fs.writeFileSync(process.env.FAKE_GH_LOG + ".published", "");
} else { console.error("fake gh: unexpected call " + a.join(" ")); process.exit(2); }
'@

function Invoke-Git { $ErrorActionPreference = "Continue"; & git @args 2>&1 | Out-Null; if ($LASTEXITCODE -ne 0) { throw "git $args failed" } }

function New-Draft([string]$serve) {
    New-Item -ItemType Directory $serve | Out-Null
    $win = @()
    foreach ($l in "en-US", "de-DE", "fr-FR", "es-ES", "it-IT") { $win += "RAK_${v}_x64_$l.msi" }
    $win += "RAK_${v}_x64_portable.zip", "sbom-rust.cdx.json", "sbom-npm.cdx.json"
    foreach ($n in $win + "RAK_${v}_universal.dmg", "sbom-rust-macos.cdx.json") {
        [IO.File]::WriteAllText((Join-Path $serve $n), "content of $n`n")
    }
    $sums = { param($names) ($names | Sort-Object | ForEach-Object {
        "$((Get-FileHash -Algorithm SHA256 (Join-Path $serve $_)).Hash.ToLower())  $_" }) -join "`n" }
    [IO.File]::WriteAllText((Join-Path $serve "SHA256SUMS.txt"), (& $sums $win) + "`n")
    [IO.File]::WriteAllText((Join-Path $serve "SHA256SUMS-macos.txt"), (& $sums @("RAK_${v}_universal.dmg", "sbom-rust-macos.cdx.json")) + "`n")
}

# Returns @{ Code; Log (array of arg arrays); Signed; Root }.
function Invoke-Case([scriptblock]$prepare, [string]$answer = "ja") {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("rak-finish-" + [guid]::NewGuid())
    $origin = Join-Path $tmp "origin.git"; $repo = Join-Path $tmp "repo"; $bin = Join-Path $tmp "bin"
    $serve = Join-Path $tmp "serve"; $log = Join-Path $tmp "gh.log"; $marker = Join-Path $tmp "signed"
    New-Item -ItemType Directory $tmp, $bin, $repo | Out-Null
    [IO.File]::WriteAllText((Join-Path $bin "fake-gh.js"), $fakeGh)
    [IO.File]::WriteAllText((Join-Path $bin "gh.cmd"), "@node `"%~dp0fake-gh.js`" %*`r`n")
    New-Item -ItemType File $log | Out-Null
    $here = Get-Location
    try {
        Invoke-Git init -q --bare $origin
        Set-Location $repo
        Invoke-Git init -q -b main
        Invoke-Git config user.email t@example.invalid
        Invoke-Git config user.name t
        Invoke-Git config core.autocrlf false
        New-Item -ItemType Directory scripts | Out-Null
        Copy-Item $script scripts
        [IO.File]::WriteAllText((Join-Path $repo ".gitignore"), "dist-release/`n")
        Invoke-Git add -A
        Invoke-Git commit -q -m init
        Invoke-Git remote add origin $origin
        Invoke-Git push -q origin main
        Invoke-Git tag "v$v"
        Invoke-Git push -q origin "v$v"
        New-Draft $serve
        $ctx = @{ Repo = $repo; Serve = $serve; Env = @{} }
        & $prepare $ctx
        Set-Location $repo
        $sha = (& git rev-parse "v$v^{commit}").Trim()
        $env:FAKE_GH_LOG = $log; $env:FAKE_GH_SERVE = $serve; $env:FAKE_GH_SHA = $sha
        $env:FAKE_GH_FAIL_ATTEST = $ctx.Env["FAKE_GH_FAIL_ATTEST"]
        $oldPath = $env:PATH; $env:PATH = "$bin;$env:PATH"
        $sign = "{ param(`$ver) Set-Content '$marker' `$ver; Set-Content `"dist-release/`$ver/update-manifest.json`" '{}'; Set-Content `"dist-release/`$ver/update-manifest.json.sig`" 'sig'; `$global:LASTEXITCODE = 0 }"
        $cmd = "& '$repo\scripts\release-finish.ps1' -Version $v -SignCommand $sign -ReadAnswer { '$answer' }; exit `$LASTEXITCODE"
        $ErrorActionPreference = "Continue"
        $out = & powershell -NoProfile -ExecutionPolicy Bypass -Command $cmd 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
        $ErrorActionPreference = "Stop"
        $env:PATH = $oldPath
        $calls = @(Get-Content $log | Where-Object { $_ } | ForEach-Object { ,($_ | ConvertFrom-Json) })
        return @{ Code = $code; Log = $calls; Signed = (Test-Path $marker); Out = ($out -join "`n") }
    } finally {
        Set-Location $here
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
}

function Find-Call($r, [string]$prefix) {
    for ($i = 0; $i -lt $r.Log.Count; $i++) { if (($r.Log[$i] -join " ").StartsWith($prefix)) { return $i } }
    return -1
}

function Check([string]$name, $r, [scriptblock]$ok) {
    if (& $ok $r) { Write-Host "ok   $name" }
    else {
        Write-Host "FAIL $name (exit $($r.Code))"
        Write-Host ($r.Log | ForEach-Object { "  gh " + ($_ -join " ") } | Out-String)
        Write-Host $r.Out
        $script:failures++
    }
}

$r = Invoke-Case { param($c) }
Check "finish_happy_path_publishes_after_ja" $r { param($r)
    $up = Find-Call $r "release upload v$v"; $ed = Find-Call $r "release edit v$v --draft=false --latest"
    $verifies = @($r.Log | Where-Object { ($_ -join " ") -like "attestation verify *" })
    $r.Code -eq 0 -and $r.Signed -and $up -ge 0 -and $ed -gt $up -and $verifies.Count -eq 12 -and
        @($verifies | Where-Object { ($_ -join " ") -notmatch "--signer-workflow rensda/remote-army-knife/\.github/workflows/release\.yml" -or
            ($_ -join " ") -notmatch "--source-ref refs/tags/v1\.2\.3" -or ($_ -join " ") -notmatch "--repo rensda/remote-army-knife" -or
            ($_ -join " ") -notmatch "--source-digest [0-9a-f]{40}" }).Count -eq 0
}

$r = Invoke-Case { param($c) $c.Env["FAKE_GH_FAIL_ATTEST"] = "RAK_1.2.3_x64_fr-FR.msi" }
Check "finish_stops_when_attestation_fails" $r { param($r) $r.Out -like "*Attestation von RAK_1.2.3_x64_fr-FR.msi*" -and
    $r.Code -ne 0 -and -not $r.Signed -and (Find-Call $r "release upload") -lt 0 -and (Find-Call $r "release edit") -lt 0
}

$r = Invoke-Case { param($c)
    $f = Join-Path $c.Serve "RAK_1.2.3_universal.dmg"
    $b = [IO.File]::ReadAllBytes($f); $b[0] = $b[0] -bxor 1; [IO.File]::WriteAllBytes($f, $b)
}
Check "finish_refuses_a_hash_mismatch" $r { param($r) $r.Out -like "*SHA-256 von RAK_1.2.3_universal.dmg*" -and
    $r.Code -ne 0 -and -not $r.Signed -and (Find-Call $r "release upload") -lt 0 -and (Find-Call $r "release edit") -lt 0
}

$r = Invoke-Case { param($c) } "nein"
Check "finish_does_not_publish_without_ja" $r { param($r)
    $r.Code -eq 0 -and $r.Signed -and (Find-Call $r "release upload v$v") -ge 0 -and (Find-Call $r "release edit") -lt 0
}

$r = Invoke-Case { param($c)
    # The tag moves to a commit that is not on main (pushed to origin, HEAD at the tag).
    Set-Location $c.Repo
    Invoke-Git checkout -q -b side
    [IO.File]::WriteAllText((Join-Path $c.Repo "evil.txt"), "x")
    Invoke-Git add -A
    Invoke-Git commit -q -m evil
    Invoke-Git tag -f "v$v"
    Invoke-Git push -q -f origin "v$v"
}
Check "finish_refuses_a_tag_not_on_main" $r { param($r) $r.Out -like "*nicht auf origin/main*" -and
    $r.Code -ne 0 -and -not $r.Signed -and (Find-Call $r "release download") -lt 0 -and (Find-Call $r "release upload") -lt 0
}

$r = Invoke-Case { param($c) [IO.File]::WriteAllText((Join-Path $c.Serve "extra.exe"), "x") }
Check "finish_refuses_a_wrong_file_set" $r { param($r) $r.Out -like "*nicht genau die 12*" -and
    $r.Code -ne 0 -and -not $r.Signed -and (Find-Call $r "release upload") -lt 0 -and (Find-Call $r "release edit") -lt 0
}

$r = Invoke-Case { param($c) Remove-Item (Join-Path $c.Serve "sbom-npm.cdx.json") }
Check "finish_refuses_a_missing_file" $r { param($r) $r.Out -like "*nicht genau die 12*" -and
    $r.Code -ne 0 -and -not $r.Signed -and (Find-Call $r "release download") -lt 0
}

$r = Invoke-Case { param($c) [IO.File]::WriteAllText((Join-Path $c.Serve "update-manifest.json"), "{}") }
Check "finish_refuses_a_draft_with_a_manifest" $r { param($r) $r.Out -like "*nicht genau die 12*" -and
    $r.Code -ne 0 -and -not $r.Signed -and (Find-Call $r "release download") -lt 0
}

$r = Invoke-Case { param($c) [IO.File]::WriteAllText((Join-Path $c.Repo "dirty.txt"), "x") }
Check "finish_refuses_a_dirty_tree" $r { param($r) $r.Out -like "*nicht sauber*" -and
    $r.Code -ne 0 -and -not $r.Signed -and $r.Log.Count -eq 0
}

$r = Invoke-Case { param($c)
    $d = Join-Path $c.Repo "dist-release\1.2.3"; New-Item -ItemType Directory $d | Out-Null
    [IO.File]::WriteAllText((Join-Path $d "old.msi"), "old")
}
Check "finish_refuses_an_old_local_build" $r { param($r) $r.Out -like "*nicht leer*" -and
    $r.Code -ne 0 -and -not $r.Signed -and (Find-Call $r "release download") -lt 0
}

if ($failures -gt 0) { Write-Host "$failures failed"; exit 1 }
Write-Host "all passed"
