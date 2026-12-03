# Tests for release-finish.ps1 with a fake `gh` (no GitHub, no rak-sign, no key).
# Each case builds a throwaway git repo whose origin URL is the real GitHub URL, redirected
# by url.<bare>.insteadOf to a local bare repo. It copies the script into it, serves a fake
# draft from a temp folder and runs the script in a child PowerShell, once or several times.
# The sign step is injected with -SignCommand, the answers with -ReadAnswer (a scriptblock
# that gets the question: reliable in PowerShell 5.1, unlike piping into Read-Host).
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/test-release-finish.ps1
$ErrorActionPreference = "Stop"
$script = Join-Path $PSScriptRoot "release-finish.ps1"
$failures = 0
$v = "1.2.3"
$githubUrl = "https://github.com/rensda/remote-army-knife.git"

# The fake gh: logs every call as one JSON line, serves the draft from FAKE_GH_SERVE.
$fakeGh = @'
const fs = require("fs"), path = require("path"), crypto = require("crypto");
const a = process.argv.slice(2);
fs.appendFileSync(process.env.FAKE_GH_LOG, JSON.stringify(a) + "\n");
const serve = process.env.FAKE_GH_SERVE;
const opt = (n) => { const i = a.indexOf(n); return i >= 0 ? a[i + 1] : undefined; };
const opts = (n) => a.flatMap((x, i) => (x === n ? [a[i + 1]] : []));
const files = () => fs.readdirSync(serve).map((n) => {
  const b = fs.readFileSync(path.join(serve, n));
  return { name: n, size: b.length,
           state: (n === process.env.FAKE_GH_STARTER && !fs.existsSync(process.env.FAKE_GH_LOG + ".up." + n)) ? "starter" : "uploaded",
           digest: "sha256:" + crypto.createHash("sha256").update(b).digest("hex") };
});
const k = a.slice(0, 2).join(" ");
if (k === "release view") {
  console.log(JSON.stringify({ tagName: process.env.FAKE_GH_TAGNAME || a[2],
    isDraft: !fs.existsSync(process.env.FAKE_GH_LOG + ".published"), assets: files() }));
} else if (k === "release download") {
  const dir = opt("--dir"); fs.mkdirSync(dir, { recursive: true });
  const pats = opts("--pattern");
  for (const f of files()) if (pats.length === 0 || pats.includes(f.name)) fs.copyFileSync(path.join(serve, f.name), path.join(dir, f.name));
} else if (k === "attestation verify") {
  if (path.basename(a[2]) === process.env.FAKE_GH_FAIL_ATTEST) { console.error("verification failed"); process.exit(1); }
  console.log("Verification succeeded!");
} else if (k === "run list") {
  console.log(JSON.stringify([{ url: "https://github.com/rensda/remote-army-knife/actions/runs/42", databaseId: 42, conclusion: "success", headSha: process.env.FAKE_GH_SHA }]));
} else if (k === "release upload") {
  if (process.env.FAKE_GH_FAIL_UPLOAD) { console.error("upload boom: HTTP 502"); process.exit(1); }
  for (const f of a.slice(3).filter((x) => !x.startsWith("-") && x !== opt("--repo"))) {
    fs.copyFileSync(f, path.join(serve, path.basename(f)));
    // A fresh upload replaces a "starter" asset: it is complete from now on.
    fs.writeFileSync(process.env.FAKE_GH_LOG + ".up." + path.basename(f), "");
  }
} else if (k === "release delete-asset") {
  fs.rmSync(path.join(serve, a[3]));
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
    $arm = @()
    foreach ($l in "en-US", "de-DE", "fr-FR", "es-ES", "it-IT") { $arm += "RAK_${v}_arm64_$l.msi" }
    $arm += "RAK_${v}_arm64_portable.zip", "sbom-rust-arm64.cdx.json"
    $mac = @("RAK_${v}_arm64.dmg", "sbom-rust-macos.cdx.json")
    foreach ($n in $win + $arm + $mac) {
        [IO.File]::WriteAllText((Join-Path $serve $n), "content of $n`n")
    }
    $sums = { param($names) ($names | Sort-Object | ForEach-Object {
        "$((Get-FileHash -Algorithm SHA256 (Join-Path $serve $_)).Hash.ToLower())  $_" }) -join "`n" }
    [IO.File]::WriteAllText((Join-Path $serve "SHA256SUMS.txt"), (& $sums $win) + "`n")
    [IO.File]::WriteAllText((Join-Path $serve "SHA256SUMS-arm64.txt"), (& $sums $arm) + "`n")
    [IO.File]::WriteAllText((Join-Path $serve "SHA256SUMS-macos.txt"), (& $sums $mac) + "`n")
}

# One run: @{ Publish = "ja"; Recover = "ja"; Local = "ja"; TamperOnPublish = <served file name>; SignFails = $false }
# Returns one result per run: @{ Code; Log (this run's gh calls); Signed; Out; Prompts }.
function Invoke-Case([scriptblock]$prepare, [hashtable[]]$runs = @(@{})) {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("rak-finish-" + [guid]::NewGuid())
    $origin = Join-Path $tmp "origin.git"; $repo = Join-Path $tmp "repo"; $bin = Join-Path $tmp "bin"
    $serve = Join-Path $tmp "serve"; $log = Join-Path $tmp "gh.log"; $marker = Join-Path $tmp "signed"
    $prompts = Join-Path $tmp "prompts.txt"
    New-Item -ItemType Directory $tmp, $bin, $repo | Out-Null
    [IO.File]::WriteAllText((Join-Path $bin "fake-gh.js"), $fakeGh)
    [IO.File]::WriteAllText((Join-Path $bin "gh.cmd"), "@node `"%~dp0fake-gh.js`" %*`r`n")
    New-Item -ItemType File $log | Out-Null
    $here = Get-Location
    $oldPath = $env:PATH
    try {
        Invoke-Git init -q --bare $origin
        Set-Location $repo
        Invoke-Git init -q -b main
        Invoke-Git config user.email t@example.invalid
        Invoke-Git config user.name t
        Invoke-Git config core.autocrlf false
        Invoke-Git config "url.$($origin.Replace('\', '/')).insteadOf" $githubUrl
        New-Item -ItemType Directory scripts | Out-Null
        Copy-Item $script scripts
        [IO.File]::WriteAllText((Join-Path $repo ".gitignore"), "dist-release/`n")
        Invoke-Git add -A
        Invoke-Git commit -q -m init
        Invoke-Git remote add origin $githubUrl
        Invoke-Git push -q origin main
        Invoke-Git tag "v$v"
        Invoke-Git push -q origin "v$v"
        New-Draft $serve
        $ctx = @{ Repo = $repo; Serve = $serve; Log = $log; Env = @{} }
        & $prepare $ctx
        Set-Location $repo
        $sha = (& git rev-parse "v$v^{commit}").Trim()
        $env:FAKE_GH_LOG = $log; $env:FAKE_GH_SERVE = $serve; $env:FAKE_GH_SHA = $sha
        foreach ($k in "FAKE_GH_FAIL_ATTEST", "FAKE_GH_STARTER", "FAKE_GH_TAGNAME", "FAKE_GH_FAIL_UPLOAD") { Set-Item "env:$k" ([string]$ctx.Env[$k]) }
        $env:PATH = "$bin;$env:PATH"
        $results = @()
        foreach ($run in $runs) {
            $a = @{ Publish = "ja"; Recover = "ja"; Local = "ja"; TamperOnPublish = ""; SignFails = $false }
            foreach ($k in @($run.Keys)) { $a[$k] = $run[$k] }
            Remove-Item $marker, $prompts -ErrorAction SilentlyContinue
            $before = @(Get-Content $log | Where-Object { $_ }).Count
            if ($a.SignFails) {
                $sign = "{ param(`$ver) `$global:LASTEXITCODE = 3 }"
            } else {
                $sign = "{ param(`$ver) Set-Content '$marker' `$ver; Set-Content `"dist-release/`$ver/update-manifest.json`" (Get-Random); Set-Content `"dist-release/`$ver/update-manifest.json.sig`" 'sig'; `$global:LASTEXITCODE = 0 }"
            }
            $tamper = ""
            if ($a.TamperOnPublish) {
                $f = Join-Path $serve $a.TamperOnPublish
                $tamper = "`$b = [IO.File]::ReadAllBytes('$f'); `$b[0] = `$b[0] -bxor 1; [IO.File]::WriteAllBytes('$f', `$b); "
            }
            $read = "{ param(`$q) Add-Content '$prompts' `$q; if (`$q -like '*Manifest im Entwurf*') { '$($a.Recover)' } elseif (`$q -like '*dist-release*') { '$($a.Local)' } else { $tamper'$($a.Publish)' } }"
            $cmd = "& '$repo\scripts\release-finish.ps1' -Version $v -SignCommand $sign -ReadAnswer $read; exit `$LASTEXITCODE"
            $ErrorActionPreference = "Continue"
            $out = & powershell -NoProfile -ExecutionPolicy Bypass -Command $cmd 2>&1 | ForEach-Object { "$_" }
            $code = $LASTEXITCODE
            $ErrorActionPreference = "Stop"
            $calls = @(Get-Content $log | Where-Object { $_ } | Select-Object -Skip $before | ForEach-Object { ,($_ | ConvertFrom-Json) })
            $asked = @(if (Test-Path $prompts) { Get-Content $prompts })
            $results += , @{ Code = $code; Log = $calls; Signed = (Test-Path $marker); Out = ($out -join "`n"); Prompts = $asked
                Served = @(Get-ChildItem $serve | ForEach-Object { $_.Name }) }
        }
        return , $results
    } finally {
        $env:PATH = $oldPath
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
        Write-Host "FAIL $name"
        foreach ($x in @($r)) {
            Write-Host "  --- run (exit $($x.Code)), prompts: $($x.Prompts -join ' | ')"
            Write-Host ($x.Log | ForEach-Object { "  gh " + ($_ -join " ") } | Out-String)
            Write-Host $x.Out
        }
        $script:failures++
    }
}

# A run that stopped before signing, uploading and publishing, with the expected message.
function Test-Stopped($r, [string]$msg) {
    $r.Code -ne 0 -and $r.Out -like "*$msg*" -and -not $r.Signed -and
        (Find-Call $r "release upload") -lt 0 -and (Find-Call $r "release edit") -lt 0 -and (Find-Call $r "release delete-asset") -lt 0
}

$r = (Invoke-Case { param($c) })[0]
Check "finish_publishes_20_files" $r { param($r)
    $up = Find-Call $r "release upload v$v"; $ed = Find-Call $r "release edit v$v --draft=false --latest"
    $verifies = @($r.Log | Where-Object { ($_ -join " ") -like "attestation verify *" })
    $dl = $r.Log[(Find-Call $r "release download v$v")] -join " "
    $r.Code -eq 0 -and $r.Signed -and $up -ge 0 -and $ed -gt $up -and $verifies.Count -eq 20 -and
        ([regex]::Matches($dl, "--pattern ")).Count -eq 20 -and $r.Out -like "*alle 17 Dateien passen*" -and
        $r.Served.Count -eq 22 -and $r.Served -ccontains "update-manifest.json" -and $r.Served -ccontains "update-manifest.json.sig" -and
        $r.Out -clike "*Zeile ?DMG SHA-256? im Log des Jobs build-macos des Release-Laufs*" -and
        @($verifies | Where-Object { ($_ -join " ") -notmatch "--signer-workflow rensda/remote-army-knife/\.github/workflows/release\.yml" -or
            ($_ -join " ") -notmatch "--source-ref refs/tags/v1\.2\.3" -or ($_ -join " ") -notmatch "--repo rensda/remote-army-knife" -or
            ($_ -join " ") -notmatch "--source-digest [0-9a-f]{40}" }).Count -eq 0
}

$r = (Invoke-Case { param($c) $c.Env["FAKE_GH_FAIL_ATTEST"] = "RAK_1.2.3_x64_fr-FR.msi" })[0]
Check "finish_stops_when_attestation_fails" $r { param($r) Test-Stopped $r "Attestation von RAK_1.2.3_x64_fr-FR.msi" }

$r = (Invoke-Case { param($c)
    $f = Join-Path $c.Serve "RAK_1.2.3_arm64.dmg"
    $b = [IO.File]::ReadAllBytes($f); $b[0] = $b[0] -bxor 1; [IO.File]::WriteAllBytes($f, $b)
})[0]
Check "finish_refuses_a_hash_mismatch" $r { param($r) Test-Stopped $r "SHA-256 von RAK_1.2.3_arm64.dmg" }

$r = (Invoke-Case { param($c)
    $f = Join-Path $c.Serve "RAK_1.2.3_arm64_it-IT.msi"
    $b = [IO.File]::ReadAllBytes($f); $b[0] = $b[0] -bxor 1; [IO.File]::WriteAllBytes($f, $b)
})[0]
Check "finish_refuses_an_arm64_hash_mismatch" $r { param($r) Test-Stopped $r "SHA-256 von RAK_1.2.3_arm64_it-IT.msi" }

$r = (Invoke-Case { param($c) [IO.File]::WriteAllText((Join-Path $c.Serve "RAK_1.2.3_universal.dmg"), "x") })[0]
Check "finish_stops_on_a_universal_dmg" $r { param($r) (Test-Stopped $r "nicht genau die 20") -and (Find-Call $r "release download") -lt 0 }

$r = (Invoke-Case { param($c) [IO.File]::WriteAllText((Join-Path $c.Serve "update-manifest.json"), "{}") })[0]
Check "finish_recovers_a_half_uploaded_manifest" $r { param($r)
    $da = @($r.Log | Where-Object { ($_ -join " ") -like "release delete-asset v$v *" } | ForEach-Object { $_[3] })
    $r.Code -eq 0 -and $r.Signed -and ($da -join ",") -ceq "update-manifest.json" -and
        @($r.Prompts | Where-Object { $_ -clike "Altes oder halbes Manifest im Entwurf l*schen und neu signieren? (ja/nein)" }).Count -eq 1 -and
        (Find-Call $r "release delete-asset") -lt (Find-Call $r "release upload v$v") -and
        (Find-Call $r "release delete-asset") -lt (Find-Call $r "release download") -and
        (Find-Call $r "release edit v$v --draft=false --latest") -gt (Find-Call $r "release upload v$v") -and $r.Served.Count -eq 22
}

$r = (Invoke-Case { param($c)
    [IO.File]::WriteAllText((Join-Path $c.Serve "update-manifest.json.sig"), "partial")
    $c.Env["FAKE_GH_STARTER"] = "update-manifest.json.sig"
})[0]
Check "finish_recovers_a_starter_signature" $r { param($r)
    $da = @($r.Log | Where-Object { ($_ -join " ") -like "release delete-asset v$v *" } | ForEach-Object { $_[3] })
    $r.Code -eq 0 -and $r.Signed -and ($da -join ",") -ceq "update-manifest.json.sig" -and
        (Find-Call $r "release delete-asset") -lt (Find-Call $r "release upload v$v") -and
        (Find-Call $r "release edit v$v --draft=false --latest") -gt (Find-Call $r "release upload v$v")
}

$r = (Invoke-Case { param($c) [IO.File]::WriteAllText((Join-Path $c.Serve "update-manifest.json"), "{}") } @(@{ Recover = "nein" }))[0]
Check "finish_keeps_a_half_manifest_without_ja" $r { param($r) Test-Stopped $r "nichts getan" }

$r = (Invoke-Case { param($c) $c.Env["FAKE_GH_FAIL_UPLOAD"] = "1" })[0]
Check "finish_explains_a_failed_upload" $r { param($r)
    $r.Code -ne 0 -and $r.Signed -and $r.Out -like "*Hochladen des Manifests fehlgeschlagen. Skript erneut starten; es bietet an, das halbe Manifest zu l*schen. Nie von Hand ver*ffentlichen.*" -and
        $r.Out -like "*upload boom*" -and (Find-Call $r "release edit") -lt 0 -and @($r.Prompts | Where-Object { $_ -like "Ver*" }).Count -eq 0
}

$r = (Invoke-Case { param($c) } @(@{ Publish = "nein" }))[0]
Check "finish_does_not_publish_without_ja" $r { param($r)
    $r.Code -eq 0 -and $r.Signed -and (Find-Call $r "release upload v$v") -ge 0 -and (Find-Call $r "release edit") -lt 0
}

$rs = Invoke-Case { param($c) } @(@{ Publish = "nein" }, @{})
Check "finish_rerun_after_nein_recovers_and_publishes" $rs { param($rs)
    $r = $rs[1]
    $da = @($r.Log | Where-Object { ($_ -join " ") -like "release delete-asset v$v *" } | ForEach-Object { $_[3] } | Sort-Object)
    $rs[0].Code -eq 0 -and $r.Code -eq 0 -and $r.Signed -and @($r.Log | Where-Object { ($_ -join " ") -like "attestation verify *" }).Count -eq 20 -and
        ($da -join ",") -ceq "update-manifest.json,update-manifest.json.sig" -and
        @($r.Prompts | Where-Object { $_ -like "*dist-release*" }).Count -eq 1 -and
        @($r.Prompts | Where-Object { $_ -like "*Manifest im Entwurf*" }).Count -eq 1 -and
        (Find-Call $r "release delete-asset") -lt (Find-Call $r "release download") -and
        (Find-Call $r "release edit v$v --draft=false --latest") -gt (Find-Call $r "release upload v$v")
}

$rs = Invoke-Case { param($c) } @(@{ Publish = "nein" }, @{ Recover = "nein" })
Check "finish_rerun_keeps_old_signature_without_ja" $rs { param($rs) Test-Stopped $rs[1] "nichts getan" }

$rs = Invoke-Case { param($c) } @(@{ Publish = "nein" }, @{ Local = "nein" })
Check "finish_rerun_keeps_local_files_without_ja" $rs { param($rs)
    (Test-Stopped $rs[1] "dist-release") -and (Find-Call $rs[1] "release view") -lt 0 -and @($rs[1].Prompts | Where-Object { $_ -like "*dist-release*" }).Count -eq 1
}

$r = (Invoke-Case { param($c) } @(@{ TamperOnPublish = "RAK_1.2.3_x64_de-DE.msi" }))[0]
Check "finish_refuses_to_publish_a_changed_asset" $r { param($r)
    $r.Code -ne 0 -and $r.Out -like "*RAK_1.2.3_x64_de-DE.msi im Entwurf hat eine andere SHA-256*" -and $r.Signed -and @($r.Prompts | Where-Object { $_ -like "Ver*" }).Count -eq 1 -and (Find-Call $r "release edit") -lt 0
}

$r = (Invoke-Case { param($c) $c.Env["FAKE_GH_STARTER"] = "sbom-npm.cdx.json" })[0]
Check "finish_refuses_an_incomplete_upload" $r { param($r) (Test-Stopped $r "sbom-npm.cdx.json im Entwurf ist nicht vollst") -and (Find-Call $r "release download") -lt 0 }

$r = (Invoke-Case { param($c)
    # The tag moves to a commit that is not on main (pushed to origin, HEAD at the tag).
    Set-Location $c.Repo
    Invoke-Git checkout -q -b side
    [IO.File]::WriteAllText((Join-Path $c.Repo "evil.txt"), "x")
    Invoke-Git add -A
    Invoke-Git commit -q -m evil
    Invoke-Git tag -f "v$v"
    Invoke-Git push -q -f origin "v$v"
})[0]
Check "finish_refuses_a_tag_not_on_main" $r { param($r) (Test-Stopped $r "nicht auf origin/main") -and (Find-Call $r "release download") -lt 0 }

$r = (Invoke-Case { param($c) Set-Location $c.Repo; Invoke-Git remote set-url origin "https://github.com/someone/remote-army-knife.git" })[0]
Check "finish_refuses_a_foreign_origin" $r { param($r) (Test-Stopped $r "origin zeigt nicht auf") -and $r.Log.Count -eq 0 }

$r = (Invoke-Case { param($c) Set-Location $c.Repo; Invoke-Git tag -f "v$v" "HEAD"; Invoke-Git commit -q --allow-empty -m later })[0]
Check "finish_refuses_head_not_at_tag" $r { param($r) (Test-Stopped $r "HEAD") -and $r.Log.Count -eq 0 }

$r = (Invoke-Case { param($c) [IO.File]::WriteAllText($c.Log + ".published", "") })[0]
Check "finish_refuses_a_published_release" $r { param($r) (Test-Stopped $r "kein Entwurf") -and (Find-Call $r "release download") -lt 0 }

$r = (Invoke-Case { param($c) } @(@{ SignFails = $true }))[0]
Check "finish_stops_when_signing_fails" $r { param($r) Test-Stopped $r "Signieren" }

$r = (Invoke-Case { param($c) [IO.File]::WriteAllText((Join-Path $c.Serve "extra.exe"), "x") })[0]
Check "finish_refuses_a_wrong_file_set" $r { param($r) (Test-Stopped $r "nicht genau die 20") -and (Find-Call $r "release download") -lt 0 }

$r = (Invoke-Case { param($c) Remove-Item (Join-Path $c.Serve "sbom-npm.cdx.json") })[0]
Check "finish_refuses_a_missing_file" $r { param($r) (Test-Stopped $r "nicht genau die 20") -and (Find-Call $r "release download") -lt 0 }

$r = (Invoke-Case { param($c)
    Remove-Item (Join-Path $c.Serve "sbom-rust-arm64.cdx.json")
    [IO.File]::WriteAllText((Join-Path $c.Serve "update-manifest.json"), "{}")
})[0]
Check "finish_refuses_a_manifest_with_a_missing_file" $r { param($r) (Test-Stopped $r "nicht genau die 20") -and (Find-Call $r "release download") -lt 0 }

$r = (Invoke-Case { param($c) [IO.File]::WriteAllText((Join-Path $c.Repo "dirty.txt"), "x") })[0]
Check "finish_refuses_a_dirty_tree" $r { param($r) (Test-Stopped $r "nicht sauber") -and $r.Log.Count -eq 0 }

$r = (Invoke-Case { param($c)
    $d = Join-Path $c.Repo "dist-release\1.2.3"; New-Item -ItemType Directory $d | Out-Null
    [IO.File]::WriteAllText((Join-Path $d "old.msi"), "old")
})[0]
Check "finish_refuses_unknown_local_files" $r { param($r)
    (Test-Stopped $r "nicht leer") -and (Find-Call $r "release download") -lt 0 -and $r.Prompts.Count -eq 0
}

$r = (Invoke-Case { param($c)
    $d = Join-Path $c.Repo "dist-release\1.2.3-arm64"; New-Item -ItemType Directory $d | Out-Null
    [IO.File]::WriteAllText((Join-Path $d "RAK_1.2.3_universal.dmg"), "old")
})[0]
Check "finish_refuses_foreign_files_in_the_arm64_folder" $r { param($r)
    (Test-Stopped $r "nicht leer") -and (Find-Call $r "release download") -lt 0 -and $r.Prompts.Count -eq 0
}

$r = (Invoke-Case { param($c)
    # An interrupted download: all 20 files (and a stray manifest) are still in the x64 folder.
    $d = Join-Path $c.Repo "dist-release\1.2.3"; New-Item -ItemType Directory $d | Out-Null
    foreach ($f in Get-ChildItem $c.Serve) { Copy-Item $f.FullName $d }
})[0]
Check "finish_cleans_an_interrupted_download" $r { param($r)
    $r.Code -eq 0 -and $r.Signed -and @($r.Prompts | Where-Object { $_ -like "*dist-release*" }).Count -eq 1 -and
        $r.Out -notlike "*Fremdes*" -and (Find-Call $r "release edit v$v --draft=false --latest") -ge 0
}

if ($failures -gt 0) { Write-Host "$failures failed"; exit 1 }
Write-Host "all passed"
