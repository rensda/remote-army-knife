// Tests for release-finish.mjs with a fake `gh` (no GitHub, no rak-sign, no key).
// Each case builds a throwaway git repo whose origin URL is the real GitHub URL, redirected
// by url.<bare>.insteadOf to a local bare repo, serves a fake draft from a temp folder and
// calls finish() once or several times. `gh` is a Node script given as the command prefix;
// the sign step and the answers are injected. Runs on Windows, macOS and Linux.
// Run: node scripts/test-release-finish.mjs
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FinishError, finish } from "./release-finish.mjs";

const v = "1.2.3";
const githubUrl = "https://github.com/rensda/remote-army-knife.git";
let failures = 0;

// The fake gh: logs every call as one JSON line, serves the draft from FAKE_GH_SERVE.
const fakeGh = String.raw`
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
`;

function git(cwd, ...args) {
  const r = spawnSync("git", args, { cwd, encoding: "utf8" });
  if (r.status !== 0) throw new Error(`git ${args.join(" ")} failed: ${r.stderr}`);
  return r.stdout.trim();
}

const sha256 = (b) => createHash("sha256").update(b).digest("hex");

function flipFirstByte(file) {
  const b = readFileSync(file);
  b[0] ^= 1;
  writeFileSync(file, b);
}

function newDraft(serve) {
  mkdirSync(serve);
  const langs = ["en-US", "de-DE", "fr-FR", "es-ES", "it-IT"];
  const win = [...langs.map((l) => `RAK_${v}_x64_${l}.msi`), `RAK_${v}_x64_portable.zip`, "sbom-rust.cdx.json", "sbom-npm.cdx.json"];
  const arm = [...langs.map((l) => `RAK_${v}_arm64_${l}.msi`), `RAK_${v}_arm64_portable.zip`, "sbom-rust-arm64.cdx.json"];
  const mac = [`RAK_${v}_arm64.dmg`, "sbom-rust-macos.cdx.json"];
  const linux = [`RAK_${v}_x64.AppImage`, `RAK_${v}_x64.deb`, "sbom-rust-linux.cdx.json"];
  for (const n of [...win, ...arm, ...mac, ...linux]) writeFileSync(join(serve, n), `content of ${n}\n`);
  const sums = (names) =>
    [...names]
      .sort()
      .map((n) => `${sha256(readFileSync(join(serve, n)))}  ${n}`)
      .join("\n") + "\n";
  writeFileSync(join(serve, "SHA256SUMS.txt"), sums(win));
  writeFileSync(join(serve, "SHA256SUMS-arm64.txt"), sums(arm));
  writeFileSync(join(serve, "SHA256SUMS-macos.txt"), sums(mac));
  writeFileSync(join(serve, "SHA256SUMS-linux.txt"), sums(linux));
}

const ENV_KEYS = [
  "FAKE_GH_LOG",
  "FAKE_GH_SERVE",
  "FAKE_GH_SHA",
  "FAKE_GH_FAIL_ATTEST",
  "FAKE_GH_STARTER",
  "FAKE_GH_TAGNAME",
  "FAKE_GH_FAIL_UPLOAD",
];

/**
 * prepare(ctx) changes the repo, the served draft or ctx.env before the runs.
 * Each run: { publish: "ja", recover: "ja", local: "ja", tamperOnPublish: "<served name>", signFails: false }.
 * Returns one result per run: { code, log (this run's gh calls), signed, out, prompts, served }.
 */
async function runCase(prepare, runs = [{}]) {
  const tmp = mkdtempSync(join(tmpdir(), "rak-finish-"));
  const origin = join(tmp, "origin.git"),
    repo = join(tmp, "repo"),
    serve = join(tmp, "serve"),
    log = join(tmp, "gh.log");
  const ghScript = join(tmp, "fake-gh.cjs");
  const saved = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));
  try {
    writeFileSync(ghScript, fakeGh);
    writeFileSync(log, "");
    mkdirSync(repo);
    git(tmp, "init", "-q", "--bare", origin);
    git(repo, "init", "-q", "-b", "main");
    git(repo, "config", "user.email", "t@example.invalid");
    git(repo, "config", "user.name", "t");
    git(repo, "config", "core.autocrlf", "false");
    git(repo, "config", `url.${origin.replaceAll("\\", "/")}.insteadOf`, githubUrl);
    writeFileSync(join(repo, ".gitignore"), "dist-release/\n");
    writeFileSync(join(repo, "README"), "x\n");
    git(repo, "add", "-A");
    git(repo, "commit", "-q", "-m", "init");
    git(repo, "remote", "add", "origin", githubUrl);
    git(repo, "push", "-q", "origin", "main");
    git(repo, "tag", `v${v}`);
    git(repo, "push", "-q", "origin", `v${v}`);
    newDraft(serve);
    const ctx = { repo, serve, log, env: {} };
    prepare(ctx);
    const sha = git(repo, "rev-parse", `v${v}^{commit}`);
    Object.assign(process.env, { FAKE_GH_LOG: log, FAKE_GH_SERVE: serve, FAKE_GH_SHA: sha });
    for (const k of ["FAKE_GH_FAIL_ATTEST", "FAKE_GH_STARTER", "FAKE_GH_TAGNAME", "FAKE_GH_FAIL_UPLOAD"]) {
      if (ctx.env[k]) process.env[k] = ctx.env[k];
      else delete process.env[k];
    }
    const results = [];
    for (const run of runs) {
      const a = { publish: "ja", recover: "ja", local: "ja", tamperOnPublish: "", signFails: false, ...run };
      const before = readFileSync(log, "utf8").split("\n").filter(Boolean).length;
      const out = [];
      const prompts = [];
      let signed = false;
      let code = 0;
      try {
        await finish({
          version: v,
          root: repo,
          gh: [process.execPath, ghScript],
          log: (line) => out.push(line),
          ask: async (q) => {
            prompts.push(q);
            if (q.includes("Manifest im Entwurf")) return a.recover;
            if (q.includes("dist-release")) return a.local;
            if (a.tamperOnPublish) flipFirstByte(join(serve, a.tamperOnPublish));
            return a.publish;
          },
          sign: (ver) => {
            if (a.signFails) return 3;
            signed = true;
            writeFileSync(join(repo, "dist-release", ver, "update-manifest.json"), String(Math.random()));
            writeFileSync(join(repo, "dist-release", ver, "update-manifest.json.sig"), "sig");
            return 0;
          },
        });
      } catch (e) {
        if (!(e instanceof FinishError)) throw e;
        out.push(`FEHLER: ${e.message}`);
        code = 1;
      }
      const calls = readFileSync(log, "utf8")
        .split("\n")
        .filter(Boolean)
        .slice(before)
        .map((l) => JSON.parse(l));
      results.push({ code, log: calls, signed, out: out.join("\n"), prompts, served: readdirSync(serve) });
    }
    return results;
  } finally {
    for (const [k, val] of Object.entries(saved)) {
      if (val === undefined) delete process.env[k];
      else process.env[k] = val;
    }
    rmSync(tmp, { recursive: true, force: true });
  }
}

const findCall = (r, prefix) => r.log.findIndex((c) => c.join(" ").startsWith(prefix));
const calls = (r, pattern) => r.log.filter((c) => pattern.test(c.join(" ")));

function check(name, r, ok) {
  if (ok(r)) {
    console.log(`ok   ${name}`);
    return;
  }
  console.log(`FAIL ${name}`);
  for (const x of Array.isArray(r) ? r : [r]) {
    console.log(`  --- run (exit ${x.code}), prompts: ${x.prompts.join(" | ")}`);
    for (const c of x.log) console.log(`  gh ${c.join(" ")}`);
    console.log(x.out);
  }
  failures++;
}

/** A run that stopped before signing, uploading and publishing, with the expected message. */
function stopped(r, msg) {
  return (
    r.code !== 0 &&
    r.out.includes(msg) &&
    !r.signed &&
    findCall(r, "release upload") < 0 &&
    findCall(r, "release edit") < 0 &&
    findCall(r, "release delete-asset") < 0
  );
}

const noop = () => {};
let r, rs;

[r] = await runCase(noop);
check("finish_publishes_24_files", r, (r) => {
  const up = findCall(r, `release upload v${v}`);
  const ed = findCall(r, `release edit v${v} --draft=false --latest`);
  const verifies = calls(r, /^attestation verify /);
  const dl = r.log[findCall(r, `release download v${v}`)].join(" ");
  return (
    r.code === 0 &&
    r.signed &&
    up >= 0 &&
    ed > up &&
    verifies.length === 24 &&
    (dl.match(/--pattern /g) ?? []).length === 24 &&
    r.out.includes("alle 20 Dateien passen") &&
    r.served.length === 26 &&
    r.served.includes("update-manifest.json") &&
    r.served.includes("update-manifest.json.sig") &&
    r.out.includes("Zeile „DMG SHA-256“ im Log des Jobs build-macos des Release-Laufs") &&
    r.out.includes("„AppImage SHA-256“ und „deb SHA-256“ im Log des Jobs build-linux") &&
    r.out.includes(`${sha256(`content of RAK_${v}_x64.AppImage\n`)}  RAK_${v}_x64.AppImage`) &&
    verifies.every((c) => {
      const s = c.join(" ");
      return (
        s.includes("--signer-workflow rensda/remote-army-knife/.github/workflows/release.yml") &&
        s.includes("--source-ref refs/tags/v1.2.3") &&
        s.includes("--repo rensda/remote-army-knife") &&
        /--source-digest [0-9a-f]{40}/.test(s) &&
        s.includes("--deny-self-hosted-runners")
      );
    })
  );
});

[r] = await runCase((c) => {
  c.env.FAKE_GH_FAIL_ATTEST = "RAK_1.2.3_x64_fr-FR.msi";
});
check("finish_stops_when_attestation_fails", r, (r) => stopped(r, "Attestation von RAK_1.2.3_x64_fr-FR.msi"));

[r] = await runCase((c) => flipFirstByte(join(c.serve, "RAK_1.2.3_arm64.dmg")));
check("finish_refuses_a_hash_mismatch", r, (r) => stopped(r, "SHA-256 von RAK_1.2.3_arm64.dmg"));

[r] = await runCase((c) => flipFirstByte(join(c.serve, "RAK_1.2.3_arm64_it-IT.msi")));
check("finish_refuses_an_arm64_hash_mismatch", r, (r) => stopped(r, "SHA-256 von RAK_1.2.3_arm64_it-IT.msi"));

[r] = await runCase((c) => writeFileSync(join(c.serve, "RAK_1.2.3_universal.dmg"), "x"));
check("finish_stops_on_a_universal_dmg", r, (r) => stopped(r, "nicht genau die 24") && findCall(r, "release download") < 0);

[r] = await runCase((c) => writeFileSync(join(c.serve, "update-manifest.json"), "{}"));
check("finish_recovers_a_half_uploaded_manifest", r, (r) => {
  const da = calls(r, new RegExp(`^release delete-asset v${v} `)).map((c) => c[3]);
  return (
    r.code === 0 &&
    r.signed &&
    da.join(",") === "update-manifest.json" &&
    r.prompts.filter((p) => p === "Altes oder halbes Manifest im Entwurf löschen und neu signieren? (ja/nein)").length === 1 &&
    findCall(r, "release delete-asset") < findCall(r, `release upload v${v}`) &&
    findCall(r, "release delete-asset") < findCall(r, "release download") &&
    findCall(r, `release edit v${v} --draft=false --latest`) > findCall(r, `release upload v${v}`) &&
    r.served.length === 26
  );
});

[r] = await runCase((c) => {
  writeFileSync(join(c.serve, "update-manifest.json.sig"), "partial");
  c.env.FAKE_GH_STARTER = "update-manifest.json.sig";
});
check("finish_recovers_a_starter_signature", r, (r) => {
  const da = calls(r, new RegExp(`^release delete-asset v${v} `)).map((c) => c[3]);
  return (
    r.code === 0 &&
    r.signed &&
    da.join(",") === "update-manifest.json.sig" &&
    findCall(r, "release delete-asset") < findCall(r, `release upload v${v}`) &&
    findCall(r, `release edit v${v} --draft=false --latest`) > findCall(r, `release upload v${v}`)
  );
});

[r] = await runCase((c) => writeFileSync(join(c.serve, "update-manifest.json"), "{}"), [{ recover: "nein" }]);
check("finish_keeps_a_half_manifest_without_ja", r, (r) => stopped(r, "nichts getan"));

[r] = await runCase((c) => {
  c.env.FAKE_GH_FAIL_UPLOAD = "1";
});
check(
  "finish_explains_a_failed_upload",
  r,
  (r) =>
    r.code !== 0 &&
    r.signed &&
    r.out.includes(
      "Hochladen des Manifests fehlgeschlagen. Erneut starten (auf GitHub: Re-run failed jobs); ein halbes Manifest wird dabei gelöscht. Nie von Hand veröffentlichen.",
    ) &&
    r.out.includes("upload boom") &&
    findCall(r, "release edit") < 0 &&
    r.prompts.filter((p) => p.startsWith("Ver")).length === 0,
);

[r] = await runCase(noop, [{ publish: "nein" }]);
check(
  "finish_does_not_publish_without_ja",
  r,
  (r) => r.code === 0 && r.signed && findCall(r, `release upload v${v}`) >= 0 && findCall(r, "release edit") < 0,
);

rs = await runCase(noop, [{ publish: "nein" }, {}]);
check("finish_rerun_after_nein_recovers_and_publishes", rs, (rs) => {
  const r = rs[1];
  const da = calls(r, new RegExp(`^release delete-asset v${v} `))
    .map((c) => c[3])
    .sort();
  return (
    rs[0].code === 0 &&
    r.code === 0 &&
    r.signed &&
    calls(r, /^attestation verify /).length === 24 &&
    da.join(",") === "update-manifest.json,update-manifest.json.sig" &&
    r.prompts.filter((p) => p.includes("dist-release")).length === 1 &&
    r.prompts.filter((p) => p.includes("Manifest im Entwurf")).length === 1 &&
    findCall(r, "release delete-asset") < findCall(r, "release download") &&
    findCall(r, `release edit v${v} --draft=false --latest`) > findCall(r, `release upload v${v}`)
  );
});

rs = await runCase(noop, [{ publish: "nein" }, { recover: "nein" }]);
check("finish_rerun_keeps_old_signature_without_ja", rs, (rs) => stopped(rs[1], "nichts getan"));

rs = await runCase(noop, [{ publish: "nein" }, { local: "nein" }]);
check(
  "finish_rerun_keeps_local_files_without_ja",
  rs,
  (rs) =>
    stopped(rs[1], "dist-release") &&
    findCall(rs[1], "release view") < 0 &&
    rs[1].prompts.filter((p) => p.includes("dist-release")).length === 1,
);

[r] = await runCase(noop, [{ tamperOnPublish: "RAK_1.2.3_x64_de-DE.msi" }]);
check(
  "finish_refuses_to_publish_a_changed_asset",
  r,
  (r) =>
    r.code !== 0 &&
    r.out.includes("RAK_1.2.3_x64_de-DE.msi im Entwurf hat eine andere SHA-256") &&
    r.signed &&
    r.prompts.filter((p) => p.startsWith("Ver")).length === 1 &&
    findCall(r, "release edit") < 0,
);

[r] = await runCase((c) => {
  c.env.FAKE_GH_STARTER = "sbom-npm.cdx.json";
});
check(
  "finish_refuses_an_incomplete_upload",
  r,
  (r) => stopped(r, "sbom-npm.cdx.json im Entwurf ist nicht vollständig") && findCall(r, "release download") < 0,
);

[r] = await runCase((c) => {
  // The tag moves to a commit that is not on main (pushed to origin, HEAD at the tag).
  git(c.repo, "checkout", "-q", "-b", "side");
  writeFileSync(join(c.repo, "evil.txt"), "x");
  git(c.repo, "add", "-A");
  git(c.repo, "commit", "-q", "-m", "evil");
  git(c.repo, "tag", "-f", `v${v}`);
  git(c.repo, "push", "-q", "-f", "origin", `v${v}`);
});
check("finish_refuses_a_tag_not_on_main", r, (r) => stopped(r, "nicht auf origin/main") && findCall(r, "release download") < 0);

[r] = await runCase((c) => git(c.repo, "remote", "set-url", "origin", "https://github.com/someone/remote-army-knife.git"));
check("finish_refuses_a_foreign_origin", r, (r) => stopped(r, "origin zeigt nicht auf") && r.log.length === 0);

[r] = await runCase((c) => {
  git(c.repo, "tag", "-f", `v${v}`, "HEAD");
  git(c.repo, "commit", "-q", "--allow-empty", "-m", "later");
});
check("finish_refuses_head_not_at_tag", r, (r) => stopped(r, "HEAD") && r.log.length === 0);

[r] = await runCase((c) => writeFileSync(`${c.log}.published`, ""));
check("finish_refuses_a_published_release", r, (r) => stopped(r, "kein Entwurf") && findCall(r, "release download") < 0);

[r] = await runCase(noop, [{ signFails: true }]);
check("finish_stops_when_signing_fails", r, (r) => stopped(r, "Signieren"));

[r] = await runCase((c) => writeFileSync(join(c.serve, "extra.exe"), "x"));
check("finish_refuses_a_wrong_file_set", r, (r) => stopped(r, "nicht genau die 24") && findCall(r, "release download") < 0);

[r] = await runCase((c) => rmSync(join(c.serve, "sbom-npm.cdx.json")));
check("finish_refuses_a_missing_file", r, (r) => stopped(r, "nicht genau die 24") && findCall(r, "release download") < 0);

[r] = await runCase((c) => {
  rmSync(join(c.serve, "sbom-rust-arm64.cdx.json"));
  writeFileSync(join(c.serve, "update-manifest.json"), "{}");
});
check("finish_refuses_a_manifest_with_a_missing_file", r, (r) => stopped(r, "nicht genau die 24") && findCall(r, "release download") < 0);

[r] = await runCase((c) => writeFileSync(join(c.repo, "dirty.txt"), "x"));
check("finish_refuses_a_dirty_tree", r, (r) => stopped(r, "nicht sauber") && r.log.length === 0);

[r] = await runCase((c) => {
  const d = join(c.repo, "dist-release", "1.2.3");
  mkdirSync(d, { recursive: true });
  writeFileSync(join(d, "old.msi"), "old");
});
check(
  "finish_refuses_unknown_local_files",
  r,
  (r) => stopped(r, "nicht leer") && findCall(r, "release download") < 0 && r.prompts.length === 0,
);

[r] = await runCase((c) => {
  const d = join(c.repo, "dist-release", "1.2.3-arm64");
  mkdirSync(d, { recursive: true });
  writeFileSync(join(d, "RAK_1.2.3_universal.dmg"), "old");
});
check(
  "finish_refuses_foreign_files_in_the_arm64_folder",
  r,
  (r) => stopped(r, "nicht leer") && findCall(r, "release download") < 0 && r.prompts.length === 0,
);

[r] = await runCase((c) => {
  const d = join(c.repo, "dist-release", "1.2.3-linux");
  mkdirSync(d, { recursive: true });
  writeFileSync(join(d, "RAK_1.2.3_arm64.AppImage"), "old");
});
check(
  "finish_refuses_foreign_files_in_the_linux_folder",
  r,
  (r) => stopped(r, "nicht leer") && findCall(r, "release download") < 0 && r.prompts.length === 0,
);

[r] = await runCase((c) => flipFirstByte(join(c.serve, "RAK_1.2.3_x64.deb")));
check("finish_refuses_a_linux_hash_mismatch", r, (r) => stopped(r, "SHA-256 von RAK_1.2.3_x64.deb"));

[r] = await runCase((c) => rmSync(join(c.serve, "RAK_1.2.3_x64.AppImage")));
check("finish_refuses_a_missing_appimage", r, (r) => stopped(r, "nicht genau die 24") && findCall(r, "release download") < 0);

[r] = await runCase((c) => {
  // An interrupted download: all 24 files (and a stray manifest) are still in the x64 folder.
  const d = join(c.repo, "dist-release", "1.2.3");
  mkdirSync(d, { recursive: true });
  for (const n of readdirSync(c.serve)) copyFileSync(join(c.serve, n), join(d, n));
});
check(
  "finish_cleans_an_interrupted_download",
  r,
  (r) =>
    r.code === 0 &&
    r.signed &&
    r.prompts.filter((p) => p.includes("dist-release")).length === 1 &&
    !r.out.includes("Fremdes") &&
    findCall(r, `release edit v${v} --draft=false --latest`) >= 0,
);

// The command line rejects a version that is not X.Y.Z before touching anything.
{
  const out = [];
  let msg = "";
  try {
    await finish({ version: "1.2", root: tmpdir(), gh: ["false"], log: (l) => out.push(l), ask: async () => "ja", sign: () => 0 });
  } catch (e) {
    msg = e instanceof FinishError ? e.message : `unexpected ${e}`;
  }
  check("finish_refuses_a_bad_version", { code: msg ? 1 : 0, log: [], prompts: [], out: msg }, (r) =>
    r.out.includes("Version muss X.Y.Z sein"),
  );
}

if (failures > 0) {
  console.log(`${failures} failed`);
  process.exit(1);
}
console.log("all passed");
