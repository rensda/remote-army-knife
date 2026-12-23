// Finishes a release that GitHub Actions (release.yml) built, attested and left as a DRAFT.
// EMERGENCY PATH: normally release-publish.yml signs and publishes after the maintainer's
// approval on GitHub (scripts/release-ci.mjs). This script does the same on the maintainer's
// Mac or Windows PC, with the key file there, for when GitHub's way cannot be used.
// It also holds the checks both ways share: checkDraft (steps 1 to 5), signDraft (sign and
// upload) and publishDraft (compare once more, publish). finish() is the three in a row.
//   1. origin is the GitHub repo, clean tree, HEAD at tag v<v>, the tag on origin is the
//      same commit, and that commit is on origin/main
//   2. the draft holds exactly the 24 expected files, all fully uploaded. A manifest (or
//      half of it, in any upload state) left by an earlier run is deleted after a question.
//   3. download to dist-release/<v>/ (Windows x64), dist-release/<v>-arm64/ (Windows ARM64),
//      dist-release/<v>-macos/ (macOS arm64) and dist-release/<v>-linux/ (Linux x64). A
//      previous download of this version is deleted after a question.
//   4. gh attestation verify for every file: repo, release.yml, refs/tags/v<v>, tag commit
//   5. re-hash every file against SHA256SUMS.txt / SHA256SUMS-arm64.txt / SHA256SUMS-macos.txt
//      / SHA256SUMS-linux.txt
//   6. show the release run and the DMG, AppImage and .deb SHA-256, then run rak-sign
//      (password typed here)
//   7. upload update-manifest.json(.sig); publish only after "ja", and only if every asset
//      in the draft still has the SHA-256 checked here
// Stops at the first problem. Never publish a draft by hand: re-run this script instead.
// Run: npm run release:finish -- <v>   (or: node scripts/release-finish.mjs <v>)
// Tests call finish() with a fake gh, sign step and answers (scripts/test-release-finish.mjs).
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { fileURLToPath } from "node:url";

export const REPO = "rensda/remote-army-knife";
const SIGNER_WORKFLOW = `${REPO}/.github/workflows/release.yml`;
export const MANIFEST_FILES = ["update-manifest.json", "update-manifest.json.sig"];
const LANGS = ["en-US", "de-DE", "fr-FR", "es-ES", "it-IT"];

export class FinishError extends Error {}

const stop = (msg) => {
  throw new FinishError(msg);
};

/** Same names, compared case-sensitively, ignoring order. */
function sameSet(actual, expected) {
  const a = [...actual].sort();
  const e = [...expected].sort();
  return a.length === e.length && a.every((x, i) => x === e[i]);
}

/** Runs a native tool; returns its exit code, stdout lines and stderr text. Never throws. */
export function runTool(cmd, args, cwd) {
  const r = spawnSync(cmd[0], [...cmd.slice(1), ...args], { cwd, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (r.error) return { code: -1, out: [], err: r.error.message, text: r.error.message };
  const out = (r.stdout ?? "").split(/\r?\n/).filter((l) => l !== "");
  const err = (r.stderr ?? "").trim();
  return { code: r.status ?? -1, out, err, text: `${out.join("\n")}\n${err}`.trim() };
}

const names = (draft) => (draft.assets ?? []).map((a) => String(a.name));

const sha256File = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");

/** Asks on this terminal. A fresh interface per question, so rak-sign gets the terminal after. */
async function askTerminal(question) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    return await rl.question(`${question} `);
  } finally {
    rl.close();
  }
}

/** rak-sign reads the password and its "ja" from this terminal: no capture, no redirection. */
function signWithRakSign(root) {
  return (version) => {
    const r = spawnSync("cargo", ["run", "--release", "-p", "rak-sign", "--", "sign", version], { cwd: root, stdio: "inherit" });
    return r.error ? -1 : (r.status ?? -1);
  };
}

/** Refuses anything but a plain X.Y.Z. */
export function checkVersion(version) {
  if (!/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/.test(version ?? "")) {
    stop(`Version muss X.Y.Z sein, nicht '${version}'`);
  }
}

/**
 * Checks where the draft comes from and every file in it; changes nothing on GitHub except
 * deleting an old or half manifest (after a question).
 * options: { version, root?, gh? (command prefix), log?, ask? (async, gets the question),
 * withManifest? (the draft must already hold the manifest and its signature: 26 files, and
 * nothing is deleted) }. Throws FinishError at the first problem.
 * Returns the context signDraft and publishDraft need; its `verified` maps each file name to
 * the SHA-256 checked here, `filePath(name)` is the downloaded copy.
 */
export async function checkDraft(options) {
  const version = options.version;
  checkVersion(version);
  const root = resolve(options.root ?? join(dirname(fileURLToPath(import.meta.url)), ".."));
  const gh = options.gh ?? ["gh"];
  const log = options.log ?? ((line) => console.log(line));
  const ask = options.ask ?? askTerminal;
  const yes = async (question) => (await ask(question)) === "ja";

  const tool = (cmd, args) => runTool(cmd, args, root);
  const checked = (what, cmd, args) => {
    const r = tool(cmd, args);
    if (r.code !== 0) stop(`${what} fehlgeschlagen (exit ${r.code}):\n${r.text}`);
    return r;
  };
  const git = ["git"];

  const tag = `v${version}`;
  // The exact draft contents. Names are compared case-sensitively.
  const winFiles = [
    ...LANGS.map((l) => `RAK_${version}_x64_${l}.msi`),
    `RAK_${version}_x64_portable.zip`,
    "sbom-rust.cdx.json",
    "sbom-npm.cdx.json",
    "SHA256SUMS.txt",
  ];
  const armFiles = [
    ...LANGS.map((l) => `RAK_${version}_arm64_${l}.msi`),
    `RAK_${version}_arm64_portable.zip`,
    "sbom-rust-arm64.cdx.json",
    "SHA256SUMS-arm64.txt",
  ];
  const macFiles = [`RAK_${version}_arm64.dmg`, "sbom-rust-macos.cdx.json", "SHA256SUMS-macos.txt"];
  const linuxFiles = [`RAK_${version}_x64.AppImage`, `RAK_${version}_x64.deb`, "sbom-rust-linux.cdx.json", "SHA256SUMS-linux.txt"];
  const allFiles = [...winFiles, ...armFiles, ...macFiles, ...linuxFiles];
  const draftFiles = options.withManifest ? [...allFiles, ...MANIFEST_FILES] : allFiles;

  // --- 1. provenance of the local checkout -----------------------------------------
  log(`==> Arbeitskopie und Tag ${tag}`);
  // The configured URL, not `git remote get-url` (that expands url.*.insteadOf, which the
  // tests use to point the real URL at a local repo; a rewrite in the maintainer's own git
  // config is trusted like the rest of this computer).
  const url = tool(git, ["config", "--get", "remote.origin.url"]).out.join("");
  if (!/^(https:\/\/github\.com\/|git@github\.com:|ssh:\/\/git@github\.com\/)rensda\/remote-army-knife(\.git)?$/.test(url)) {
    stop(`origin zeigt nicht auf github.com/${REPO}, sondern auf '${url}'`);
  }
  const dirty = checked("git status", git, ["status", "--porcelain"]);
  if (dirty.out.join("")) stop(`Arbeitskopie nicht sauber:\n${dirty.out.join("\n")}`);

  const local = tool(git, ["rev-parse", "--verify", "--quiet", `refs/tags/${tag}^{commit}`]);
  if (local.code !== 0 || local.out.length === 0) stop(`Tag ${tag} gibt es lokal nicht`);
  const commit = local.out[0].trim();
  const head = checked("git rev-parse HEAD", git, ["rev-parse", "HEAD"]).out[0].trim();
  if (head !== commit) stop(`HEAD (${head}) steht nicht auf ${tag} (${commit})`);

  checked("git fetch origin", git, ["fetch", "--no-tags", "origin"]);
  // The tag on origin must point at the same commit (peeled value for an annotated tag).
  const remote = checked("git ls-remote", git, ["ls-remote", "--tags", "origin", `refs/tags/${tag}`, `refs/tags/${tag}^{}`]);
  const refs = new Map();
  for (const line of remote.out) {
    const m = /^([0-9a-f]{40,64})\s+(\S+)$/.exec(line);
    if (m) refs.set(m[2], m[1]);
  }
  const remoteCommit = refs.get(`refs/tags/${tag}^{}`) ?? refs.get(`refs/tags/${tag}`);
  if (!remoteCommit) stop(`Tag ${tag} gibt es auf origin nicht`);
  if (remoteCommit !== commit) stop(`Tag ${tag} zeigt auf origin auf ${remoteCommit}, lokal auf ${commit}`);

  if (tool(git, ["merge-base", "--is-ancestor", commit, "refs/remotes/origin/main"]).code !== 0) {
    stop(`Tag-Commit ${commit} liegt nicht auf origin/main`);
  }
  log(`    ${tag} = ${commit}, liegt auf origin/main`);

  // --- 2. local folders --------------------------------------------------------------
  // Only a previous download of this version (or a part of it) may be there; it is deleted
  // after a question. Anything else stops: nothing from an old local build gets mixed in.
  const winDir = join(root, "dist-release", version);
  const armDir = join(root, "dist-release", `${version}-arm64`);
  const macDir = join(root, "dist-release", `${version}-macos`);
  const linuxDir = join(root, "dist-release", `${version}-linux`);
  const folders = [
    // all 24 land here first, then the ARM64, macOS and Linux files move out
    { dir: winDir, label: `dist-release/${version}`, allowed: [...allFiles, ...MANIFEST_FILES] },
    { dir: armDir, label: `dist-release/${version}-arm64`, allowed: armFiles },
    { dir: macDir, label: `dist-release/${version}-macos`, allowed: macFiles },
    { dir: linuxDir, label: `dist-release/${version}-linux`, allowed: linuxFiles },
  ];
  let known = true;
  const list = [];
  for (const f of folders) {
    if (!existsSync(f.dir)) continue;
    for (const name of readdirSync(f.dir)) {
      list.push(`${f.label}/${name}`);
      if (statSync(join(f.dir, name)).isDirectory() || !f.allowed.includes(name)) known = false;
    }
  }
  if (list.length > 0) {
    if (!known) {
      stop(
        `dist-release/${version}(-arm64, -macos, -linux) ist nicht leer und enthält Fremdes:\n  ${list.join("\n  ")}\nOrdner prüfen, löschen und neu starten.`,
      );
    }
    log(`Ein früherer Download von ${tag} liegt noch da:\n  ${list.join("\n  ")}`);
    if (!(await yes("Diese Dateien in dist-release löschen und neu herunterladen? (ja/nein)"))) {
      stop(`dist-release/${version} nicht gelöscht; nichts getan`);
    }
    for (const d of [winDir, armDir, macDir, linuxDir]) rmSync(d, { recursive: true, force: true });
  }

  // --- 3. the draft ------------------------------------------------------------------
  // A manifest asset may be half uploaded (an earlier upload failed): with allowHalfManifest
  // only those two names may be in any state; every release file must be fully uploaded.
  const getDraft = (allowHalfManifest = false) => {
    const r = checked("gh release view", gh, ["release", "view", tag, "--repo", REPO, "--json", "tagName,isDraft,url,assets"]);
    let d;
    try {
      d = JSON.parse(r.out.join("\n"));
    } catch {
      stop("Antwort von gh release view nicht lesbar");
    }
    if (d.tagName !== tag) stop(`Release-Tag ist '${d.tagName}', nicht ${tag}`);
    if (d.isDraft !== true) stop(`${tag} ist kein Entwurf (schon veröffentlicht?)`);
    for (const a of d.assets ?? []) {
      if (allowHalfManifest && MANIFEST_FILES.includes(String(a.name))) continue;
      if (a.state !== "uploaded") stop(`${a.name} im Entwurf ist nicht vollständig hochgeladen (state '${a.state}')`);
    }
    return d;
  };

  log(`==> Entwurf ${tag}`);
  let draft = getDraft(!options.withManifest);
  let draftNames = names(draft);
  const oldManifest = draftNames.filter((n) => MANIFEST_FILES.includes(n));
  if (
    !options.withManifest &&
    oldManifest.length > 0 &&
    sameSet(
      draftNames.filter((n) => !MANIFEST_FILES.includes(n)),
      allFiles,
    )
  ) {
    // An earlier run uploaded the manifest (or part of it) and stopped: answer "nein", an
    // error, or a failed upload. Whatever state it is in, it is deleted and signed again.
    log(`Der Entwurf enthält schon ${oldManifest.join(" und ")} von einem früheren Lauf.`);
    if (!(await yes("Altes oder halbes Manifest im Entwurf löschen und neu signieren? (ja/nein)"))) {
      stop("altes Manifest nicht gelöscht; nichts getan. Nie von Hand veröffentlichen.");
    }
    for (const n of oldManifest) {
      checked(`gh release delete-asset ${n}`, gh, ["release", "delete-asset", tag, n, "--repo", REPO, "--yes"]);
    }
    draft = getDraft();
    draftNames = names(draft);
  }
  if (!sameSet(draftNames, draftFiles)) {
    stop(`Der Entwurf hat nicht genau die ${draftFiles.length} erwarteten Dateien:\n  ${[...draftNames].sort().join("\n  ")}`);
  }

  // --- 4. download ------------------------------------------------------------------
  log(`==> Herunterladen nach ${winDir}`);
  for (const d of [winDir, armDir, macDir, linuxDir]) mkdirSync(d, { recursive: true });
  checked("gh release download", gh, [
    "release",
    "download",
    tag,
    "--repo",
    REPO,
    "--dir",
    winDir,
    ...draftFiles.flatMap((n) => ["--pattern", n]),
  ]);
  const got = readdirSync(winDir);
  if (got.some((n) => statSync(join(winDir, n)).isDirectory()) || !sameSet(got, draftFiles)) {
    stop(`Heruntergeladen wurde nicht genau die ${draftFiles.length} erwarteten Dateien:\n  ${[...got].sort().join("\n  ")}`);
  }
  for (const n of armFiles) renameSync(join(winDir, n), join(armDir, n));
  for (const n of macFiles) renameSync(join(winDir, n), join(macDir, n));
  for (const n of linuxFiles) renameSync(join(winDir, n), join(linuxDir, n));

  const filePath = (name) => {
    if (linuxFiles.includes(name)) return join(linuxDir, name);
    if (macFiles.includes(name)) return join(macDir, name);
    if (armFiles.includes(name)) return join(armDir, name);
    return join(winDir, name);
  };

  // --- 5. attestations --------------------------------------------------------------
  log(`==> Attestationen (Workflow release.yml, ${tag}, ${commit})`);
  const verified = new Map();
  for (const n of allFiles) {
    const p = filePath(n);
    const r = tool(gh, [
      "attestation",
      "verify",
      p,
      "--repo",
      REPO,
      "--signer-workflow",
      SIGNER_WORKFLOW,
      "--source-ref",
      `refs/tags/${tag}`,
      "--source-digest",
      commit,
      "--deny-self-hosted-runners",
    ]);
    if (r.code !== 0) stop(`Attestation von ${n} ungültig, nichts signiert:\n${r.text}`);
    verified.set(n, sha256File(p));
    log(`    ok  ${n}`);
  }

  // --- 6. hashes --------------------------------------------------------------------
  log("==> SHA-256 gegen SHA256SUMS");
  for (const [file, group] of [
    ["SHA256SUMS.txt", winFiles],
    ["SHA256SUMS-arm64.txt", armFiles],
    ["SHA256SUMS-macos.txt", macFiles],
    ["SHA256SUMS-linux.txt", linuxFiles],
  ]) {
    const expected = group.filter((n) => n !== file);
    const listed = new Map();
    for (const line of readFileSync(filePath(file), "utf8")
      .split("\n")
      .filter((l) => l !== "")) {
      const m = /^([0-9a-f]{64}) {2}(\S+)$/.exec(line);
      if (!m) stop(`${file}: ungültige Zeile '${line}'`);
      if (listed.has(m[2])) stop(`${file}: ${m[2]} doppelt`);
      listed.set(m[2], m[1]);
    }
    if (!sameSet([...listed.keys()], expected)) stop(`${file} listet nicht genau die erwarteten Dateien`);
    for (const n of expected) {
      if (sha256File(filePath(n)) !== listed.get(n) || verified.get(n) !== listed.get(n)) {
        stop(`SHA-256 von ${n} passt nicht zu ${file}, nichts signiert`);
      }
    }
  }
  log("    alle 20 Dateien passen");
  // Not attested (made after the build): the caller checks the signature.
  if (options.withManifest) for (const n of MANIFEST_FILES) verified.set(n, sha256File(filePath(n)));

  return { version, tag, commit, root, url: String(draft.url ?? ""), gh, log, tool, checked, getDraft, allFiles, filePath, verified };
}

/** The draft must hold exactly the 26 files checked here: same names, sizes and SHA-256. */
function assertDraftAsChecked({ getDraft, allFiles, filePath, verified }) {
  const d = getDraft();
  const n = names(d);
  if (!sameSet(n, [...allFiles, ...MANIFEST_FILES])) {
    stop(`Der Entwurf hat sich verändert, nicht veröffentlicht:\n  ${[...n].sort().join("\n  ")}`);
  }
  for (const a of d.assets) {
    if (Number(a.size) !== statSync(filePath(a.name)).size) {
      stop(`${a.name} im Entwurf hat eine andere Größe als geprüft, nicht veröffentlicht`);
    }
    if (String(a.digest) !== `sha256:${verified.get(a.name)}`) {
      stop(`${a.name} im Entwurf hat eine andere SHA-256 als geprüft ('${a.digest}'), nicht veröffentlicht`);
    }
  }
}

/**
 * Signs and uploads the manifest. sign gets the version, writes update-manifest.json(.sig)
 * next to the x64 files and returns an exit code (0 = signed).
 */
export async function signDraft(ctx, sign) {
  const { version, tag, gh, log, tool, filePath, verified } = ctx;
  const signCode = await sign(version);
  const [manifest, sig] = MANIFEST_FILES.map(filePath);
  if (signCode !== 0) stop(`Signieren fehlgeschlagen (exit ${signCode})`);
  if (!existsSync(manifest) || !existsSync(sig)) stop("Signieren hat kein update-manifest.json(.sig) erzeugt");
  for (const n of MANIFEST_FILES) verified.set(n, sha256File(filePath(n)));

  log("==> Manifest in den Entwurf hochladen");
  const up = tool(gh, ["release", "upload", tag, manifest, sig, "--repo", REPO]);
  if (up.code !== 0) {
    stop(
      `Hochladen des Manifests fehlgeschlagen. Erneut starten (auf GitHub: Re-run failed jobs); ein halbes Manifest wird dabei gelöscht. Nie von Hand veröffentlichen.\n${up.text}`,
    );
  }
  assertDraftAsChecked(ctx);
}

/** Publishes the draft if it still is what was checked. */
export function publishDraft(ctx) {
  const { tag, gh, log, checked } = ctx;
  // Checked again right before publishing: the time since the first check includes signing.
  assertDraftAsChecked(ctx);
  checked("gh release edit", gh, ["release", "edit", tag, "--draft=false", "--latest", "--repo", REPO]);
  log(`${tag} veröffentlicht.`);
}

/** Shows the release run and the hashes rak-sign asks about. */
function showHashes({ version, tag, commit, gh, log, tool, verified }) {
  const runs = tool(gh, [
    "run",
    "list",
    "--repo",
    REPO,
    "--workflow",
    "release.yml",
    "--branch",
    tag,
    "--json",
    "url,databaseId,conclusion,headSha",
    "--limit",
    "20",
  ]);
  let shown = false;
  if (runs.code === 0) {
    try {
      for (const run of JSON.parse(runs.out.join("\n"))) {
        if (run.headSha === commit) {
          log(`Release-Lauf: ${run.url} (${run.conclusion})`);
          shown = true;
        }
      }
    } catch {
      // only informational
    }
  }
  if (!shown)
    log(
      `WARNUNG: kein release.yml-Lauf für ${tag} gefunden; die Zeilen „DMG SHA-256“ (Job build-macos) und „AppImage SHA-256“, „deb SHA-256“ (Job build-linux) im Log selbst nachsehen.`,
    );
  log("");
  log("DMG SHA-256 (attestiert, SHA256SUMS-macos.txt):");
  log(`    ${verified.get(`RAK_${version}_arm64.dmg`)}`);
  log(
    "rak-sign fragt gleich nach demselben Wert; mit der Zeile „DMG SHA-256“ im Log des Jobs build-macos des Release-Laufs vergleichen.",
  );
  log("");
  log("Linux SHA-256 (attestiert, SHA256SUMS-linux.txt):");
  log(`    ${verified.get(`RAK_${version}_x64.AppImage`)}  RAK_${version}_x64.AppImage`);
  log(`    ${verified.get(`RAK_${version}_x64.deb`)}  RAK_${version}_x64.deb`);
  log("rak-sign fragt danach; mit den Zeilen „AppImage SHA-256“ und „deb SHA-256“ im Log des Jobs build-linux vergleichen.");
  log("");
}

/**
 * options: { version, root?, gh? (command prefix), log?, ask? (async, gets the question),
 * sign? (gets the version, returns the exit code) }. Throws FinishError at the first problem.
 */
export async function finish(options) {
  const ask = options.ask ?? askTerminal;
  const ctx = await checkDraft({ ...options, ask });
  showHashes(ctx);
  await signDraft(ctx, options.sign ?? signWithRakSign(ctx.root));
  if ((await ask("Veröffentlichen? (ja/nein)")) !== "ja") {
    ctx.log(
      `Nicht veröffentlicht. Der Entwurf ${ctx.tag} bleibt mit Manifest liegen. Zum Fertigstellen dieses Skript erneut starten; nie von Hand veröffentlichen.`,
    );
    return;
  }
  publishDraft(ctx);
}

// Started as a program (not imported by the test): Node 24.2+ sets import.meta.main.
if (import.meta.main) {
  try {
    await finish({ version: process.argv[2] });
  } catch (e) {
    if (!(e instanceof FinishError)) throw e;
    console.error(`FEHLER: ${e.message}`);
    process.exit(1);
  }
}
