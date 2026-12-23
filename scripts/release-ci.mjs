// Commands of .github/workflows/release-publish.yml: finish a release on GitHub after the
// maintainer approved it there. The checks are the ones of release-finish.mjs.
//   changelog <v>                  the CHANGELOG section fits into the manifest (heading, size);
//                                  for release-tag.yml and release.yml, before anything is built
//   guard                          the environment with the key still asks the maintainer and
//                                  only lets `main` in
//   check   <v> --root <checkout>  every check of the draft, green CI, a trial manifest;
//                                  summary for the approval
//   sign    <v> --root <checkout>  the checks again, then sign and upload the manifest
//   publish <v> --root <checkout>  all 26 files once more, then publish
//   rehearse                       open the key and sign a fixed text; touches no release
// <checkout> is a work tree at refs/tags/v<v>. Its scripts are not run: only its CHANGELOG and
// its git data are read. The key comes from RAK_SIGNING_KEY and RAK_SIGNING_PASSWORD, never
// from an argument, and nothing read from them is ever printed.
// Run: node scripts/release-ci.mjs <command> [version] [--root <checkout>]
// Tests call the functions with a fake gh and the test key (scripts/test-release-ci.mjs).
import { appendFileSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseArgs } from "node:util";
import {
  buildManifest,
  changelogSection,
  FORMAT,
  legacyAssets,
  MAX_MANIFEST_BYTES,
  PACKAGE,
  PRODUCT,
  readKey,
  RELEASE_PUBLIC_KEY,
  signBytes,
  SignError,
  verifyBytes,
} from "./ci-sign.mjs";
import { checkDraft, checkVersion, FinishError, MANIFEST_FILES, publishDraft, REPO, runTool, signDraft } from "./release-finish.mjs";

const ENVIRONMENT = "release-signing";
const REHEARSAL = Buffer.from("RAK release rehearsal\n");
/** For the rest of the manifest besides the notes: about 5 KB for the 15 packages. */
const MANIFEST_RESERVE = 8192;

const stop = (msg) => {
  throw new FinishError(msg);
};

const logTo = (options) => options.log ?? ((line) => console.log(line));

/** GET through `gh api`. Anything but a JSON object is an error, also a 404. */
function api(options, path) {
  const r = runTool(options.gh ?? ["gh"], ["api", path]);
  if (r.code !== 0) stop(`gh api ${path} fehlgeschlagen (exit ${r.code}):\n${r.text}`);
  let value;
  try {
    value = JSON.parse(r.out.join("\n"));
  } catch {
    // handled below
  }
  if (value === null || typeof value !== "object") stop(`Antwort von gh api ${path} nicht lesbar`);
  return value;
}

/** Appends to a file GitHub names in the environment ($GITHUB_OUTPUT, $GITHUB_STEP_SUMMARY). */
function append(variable, text) {
  if (process.env[variable]) appendFileSync(process.env[variable], text);
}

// --- changelog ---------------------------------------------------------------------

/** release-notes.mjs also takes a heading without a date and a text of any size, the manifest does not. */
export function changelog(options) {
  checkVersion(options.version);
  const { released, notes } = changelogSection(join(options.root ?? ".", "CHANGELOG.md"), options.version);
  const size = Buffer.byteLength(JSON.stringify(notes));
  const max = MAX_MANIFEST_BYTES - MANIFEST_RESERVE;
  if (size > max) stop(`CHANGELOG: Abschnitt ${options.version} hat ${size} Bytes, ins Manifest passen höchstens ${max}`);
  logTo(options)(`CHANGELOG: Abschnitt ${options.version} vom ${released}, ${size} Bytes`);
}

// --- guard -------------------------------------------------------------------------

/**
 * Without the environment's rules the key would be readable without an approval: GitHub even
 * creates a missing environment, without rules, when a job names it.
 */
export function guard(options = {}) {
  const log = logTo(options);
  const path = `repos/${REPO}/environments/${ENVIRONMENT}`;
  const env = api(options, path);
  const rules = Array.isArray(env.protection_rules) ? env.protection_rules : [];
  if (!rules.some((r) => r?.type === "required_reviewers" && Array.isArray(r.reviewers) && r.reviewers.length > 0)) {
    stop(`Environment ${ENVIRONMENT}: „Required reviewers“ fehlt oder ist leer`);
  }
  const branches = env.deployment_branch_policy;
  if (branches?.protected_branches !== false || branches?.custom_branch_policies !== true) {
    stop(`Environment ${ENVIRONMENT}: Deployment branches muss auf „Selected branches and tags“ stehen`);
  }
  const { total_count: count, branch_policies: policies } = api(options, `${path}/deployment-branch-policies`);
  const only = Array.isArray(policies) && policies.length === 1 && count === 1 ? policies[0] : undefined;
  if (only?.name !== "main" || (only.type ?? "branch") !== "branch") {
    stop(`Environment ${ENVIRONMENT}: erlaubt sein darf genau der Branch main, nichts sonst`);
  }
  if (env.can_admins_bypass === true) {
    log(
      `WARNUNG: Environment ${ENVIRONMENT}: Administratoren können die Freigabe umgehen („Allow administrators to bypass“ ausschalten)`,
    );
  }
  log(`Environment ${ENVIRONMENT}: Freigabe nötig, nur Branch main`);
}

// --- check, sign, publish ----------------------------------------------------------

/** `--latest` on an older version would take the newer one away from every installed RAK. */
function refuseOldVersion(options) {
  const { version } = options;
  checkVersion(version);
  const tag = String(api(options, `repos/${REPO}/releases/latest`).tag_name);
  if (!/^v[0-9]+\.[0-9]+\.[0-9]+$/.test(tag)) stop(`Tag des neuesten Release nicht lesbar: '${tag}'`);
  const latest = tag.slice(1).split(".").map(Number);
  const wanted = version.split(".").map(Number);
  const i = wanted.findIndex((n, k) => n !== latest[k]);
  if (i < 0 || wanted[i] < latest[i]) stop(`${tag} ist schon veröffentlicht, v${version} ist nicht neuer; nichts getan`);
}

/** Nobody can answer here: an old or half manifest in the draft is always deleted. */
async function checkUnsigned(options) {
  refuseOldVersion(options);
  return checkDraft({ ...options, withManifest: false, ask: async () => "ja" });
}

/** release.yml asks this too, but its answer lies in a run the maintainer does not see here. */
function requireGreenCi(options, commit) {
  const query = `head_sha=${commit}&branch=main&event=push&status=success&per_page=1`;
  const { total_count: count } = api(options, `repos/${REPO}/actions/workflows/ci.yml/runs?${query}`);
  if (!(count >= 1)) stop(`Kein grüner ci.yml-Lauf (push auf main) für ${commit}`);
  logTo(options)(`ci.yml ist grün für ${commit}`);
}

const manifestBytes = ({ version, root }) => buildManifest(version, join(root, "dist-release"), join(root, "CHANGELOG.md"));

export async function check(options) {
  const ctx = await checkUnsigned(options);
  const { version, commit, url } = ctx;
  requireGreenCi(options, commit);
  // Thrown away: whatever job sign would refuse has to stop here, before the approval.
  manifestBytes(ctx);
  append("GITHUB_OUTPUT", `commit=${commit}\n`);
  const releases = `https://github.com/${REPO}/releases`;
  const scripts = process.env.GITHUB_SHA;
  append(
    "GITHUB_STEP_SUMMARY",
    `## RAK ${version}: Freigabe nötig

- Version: **${version}**
- Commit: [\`${commit}\`](https://github.com/${REPO}/commit/${commit})
- Skripte zum Signieren: [\`${scripts}\`](https://github.com/${REPO}/commit/${scripts}) auf main
- Dateien zum Testen: [Entwurf](${url.startsWith(`${releases}/`) ? url : releases})

Die Freigabe signiert RAK ${version} und veröffentlicht es für alle Nutzer. **Nur freigeben, wenn du dieses Release erwartest.**
`,
  );
}

/** The release key from the environment. publicKey is what RAK embeds. */
function takeKey(publicKey) {
  const { RAK_SIGNING_KEY: json, RAK_SIGNING_PASSWORD: password } = process.env;
  // git and gh, started later, must not inherit them.
  delete process.env.RAK_SIGNING_KEY;
  delete process.env.RAK_SIGNING_PASSWORD;
  if (!json) stop("Secret RAK_SIGNING_KEY fehlt oder ist leer");
  if (!password) stop("Secret RAK_SIGNING_PASSWORD fehlt oder ist leer");
  const key = readKey(json, password.replace(/\r?\n$/, ""));
  if (!key.publicKey.equals(publicKey)) stop("Dieser Schlüssel ist nicht der in RAK eingebettete Release-Schlüssel; nichts signiert");
  return key.privateKey;
}

/** The downloaded or new manifest: signature first, then every value against the checked files. */
function checkManifest(ctx, publicKey) {
  const [bytes, sig] = MANIFEST_FILES.map((n) => readFileSync(ctx.filePath(n)));
  if (!verifyBytes(bytes, sig, publicKey)) stop("Signatur des Manifests ungültig, nicht veröffentlicht");
  const m = JSON.parse(bytes.toString("utf8"));
  if (m.format !== FORMAT || m.product !== PRODUCT || m.version !== ctx.version) {
    stop(`Manifest gehört nicht zu RAK ${ctx.version} (Format, Produkt oder Version), nicht veröffentlicht`);
  }
  const packages = ctx.allFiles.filter((n) => PACKAGE.test(n)).sort();
  const listed = m.files.map((f) => f.name).sort();
  if (listed.join("\n") !== packages.join("\n")) {
    stop(`Manifest listet nicht genau die ${packages.length} Pakete, nicht veröffentlicht`);
  }
  for (const f of m.files) {
    if (f.size !== statSync(ctx.filePath(f.name)).size || f.sha256 !== ctx.verified.get(f.name)) {
      stop(`${f.name}: Größe oder SHA-256 im Manifest passt nicht zur geprüften Datei, nicht veröffentlicht`);
    }
  }
  if (JSON.stringify(m.assets) !== JSON.stringify(legacyAssets(m.files))) {
    stop("Manifest: Liste für alte RAK-Versionen passt nicht, nicht veröffentlicht");
  }
}

const base64 = (path) => readFileSync(path).toString("base64");

export async function sign(options) {
  const publicKey = options.publicKey ?? RELEASE_PUBLIC_KEY;
  // First: a wrong password must stop before anything in the draft changes.
  const key = takeKey(publicKey);
  const ctx = await checkUnsigned(options);
  const [manifest, sig] = MANIFEST_FILES.map((n) => ctx.filePath(n));
  await signDraft(ctx, () => {
    const bytes = manifestBytes(ctx);
    writeFileSync(manifest, bytes);
    writeFileSync(sig, signBytes(bytes, key));
    checkManifest(ctx, publicKey);
    return 0;
  });
  append("GITHUB_OUTPUT", `manifest=${base64(manifest)}\nsignature=${base64(sig)}\n`);
  ctx.log(`Manifest für ${ctx.tag} signiert und hochgeladen.`);
}

export async function publish(options) {
  refuseOldVersion(options);
  const ctx = await checkDraft({ ...options, withManifest: true, ask: async () => "ja" });
  checkManifest(ctx, options.publicKey ?? RELEASE_PUBLIC_KEY);
  publishDraft(ctx);
}

// --- rehearse ----------------------------------------------------------------------

export function rehearse(options = {}) {
  const publicKey = options.publicKey ?? RELEASE_PUBLIC_KEY;
  const sig = signBytes(REHEARSAL, takeKey(publicKey));
  if (!verifyBytes(REHEARSAL, sig, publicKey)) stop("Signatur der Probe ungültig");
  logTo(options)("Probe erfolgreich: Der Schlüssel lässt sich öffnen, und RAK erkennt seine Signatur an. Nichts veröffentlicht.");
}

// --- command line ------------------------------------------------------------------

const COMMANDS = { changelog, guard, check, sign, publish, rehearse };
const USAGE = `Aufruf: node scripts/release-ci.mjs <${Object.keys(COMMANDS).join("|")}> [Version] [--root <Tag-Checkout>]`;

function commandLine() {
  let args;
  try {
    args = parseArgs({ allowPositionals: true, options: { root: { type: "string" } } });
  } catch {
    stop(USAGE);
  }
  const [command, version, ...rest] = args.positionals;
  const wantsVersion = ["changelog", "check", "sign", "publish"].includes(command);
  if (!Object.hasOwn(COMMANDS, command ?? "") || (version !== undefined) !== wantsVersion || rest.length > 0) stop(USAGE);
  return COMMANDS[command]({ version, root: args.values.root });
}

/** What the log shows of an error. */
export function errorText(e) {
  if (e instanceof FinishError || e instanceof SignError) return `FEHLER: ${e.message}`;
  // Node puts argument values into some messages, so only the place is shown.
  const where = String(e?.stack)
    .split("\n")
    .filter((l) => /^\s+at /.test(l));
  return [`FEHLER: unerwarteter Fehler ${e?.name} ${e?.code ?? ""}`, ...where].join("\n");
}

if (import.meta.main) {
  try {
    await commandLine();
  } catch (e) {
    console.error(errorText(e));
    process.exit(1);
  }
}
