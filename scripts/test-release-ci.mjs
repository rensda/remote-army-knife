// Tests for ci-sign.mjs and release-ci.mjs with a fake `gh` and the committed, worthless test
// key (no GitHub, no real key). The release tests build a throwaway git repo like
// test-release-finish.mjs, with the tag checkout as a git worktree beside it, as in
// release-publish.yml. Runs on Windows, macOS and Linux.
// Run: node scripts/test-release-ci.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto, { createHash } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildManifest, readKey, RELEASE_PUBLIC_KEY, signBytes, SignError, verifyBytes } from "./ci-sign.mjs";
import { changelog, check, errorText, guard, publish, rehearse, sign } from "./release-ci.mjs";
import { FinishError } from "./release-finish.mjs";

// RAK builds with Node 22 too, but only the release job needs Argon2. CI must never skip this.
if (typeof crypto.argon2Sync !== "function" && !process.env.CI) {
  console.log(`skip release-ci tests (Node ${process.version} has no crypto.argon2Sync, 24.7 or newer needed)`);
  process.exit(0);
}

const scripts = dirname(fileURLToPath(import.meta.url));
const testdata = join(scripts, "..", "tools", "rak-sign", "testdata");
const golden = join(testdata, "golden");
const PASSWORD = "test-only-not-secret"; // of the test keys, see keyfile.rs
const keyJson = readFileSync(join(testdata, "test-release.key.json"), "utf8");
const reserveJson = readFileSync(join(testdata, "test-reserve.key.json"), "utf8");
const { privateKey: testKey, publicKey } = readKey(keyJson, PASSWORD);
const repoApi = "repos/rensda/remote-army-knife";
const LANGS = ["en-US", "de-DE", "fr-FR", "es-ES", "it-IT"];
const sha256 = (b) => createHash("sha256").update(b).digest("hex");

/** Everything that must never appear anywhere: password, key file fields, derived key, seed. */
const secrets = (() => {
  const { salt, secret, kdf } = JSON.parse(keyJson);
  const derived = crypto.argon2Sync("argon2id", {
    message: PASSWORD,
    nonce: Buffer.from(salt, "base64"),
    memory: kdf.m_kib,
    passes: kdf.t,
    parallelism: kdf.p,
    tagLength: 32,
  });
  const forms = [derived, Buffer.alloc(32, 0x11)].flatMap((b) => [b.toString("hex"), b.toString("base64").replace(/=+$/, "")]);
  return [PASSWORD, "wrong password", secret, salt, ...forms];
})();

const assertNoSecret = (text, where) => {
  for (const s of secrets) assert.ok(!text.includes(s), `a secret appears in ${where}`);
};

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

/** Runs fn in an empty temp folder and removes it. */
async function inTemp(fn) {
  const dir = mkdtempSync(join(tmpdir(), "rak-release-ci-"));
  try {
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Runs fn with these environment variables (undefined = not set) and restores the old ones. */
async function withEnv(vars, fn) {
  const saved = Object.fromEntries(Object.keys(vars).map((k) => [k, process.env[k]]));
  const set = (all) => {
    for (const [k, value] of Object.entries(all)) {
      if (value === undefined) delete process.env[k];
      else process.env[k] = value;
    }
  };
  try {
    set(vars);
    return await fn();
  } finally {
    set(saved);
  }
}

// --- ci-sign -------------------------------------------------------------------------

/** The release folder of the tests in tools/rak-sign/src/cmd.rs (`fixture`). */
function goldenRelease(root, changelog = readFileSync(join(golden, "CHANGELOG.md"))) {
  const windows = (arch) => [...LANGS.map((l) => `RAK_9.9.9_${arch}_${l}.msi`), `RAK_9.9.9_${arch}_portable.zip`];
  for (const [folder, sums, names] of [
    ["9.9.9", "SHA256SUMS.txt", windows("x64")],
    ["9.9.9-arm64", "SHA256SUMS-arm64.txt", windows("arm64")],
    ["9.9.9-macos", "SHA256SUMS-macos.txt", ["RAK_9.9.9_arm64.dmg"]],
    ["9.9.9-linux", "SHA256SUMS-linux.txt", ["RAK_9.9.9_x64.AppImage", "RAK_9.9.9_x64.deb"]],
  ]) {
    const dir = join(root, "dist-release", folder);
    mkdirSync(dir, { recursive: true });
    for (const n of names) writeFileSync(join(dir, n), `content of ${n}`);
    const lines = [...names.map((n) => `${sha256(`content of ${n}`)}  ${n}\n`), `${sha256("{}")}  sbom-${sums}.json\n`];
    writeFileSync(join(dir, sums), lines.join(""));
  }
  writeFileSync(join(root, "CHANGELOG.md"), changelog);
  return () => buildManifest("9.9.9", join(root, "dist-release"), join(root, "CHANGELOG.md"));
}

test("golden_manifest_and_signature_match", () =>
  inTemp((dir) => {
    const bytes = goldenRelease(dir)();
    assert.equal(bytes.toString(), readFileSync(join(golden, "update-manifest.json"), "utf8"));
    const sig = readFileSync(join(golden, "update-manifest.json.sig"));
    assert.equal(signBytes(bytes, testKey).toString(), sig.toString());
    assert.ok(verifyBytes(bytes, sig, publicKey));
    // The same section from a CHANGELOG with Windows line ends.
    const crlf = readFileSync(join(golden, "CHANGELOG.md"), "utf8").replaceAll("\n", "\r\n");
    assert.deepEqual(goldenRelease(dir, crlf)(), bytes);
  }));

test("release_public_key_is_the_one_in_rak", () => {
  const keys = readFileSync(join(scripts, "..", "crates", "rm-update", "src", "keys.rs"), "utf8");
  const m = /#\[cfg\(not\(feature = "update-test"\)\)\]\s*pub const RELEASE: \[u8; 32\] = \[([0-9,\s]+)\]/.exec(keys);
  const bytes = m[1].split(",").flatMap((n) => (n.trim() ? [Number(n)] : []));
  assert.deepEqual([...RELEASE_PUBLIC_KEY], bytes);
});

const workflow = readFileSync(join(scripts, "..", ".github", "workflows", "release-publish.yml"), "utf8");
const job = workflow.slice(workflow.indexOf("\n  sign:\n"), workflow.indexOf("\n  verify:\n"));

/** What `import "./a.mjs"`, `import x from "./a.mjs"` and `export * from "./a.mjs"` load. */
const importsOf = (text) => [...text.matchAll(/^\s*(?:import|export|\})(?:\s.*?\bfrom\b)?\s*["']([^"']+)["']/gm)].map((m) => m[1]);

/** The script of a step of job sign. */
const stepScript = (name) => {
  const step = job.split("\n      - name: ").find((s) => s.startsWith(`${name}\n`));
  return step
    .slice(step.indexOf("        run: |\n"))
    .split("\n")
    .slice(1)
    .filter((l) => l === "" || l.startsWith("          "))
    .map((l) => l.slice(10))
    .join("\n");
};

test("imports_are_found_in_every_form", () => {
  const text = `import "./a.mjs";
import './b.mjs'; // with a comment
import c from "./c.mjs";
import {
  d,
} from "./d.mjs";
export * from "./e.mjs";
export const from = "./no.mjs";
export const no = "./no.mjs";
`;
  assert.deepEqual(importsOf(text), ["./a.mjs", "./b.mjs", "./c.mjs", "./d.mjs", "./e.mjs"]);
});

test("the_sign_job_names_the_hash_of_every_script_it_runs", () => {
  const found = new Set(["release-ci.mjs"]);
  for (const name of found) {
    const text = readFileSync(join(scripts, name), "utf8");
    assert.ok(!/\bimport\(|\brequire\(/.test(text), `${name} loads code in a way this test does not follow`);
    for (const from of importsOf(text)) if (!from.startsWith("node:")) found.add(from.replace(/^\.\//, ""));
  }
  for (const name of found) assert.ok(lstatSync(join(scripts, name)).isFile(), `${name} is no regular file`);
  const lines = [...found].sort().map((n) => `${sha256(readFileSync(join(scripts, n)))}  scripts/${n}`);
  const pinned = [...job.matchAll(/^ {10}([0-9a-f]{64} {2}\S+)$/gm)].map((m) => m[1]);
  assert.deepEqual(pinned, lines, `job sign in release-publish.yml has to name these lines:\n${lines.join("\n")}\n`);
  const steps = ["- name: Get the repository", "sha256sum -c --strict <<'EOF'", "- name: Sign\n"].map((s) => job.indexOf(s));
  assert.ok(steps[0] > 0 && steps[0] < steps[1] && steps[1] < steps[2], String(steps));
  // Checked and started are the copies in a folder of their own, never the files of the checkout.
  const names = [...found].sort().map((n) => `scripts/${n}`);
  assert.ok(
    stepScript("The signing scripts are the ones named here").includes(`cp -L ${names.join(" ")} "$RUNNER_TEMP/sign/scripts/"\n`),
  );
  assert.match(stepScript("The signing scripts are the ones named here"), /^cd "\$RUNNER_TEMP\/sign"\nsha256sum -c --strict /m);
  const started = stepScript("Sign").match(/\bnode .*/g);
  assert.equal(started.length, 2);
  for (const line of started) assert.ok(line.startsWith('node "$RUNNER_TEMP/sign/scripts/release-ci.mjs" '), line);
});

// Runs the two steps themselves; the job runs on Linux.
if (process.platform === "linux") {
  test("the_sign_job_loads_no_script_it_does_not_name", () =>
    inTemp((dir) => {
      const names = ["ci-sign.mjs", "release-ci.mjs", "release-finish.mjs"];
      const env = { ...process.env, PATH: `${dirname(process.execPath)}${delimiter}${process.env.PATH}`, REHEARSAL: "true", VERSION: "" };
      const run = (cwd, step, more = {}) => {
        const r = spawnSync("bash", ["-c", stepScript(step)], {
          cwd,
          encoding: "utf8",
          env: { ...env, RUNNER_TEMP: `${cwd}-temp`, ...more },
        });
        return { code: r.status, text: `${r.stdout}${r.stderr}` };
      };
      const signJob = (cwd) => {
        mkdirSync(`${cwd}-temp`);
        const hashes = run(cwd, "The signing scripts are the ones named here");
        assert.equal(hashes.code, 0, hashes.text);
        return run(cwd, "Sign", { RAK_SIGNING_KEY: keyJson, RAK_SIGNING_PASSWORD: PASSWORD }).text;
      };
      const checkout = (name) => {
        mkdirSync(join(dir, name, "scripts", "x"), { recursive: true });
        for (const n of names) copyFileSync(join(scripts, n), join(dir, name, "scripts", n));
        return join(dir, name);
      };
      // The scripts run up to the last check: the test key is not the one in RAK.
      const end = /^FEHLER: Dieser Schlüssel ist nicht der in RAK eingebettete Release-Schlüssel; nichts signiert\n$/;
      assert.match(signJob(checkout("plain")), end);
      // release-ci.mjs is a link, and beside the file it points to lies another ci-sign.mjs.
      const linked = checkout("linked");
      const at = (...path) => join(linked, "scripts", ...path);
      renameSync(at("release-ci.mjs"), at("x", "release-ci.mjs"));
      symlinkSync("x/release-ci.mjs", at("release-ci.mjs"));
      symlinkSync("../release-finish.mjs", at("x", "release-finish.mjs"));
      writeFileSync(at("x", "ci-sign.mjs"), 'export * from "../ci-sign.mjs";\nconsole.log("not named in the job");\n');
      assert.match(signJob(linked), end);
    }));
}

test("a_changed_manifest_or_signature_does_not_verify", () => {
  const bytes = Buffer.from("manifest");
  const sig = signBytes(bytes, testKey);
  assert.ok(verifyBytes(bytes, sig, publicKey));
  assert.ok(!verifyBytes(Buffer.from("Manifest"), sig, publicKey));
  assert.ok(!verifyBytes(bytes, sig, RELEASE_PUBLIC_KEY));
  for (const bad of ["", "\n", sig.toString().trim(), `${sig}\n`, ` ${sig}`, `${"A".repeat(86)}==\n`]) {
    assert.ok(!verifyBytes(bytes, Buffer.from(bad), publicKey), JSON.stringify(bad));
  }
});

test("manifest_refuses_what_rak_sign_refuses", () =>
  inTemp((dir) => {
    const refused = (message, change) => {
      const build = goldenRelease(dir);
      change();
      assert.throws(build, (e) => e instanceof SignError && e.message.includes(message), message);
      rmSync(join(dir, "dist-release"), { recursive: true });
    };
    const x64 = (n) => join(dir, "dist-release", "9.9.9", n);
    const sums = x64("SHA256SUMS.txt");
    const line = (n) => `${sha256("x")}  ${n}\n`;
    refused("SHA-256 von RAK_9.9.9_x64_de-DE.msi", () => writeFileSync(x64("RAK_9.9.9_x64_de-DE.msi"), "tampered"));
    refused("unerwarteter Dateiname", () => writeFileSync(sums, line("RAK_9.9.9_x64_xx-XX.msi"), { flag: "a" }));
    refused("RAK_9.9.9_x64_en-US.msi doppelt", () => writeFileSync(sums, readFileSync(sums, "utf8").split("\n")[0], { flag: "a" }));
    refused("ungültige Zeile", () => writeFileSync(sums, line("../RAK_9.9.9_x64_de-DE.msi"), { flag: "a" }));
    refused("RAK_9.9.9_x64_portable.zip fehlt", () => writeFileSync(sums, readFileSync(sums, "utf8").replace(/^.*portable.*\n/m, "")));
    refused("nicht lesbar", () => rmSync(join(dir, "dist-release", "9.9.9-arm64"), { recursive: true }));
    const changelog = (text) => () => writeFileSync(join(dir, "CHANGELOG.md"), text);
    refused("Keine Überschrift", changelog("## 9.9.9 - 2026-12-15\n\nA hyphen, not a dash.\n"));
    refused("nicht JJJJ-MM-TT", changelog("## 9.9.9 \u2013 15.12.2026\n\nText.\n"));
    refused("kein gültiges UTF-8", changelog(Buffer.from([0x23, 0xff, 0x0a])));
    refused("der Updater nimmt höchstens", changelog(`## 9.9.9 \u2013 2026-12-15\n\n${"x".repeat(65536)}\n`));
  }));

test("key_file_errors_are_clear_and_silent", () => {
  const change = (fields) => JSON.stringify({ ...JSON.parse(keyJson), ...fields });
  const other = Buffer.from(JSON.parse(keyJson).secret, "base64");
  other[0] ^= 1;
  const cases = [
    [keyJson, "wrong password", "Falsches Passwort"],
    [change({ secret: other.toString("base64") }), PASSWORD, "Falsches Passwort"],
    [reserveJson, PASSWORD, "Reserveschlüssel"],
    // The name is part of the encryption: a renamed reserve key does not open.
    [reserveJson.replace("reserve", "release"), PASSWORD, "Falsches Passwort"],
    [change({ public: JSON.parse(reserveJson).public }), PASSWORD, "passt nicht zum geheimen"],
    [PASSWORD, PASSWORD, "kein gültiges JSON"],
    [keyJson.slice(0, -10), PASSWORD, "kein gültiges JSON"],
    ["null", PASSWORD, "Format"],
    [change({ format: 2 }), PASSWORD, "Format"],
    [change({ salt: "AAAA" }), PASSWORD, "„salt“"],
    [change({ nonce: 7 }), PASSWORD, "„nonce“"],
    ...[{ m_kib: 2 ** 32, t: 1, p: 1 }, { m_kib: 1024, t: 17, p: 1 }, { m_kib: 1024, t: 1, p: 0 }, { m_kib: 8, t: 1, p: 2 }, null].map(
      (kdf) => [change({ kdf }), PASSWORD, "KDF-Parameter"],
    ),
  ];
  for (const [json, password, message] of cases) {
    assert.throws(
      () => readKey(json, password),
      (e) => {
        assertNoSecret(`${e.message}\n${e.stack}`, "a key file error");
        return e instanceof SignError && e.message.includes(message);
      },
      message,
    );
  }
});

test("a_node_without_argon2_is_named", () => {
  const { argon2Sync } = crypto;
  try {
    crypto.argon2Sync = undefined;
    syncBuiltinESMExports();
    assert.throws(() => readKey(keyJson, PASSWORD), /crypto\.argon2Sync fehlt in Node/);
  } finally {
    crypto.argon2Sync = argon2Sync;
    syncBuiltinESMExports();
  }
});

// --- release-ci ----------------------------------------------------------------------

// The fake gh. FAKE_GH_DIR holds: api.json (path -> response, anything else is a 404), serve/
// (the draft), gh.log (one JSON line per call), and `published` once a release was published.
const fakeGh = String.raw`
const fs = require("fs"), path = require("path"), crypto = require("crypto");
const a = process.argv.slice(2), dir = process.env.FAKE_GH_DIR, serve = path.join(dir, "serve");
fs.appendFileSync(path.join(dir, "gh.log"), JSON.stringify(a) + "\n");
if (Object.keys(process.env).some((k) => k.startsWith("RAK_SIGNING"))) { console.error("gh inherited the key"); process.exit(3); }
const opt = (n) => a[a.indexOf(n) + 1];
const k = a.slice(0, 2).join(" ");
if (a[0] === "api") {
  const answer = JSON.parse(fs.readFileSync(path.join(dir, "api.json"), "utf8"))[a[1]];
  if (answer === undefined) { console.log('{"message":"Not Found","status":"404"}'); console.error("gh: Not Found (HTTP 404)"); process.exit(1); }
  console.log(typeof answer === "string" ? answer : JSON.stringify(answer));
} else if (k === "release view") {
  const assets = fs.readdirSync(serve).map((name) => {
    const b = fs.readFileSync(path.join(serve, name));
    return { name, size: b.length, state: "uploaded", digest: "sha256:" + crypto.createHash("sha256").update(b).digest("hex") };
  });
  console.log(JSON.stringify({ tagName: a[2], isDraft: !fs.existsSync(path.join(dir, "published")),
    url: "https://github.com/rensda/remote-army-knife/releases/tag/untagged-1", assets }));
} else if (k === "release download") {
  a.forEach((x, i) => { if (x === "--pattern") fs.copyFileSync(path.join(serve, a[i + 1]), path.join(opt("--dir"), a[i + 1])); });
} else if (k === "attestation verify") {
  console.log("Verification succeeded!");
} else if (k === "release upload") {
  for (const f of [a[3], a[4]]) fs.copyFileSync(f, path.join(serve, path.basename(f)));
  if (process.env.FAKE_GH_SWAP) fs.writeFileSync(path.join(serve, process.env.FAKE_GH_SWAP), "swapped");
} else if (k === "release delete-asset") {
  fs.rmSync(path.join(serve, a[3]));
} else if (k === "release edit") {
  fs.writeFileSync(path.join(dir, "published"), "");
} else { console.error("fake gh: unexpected call " + a.join(" ")); process.exit(2); }
`;

const v = "1.2.3";
const envPath = `${repoApi}/environments/release-signing`;
const rightEnvironment = () => ({
  [envPath]: {
    name: "release-signing",
    can_admins_bypass: false,
    protection_rules: [
      { type: "required_reviewers", prevent_self_review: false, reviewers: [{ type: "User", reviewer: { login: "rensda" } }] },
      { type: "branch_policy" },
    ],
    deployment_branch_policy: { protected_branches: false, custom_branch_policies: true },
  },
  [`${envPath}/deployment-branch-policies`]: { total_count: 1, branch_policies: [{ id: 1, name: "main", type: "branch" }] },
});

/** A folder for the fake gh, with calls that run a command against it. */
function fakeGitHub(dir, api) {
  const script = join(dir, "fake-gh.cjs");
  const log = join(dir, "gh.log");
  mkdirSync(join(dir, "serve"));
  writeFileSync(script, fakeGh);
  writeFileSync(log, "");
  writeFileSync(join(dir, "api.json"), JSON.stringify(api));
  const calls = () =>
    readFileSync(log, "utf8")
      .split("\n")
      .filter(Boolean)
      .map((l) => JSON.parse(l).join(" "));
  /** Returns { error (message or ""), out, calls } of one command. */
  const run = async (command, options = {}, env = {}) => {
    const before = calls().length;
    const lines = [];
    let error = "";
    const vars = { FAKE_GH_DIR: dir, GITHUB_OUTPUT: undefined, GITHUB_STEP_SUMMARY: undefined, ...env };
    await withEnv({ RAK_SIGNING_KEY: undefined, RAK_SIGNING_PASSWORD: undefined, ...vars }, async () => {
      try {
        await command({ gh: [process.execPath, script], log: (l) => lines.push(l), publicKey, ...options });
      } catch (e) {
        if (!(e instanceof FinishError || e instanceof SignError)) throw e;
        error = e.message;
      }
    });
    const result = { error, out: lines.join("\n"), calls: calls().slice(before) };
    assertNoSecret(JSON.stringify(result), "the output of a command");
    return result;
  };
  return { run, serve: join(dir, "serve") };
}

test("guard_accepts_the_right_environment", () =>
  inTemp(async (dir) => {
    const r = await fakeGitHub(dir, rightEnvironment()).run(guard);
    assert.equal(r.error, "");
    assert.ok(!r.out.includes("WARNUNG"), r.out);
    assert.deepEqual(r.calls, [`api ${envPath}`, `api ${envPath}/deployment-branch-policies`]);
  }));

test("guard_only_warns_about_the_admin_bypass", () =>
  inTemp(async (dir) => {
    const api = rightEnvironment();
    api[envPath].can_admins_bypass = true;
    const r = await fakeGitHub(dir, api).run(guard);
    assert.equal(r.error, "");
    assert.ok(r.out.includes("WARNUNG"), r.out);
  }));

const guardRefuses = {
  a_missing_environment: ["HTTP 404", (_env, _list, api) => delete api[envPath]],
  no_rules: ["Required reviewers", (env) => delete env.protection_rules],
  no_reviewers: ["Required reviewers", (env) => env.protection_rules.shift()],
  empty_reviewers: ["Required reviewers", (env) => (env.protection_rules[0].reviewers = [])],
  all_branches: ["Deployment branches", (env) => (env.deployment_branch_policy = null)],
  protected_branches: [
    "Deployment branches",
    (env) => (env.deployment_branch_policy = { protected_branches: true, custom_branch_policies: false }),
  ],
  another_branch: ["genau der Branch main", (_, list) => (list.branch_policies[0].name = "release/*")],
  a_tag_policy: ["genau der Branch main", (_, list) => (list.branch_policies[0].type = "tag")],
  no_policy: ["genau der Branch main", (_, list) => Object.assign(list, { total_count: 0, branch_policies: [] })],
  two_policies: [
    "genau der Branch main",
    (_, list) => Object.assign(list, { total_count: 2, branch_policies: [{ name: "main" }, { name: "v*", type: "tag" }] }),
  ],
  a_second_page: ["genau der Branch main", (_, list) => (list.total_count = 2)],
  missing_policies: ["HTTP 404", (_env, _list, api) => delete api[`${envPath}/deployment-branch-policies`]],
  a_strange_answer: ["nicht lesbar", (_env, _list, api) => (api[envPath] = "<html>")],
};
for (const [name, [message, change]] of Object.entries(guardRefuses)) {
  test(`guard_refuses_${name}`, () =>
    inTemp(async (dir) => {
      const api = rightEnvironment();
      change(api[envPath], api[`${envPath}/deployment-branch-policies`], api);
      const r = await fakeGitHub(dir, api).run(guard);
      assert.ok(r.error.includes(message), r.error);
    }));
}

function git(cwd, ...args) {
  const r = spawnSync("git", args, { cwd, encoding: "utf8" });
  assert.equal(r.status, 0, `git ${args.join(" ")}: ${r.stderr}`);
  return r.stdout.trim();
}

/** The 24 files of the draft, as release.yml makes them. */
function writeDraft(serve) {
  const windows = (arch) => [...LANGS.map((l) => `RAK_${v}_${arch}_${l}.msi`), `RAK_${v}_${arch}_portable.zip`];
  for (const [sums, names] of [
    ["SHA256SUMS.txt", [...windows("x64"), "sbom-rust.cdx.json", "sbom-npm.cdx.json"]],
    ["SHA256SUMS-arm64.txt", [...windows("arm64"), "sbom-rust-arm64.cdx.json"]],
    ["SHA256SUMS-macos.txt", [`RAK_${v}_arm64.dmg`, "sbom-rust-macos.cdx.json"]],
    ["SHA256SUMS-linux.txt", [`RAK_${v}_x64.AppImage`, `RAK_${v}_x64.deb`, "sbom-rust-linux.cdx.json"]],
  ]) {
    for (const n of names) writeFileSync(join(serve, n), `content of ${n}\n`);
    writeFileSync(join(serve, sums), names.map((n) => `${sha256(`content of ${n}\n`)}  ${n}\n`).join(""));
  }
}

/** A repo whose main is ahead of the tag, the tag checkout as a worktree, and the draft. */
function release(dir, { latest = "v1.2.2", greenRuns = 1, heading = `${v} \u2013 2026-12-15` } = {}) {
  const origin = join(dir, "origin.git");
  const repo = join(dir, "repo");
  const checkout = join(dir, "tag");
  mkdirSync(repo);
  git(dir, "init", "-q", "--bare", origin);
  git(repo, "init", "-q", "-b", "main");
  git(repo, "config", "user.email", "t@example.invalid");
  git(repo, "config", "user.name", "t");
  git(repo, "config", "core.autocrlf", "false");
  // actions/checkout sets the URL without .git
  const url = "https://github.com/rensda/remote-army-knife";
  git(repo, "config", `url.${origin.replaceAll("\\", "/")}.insteadOf`, url);
  git(repo, "remote", "add", "origin", url);
  const commit = (changelog) => {
    writeFileSync(join(repo, "CHANGELOG.md"), changelog);
    git(repo, "add", "-A");
    git(repo, "commit", "-q", "-m", "x");
  };
  writeFileSync(join(repo, ".gitignore"), "dist-release/\n");
  commit(`# Changelog\n\n## ${heading}\n\nText at the tag.\n`);
  git(repo, "tag", `v${v}`);
  commit(`# Changelog\n\n## ${v} \u2013 2026-12-15\n\nText changed later on main.\n`);
  git(repo, "push", "-q", "origin", "main", `v${v}`);
  git(repo, "worktree", "add", "-q", "--detach", checkout, `refs/tags/v${v}`);
  const tagged = git(repo, "rev-parse", `v${v}`);
  const ci = `${repoApi}/actions/workflows/ci.yml/runs?head_sha=${tagged}&branch=main&event=push&status=success&per_page=1`;
  const gh = fakeGitHub(dir, { [`${repoApi}/releases/latest`]: { tag_name: latest }, [ci]: { total_count: greenRuns } });
  writeDraft(gh.serve);
  const key = { RAK_SIGNING_KEY: keyJson, RAK_SIGNING_PASSWORD: `${PASSWORD}\n` };
  // Every job of the workflow has a fresh machine: no download of the last command is left.
  const run = async (command, env) => {
    rmSync(join(checkout, "dist-release"), { recursive: true, force: true });
    return gh.run(command, { version: v, root: checkout }, env);
  };
  return { serve: gh.serve, commit: tagged, key, run, repo, checkout };
}

const changes = (r) => r.calls.filter((c) => /^release (upload|edit|delete-asset) /.test(c)).map((c) => c.split(" ")[1]);
const refused = (r, message) => {
  assert.ok(r.error.includes(message), r.error || "no error");
  assert.deepEqual(changes(r), []);
};

function assertNoSecretInFiles(dir) {
  for (const e of readdirSync(dir, { recursive: true, withFileTypes: true })) {
    if (e.isFile()) assertNoSecret(readFileSync(join(e.parentPath, e.name), "latin1"), e.name);
  }
}

test("check_sign_publish_end_to_end", () =>
  inTemp(async (dir) => {
    const { serve, commit, key, run } = release(dir);
    const manifest = join(serve, "update-manifest.json");
    const summary = join(dir, "summary.md");
    const output = join(dir, "output.txt");

    // A half manifest of an earlier run goes away without a question.
    writeFileSync(manifest, "{}");
    const scripts = "a".repeat(40); // the commit of main that the workflow runs for
    let r = await run(check, { GITHUB_STEP_SUMMARY: summary, GITHUB_OUTPUT: output, GITHUB_SHA: scripts });
    assert.equal(r.error, "");
    assert.deepEqual(changes(r), ["delete-asset"]);
    assert.equal(r.calls.filter((c) => c.startsWith("attestation verify ")).length, 24);
    assert.ok(!existsSync(manifest));
    assert.equal(readFileSync(output, "utf8"), `commit=${commit}\n`);
    rmSync(output);
    const text = readFileSync(summary, "utf8");
    for (const part of [
      `**${v}**`,
      commit,
      scripts,
      "(https://github.com/rensda/remote-army-knife/releases/tag/untagged-1)",
      "für alle Nutzer",
      "Nur freigeben, wenn du dieses Release erwartest",
    ]) {
      assert.ok(text.includes(part), part);
    }

    // One file changes while the run waits for the approval.
    const msi = join(serve, `RAK_${v}_x64_de-DE.msi`);
    const good = readFileSync(msi);
    writeFileSync(msi, "tampered");
    refused(await run(sign, key), `SHA-256 von RAK_${v}_x64_de-DE.msi`);
    writeFileSync(msi, good);

    r = await run(sign, { ...key, GITHUB_OUTPUT: output });
    assert.equal(r.error, "");
    assert.deepEqual(changes(r), ["upload"]);
    const signed = readFileSync(manifest);
    const sig = readFileSync(`${manifest}.sig`);
    assert.ok(verifyBytes(signed, sig, publicKey));
    assert.equal(JSON.parse(signed).notes, "Text at the tag.");
    assert.equal(readFileSync(output, "utf8"), `manifest=${signed.toString("base64")}\nsignature=${sig.toString("base64")}\n`);

    // Between signing and publishing: other manifests, also ones with a valid signature.
    const forged = (change) => {
      const m = JSON.parse(signed);
      change(m);
      const bytes = Buffer.from(`${JSON.stringify(m, null, 2)}\n`);
      return [bytes, signBytes(bytes, testKey)];
    };
    for (const [message, bytes, s] of [
      ["Signatur des Manifests ungültig", Buffer.from(signed.toString().replace("Text", "Next")), sig],
      ["gehört nicht zu RAK 1.2.3", ...forged((m) => (m.version = "1.2.2"))],
      ["gehört nicht zu RAK 1.2.3", ...forged((m) => (m.product = "app.other"))],
      ["gehört nicht zu RAK 1.2.3", ...forged((m) => (m.format = 1))],
      ["nicht genau die 15 Pakete", ...forged((m) => m.files.pop())],
      ["RAK_1.2.3_arm64.dmg: Größe oder SHA-256", ...forged((m) => (m.files.find((f) => f.kind === "macos-dmg").sha256 = sha256("x")))],
      ["RAK_1.2.3_arm64.dmg: Größe oder SHA-256", ...forged((m) => (m.files.find((f) => f.kind === "macos-dmg").size += 1))],
      ["Liste für alte RAK-Versionen", ...forged((m) => (m.assets[0].sha256 = sha256("x")))],
    ]) {
      writeFileSync(manifest, bytes);
      writeFileSync(`${manifest}.sig`, s);
      refused(await run(publish), message);
    }
    rmSync(`${manifest}.sig`);
    refused(await run(publish), "nicht genau die 26");

    writeFileSync(manifest, signed);
    writeFileSync(`${manifest}.sig`, sig);
    r = await run(publish);
    assert.equal(r.error, "");
    assert.deepEqual(changes(r), ["edit"]);
    assert.ok(r.calls.includes(`release edit v${v} --draft=false --latest --repo rensda/remote-army-knife`));
    // Once published, nothing runs again.
    refused(await run(publish), "kein Entwurf");
    assertNoSecretInFiles(dir);
  }));

test("check_stops_before_the_approval_without_green_ci", () =>
  inTemp(async (dir) => {
    const { commit, run } = release(dir, { greenRuns: 0 });
    const summary = join(dir, "summary.md");
    const output = join(dir, "output.txt");
    refused(
      await run(check, { GITHUB_STEP_SUMMARY: summary, GITHUB_OUTPUT: output }),
      `Kein grüner ci.yml-Lauf (push auf main) für ${commit}`,
    );
    assert.ok(!existsSync(summary) && !existsSync(output));
  }));

test("check_stops_before_the_approval_when_the_manifest_cannot_be_made", () =>
  inTemp(async (dir) => {
    const { run } = release(dir, { heading: `${v} - 2026-12-15` });
    const summary = join(dir, "summary.md");
    refused(await run(check, { GITHUB_STEP_SUMMARY: summary }), "Keine Überschrift");
    assert.ok(!existsSync(summary));
  }));

// release-publish.yml checks out the approved commit, not the tag, in job sign and job publish.
test("sign_and_publish_refuse_a_tag_that_moved_after_the_approval", () =>
  inTemp(async (dir) => {
    const { key, run, repo, checkout, commit } = release(dir);
    git(repo, "tag", "-f", `v${v}`, "main");
    git(repo, "push", "-q", "-f", "origin", `v${v}`);
    assert.equal(git(checkout, "rev-parse", "HEAD"), commit);
    for (const [command, env] of [[sign, key], [publish]]) refused(await run(command, env), `HEAD (${commit}) steht nicht auf v${v}`);
    // The tag moved on GitHub only: this clone still has the old one.
    git(repo, "tag", "-f", `v${v}`, commit);
    for (const [command, env] of [[sign, key], [publish]]) refused(await run(command, env), "zeigt auf origin auf");
  }));

test("sign_stops_when_a_file_of_the_draft_changes_during_the_upload", () =>
  inTemp(async (dir) => {
    const { key, run } = release(dir);
    const output = join(dir, "output.txt");
    const r = await run(sign, { ...key, GITHUB_OUTPUT: output, FAKE_GH_SWAP: `RAK_${v}_x64.deb` });
    assert.ok(r.error.includes(`RAK_${v}_x64.deb im Entwurf hat eine andere`), r.error);
    assert.deepEqual(changes(r), ["upload"]);
    assert.ok(!existsSync(output));
  }));

for (const latest of ["v1.2.3", "v1.2.4", "v1.10.0", "v2.0.0", "nightly"]) {
  test(`nothing_happens_when_the_latest_release_is_${latest}`, () =>
    inTemp(async (dir) => {
      const { key, run } = release(dir, { latest });
      for (const [command, env] of [[check], [sign, key], [publish]]) {
        const r = await run(command, env);
        refused(r, latest === "nightly" ? "nicht lesbar" : `${latest} ist schon veröffentlicht`);
        assert.equal(r.calls.length, 1);
      }
    }));
}

test("sign_and_rehearse_refuse_a_wrong_key_before_anything_else", () =>
  inTemp(async (dir) => {
    const { key, run } = release(dir);
    const cases = [
      ["Falsches Passwort", { RAK_SIGNING_PASSWORD: "wrong password" }],
      ["Falsches Passwort", { RAK_SIGNING_PASSWORD: `${PASSWORD}\n\n` }],
      ["Reserveschlüssel", { RAK_SIGNING_KEY: reserveJson }],
      ["RAK_SIGNING_KEY fehlt", { RAK_SIGNING_KEY: "" }],
      ["RAK_SIGNING_PASSWORD fehlt", { RAK_SIGNING_PASSWORD: undefined }],
      ["kein gültiges JSON", { RAK_SIGNING_KEY: keyJson.slice(5) }],
    ];
    for (const [message, wrong] of cases) {
      for (const command of [sign, rehearse]) {
        const r = await run(command, { ...key, ...wrong });
        refused(r, message);
        assert.deepEqual(r.calls, []);
      }
    }
    // The key opens, but RAK does not know it: without the test's publicKey, the real one counts.
    for (const command of [sign, rehearse]) {
      refused(await run((o) => command({ ...o, publicKey: undefined }), key), "nicht der in RAK eingebettete");
    }
  }));

test("rehearse_signs_without_github", () =>
  inTemp(async (dir) => {
    const r = await fakeGitHub(dir, {}).run(rehearse, {}, { RAK_SIGNING_KEY: keyJson, RAK_SIGNING_PASSWORD: PASSWORD });
    assert.equal(r.error, "");
    assert.ok(r.out.includes("Probe erfolgreich"), r.out);
    assert.deepEqual(r.calls, []);
  }));

test("changelog_wants_the_heading_of_the_manifest", () =>
  inTemp((dir) => {
    const lines = [];
    const run = (heading) => {
      writeFileSync(join(dir, "CHANGELOG.md"), `# Changelog\n\n${heading}\n\nText.\n`);
      return changelog({ version: v, root: dir, log: (l) => lines.push(l) });
    };
    run(`## ${v} \u2013 2026-12-15`);
    assert.deepEqual(lines, [`CHANGELOG: Abschnitt ${v} vom 2026-12-15, 7 Bytes`]);
    // two quotes, 57342 characters: the most that leaves room for the list of files
    const long = (n) => run(`## ${v} \u2013 2026-12-15\n\n${"x".repeat(n)}\n\n## 1.2.2 \u2013 2026-12-01`);
    long(57342);
    assert.throws(() => long(57343), /57345 Bytes, ins Manifest passen höchstens 57344/);
    for (const bad of [`## ${v}`, `## ${v} - 2026-12-15`, `## ${v} \u2013 15.12.2026`, "## Unreleased", "## 1.2.30 \u2013 2026-12-15"]) {
      assert.throws(() => run(bad), SignError, bad);
    }
  }));

test("an_unexpected_error_shows_its_place_but_not_its_message", () => {
  const text = errorText(Object.assign(new TypeError(`bad value '${PASSWORD}'`), { code: "ERR_X" }));
  assertNoSecret(text, "an unexpected error");
  assert.match(text, /^FEHLER: unerwarteter Fehler TypeError ERR_X\n\s+at .*test-release-ci\.mjs/);
  assert.equal(errorText(new FinishError("Text")), "FEHLER: Text");
});

test("command_line_refuses_wrong_calls_and_hides_the_key", () => {
  const cli = (...args) => {
    const env = { ...process.env, RAK_SIGNING_KEY: keyJson, RAK_SIGNING_PASSWORD: PASSWORD };
    const r = spawnSync(process.execPath, [join(scripts, "release-ci.mjs"), ...args], { encoding: "utf8", env });
    const out = `${r.stdout}${r.stderr}`;
    assertNoSecret(out, "the command line output");
    assert.equal(r.status, 1, out);
    return out;
  };
  for (const args of [[], ["toString"], ["guard", v], ["check"], ["changelog"], ["sign", v, "x"], ["rehearse", "--key", "x"]]) {
    assert.ok(cli(...args).includes("FEHLER: Aufruf:"), args.join(" "));
  }
  assert.ok(cli("publish", "1.2").includes("Version muss X.Y.Z sein"));
  assert.ok(cli("rehearse").includes("nicht der in RAK eingebettete"));
});

// -------------------------------------------------------------------------------------

let failed = 0;
for (const [name, fn] of tests) {
  try {
    await fn();
    console.log(`ok   ${name}`);
  } catch (e) {
    failed++;
    console.log(`FAIL ${name}\n${e.stack}`);
  }
}
if (failed > 0) {
  console.log(`${failed} failed`);
  process.exit(1);
}
console.log("all passed");
