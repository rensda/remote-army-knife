// Runs the release-script tests.
// - verify-release: win32 PowerShell test, darwin and Linux bash tests.
// - release-finish, release-ci: on every platform (Node only).
// - release guards: release.ps1 (win32), release-macos.sh and release-linux.sh (darwin,
//   Linux, Git Bash on Windows) must refuse an update-test build before doing anything.
// - update-test-server: on every platform (Node only).
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

let failed = 0;

/**
 * The environment for Windows PowerShell 5.1 (`powershell`). Started from PowerShell 7 (as
 * on GitHub's Windows runners), it inherits pwsh's PSModulePath and then cannot load its own
 * modules (Get-FileHash not found). Without PSModulePath it rebuilds its default.
 */
function windowsPowerShellEnv(env = process.env) {
  const out = { ...env };
  for (const k of Object.keys(out)) if (k.toUpperCase() === "PSMODULEPATH") delete out[k];
  return out;
}

function run(cmd, args) {
  const env = cmd === "powershell" ? windowsPowerShellEnv() : process.env;
  const r = spawnSync(cmd, args, { stdio: "inherit", env });
  if (r.error) {
    console.error(r.error.message);
    failed++;
  } else if (r.status !== 0) {
    failed++;
  }
}

// --- verify-release ----------------------------------------------------------
if (process.platform === "win32") {
  run("powershell", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "scripts/test-verify-release.ps1"]);
} else if (process.platform === "darwin") {
  run("bash", ["scripts/test-verify-release-macos.sh"]);
} else if (process.platform === "linux") {
  run("bash", ["scripts/test-verify-release-linux.sh"]);
  run("bash", ["scripts/test-appimage-tools.sh"]);
} else {
  console.log("no verify-release tests on this platform");
}

// --- release guards ----------------------------------------------------------
// Each case runs a COPY of the release script in an empty temp folder: no repo, no
// tauri.conf.json. Without the guard the copy fails early for another reason (and builds
// nothing); with it, it must fail with the guard message.

/** The environment without anything that could trigger (or hide) the guard. */
function cleanEnv() {
  const env = windowsPowerShellEnv();
  for (const k of Object.keys(env)) {
    if (k === "RAK_UPDATE_TEST_URL" || k === "CARGO_FEATURES" || k.toUpperCase().startsWith("TAURI_")) delete env[k];
  }
  return env;
}

const GUARD_CASES = [
  { name: "RAK_UPDATE_TEST_URL set", env: { RAK_UPDATE_TEST_URL: "http://127.0.0.1:8787/x" }, args: [], refuse: true },
  { name: "CARGO_FEATURES mentions update-test", env: { CARGO_FEATURES: "remote-manager/update-test" }, args: [], refuse: true },
  { name: "TAURI_* mentions update-test", env: { TAURI_CLI_ARGS: "--features update-test" }, args: [], refuse: true },
  { name: "argument mentions update-test", env: {}, args: ["--features", "update-test"], refuse: true },
  { name: "plain run is not refused by the guard", env: {}, args: [], refuse: false },
];

function guardCases(label, script, interpreter) {
  for (const c of GUARD_CASES) {
    const dir = mkdtempSync(join(tmpdir(), "rak-guard-"));
    try {
      mkdirSync(join(dir, "scripts"));
      const copy = join(dir, "scripts", script);
      copyFileSync(join("scripts", script), copy);
      const [cmd, pre, path] = interpreter(copy);
      const r = spawnSync(cmd, [...pre, path, ...c.args], {
        cwd: dir,
        env: { ...cleanEnv(), ...c.env },
        encoding: "utf8",
        timeout: 60_000,
      });
      const out = `${r.stdout ?? ""}${r.stderr ?? ""}`;
      const refused = r.status !== 0 && out.includes("refusing to build a release with update-test");
      if (r.error) {
        console.log(`FAIL ${label}: ${c.name} (${r.error.message})`);
        failed++;
      } else if (refused !== c.refuse) {
        console.log(`FAIL ${label}: ${c.name} (exit ${r.status})\n${out}`);
        failed++;
      } else if (!c.refuse && r.status === 0) {
        console.log(`FAIL ${label}: ${c.name} (the copy without a repo must not succeed)`);
        failed++;
      } else {
        console.log(`ok   ${label}: ${c.name}`);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
}

if (process.platform === "win32") {
  guardCases("release.ps1", "release.ps1", (p) => ["powershell", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"], p]);
}

/** A POSIX bash: always outside Windows; on Windows only Git Bash/MSYS (not WSL). */
function posixBash() {
  const r = spawnSync("bash", ["-c", "uname -s"], { encoding: "utf8" });
  if (r.error || r.status !== 0) return false;
  return process.platform !== "win32" || /MINGW|MSYS|CYGWIN/.test(r.stdout);
}

if (posixBash()) {
  guardCases("release-macos.sh", "release-macos.sh", (p) => ["bash", [], p.replaceAll("\\", "/")]);
  guardCases("release-linux.sh", "release-linux.sh", (p) => ["bash", [], p.replaceAll("\\", "/")]);
} else {
  console.log("skip release-macos.sh and release-linux.sh guard tests (no POSIX bash)");
}

// --- SBOM cleanup ------------------------------------------------------------
// The per-member sbom-rust.json must be removed under crates/ AND tools/ (rak-sign),
// else the next release fails with "working tree not clean".
for (const [file, cmd] of [
  ["release.ps1", "Get-ChildItem"],
  ["release-macos.sh", "find"],
  ["release-linux.sh", "find"],
]) {
  const line =
    readFileSync(join("scripts", file), "utf8")
      .split("\n")
      .find((l) => l.includes(cmd) && l.includes("sbom-rust.json")) ?? "";
  const ok = /\bcrates\b/.test(line) && /\btools\b/.test(line);
  console.log(`${ok ? "ok  " : "FAIL"} ${file} SBOM cleanup covers crates and tools`);
  if (!ok) failed++;
}

// --- release-finish ----------------------------------------------------------
// Fake gh, fake sign step, throwaway git repos.
run(process.execPath, ["scripts/test-release-finish.mjs"]);

// --- release-ci --------------------------------------------------------------
// The commands of release-publish.yml: fake gh, the committed test key, throwaway git repos.
run(process.execPath, ["scripts/test-release-ci.mjs"]);

// --- update-test-server ------------------------------------------------------
run(process.execPath, ["scripts/test-update-test-server.mjs"]);

// --- workflow policy check ---------------------------------------------------
run(process.execPath, ["scripts/test-check-workflows.mjs"]);

// --- npm lock file check -----------------------------------------------------
run(process.execPath, ["scripts/test-check-lockfiles.mjs"]);

// --- pinned actions against their tags ---------------------------------------
// Offline: the output of git ls-remote is made up. The real check is `npm run check:action-pins`.
run(process.execPath, ["scripts/test-check-action-pins.mjs"]);

// --- release guard and release notes -----------------------------------------
run(process.execPath, ["scripts/test-release-helpers.mjs"]);

if (failed > 0) {
  console.log(`${failed} script test(s) failed`);
  process.exit(1);
}
console.log("all script tests passed");
