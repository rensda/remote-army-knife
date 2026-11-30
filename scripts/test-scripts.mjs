// Runs the release-script tests for the current platform.
// win32: PowerShell test; darwin: bash test; elsewhere: nothing to run.
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";

function run(cmd, args) {
  const r = spawnSync(cmd, args, { stdio: "inherit" });
  if (r.error) {
    console.error(r.error.message);
    process.exit(1);
  }
  process.exit(r.status ?? 1);
}

if (process.platform === "win32") {
  run("powershell", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "scripts/test-verify-release.ps1"]);
} else if (process.platform === "darwin") {
  if (!existsSync("scripts/test-verify-release-macos.sh")) {
    console.log("scripts/test-verify-release-macos.sh not present; skipping script tests");
    process.exit(0);
  }
  run("bash", ["scripts/test-verify-release-macos.sh"]);
} else {
  console.log("no script tests on this platform");
  process.exit(0);
}
