// Runs the release-script tests for the current platform.
// win32: PowerShell test; darwin: bash test; elsewhere: nothing to run.
import { spawnSync } from "node:child_process";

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
  run("bash", ["scripts/test-verify-release-macos.sh"]);
} else {
  console.log("no script tests on this platform");
  process.exit(0);
}
