// End-to-end smoke test of the built app (Windows, debug build), through tauri-driver and
// Edge WebDriver: start RAK, create a vault in a temp folder, see the main window, lock,
// unlock. See README.md in this folder.
//
// Environment:
//   RAK_E2E_APP       path of the built RAK.exe (required)
//   TAURI_DRIVER      path of tauri-driver (default: tauri-driver on PATH)
//   MSEDGEDRIVER      path of msedgedriver.exe (default: msedgedriver on PATH)
//   RAK_E2E_ARTIFACTS folder for screenshots on failure (default: ./artifacts)
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { after, before, test } from "node:test";
import { Builder, By, Capabilities, Key, until } from "selenium-webdriver";

const PORT = 4444;
const PASSWORD = "Ochre-Lantern-Quartz-Meadow-47!";
const WAIT = 60_000;

const app = process.env.RAK_E2E_APP;
const artifacts = resolve(process.env.RAK_E2E_ARTIFACTS ?? "artifacts");
const temp = mkdtempSync(join(tmpdir(), "rak-e2e-"));
const vaultPath = join(temp, "e2e.rmvault");

let tauriDriver;
let driver;

async function serverReady(deadline) {
  while (Date.now() < deadline) {
    // It exits at once when the port is taken, e.g. by a tauri-driver left from another run.
    if (tauriDriver.exitCode !== null) throw new Error(`tauri-driver exited with ${tauriDriver.exitCode}`);
    try {
      // tauri-driver forwards /status to the native driver, which may still be starting.
      if ((await fetch(`http://127.0.0.1:${PORT}/status`)).ok) return;
    } catch {
      // not listening yet
    }
    await new Promise((ok) => setTimeout(ok, 250));
  }
  throw new Error(`tauri-driver and the native driver not ready on port ${PORT}`);
}

before(async () => {
  assert.ok(app && existsSync(app), "RAK_E2E_APP must name the built RAK.exe");
  const args = process.env.MSEDGEDRIVER ? ["--native-driver", process.env.MSEDGEDRIVER] : [];
  // The app inherits this environment through tauri-driver and msedgedriver. Both hooks
  // work in debug builds only (src-tauri/src/e2e.rs).
  const env = { ...process.env, RAK_E2E: "1", RAK_E2E_VAULT_PATH: vaultPath };
  // Pipes, not inherited handles: the native driver and the app inherit them from
  // tauri-driver, and a handle of this process held by a leftover child would keep the test
  // runner waiting after the test.
  tauriDriver = spawn(process.env.TAURI_DRIVER ?? "tauri-driver", args, { env, stdio: ["ignore", "pipe", "pipe"] });
  tauriDriver.stdout.on("data", (d) => process.stderr.write(d));
  tauriDriver.stderr.on("data", (d) => process.stderr.write(d));
  tauriDriver.on("error", (e) => console.error("tauri-driver:", e));
  await serverReady(Date.now() + 30_000);

  const capabilities = new Capabilities();
  capabilities.set("tauri:options", { application: app });
  capabilities.setBrowserName("wry");
  driver = await new Builder().withCapabilities(capabilities).usingServer(`http://127.0.0.1:${PORT}/`).build();
});

/** Ends tauri-driver (and with it the native driver); SIGKILL if it ignores the request. */
async function stopTauriDriver() {
  if (!tauriDriver || tauriDriver.exitCode !== null || tauriDriver.signalCode !== null) return;
  const exited = new Promise((ok) => tauriDriver.once("exit", ok));
  tauriDriver.kill();
  const timer = setTimeout(() => tauriDriver.kill("SIGKILL"), 5_000);
  await exited;
  clearTimeout(timer);
  tauriDriver.stdout.destroy();
  tauriDriver.stderr.destroy();
}

after(async () => {
  try {
    await driver?.quit();
  } finally {
    await stopTauriDriver();
    rmSync(temp, { recursive: true, force: true });
  }
});

/** A screenshot of the window, for the artifact, when a step fails. */
async function step(name, fn) {
  try {
    await fn();
  } catch (e) {
    try {
      mkdirSync(artifacts, { recursive: true });
      writeFileSync(join(artifacts, `${name}.png`), await driver.takeScreenshot(), "base64");
      writeFileSync(join(artifacts, `${name}.html`), await driver.getPageSource());
    } catch (shot) {
      console.error("no screenshot:", shot.message);
    }
    throw e;
  }
}

const shown = async (css) => {
  const el = await driver.wait(until.elementLocated(By.css(css)), WAIT, `waiting for ${css}`);
  await driver.wait(until.elementIsVisible(el), WAIT, `waiting until ${css} is visible`);
  return el;
};

const gone = (css) =>
  driver.wait(async () => (await driver.findElements(By.css(css))).length === 0, WAIT, `waiting until ${css} is gone`);

// Selectors use structure, not text, so the test does not depend on the UI language.
test("create a vault, lock and unlock", async () => {
  await step("1-welcome", async () => {
    // First start with no settings: the welcome card; its primary button creates a vault.
    await (await shown(".screen .screen-card button.primary")).click();
  });

  await step("2-create", async () => {
    const form = await shown(".screen form.screen-card");
    // "Choose…" opens the save dialog; RAK_E2E_VAULT_PATH answers it without a dialog.
    await form.findElement(By.css(".row button[type=button]")).click();
    const location = await form.findElement(By.css(".row input"));
    await driver.wait(async () => (await location.getAttribute("value")) === vaultPath, WAIT, "vault path set");
    const passwords = await form.findElements(By.css("input[type=password]"));
    assert.equal(passwords.length, 2);
    await passwords[0].sendKeys(PASSWORD);
    await passwords[1].sendKeys(PASSWORD);
    await form.findElement(By.css("input[type=checkbox]")).click();
    const create = await form.findElement(By.css("button[type=submit].primary"));
    await driver.wait(until.elementIsEnabled(create), WAIT, "create button enabled");
    await create.click();
  });

  await step("3-main-window", async () => {
    await shown(".main-window");
    await gone(".screen form.screen-card");
    assert.ok(existsSync(vaultPath), "the vault file exists");
  });

  await step("4-lock", async () => {
    // Ctrl+L locks (also File > Lock).
    await driver.actions().keyDown(Key.CONTROL).sendKeys("l").keyUp(Key.CONTROL).perform();
    await shown(".screen form.screen-card input[type=password]");
    await gone(".main-wrap .main-window");
  });

  await step("5-unlock", async () => {
    const form = await shown(".screen form.screen-card");
    await form.findElement(By.css("input[type=password]")).sendKeys(PASSWORD);
    await form.findElement(By.css("button[type=submit].primary")).click();
    await shown(".main-wrap .main-window");
    await gone(".screen form.screen-card");
  });
});
