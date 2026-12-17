// End-to-end smoke test of the built app (Windows, debug build), through Edge WebDriver:
// start RAK, create a vault in a temp folder, see the main window, lock, unlock. See
// README.md in this folder.
//
// Windows: the test starts RAK itself with WebView2's remote debugging port open and
// attaches msedgedriver to it (`debuggerAddress`, Microsoft's documented way for WebView2
// apps). Elsewhere (Linux, development only) tauri-driver starts the app.
//
// Environment:
//   RAK_E2E_APP       path of the built app (required)
//   MSEDGEDRIVER      path of msedgedriver.exe (default: msedgedriver on PATH)
//   TAURI_DRIVER      path of tauri-driver, not on Windows (default: tauri-driver on PATH)
//   RAK_E2E_ARTIFACTS folder for screenshots and logs on failure (default: ./artifacts)
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createWriteStream, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { after, before, test } from "node:test";
import { Builder, By, Capabilities, Key, until } from "selenium-webdriver";

const PASSWORD = "Ochre-Lantern-Quartz-Meadow-47!";
const WAIT = 60_000;
const WINDOWS = process.platform === "win32";

const app = process.env.RAK_E2E_APP;
const artifacts = resolve(process.env.RAK_E2E_ARTIFACTS ?? "artifacts");
const temp = mkdtempSync(join(tmpdir(), "rak-e2e-"));
const vaultPath = join(temp, "e2e.rmvault");

/** Child processes this test started, ended in `after`. */
const children = [];
let driver;

/** A free TCP port on 127.0.0.1. */
function freePort() {
  return new Promise((ok, fail) => {
    const server = createServer();
    server.once("error", fail);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => ok(port));
    });
  });
}

/** Starts a child whose output goes to the artifacts folder (and stderr), not to inherited handles. */
function start(name, command, args, env) {
  mkdirSync(artifacts, { recursive: true });
  const log = createWriteStream(join(artifacts, `${name}.log`));
  // Pipes, not inherited handles: a handle of this process held by a leftover grandchild
  // would keep the test runner waiting after the test.
  const child = spawn(command, args, { env, stdio: ["ignore", "pipe", "pipe"] });
  for (const stream of [child.stdout, child.stderr]) {
    stream.on("data", (d) => {
      log.write(d);
      process.stderr.write(d);
    });
  }
  child.on("error", (e) => console.error(`${name}:`, e));
  children.push({ child, log });
  return child;
}

/** Waits until `url` answers with 2xx; fails early when `child` exits. */
async function answers(url, child, what) {
  const deadline = Date.now() + WAIT;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`${what} exited with ${child.exitCode}`);
    try {
      if ((await fetch(url)).ok) return;
    } catch {
      // not listening yet
    }
    await new Promise((ok) => setTimeout(ok, 250));
  }
  throw new Error(`${what} not ready at ${url}`);
}

before(async () => {
  assert.ok(app && existsSync(app), "RAK_E2E_APP must name the built app");
  // Both hooks work in debug builds only (src-tauri/src/e2e.rs).
  const env = { ...process.env, RAK_E2E: "1", RAK_E2E_VAULT_PATH: vaultPath };
  const driverPort = await freePort();
  const capabilities = new Capabilities();

  if (WINDOWS) {
    const debugPort = await freePort();
    const rak = start("rak", app, [], { ...env, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${debugPort}` });
    // The port opens once the window's WebView2 runs.
    await answers(`http://127.0.0.1:${debugPort}/json/version`, rak, "RAK (WebView2 remote debugging)");
    const msedgedriver = start(
      "msedgedriver",
      process.env.MSEDGEDRIVER ?? "msedgedriver",
      [`--port=${driverPort}`, "--verbose"],
      process.env,
    );
    await answers(`http://127.0.0.1:${driverPort}/status`, msedgedriver, "msedgedriver");
    capabilities.setBrowserName("webview2");
    capabilities.set("ms:edgeOptions", { debuggerAddress: `127.0.0.1:${debugPort}` });
  } else {
    // tauri-driver listens on --port and starts the native driver on --native-port.
    const nativePort = await freePort();
    const tauriDriver = start(
      "tauri-driver",
      process.env.TAURI_DRIVER ?? "tauri-driver",
      ["--port", `${driverPort}`, "--native-port", `${nativePort}`],
      env,
    );
    await answers(`http://127.0.0.1:${driverPort}/status`, tauriDriver, "tauri-driver");
    capabilities.setBrowserName("wry");
    capabilities.set("tauri:options", { application: app });
  }
  driver = await new Builder().withCapabilities(capabilities).usingServer(`http://127.0.0.1:${driverPort}/`).build();
});

/** Ends a child; SIGKILL if it ignores the request. */
async function stop({ child, log }) {
  if (child.exitCode === null && child.signalCode === null) {
    const exited = new Promise((ok) => child.once("exit", ok));
    child.kill();
    const timer = setTimeout(() => child.kill("SIGKILL"), 5_000);
    await exited;
    clearTimeout(timer);
  }
  child.stdout.destroy();
  child.stderr.destroy();
  log.end();
}

after(async () => {
  try {
    await driver?.quit();
  } finally {
    // The app last: the driver first lets go of it.
    for (const c of children.reverse()) await stop(c);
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
