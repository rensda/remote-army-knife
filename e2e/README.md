# End-to-end smoke test

`smoke.test.mjs` drives the built app through Edge WebDriver (msedgedriver): start RAK,
create a vault in a temp folder with a test password, wait for the main window, lock
(Ctrl+L), unlock. On Windows the test starts RAK itself with
`RAK_E2E_DEBUG_PORT=<free port>` (RAK opens WebView2's remote debugging port there) and attaches
msedgedriver to it (`ms:edgeOptions.debuggerAddress`, see Microsoft's
[WebView2 WebDriver guide](https://learn.microsoft.com/microsoft-edge/webview2/how-to/webdriver)).
On Linux [tauri-driver](https://crates.io/crates/tauri-driver) starts it. CI:
`.github/workflows/e2e.yml` (Windows). Selectors use the page structure, not text, so the UI language does not matter.

## Test-only hooks (debug builds only)

WebDriver cannot click native file dialogs, and RAK removes `WEBVIEW2_*` variables at start
(they could redirect the WebView2 runtime), which is how msedgedriver reaches the WebView2
runtime. `src-tauri/src/e2e.rs` has hooks that exist only in debug builds; a release
build ignores the variables:

| Variable | Effect |
|----------|--------|
| `RAK_E2E=1` | switches the hooks on; the `WEBVIEW2_*` variables stay |
| `RAK_E2E_DEBUG_PORT=<port>` | with `RAK_E2E=1`, Windows: every RAK window opens WebView2's remote debugging port there, set through the WebView2 API, because WebView2 ignores `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` in an elevated process |
| `RAK_E2E_VAULT_PATH=<absolute path>` | with `RAK_E2E=1`: the "new vault" save dialog is not shown, this path is the answer |

The test sets them for the app it starts.

## Run it on Windows

```powershell
npm ci
cargo tauri build --debug --no-bundle          # target\debug\RAK.exe, frontend embedded
# msedgedriver.exe with the major version of the installed WebView2 Runtime, from
# https://developer.microsoft.com/microsoft-edge/tools/webdriver/
cd e2e
npm ci
$env:RAK_E2E_APP = (Resolve-Path ..\target\debug\RAK.exe)
$env:MSEDGEDRIVER = "C:\path\to\msedgedriver.exe"   # or put it on PATH
npm test
```

The test uses the normal settings folder of the user who runs it: on a PC with an existing
RAK setup it starts at the unlock screen instead of the welcome screen and fails. Run it in
a fresh Windows user account or a VM. On failure, a screenshot and the page source of the
failing step land in `artifacts/` (`RAK_E2E_ARTIFACTS`), next to the output of RAK and the
driver (`rak.log`, `msedgedriver.log`).

## Linux (development only)

Not part of CI and not known to work: in a headless container (Xvfb, no GPU) session
creation through WebKitWebDriver hung, with the old and the new version of the test.

The same test runs against a Linux debug build with WebKitWebDriver (`webkit2gtk-driver`)
under Xvfb; there `RAK_E2E_APP` is `target/debug/remote-manager` (built with
`cargo build -p remote-manager --features tauri/custom-protocol` after `npm run vite:build`)
and tauri-driver (`cargo install --locked tauri-driver --version =2.2.0`) must be on PATH or
in `TAURI_DRIVER`. Point `XDG_CONFIG_HOME` and `XDG_DATA_HOME` at empty
folders so it starts at the welcome screen: `xvfb-run -a npm test`.
