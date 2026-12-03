# Plan 18: Windows 11 look on Windows, Mac look on macOS

Status: draft for René's approval (2026-12-03). Branch `feat/plan18-native-look`, cut from `main` = `1486134` (v1.6.1).

## Intent

René asked for RAK to get "the same design in Windows and Mac like on the other repos (PWGen and QRiFi)". Both apps got a new look on 2026-12-03:

- PWGen `5142507`: "New look: Windows 11 style on Windows, Mac style on macOS".
- QRiFi `752be55`: "Windows: Windows 11 style controls".

**The why:** RAK, PWGen and QRiFi should look like one family. On each system they should look at home: Windows 11 on Windows, a real Mac app on the Mac.

**Who uses it:**
- The team of 5 on Windows.
- On the Mac, only René, on his MacBook Air, mostly for SSH and RDP (René, 2026-12-03).

## Decisions René made

1. **Option B:** the look plus the Mac structure. On the Mac, the in-window menu bar goes away, RAK's menus move into the real macOS menu bar, Settings opens with ⌘, and the main actions sit in a toolbar in the title bar. Option A (look only, in-window menu bar stays on the Mac) was rejected.
2. **Mac toolbar:** a few daily actions for SSH/RDP use, because René is the only Mac user. My proposal of sidebar, New session, Connect and Lock was not objected to. The Mac side is tested by René alone (light acceptance).
3. **Native Mac menus via one narrow bridge command** (approach 1 below).

## Goals

- **Windows:** the PWGen/QRiFi Windows 11 look.
  - Their palette, indigo accent, Segoe UI Variable font, rounded cards and buttons.
  - Switches instead of tick boxes, segmented selectors for short choices, text boxes with an accent underline on focus.
- **macOS:** a Mac look in the spirit of PWGen.swift and QRiFi.swift.
  - System font, Mac-style controls, grouped dialog forms, indigo accent.
  - Native menu bar, toolbar in the title bar, Settings with ⌘,.
- **New setting "Appearance: System / Light / Dark"** on both systems, like PWGen. Saved per PC.
- **Unchanged behaviour:** every function, shortcut, setting and saved byte works as before. Only the look changes, plus where the Mac menus live and the new Appearance setting.

## Non-goals

- Native right-click menus on the Mac. RAK's own context menus get a Mac look, and making them native would be a later, separate change.
- Mica, acrylic or Mac vibrancy backgrounds. They need transparent windows, and on the Mac the `macOSPrivateApi` flag, which RAK will not turn on.
- New layouts for dialogs, a custom Windows title bar, or a new icon set beyond the four toolbar icons.
- Terminal colours: the per-session terminal theme stays. Protocol badge colours and folder colours stay.
- Windows menus: they stay in the window, restyled only.

## Anti-goals (a failure even if it "works")

- Losing keyboard or screen-reader access. A switch must stay a real `<input type="checkbox">` with `role="switch"`, and a segmented control must be a radio group operable with the arrow keys.
- Widening the webview's permissions beyond what this plan lists (one RAK command plus window-drag permissions).
- A native menu that keeps working while RAK is locked.
- A shortcut that fires twice on the Mac (native menu plus React handler).
- Any change to vault data, settings semantics or shortcuts on Windows.

## Constraints

- **One web UI** for both systems (Tauri 2 + React).
  - Today's colours are CSS variables in `src/styles/theme.css`; layout and components are in `src/styles/app.css` (1,214 lines).
  - `src/lib/platform.ts` already has `isMac()`.
- **The capability file** `src-tauri/capabilities/default.json` is an allowlist ("exactly what the UI uses … no core:default"). New entries are named in this design; nothing else.
- **Locale files:**
  - five languages (en, de, fr, es, it);
  - non-ASCII text is changed only through a Node script, then `npm run translations`.
- **Plans running in parallel:**
  - Plan 16 (hardening) is in design.
    - It owns `src-tauri/src/settings.rs` and will touch dialogs. Plan 18 adds one settings field.
    - **My call:** plan 18 is implemented before plan 16's implementation starts, and plan 16 then builds on it.
  - Plan 17 (ARM64/Apple Silicon, own worktree `C:\Claude Code\rak-plan17`) touches the updater, release and CI files. No overlap.
- **Identity, merge and release rules** are as for every RAK plan:
  - noreply identity and the trailer;
  - local `--no-ff` merges only on René's word;
  - no `gh pr merge`.

## Reference implementation (read these, don't guess)

**Windows:** `C:\Claude Code\PasswortGenerator\PWGen.cs`

| Class / method | What it defines |
|---|---|
| `Palette` (around line 315) | light/dark colours |
| `Ui.Font` | Segoe UI Variable Text with fallback to Segoe UI |
| `CardPanel` | radius 8 |
| `FluentButton` | radius 6; accent fill with hover +12 % white and pressed +15 % black; neutral fill with border |
| `ToggleSwitch` | track = height pill; fill accent when on, input colour when off |
| `Segmented` | outer radius 7 on card colour with border; selected segment radius 5 in accent with white text; others card mixed 7 % toward text |
| Text box | radius 5 with border; bottom line 1 px subtext, 2 px accent when focused |

QRiFi's `QRiFi.cs` uses the same palette with a slightly lighter background (`#F9F9FB`).

**Mac:** `PasswortGenerator/mac/PWGen.swift`, `QRiFi/mac/QRiFi.swift`:
- `.formStyle(.grouped)`;
- the main action tinted indigo (`rgb(79,70,229)`);
- actions in `.toolbar`;
- language and appearance in a `Settings {}` scene;
- cards with radius 12 on `controlBackgroundColor`.

## Approaches considered (for the Mac menus)

1. **One narrow bridge command (chosen by René).** React already builds the menus as a list (`menus: MenuDef[]` in `src/layout/MainWindow.tsx`), translated and with greyed-out state. On the Mac, React sends that list to one new Rust command. The command checks it and builds the native menu; a click comes back as an event. Windows and Mac menus come from the same list (no drift, five languages for free). The cost is one new command and its validation.
2. **Tauri's JavaScript menu API.** The least code, but it needs the generic `core:menu:*` permissions, so the webview could build any menu. This runs against the allowlist rule. Rejected.
3. **Menus written in Rust** (extending `src-tauri/src/mac_menu.rs`). Every label would be written twice (Rust and locale JSON, ×5 languages), greying out would still need a bridge, and the Windows and Mac menus could drift. Rejected.

**For the look there is one sensible way:** one UI, an OS marker on the page root, and two sets of CSS variables, plus two small components. Adding a UI kit (Fluent UI React plus a Mac kit) would mean two large dependencies fighting RAK's existing CSS. Rejected.

## Design

### 1. OS marker and tokens

- At start (`src/main.tsx`), set `document.documentElement.dataset.os = isMac() ? "mac" : "windows"`. Detached tab windows load the same entry, so they get it too.
- `theme.css` gets token sets for `[data-os="windows"]` and `[data-os="mac"]`, each in light and dark. Existing token names stay (`--bg`, `--panel`, `--panel-2`, `--border`, `--fg`, `--muted`, `--accent`, `--accent-fg`, `--selected`, `--danger`, `--warn`, `--ok`). New tokens: `--input`, `--sidebar`, `--radius-card`, `--shadow`.
- Unchanged: the protocol badges, `--folder-*`, `--term-*`.

**Windows tokens** (copied from PWGen `Palette`):

| token | light | dark |
|---|---|---|
| `--bg` | `#F3F3F6` | `#202022` |
| `--panel` | `#FFFFFF` | `#2B2B2E` |
| `--input` | `#FBFBFC` | `#343438` |
| `--sidebar` | `#F3F3F6` (same as bg; tree sits on the window) | `#202022` |
| `--border` | `#DEDEE4` | `#404046` |
| `--fg` | `#1A1A1E` | `#F5F5F7` |
| `--muted` | `#606068` | `#A0A0A8` |
| `--accent` | `#4F46E5` | `#6E66FF` |
| `--selected` | `#E6E5FB` (accent mixed 86 % toward white) | `#3F3D6D` (accent mixed 70 % toward panel) |
| `--danger` / `--warn` / `--ok` | `#C42B1C` / `#C46200` / `#107C10` | `#FF99A4` / `#FCB900` / `#6CCB5F` |

**Windows sizes:**
- font `"Segoe UI Variable Text", "Segoe UI", sans-serif`, 13 px (PWGen 10 pt);
- buttons and inputs radius 6, cards and dialogs radius 8.

**Mac tokens** (approximating macOS 14/15 system colours; the builder tunes them side by side with PWGen on the Mac):

| token | light | dark |
|---|---|---|
| `--bg` | `#ECECEC` | `#1E1E1E` |
| `--panel` | `#FFFFFF` | `#2C2C2E` |
| `--input` | `#FFFFFF` | `#1C1C1E` |
| `--sidebar` | `#E8E8E8` | `#252527` |
| `--border` | `#D2D2D7` | `#3A3A3C` |
| `--fg` | `#1D1D1F` | `#F5F5F7` |
| `--muted` | `#6E6E73` | `#98989D` |
| `--accent` | `#4F46E5` | `#6E66FF` |
| `--selected` | `#E6E5FB` | `#3F3D6D` |

**Mac sizes:**
- font `-apple-system, BlinkMacSystemFont, sans-serif`, 13 px; mono `"SF Mono", Menlo, monospace`;
- buttons and inputs radius 6, cards and dialogs radius 10.

**Accent on the Mac:** indigo everywhere, not the user's system accent, so the three apps match.

### 2. Controls

- **`Switch`** (new, `src/components/Switch.tsx`):
  - Markup: `<label><input type="checkbox" role="switch" …/><span class="switch-track"/>{label}</label>`.
  - The input is visually hidden but focusable; the track is drawn in CSS.
  - Windows: 40×20 pill, knob 12 px (14 px on hover), accent fill when on, `--input` with a `--muted` border when off.
  - Mac: 32×18 pill, white knob with a soft shadow, accent fill when on, grey track when off.
  - **All 14 tick boxes become switches**, except two: `create.no_recovery_ack` ("I understand there is no recovery") and `files.apply_all` ("apply to all"). Both are confirmations rather than on/off settings; they keep the tick box with the new look (rounded 4 px, accent fill). This is my call.
- **`Segmented`** (new, `src/components/Segmented.tsx`):
  - A `role="radiogroup"` of `role="radio"` buttons. Arrow keys move the choice, and Tab enters and leaves the group as one stop.
  - Windows look as PWGen `Segmented`. Mac look: grey track, selected segment a white raised chip (dark: `#636366`) with a shadow and no accent.
  - **Used for** fixed choices of 2–3 short options:
    - Appearance (new);
    - RDP colour depth;
    - VNC quality;
    - serial parity, stop bits, flow control and line ending.
  - Every other dropdown stays a `<select>` with the new look: protocol, folder, credential, auth kind, resolution, tunnel, baud, data bits, terminal theme, charset, serial port, language, autolock, and the audit filter.
- **Text inputs and selects:**
  - Windows: `--input` fill, 1 px `--border`, 1 px `--muted` bottom line, 2 px accent bottom line when focused (as PWGen).
  - Mac: `--input` fill, 1 px `--border`; when focused, a 3 px accent focus ring at 35 % opacity (`box-shadow`).
- **Buttons:**
  - Neutral: `--panel` fill with `--border`.
  - Primary: accent fill with white text; Windows hover/pressed as `FluentButton`, Mac pressed a little darker.
  - Danger: as today.
- **Button order in dialogs:** stays as today (Cancel, then the primary button on the right) on both systems. That's correct on the Mac, and on Windows it avoids a visual order that differs from the Tab order. This is my call.

### 3. Surfaces

- **Start screens and lock screen:** the card on `--bg`, radius per OS, with a soft shadow.
- **Dialogs (`Modal`):**
  - Windows 11 style: the content area on `--panel` and a footer band on `--bg` holding the buttons.
  - Mac: one `--panel` sheet with radius 10, fields grouped in inset rounded groups (like `.formStyle(.grouped)`), and buttons bottom right.
  - The markup stays; the look comes from CSS under `[data-os]`, plus a group wrapper where a dialog has none (the session editor's sections).
- **Sidebar and tree:**
  - Windows: tree on `--sidebar`; the selected row has a radius-4 `--selected` background with a 3 px accent pill on the left.
  - Mac: tree on `--sidebar`; the selected row is a radius-5 accent fill with white text while the tree has focus, and `--selected` with normal text when it doesn't.
- **Tabs, status bar and right-click menus:**
  - Tabs: the active tab on `--panel` with rounded top corners.
  - Status bar: `--bg` with `--muted` text.
  - Right-click menus: radius 8 (Windows) / 6 (Mac) with a shadow; the highlighted item is `--selected` (Windows) or accent with white text (Mac).
- **In-window menu bar** (Windows only): flat on `--bg`. The open menu entry is radius 4 on `--selected`; drop-down menus look like the right-click menus.

### 4. Appearance setting (both systems)

- **Field:** `Settings.appearance: Appearance` with `enum Appearance { System, Light, Dark }`, serde `"system" | "light" | "dark"`, default `System`.
  - Read leniently: an unknown or broken value means `System`, and never resets the whole file. The same rule as the other lenient fields.
  - TypeScript: `appearance: "system" | "light" | "dark"` in the settings type.
- **Applying it:**
  - The Rust side sets the window theme with `set_theme(None | Some(Light) | Some(Dark))` on the main window and every `tab-*` window:
    - at start (window builders in `lib.rs` and `commands.rs` around line 1147);
    - after `settings_set` saved a changed value.
  - On Windows this also switches the title bar. Tauri passes the theme to the webview, so `prefers-color-scheme` follows and the CSS keeps using media queries.
  - **Builder's first step (spike):** check on Windows (WebView2) and on the Mac (WKWebView) that `prefers-color-scheme` really follows `set_theme`.
  - **Fallback if it doesn't:** add `data-theme="light|dark"` on `<html>` from the setting (and from `matchMedia` for System), and key the CSS on it.
- **UI:**
  - Settings dialog: a new row "Appearance" with a `Segmented` control (System / Light / Dark), placed under Language.
  - New locale keys: `settings.appearance`, `settings.appearance_system`, `settings.appearance_light`, `settings.appearance_dark`.
- **Ownership:** `settings.rs` belongs to plan 16. This plan adds only the field, its lenient reader and tests.

### 5. Mac window and toolbar

- **Main window on macOS:**
  - `title_bar_style(TitleBarStyle::Overlay)` and `hidden_title(true)`;
  - traffic lights at the toolbar's vertical centre (`traffic_light_position`).
- **Toolbar** (new `src/layout/MacToolbar.tsx`):
  - 52 px high, shown only when `data-os="mac"` and a vault is open. It replaces the in-window menu bar on the Mac.
  - Its empty space is a drag area (`data-tauri-drag-region`); double-click zooms the window as on any Mac app.
  - Left padding leaves room for the traffic lights.
- **Contents:**

  ```
  ● ● ●  [≡]  [+]  [▶]                                   [🔒]
  ```

  | Button | Action | Notes |
  |---|---|---|
  | ≡ | show/hide sidebar | |
  | + | New session | |
  | ▶ | Connect | greyed out without a selected session |
  | 🔒 | Lock | |

  - Icon-only buttons with tooltips that name the action and its shortcut.
  - The icons are small inline SVGs drawn for RAK, in the SF Symbols style but not copied from them.
- **While a tab is in full screen** (RDP/VNC): the toolbar is hidden.
- **Start, unlock and lock screens** on the Mac (no toolbar): a 28 px drag strip on top, so the window can still be moved with the hidden title bar.
- **Test builds:** the hidden title would hide the "TEST-BUILD (Updates)" marker of `window_title()`. On the Mac the toolbar (or the drag strip) shows that marker in text when the build has the `update-test` feature, so a test build is never mistaken for a release.
- **Detached tab windows** on the Mac: an overlay title bar with no toolbar, and a 28 px drag strip on top.
- **New capability entries** for `main` and `tab-*`:
  - `core:window:allow-start-dragging`;
  - `core:window:allow-internal-toggle-maximize` (used by `data-tauri-drag-region` for double-click).
  - The builder confirms the exact names against Tauri 2.12's generated schema.

### 6. Native Mac menus (the bridge)

**Command:** `app_menu_set(model: AppMenuModel) -> Res<()>` in `commands.rs`.
- Registered in `lib.rs`, `build.rs` and the capability file as `allow-app-menu-set` (autogenerated permission toml committed, as for every command).
- On Windows it is a no-op returning `Ok(())`.
- It **replaces `set_menu_language`**, which is removed together with its capability entry. The Rust-built menu from `mac_menu::build` stays only as the menu shown before the UI sends its first model.

**Model (serde, camelCase):**

```rust
struct AppMenuModel { lang: String, app: Vec<MenuEntry>, menus: Vec<MenuDto> }
struct MenuDto { title: String, entries: Vec<MenuEntry> }
enum MenuEntry {                       // #[serde(tag = "kind")]
    Item { id: String, label: String, enabled: bool, checked: Option<bool>, shortcut: Option<String> },
    Separator,
}
```

**Validation:** the whole model is rejected with `input.invalid`, and the current menu stays, if any of these fails:
- `lang` is one of `en`, `de`, `fr`, `es`, `it`. Rust uses it for the labels it keeps in `mac_menu.rs` (Hide, Hide Others, Quit), as `set_menu_language` does today;
- at most 8 menus, at most 12 app entries, at most 40 entries per menu;
- `title` and `label` are 1–80 characters with no control characters;
- `id` matches `^[a-z][a-z0-9_.-]{0,63}$` and is unique across the model;
- `shortcut` matches `^CmdOrCtrl(\+Shift)?(\+Alt)?\+([A-Z0-9,]|Backspace|Enter)$`.

There are no submenus (the type has no nesting).

**Building the menu (Rust):**
1. **App menu "RAK":** the model's `app` entries, then separator, Services, Hide, Hide Others, separator, Quit, all predefined. The predefined labels are localised by macOS itself; `mac_menu.rs`'s own labels for Hide/Quit stay as they are today.
2. Then the model's menus in order, with the predefined **Edit** menu inserted after the first model menu and the predefined **Window** menu appended at the end.
3. `checked: Some(_)` becomes a check menu item. A click emits `app-menu` with `{ id }` to the `main` window only.

**Model builder (TypeScript):** `src/lib/appMenu.ts`, a pure function `toAppMenuModel(menus, opts) -> { model, handlers }`.
- `MenuDef` items get a stable `id` (e.g. `"vault.lock"`) and an optional `checked`. The View menu's `"✓ "` label prefix becomes `checked` on the Mac and stays a prefix on Windows.

| Windows menu today | macOS |
|---|---|
| file: New vault, Open vault, Export, Change password, Restore, Export sessions, Import sessions, Audit log, Lock, Quit | **File** menu (title from `menu.file`, as on Windows; no new locale key) with the same items except Quit (the predefined Quit in the RAK menu replaces it) |
| session: New session, New folder, Edit, Duplicate, Delete | **Session** menu, same |
| view: Show sidebar (✓) | **View** menu, a check item |
| tools: Credentials, Known hosts, Settings | **Tools**: Credentials, Known hosts. Settings moves to the RAK menu as "Settings…" ⌘, |
| help: Check for updates, About | Both move to the RAK menu: About RAK, Check for Updates…. The Help menu is left out on the Mac |

The menu titles on the Mac use the same locale keys the Windows menu bar shows today. The builder checks how `MenuBar.tsx` turns `key` into the title.

**Sending the model** (`MainWindow`, Mac only):
- The model is sent whenever it changes: language, selection, locked state, sidebar state.
- Sends are debounced to one per animation frame, and a model equal to the last one sent is skipped.
- `listen("app-menu")` runs the handler of the current model, and unknown ids are ignored.

**Locked or no vault open:** the model holds only About RAK and Check for Updates… (the unlock screen offers updates since 1.5.1), plus New vault and Open vault where the start screen offers them.
- **Settings is not in this model.** On Windows, Settings can't be reached without unlocking, and the Mac keeps it that way.
  - The Settings dialog holds the Kerberos server and the autolock time. Someone at a locked RAK must not be able to point domain logins at another KDC or switch autolock off.
  - `settings_set` itself has no lock check today (`service.rs` around line 3007). That is noted for plan 16 (hardening, which owns `settings.rs`) and is not fixed here.
- Everything that needs an unlocked vault is absent, not just greyed out. The start screens send this model too.
- **One sender:** when the lock screen and a locked `MainWindow` are both mounted, only one of them sends the model. The builder picks which one and records the choice.

**Shortcuts have one owner.** The native items show the shortcut (⌘L, ⌘⇧B, ⌘, …), and React's existing `keydown` handler in `MainWindow` stays the single owner of the keys it handles today. It already calls `preventDefault`, which stops WKWebView from handing the key equivalent to the menu.
- **Acceptance test on the Mac:** ⌘L locks once; ⌘⇧B toggles the sidebar once (not twice, i.e. not back to where it was); both also work while a terminal tab has focus.
- **If a key fires twice anyway:** on the Mac the native menu becomes the owner of that key and React's handler skips it on the Mac. A native item can only show ⌘L if it owns the accelerator, so the alternative "label without accelerator" doesn't exist. The builder records which keys this affects as a ruling.
- **⌘, (Settings)** is new and owned by the native menu. It only exists while a vault is unlocked (see above).

**Inside a remote desktop and in detached windows, menu shortcuts stay inert, as today** (goal "unchanged behaviour"):
- **RDP/VNC tabs:** `src/tabs/desktop/useDesktopInput.ts` today calls `stopPropagation()` and deliberately not `preventDefault()` for ⌘ plus a character, so ⌘Q, ⌘H and ⌘M reach the native menu. The test `mac_menu_shortcuts_reach_the_native_menu_but_no_app_shortcut` pins this.
  - Once Lock, Show sidebar and Settings carry native shortcuts, `useDesktopInput` also calls `preventDefault()` for the app-owned shortcuts in the current menu model (⌘L, ⌘⇧B, ⌘, and any other model shortcut). Then they neither reach the menu nor change RAK while a remote desktop has the keyboard.
  - ⌘Q, ⌘H and ⌘M keep reaching the menu. The test is extended for both halves.
- **Detached tab windows** (`tab-*`) have no shortcut handler today. They get a small `keydown` handler that calls `preventDefault()` for the same app-owned shortcuts, so ⌘L in a detached window doesn't lock RAK and ⌘⇧B doesn't toggle the main window's sidebar.
- **Acceptance on the Mac:** ⌘L and ⌘⇧B do nothing inside an RDP tab and in a detached window; ⌘Q still quits.

**On the Mac, the in-window `MenuBar` is not rendered.**

### 7. Tests

- **Rust:**
  - model validation: every limit, id pattern, duplicate id, shortcut pattern and control character, each with a test;
  - `Appearance` lenient read (valid, missing, unknown string, wrong type) and the settings round-trip;
  - `app_menu_set` is a no-op on Windows.
- **TypeScript:**
  - `Switch`: role switch, toggles with Space, disabled state.
  - `Segmented`: radiogroup, arrow keys, `aria-checked`.
  - `toAppMenuModel`: Windows-to-Mac mapping per the table, stable ids, locked model contains no vault items, the check item.
  - The `app-menu` event calls the right handler.
  - `data-os` is set from `isMac()`.
  - The Settings dialog saves `appearance`.
- **Existing tests** that query `"checkbox"` (12 queries in `CredentialDialog`, `ImportDialog`, `TransferConflictDialog`, `UpdateDialog`, `CreateVault`) move to `"switch"` where the control became a switch. The two kept tick boxes stay `"checkbox"`.
- **The full local check `npm run check` is green.** CI is green on Windows and macOS.

### 8. Acceptance

- **Windows (Claude + René):** RAK side by side with PWGen and QRiFi, in light and dark, through:
  - start screen, unlock, main window, tree selection, tabs, right-click menu;
  - Settings including Appearance System/Light/Dark (title bar follows);
  - session editor (SSH, RDP, serial), credentials, audit log, update dialog.
- **Mac (René with the Mac session):**
  - native menus in German and English; ⌘, opens Settings;
  - while locked, the menus show no vault items;
  - toolbar buttons, window drag and double-click zoom;
  - the single-fire shortcut test above;
  - an SSH and an RDP connection;
  - light and dark side by side with PWGen.

## Left to the builder

- Exact CSS for each surface within the rules above, tuned against PWGen/QRiFi on screen.
- The fine Mac token values (the table is a starting point).
- The four toolbar SVGs.
- Whether a dialog needs a group wrapper for the Mac grouped look.
- The order of work, as long as the spike on `set_theme` and `prefers-color-scheme` comes first.

## Release

This plan ships after René approves the result. When and with which version (alone, or together with plans 16 and 17) is René's call at merge time. The CHANGELOG gets an "Appearance" section, and the README feature list mentions the Windows 11 and Mac look.
