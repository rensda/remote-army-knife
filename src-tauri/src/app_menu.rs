//! The native macOS menu bar, built from a model the UI sends (`app_menu_set`).
//! The model, its validation and the shortcut check are pure and compiled on every OS;
//! only `build` (the actual menu construction) is macOS.
//!
//! The model comes from the webview, so it is untrusted: `validate` runs before any menu
//! is touched, and a refused model leaves the current menu as it is.

use std::collections::HashSet;

use serde::Deserialize;

use crate::dto::CommandError;

/// The menu bar the UI wants: the entries of the RAK menu, then the other menus.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppMenuModel {
    /// UI language (`en`, `de`, `fr`, `es`, `it`); used for the labels Rust keeps itself.
    pub lang: String,
    /// Entries put at the top of the RAK menu (before Services, Hide and Quit).
    pub app: Vec<MenuEntry>,
    pub menus: Vec<MenuDto>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MenuDto {
    pub title: String,
    pub entries: Vec<MenuEntry>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum MenuEntry {
    #[serde(rename_all = "camelCase")]
    Item {
        id: String,
        label: String,
        enabled: bool,
        /// `Some(_)` makes it a check item.
        #[serde(default)]
        checked: Option<bool>,
        #[serde(default)]
        shortcut: Option<String>,
    },
    Separator,
}

const LANGS: [&str; 5] = ["en", "de", "fr", "es", "it"];
const MAX_MENUS: usize = 8;
const MAX_APP_ENTRIES: usize = 12;
const MAX_MENU_ENTRIES: usize = 40;
const MAX_TEXT_CHARS: usize = 80;
const MAX_ID_CHARS: usize = 64;

/// A title or label: 1 to 80 characters (not bytes), no control characters.
fn text_ok(s: &str) -> bool {
    let n = s.chars().count();
    (1..=MAX_TEXT_CHARS).contains(&n) && !s.chars().any(char::is_control)
}

/// `^[a-z][a-z0-9_.-]{0,63}$`
fn id_ok(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some('a'..='z'))
        && s.chars().count() <= MAX_ID_CHARS
        && chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_' | '.' | '-'))
}

/// `^CmdOrCtrl(\+Shift)?(\+Alt)?\+([A-Z0-9,]|Backspace|Enter)$`
fn shortcut_ok(s: &str) -> bool {
    let Some(mut rest) = s.strip_prefix("CmdOrCtrl") else { return false };
    if let Some(r) = rest.strip_prefix("+Shift") {
        rest = r;
    }
    if let Some(r) = rest.strip_prefix("+Alt") {
        rest = r;
    }
    let Some(key) = rest.strip_prefix('+') else { return false };
    let mut chars = key.chars();
    match (chars.next(), chars.next()) {
        (Some('A'..='Z' | '0'..='9' | ','), None) => true,
        _ => key == "Backspace" || key == "Enter",
    }
}

fn entries_ok(entries: &[MenuEntry], ids: &mut HashSet<String>) -> Result<(), &'static str> {
    for e in entries {
        if let MenuEntry::Item { id, label, shortcut, .. } = e {
            if !id_ok(id) {
                return Err("menu item id is not valid");
            }
            if !ids.insert(id.clone()) {
                return Err("menu item id is used twice");
            }
            if !text_ok(label) {
                return Err("menu item label is not valid");
            }
            if let Some(s) = shortcut {
                if !shortcut_ok(s) {
                    return Err("menu item shortcut is not valid");
                }
            }
        }
    }
    Ok(())
}

/// Checks the whole model; the first problem is the answer. Nothing is built from a model
/// that fails here.
pub fn validate(m: &AppMenuModel) -> Result<(), &'static str> {
    if !LANGS.contains(&m.lang.as_str()) {
        return Err("language is not supported");
    }
    if m.menus.len() > MAX_MENUS {
        return Err("too many menus");
    }
    if m.app.len() > MAX_APP_ENTRIES {
        return Err("too many app menu entries");
    }
    let mut ids = HashSet::new();
    entries_ok(&m.app, &mut ids)?;
    for menu in &m.menus {
        if !text_ok(&menu.title) {
            return Err("menu title is not valid");
        }
        if menu.entries.len() > MAX_MENU_ENTRIES {
            return Err("too many entries in a menu");
        }
        entries_ok(&menu.entries, &mut ids)?;
    }
    Ok(())
}

/// Only the main window owns the menu bar: a tab window ("tab-…") shares the capability but
/// must not replace the main window's menu.
pub fn menu_caller_allowed(label: &str) -> bool {
    label == "main"
}

/// Validates `model`, then hands it to `install`; a refused model never reaches `install`.
pub fn apply(model: &AppMenuModel, install: impl FnOnce(&AppMenuModel) -> Result<(), CommandError>) -> Result<(), CommandError> {
    validate(model).map_err(|_| CommandError::invalid())?;
    install(model)
}

/// Serialises menu installs: build and `set_menu` never interleave, so a slower, older call
/// cannot overwrite a newer menu and no menu is orphaned in tauri's stash.
#[cfg(target_os = "macos")]
static INSTALL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Installs a validated model as the menu bar (macOS). The guard is held across build and
/// `set_menu` (no `.await` here; a poisoned lock is recovered, not a panic).
#[cfg(target_os = "macos")]
pub fn install(app: &tauri::AppHandle, model: &AppMenuModel) -> Result<(), CommandError> {
    let _guard = INSTALL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let menu = build(app, model).map_err(|_| CommandError::invalid())?;
    // Cosmetic: a refused menu leaves the previous one in place.
    let _ = app.set_menu(menu);
    Ok(())
}

/// Other systems have no native menu bar to replace.
#[cfg(not(target_os = "macos"))]
pub fn install(_app: &tauri::AppHandle, _model: &AppMenuModel) -> Result<(), CommandError> {
    Ok(())
}

#[cfg(target_os = "macos")]
fn append_entries<R: tauri::Runtime, M: tauri::Manager<R>>(
    app: &M,
    sub: &tauri::menu::Submenu<R>,
    entries: &[MenuEntry],
) -> tauri::Result<()> {
    use tauri::menu::{CheckMenuItem, MenuItem, PredefinedMenuItem};
    for e in entries {
        match e {
            MenuEntry::Separator => sub.append(&PredefinedMenuItem::separator(app)?)?,
            MenuEntry::Item { id, label, enabled, checked: Some(c), shortcut } => {
                sub.append(&CheckMenuItem::with_id(app, id, label, *enabled, *c, shortcut.as_deref())?)?
            }
            MenuEntry::Item { id, label, enabled, checked: None, shortcut } => {
                sub.append(&MenuItem::with_id(app, id, label, *enabled, shortcut.as_deref())?)?
            }
        }
    }
    Ok(())
}

/// Builds the menu bar for a model that passed `validate`: RAK menu (model `app` entries,
/// Services, Hide, Hide Others, Quit), the model menus with the predefined Edit menu after
/// the first one, and the predefined Window menu last.
#[cfg(target_os = "macos")]
pub fn build<R: tauri::Runtime, M: tauri::Manager<R>>(app: &M, m: &AppMenuModel) -> tauri::Result<tauri::menu::Menu<R>> {
    use tauri::menu::{Menu, PredefinedMenuItem, Submenu};
    let l = crate::mac_menu::labels(&m.lang);
    let app_menu = Submenu::new(app, "RAK", true)?;
    append_entries(app, &app_menu, &m.app)?;
    if !m.app.is_empty() {
        app_menu.append(&PredefinedMenuItem::separator(app)?)?;
    }
    app_menu.append(&PredefinedMenuItem::services(app, None)?)?;
    app_menu.append(&PredefinedMenuItem::hide(app, Some(l.hide))?)?;
    app_menu.append(&PredefinedMenuItem::hide_others(app, Some(l.hide_others))?)?;
    app_menu.append(&PredefinedMenuItem::separator(app)?)?;
    app_menu.append(&PredefinedMenuItem::quit(app, Some(l.quit))?)?;

    let edit = Submenu::with_items(
        app,
        l.edit,
        true,
        &[
            &PredefinedMenuItem::undo(app, None)?,
            &PredefinedMenuItem::redo(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::cut(app, None)?,
            &PredefinedMenuItem::copy(app, None)?,
            &PredefinedMenuItem::paste(app, None)?,
            &PredefinedMenuItem::select_all(app, None)?,
        ],
    )?;
    let window = Submenu::with_items(
        app,
        l.window,
        true,
        &[&PredefinedMenuItem::minimize(app, None)?, &PredefinedMenuItem::maximize(app, None)?],
    )?;

    let bar = Menu::new(app)?;
    bar.append(&app_menu)?;
    if m.menus.is_empty() {
        bar.append(&edit)?;
    }
    for (i, menu) in m.menus.iter().enumerate() {
        let sub = Submenu::new(app, &menu.title, true)?;
        append_entries(app, &sub, &menu.entries)?;
        bar.append(&sub)?;
        if i == 0 {
            bar.append(&edit)?;
        }
    }
    bar.append(&window)?;
    Ok(bar)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_main_window_may_set_the_menu() {
        assert!(menu_caller_allowed("main"));
        assert!(!menu_caller_allowed("tab-1"));
        assert!(!menu_caller_allowed(""));
    }

    fn item(id: &str, label: &str) -> MenuEntry {
        MenuEntry::Item { id: id.into(), label: label.into(), enabled: true, checked: None, shortcut: None }
    }
    fn ok_model() -> AppMenuModel {
        AppMenuModel {
            lang: "de".into(),
            app: vec![item("app.about", "About RAK")],
            menus: vec![MenuDto {
                title: "File".into(),
                entries: vec![item("file.a", "A"), item("file.b", "B"), MenuEntry::Separator, item("file.c", "C")],
            }],
        }
    }
    fn with_first_entry(m: &mut AppMenuModel, e: MenuEntry) {
        m.menus[0].entries[0] = e;
    }
    fn shortcut_item(s: &str) -> MenuEntry {
        MenuEntry::Item { id: "x.s".into(), label: "S".into(), enabled: true, checked: None, shortcut: Some(s.into()) }
    }

    #[test]
    fn accepts_ok_model() {
        assert_eq!(validate(&ok_model()), Ok(()));
    }

    #[test]
    fn rejects_unknown_lang() {
        for l in ["xx", "", "DE", "de-AT"] {
            let mut m = ok_model();
            m.lang = l.into();
            assert!(validate(&m).is_err(), "{l}");
        }
        for l in ["en", "de", "fr", "es", "it"] {
            let mut m = ok_model();
            m.lang = l.into();
            assert!(validate(&m).is_ok(), "{l}");
        }
    }

    #[test]
    fn rejects_too_many_menus() {
        let mut m = ok_model();
        m.menus = (0..8).map(|i| MenuDto { title: format!("M{i}"), entries: vec![] }).collect();
        assert!(validate(&m).is_ok());
        m.menus.push(MenuDto { title: "M8".into(), entries: vec![] });
        assert!(validate(&m).is_err());
    }

    #[test]
    fn rejects_too_many_app_entries() {
        let mut m = ok_model();
        m.app = (0..12).map(|i| item(&format!("app.{i}"), "x")).collect();
        assert!(validate(&m).is_ok());
        m.app.push(item("app.12", "x"));
        assert!(validate(&m).is_err());
    }

    #[test]
    fn rejects_too_many_entries_in_a_menu() {
        let mut m = ok_model();
        m.menus[0].entries = (0..40).map(|i| item(&format!("e.{i}"), "x")).collect();
        assert!(validate(&m).is_ok());
        m.menus[0].entries.push(item("e.40", "x"));
        assert!(validate(&m).is_err());
    }

    #[test]
    fn rejects_empty_or_long_labels() {
        let mut m = ok_model();
        with_first_entry(&mut m, item("file.a", ""));
        assert!(validate(&m).is_err());
        with_first_entry(&mut m, item("file.a", &"x".repeat(81)));
        assert!(validate(&m).is_err());
        with_first_entry(&mut m, item("file.a", &"x".repeat(80)));
        assert!(validate(&m).is_ok());
        // Characters, not bytes: 80 two-byte characters pass, 81 fail.
        with_first_entry(&mut m, item("file.a", &"ä".repeat(80)));
        assert!(validate(&m).is_ok());
        with_first_entry(&mut m, item("file.a", &"ä".repeat(81)));
        assert!(validate(&m).is_err());
        // Titles follow the same rule.
        let mut m = ok_model();
        m.menus[0].title = String::new();
        assert!(validate(&m).is_err());
        m.menus[0].title = "x".repeat(81);
        assert!(validate(&m).is_err());
        m.menus[0].title = "x".repeat(80);
        assert!(validate(&m).is_ok());
    }

    #[test]
    fn rejects_control_characters() {
        for bad in ["a\nb", "a\u{7}", "a\u{7f}", "a\u{85}"] {
            let mut m = ok_model();
            m.menus[0].title = bad.into();
            assert!(validate(&m).is_err(), "title {bad:?}");
            let mut m = ok_model();
            with_first_entry(&mut m, item("file.a", bad));
            assert!(validate(&m).is_err(), "label {bad:?}");
            let mut m = ok_model();
            m.app[0] = item("app.about", bad);
            assert!(validate(&m).is_err(), "app label {bad:?}");
        }
    }

    #[test]
    fn rejects_bad_ids() {
        for bad in ["A", "1x", "a b", "", "_a", "a/b", "aä", &"a".repeat(65)] {
            let mut m = ok_model();
            with_first_entry(&mut m, item(bad, "x"));
            assert!(validate(&m).is_err(), "{bad:?}");
        }
        for good in ["file.lock", "a", "a-b_c.d9", &"a".repeat(64)] {
            let mut m = ok_model();
            with_first_entry(&mut m, item(good, "x"));
            assert!(validate(&m).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn rejects_duplicate_ids_across_app_and_menus() {
        let mut m = ok_model();
        with_first_entry(&mut m, item("app.about", "x"));
        assert!(validate(&m).is_err(), "app vs menu");
        let mut m = ok_model();
        m.menus[0].entries[1] = item("file.a", "x");
        assert!(validate(&m).is_err(), "within a menu");
        let mut m = ok_model();
        m.menus.push(MenuDto { title: "Two".into(), entries: vec![item("file.a", "x")] });
        assert!(validate(&m).is_err(), "across menus");
        let mut m = ok_model();
        m.app.push(item("app.about", "x"));
        assert!(validate(&m).is_err(), "within app");
    }

    #[test]
    fn rejects_bad_shortcuts() {
        for bad in [
            "Cmd+L",
            "CmdOrCtrl+l",
            "CmdOrCtrl+Alt+Shift+L",
            "CmdOrCtrl+F5",
            "",
            "CmdOrCtrl",
            "CmdOrCtrl+",
            "CmdOrCtrl+LL",
            "CmdOrCtrl+Shift",
            "CmdOrCtrl+Shift+Shift+L",
            "CmdOrCtrl+Ä",
            "CmdOrCtrl+L\n",
            "Ctrl+L",
        ] {
            let mut m = ok_model();
            with_first_entry(&mut m, shortcut_item(bad));
            assert!(validate(&m).is_err(), "{bad:?}");
        }
        for good in
            ["CmdOrCtrl+L", "CmdOrCtrl+Shift+B", "CmdOrCtrl+,", "CmdOrCtrl+Shift+Alt+Backspace", "CmdOrCtrl+Enter", "CmdOrCtrl+Alt+5"]
        {
            let mut m = ok_model();
            with_first_entry(&mut m, shortcut_item(good));
            assert!(validate(&m).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn app_menu_set_is_a_noop_off_macos() {
        // Off macOS the installer does nothing and answers Ok; a valid model reaches it once.
        let mut calls = 0;
        assert!(apply(&ok_model(), |_| {
            calls += 1;
            Ok(())
        })
        .is_ok());
        assert_eq!(calls, 1);
    }

    #[test]
    fn app_menu_set_rejects_invalid_model_off_macos() {
        let mut m = ok_model();
        m.lang = "xx".into();
        let err = apply(&m, |_| panic!("an invalid model must not reach the installer")).unwrap_err();
        assert_eq!(err.code, "input.invalid");
    }

    #[test]
    fn model_json_shape() {
        let json = r#"{"lang":"en","app":[{"kind":"item","id":"app.about","label":"About RAK","enabled":true}],"menus":[{"title":"File","entries":[{"kind":"separator"}]}]}"#;
        let m: AppMenuModel = serde_json::from_str(json).unwrap();
        assert_eq!(m.lang, "en");
        assert_eq!(
            m.app,
            vec![MenuEntry::Item { id: "app.about".into(), label: "About RAK".into(), enabled: true, checked: None, shortcut: None }]
        );
        assert_eq!(m.menus[0].entries, vec![MenuEntry::Separator]);
        assert!(validate(&m).is_ok());
        let full = r#"{"kind":"item","id":"a","label":"A","enabled":false,"checked":true,"shortcut":"CmdOrCtrl+L"}"#;
        let e: MenuEntry = serde_json::from_str(full).unwrap();
        assert_eq!(
            e,
            MenuEntry::Item {
                id: "a".into(),
                label: "A".into(),
                enabled: false,
                checked: Some(true),
                shortcut: Some("CmdOrCtrl+L".into())
            }
        );
    }
}
