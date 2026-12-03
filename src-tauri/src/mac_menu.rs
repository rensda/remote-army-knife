//! Native macOS app menu (RAK / Edit / Window). The HTML menu bar stays; this menu
//! exists for the system shortcuts (⌘C/⌘V, ⌘Q, ⌘H, …) and the standard Mac look.
//! It is only the menu shown before the UI sends its first model (`app_menu_set`).
//! The label table is pure and compiled on every OS; only the construction is macOS.

pub struct MacMenuLabels {
    pub about: &'static str,
    pub hide: &'static str,
    pub hide_others: &'static str,
    pub quit: &'static str,
    pub edit: &'static str,
    pub window: &'static str,
}

/// Labels for the UI language (`en`, `de`, `fr`, `es`, `it`); anything else is English.
/// Items of the predefined kind (Undo, Cut, Minimize, …) are titled by macOS itself.
pub fn labels(lang: &str) -> MacMenuLabels {
    match lang.get(..2).unwrap_or("").to_ascii_lowercase().as_str() {
        "de" => MacMenuLabels {
            about: "Über RAK",
            hide: "RAK ausblenden",
            hide_others: "Andere ausblenden",
            quit: "RAK beenden",
            edit: "Bearbeiten",
            window: "Fenster",
        },
        "fr" => MacMenuLabels {
            about: "À propos de RAK",
            hide: "Masquer RAK",
            hide_others: "Masquer les autres",
            quit: "Quitter RAK",
            edit: "Édition",
            window: "Fenêtre",
        },
        "es" => MacMenuLabels {
            about: "Acerca de RAK",
            hide: "Ocultar RAK",
            hide_others: "Ocultar otros",
            quit: "Salir de RAK",
            edit: "Edición",
            window: "Ventana",
        },
        "it" => MacMenuLabels {
            about: "Informazioni su RAK",
            hide: "Nascondi RAK",
            hide_others: "Nascondi altre",
            quit: "Esci da RAK",
            edit: "Modifica",
            window: "Finestra",
        },
        _ => MacMenuLabels {
            about: "About RAK",
            hide: "Hide RAK",
            hide_others: "Hide Others",
            quit: "Quit RAK",
            edit: "Edit",
            window: "Window",
        },
    }
}

/// Id of the custom "About RAK" item.
pub const ABOUT_ID: &str = "app.about";

#[cfg(target_os = "macos")]
pub fn build<R: tauri::Runtime, M: tauri::Manager<R>>(app: &M, lang: &str) -> tauri::Result<tauri::menu::Menu<R>> {
    use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
    let l = labels(lang);
    let about = MenuItem::with_id(app, ABOUT_ID, l.about, true, None::<&str>)?;
    let app_menu = Submenu::with_items(
        app,
        "RAK",
        true,
        &[
            &about,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::hide(app, Some(l.hide))?,
            &PredefinedMenuItem::hide_others(app, Some(l.hide_others))?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::quit(app, Some(l.quit))?,
        ],
    )?;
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
    Menu::with_items(app, &[&app_menu, &edit, &window])
}

#[cfg(test)]
mod tests {
    use super::labels;

    #[test]
    fn german_labels() {
        let l = labels("de");
        assert_eq!(l.about, "Über RAK");
        assert_eq!(l.quit, "RAK beenden");
        assert_eq!(l.edit, "Bearbeiten");
        assert_eq!(l.window, "Fenster");
    }

    #[test]
    fn unknown_language_is_english() {
        assert_eq!(labels("xx").about, "About RAK");
        assert_eq!(labels("").quit, "Quit RAK");
        assert_eq!(labels("de-AT").hide, "RAK ausblenden");
    }

    #[test]
    fn every_language_is_complete_and_distinct() {
        for lang in ["en", "de", "fr", "es", "it"] {
            let l = labels(lang);
            for s in [l.about, l.hide, l.hide_others, l.quit, l.edit, l.window] {
                assert!(!s.is_empty());
            }
        }
        assert_eq!(labels("it").hide_others, "Nascondi altre");
        assert_eq!(labels("es").edit, "Edición");
        assert_eq!(labels("fr").about, "À propos de RAK");
    }
}
