//! Is the Microsoft Edge WebView2 Runtime installed? Without it the window would stay
//! empty or the app would crash on start (spec 11: clear message with a link instead).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hive {
    LocalMachine,
    CurrentUser,
}

pub const DOWNLOAD_URL: &str = "https://go.microsoft.com/fwlink/p/?LinkId=2124703";

/// The runtime's client id in EdgeUpdate (Microsoft's documented detection method).
const CLIENT: &str = r"Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";

/// The installed runtime version, or `None` when missing. `read` returns the string value
/// `pv` under a key; per-machine installs live under HKLM (WOW6432Node on 64-bit Windows),
/// per-user installs under HKCU.
pub fn webview2_version(read: impl Fn(Hive, &str) -> Option<String>) -> Option<String> {
    let keys = [
        (Hive::LocalMachine, format!(r"SOFTWARE\WOW6432Node\{CLIENT}")),
        (Hive::LocalMachine, format!(r"SOFTWARE\{CLIENT}")),
        (Hive::CurrentUser, format!(r"Software\{CLIENT}")),
    ];
    keys.iter()
        .filter_map(|(hive, key)| read(*hive, key))
        .map(|v| v.trim().to_owned())
        .find(|v| !v.is_empty() && v != "0.0.0.0")
}

/// Usable runtime: the registry knows it, or else the WebView2 loader finds one (Fixed
/// Version runtime, `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`, images without the EdgeUpdate
/// key). The loader is only asked when the registry has nothing.
pub fn webview2_present(registry: Option<String>, loader: impl FnOnce() -> Option<String>) -> bool {
    let usable = |v: &String| !v.trim().is_empty() && v.trim() != "0.0.0.0";
    registry.as_ref().is_some_and(usable) || loader().as_ref().is_some_and(usable)
}

/// Title and text of the "WebView2 missing" message for a Windows LANGID (the message
/// appears before the interface, so its five translations live here).
pub fn missing_message(lang: u16) -> (&'static str, &'static str) {
    const TITLE: &str = "RAK – Remote Army Knife";
    let text = match lang & 0x3FF {
        0x07 => "RAK benötigt die Microsoft Edge WebView2 Runtime. Sie ist auf diesem Computer nicht installiert.\n\nDownload-Seite jetzt öffnen?\nhttps://go.microsoft.com/fwlink/p/?LinkId=2124703",
        0x0C => "RAK nécessite le runtime Microsoft Edge WebView2, qui n'est pas installé sur cet ordinateur.\n\nOuvrir la page de téléchargement maintenant ?\nhttps://go.microsoft.com/fwlink/p/?LinkId=2124703",
        0x0A => "RAK necesita Microsoft Edge WebView2 Runtime, que no está instalado en este equipo.\n\n¿Abrir ahora la página de descarga?\nhttps://go.microsoft.com/fwlink/p/?LinkId=2124703",
        0x10 => "RAK richiede Microsoft Edge WebView2 Runtime, che non è installato su questo computer.\n\nAprire ora la pagina di download?\nhttps://go.microsoft.com/fwlink/p/?LinkId=2124703",
        _ => "RAK needs the Microsoft Edge WebView2 Runtime, which is not installed on this computer.\n\nOpen the download page now?\nhttps://go.microsoft.com/fwlink/p/?LinkId=2124703",
    };
    (TITLE, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY64: &str = r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
    const KEY_USER: &str = r"Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";

    #[test]
    fn missing_webview2_is_detected() {
        assert_eq!(webview2_version(|_, _| None), None);
        assert_eq!(webview2_version(|_, _| Some(String::new())), None);
        assert_eq!(webview2_version(|_, _| Some("0.0.0.0".into())), None);
    }

    #[test]
    fn machine_install_counts() {
        let v = webview2_version(|h, k| (h == Hive::LocalMachine && k == KEY64).then(|| "131.0.2903.70".into()));
        assert_eq!(v.as_deref(), Some("131.0.2903.70"));
    }

    #[test]
    fn hkcu_install_counts() {
        let v = webview2_version(|h, k| (h == Hive::CurrentUser && k == KEY_USER).then(|| "130.0.1".into()));
        assert_eq!(v.as_deref(), Some("130.0.1"));
    }

    #[test]
    fn loader_counts_when_the_registry_has_nothing() {
        // e.g. a Fixed Version runtime or a managed image without the EdgeUpdate key
        assert!(webview2_present(None, || Some("131.0.1".into())));
        assert!(!webview2_present(None, || None));
        assert!(!webview2_present(None, || Some("0.0.0.0".into())));
        assert!(webview2_present(Some("130.0".into()), || panic!("not asked when the registry knows")));
    }

    #[test]
    fn message_in_five_languages() {
        let link = "https://go.microsoft.com/fwlink/p/?LinkId=2124703";
        let de = missing_message(0x0407).1;
        let en = missing_message(0x0409).1;
        let fr = missing_message(0x040C).1;
        let es = missing_message(0x0C0A).1;
        let it = missing_message(0x0410).1;
        let all = [de, en, fr, es, it];
        for t in all {
            assert!(t.contains(link), "{t}");
            assert!(t.contains("WebView2"), "{t}");
        }
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b, "every language has its own text");
            }
        }
        assert!(de.contains("installiert"));
        // Austrian German and unknown languages
        assert_eq!(missing_message(0x0C07).1, de);
        assert_eq!(missing_message(0x0411).1, en);
        assert!(missing_message(0x0409).0.contains("RAK"));
    }

    #[cfg(windows)]
    #[test]
    fn installed_on_this_machine() {
        assert!(webview2_version(super::super::windows::read_registry_string).is_some());
    }

    #[cfg(windows)]
    #[test]
    fn loader_finds_the_runtime_on_this_machine() {
        assert!(super::super::windows::loader_version().is_some());
    }
}
