//! Links the page asks the core to open (plan 16): the page has no opener permission of its
//! own, so every link goes through the `link_open` command and is checked here first.

use serde::Deserialize;

use crate::commands::{dialog_host, dialog_text};
use crate::dto::CommandError;

type Res<T> = Result<T, CommandError>;

/// What the page wants opened. Support and feature request carry no address of the page's own.
#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    Support,
    FeatureRequest,
    /// A URL the terminal found in its text and shows in full: opened at once, unless its text can
    /// mislead (`asks_first`). If part of it is hidden (concealed, scrolled away, …) or another
    /// text can stand in its place, the page sends `TerminalOsc8`.
    Terminal,
    /// An OSC 8 hyperlink from the server: its target is its own, whatever text it shows (the
    /// server can also hide text in its own colours), so it is always asked about first.
    TerminalOsc8,
}

impl LinkKind {
    /// Asked natively before it opens. A plain link too if its own text can mislead: characters
    /// outside printable ASCII can draw nothing or look like others, and a second address in it
    /// reads like a link of its own at the start of a wrapped line. The page has these rules too.
    pub fn asks_first(self, url: &str) -> bool {
        match self {
            LinkKind::TerminalOsc8 => true,
            LinkKind::Terminal => !url.bytes().all(|b| b.is_ascii_graphic()) || second_address(url),
            LinkKind::Support | LinkKind::FeatureRequest => false,
        }
    }
}

/// Another address inside the link, also with one slash or none (`https:/bank.example`): browsers
/// and people read it the same. An encoded one (`%3A%2F%2F`) does not read like a link.
fn second_address(url: &str) -> bool {
    let rest = url.get(1..).unwrap_or_default().to_ascii_lowercase();
    rest.contains("http:") || rest.contains("https:") || url.matches("://").count() > 1
}

/// Where people can support RAK (shown in "About").
pub const SUPPORT_URL: &str = "https://paypal.me/reneleitner";
const FEEDBACK_MAIL: &str = "rene@leitner.live";
/// Longest address taken from the terminal.
const TERMINAL_URL_MAX: usize = 2048;

/// `encodeURIComponent`: everything but letters, digits and `-_.!~*'()` is percent-encoded.
fn encode_component(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A new mail to the author, subject and RAK version filled in.
pub fn feature_request_mailto(version: &str) -> String {
    let subject = encode_component("RAK Feature Request");
    let body = encode_component(&format!(
        "RAK {version}

"
    ));
    format!("mailto:{FEEDBACK_MAIL}?subject={subject}&body={body}")
}

/// An address from the terminal: http or https only, no credentials, at most 2 048 characters.
pub fn check_terminal_url(raw: &str) -> Res<url::Url> {
    if raw.chars().count() > TERMINAL_URL_MAX {
        return Err(CommandError::invalid());
    }
    let url = url::Url::parse(raw).map_err(|_| CommandError::invalid())?;
    if !matches!(url.scheme(), "http" | "https") || !url.username().is_empty() || url.password().is_some() {
        return Err(CommandError::invalid());
    }
    Ok(url)
}

/// The question before an OSC 8 link, or a plain link with a hidden part, opens (German, English).
pub fn osc8_link_question(url: &url::Url) -> String {
    let host = match url.host_str() {
        Some(h) => dialog_host(&idna::domain_to_unicode(h).0),
        None => String::new(),
    };
    let address = dialog_text(url.as_str(), 500);
    let de = format!(
        "Das Ziel dieses Links aus der Terminal-Ausgabe kann vom angezeigten Text abweichen oder dort teilweise verborgen sein.
Ziel: {host}
{address}

Nur öffnen, wenn Sie dieser Adresse trauen."
    );
    let en = format!(
        "The target of this link in the terminal output can differ from the text it shows, or be partly hidden there.
Target: {host}
{address}

Only open it if you trust this address."
    );
    format!(
        "{de}

{en}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_urls_accept_only_http_and_https() {
        assert!(check_terminal_url("https://example.com/a?b=1").is_ok());
        assert!(check_terminal_url("http://example.com").is_ok());
        for bad in ["ftp://example.com", "file:///C:/x", "javascript:alert(1)", "mailto:a@example.com", "example.com"] {
            assert_eq!(check_terminal_url(bad).unwrap_err().code, "input.invalid", "{bad}");
        }
    }

    #[test]
    fn terminal_urls_refuse_credentials_and_overlong() {
        assert!(check_terminal_url("https://user:pw@example.com").is_err());
        let at_limit = format!("https://example.com/{}", "a".repeat(2048 - 20));
        assert_eq!(at_limit.len(), 2048);
        assert!(check_terminal_url(&at_limit).is_ok());
        assert!(check_terminal_url(&format!("{at_limit}a")).is_err());
    }

    #[test]
    fn osc8_link_question_shows_ascii_form_and_full_address() {
        let url = check_terminal_url("https://bücher.example/a").unwrap();
        let q = osc8_link_question(&url);
        assert!(q.contains("bücher.example (xn--bcher-kva.example)"), "{q}");
        assert!(q.contains("https://xn--bcher-kva.example/a"), "{q}");
        assert!(q.lines().all(|l| !l.starts_with(' ')), "{q}");
        assert!(
            q.contains(
                "

The target of this link in the terminal output can differ"
            ),
            "{q}"
        );
    }

    #[test]
    fn the_page_names_an_osc8_link_terminal_osc8() {
        let kind = |s: &str| serde_json::from_str::<LinkKind>(&format!("\"{s}\""));
        assert!(kind("terminal_osc8").unwrap().asks_first("https://example.com/"));
        assert!(!kind("terminal").unwrap().asks_first("https://example.com/"));
        assert!(kind("terminal_hidden").is_err(), "the old name is gone");
    }

    #[test]
    fn a_plain_link_that_can_read_like_another_address_asks_first() {
        for ask in [
            "https://evil.example/\u{2800}\u{2800}bank.example/login",
            "https://evil.example/\u{202e}moc.knab",
            "https://b\u{0430}nk.example/",
            "https://example.com/日本語",
            "https://evil.example/?aaaahttps://bank.example/login",
            "https://evil.example/?aaaahttps:/bank.example/login",
            "HTTPS://evil.example/?aaaaHttp:bank.example/login",
            "https://evil.example/?aaaaftp://bank.example/login",
        ] {
            assert!(check_terminal_url(ask).is_ok(), "{ask}");
            assert!(LinkKind::Terminal.asks_first(ask), "{ask}");
        }
        for open in [
            "https://example.com/a?b=1#c~",
            "http://[::1]:8080/",
            "https://a.example/?redirect_uri=https%3A%2F%2Fb.example&scope=urn:x:http",
        ] {
            assert!(!LinkKind::Terminal.asks_first(open), "{open}");
        }
        // RAK's own links.
        assert!(!LinkKind::Support.asks_first("") && !LinkKind::FeatureRequest.asks_first(""));
    }

    #[test]
    fn feature_request_mailto_carries_the_version() {
        let m = feature_request_mailto("1.6.1");
        assert!(m.starts_with("mailto:") && m.contains("1.6.1"), "{m}");
    }
}
