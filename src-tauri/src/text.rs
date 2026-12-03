//! Text a colleague (or anybody with the master password) can write into the vault: the
//! characters that hide, reorder or break it, and one spelling of host and user names.

/// Characters that hide, reorder or break text without being seen: control characters (Cc,
/// line breaks included), format characters (Cf: bidi controls, zero-width characters, the
/// soft hyphen, the Mongolian vowel separator, tag characters, …) and the line and paragraph
/// separators (Zl, Zp; Cocoa breaks lines at them). Cf as of Unicode 17, whole blocks where
/// they hold unassigned code points (U+2065, U+E0000–U+E007F). Also the noncharacters
/// (U+FDD0–U+FDEF and every code point ending in FFFE or FFFF): never a character to show, and
/// XML cannot hold U+FFFE and U+FFFF at all.
pub fn hidden_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{FDD0}'..='\u{FDEF}')
        || (u32::from(c) & 0xFFFE) == 0xFFFE
        || matches!(
            c,
            '\u{00AD}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061C}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// A host or user name as the core stores and compares it: without [hidden
/// characters](hidden_char) and without white space around it (Unicode `White_Space`). The
/// editor trims as well, but by JavaScript's rules (which also take U+FEFF); the core decides
/// by its own, so a name a colleague padded or hid characters in reads the same on both sides.
pub fn clean_name(s: &str) -> String {
    let visible: String = s.chars().filter(|c| !hidden_char(*c)).collect();
    visible.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_name_drops_hidden_characters_and_surrounding_white_space() {
        assert_eq!(clean_name(" \u{FEFF}evil\u{200B}.example\u{2028}\t"), "evil.example");
        assert_eq!(clean_name("ad\u{AD}min \u{E0041}"), "admin");
        assert_eq!(clean_name("\u{3000}root\u{85}"), "root", "ideographic space, NEL");
        assert_eq!(clean_name("two words"), "two words", "white space inside stays");
        assert_eq!(clean_name("\u{FEFF} \u{200B}"), "");
    }

    #[test]
    fn noncharacters_are_hidden_characters() {
        assert_eq!(clean_name("\u{FDD0}a\u{FDEF}\u{FFFE}b\u{FFFF}\u{1FFFE}\u{10FFFF}"), "ab");
        assert_eq!(clean_name("\u{FDCF}\u{FDF0}\u{FFFD}"), "\u{FDCF}\u{FDF0}\u{FFFD}", "the neighbours stay");
    }
}
