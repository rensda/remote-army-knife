//! Text a colleague (or anybody with the master password) can write into the vault: the
//! characters that hide, reorder or break it, and one spelling of host and user names.

use unicode_normalization::char::is_combining_mark;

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

/// `s` with each gap as one space, none at its ends. A gap is white space and the characters that
/// are blank (Hangul fillers, the Braille blank, the Egyptian blanks, the null notehead, the object
/// replacement character). A mark or a character without a width behind one belongs to the gap, so
/// it cannot split it; on a letter it stays. For text without [hidden characters](hidden_char).
pub fn single_spaced(s: &str) -> String {
    let blank = |c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\u{115F}' | '\u{1160}' | '\u{2800}' | '\u{3164}' | '\u{FFA0}' | '\u{FFFC}' | '\u{13441}' | '\u{13442}' | '\u{1D159}'
            )
    };
    // Default_Ignorable_Code_Point, as far as neither hidden nor blank: marks and unassigned ones.
    let no_width = |c: char| is_combining_mark(c) || matches!(c, '\u{FFF0}'..='\u{FFF8}' | '\u{E0080}'..='\u{E0FFF}');
    let mut out = String::with_capacity(s.len());
    let mut gap = false;
    for c in s.chars() {
        let in_gap = blank(c) || (gap && no_width(c));
        if !in_gap {
            if gap && !out.is_empty() {
                out.push(' ');
            }
            out.push(c);
        }
        gap = in_gap;
    }
    out
}

/// `s` closed off from what stands behind it, by a left-to-right mark if it holds characters of a
/// right-to-left script: the digits of an address or a port behind those would be drawn in front of
/// them, so another address would stand where the password goes. For text that is cut already.
pub fn closed_off(mut s: String) -> String {
    // The blocks of these scripts, with their own digits.
    let right_to_left = |c: char| {
        matches!(
            c,
            '\u{0590}'..='\u{08FF}'
                | '\u{FB1D}'..='\u{FDFF}'
                | '\u{FE70}'..='\u{FEFF}'
                | '\u{10800}'..='\u{10FFF}'
                | '\u{1E800}'..='\u{1EFFF}'
        )
    };
    if s.contains(right_to_left) {
        s.push('\u{200E}');
    }
    s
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
    fn a_gap_is_one_space_and_letters_keep_their_marks() {
        assert_eq!(single_spaced("\u{3000}CORP\\John  Doe\u{2800}"), "CORP\\John Doe");
        // Decomposed umlaut, emoji and ideograph with a variation selector, Hindi vowel signs.
        for name in
            ["Bu\u{308}ro 2", "\u{2764}\u{FE0F} Lab", "\u{845B}\u{E0100}\u{57CE}", "\u{939}\u{93F}\u{928}\u{94D}\u{926}\u{940}"]
        {
            assert_eq!(single_spaced(name), name);
        }
    }

    #[test]
    fn noncharacters_are_hidden_characters() {
        assert_eq!(clean_name("\u{FDD0}a\u{FDEF}\u{FFFE}b\u{FFFF}\u{1FFFE}\u{10FFFF}"), "ab");
        assert_eq!(clean_name("\u{FDCF}\u{FDF0}\u{FFFD}"), "\u{FDCF}\u{FDF0}\u{FFFD}", "the neighbours stay");
    }
}
