//! Putting an SSID on a terminal.
//!
//! A name is chosen by whoever runs the access point, which makes it hostile
//! input arriving over the air. Two things follow that the library cannot
//! decide for a caller, and that only real networks make obvious.

use ctrl_iface::Ssid;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// An SSID for a person.
///
/// Its text where the octets are UTF-8 and every character is printable, and
/// the daemon's own escaping otherwise - never a lossy rendering, under which
/// two different networks could look identical.
///
/// The printable test is not fussiness. A control character in a name is
/// carried by the wire perfectly well, and a terminal reads it as an
/// instruction: a `\n` breaks the table, and an escape sequence does rather
/// more than that. Escaping them costs a name that contains one its prettier
/// spelling, which is the right trade for output nobody chose.
pub fn show(ssid: &Ssid) -> String {
    if ssid.is_empty() {
        // A beacon with no name, i.e. an AP not broadcasting it
        return String::from("<hidden>");
    }
    match ssid.to_str() {
        Some(text) if !text.chars().any(char::is_control) => text.to_owned(),
        _ => format!("<{}>", ssid.escaped()),
    }
}

/// Pad to a column count, by what the text occupies rather than what it
/// contains.
///
/// `{:<32}` counts characters, which is not the same thing: a name of Han or
/// Hangul is two columns per character, so padding it by character count
/// leaves the row wider than the column and every column after it out of
/// line. There is no way to know this from a name that happens to be Latin.
pub fn pad(text: &str, columns: usize) -> String {
    let width = text.width();
    if width <= columns {
        return format!("{text}{}", " ".repeat(columns - width));
    }

    // Too wide: take what fits, by columns again, leaving room for the mark
    let mut out = String::new();
    let mut used = 0;
    for character in text.chars() {
        let next = character.width().unwrap_or(0);
        if used + next > columns.saturating_sub(1) {
            break;
        }
        out.push(character);
        used += next;
    }
    out.push('…');
    format!("{out}{}", " ".repeat(columns.saturating_sub(used + 1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssid(bytes: &[u8]) -> Ssid {
        Ssid::try_from(bytes).unwrap()
    }

    #[test]
    fn padding_counts_columns_not_characters() {
        // Seen on a real scan: Latin, Hangul and Han in one name
        let wide = "WPA3와이파이無線上網WiFi";
        assert_eq!(wide.chars().count(), 16);
        assert_eq!(wide.width(), 24);

        // Both occupy the same number of columns once padded, which is the
        // whole point of a column
        assert_eq!(pad(wide, 32).width(), 32);
        assert_eq!(pad("lab-a", 32).width(), 32);
        assert_eq!(pad("Alex & Alex", 32).width(), 32);
        assert_eq!(pad("<hidden>", 32).width(), 32);
    }

    #[test]
    fn a_name_too_wide_for_the_column_is_cut_by_columns_too() {
        let padded = pad(&"無".repeat(40), 32);
        assert_eq!(padded.width(), 32);
        assert!(padded.contains('…'));
    }

    #[test]
    fn a_hidden_network_has_no_name_rather_than_an_empty_one() {
        assert_eq!(show(&Ssid::default()), "<hidden>");
    }

    #[test]
    fn text_is_shown_as_text() {
        assert_eq!(show(&ssid("Café".as_bytes())), "Café");
        assert_eq!(
            show(&ssid("WPA3와이파이無線上網WiFi".as_bytes())),
            "WPA3와이파이無線上網WiFi"
        );
    }

    #[test]
    fn octets_that_are_not_text_keep_the_daemons_escaping() {
        assert_eq!(show(&ssid(&[0xff, 0xfe])), "<\\xff\\xfe>");
    }

    /// A name is chosen by whoever runs the AP, and a terminal obeys what it
    /// is sent.
    #[test]
    fn a_control_character_in_a_name_never_reaches_the_terminal() {
        let newline = show(&ssid(b"two\nlines"));
        assert!(!newline.contains('\n'), "{newline:?}");
        assert_eq!(newline, "<two\\nlines>");

        let escape = show(&ssid(b"clear\x1b[2Jme"));
        assert!(!escape.contains('\x1b'), "{escape:?}");
        assert_eq!(escape, "<clear\\e[2Jme>");

        // And a name that is merely unusual is still shown as itself
        assert_eq!(show(&ssid("Alex & Alex".as_bytes())), "Alex & Alex");
    }
}
