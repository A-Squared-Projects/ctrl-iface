//! The octet-string invariants: 0-32 octets, length-delimited, no terminator.
//!
//! An SSID is a counted octet string, not a C string - `u8 ssid[32]` with a
//! separate length, as hostap itself carries it. A NUL is a legal octet, so a
//! terminator would be both wrong and lossy.

use ctrl_iface::Ssid;

#[test]
fn a_full_length_ssid_fits_exactly_with_no_terminator() {
    let octets = [b'a'; 32];
    let ssid = Ssid::try_from(&octets[..]).expect("32 octets is the maximum, not one over");

    assert_eq!(ssid.len(), 32);
    assert_eq!(ssid.as_bytes(), &octets[..]);
    assert_eq!(ssid.as_bytes().len(), 32);
    // No room is reserved for a terminator, and none is written
    assert_eq!(core::mem::size_of::<Ssid>(), 33);
}

#[test]
fn thirty_three_octets_is_refused() {
    let octets = [b'a'; 33];
    assert!(Ssid::try_from(&octets[..]).is_err());
}

#[test]
fn the_empty_ssid_is_a_value_not_an_absence() {
    // The wildcard, and what a hidden network's beacon carries
    let ssid = Ssid::try_from(&[][..]).unwrap();
    assert_eq!(ssid.len(), 0);
    assert!(ssid.is_empty());
    assert_eq!(ssid.as_bytes(), b"");
    assert_eq!(ssid, Ssid::default());
}

#[test]
fn an_interior_nul_is_an_octet_like_any_other() {
    // The case a NUL-terminated representation would silently truncate
    let octets = b"one\0two";
    let ssid = Ssid::try_from(&octets[..]).unwrap();

    assert_eq!(ssid.len(), 7);
    assert_eq!(ssid.as_bytes(), octets);
    // And it survives the wire spelling in both directions
    assert_eq!(Ssid::from_printf("one\\x00two").unwrap(), ssid);
    assert_eq!(ssid.config_value(), "6f6e650074776f");
    assert_eq!(Ssid::from_config("6f6e650074776f").unwrap(), ssid);
}

#[test]
fn a_trailing_nul_is_kept_and_distinguishes_two_networks() {
    let bare = Ssid::try_from(&b"net"[..]).unwrap();
    let padded = Ssid::try_from(&b"net\0"[..]).unwrap();

    // Different lengths, so different networks - a terminator would fuse them
    assert_ne!(bare, padded);
    assert_eq!(bare.len(), 3);
    assert_eq!(padded.len(), 4);
}

#[test]
fn the_unused_tail_never_reaches_equality_or_hashing() {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let short = Ssid::try_from(&b"ab"[..]).unwrap();
    let long = Ssid::try_from(&b"abcdefghijklmnopqrstuvwxyz012345"[..]).unwrap();

    assert_eq!(long.len(), 32);
    assert_ne!(short, long);

    // Two routes to the same octets agree, padding and all
    let same = Ssid::from_printf("ab").unwrap();
    assert_eq!(short, same);

    let hash = |ssid: &Ssid| {
        let mut hasher = DefaultHasher::new();
        ssid.hash(&mut hasher);
        hasher.finish()
    };
    assert_eq!(hash(&short), hash(&same));
    assert_ne!(hash(&short), hash(&long));
}

#[test]
fn a_full_length_ssid_survives_an_escaped_form_longer_than_itself() {
    // 32 octets of two-byte UTF-8: the wire form is 128 characters, which is
    // where a fixed 32-character text buffer loses the name
    let octets: Vec<u8> = "é".repeat(16).into_bytes();
    assert_eq!(octets.len(), 32);

    let escaped = "\\xc3\\xa9".repeat(16);
    assert_eq!(escaped.len(), 128);

    let ssid = Ssid::from_printf(&escaped).expect("32 octets, however long the spelling");
    assert_eq!(ssid.len(), 32);
    assert_eq!(ssid.as_bytes(), &octets[..]);
    assert_eq!(ssid.to_str(), Some("éééééééééééééééé"));
}

#[test]
fn a_full_length_printable_ssid_still_writes_as_a_quoted_literal() {
    let text = "abcdefghijklmnopqrstuvwxyz012345";
    let ssid = Ssid::try_from(text.as_bytes()).unwrap();

    assert_eq!(ssid.config_value(), format!("\"{text}\""));
    assert_eq!(Ssid::from_config(&ssid.config_value()).unwrap(), ssid);
}
