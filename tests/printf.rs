//! `printf_decode` and the escaping that feeds it.
//!
//! An SSID is chosen by whoever runs the access point, which makes it
//! hostile input arriving over the air, and `wpa_supplicant.conf` carries
//! it printf-escaped. The decoder's edges are where that goes wrong: an
//! escape that runs off the end of the string, a hex escape with the wrong
//! number of digits, an octal one that overflows a byte.
//!
//! The expectations here are not this crate's opinion. They come from a
//! literal reading of `printf_decode` in hostap's `src/utils/common.c`,
//! because a name has to mean the same thing here as it does in the file
//! the daemon writes.

use ctrl_iface::ssid::{printf_decode, Ssid};

#[test]
fn an_escape_means_what_the_daemons_own_decoder_makes_of_it() {
    for (text, want) in [
        // The named escapes
        (r"\n\r\t", vec![10, 13, 9]),
        (r"\e[0m", vec![27, b'[', b'0', b'm']),
        (r#"\"q\""#, vec![b'"', b'q', b'"']),
        (r"a\\b", vec![b'a', b'\\', b'b']),
        // Hex: two digits, or one where a second is not there
        (r"\x41\x42", vec![65, 66]),
        (r"\xA", vec![10]),
        (r"\x7g", vec![7, b'g']),
        // A short hex escape is never written by the encoder, and this is
        // why: \x0a followed by a 1 must not read as \x0a1
        (r"\x0a1", vec![10, b'1']),
        // `\x` with nothing usable after it contributes nothing, and the
        // characters that were not digits are still text
        (r"\x", vec![]),
        (r"\xZZ", vec![b'Z', b'Z']),
        (r"\xAZ", vec![10, b'Z']),
        // Octal: up to three digits, counting the one after the backslash
        (r"\101", vec![65]),
        (r"\1\2\3", vec![1, 2, 3]),
        (r"\0", vec![0]),
        (r"\0000", vec![0, b'0']),
        // and it wraps rather than saturating, because the daemon assigns
        // an int into a u8
        (r"\777", vec![255]),
        // An escape the decoder does not know loses its backslash and
        // keeps its character - including the digits that are not octal
        (r"\8", vec![b'8']),
        (r"\9", vec![b'9']),
        (r"\q", vec![b'q']),
        (r"\:", vec![b':']),
        // A backslash with nothing after it is dropped
        ("\\", vec![]),
        (r"\\x41", vec![b'\\', b'x', b'4', b'1']),
        ("plain", b"plain".to_vec()),
    ] {
        assert_eq!(printf_decode(text), want, "{text:?}");
    }
}

#[test]
fn every_byte_survives_being_escaped_and_read_back() {
    // The encoder's job is to produce something this decoder returns
    // unchanged. Exhaustive over single bytes, because the interesting
    // ones are the boundaries: 0x00, 0x1b, 0x7e, 0x7f, 0x80, 0xff
    for byte in 0u8..=255 {
        let ssid = Ssid::try_from(&[byte][..]).unwrap();
        let escaped = ssid.escaped().to_string();
        assert_eq!(
            printf_decode(&escaped),
            vec![byte],
            "0x{byte:02x} escaped as {escaped:?}"
        );
    }
}

#[test]
fn a_byte_pair_survives_it_too() {
    // Pairs are where a short escape would show: a value written with too
    // few digits runs into whatever follows it. Every pair, because the
    // failure is a particular neighbour rather than a particular byte
    for first in 0u8..=255 {
        for second in 0u8..=255 {
            let bytes = [first, second];
            let ssid = Ssid::try_from(&bytes[..]).unwrap();
            let escaped = ssid.escaped().to_string();
            assert_eq!(
                printf_decode(&escaped),
                bytes.to_vec(),
                "{first:02x} {second:02x} escaped as {escaped:?}"
            );
        }
    }
}

#[test]
fn a_name_that_is_not_utf8_keeps_its_octets() {
    // The whole reason an SSID is octets here: the daemon hexes a name it
    // cannot write as text, and a crate that insisted on a String would
    // have to lose something
    let bytes = [0xff, 0xfe, b'h', b'i'];
    let ssid = Ssid::try_from(&bytes[..]).unwrap();
    assert_eq!(ssid.to_str(), None);
    assert_eq!(printf_decode(&ssid.escaped().to_string()), bytes.to_vec());
}

/// What `wpa_config_parse_string` makes of a quoted value.
///
/// A literal reading of `src/utils/common.c`: the span runs from just after
/// the opening quote to the *last* quote in the value, which must be its
/// final character, and nothing in it is decoded. Escapes live in the
/// `P"..."` form and nowhere else.
fn daemon_reads_quoted(value: &str) -> Option<&str> {
    let rest = value.strip_prefix('"')?;
    let close = rest.rfind('"')?;
    (close == rest.len() - 1).then(|| &rest[..close])
}

#[test]
fn a_quoted_value_is_taken_verbatim_and_must_not_be_escaped() {
    // The bug this pins: the `"..."` form is not printf-escaped. A
    // passphrase quoted with `\"` reaches the daemon with the backslash
    // still in it - one character too long, and an association that fails
    // with nothing said about why
    for secret in [
        "hunter2hunter2",
        r#"say "hello" now"#,
        r"back\slash",
        r#"ends with a quote""#,
        r#""starts with one"#,
        r"\",
    ] {
        let quoted = ctrl_iface::ssid::quote(secret);
        assert_eq!(
            daemon_reads_quoted(&quoted),
            Some(secret),
            "quote({secret:?}) = {quoted:?} does not read back as itself"
        );
    }
}

#[test]
fn a_name_and_a_secret_are_quoted_the_same_way() {
    // Two functions for one wire form, and they disagreed: `config_value`
    // wrapped without escaping, which is right, and `quote` escaped, which
    // is not
    let ssid = Ssid::try_from(&br#"a"b\c"#[..]).unwrap();
    assert_eq!(ssid.config_value(), ctrl_iface::ssid::quote(r#"a"b\c"#));
}

#[test]
fn a_derived_key_goes_bare_and_a_passphrase_goes_quoted() {
    // The daemon decides which it was given by the quotes: 64 hex
    // characters bare is a key, anything quoted is a passphrase. Quoting a
    // key would have it read as a 64-character passphrase, which is longer
    // than the 63 the parser accepts, so it would be refused - and leaving
    // a passphrase bare would have it read as a key, or refused for not
    // being hex
    let key = "a".repeat(64);
    assert_eq!(ctrl_iface::ssid::psk_value(&key), key);
    assert!(ctrl_iface::ssid::is_raw_psk(&key));

    assert_eq!(
        ctrl_iface::ssid::psk_value("hunter2hunter2"),
        "\"hunter2hunter2\""
    );
    assert!(!ctrl_iface::ssid::is_raw_psk("hunter2hunter2"));
    assert!(ctrl_iface::ssid::is_passphrase("hunter2hunter2"));

    // 63 hex characters is a passphrase, not a key one digit short
    let short = "a".repeat(63);
    assert!(!ctrl_iface::ssid::is_raw_psk(&short));
    assert_eq!(ctrl_iface::ssid::psk_value(&short), format!("\"{short}\""));

    // and the daemon's own bounds on a passphrase
    assert!(!ctrl_iface::ssid::is_passphrase(&"a".repeat(7)));
    assert!(ctrl_iface::ssid::is_passphrase(&"a".repeat(8)));
    assert!(ctrl_iface::ssid::is_passphrase(&"a".repeat(63)));
    assert!(!ctrl_iface::ssid::is_passphrase(&"a".repeat(64)));
}
