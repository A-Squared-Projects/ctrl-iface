//! Code generation for ctrl-iface.
//!
//! `cargo xtask gen-events <path/to/wpa_ctrl.h>` reads hostap's header and
//! writes `src/event/generated.rs`. The event names are what appears on the
//! wire, so they have to come from upstream rather than be invented here;
//! regenerate when hostap moves rather than hand-editing the output.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("gen-events") => {
            let Some(header) = args.next() else {
                eprintln!("usage: cargo xtask gen-events <path/to/wpa_ctrl.h> [--version <tag>]");
                return ExitCode::FAILURE;
            };
            let version = match (args.next().as_deref(), args.next()) {
                (Some("--version"), Some(tag)) => tag,
                _ => String::from("unknown"),
            };
            match gen_events(Path::new(&header), &version) {
                Ok(count) => {
                    println!("wrote {count} event names");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("gen-events: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprintln!("unknown task {other:?}; try gen-events");
            ExitCode::FAILURE
        }
    }
}

/// One `#define NAME "value"` worth keeping.
#[derive(Debug, PartialEq, Eq)]
pub struct Define {
    /// The event name as it appears on the wire.
    pub wire: String,
    /// The Rust variant spelling.
    pub variant: String,
}

/// Read the event names out of a `wpa_ctrl.h`.
///
/// Three things the header does that a naive reader gets wrong:
///
///   - most values carry a trailing space, because the daemon prints the name
///     and then the payload straight after it;
///   - a few carry the first field of the payload as well, e.g.
///     `"P2P-PERSISTENT-PSK-FAIL id="`, so only the first token is the name;
///   - `CTRL-REQ-` and `CTRL-RSP-` are prefixes rather than names - the event
///     is `CTRL-REQ-PASSWORD-1:...` - so a value ending in `-` is not one.
///
/// The mask and non-string defines in the same header have no quoted value
/// and fall out on their own.
/// Events the daemons emit that `wpa_ctrl.h` does not declare.
///
/// The header is the list upstream maintains, not the list it sends: a
/// `wpa_msg` call can name an event that was never given a `#define`. Each
/// entry here was found by scanning the daemons for `wpa_msg(..., MSG_*,
/// "NAME ...")` and keeping what is an event rather than a log line - prose
/// like `"TKIP countermeasures started"` or `"ANQP: ..."` looks the same to
/// a regex and is not an event.
///
/// Re-check after a release with that scan; this is a delta, and a name
/// that gains a `#define` upstream should come off it rather than be
/// emitted twice (the generator dedups, but the reason to keep it here
/// would be gone).
const UNDECLARED: &[&str] = &[
    // src/ap/wpa_auth.c, unguarded. The authenticator's four-way handshake
    // finishing - the AP-side counterpart of CTRL-EVENT-CONNECTED, and the
    // only unguarded one of these.
    "EAPOL-4WAY-HS-COMPLETED",
];

pub fn parse_header(source: &str) -> Vec<Define> {
    let mut names = Vec::new();
    for line in source.lines() {
        let line = line.trim_start();
        let Some(rest) = line.strip_prefix("#define") else {
            continue;
        };
        let Some(open) = rest.find('"') else {
            continue;
        };
        let Some(close) = rest[open + 1..].find('"') else {
            continue;
        };
        let value = &rest[open + 1..open + 1 + close];

        // The name is the first token; anything after it is payload
        let Some(wire) = value.split_whitespace().next() else {
            continue;
        };
        if wire.is_empty() || wire.ends_with('-') {
            continue;
        }
        // An event name is upper-case, digits, dashes and underscores -
        // AP-NO_IR and STA-OPMODE-N_SS-CHANGED both carry one, so rejecting
        // the underscore silently drops real names
        if !wire
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-' || c == '_')
        {
            continue;
        }
        names.push(Define {
            variant: variant_name(wire),
            wire: wire.to_owned(),
        });
    }
    for wire in UNDECLARED {
        names.push(Define {
            variant: variant_name(wire),
            wire: (*wire).to_owned(),
        });
    }
    names.sort_by(|a, b| a.wire.cmp(&b.wire));
    names.dedup_by(|a, b| a.wire == b.wire);
    names
}

/// The Rust spelling of a wire name: every dash-separated part capitalised.
///
/// Derived from the wire name rather than the C macro, because the two are
/// not always the same - `WPA_EVENT_CONNECTED` is `CTRL-EVENT-CONNECTED`, and
/// `WPA_EVENT_TEMP_DISABLED` is `CTRL-EVENT-SSID-TEMP-DISABLED`. What a caller
/// writes should match what arrives.
pub fn variant_name(wire: &str) -> String {
    let mut out = String::with_capacity(wire.len());
    for part in wire.split(|c: char| !c.is_ascii_alphanumeric()) {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(chars.map(|c| c.to_ascii_lowercase()));
        }
    }
    out
}

fn gen_events(header: &Path, version: &str) -> Result<usize, String> {
    let source = std::fs::read_to_string(header)
        .map_err(|error| format!("{}: {error}", header.display()))?;
    let names = parse_header(&source);
    if names.is_empty() {
        return Err(format!("no event names in {}", header.display()));
    }

    // Two wire names mapping to one variant would be a silent collision
    let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
    for define in &names {
        if let Some(first) = seen.insert(&define.variant, &define.wire) {
            return Err(format!(
                "{} and {} both spell {}",
                first, define.wire, define.variant
            ));
        }
    }

    let out = render(&names, version);
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("no parent directory")?
        .join("src/event/generated.rs");
    std::fs::write(&path, out).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(names.len())
}

fn render(names: &[Define], version: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "//! Event names, generated from hostap's `src/common/wpa_ctrl.h`\n\
         //! and the short supplement in `xtask` for the ones it emits without\n\
         //! declaring.\n\
         //!\n\
         //! @generated by `cargo xtask gen-events` from {version}.\n\
         //! Do not edit: regenerate when upstream moves. A name this list has\n\
         //! never heard of still parses, as [`EventKind::Other`], so a stale\n\
         //! list costs a caller a variant rather than a missed event.\n\
         //!\n\
         //! These are the identifiers that appear on the wire, so no other\n\
         //! spelling of them would work. hostap is BSD-3-Clause; its notice is\n\
         //! in NOTICE.\n\n"
    ));

    out.push_str(
        "/// An event name.\n\
         ///\n\
         /// `#[non_exhaustive]` so upstream's next release can be added without\n\
         /// a breaking change, and [`EventKind::Other`] so a name this crate has\n\
         /// never heard of round-trips instead of vanishing. The two solve\n\
         /// different problems and both are needed.\n\
         #[non_exhaustive]\n\
         #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]\n\
         pub enum EventKind<'a> {\n",
    );
    for define in names {
        out.push_str(&format!(
            "    /// `{}`\n    {},\n",
            define.wire, define.variant
        ));
    }
    out.push_str(
        "    /// A name this crate does not know, kept verbatim.\n    Other(&'a str),\n}\n\n",
    );

    out.push_str("impl<'a> EventKind<'a> {\n");
    out.push_str(
        "    /// Read a name off the wire.\n    pub fn from_name(name: &'a str) -> Self {\n        match name {\n",
    );
    for define in names {
        out.push_str(&format!(
            "            {:?} => Self::{},\n",
            define.wire, define.variant
        ));
    }
    out.push_str("            other => Self::Other(other),\n        }\n    }\n\n");

    out.push_str(
        "    /// The name as it appears on the wire.\n    pub fn as_str(&self) -> &'a str {\n        match self {\n",
    );
    for define in names {
        out.push_str(&format!(
            "            Self::{} => {:?},\n",
            define.variant, define.wire
        ));
    }
    out.push_str("            Self::Other(name) => name,\n        }\n    }\n}\n");

    // The same list a third time, as data rather than as match arms. The
    // two matches above are written from one source and nothing else says
    // they agree, so the round-trip test needs a list that is not either of
    // them - a variant mapped to the wrong name would otherwise parse an
    // event as the wrong kind with no way to notice
    out.push_str(
        "\n/// Every name this list declares, in the order it declares them.\n         ///\n         /// For the round-trip test: [`EventKind::from_name`] and\n         /// [`EventKind::as_str`] are two matches written from one source,\n         /// and a pair that disagreed would read an event as the wrong kind.\n         pub const ALL_NAMES: [&str; ",
    );
    out.push_str(&format!("{}] = [\n", names.len()));
    for define in names {
        out.push_str(&format!("    {:?},\n", define.wire));
    }
    out.push_str("];\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lines taken verbatim from a real `wpa_ctrl.h`.
    const HEADER: &str = r#"
#define WPA_CTRL_REQ "CTRL-REQ-"
#define WPA_CTRL_RSP "CTRL-RSP-"
#define WPA_EVENT_CONNECTED "CTRL-EVENT-CONNECTED "
#define WPA_EVENT_TEMP_DISABLED "CTRL-EVENT-SSID-TEMP-DISABLED "
#define P2P_EVENT_PERSISTENT_PSK_FAIL "P2P-PERSISTENT-PSK-FAIL id="
#define WPS_EVENT_M2D "WPS-M2D "
#define AP_EVENT_NO_IR "AP-NO_IR "
#define WPA_BSS_MASK_ALL		0xFFFDFFFF
#define WPA_BSS_MASK_ID			BIT(0)
"#;

    #[test]
    fn reads_the_names_and_skips_what_is_not_one() {
        let names = parse_header(HEADER);
        let wire: Vec<&str> = names
            .iter()
            .map(|d| d.wire.as_str())
            .filter(|w| !UNDECLARED.contains(w))
            .collect();
        assert_eq!(
            wire,
            [
                // An underscore is part of a name, not a reason to skip it
                "AP-NO_IR",
                "CTRL-EVENT-CONNECTED",
                "CTRL-EVENT-SSID-TEMP-DISABLED",
                "P2P-PERSISTENT-PSK-FAIL",
                "WPS-M2D",
            ]
        );
    }

    #[test]
    fn the_supplement_is_added_to_whatever_the_header_declared() {
        // The header is the list upstream maintains, not the list it
        // sends: EAPOL-4WAY-HS-COMPLETED is emitted by src/ap/wpa_auth.c
        // with no #define behind it
        let names = parse_header(HEADER);
        for wire in UNDECLARED {
            assert!(
                names.iter().any(|d| d.wire == *wire),
                "{wire} missing from the generated list"
            );
        }
    }

    #[test]
    fn a_supplement_entry_that_upstream_declares_is_not_emitted_twice() {
        // If a name gains a #define upstream it will come from both
        // sources, and the dedup has to hold - the reason to keep it in
        // UNDECLARED would be gone, but a duplicate variant would not
        // compile
        let header = format!("{HEADER}\n#define X \"{} \"\n", UNDECLARED[0]);
        let names = parse_header(&header);
        assert_eq!(names.iter().filter(|d| d.wire == UNDECLARED[0]).count(), 1);
    }

    #[test]
    fn the_variant_follows_the_wire_name_not_the_macro() {
        // WPA_EVENT_TEMP_DISABLED is CTRL-EVENT-SSID-TEMP-DISABLED on the wire
        assert_eq!(
            variant_name("CTRL-EVENT-SSID-TEMP-DISABLED"),
            "CtrlEventSsidTempDisabled"
        );
        assert_eq!(variant_name("DPP-TX"), "DppTx");
        assert_eq!(variant_name("P2PS-PROV-DONE"), "P2psProvDone");
        assert_eq!(
            variant_name("CTRL-EVENT-EAP-RETRANSMIT2"),
            "CtrlEventEapRetransmit2"
        );
        assert_eq!(variant_name("AP-NO_IR"), "ApNoIr");
        assert_eq!(
            variant_name("STA-OPMODE-N_SS-CHANGED"),
            "StaOpmodeNSsChanged"
        );
    }
}
