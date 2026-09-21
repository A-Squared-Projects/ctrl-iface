//! What an AP advertises, read from its flags.
//!
//! The cases follow the Python implementation this crate is a port of, whose
//! own fixtures come from what wpa_supplicant's `wpa_supplicant_ie_txt()`
//! prints.

use ctrl_iface::{KeyMgmt, Pmf, Security};

fn parse(flags: &str) -> Security<'_> {
    Security::parse(flags)
}

#[test]
fn an_open_network_offers_nothing() {
    let security = parse("[ESS]");
    assert!(security.is_open());
    assert!(!security.psk());
    assert!(!security.sae());
    assert_eq!(security.key_mgmt().count(), 0);
    assert_eq!(security.protocols().count(), 0);
}

#[test]
fn empty_flags_are_open() {
    assert!(parse("").is_open());
}

#[test]
fn wep_is_not_open() {
    let security = parse("[WEP][ESS]");
    assert!(security.wep());
    // Not encryption worth the name, but not "no key needed" either
    assert!(!security.is_open());
}

#[test]
fn wpa2_psk_is_read_under_both_protocol_names() {
    for flags in ["[WPA2-PSK-CCMP][ESS]", "[RSN-PSK-CCMP][ESS]"] {
        let security = parse(flags);
        assert!(security.psk(), "{flags}");
        assert!(!security.sae(), "{flags}");
        assert!(!security.is_open(), "{flags}");
    }

    let both = parse("[WPA-PSK-TKIP][WPA2-PSK-CCMP][ESS]");
    assert!(both.psk());
    let protocols: Vec<&str> = both.protocols().collect();
    assert_eq!(protocols, ["WPA", "WPA2"]);
}

#[test]
fn transition_mode_is_psk_and_sae_on_one_bss() {
    let security = parse("[WPA2-PSK+SAE-CCMP][MFPC][ESS]");
    assert!(security.psk());
    assert!(security.sae());
    assert!(security.transition_mode());
    assert!(!security.sae_only());
    assert!(security.pmf_capable());
    assert!(!security.pmf_required());

    let names: Vec<&str> = security.key_mgmt().collect();
    assert_eq!(names, ["PSK", "SAE"]);
}

#[test]
fn sae_alone_locks_out_a_wpa2_client() {
    let security = parse("[WPA2-SAE-CCMP][MFPR][ESS]");
    assert!(security.sae());
    assert!(security.sae_only());
    assert!(!security.psk());
    assert!(!security.transition_mode());
    // SAE always implies management frame protection
    assert!(security.pmf_required());
}

#[test]
fn fast_transition_counts_as_its_base_suite() {
    let security = parse("[WPA2-PSK+FT/PSK-CCMP][ESS]");
    assert!(security.psk());

    let ft_only = parse("[WPA2-FT/PSK-CCMP][ESS]");
    assert!(ft_only.psk(), "FT/PSK is still a passphrase network");

    let ft_sae = parse("[WPA2-FT/SAE-CCMP][MFPR][ESS]");
    assert!(ft_sae.sae());
    assert!(ft_sae.sae_only());
}

#[test]
fn a_suite_name_containing_a_dash_is_not_split_at_it() {
    // PSK-SHA256 must not read as PSK plus a cipher called SHA256
    let security = parse("[WPA2-PSK-SHA256-CCMP][ESS]");
    let names: Vec<&str> = security.key_mgmt().collect();
    assert_eq!(names, ["PSK-SHA256"]);
    assert!(security.psk());

    let suite_b = parse("[RSN-EAP-SUITE-B-192-GCMP-256][MFPR][ESS]");
    let names: Vec<&str> = suite_b.key_mgmt().collect();
    assert_eq!(names, ["EAP-SUITE-B-192"]);
    assert!(suite_b.enterprise());
    assert!(!suite_b.psk());
}

/// The single worst wrong answer this type can give.
///
/// A BSS advertising a protocol whose only suite is one this code cannot name
/// has no key management names at all. Without the protocol clause in
/// `is_open`, it would report as open, and a caller acting on that would
/// configure `NONE` against a secured network.
#[test]
fn an_unknown_suite_is_never_read_as_an_open_network() {
    let security = parse("[WPA2-NEWSUITE-CCMP][ESS]");

    assert!(!security.psk());
    assert!(!security.sae());
    assert!(!security.enterprise());
    assert_eq!(security.key_mgmt().count(), 0);
    // The protocol is what saves it
    assert_eq!(security.protocols().collect::<Vec<_>>(), ["WPA2"]);
    assert!(
        !security.is_open(),
        "an unnameable suite must not read as open"
    );
}

#[test]
fn enterprise_owe_and_dpp() {
    assert!(parse("[WPA2-EAP-CCMP][ESS]").enterprise());
    assert!(!parse("[WPA2-EAP-CCMP][ESS]").psk());

    let owe = parse("[RSN-OWE-CCMP][MFPR][ESS]");
    assert!(owe.owe());
    // Encrypted but keyless is not the same as open
    assert!(!owe.is_open());

    let dpp = parse("[WPA2-DPP+SAE-CCMP][MFPR][ESS]");
    assert_eq!(dpp.key_mgmt().collect::<Vec<_>>(), ["DPP", "SAE"]);
    assert!(dpp.sae());
}

#[test]
fn a_group_this_crate_has_never_heard_of_is_kept_rather_than_dropped() {
    let security = parse("[WPA2-PSK-CCMP][SOMETHING-NEW][WPS][ESS]");
    let others: Vec<&str> = security.other_flags().collect();
    assert_eq!(others, ["SOMETHING-NEW", "WPS", "ESS"]);
    assert!(security.psk());
}

#[test]
fn the_configuring_vocabulary_is_not_the_advertised_one() {
    // A scan result says PSK; the key_mgmt variable says WPA-PSK
    let security = parse("[WPA2-PSK-CCMP][ESS]");
    assert_eq!(security.key_mgmt().collect::<Vec<_>>(), ["PSK"]);
    assert_eq!(KeyMgmt::WpaPsk.as_str(), "WPA-PSK");
    assert_eq!(KeyMgmt::Sae.as_str(), "SAE");
    assert_eq!(KeyMgmt::FtSae.as_str(), "FT-SAE");

    // A network that must serve both wants OPTIONAL rather than either
    // extreme: SAE requires protection and WPA2 predates it
    assert_eq!(Pmf::Disabled.as_str(), "0");
    assert_eq!(Pmf::Optional.as_str(), "1");
    assert_eq!(Pmf::Required.as_str(), "2");
}

/// Upstream hyphenates the fast-transition FILS suites where it slashes the
/// others - `FT-FILS-SHA256` beside `FT/PSK`. Spelling them alike leaves a
/// real BSS classifying as key management this build cannot name.
#[test]
fn the_fast_transition_fils_suites_are_spelled_as_upstream_spells_them() {
    let security = parse("[WPA2-FT-FILS-SHA256-CCMP][ESS]");
    assert_eq!(security.key_mgmt().collect::<Vec<_>>(), ["FT-FILS-SHA256"]);
    assert!(!security.is_open());

    let long = parse("[WPA2-FILS-SHA384+FT-FILS-SHA384-GCMP-256][ESS]");
    assert_eq!(
        long.key_mgmt().collect::<Vec<_>>(),
        ["FILS-SHA384", "FT-FILS-SHA384"]
    );
}

/// `wpa_supplicant_ie_txt()` prints `[WPA2-?]` where it recognises none of
/// the suites a BSS advertises.
#[test]
fn the_daemons_own_unknown_marker_is_a_suite_not_an_open_network() {
    let security = parse("[WPA2-?][ESS]");
    assert_eq!(security.key_mgmt().collect::<Vec<_>>(), ["?"]);
    assert!(!security.is_open());
    assert!(!security.psk() && !security.sae() && !security.enterprise());
}

/// Every name the function can print, so a suite added upstream shows here
/// as a failure rather than as a network nobody can classify.
#[test]
fn every_suite_upstream_prints_is_recognised() {
    for name in [
        "DPP",
        "EAP",
        "EAP-SHA256",
        "EAP-SHA384",
        "EAP-SUITE-B",
        "EAP-SUITE-B-192",
        "FILS-SHA256",
        "FILS-SHA384",
        "FT-FILS-SHA256",
        "FT-FILS-SHA384",
        "FT/EAP",
        "FT/PSK",
        "FT/SAE",
        "FT/SAE-EXT-KEY",
        "None",
        "OWE",
        "PSK",
        "PSK-SHA256",
        "SAE",
        "SAE-EXT-KEY",
    ] {
        let flags = format!("[WPA2-{name}-CCMP][ESS]");
        let found: Vec<&str> = parse(&flags).key_mgmt().collect();
        assert_eq!(found, [name], "{flags}");
    }
}
