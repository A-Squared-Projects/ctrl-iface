//! PASN: a key with an access point this device never associates to.

mod support;

use ctrl_iface::pasn::{self, Akm, CacheEntry, Cipher, Start};
use ctrl_iface::{Buf, Client, NetworkId};
use std::time::Duration;
use support::{replies, FakeSupplicant};

fn connect(fake: &FakeSupplicant) -> (Client, Buf) {
    let client = Client::builder()
        .timeout(Duration::from_millis(500))
        .open_path(fake.path())
        .expect("connect to the fake");
    (client, Buf::new())
}

#[test]
fn the_four_required_parameters_are_required_together() {
    let start = Start::new("02:00:00:00:01:00", Akm::Pasn, Cipher::Ccmp, 19);
    assert_eq!(
        start.to_string(),
        "bssid=02:00:00:00:01:00 akmp=PASN cipher=CCMP group=19"
    );
}

#[test]
fn the_suites_are_whole_tokens_the_daemon_matches_exactly() {
    // os_strcmp against the complete token, so a name this crate spelled
    // differently is not a near miss but an invalid parameter
    let names: Vec<&str> = [
        Akm::Pasn,
        Akm::FtPsk,
        Akm::FtEap,
        Akm::FtEapSha384,
        Akm::Sae,
        Akm::SaeExtKey,
        Akm::FilsSha256,
        Akm::FilsSha384,
    ]
    .iter()
    .map(Akm::as_str)
    .collect();
    assert_eq!(
        names,
        vec![
            "PASN",
            "FT-PSK",
            "FT-EAP",
            "FT-EAP-SHA384",
            "SAE",
            "SAE-EXT-KEY",
            "FILS-SHA256",
            "FILS-SHA384"
        ]
    );

    let ciphers: Vec<&str> = [Cipher::Ccmp, Cipher::Ccmp256, Cipher::Gcmp, Cipher::Gcmp256]
        .iter()
        .map(Cipher::as_str)
        .collect();
    assert_eq!(ciphers, vec!["CCMP", "CCMP-256", "GCMP", "GCMP-256"]);
}

#[test]
fn a_network_and_a_comeback_token_follow_the_required_four() {
    let start = Start::new("02:00:00:00:01:00", Akm::Sae, Cipher::Gcmp256, 20)
        .network(NetworkId(2))
        .comeback("0011223344");
    assert_eq!(
        start.to_string(),
        "bssid=02:00:00:00:01:00 akmp=SAE cipher=GCMP-256 group=20 nid=2 \
         comeback=0011223344"
    );
}

#[test]
fn the_commands_reach_the_daemon_as_written() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "PASN_START bssid=02:00:00:00:01:00 akmp=PASN cipher=CCMP group=19",
                "OK\n",
            ),
            ("PASN_DEAUTH bssid=02:00:00:00:01:00", "OK\n"),
            ("PASN_STOP", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.pasn_start(
        Start::new("02:00:00:00:01:00", Akm::Pasn, Cipher::Ccmp, 19),
        &mut buf,
    )
    .unwrap();
    // Spelt bssid=, where most commands naming one peer take it bare
    wpa.pasn_deauthenticate("02:00:00:00:01:00", &mut buf)
        .unwrap();
    wpa.pasn_stop(&mut buf).unwrap();
}

#[test]
fn the_cache_is_space_separated_under_a_sentence_for_a_header() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![(
            "PTKSA_CACHE_LIST",
            "Index / ADDR / Cipher / expiration (secs) / TK / KDK\n\
             0 02:00:00:00:01:00 CCMP 43200 00112233445566778899aabbccddeeff \
             ffeeddccbbaa99887766554433221100\n\
             1 02:00:00:00:02:00 GCMP-256 600 0011223344556677 8899aabbccddeeff\n",
        )]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let cache = wpa.ptksa_cache_list(&mut buf).unwrap();
    let rows: Vec<CacheEntry<'_>> = cache.iter().collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].index, 0);
    assert_eq!(rows[0].address, "02:00:00:00:01:00");
    assert_eq!(rows[0].cipher, "CCMP");
    assert_eq!(rows[0].expiration, 43200);
    assert_eq!(rows[0].tk, "00112233445566778899aabbccddeeff");
    assert_eq!(rows[1].cipher, "GCMP-256");
    assert_eq!(rows[1].kdk, "8899aabbccddeeff");
}

#[test]
fn an_entry_without_a_key_derivation_key_is_a_field_short() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![(
            "PTKSA_CACHE_LIST",
            "Index / ADDR / Cipher / expiration (secs) / TK / KDK\n\
             0 02:00:00:00:01:00 CCMP 43200 00112233445566778899aabbccddeeff \n",
        )]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // The daemon writes the separator either way and an empty hexdump after
    // it, so a row with no KDK is short rather than malformed
    let entry = wpa
        .ptksa_cache_list(&mut buf)
        .unwrap()
        .iter()
        .next()
        .unwrap();
    assert_eq!(entry.tk, "00112233445566778899aabbccddeeff");
    assert_eq!(entry.kdk, "");
}

#[test]
fn an_empty_cache_is_the_header_and_nothing_else() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![(
            "PTKSA_CACHE_LIST",
            "Index / ADDR / Cipher / expiration (secs) / TK / KDK\n",
        )]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    assert_eq!(wpa.ptksa_cache_list(&mut buf).unwrap().iter().count(), 0);
}

#[test]
fn a_daemon_built_without_pasn_says_so() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![("PTKSA_CACHE_LIST", "UNKNOWN COMMAND\n")]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    assert!(matches!(
        wpa.ptksa_cache_list(&mut buf),
        Err(ctrl_iface::Error::UnknownCommand { .. })
    ));
}

#[test]
fn the_free_functions_and_the_methods_build_the_same_text() {
    use ctrl_iface::Command;

    assert_eq!(pasn::stop().to_command(), "PASN_STOP");
    assert_eq!(pasn::cache_list().to_command(), "PTKSA_CACHE_LIST");
    assert_eq!(
        pasn::deauthenticate("02:00:00:00:01:00").to_command(),
        "PASN_DEAUTH bssid=02:00:00:00:01:00"
    );
}
