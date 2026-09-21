//! Joining, across every security variant a BSS can advertise.
//!
//! The decisions under test are the example client's own module, included
//! rather than copied, so this and `examples/wpa` cannot drift apart.

mod support;

#[path = "../examples/wpa/plan.rs"]
// The example calls these; this test does not call all of them
#[allow(dead_code)]
mod plan;

use ctrl_iface::{Buf, Client, Security, Ssid};
use plan::{classify, settings, Refused, Unsupported, Variant};
use std::time::Duration;
use support::{replies, FakeSupplicant};

fn ssid(text: &str) -> Ssid {
    Ssid::try_from(text.as_bytes()).unwrap()
}

fn variant_of(flags: &str) -> Result<Variant, Unsupported> {
    classify(&Security::parse(flags))
}

#[test]
fn every_variant_is_recognised_from_its_flags() {
    assert_eq!(variant_of("[ESS]"), Ok(Variant::Open));
    assert_eq!(variant_of("[WPA2-PSK-CCMP][ESS]"), Ok(Variant::Psk));
    assert_eq!(
        variant_of("[WPA-PSK-TKIP][WPA2-PSK-CCMP][ESS]"),
        Ok(Variant::Psk)
    );
    assert_eq!(
        variant_of("[WPA2-PSK+SAE-CCMP][MFPC][ESS]"),
        Ok(Variant::Transition)
    );
    assert_eq!(
        variant_of("[WPA2-SAE-CCMP][MFPR][ESS]"),
        Ok(Variant::SaeOnly)
    );
    assert_eq!(
        variant_of("[WPA2-FT/SAE-CCMP][MFPR][ESS]"),
        Ok(Variant::SaeOnly)
    );
    assert_eq!(variant_of("[RSN-OWE-CCMP][MFPR][ESS]"), Ok(Variant::Owe));

    assert_eq!(variant_of("[WEP][ESS]"), Err(Unsupported::Wep));
    assert_eq!(
        variant_of("[WPA2-EAP-CCMP][ESS]"),
        Err(Unsupported::Enterprise)
    );
    // A protocol whose suites this build cannot name is not open, and not
    // something to guess at either
    assert_eq!(
        variant_of("[WPA2-NEWSUITE-CCMP][ESS]"),
        Err(Unsupported::Unrecognised)
    );
}

#[test]
fn a_bss_offering_enterprise_and_psk_is_joined_with_the_passphrase() {
    // Enterprise is only a refusal when there is no personal option
    assert_eq!(variant_of("[WPA2-EAP+PSK-CCMP][ESS]"), Ok(Variant::Psk));
}

#[test]
fn an_open_network_configures_no_key() {
    let pairs = settings(Variant::Open, &ssid("guest"), None, false).unwrap();
    assert_eq!(
        pairs,
        [("ssid", "\"guest\"".into()), ("key_mgmt", "NONE".into())]
    );
}

#[test]
fn wpa2_quotes_a_passphrase_and_leaves_a_derived_key_bare() {
    let pairs = settings(Variant::Psk, &ssid("home"), Some("hunter2hunter2"), false).unwrap();
    assert_eq!(
        pairs,
        [
            ("ssid", "\"home\"".into()),
            ("key_mgmt", "WPA-PSK".into()),
            ("psk", "\"hunter2hunter2\"".into()),
        ]
    );

    // A raw key must stay unquoted, or the daemon reads it as an over-long
    // passphrase and refuses it
    let key = "a".repeat(64);
    let pairs = settings(Variant::Psk, &ssid("home"), Some(&key), false).unwrap();
    assert_eq!(pairs[2], ("psk", key));
}

#[test]
fn transition_mode_offers_both_and_asks_for_protection_in_the_middle() {
    let pairs = settings(
        Variant::Transition,
        &ssid("home"),
        Some("hunter2hunter2"),
        false,
    )
    .unwrap();
    assert_eq!(
        pairs,
        [
            ("ssid", "\"home\"".into()),
            ("key_mgmt", "WPA-PSK SAE".into()),
            ("psk", "\"hunter2hunter2\"".into()),
            // Not required: SAE insists on protection and WPA2 predates it
            ("ieee80211w", "1".into()),
        ]
    );
}

#[test]
fn a_derived_key_against_transition_mode_offers_wpa2_alone() {
    // SAE derives its key from the password, so a derived key cannot serve
    // it - advertising SAE anyway claims something this station cannot do
    let key = "b".repeat(64);
    let pairs = settings(Variant::Transition, &ssid("home"), Some(&key), false).unwrap();
    assert_eq!(pairs[1], ("key_mgmt", "WPA-PSK".into()));
    assert_eq!(pairs[2], ("psk", key));
    assert!(!pairs.iter().any(|(name, _)| *name == "ieee80211w"));
}

#[test]
fn wpa3_uses_sae_password_so_the_wpa2_length_limit_does_not_apply() {
    let long = "a passphrase considerably longer than sixty-three characters, which WPA2 \
                would refuse outright but SAE is perfectly happy with";
    assert!(long.len() > ctrl_iface::PASSPHRASE_MAX_LEN);

    let pairs = settings(Variant::SaeOnly, &ssid("home"), Some(long), false).unwrap();
    assert_eq!(pairs[1], ("key_mgmt", "SAE".into()));
    assert_eq!(pairs[2], ("sae_password", format!("\"{long}\"")));
    assert_eq!(pairs[3], ("ieee80211w", "2".into()));
}

#[test]
fn owe_is_encrypted_without_a_secret() {
    let pairs = settings(Variant::Owe, &ssid("cafe"), None, false).unwrap();
    assert_eq!(pairs[1], ("key_mgmt", "OWE".into()));
    assert_eq!(pairs[2], ("ieee80211w", "2".into()));

    assert_eq!(
        settings(Variant::Owe, &ssid("cafe"), Some("secret12"), false),
        Err(Refused::SecretNotWanted)
    );
}

#[test]
fn a_secret_that_cannot_work_is_refused_before_anything_is_sent() {
    assert_eq!(
        settings(Variant::Psk, &ssid("home"), None, false),
        Err(Refused::SecretRequired)
    );
    assert_eq!(
        settings(Variant::Psk, &ssid("home"), Some("short"), false),
        Err(Refused::NotAPassphrase)
    );
    assert_eq!(
        settings(
            Variant::SaeOnly,
            &ssid("home"),
            Some(&"c".repeat(64)),
            false
        ),
        Err(Refused::RawKeyCannotServeSae)
    );
}

#[test]
fn an_ssid_that_is_not_text_configures_as_hex() {
    let name = Ssid::try_from(&[0xff, 0x00, 0xfe][..]).unwrap();
    let pairs = settings(Variant::Open, &name, None, false).unwrap();
    // The daemon's own rule: quoted for printable ASCII, hex for anything
    // else - and hex is never wrong
    assert_eq!(pairs[0], ("ssid", "ff00fe".into()));
}

#[test]
fn a_hidden_network_asks_to_be_probed_for_by_name() {
    let pairs = settings(Variant::Psk, &ssid("secret"), Some("hunter2hunter2"), true).unwrap();
    assert_eq!(pairs.last().unwrap(), &("scan_ssid", "1".into()));
}

/// The whole join, over a real socket: read the flags, decide, configure,
/// select, and hear the daemon say it worked.
#[test]
fn joining_a_transition_mode_network_issues_the_commands_in_order() {
    let scan = "bssid / frequency / signal level / flags / ssid\n\
                02:00:00:00:01:00\t2412\t-40\t[WPA2-PSK+SAE-CCMP][MFPC][ESS]\thome\n\
                02:00:00:00:02:00\t5180\t-70\t[ESS]\tguest\n";

    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("SCAN", "OK\n"),
            ("SCAN_RESULTS", scan),
            ("LIST_NETWORKS", "network id / ssid / bssid / flags\n"),
            ("ADD_NETWORK", "0\n"),
            ("SET_NETWORK 0 ssid \"home\"", "OK\n"),
            ("SET_NETWORK 0 key_mgmt WPA-PSK SAE", "OK\n"),
            ("SET_NETWORK 0 psk \"hunter2hunter2\"", "OK\n"),
            ("SET_NETWORK 0 ieee80211w 1", "OK\n"),
            ("SELECT_NETWORK 0", "OK\n"),
        ]),
    )
    .unwrap();

    let mut wpa = Client::builder()
        .timeout(Duration::from_millis(500))
        .open_path(fake.path())
        .unwrap();
    let mut buf = Buf::new();

    wpa.scan(&mut buf).unwrap();

    let wanted = ssid("home");
    let flags = {
        let results = wpa.scan_results(&mut buf).unwrap();
        results
            .iter()
            .filter(|result| result.ssid().map(|found| found == wanted).unwrap_or(false))
            .max_by_key(|result| result.signal_level)
            .map(|result| result.flags.to_owned())
            .expect("the network is on air")
    };

    let variant = classify(&Security::parse(&flags)).unwrap();
    assert_eq!(variant, Variant::Transition);

    // No network configured for this name yet
    let mut walk = wpa.network_walk();
    assert!(walk.next_page(&mut buf).unwrap().is_none());

    let id = wpa.add_network(&mut buf).unwrap();
    for (variable, value) in settings(variant, &wanted, Some("hunter2hunter2"), false).unwrap() {
        wpa.set_network(id, variable, &value, &mut buf).unwrap();
    }
    wpa.select_network(id, &mut buf).unwrap();

    assert_eq!(
        fake.received(),
        [
            "SCAN",
            "SCAN_RESULTS",
            "LIST_NETWORKS",
            "ADD_NETWORK",
            "SET_NETWORK 0 ssid \"home\"",
            "SET_NETWORK 0 key_mgmt WPA-PSK SAE",
            "SET_NETWORK 0 psk \"hunter2hunter2\"",
            "SET_NETWORK 0 ieee80211w 1",
            "SELECT_NETWORK 0",
        ]
    );
}

/// The wrong-passphrase path, which is the one a joining UI has to get right.
#[test]
fn a_wrong_passphrase_is_reported_as_such_rather_than_as_a_timeout() {
    use ctrl_iface::event::View;
    use ctrl_iface::{EventKind, SsidTempDisabled};

    let fake = FakeSupplicant::new("wlan0", replies(vec![("ATTACH", "OK\n")])).unwrap();
    let mut buf = Buf::new();
    let monitor = Client::builder()
        .timeout(Duration::from_millis(500))
        .open_path(fake.path())
        .unwrap()
        .attach(&mut buf)
        .map_err(|failed| failed.source)
        .unwrap();
    let mut monitor = monitor;

    fake.send_event(
        "<3>CTRL-EVENT-SSID-TEMP-DISABLED id=0 ssid=\"home\" auth_failures=1 \
         duration=10 reason=WRONG_KEY",
    );

    let event = monitor
        .next_event(Duration::from_secs(2), &mut buf)
        .unwrap()
        .expect("the daemon giving up");

    assert_eq!(event.kind(), EventKind::CtrlEventSsidTempDisabled);
    let failure = SsidTempDisabled::from_event(&event).unwrap();
    assert_eq!(failure.reason(), Some("WRONG_KEY"));
    assert_eq!(failure.id(), Some(0));
    // One attempt, so a typo rather than a systematically refused association
    assert_eq!(failure.auth_failures(), Some(1));
}

/// Selecting a network disables every other one, so a join that fails has to
/// put them back or the device is left unable to associate to anything.
#[test]
fn a_failed_join_undoes_what_selecting_the_network_did() {
    use ctrl_iface::NetworkId;
    use plan::{recovery, Recovery};

    let was_enabled = [NetworkId(0), NetworkId(1)];

    // A network this attempt created goes away with it
    assert_eq!(
        recovery(NetworkId(7), true, &was_enabled),
        Recovery {
            remove: Some(NetworkId(7)),
            enable: vec![NetworkId(0), NetworkId(1)],
        }
    );

    // One that was already configured keeps its credential, which was there
    // before this attempt and is not this attempt's to discard
    assert_eq!(
        recovery(NetworkId(1), false, &was_enabled),
        Recovery {
            remove: None,
            // And it is not re-enabled, being the one that just failed
            enable: vec![NetworkId(0)],
        }
    );

    // A network that was already disabled stays disabled: this attempt is
    // not what disabled it
    assert_eq!(
        recovery(NetworkId(7), true, &[NetworkId(0)]),
        Recovery {
            remove: Some(NetworkId(7)),
            enable: vec![NetworkId(0)],
        }
    );

    // Nothing was enabled, so there is nothing to put back
    assert_eq!(
        recovery(NetworkId(7), true, &[]),
        Recovery {
            remove: Some(NetworkId(7)),
            enable: Vec::new()
        }
    );
}
