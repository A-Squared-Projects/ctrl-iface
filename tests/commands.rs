//! The generated command surface, and the walks over paged tables.

mod support;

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
fn signal_poll_reads_the_no_reading_sentinels_as_absent() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![(
            "SIGNAL_POLL",
            "RSSI=-9999\nLINKSPEED=65\nNOISE=9999\nFREQUENCY=2412\nWIDTH=20 MHz\n",
        )]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let signal = wpa.signal_poll(&mut buf).unwrap();
    // -9999 and 9999 mean "no reading", not a level any radio could report
    assert_eq!(signal.rssi().unwrap(), None);
    assert_eq!(signal.noise().unwrap(), None);
    assert_eq!(signal.linkspeed().unwrap(), Some(65));
    assert_eq!(signal.frequency().unwrap(), Some(2412));
    assert_eq!(signal.width(), Some("20 MHz"));
}

#[test]
fn not_associated_is_a_fail_that_reads_as_every_field_absent() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("SIGNAL_POLL", "FAIL\n")])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let signal = wpa.signal_poll(&mut buf).unwrap();
    assert_eq!(signal.rssi().unwrap(), None);
    assert_eq!(signal.frequency().unwrap(), None);
}

#[test]
fn capability_matches_whole_names_not_substrings() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![(
            "GET_CAPABILITY key_mgmt",
            "NONE WPA-PSK WPA-EAP FT-SAE\n",
        )]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let caps = wpa.capability("key_mgmt", false, &mut buf).unwrap();
    assert!(caps.contains("FT-SAE"));
    assert!(caps.contains("WPA-PSK"));
    // The raw reply contains "SAE", but this build offers only FT-SAE
    assert!(caps.as_str().contains("SAE"));
    assert!(!caps.contains("SAE"));
}

#[test]
fn add_and_configure_a_network() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("ADD_NETWORK", "3\n"),
            ("SET_NETWORK 3 ssid \"example\"", "OK\n"),
            ("GET_NETWORK 3 ssid", "\"example\"\n"),
            ("SELECT_NETWORK 3", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let id = wpa.add_network(&mut buf).unwrap();
    assert_eq!(id, NetworkId(3));

    wpa.set_network(id, "ssid", "\"example\"", &mut buf)
        .unwrap();
    assert_eq!(
        wpa.get_network(id, "ssid", &mut buf).unwrap(),
        "\"example\""
    );
    wpa.select_network(id, &mut buf).unwrap();
}

#[test]
fn the_network_walk_continues_past_one_datagram() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "LIST_NETWORKS",
                "network id / ssid / bssid / flags\n\
                 0\thome\tany\t[CURRENT]\n\
                 1\twork\tany\t\n",
            ),
            (
                "LIST_NETWORKS LAST_ID=1",
                "network id / ssid / bssid / flags\n2\tcafe\tany\t[DISABLED]\n",
            ),
            // A page bringing nothing new ends the walk
            (
                "LIST_NETWORKS LAST_ID=2",
                "network id / ssid / bssid / flags\n",
            ),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let mut names = Vec::new();
    let mut current = Vec::new();
    let mut walk = wpa.network_walk();
    while let Some(page) = walk.next_page(&mut buf).unwrap() {
        for network in page {
            names.push(network.ssid().unwrap().to_str().unwrap().to_owned());
            if network.is_current() {
                current.push(network.id);
            }
        }
    }

    assert_eq!(names, ["home", "work", "cafe"]);
    assert_eq!(current, [NetworkId(0)]);
}

#[test]
fn a_daemon_too_old_for_the_continuation_yields_its_first_page() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "LIST_NETWORKS",
                "network id / ssid / bssid / flags\n0\thome\tany\t[CURRENT]\n",
            ),
            // No LAST_ID= support: the walk ends rather than failing
            ("LIST_NETWORKS LAST_ID=0", "UNKNOWN COMMAND\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let mut count = 0;
    let mut walk = wpa.network_walk();
    while let Some(page) = walk.next_page(&mut buf).unwrap() {
        count += page.len();
    }
    assert_eq!(count, 1);
}

#[test]
fn the_station_walk_reads_the_address_off_the_first_line() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "STA-FIRST",
                "02:00:00:00:01:00\nflags=[AUTH][ASSOC][AUTHORIZED]\nrx_packets=12\n",
            ),
            (
                "STA-NEXT 02:00:00:00:01:00",
                "02:00:00:00:02:00\nflags=[AUTH]\n",
            ),
            // The table ends with a reply that is not an address
            ("STA-NEXT 02:00:00:00:02:00", "FAIL\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let mut seen = Vec::new();
    let mut walk = wpa.station_walk();
    while let Some(station) = walk.next(&mut buf).unwrap() {
        seen.push((
            station.address.to_owned(),
            station.vars.get("flags").unwrap_or("").to_owned(),
        ));
    }

    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0, "02:00:00:00:01:00");
    assert_eq!(seen[0].1, "[AUTH][ASSOC][AUTHORIZED]");
    assert_eq!(seen[1].0, "02:00:00:00:02:00");
}

#[test]
fn a_supplicant_with_no_station_table_yields_nothing_rather_than_failing() {
    let fake =
        FakeSupplicant::new("wlan0", replies(vec![("STA-FIRST", "UNKNOWN COMMAND\n")])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let mut walk = wpa.station_walk();
    assert!(walk.next(&mut buf).unwrap().is_none());
}

#[test]
fn the_p2p_peer_walk_uses_the_daemons_own_spelling() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("P2P_PEER FIRST", "02:00:00:00:03:00\ndevice_name=Phone\n"),
            ("P2P_PEER NEXT-02:00:00:00:03:00", "FAIL\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let mut walk = wpa.p2p_peer_walk();
    let peer = walk.next(&mut buf).unwrap().expect("one peer");
    assert_eq!(peer.address, "02:00:00:00:03:00");
    assert_eq!(peer.vars.get("device_name"), Some("Phone"));
    assert!(walk.next(&mut buf).unwrap().is_none());
}

#[test]
fn the_ok_fail_commands_send_what_they_say() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("SCAN", "OK\n"),
            ("DISCONNECT", "OK\n"),
            ("RECONNECT", "OK\n"),
            ("SAVE_CONFIG", "OK\n"),
            ("AP_SCAN 1", "OK\n"),
            ("BSS_EXPIRE_COUNT 2", "OK\n"),
            ("BSSID 3 any", "OK\n"),
            ("SET country GB", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.scan(&mut buf).unwrap();
    wpa.disconnect(&mut buf).unwrap();
    wpa.reconnect(&mut buf).unwrap();
    wpa.save_config(&mut buf).unwrap();
    wpa.ap_scan(1, &mut buf).unwrap();
    wpa.bss_expire_count(2, &mut buf).unwrap();
    wpa.set_network_bssid(NetworkId(3), "any", &mut buf)
        .unwrap();
    wpa.set("country", "GB", &mut buf).unwrap();

    assert_eq!(fake.received().len(), 8);
}

/// The mask values come from hostap's `wpa_ctrl.h`, where `ALL` is defined as
/// every bit except the delimiter. Asserting the relation rather than the
/// constant catches a transcription slip in either of them.
#[test]
fn the_all_mask_is_every_bit_except_the_delimiter() {
    use ctrl_iface::BssMask;

    assert_eq!(BssMask::ALL.bits(), !BssMask::DELIM.bits());
    assert_eq!(BssMask::ALL.bits(), 0xFFFD_FFFF);
    assert_eq!(BssMask::DELIM.bits(), 1 << 17);
    // The highest field bit upstream defines
    assert_eq!(BssMask::AP_MLD_ADDR.bits(), 1 << 27);
    assert!(BssMask::ALL.contains(BssMask::AP_MLD_ADDR));
    assert!(!BssMask::ALL.contains(BssMask::DELIM));
}

/// Verbatim from a real daemon, so the fixture is not this crate's idea of
/// what a reply looks like.
const LIVE_SIGNAL_POLL: &str = "RSSI=-67\n\
                                LINKSPEED=65\n\
                                NOISE=9999\n\
                                FREQUENCY=2462\n\
                                WIDTH=20 MHz\n\
                                CENTER_FRQ1=2462\n\
                                AVG_RSSI=-58\n\
                                AVG_BEACON_RSSI=-57\n";

#[test]
fn a_real_signal_poll_reply_reads_end_to_end() {
    let fake =
        FakeSupplicant::new("wlan0", replies(vec![("SIGNAL_POLL", LIVE_SIGNAL_POLL)])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let signal = wpa.signal_poll(&mut buf).unwrap();

    assert_eq!(signal.rssi().unwrap(), Some(-67));
    assert_eq!(signal.linkspeed().unwrap(), Some(65));
    assert_eq!(signal.frequency().unwrap(), Some(2462));
    assert_eq!(signal.width(), Some("20 MHz"));
    assert_eq!(signal.avg_rssi().unwrap(), Some(-58));
    assert_eq!(signal.avg_beacon_rssi().unwrap(), Some(-57));

    // The driver here cannot measure a noise floor, and says so with a value
    // no radio could report rather than by leaving the field out
    assert_eq!(signal.noise().unwrap(), None);
    assert!(
        signal.0.get("NOISE").is_some(),
        "the field is present; the reading is not"
    );

    // On a 20 MHz channel the centre is the primary
    assert_eq!(signal.center_frq1().unwrap(), Some(2462));
    assert_eq!(signal.center_frq2().unwrap(), None);
}
