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
        signal.vars().get("NOISE").is_some(),
        "the field is present; the reading is not"
    );

    // On a 20 MHz channel the centre is the primary
    assert_eq!(signal.center_frq1().unwrap(), Some(2462));
    assert_eq!(signal.center_frq2().unwrap(), None);
}

/// `wpa_cli bss 0` on a real device, verbatim.
const LIVE_BSS: &str = r#"id=68
bssid=02:00:00:00:0a:00
freq=2462
beacon_int=100
capabilities=0x1011
qual=0
noise=-89
level=-56
tsf=0000977976218069
age=11
ie=00056c61622d61010802040b161224486c03010b2a010432040c1830602d1aac0117ffff0000000000000000000000000000000000000000003d160b000700000000000000000000000000000000000000301c0100000fac040100000fac040300000fac02000fac08000fac0980007f0800000800000000000b05050008127add180050f2020101000003a4000027a4000042435e0062322f00230211004605f3c00100040706474220010d1436032d8700dd07000c4303000000dd3900156d00010100010220ec8106f492bf99e011892430303030303030302d303030302d343030302d383030302d303030303030303030303030
flags=[WPA2-PSK+SAE+FT/SAE-CCMP][ESS]
ssid=lab-a
snr=33
est_throughput=65000
update_idx=12
beacon_ie=00056c61622d61010802040b161224486c03010b32040c1830600706474220010d14230211004605f3c001000436032d8700050400010000301c0100000fac040100000fac040300000fac02000fac08000fac0980002a01042d1aac0117ffff0000000000000000000000000000000000000000003d160b000700000000000000000000000000000000000000007f080000080000000000dd180050f2020101000003a4000027a4000042435e0062322f000b05040008127a200100dd07000c4303000000dd3900156d00010100010220ec8106f492bf99e011892430303030303030302d303030302d343030302d383030302d303030303030303030303030
"#;

/// `wpa_cli status` on the same device while associated, verbatim.
const LIVE_STATUS: &str = r#"bssid=02:00:00:00:0b:00
freq=2462
ssid=Lab\xec\x99\x80\xec\x9d\xb4\xed\x8c\x8c\xec\x9d\xb4\xe7\x84\xa1\xe7\xb7\x9aNet
id=0
mode=station
wifi_generation=4
max_nss_rx=1
max_nss_tx=1
channel_width=20
pairwise_cipher=CCMP
group_cipher=CCMP
key_mgmt=SAE
pmf=2
mgmt_group_cipher=BIP
sae_group=19
sae_h2e=0
sae_pk=0
wpa_state=COMPLETED
ip_address=192.0.2.57
address=02:00:00:00:0c:00
"#;

#[test]
fn every_field_a_real_bss_reply_carries_is_readable() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("BSS FIRST", LIVE_BSS)])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let bss = wpa.bss("FIRST", None, &mut buf).unwrap();

    assert_eq!(bss.id().unwrap(), Some(68));
    assert_eq!(bss.bssid(), Some("02:00:00:00:0a:00"));
    assert_eq!(bss.frequency().unwrap(), Some(2462));
    assert_eq!(bss.signal_level().unwrap(), Some(-56));
    assert_eq!(bss.noise().unwrap(), Some(-89));
    assert_eq!(bss.snr().unwrap(), Some(33));
    assert_eq!(bss.qual().unwrap(), Some(0));
    assert_eq!(bss.age().unwrap(), Some(11));
    assert_eq!(bss.beacon_interval().unwrap(), Some(100));
    assert_eq!(bss.est_throughput().unwrap(), Some(65_000));
    assert_eq!(bss.update_idx().unwrap(), Some(12));
    assert_eq!(bss.ssid().unwrap().unwrap().to_str(), Some("lab-a"));

    // Decimal, despite the leading zeros its width gives it
    assert_eq!(bss.tsf().unwrap(), Some(977_976_218_069));

    // Three suites joined by +, which is what a transition-mode AP with fast
    // transition advertises
    let security = bss.security().expect("flags were reported");
    assert_eq!(
        security.key_mgmt().collect::<Vec<_>>(),
        ["PSK", "SAE", "FT/SAE"]
    );
    assert!(security.transition_mode());

    // Real information elements, not a fixture's idea of them
    assert_eq!(bss.ie().unwrap().unwrap().len(), 246);
    assert_eq!(bss.beacon_ie().unwrap().unwrap().len(), 256);

    // Absent because this AP is not a multi-link device
    assert_eq!(bss.ap_mld_addr(), None);
}

/// The daemon prints `capabilities=0x%04x`, and `from_str_radix` refuses the
/// prefix it writes - so this failed on every real BSS until it was stripped.
#[test]
fn the_capability_field_carries_the_prefix_the_daemon_prints() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("BSS FIRST", LIVE_BSS)])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let bss = wpa.bss("FIRST", None, &mut buf).unwrap();
    assert_eq!(bss.vars().get("capabilities"), Some("0x1011"));
    assert_eq!(bss.capabilities().unwrap(), Some(0x1011));
}

#[test]
fn a_real_status_reply_reads_end_to_end() {
    use ctrl_iface::Pmf;

    let fake = FakeSupplicant::new("wlan0", replies(vec![("STATUS", LIVE_STATUS)])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let status = wpa.status(&mut buf).unwrap();

    assert_eq!(status.wpa_state(), Some("COMPLETED"));
    assert_eq!(status.bssid(), Some("02:00:00:00:0b:00"));
    assert_eq!(status.address(), Some("02:00:00:00:0c:00"));
    assert_eq!(status.ip_address(), Some("192.0.2.57"));
    assert_eq!(status.id().unwrap(), Some(NetworkId(0)));
    assert_eq!(status.frequency().unwrap(), Some(2462));
    assert_eq!(status.mode(), Some("station"));
    assert_eq!(status.channel_width().unwrap(), Some(20));
    assert_eq!(status.wifi_generation().unwrap(), Some(4));

    // Escaped on the wire, and the same octets the scan carried
    assert_eq!(
        status.ssid().unwrap().unwrap().to_str(),
        Some("Lab\u{c640}\u{c774}\u{d30c}\u{c774}\u{7121}\u{7dda}Net")
    );

    // These reach STATUS from the RSN supplicant rather than the control
    // interface, which is why they appear only once associated
    assert_eq!(status.key_mgmt(), Some("SAE"));
    assert_eq!(status.pairwise_cipher(), Some("CCMP"));
    assert_eq!(status.group_cipher(), Some("CCMP"));
    assert_eq!(status.mgmt_group_cipher(), Some("BIP"));

    // The answer scan flags cannot give: SAE associations require protection
    assert_eq!(status.pmf(), Some(Pmf::Required));

    // Open-ended, so a field with no accessor is still readable
    assert_eq!(status.vars().get("sae_group"), Some("19"));
    assert_eq!(status.vars().get("max_nss_rx"), Some("1"));
}

/// The way back from a daemon left with nothing it may associate to.
///
/// `SELECT_NETWORK any` clears every network's disabled flag *and* the
/// temporary disable a failed authentication leaves, which is what a client
/// that died mid-join leaves behind. `ENABLE_NETWORK all` clears only the
/// first of those.
#[test]
fn the_daemons_own_way_back_is_one_command() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("SELECT_NETWORK any", "OK\n"),
            ("ENABLE_NETWORK all", "OK\n"),
            ("DISABLE_NETWORK all", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.select_any(&mut buf).unwrap();
    wpa.enable_all_networks(&mut buf).unwrap();
    wpa.disable_all_networks(&mut buf).unwrap();

    assert_eq!(
        fake.received(),
        [
            "SELECT_NETWORK any",
            "ENABLE_NETWORK all",
            "DISABLE_NETWORK all"
        ]
    );
}

#[test]
fn credentials_are_numbered_apart_from_networks() {
    use ctrl_iface::command::{GetCred, SetCred};
    use ctrl_iface::CredId;

    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("ADD_CRED", "0\n"),
            ("SET_CRED 0 realm \"example.com\"", "OK\n"),
            ("GET_CRED 0 realm", "example.com\n"),
            (
                "LIST_CREDS",
                "cred id / realm / username / domain / imsi\n\
                 0\texample.com\tuser\texample.com\t\n\
                 1\t\t\t\t232010000000000\n",
            ),
            ("REMOVE_CRED 0", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let id = wpa.add_cred(&mut buf).unwrap();
    assert_eq!(id, CredId(0));

    wpa.set_cred(
        SetCred {
            id,
            variable: "realm",
            value: "\"example.com\"",
        },
        &mut buf,
    )
    .unwrap();
    assert_eq!(wpa.get_cred(id, "realm", &mut buf).unwrap(), "example.com");

    let creds = wpa.list_creds(&mut buf).unwrap();
    let rows: Vec<_> = creds.iter().collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].realm, "example.com");
    assert_eq!(rows[0].username, "user");
    // A SIM credential has no realm or username, only an IMSI
    assert_eq!(rows[1].id, CredId(1));
    assert_eq!(rows[1].imsi, "232010000000000");
    assert_eq!(rows[1].realm, "");

    wpa.remove_cred(id, &mut buf).unwrap();
    let _ = GetCred {
        id,
        variable: "realm",
    };
}

/// The parameters are separated by tabs, not spaces. A space-separated form
/// reaches the daemon as one over-long interface name and is refused, which
/// the command's own help does not hint at.
#[test]
fn adding_an_interface_separates_its_fields_with_tabs() {
    use ctrl_iface::{AddInterface, Command, InterfaceKind};

    let bare = AddInterface::new("wlan1");
    assert_eq!(bare.to_command(), "INTERFACE_ADD wlan1");

    let full = AddInterface {
        confname: Some("/etc/wpa_supplicant/wlan1.conf"),
        driver: Some("nl80211"),
        ctrl_interface: Some("/var/run/wpa_supplicant"),
        kind: Some(InterfaceKind::AccessPoint),
        ..AddInterface::new("wlan1")
    };
    assert_eq!(
        full.to_command(),
        "INTERFACE_ADD wlan1\t/etc/wpa_supplicant/wlan1.conf\tnl80211\t\
         /var/run/wpa_supplicant\t\t\t\tap"
    );

    // A gap in the middle is an empty field; trailing gaps are left off
    let gapped = AddInterface {
        driver: Some("nl80211"),
        ..AddInterface::new("wlan1")
    };
    assert_eq!(gapped.to_command(), "INTERFACE_ADD wlan1\t\tnl80211");
}

#[test]
fn a_variable_is_copied_between_networks_without_being_read() {
    use ctrl_iface::command::DupNetwork;

    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("DUP_NETWORK 0 1 psk", "OK\n"),
            ("ABORT_SCAN", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // The daemon copies what it holds, so the secret never reaches here
    wpa.dup_network(
        DupNetwork {
            from: NetworkId(0),
            to: NetworkId(1),
            variable: "psk",
        },
        &mut buf,
    )
    .unwrap();
    wpa.abort_scan(&mut buf).unwrap();
}

#[test]
fn a_daemon_that_lacks_a_feature_is_told_from_one_that_said_no() {
    // classify() has always distinguished these; the text and id readers
    // collapsed both into Refused, which hid exactly the case the variant
    // exists for - a build without the feature answers UNKNOWN COMMAND to
    // every command in it
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("GET country", "UNKNOWN COMMAND\n"),
            ("IFNAME", "FAIL\n"),
            ("ADD_NETWORK", "UNKNOWN COMMAND\n"),
            ("SAVE_CONFIG", "UNKNOWN COMMAND\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    assert!(matches!(
        wpa.get("country", &mut buf),
        Err(ctrl_iface::Error::UnknownCommand { .. })
    ));
    assert!(matches!(
        wpa.ifname(&mut buf),
        Err(ctrl_iface::Error::Refused { .. })
    ));
    assert!(matches!(
        wpa.add_network(&mut buf),
        Err(ctrl_iface::Error::UnknownCommand { .. })
    ));
    assert!(matches!(
        wpa.save_config(&mut buf),
        Err(ctrl_iface::Error::UnknownCommand { .. })
    ));
}
