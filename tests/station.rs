//! The station and configuration commands wpa_cli exposes and this crate
//! had not covered - and the exact text each one puts on the wire, since a
//! verb the daemon's dispatcher does not match answers `UNKNOWN COMMAND`
//! rather than failing usefully.

mod support;

use ctrl_iface::{Buf, Client, LogLevel, MacRandScan, NetworkId, Role, Scans};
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
fn the_log_level_command_is_log_level_not_level() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("LOG_LEVEL", "Current level: MSGDUMP\nTimestamp: 1\n"),
            ("LOG_LEVEL DEBUG 0", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let settings = wpa.log_level(&mut buf).unwrap();
    assert_eq!(settings.level().unwrap(), Some(LogLevel::MsgDump));
    assert_eq!(settings.timestamps().unwrap(), Some(true));

    wpa.set_log_level(LogLevel::Debug, Some(false), &mut buf)
        .unwrap();

    // LEVEL is what the interface's own documentation calls it; no released
    // daemon answers to that
    assert_eq!(fake.received(), vec!["LOG_LEVEL", "LOG_LEVEL DEBUG 0"]);
}

#[test]
fn a_log_level_with_no_timestamp_leaves_timestamping_alone() {
    let fake =
        FakeSupplicant::new("wlan0", replies(vec![("LOG_LEVEL EXCESSIVE", "OK\n")])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.set_log_level(LogLevel::Excessive, None, &mut buf)
        .unwrap();
    assert_eq!(fake.received(), vec!["LOG_LEVEL EXCESSIVE"]);
}

#[test]
fn log_levels_are_ordered_as_the_daemon_orders_them() {
    assert!(LogLevel::Excessive < LogLevel::Debug);
    assert!(LogLevel::Debug < LogLevel::Error);
    assert_eq!("msgdump".parse::<LogLevel>().unwrap(), LogLevel::MsgDump);
    assert!("VERBOSE".parse::<LogLevel>().is_err());
}

#[test]
fn the_bssid_ignore_list_is_read_added_to_and_cleared_by_one_verb() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("BSSID_IGNORE", "02:00:00:00:01:00\n02:00:00:00:02:00\n"),
            ("BSSID_IGNORE 02:00:00:00:03:00", "OK\n"),
            ("BSSID_IGNORE clear", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let ignored = wpa.bssid_ignore(&mut buf).unwrap();
    assert_eq!(ignored.iter().count(), 2);
    assert!(ignored.contains("02:00:00:00:02:00"));

    wpa.bssid_ignore_add("02:00:00:00:03:00", &mut buf).unwrap();
    wpa.bssid_ignore_clear(&mut buf).unwrap();
}

#[test]
fn an_empty_ignore_list_is_an_empty_reply_not_a_refusal() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("BSSID_IGNORE", "\n")])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    assert_eq!(wpa.bssid_ignore(&mut buf).unwrap().iter().count(), 0);
}

#[test]
fn autoscan_sends_the_trailing_space_the_dispatcher_matches_on() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("AUTOSCAN periodic:10", "OK\n"),
            ("AUTOSCAN ", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.autoscan("periodic:10", &mut buf).unwrap();
    // The daemon matches "AUTOSCAN " including the space, so stopping it
    // means sending the space with nothing after it
    wpa.autoscan("", &mut buf).unwrap();
    assert_eq!(fake.received(), vec!["AUTOSCAN periodic:10", "AUTOSCAN "]);
}

#[test]
fn signal_monitor_names_its_parameters_in_upper_case() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("SIGNAL_MONITOR THRESHOLD=-70 HYSTERESIS=4", "OK\n"),
            ("SIGNAL_MONITOR THRESHOLD=0 HYSTERESIS=0", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.signal_monitor(-70, 4, &mut buf).unwrap();
    wpa.signal_monitor_off(&mut buf).unwrap();
    // os_strstr looks for THRESHOLD= and HYSTERESIS=; a lower-case spelling
    // is silently read as zero
    assert_eq!(
        fake.received(),
        vec![
            "SIGNAL_MONITOR THRESHOLD=-70 HYSTERESIS=4",
            "SIGNAL_MONITOR THRESHOLD=0 HYSTERESIS=0"
        ]
    );
}

#[test]
fn mac_rand_scan_names_every_scan_type_it_was_given() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "MAC_RAND_SCAN scan sched enable=1 addr=02:00:00:00:00:00 mask=ff:ff:ff:00:00:00",
                "OK\n",
            ),
            ("MAC_RAND_SCAN pno enable=0", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.mac_rand_scan(
        MacRandScan {
            scans: Scans::SCAN | Scans::SCHED,
            enable: true,
            address: Some("02:00:00:00:00:00"),
            mask: Some("ff:ff:ff:00:00:00"),
        },
        &mut buf,
    )
    .unwrap();
    wpa.mac_rand_scan(
        MacRandScan {
            scans: Scans::PNO,
            enable: false,
            address: None,
            mask: None,
        },
        &mut buf,
    )
    .unwrap();
}

#[test]
fn a_preferred_frequency_list_is_comma_separated() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("GET_PREF_FREQ_LIST STATION", "5180,5200,2412\n"),
            ("GET_PREF_FREQ_LIST P2P_GO", "\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let freqs = wpa.pref_freq_list(Role::Station, &mut buf).unwrap();
    assert_eq!(
        freqs.iter().collect::<Result<Vec<_>, _>>().unwrap(),
        vec![5180, 5200, 2412]
    );

    // No preference is an answer, not a refusal
    let none = wpa.pref_freq_list(Role::P2pGroupOwner, &mut buf).unwrap();
    assert_eq!(none.iter().count(), 0);
}

#[test]
fn driver_flags_are_a_word_and_the_names_of_its_bits() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![(
            "DRIVER_FLAGS",
            "00000000000C0202:\nSME\nSANE_ERROR_CODES\nAP_MLME\n",
        )]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let flags = wpa.driver_flags(&mut buf).unwrap();
    assert_eq!(flags.bits().unwrap(), Some(0x000C_0202));
    assert!(flags.contains("SME"));
    assert!(!flags.contains("SM"));
    assert_eq!(flags.names().count(), 3);
}

#[test]
fn a_multi_link_reply_is_split_per_link_before_its_fields_are_read() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![(
            "MLO_STATUS",
            "link_id=0\nfreq=2412\nap_link_addr=02:00:00:00:01:00\n\
             link_id=1\nfreq=5180\nap_link_addr=02:00:00:00:02:00\n",
        )]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let links = wpa.mlo_status(&mut buf).unwrap();
    let freqs: Vec<&str> = links.iter().filter_map(|link| link.get("freq")).collect();
    // Vars alone would answer 2412 twice: the first match wins within a block,
    // and without the split the whole reply is one block
    assert_eq!(freqs, vec!["2412", "5180"]);
    assert_eq!(links.iter().count(), 2);
}

#[test]
fn a_single_link_association_reports_no_links_rather_than_failing() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("MLO_SIGNAL_POLL", "FAIL\n")])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    assert_eq!(wpa.mlo_signal_poll(&mut buf).unwrap().iter().count(), 0);
}

#[test]
fn the_plain_commands_send_the_verbs_the_dispatcher_matches() {
    let verbs = [
        "GET country",
        "DUMP",
        "IFNAME",
        "RELOG",
        "NOTE starting the join",
        "ROAM 02:00:00:00:01:00",
        "REATTACH",
        "REAUTHENTICATE",
        "STA_AUTOCONNECT 0",
        "SCAN_INTERVAL 15",
        "PKTCNT_POLL",
        "BSS_EXPIRE_AGE 180",
        "BSS_FLUSH 0",
        "PMKSA_FLUSH",
        "PMKSA_GET 3",
        "PMKSA_ADD 02:00:00:00:01:00 00 00 0 0 1 0",
        "ERP_FLUSH",
        "FLUSH",
        "SUSPEND",
        "RESUME",
        "NEW_RANDOM_MAC_ADDRESS",
    ];
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(
            verbs
                .iter()
                .map(|verb| (*verb, "OK\n"))
                .chain([("GET country", "GB\n"), ("DUMP", "country=GB\n")])
                .chain([("IFNAME", "wlan0\n"), ("PKTCNT_POLL", "TXGOOD=12\n")])
                .chain([("PMKSA_GET 3", "02:00:00:00:01:00 00 00 0 0 1 0\n")])
                .collect(),
        ),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    assert_eq!(wpa.get("country", &mut buf).unwrap(), "GB");
    assert_eq!(wpa.dump(&mut buf).unwrap().get("country"), Some("GB"));
    assert_eq!(wpa.ifname(&mut buf).unwrap(), "wlan0");
    wpa.relog(&mut buf).unwrap();
    wpa.note("starting the join", &mut buf).unwrap();
    wpa.roam("02:00:00:00:01:00", &mut buf).unwrap();
    wpa.reattach(&mut buf).unwrap();
    wpa.reauthenticate(&mut buf).unwrap();
    wpa.sta_autoconnect(false, &mut buf).unwrap();
    wpa.scan_interval(15, &mut buf).unwrap();
    assert_eq!(wpa.pktcnt_poll(&mut buf).unwrap().get("TXGOOD"), Some("12"));
    wpa.bss_expire_age(180, &mut buf).unwrap();
    wpa.bss_flush(0, &mut buf).unwrap();
    wpa.pmksa_flush(&mut buf).unwrap();
    let entry = wpa.pmksa_get(NetworkId(3), &mut buf).unwrap();
    assert_eq!(entry, "02:00:00:00:01:00 00 00 0 0 1 0");
    let entry = entry.to_owned();
    wpa.pmksa_add(&entry, &mut buf).unwrap();
    wpa.erp_flush(&mut buf).unwrap();
    wpa.flush(&mut buf).unwrap();
    wpa.suspend(&mut buf).unwrap();
    wpa.resume(&mut buf).unwrap();
    wpa.new_random_mac_address(&mut buf).unwrap();

    assert_eq!(fake.received(), verbs);
}
