//! A connection to hostapd: the same machinery as `Client`, a different
//! vocabulary.

mod support;

use ctrl_iface::ap::{Acl, AclAction, Eviction};
use ctrl_iface::hostapd::{DeauthRequest, Hostapd, NeighborReport, RangeRequest, VendorCommand};
use ctrl_iface::{Buf, Command};
use std::time::Duration;
use support::{replies, FakeSupplicant};

fn connect(fake: &FakeSupplicant) -> (Hostapd, Buf) {
    let client = ctrl_iface::Client::builder()
        .timeout(Duration::from_millis(500))
        .open_path(fake.path())
        .expect("connect to the fake");
    (Hostapd::from_client(client), Buf::new())
}

#[test]
fn the_shared_commands_are_on_both_clients() {
    let fake = FakeSupplicant::new(
        "ap0",
        replies(vec![
            ("PING", "PONG\n"),
            ("STATUS", "state=ENABLED\nbssid=02:00:00:00:01:00\n"),
            ("DEAUTHENTICATE 02:00:00:00:02:00 reason=3", "OK\n"),
            ("ACCEPT_ACL ADD_MAC 02:00:00:00:02:00", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut ap, mut buf) = connect(&fake);

    assert!(ap.ping(&mut buf).unwrap());
    assert_eq!(
        ap.status(&mut buf).unwrap().vars().get("state"),
        Some("ENABLED")
    );
    // wpa_supplicant proxies these to the hostapd code inside it, which is
    // why they are on Client too
    ap.deauthenticate(Eviction::new("02:00:00:00:02:00").reason(3), &mut buf)
        .unwrap();
    ap.acl(Acl::Accept, AclAction::add("02:00:00:00:02:00"), &mut buf)
        .unwrap();
}

#[test]
fn the_lifecycle_commands_are_bare_verbs() {
    let verbs = [
        "ENABLE",
        "RELOAD",
        "RELOAD_BSS",
        "RELOAD_CONFIG",
        "RELOAD_WPA_PSK",
        "DISABLE",
    ];
    let fake =
        FakeSupplicant::new("ap0", replies(verbs.iter().map(|v| (*v, "OK\n")).collect())).unwrap();
    let (mut ap, mut buf) = connect(&fake);

    ap.enable(&mut buf).unwrap();
    ap.reload(&mut buf).unwrap();
    // Reloads one BSS of the radio, leaving the others up
    ap.reload_bss(&mut buf).unwrap();
    ap.reload_config(&mut buf).unwrap();
    // A station's key added or revoked without dropping anyone
    ap.reload_wpa_psk(&mut buf).unwrap();
    ap.disable(&mut buf).unwrap();

    assert_eq!(fake.received(), verbs);
}

#[test]
fn hostapd_spells_its_status_suffix_differently() {
    let fake = FakeSupplicant::new(
        "ap0",
        replies(vec![("STATUS-DRIVER", "capa.flags=0x0000000000020000\n")]),
    )
    .unwrap();
    let (mut ap, mut buf) = connect(&fake);

    // wpa_supplicant's suffix on the same verb is STATUS-VERBOSE, and
    // hostapd matches STATUS exactly so it has no verbose form
    assert!(ap
        .status_driver(&mut buf)
        .unwrap()
        .get("capa.flags")
        .is_some());
}

#[test]
fn a_neighbour_report_describes_a_bss_not_a_radio() {
    let report = NeighborReport {
        bssid: "02:00:00:00:03:00",
        ssid: "\"example\"",
        nr: "00112233445566778899aabb",
        lci: None,
        civic: None,
        stationary: false,
        bss_parameters: None,
    };
    assert_eq!(
        report.to_string(),
        "02:00:00:00:03:00 ssid=\"example\" nr=00112233445566778899aabb"
    );

    let full = NeighborReport {
        lci: Some("0011"),
        civic: Some("2233"),
        stationary: true,
        bss_parameters: Some(34),
        ..report
    };
    assert_eq!(
        full.to_string(),
        "02:00:00:00:03:00 ssid=\"example\" nr=00112233445566778899aabb \
         lci=0011 civic=2233 stat bss_parameter=34"
    );
}

#[test]
fn a_neighbour_is_removed_by_bssid_and_ssid_together() {
    let fake = FakeSupplicant::new(
        "ap0",
        replies(vec![
            (
                "SET_NEIGHBOR 02:00:00:00:03:00 ssid=\"example\" nr=0011",
                "OK\n",
            ),
            ("REMOVE_NEIGHBOR 02:00:00:00:03:00 ssid=\"example\"", "OK\n"),
            ("SHOW_NEIGHBOR", "02:00:00:00:03:00 ssid=\"example\"\n"),
        ]),
    )
    .unwrap();
    let (mut ap, mut buf) = connect(&fake);

    ap.set_neighbor(
        NeighborReport {
            bssid: "02:00:00:00:03:00",
            ssid: "\"example\"",
            nr: "0011",
            lci: None,
            civic: None,
            stationary: false,
            bss_parameters: None,
        },
        &mut buf,
    )
    .unwrap();
    // One access point can carry several SSIDs, so the BSSID alone does not
    // identify the entry
    ap.remove_neighbor("02:00:00:00:03:00", "\"example\"", &mut buf)
        .unwrap();
    assert!(ap.show_neighbor(&mut buf).unwrap().contains("example"));
}

#[test]
fn a_measurement_request_answers_the_token_to_match_the_report_against() {
    let fake = FakeSupplicant::new(
        "ap0",
        replies(vec![
            (
                "REQ_RANGE 02:00:00:00:02:00 100 2 02:00:00:00:03:00 02:00:00:00:04:00",
                "3\n",
            ),
            ("REQ_LCI 02:00:00:00:02:00", "OK\n"),
            ("REQ_LINK_MEASUREMENT 02:00:00:00:02:00", "7\n"),
        ]),
    )
    .unwrap();
    let (mut ap, mut buf) = connect(&fake);

    let responders = ["02:00:00:00:03:00", "02:00:00:00:04:00"];
    assert_eq!(
        ap.req_range(
            RangeRequest {
                address: "02:00:00:00:02:00",
                random_interval: 100,
                min_ap: 2,
                responders: &responders,
            },
            &mut buf
        )
        .unwrap(),
        "3"
    );
    ap.req_lci("02:00:00:00:02:00", &mut buf).unwrap();
    assert_eq!(
        ap.req_link_measurement("02:00:00:00:02:00", &mut buf)
            .unwrap(),
        "7"
    );
}

#[test]
fn a_vendor_command_reads_two_adjacent_numbers_in_two_bases() {
    // strtoul base 16 for the vendor id and base 10 for the subcommand -
    // the one thing here that will not survive being guessed at
    let command = VendorCommand {
        vendor_id: 0x001A_11FE,
        subcommand: 13,
        data: None,
        nested: None,
    };
    assert_eq!(
        ctrl_iface::hostapd::vendor(command).to_command(),
        "VENDOR 1a11fe 13"
    );

    let full = VendorCommand {
        data: Some("0011"),
        nested: Some(true),
        ..command
    };
    assert_eq!(
        ctrl_iface::hostapd::vendor(full).to_command(),
        "VENDOR 1a11fe 13 0011 nested=1"
    );
}

#[test]
fn a_hotspot_deauth_carries_an_optional_url() {
    let fake = FakeSupplicant::new(
        "ap0",
        replies(vec![
            ("HS20_DEAUTH_REQ 02:00:00:00:02:00 1 60", "OK\n"),
            (
                "HS20_DEAUTH_REQ 02:00:00:00:02:00 0 300 https://example.com/why",
                "OK\n",
            ),
        ]),
    )
    .unwrap();
    let (mut ap, mut buf) = connect(&fake);

    ap.hs20_deauth_req(
        DeauthRequest {
            address: "02:00:00:00:02:00",
            code: 1,
            reauth_delay: 60,
            url: None,
        },
        &mut buf,
    )
    .unwrap();
    ap.hs20_deauth_req(
        DeauthRequest {
            address: "02:00:00:00:02:00",
            code: 0,
            reauth_delay: 300,
            url: Some("https://example.com/why"),
        },
        &mut buf,
    )
    .unwrap();
}

#[test]
fn the_station_commands_reach_the_daemon_as_written() {
    let verbs = [
        "NEW_STA 02:00:00:00:02:00",
        "POLL_STA 02:00:00:00:02:00",
        "SA_QUERY 02:00:00:00:02:00",
        "EAPOL_REAUTH 02:00:00:00:02:00",
        "EAPOL_SET 02:00:00:00:02:00 AdminControlledDirections Both",
    ];
    let fake =
        FakeSupplicant::new("ap0", replies(verbs.iter().map(|v| (*v, "OK\n")).collect())).unwrap();
    let (mut ap, mut buf) = connect(&fake);

    ap.new_sta("02:00:00:00:02:00", &mut buf).unwrap();
    ap.poll_sta("02:00:00:00:02:00", &mut buf).unwrap();
    ap.sa_query("02:00:00:00:02:00", &mut buf).unwrap();
    ap.eapol_reauth("02:00:00:00:02:00", &mut buf).unwrap();
    ap.eapol_set(
        "02:00:00:00:02:00",
        "AdminControlledDirections",
        "Both",
        &mut buf,
    )
    .unwrap();

    assert_eq!(fake.received(), verbs);
}

#[test]
fn the_station_walk_works_the_same_on_either_client() {
    let fake = FakeSupplicant::new(
        "ap0",
        replies(vec![
            ("STA-FIRST", "02:00:00:00:02:00\nflags=[AUTH][ASSOC]\n"),
            (
                "STA-NEXT 02:00:00:00:02:00",
                "02:00:00:00:03:00\nflags=[AUTH]\n",
            ),
            ("STA-NEXT 02:00:00:00:03:00", "\n"),
        ]),
    )
    .unwrap();
    let (mut ap, mut buf) = connect(&fake);

    let mut seen = Vec::new();
    let mut walk = ap.station_walk();
    while let Some(station) = walk.next(&mut buf).unwrap() {
        seen.push(station.address.to_owned());
    }
    assert_eq!(seen, vec!["02:00:00:00:02:00", "02:00:00:00:03:00"]);
}

#[test]
fn the_global_commands_address_the_daemon_rather_than_a_bss() {
    let fake = FakeSupplicant::new(
        "global",
        replies(vec![
            ("ADD bss_config=phy0:/etc/hostapd/bss-2.conf", "OK\n"),
            ("REMOVE wlan0-2", "OK\n"),
            ("FST-ATTACH wlan0 fstg0 llt=100 priority=110", "OK\n"),
            ("FST-DETACH wlan0", "OK\n"),
            ("FST-MANAGER LIST_GROUPS", "fstg0\n"),
        ]),
    )
    .unwrap();
    let (mut ap, mut buf) = connect(&fake);

    // There is no BSS yet to send this to, which is why it is global
    ap.add_bss("bss_config=phy0:/etc/hostapd/bss-2.conf", &mut buf)
        .unwrap();
    ap.remove_bss("wlan0-2", &mut buf).unwrap();

    ap.fst_attach(
        ctrl_iface::fst::Attach {
            ifname: "wlan0",
            group: "fstg0",
            llt: Some(100),
            priority: Some(110),
        },
        &mut buf,
    )
    .unwrap();
    ap.fst_detach("wlan0", &mut buf).unwrap();
    // A language of its own, passed through
    assert_eq!(ap.fst_manager("LIST_GROUPS", &mut buf).unwrap(), "fstg0");
}

#[test]
fn a_link_id_prefixes_any_ordinary_command() {
    use ctrl_iface::hostapd::LinkId;

    let fake = FakeSupplicant::new(
        "mld0",
        replies(vec![
            ("LINKID 2 STATUS", "state=ENABLED\nfreq=5180\n"),
            ("LINKID 2 DISABLE", "OK\n"),
            ("LINKID 0 STA-FIRST", "02:00:00:00:02:00\nflags=[AUTH]\n"),
        ]),
    )
    .unwrap();
    let (mut ap, mut buf) = connect(&fake);

    // The MLD socket reads the prefix off and hands the rest to the
    // ordinary per-BSS dispatcher, so every command works against one link
    let link = LinkId::try_from(2).unwrap();
    assert_eq!(
        ap.link(link).status(&mut buf).unwrap().vars().get("freq"),
        Some("5180")
    );
    ap.link(link).disable(&mut buf).unwrap();
    ap.link(LinkId::try_from(0).unwrap())
        .request("STA-FIRST", &mut buf)
        .unwrap();
}

#[test]
fn a_link_id_stops_at_fourteen_although_the_field_holds_fifteen() {
    use ctrl_iface::hostapd::LinkId;

    // Four bits on the wire, but the daemon checks link_id >= 15 and
    // refuses - so this refuses it here rather than after a round trip
    assert!(LinkId::try_from(14).is_ok());
    assert!(LinkId::try_from(15).is_err());
}

#[test]
fn the_mld_socket_names_its_own_refusals() {
    use ctrl_iface::hostapd::LinkId;

    let fake = FakeSupplicant::new(
        "mld0",
        replies(vec![
            ("LINKID 3 STATUS", "NO LINKS ACTIVE\n"),
            ("LINKID 4 PING", "INVALID LINK ID\n"),
            ("LINKID 5 STOP_AP", "FAIL\n"),
        ]),
    )
    .unwrap();
    let (mut ap, mut buf) = connect(&fake);

    // Neither is FAIL, and the difference between a link that cannot exist
    // and a device with none up yet is worth keeping
    match ap.link(LinkId::try_from(3).unwrap()).status(&mut buf) {
        Err(ctrl_iface::Error::Refused { reply, .. }) => {
            assert_eq!(reply, "NO LINKS ACTIVE")
        }
        other => panic!("{other:?}"),
    }
    match ap.link(LinkId::try_from(4).unwrap()).ping(&mut buf) {
        Err(ctrl_iface::Error::Refused { reply, .. }) => {
            assert_eq!(reply, "INVALID LINK ID")
        }
        other => panic!("{other:?}"),
    }

    // A refusal from the link itself names what went out, prefix and all:
    // the command knows only its own text, and which link was addressed is
    // the first thing a reader of the error wants
    match ap.link(LinkId::try_from(5).unwrap()).stop_ap(&mut buf) {
        Err(ctrl_iface::Error::Refused { command, reply }) => {
            assert_eq!(command, "LINKID 5 STOP_AP");
            assert_eq!(reply, "FAIL");
        }
        other => panic!("{other:?}"),
    }
}
