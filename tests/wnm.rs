//! WNM: the station asking to be moved, and the access point moving it.

mod support;

use ctrl_iface::wnm::{self, Candidates, Mbo, Neighbor, Sleep, TransitionRequest};
use ctrl_iface::{Buf, Client, Command};
use std::time::Duration;
use support::{replies, FakeSupplicant};

fn connect(fake: &FakeSupplicant) -> (Client, Buf) {
    let client = Client::builder()
        .timeout(Duration::from_millis(500))
        .open_path(fake.path())
        .expect("connect to the fake");
    (client, Buf::new())
}

fn neighbor() -> Neighbor<'static> {
    Neighbor {
        bssid: "02:00:00:00:01:00",
        info: 0x0000_1111,
        op_class: 81,
        channel: 6,
        phy_type: 7,
        subelements: None,
    }
}

#[test]
fn sleep_mode_names_its_direction_first() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("WNM_SLEEP enter interval=10", "OK\n"),
            ("WNM_SLEEP exit", "OK\n"),
            ("WNM_SLEEP enter interval=5 tfs_req=0011", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // Both optional fields are found with a leading space, so the mode
    // comes first
    wpa.wnm_sleep(Sleep::Enter, Some(10), None, &mut buf)
        .unwrap();
    wpa.wnm_sleep(Sleep::Exit, None, None, &mut buf).unwrap();
    wpa.wnm_sleep(Sleep::Enter, Some(5), Some("0011"), &mut buf)
        .unwrap();
}

#[test]
fn a_query_offers_nothing_the_scan_results_or_a_list_of_its_own() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("WNM_BSS_QUERY 16", "OK\n"),
            ("WNM_BSS_QUERY 16 list", "OK\n"),
            (
                "WNM_BSS_QUERY 19 neighbor=02:00:00:00:01:00,0x1111,81,6,7",
                "OK\n",
            ),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.wnm_bss_query(16, Candidates::None, &mut buf).unwrap();
    // The two candidate forms are exclusive: list or neighbours, never both
    wpa.wnm_bss_query(16, Candidates::Scanned, &mut buf)
        .unwrap();
    let neighbors = [neighbor()];
    wpa.wnm_bss_query(19, Candidates::Neighbors(&neighbors), &mut buf)
        .unwrap();
}

#[test]
fn a_neighbour_is_five_comma_separated_fields_after_a_leading_space() {
    // The info field is read with base-zero strtol, so the 0x prefix is
    // what tells it the digits are hex
    assert_eq!(
        neighbor().to_string(),
        " neighbor=02:00:00:00:01:00,0x1111,81,6,7"
    );

    let with_subelements = Neighbor {
        subelements: Some("0301ff"),
        ..neighbor()
    };
    assert_eq!(
        with_subelements.to_string(),
        " neighbor=02:00:00:00:01:00,0x1111,81,6,7,0301ff"
    );
}

#[test]
fn the_access_point_side_addresses_one_of_its_own_stations() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("DISASSOC_IMMINENT 02:00:00:00:01:00 10", "OK\n"),
            (
                "ESS_DISASSOC 02:00:00:00:01:00 100 https://example.com/why",
                "OK\n",
            ),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.disassoc_imminent("02:00:00:00:01:00", 10, &mut buf)
        .unwrap();
    // The URL is required here: the point of the message is to send
    // somebody somewhere
    wpa.ess_disassoc(
        "02:00:00:00:01:00",
        100,
        "https://example.com/why",
        &mut buf,
    )
    .unwrap();
}

#[test]
fn a_transition_request_is_a_station_and_then_whole_tokens() {
    let neighbors = [neighbor()];
    let request = TransitionRequest::new("02:00:00:00:01:00")
        .disassoc_timer(30)
        .valid_int(100)
        .dialog_token(7)
        .preferred()
        .abridged()
        .disassoc_imminent()
        .neighbors(&neighbors);

    // pref=1, abridged=1 and the rest are searched for as whole tokens, so
    // there is no spelling for off
    assert_eq!(
        request.to_string(),
        "02:00:00:00:01:00 disassoc_timer=30 valid_int=100 dialog_token=7 \
         pref=1 abridged=1 disassoc_imminent=1 \
         neighbor=02:00:00:00:01:00,0x1111,81,6,7"
    );
}

#[test]
fn bss_term_carries_two_values_with_the_comma_the_daemon_requires() {
    let request = TransitionRequest::new("02:00:00:00:01:00").bss_term(0, 60);
    // The daemon refuses the field outright where the comma is missing
    assert!(request.to_string().ends_with(" bss_term=0,60"));
}

#[test]
fn the_url_goes_last_because_the_daemon_reads_it_to_the_next_space() {
    let neighbors = [neighbor()];
    let request = TransitionRequest::new("02:00:00:00:01:00")
        .disassoc_imminent()
        .mbo(Mbo {
            reason: 3,
            reassoc_delay: 100,
            cell_pref: 255,
        })
        .neighbors(&neighbors)
        .url("https://example.com/why");

    let text = request.to_string();
    assert!(text.ends_with(" url=https://example.com/why"));
    // A reassoc delay is refused unless disassoc_imminent is set
    assert!(text.contains(" disassoc_imminent=1"));
    assert!(text.contains(" mbo=3:100:255"));
}

#[test]
fn the_commands_reach_the_daemon_as_written() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("COLOC_INTF_REPORT 0011223344", "OK\n"),
            (
                "BSS_TM_REQ 02:00:00:00:01:00 disassoc_timer=30 \
                 neighbor=02:00:00:00:01:00,0x1111,81,6,7",
                "OK\n",
            ),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.coloc_intf_report("0011223344", &mut buf).unwrap();
    let neighbors = [neighbor()];
    wpa.bss_tm_req(
        TransitionRequest::new("02:00:00:00:01:00")
            .disassoc_timer(30)
            .neighbors(&neighbors),
        &mut buf,
    )
    .unwrap();
}

#[test]
fn a_station_daemon_answers_its_half_and_not_the_other() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("WNM_BSS_QUERY 16", "OK\n"),
            ("BSS_TM_REQ 02:00:00:00:01:00", "UNKNOWN COMMAND\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // CONFIG_WNM and CONFIG_WNM_AP are separate, and face opposite ways
    wpa.wnm_bss_query(16, Candidates::None, &mut buf).unwrap();
    assert!(matches!(
        wpa.bss_tm_req(TransitionRequest::new("02:00:00:00:01:00"), &mut buf),
        Err(ctrl_iface::Error::UnknownCommand { .. })
    ));
}

#[test]
fn the_free_functions_and_the_methods_build_the_same_text() {
    assert_eq!(
        wnm::sleep(Sleep::Exit, None, None).to_command(),
        "WNM_SLEEP exit"
    );
    assert_eq!(
        wnm::bss_query(16, Candidates::Scanned).to_command(),
        "WNM_BSS_QUERY 16 list"
    );
}
