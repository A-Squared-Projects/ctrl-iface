//! The odds and ends: vendor elements, FILS, FT over the DS, IBSS RSN,
//! neighbour reports, the radio work queue, Wi-Fi Display and proximity
//! ranging.

mod support;

use ctrl_iface::{Buf, Client, Params};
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
fn vendor_elements_are_added_and_removed_by_frame_number() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("VENDOR_ELEM_ADD 1 dd0411223301", "OK\n"),
            ("VENDOR_ELEM_GET 1", "dd0411223301\n"),
            ("VENDOR_ELEM_REMOVE 1 dd0411223301", "OK\n"),
            ("VENDOR_ELEM_REMOVE 1 *", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // The frame is a number because the list is the daemon's own enum and
    // grows between releases
    wpa.vendor_elem_add(1, "dd0411223301", &mut buf).unwrap();
    assert_eq!(wpa.vendor_elem_get(1, &mut buf).unwrap(), "dd0411223301");
    // The daemon parses the hexdump and removes each element it finds,
    // rather than matching the string
    wpa.vendor_elem_remove(1, "dd0411223301", &mut buf).unwrap();
    wpa.vendor_elem_remove_all(1, &mut buf).unwrap();
}

#[test]
fn a_fils_packet_is_queued_for_the_association_exchange() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("FILS_HLP_REQ_ADD 02:00:00:00:01:00 08004500", "OK\n"),
            ("FILS_HLP_REQ_FLUSH", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // The saving FILS exists for: DHCP inside association rather than after
    wpa.fils_hlp_req_add("02:00:00:00:01:00", "08004500", &mut buf)
        .unwrap();
    wpa.fils_hlp_req_flush(&mut buf).unwrap();
}

#[test]
fn ft_over_the_ds_can_be_forced_past_the_bss_table_check() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("FT_DS 02:00:00:00:01:00", "OK\n"),
            ("FT_DS 02:00:00:00:01:00 force", "OK\n"),
            ("IBSS_RSN 02:00:00:00:02:00", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.ft_ds("02:00:00:00:01:00", false, &mut buf).unwrap();
    wpa.ft_ds("02:00:00:00:01:00", true, &mut buf).unwrap();
    wpa.ibss_rsn("02:00:00:00:02:00", &mut buf).unwrap();
}

#[test]
fn the_radio_work_queue_is_claimed_and_given_back_by_id() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("RADIO_WORK show", "ext:test@2412 started=0.1\n"),
            ("RADIO_WORK add test freq=2412 timeout=10", "4\n"),
            ("RADIO_WORK done 4", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    assert!(wpa.radio_work_show(&mut buf).unwrap().contains("ext:test"));
    // Answers the id, which is what gives it back
    let id = wpa
        .radio_work_add("test freq=2412 timeout=10", &mut buf)
        .unwrap()
        .to_owned();
    assert_eq!(id, "4");
    wpa.radio_work_done(&id, &mut buf).unwrap();
}

#[test]
fn the_remaining_singles_reach_the_daemon_as_written() {
    let verbs = [
        "NEIGHBOR_REP_REQUEST",
        "NEIGHBOR_REP_REQUEST ssid=\"example\" lci",
        "SETUP_LINK_RECONFIG add=1",
        "WFD_SUBELEM_SET 0 0006000000000000",
    ];
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(
            verbs
                .iter()
                .map(|v| (*v, "OK\n"))
                .chain([("WFD_SUBELEM_GET 0", "0006000000000000\n")])
                .collect(),
        ),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.neighbor_rep_request("", &mut buf).unwrap_err();
    wpa.neighbor_rep_request("ssid=\"example\" lci", &mut buf)
        .unwrap();
    wpa.setup_link_reconfig("add=1", &mut buf).unwrap();
    // Global, like the interface commands
    wpa.wfd_subelem_set("0", "0006000000000000", &mut buf)
        .unwrap();
    assert_eq!(
        wpa.wfd_subelem_get("0", &mut buf).unwrap(),
        "0006000000000000"
    );
}

#[test]
fn proximity_ranging_takes_its_parameters_as_a_string() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "PR_PASN_START addr=02:00:00:00:01:00 role=ISTA ranging_type=EDCA",
                "OK\n",
            ),
            ("PR_SET_DIK_CONTEXT self", "OK\n"),
            ("PR_CLEAR_DIK_CONTEXT", "OK\n"),
            ("PR_RANGING_ABORT", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // Twenty-nine parameters against an upstream that has not settled, so a
    // string rather than a builder frozen against it
    let params = Params::new()
        .set("addr", "02:00:00:00:01:00")
        .set("role", "ISTA")
        .set("ranging_type", "EDCA");
    wpa.pr_pasn_start(&params, &mut buf).unwrap();
    wpa.pr_set_dik_context(&Params::new().flag("self"), &mut buf)
        .unwrap();
    wpa.pr_clear_dik_context(&mut buf).unwrap();
    wpa.pr_ranging_abort(&mut buf).unwrap();
}
