//! Quality of service: admission control, MSCS and DSCP policy.
//!
//! Both halves are present in a stock daemon - their guards are `#ifndef
//! CONFIG_NO_WMM_AC` and `#ifndef CONFIG_NO_ROBUST_AV`, so they are compiled
//! out rather than in. What is asserted here is the text, since each of
//! these parsers has a rule that turns a plausible-looking command into a
//! bare FAIL or, worse, into a different request.

mod support;

use ctrl_iface::qos::{
    self, Direction, DscpResponse, Mscs, MscsRequest, PolicyStatus, Traffic, Tsid, UserPriority,
    MAX_NOMINAL_MSDU, SBA_UNITY,
};
use ctrl_iface::{Buf, Client};
use std::time::Duration;
use support::{replies, FakeSupplicant};

fn connect(fake: &FakeSupplicant) -> (Client, Buf) {
    let client = Client::builder()
        .timeout(Duration::from_millis(500))
        .open_path(fake.path())
        .expect("connect to the fake");
    (client, Buf::new())
}

fn tsid(value: u8) -> Tsid {
    Tsid::try_from(value).unwrap()
}

fn up(value: u8) -> UserPriority {
    UserPriority::try_from(value).unwrap()
}

#[test]
fn a_tsid_and_a_user_priority_are_both_three_bits() {
    assert_eq!(tsid(7).to_string(), "7");
    assert!(Tsid::try_from(8).is_err());
    assert_eq!(up(7).to_string(), "7");
    assert!(UserPriority::try_from(8).is_err());
}

#[test]
fn a_traffic_stream_names_its_direction_as_a_bare_word() {
    // tsid and up are key=value; the direction is a bare token the daemon
    // compares case-insensitively, and anything else fails the command
    let traffic = Traffic::new(tsid(5), up(6), Direction::Uplink);
    assert_eq!(traffic.to_string(), "tsid=5 up=6 uplink");

    assert_eq!(
        Traffic::new(tsid(0), up(0), Direction::Bidirectional).to_string(),
        "tsid=0 up=0 bidi"
    );
    assert_eq!(
        Traffic::new(tsid(1), up(2), Direction::Downlink).to_string(),
        "tsid=1 up=2 downlink"
    );
}

#[test]
fn a_fixed_nominal_msdu_is_present_or_absent_with_nothing_to_set_it_to() {
    let sized = Traffic::new(tsid(5), up(6), Direction::Uplink).nominal_msdu_size(1500, false);
    assert_eq!(
        sized.to_string(),
        "tsid=5 up=6 uplink nominal_msdu_size=1500"
    );

    // The daemon matches the whole token and has no spelling for "not
    // fixed", so the flag is emitted only when it is set
    let fixed = Traffic::new(tsid(5), up(6), Direction::Uplink).nominal_msdu_size(1500, true);
    assert_eq!(
        fixed.to_string(),
        "tsid=5 up=6 uplink nominal_msdu_size=1500 fixed_nominal_msdu"
    );
}

#[test]
fn the_rates_and_the_allowance_are_written_plainly() {
    let traffic = Traffic::new(tsid(5), up(6), Direction::Uplink)
        .nominal_msdu_size(MAX_NOMINAL_MSDU, false)
        .mean_data_rate(1_000_000)
        .minimum_phy_rate(6_000_000)
        // 1.3 in the 13.3 fixed-point encoding the daemon reads
        .surplus_bandwidth_allowance(SBA_UNITY * 13 / 10);
    assert_eq!(
        traffic.to_string(),
        "tsid=5 up=6 uplink nominal_msdu_size=32767 mean_data_rate=1000000 \
         min_phy_rate=6000000 sba=10649"
    );
    // The fields go through sscanf %i, so a zero-padded value would be read
    // as octal - nothing here pads
    assert!(!traffic.to_string().contains("=0"));
}

#[test]
fn admission_control_adds_reads_and_deletes() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "WMM_AC_ADDTS tsid=5 up=6 uplink nominal_msdu_size=1500 mean_data_rate=1000000",
                "OK\n",
            ),
            (
                "WMM_AC_STATUS",
                "WMM AC is Enabled\nBE: acm=0 uapsd=1\nVO: acm=1 uapsd=0\n\
                 \tTSID=5 UP=6\n\tAddress = 02:00:00:00:01:00\n\tWMM AC dir = uplink\n\
                 \tTotal admitted time = 1024\n\n",
            ),
            ("WMM_AC_DELTS 5", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.wmm_ac_addts(
        Traffic::new(tsid(5), up(6), Direction::Uplink)
            .nominal_msdu_size(1500, false)
            .mean_data_rate(1_000_000),
        &mut buf,
    )
    .unwrap();

    let status = wpa.wmm_ac_status(&mut buf).unwrap();
    assert!(status.enabled());
    // Prose, not key=value: kept as text rather than parsed into fields the
    // next release would reword
    assert!(status.as_str().contains("TSID=5 UP=6"));

    wpa.wmm_ac_delts(tsid(5), &mut buf).unwrap();
}

#[test]
fn an_unassociated_device_says_so_in_a_sentence() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![(
            "WMM_AC_STATUS",
            "Not associated to a WMM AP, WMM AC is Disabled\n",
        )]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    assert!(!wpa.wmm_ac_status(&mut buf).unwrap().enabled());
}

#[test]
fn an_mscs_bitmap_is_exactly_two_hex_digits() {
    // hex2byte reads two digits and refuses one, so a bitmap under 0x10 has
    // to carry its leading zero
    let mscs = Mscs {
        up_bitmap: 0x0c,
        up_limit: 5,
        stream_timeout: 3000,
        frame_classifier: "045f",
    };
    assert_eq!(
        MscsRequest::Add(mscs).to_string(),
        "add up_bitmap=0c up_limit=5 stream_timeout=3000 frame_classifier=045f"
    );
    assert_eq!(
        MscsRequest::Change(mscs).to_string(),
        "change up_bitmap=0c up_limit=5 stream_timeout=3000 frame_classifier=045f"
    );
}

#[test]
fn removing_an_mscs_configuration_carries_no_parameters() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "MSCS add up_bitmap=f0 up_limit=7 stream_timeout=60000 frame_classifier=045f00",
                "OK\n",
            ),
            ("MSCS remove", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.mscs(
        MscsRequest::Add(Mscs {
            up_bitmap: 0xf0,
            up_limit: 7,
            stream_timeout: 60000,
            frame_classifier: "045f00",
        }),
        &mut buf,
    )
    .unwrap();

    // The daemon matches "remove" exactly, where add and change want a
    // trailing space - a remove with parameters is not this command
    wpa.mscs(MscsRequest::Remove, &mut buf).unwrap();
    assert_eq!(fake.received().last().unwrap(), "MSCS remove");
}

#[test]
fn a_wildcard_dscp_query_is_a_different_word_not_an_empty_name() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("DSCP_QUERY wildcard", "OK\n"),
            ("DSCP_QUERY domain_name=example.com", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.dscp_query(None, &mut buf).unwrap();
    // An empty domain_name is refused, so it is not a way to ask for all of
    // them
    wpa.dscp_query(Some("example.com"), &mut buf).unwrap();
}

#[test]
fn a_dscp_response_pairs_each_policy_with_a_status_in_order() {
    let policies = [
        PolicyStatus { id: 1, status: 0 },
        PolicyStatus { id: 2, status: 1 },
    ];
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "DSCP_RESP solicited policy_id=1 status=0 policy_id=2 status=1",
                "OK\n",
            ),
            (
                "DSCP_RESP policy_id=1 status=0 policy_id=2 status=1 more",
                "OK\n",
            ),
            ("DSCP_RESP reset", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // Each status= is searched for after its own policy_id=, so the pairs
    // have to be written in that order and in step
    wpa.dscp_resp(DscpResponse::Solicited(&policies), false, &mut buf)
        .unwrap();
    wpa.dscp_resp(DscpResponse::Unsolicited(&policies), true, &mut buf)
        .unwrap();
    // reset is acted on where it is found and the policies after it are
    // never read, so none are written
    wpa.dscp_resp(DscpResponse::Reset, false, &mut buf).unwrap();
}

#[test]
fn a_reset_response_can_still_say_more_follows() {
    let fake =
        FakeSupplicant::new("wlan0", replies(vec![("DSCP_RESP reset more", "OK\n")])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.dscp_resp(DscpResponse::Reset, true, &mut buf).unwrap();
}

#[test]
fn the_free_functions_and_the_methods_build_the_same_text() {
    use ctrl_iface::Command;

    assert_eq!(qos::delts(tsid(3)).to_command(), "WMM_AC_DELTS 3");
    assert_eq!(qos::status().to_command(), "WMM_AC_STATUS");
    assert_eq!(qos::mscs(MscsRequest::Remove).to_command(), "MSCS remove");
    assert_eq!(qos::dscp_query(None).to_command(), "DSCP_QUERY wildcard");
}
