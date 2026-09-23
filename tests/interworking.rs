//! Interworking and Hotspot 2.0: picking a network by what it offers.

mod support;

use ctrl_iface::interworking::{self as iw, Element, HomeRealm, Range};
use ctrl_iface::{Buf, Client, Error, FreqRange, NetworkId};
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
fn a_select_names_auto_first_and_its_frequencies_after() {
    // The daemon finds "auto" by searching the whole command, so its
    // position does not matter to the daemon - only to a reader
    assert_eq!(iw::select(false, &[]).0, "INTERWORKING_SELECT");
    assert_eq!(iw::select(true, &[]).0, "INTERWORKING_SELECT auto");
    assert_eq!(
        iw::select(true, &[FreqRange::between(2412, 2462), FreqRange::at(5180)]).0,
        "INTERWORKING_SELECT auto freq=2412-2462,5180"
    );
}

#[test]
fn connecting_and_adding_are_the_same_work_one_step_apart() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("INTERWORKING_CONNECT 02:00:00:00:01:00", "OK\n"),
            ("INTERWORKING_ADD_NETWORK 02:00:00:00:01:00", "4\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.interworking_connect("02:00:00:00:01:00", &mut buf)
        .unwrap();
    // Stopping short of associating is how a caller inspects what
    // Interworking would have joined
    assert_eq!(
        wpa.interworking_add_network("02:00:00:00:01:00", &mut buf)
            .unwrap(),
        NetworkId(4)
    );
}

#[test]
fn an_anqp_query_mixes_three_vocabularies_in_one_comma_separated_list() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("ANQP_GET 02:00:00:00:01:00 257,263,268", "OK\n"),
            (
                "ANQP_GET 02:00:00:00:01:00 freq=2412 263,hs20:3,mbo:2",
                "OK\n",
            ),
            ("HS20_ANQP_GET 02:00:00:00:01:00 3,4", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // Comma-separated with no spaces: a space ends the list and what
    // follows is not read
    wpa.anqp_get(
        "02:00:00:00:01:00",
        None,
        &[Element::Id(257), Element::Id(263), Element::Id(268)],
        &mut buf,
    )
    .unwrap();
    wpa.anqp_get(
        "02:00:00:00:01:00",
        Some(2412),
        &[Element::Id(263), Element::Hs20(3), Element::Mbo(2)],
        &mut buf,
    )
    .unwrap();
    // The older spelling, from before ANQP_GET grew the hs20: prefix
    wpa.hs20_anqp_get("02:00:00:00:01:00", &[3, 4], &mut buf)
        .unwrap();
}

#[test]
fn a_gas_response_is_read_whole_or_in_a_range() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("GAS_RESPONSE_GET 02:00:00:00:01:00 7", "0011223344\n"),
            ("GAS_RESPONSE_GET 02:00:00:00:01:00 7 0,2", "0011\n"),
            (
                "GAS_RESPONSE_GET 02:00:00:00:01:00 7 99,2",
                "FAIL-Invalid range\n",
            ),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    assert_eq!(
        wpa.gas_response_get("02:00:00:00:01:00", 7, None, &mut buf)
            .unwrap(),
        "0011223344"
    );
    assert_eq!(
        wpa.gas_response_get(
            "02:00:00:00:01:00",
            7,
            Some(Range {
                start: 0,
                length: 2
            }),
            &mut buf
        )
        .unwrap(),
        "0011"
    );

    // A named refusal, written as a successful reply - the reply text is
    // what tells it from FAIL-Too long response
    let error = wpa
        .gas_response_get(
            "02:00:00:00:01:00",
            7,
            Some(Range {
                start: 99,
                length: 2,
            }),
            &mut buf,
        )
        .unwrap_err();
    match error {
        Error::Refused { reply, .. } => assert_eq!(reply, "FAIL-Invalid range"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_home_realm_query_has_three_forms_and_the_empty_one_is_a_shorthand() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("HS20_GET_NAI_HOME_REALM_LIST 02:00:00:00:01:00", "OK\n"),
            (
                "HS20_GET_NAI_HOME_REALM_LIST 02:00:00:00:01:00 realm=example.com",
                "OK\n",
            ),
            (
                "HS20_GET_NAI_HOME_REALM_LIST 02:00:00:00:01:00 00010b6578616d706c652e636f6d",
                "OK\n",
            ),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // Empty uses the first configured credential's realm, and is refused
    // where there is none - a shorthand, not a wildcard
    wpa.hs20_get_nai_home_realm_list("02:00:00:00:01:00", None, &mut buf)
        .unwrap();
    wpa.hs20_get_nai_home_realm_list(
        "02:00:00:00:01:00",
        Some(HomeRealm::Name("example.com")),
        &mut buf,
    )
    .unwrap();
    wpa.hs20_get_nai_home_realm_list(
        "02:00:00:00:01:00",
        Some(HomeRealm::Encoded("00010b6578616d706c652e636f6d")),
        &mut buf,
    )
    .unwrap();
}

#[test]
fn the_fetch_and_gas_commands_reach_the_daemon_as_written() {
    let verbs = [
        "FETCH_ANQP",
        "GAS_REQUEST 02:00:00:00:01:00 00 000102",
        "GAS_REQUEST 02:00:00:00:01:00 00",
        "STOP_FETCH_ANQP",
    ];
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(verbs.iter().map(|verb| (*verb, "OK\n")).collect()),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.fetch_anqp(&mut buf).unwrap();
    // The escape hatch under ANQP_GET: both hexdumps go out as they are
    wpa.gas_request("02:00:00:00:01:00", "00", Some("000102"), &mut buf)
        .unwrap();
    wpa.gas_request("02:00:00:00:01:00", "00", None, &mut buf)
        .unwrap();
    wpa.stop_fetch_anqp(&mut buf).unwrap();

    assert_eq!(fake.received(), verbs);
}

#[test]
fn a_daemon_without_hotspot_2_0_still_has_the_rest() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("FETCH_ANQP", "OK\n"),
            ("HS20_ANQP_GET 02:00:00:00:01:00 3", "UNKNOWN COMMAND\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // CONFIG_INTERWORKING and CONFIG_HS20 are separate, so this pair is the
    // one a daemon can answer half of
    wpa.fetch_anqp(&mut buf).unwrap();
    assert!(matches!(
        wpa.hs20_anqp_get("02:00:00:00:01:00", &[3], &mut buf),
        Err(Error::UnknownCommand { .. })
    ));
}
