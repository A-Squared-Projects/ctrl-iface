//! Wi-Fi Direct: the command text against what `ctrl_iface.doxygen`
//! documents, and the ranges it states.

mod support;

use core::num::NonZeroU16;
use ctrl_iface::p2p::{
    self, Connect, ExtListen, Find, FindType, GoIntent, GroupAdd, Invite, ListenTiming, Method,
    PinRole, Role, ServDiscReq, ServDiscResp,
};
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
fn a_go_intent_outside_the_documented_range_is_refused() {
    assert!(GoIntent::try_from(0).is_ok());
    assert!(GoIntent::try_from(15).is_ok());
    // The document says 0..15, and the daemon enforces it with a bare FAIL
    assert!(GoIntent::try_from(16).is_err());
    assert!(GoIntent::try_from(255).is_err());
}

#[test]
fn find_takes_a_duration_and_a_search_type_or_neither() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("P2P_FIND", "OK\n"),
            ("P2P_FIND 5", "OK\n"),
            ("P2P_FIND 5 type=social", "OK\n"),
            ("P2P_FIND type=progressive", "OK\n"),
            ("P2P_STOP_FIND", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.p2p_find(Find::default(), &mut buf).unwrap();
    wpa.p2p_find(
        Find {
            duration: Some(5),
            find_type: None,
        },
        &mut buf,
    )
    .unwrap();
    wpa.p2p_find(
        Find {
            duration: Some(5),
            find_type: Some(FindType::Social),
        },
        &mut buf,
    )
    .unwrap();
    wpa.p2p_find(
        Find {
            duration: None,
            find_type: Some(FindType::Progressive),
        },
        &mut buf,
    )
    .unwrap();
    wpa.p2p_stop_find(&mut buf).unwrap();

    assert_eq!(fake.received().len(), 5);
}

#[test]
fn connect_builds_the_documented_parameter_order() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            // "pin" asks the daemon to generate one, returned as the reply
            ("P2P_CONNECT 02:01:02:03:04:05 pin display", "12345670\n"),
            ("P2P_CONNECT 02:01:02:03:04:05 pbc", "OK\n"),
            (
                "P2P_CONNECT 02:01:02:03:04:05 12345670 keypad persistent join go_intent=7",
                "OK\n",
            ),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let peer = "02:01:02:03:04:05";

    let pin = wpa
        .p2p_connect(
            Connect::new(peer, Method::GeneratedPin).pin_role(PinRole::Display),
            &mut buf,
        )
        .unwrap();
    assert_eq!(pin, "12345670");

    // Push-button has no PIN to return, so the daemon just acknowledges
    let reply = wpa
        .p2p_connect(Connect::new(peer, Method::Pbc), &mut buf)
        .unwrap();
    assert_eq!(reply, "OK");

    wpa.p2p_connect(
        Connect::new(peer, Method::Pin("12345670"))
            .pin_role(PinRole::Keypad)
            .persistent()
            .role(Role::Join)
            .go_intent(GoIntent::try_from(7).unwrap()),
        &mut buf,
    )
    .unwrap();
}

#[test]
fn a_refused_connect_is_an_error_rather_than_the_text_fail() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![("P2P_CONNECT 02:01:02:03:04:05 pbc", "FAIL\n")]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let result = wpa.p2p_connect(Connect::new("02:01:02:03:04:05", Method::Pbc), &mut buf);
    assert!(result.is_err(), "FAIL must not come back as a PIN");
}

#[test]
fn extended_listen_timing_cannot_be_zero() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("P2P_EXT_LISTEN 200 2000", "OK\n"),
            // Without parameters the feature is disabled
            ("P2P_EXT_LISTEN", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let timing = ListenTiming {
        period: NonZeroU16::new(200).unwrap(),
        interval: NonZeroU16::new(2000).unwrap(),
    };
    wpa.p2p_ext_listen(Some(timing), &mut buf).unwrap();
    wpa.p2p_ext_listen(None, &mut buf).unwrap();

    // The range is 1-65535, so zero is not a shorter period but a refusal -
    // which NonZeroU16 says before anything is sent
    assert!(NonZeroU16::new(0).is_none());
    assert_eq!(ExtListen(None).0, None);
}

#[test]
fn service_discovery_round_trips_its_query_identifier() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            // The wildcard address asks every peer that supports it
            ("P2P_SERV_DISC_REQ 00:00:00:00:00:00 02000001", "1f77628\n"),
            ("P2P_SERV_DISC_CANCEL_REQ 1f77628", "OK\n"),
            (
                "P2P_SERV_DISC_RESP 2437 02:40:61:c2:f3:b7 1 0300000101",
                "OK\n",
            ),
            ("P2P_SERVICE_UPDATE", "OK\n"),
            ("P2P_SERV_DISC_EXTERNAL 1", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let query = wpa
        .p2p_serv_disc_req(
            ServDiscReq {
                destination: "00:00:00:00:00:00",
                tlvs: "02000001",
            },
            &mut buf,
        )
        .unwrap();
    // A hex string, not a number - which is why it is not an id newtype
    assert_eq!(query, "1f77628");

    let query = query.to_owned();
    wpa.p2p_serv_disc_cancel_req(&query, &mut buf).unwrap();

    wpa.p2p_serv_disc_resp(
        ServDiscResp {
            frequency: 2437,
            destination: "02:40:61:c2:f3:b7",
            dialog_token: "1",
            tlvs: "0300000101",
        },
        &mut buf,
    )
    .unwrap();
    wpa.p2p_service_update(&mut buf).unwrap();
    wpa.p2p_serv_disc_external(true, &mut buf).unwrap();
}

#[test]
fn groups_are_added_removed_and_invited_to() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("P2P_GROUP_ADD", "OK\n"),
            ("P2P_GROUP_ADD persistent=2 freq=2412", "OK\n"),
            ("P2P_GROUP_REMOVE p2p-wlan0-0", "OK\n"),
            (
                "P2P_INVITE group=p2p-wlan0-0 peer=02:01:02:03:04:05",
                "OK\n",
            ),
            ("P2P_INVITE persistent=2", "OK\n"),
            ("P2P_GET_PASSPHRASE", "secretpassphrase\n"),
            ("P2P_PROV_DISC 02:01:02:03:04:05 display", "OK\n"),
            ("P2P_REJECT 02:01:02:03:04:05", "OK\n"),
            ("P2P_LISTEN 10", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);
    let peer = "02:01:02:03:04:05";

    wpa.p2p_group_add(GroupAdd::default(), &mut buf).unwrap();
    wpa.p2p_group_add(
        GroupAdd {
            persistent: Some(NetworkId(2)),
            frequency: Some(2412),
        },
        &mut buf,
    )
    .unwrap();
    wpa.p2p_group_remove("p2p-wlan0-0", &mut buf).unwrap();

    wpa.p2p_invite(
        Invite {
            group: Some("p2p-wlan0-0"),
            peer: Some(peer),
            persistent: None,
        },
        &mut buf,
    )
    .unwrap();
    wpa.p2p_invite(
        Invite {
            group: None,
            peer: None,
            persistent: Some(NetworkId(2)),
        },
        &mut buf,
    )
    .unwrap();

    assert_eq!(
        wpa.p2p_get_passphrase(&mut buf).unwrap(),
        "secretpassphrase"
    );
    wpa.p2p_prov_disc(peer, PinRole::Display, &mut buf).unwrap();
    wpa.p2p_reject(peer, &mut buf).unwrap();
    wpa.p2p_listen(Some(10), &mut buf).unwrap();

    assert_eq!(fake.received().len(), 9);
}

#[test]
fn the_free_functions_and_the_methods_build_the_same_text() {
    use ctrl_iface::Command;

    assert_eq!(p2p::stop_find().to_command(), "P2P_STOP_FIND");
    assert_eq!(p2p::listen(None).to_command(), "P2P_LISTEN");
    assert_eq!(p2p::listen(Some(3)).to_command(), "P2P_LISTEN 3");
    assert_eq!(
        p2p::serv_disc_external(false).to_command(),
        "P2P_SERV_DISC_EXTERNAL 0"
    );
    assert_eq!(
        Connect::new("02:00:00:00:00:01", Method::Pbc).to_command(),
        "P2P_CONNECT 02:00:00:00:00:01 pbc"
    );
}
