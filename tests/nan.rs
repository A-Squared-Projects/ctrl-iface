//! NAN: the exact parameter text each command puts on the wire.
//!
//! Every NAN parser in the daemon refuses a token it does not recognise and
//! fails the whole command, so a misspelt parameter is not a setting quietly
//! dropped - it is a `FAIL` with nothing to say which of twenty parameters
//! was wrong. These assert the spellings read out of `ctrl_iface.c` and
//! `nan_supplicant.c`.

mod support;

use ctrl_iface::nan::{self, Ndp, Pair, PairingCipher, PeerInfo, Publish, Subscribe};
use ctrl_iface::{Buf, Client, NdpId, PublishId, SubscribeId};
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
fn a_publish_names_only_the_parameters_it_was_given() {
    let params = Publish::new("_printer._tcp").ttl(60).freq(2437).build();
    assert_eq!(
        params.as_str(),
        "service_name=_printer._tcp ttl=60 freq=2437"
    );
}

#[test]
fn the_whole_token_flags_are_present_or_absent_never_zero() {
    // The daemon compares these with os_strcmp against the entire token, so
    // p2p=0 is not "off" - it is an invalid parameter and fails the command
    let on = Publish::new("_x").p2p().proximity_ranging().build();
    assert_eq!(on.as_str(), "service_name=_x p2p=1 pr=1");

    // Turning a default off has its own spelling, for the same reason
    let off = Publish::new("_x").no_solicited().no_unsolicited().no_fsd();
    assert_eq!(
        off.build().as_str(),
        "service_name=_x solicited=0 unsolicited=0 fsd=0"
    );

    // These take a value the daemon reads with atoi, so both ways round work
    let valued = Publish::new("_x").dp_required(false).build();
    assert_eq!(valued.as_str(), "service_name=_x dp_required=0");
}

#[test]
fn pairing_setup_info_can_only_be_last() {
    // The daemon finds this one with os_strstr and takes everything after it
    // as the value, blanking that span before tokenising the rest - anything
    // placed after it is eaten rather than parsed
    let params = Publish::new("_x")
        .ttl(30)
        .build_with_pairing_setup_info("0011aabb");
    assert_eq!(
        params.as_str(),
        "service_name=_x ttl=30 pairing_setup_info=0011aabb"
    );
}

#[test]
fn a_frequency_list_is_comma_separated_or_the_word_all() {
    assert_eq!(
        Subscribe::new("_x")
            .freq_list(&[2437, 5180])
            .build()
            .as_str(),
        "service_name=_x freq_list=2437,5180"
    );
    assert_eq!(
        Subscribe::new("_x").all_freqs().build().as_str(),
        "service_name=_x freq_list=all"
    );
}

#[test]
fn publish_and_subscribe_answer_an_instance_id() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("NAN_PUBLISH service_name=_chat", "7\n"),
            ("NAN_SUBSCRIBE service_name=_chat active=1", "3\n"),
            ("NAN_CANCEL_PUBLISH publish_id=7", "OK\n"),
            ("NAN_CANCEL_SUBSCRIBE subscribe_id=3", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let publish = wpa
        .send(nan::publish(&Publish::new("_chat").build()), &mut buf)
        .unwrap();
    assert_eq!(publish, PublishId(7));

    let subscribe = wpa
        .send(
            nan::subscribe(&Subscribe::new("_chat").active().build()),
            &mut buf,
        )
        .unwrap();
    assert_eq!(subscribe, SubscribeId(3));

    wpa.send(nan::cancel_publish(publish), &mut buf).unwrap();
    wpa.send(nan::cancel_subscribe(subscribe), &mut buf)
        .unwrap();
}

#[test]
fn stopping_a_listen_is_spelt_id_not_publish_id() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("NAN_PUBLISH_STOP_LISTEN id=7", "OK\n"),
            ("NAN_SUBSCRIBE_STOP_LISTEN id=3", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // Alone among the instance commands: every other one reads publish_id=
    wpa.send(nan::publish_stop_listen(PublishId(7)), &mut buf)
        .unwrap();
    wpa.send(nan::subscribe_stop_listen(SubscribeId(3)), &mut buf)
        .unwrap();
    assert_eq!(
        fake.received(),
        vec![
            "NAN_PUBLISH_STOP_LISTEN id=7",
            "NAN_SUBSCRIBE_STOP_LISTEN id=3"
        ]
    );
}

#[test]
fn a_follow_up_names_both_ends_instance_ids() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![(
            "NAN_TRANSMIT handle=7 req_instance_id=12 address=02:00:00:00:01:00 ssi=deadbeef",
            "OK\n",
        )]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.send(
        nan::transmit(7, 12, "02:00:00:00:01:00", Some("deadbeef")),
        &mut buf,
    )
    .unwrap();
}

#[test]
fn the_positional_commands_put_their_first_argument_before_the_parameters() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "NAN_BOOTSTRAP 02:00:00:00:01:00 handle=7 method=16 auth",
                "OK\n",
            ),
            ("NAN_BOOTSTRAP_RESET 02:00:00:00:01:00", "OK\n"),
            (
                "NAN_PAIR 02:00:00:00:01:00 auth=1 handle=7 cipher=GCMP-256 responder",
                "OK\n",
            ),
            ("NAN_PAIR_ABORT 02:00:00:00:01:00", "OK\n"),
            (
                "NAN_NDP_RESPONSE reject peer_nmi=02:00:00:00:01:00 ndp_id=4 reason_code=1",
                "OK\n",
            ),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // auth is a bare token here; in NAN_PAIR it is auth=<method>
    wpa.send(nan::bootstrap("02:00:00:00:01:00", 7, 16, true), &mut buf)
        .unwrap();
    wpa.send(nan::bootstrap_reset("02:00:00:00:01:00"), &mut buf)
        .unwrap();

    let pair = Pair::new()
        .auth(1)
        .handle(7)
        .cipher(PairingCipher::Gcmp256)
        .responder()
        .build();
    wpa.send(nan::pair("02:00:00:00:01:00", &pair), &mut buf)
        .unwrap();
    wpa.send(nan::pair_abort("02:00:00:00:01:00"), &mut buf)
        .unwrap();

    let reject = Ndp::new()
        .peer_nmi("02:00:00:00:01:00")
        .ndp_id(NdpId(4))
        .reason_code(1)
        .build();
    wpa.send(nan::ndp_response(false, &reject), &mut buf)
        .unwrap();
}

#[test]
fn a_data_path_request_carries_both_interfaces_and_the_quality_of_service() {
    let params = Ndp::new()
        .handle(3)
        .ndi("nan0")
        .peer_nmi("02:00:00:00:01:00")
        .peer_id(12)
        .qos(4, 100)
        .csid(1)
        .build();
    assert_eq!(
        params.as_str(),
        "handle=3 ndi=nan0 peer_nmi=02:00:00:00:01:00 peer_id=12 qos=4:100 csid=1"
    );

    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "NAN_NDP_REQUEST handle=3 ndi=nan0 peer_nmi=02:00:00:00:01:00 peer_id=12 qos=4:100 csid=1",
                "OK\n",
            ),
            (
                "NAN_NDP_TERMINATE peer_nmi=02:00:00:00:01:00 init_ndi=nan0 ndp_id=4",
                "OK\n",
            ),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.send(nan::ndp_request(&params), &mut buf).unwrap();
    wpa.send(
        nan::ndp_terminate("02:00:00:00:01:00", "nan0", NdpId(4)),
        &mut buf,
    )
    .unwrap();
}

#[test]
fn the_cluster_commands_are_bare_verbs() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("NAN_START", "OK\n"),
            ("NAN_UPDATE_CONF", "OK\n"),
            ("NAN_SET self_nik 00112233445566778899aabbccddeeff", "OK\n"),
            ("NAN_SCHED_CONFIG_MAP map_id=1 2437:ffff 5180:00ff", "OK\n"),
            ("NAN_SCHED_CONFIG_MAP map_id=1", "OK\n"),
            ("NAN_FLUSH", "OK\n"),
            ("NAN_NIK_FLUSH", "OK\n"),
            ("NAN_STOP", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.send(nan::start(), &mut buf).unwrap();
    wpa.send(nan::update_conf(), &mut buf).unwrap();
    // NAN_SET splits at the first space, so the value may hold spaces itself
    wpa.send(
        nan::set("self_nik", "00112233445566778899aabbccddeeff"),
        &mut buf,
    )
    .unwrap();
    wpa.send(
        nan::sched_config_map(1, &["2437:ffff", "5180:00ff"]),
        &mut buf,
    )
    .unwrap();
    // No bitmaps clears the map
    wpa.send(nan::sched_config_map(1, &[]), &mut buf).unwrap();
    wpa.send(nan::flush(), &mut buf).unwrap();
    wpa.send(nan::nik_flush(), &mut buf).unwrap();
    wpa.send(nan::stop(), &mut buf).unwrap();
}

#[test]
fn status_reads_three_shapes_out_of_one_datagram() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![(
            "NAN_STATUS",
            "nan_started=1\n\
             nmi=02:00:00:00:00:01\n\
             cluster_id=50:6f:9a:01:02:03\n\
             peer=02:00:00:00:01:00 paired=1 ndp_count=2\n\
             peer=02:00:00:00:02:00 paired=0 ndp_count=0\n\
             num_services=2\n\
             service=1 type=publish name=_chat sync=0\n\
             service=2 type=subscribe name=_printer sync=1\n",
        )]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let status = wpa.send(nan::status(), &mut buf).unwrap();
    assert!(status.started());
    assert_eq!(status.nmi(), Some("02:00:00:00:00:01"));
    assert_eq!(status.cluster_id(), Some("50:6f:9a:01:02:03"));
    assert_eq!(status.vars().get("num_services"), Some("2"));

    // Vars would read the whole of a peer line as one field's value, since
    // it splits a line at the first = and keeps the rest
    let peers: Vec<&str> = status.peers().filter_map(|p| p.get("peer")).collect();
    assert_eq!(peers, vec!["02:00:00:00:01:00", "02:00:00:00:02:00"]);
    assert_eq!(status.peers().next().unwrap().get("ndp_count"), Some("2"));

    let names: Vec<&str> = status.services().filter_map(|s| s.get("name")).collect();
    assert_eq!(names, vec!["_chat", "_printer"]);
}

#[test]
fn a_daemon_that_has_not_started_nan_reports_it_as_stopped() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("NAN_STATUS", "FAIL\n")])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // FAIL here means NAN is not running, which is a state worth reading
    // rather than an error worth raising
    let status = wpa.send(nan::status(), &mut buf).unwrap();
    assert!(!status.started());
    assert_eq!(status.peers().count(), 0);
}

#[test]
fn peer_info_takes_both_its_arguments_positionally() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "NAN_PEER_INFO 02:00:00:00:01:00 capa",
                "op_mode=1 phy_mode=2\nsupported_bands=3\n",
            ),
            ("NAN_PEER_INFO 02:00:00:00:01:00 schedule 1", "map_id=1\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let capa = wpa
        .send(
            nan::peer_info("02:00:00:00:01:00", PeerInfo::Capabilities, None),
            &mut buf,
        )
        .unwrap();
    assert_eq!(capa.get("supported_bands"), Some("3"));

    wpa.send(
        nan::peer_info("02:00:00:00:01:00", PeerInfo::Schedule, Some(1)),
        &mut buf,
    )
    .unwrap();
    assert_eq!(
        fake.received().last().unwrap(),
        "NAN_PEER_INFO 02:00:00:00:01:00 schedule 1"
    );
}
