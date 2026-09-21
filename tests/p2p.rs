//! Wi-Fi Direct: the command text against what `ctrl_iface.doxygen`
//! documents, and the ranges it states.

mod support;

use core::num::NonZeroU16;
use ctrl_iface::p2p::{
    self, escape_service_info, Apsd, Asp, AspProvision, AutoAccept, ConcurrencyPreference, Connect,
    ConnectionCapability, ExtListen, Find, FindType, FreqRange, GoIntent, GroupAdd, Invite,
    ListenTiming, Method, PeerAddress, PinRole, Presence, PresenceRequest, Role, ServDiscReq,
    ServDiscResp, Service, ServiceKey, Setting,
};
use ctrl_iface::{Buf, Client, DeviceIdentityId, NetworkId};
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

#[test]
fn every_p2p_set_variable_spells_its_value_the_way_its_own_parser_reads_it() {
    // One command, twenty-eight parsers: the daemon splits at the first
    // space, matches the name exactly, and answers a bare FAIL both for a
    // name it does not know and for a value in the wrong shape
    let cases: Vec<(Setting<'_>, &str)> = vec![
        (Setting::Discoverability(true), "discoverability 1"),
        (Setting::Managed(false), "managed 0"),
        (
            Setting::ListenChannel {
                channel: 6,
                op_class: None,
            },
            "listen_channel 6",
        ),
        (
            Setting::ListenChannel {
                channel: 44,
                op_class: Some(115),
            },
            "listen_channel 44 115",
        ),
        (Setting::SsidPostfix("-kitchen"), "ssid_postfix -kitchen"),
        (
            Setting::Noa {
                count: 3,
                start_ms: 50,
                duration_ms: 20,
            },
            "noa 3,50,20",
        ),
        (Setting::Powersave(2), "ps 2"),
        (Setting::OpportunisticPowersave(true), "oppps 1"),
        (Setting::CtWindow(10), "ctwindow 10"),
        (Setting::Disabled(true), "disabled 1"),
        (
            Setting::ConcurrencyPreference(ConcurrencyPreference::Station),
            "conc_pref sta",
        ),
        (Setting::ForceLongServiceDiscovery(true), "force_long_sd 1"),
        (
            Setting::PeerFilter("02:00:00:00:01:00"),
            "peer_filter 02:00:00:00:01:00",
        ),
        (Setting::CrossConnect(true), "cross_connect 1"),
        (Setting::GoApsd(Some(15)), "go_apsd 15"),
        (Setting::GoApsd(None), "go_apsd disable"),
        (Setting::ClientApsd(None), "client_apsd disable"),
        (
            Setting::DiscoveryInterval {
                min: 1,
                max: 3,
                max_tu: 500,
            },
            "disc_int 1 3 500",
        ),
        (Setting::PerStaPsk(true), "per_sta_psk 1"),
        (Setting::NfcTag(false), "nfc_tag 0"),
        (Setting::DisableIpAddrReq(true), "disable_ip_addr_req 1"),
        (
            Setting::OverridePreferredOperatingChannel {
                op_class: 115,
                channel: 44,
            },
            "override_pref_op_chan 115:44",
        ),
        (
            Setting::SupportedBootstrapMethods(0x0010),
            "supported_bootstrapmethods 16",
        ),
        (Setting::PasnType(3), "pasn_type 3"),
        (Setting::ComebackAfter(100), "comeback_after 100"),
        (Setting::RegInfo(1), "reginfo 1"),
        (Setting::TwtPowerManagement(true), "twt_power_mgmt 1"),
        (
            Setting::ChannelSwitchRequestEnable(false),
            "chan_switch_req_enable 0",
        ),
        (
            Setting::InvitationOperatingFrequency(5180),
            "inv_oper_freq 5180",
        ),
    ];

    for (setting, expected) in cases {
        assert_eq!(setting.to_string(), expected);
    }
}

#[test]
fn a_client_apsd_setting_carries_a_max_service_period_the_daemon_ignores() {
    // The daemon reads four comma-separated values and then stops, but each
    // is found by walking commas from the one before - so the field after
    // them still has to be there for the fourth to end
    let apsd = Apsd {
        best_effort: true,
        background: false,
        video: true,
        voice: true,
        max_sp: 0,
    };
    assert_eq!(
        Setting::ClientApsd(Some(apsd)).to_string(),
        "client_apsd 1,0,1,1;0"
    );
}

#[test]
fn disallowed_frequencies_are_a_comma_separated_list_and_empty_clears_them() {
    let ranges = [
        FreqRange::between(2412, 2432),
        FreqRange::at(2462),
        FreqRange::between(5000, 6000),
    ];
    assert_eq!(
        Setting::DisallowFreq(&ranges).to_string(),
        "disallow_freq 2412-2432,2462,5000-6000"
    );
    // freq_range_list_parse over an empty value keeps no ranges at all
    assert_eq!(Setting::DisallowFreq(&[]).to_string(), "disallow_freq ");
}

#[test]
fn an_asp_service_is_one_decimal_field_and_three_hexadecimal_ones() {
    let asp = Asp {
        auto_accept: AutoAccept::GroupOwner,
        advertisement_id: 0x4de2_b6f1,
        service_state: 0x01,
        config_methods: 0x1008,
        advertisement: "org.wi-fi.wfds.print.tx",
        cpt: None,
        service_info: None,
    };
    // auto_accept is read with atoi and the three after it with %x; 4 is the
    // GroupOwner value and not a count of anything
    assert_eq!(
        Service::Asp(asp).to_string(),
        "asp 4 4de2b6f1 1 1008 org.wi-fi.wfds.print.tx"
    );

    let full = Asp {
        cpt: Some("UDP:MAC"),
        service_info: Some("tray=1"),
        ..asp
    };
    assert_eq!(
        Service::Asp(full).to_string(),
        "asp 4 4de2b6f1 1 1008 org.wi-fi.wfds.print.tx cpt=UDP:MAC svc_info='tray=1'"
    );
}

#[test]
fn service_info_escapes_the_quote_that_would_end_it_early() {
    // utf8_unescape reads to the first bare ', so an unescaped apostrophe
    // truncates the description rather than failing the command
    assert_eq!(escape_service_info("Alex's printer"), "Alex\\'s printer");
    assert_eq!(escape_service_info(r"back\slash"), r"back\\slash");
    assert_eq!(escape_service_info("plain"), "plain");
}

#[test]
fn a_upnp_version_is_written_as_hex_not_as_a_decimal() {
    // hexstr2bin over the field, so version 1.0 is 10 and version 16 would
    // be a different service entirely
    let service = Service::Upnp {
        version: 0x10,
        service: "uuid:6859dede-8574-59ab-9332-123456789012::upnp:rootdevice",
    };
    assert_eq!(
        service.to_string(),
        "upnp 10 uuid:6859dede-8574-59ab-9332-123456789012::upnp:rootdevice"
    );
}

#[test]
fn a_service_is_withdrawn_by_fewer_fields_than_it_was_added_with() {
    // Bonjour goes in with a query and a response and comes out by query
    assert_eq!(
        ServiceKey::Bonjour { query: "0b5f" }.to_string(),
        "bonjour 0b5f"
    );
    assert_eq!(
        ServiceKey::Asp {
            advertisement_id: 0x4de2_b6f1
        }
        .to_string(),
        "asp 4de2b6f1"
    );
    assert_eq!(ServiceKey::AllAsp.to_string(), "asp all");
}

#[test]
fn the_service_and_set_commands_reach_the_daemon_as_written() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("P2P_SET listen_channel 6", "OK\n"),
            (
                "P2P_SERVICE_ADD bonjour 0b5f6166706f766572746370c00c000c01 00",
                "OK\n",
            ),
            (
                "P2P_SERVICE_REP asp 1 4de2b6f1 1 1008 org.wi-fi.wfds.send.rx",
                "OK\n",
            ),
            (
                "P2P_SERVICE_DEL bonjour 0b5f6166706f766572746370c00c000c01",
                "OK\n",
            ),
            ("P2P_SERVICE_FLUSH", "OK\n"),
            ("P2P_GROUP_MEMBER 02:00:00:00:01:00", "02:00:00:00:01:01\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.p2p_set(
        Setting::ListenChannel {
            channel: 6,
            op_class: None,
        },
        &mut buf,
    )
    .unwrap();

    let query = "0b5f6166706f766572746370c00c000c01";
    wpa.p2p_service_add(
        Service::Bonjour {
            query,
            response: "00",
        },
        &mut buf,
    )
    .unwrap();

    wpa.p2p_service_replace(
        Asp {
            auto_accept: AutoAccept::New,
            advertisement_id: 0x4de2_b6f1,
            service_state: 1,
            config_methods: 0x1008,
            advertisement: "org.wi-fi.wfds.send.rx",
            cpt: None,
            service_info: None,
        },
        &mut buf,
    )
    .unwrap();

    wpa.p2p_service_del(ServiceKey::Bonjour { query }, &mut buf)
        .unwrap();
    wpa.p2p_service_flush(&mut buf).unwrap();

    // A device address in, an interface address out - the only command that
    // crosses between the two
    let interface = wpa.p2p_group_member("02:00:00:00:01:00", &mut buf).unwrap();
    assert_eq!(interface, "02:00:00:00:01:01");
}

#[test]
fn a_presence_request_is_two_values_or_four_never_one_or_three() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("P2P_PRESENCE_REQ", "OK\n"),
            ("P2P_PRESENCE_REQ 30000 102400", "OK\n"),
            ("P2P_PRESENCE_REQ 30000 102400 20000 102400", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // The daemon reads the pairs by walking spaces; an odd count runs off
    // the end and is refused, which is why the second pair is a pair
    wpa.p2p_presence_req(None, &mut buf).unwrap();
    wpa.p2p_presence_req(
        Some(PresenceRequest {
            preferred: Presence {
                duration: 30000,
                interval: 102400,
            },
            acceptable: None,
        }),
        &mut buf,
    )
    .unwrap();
    wpa.p2p_presence_req(
        Some(PresenceRequest {
            preferred: Presence {
                duration: 30000,
                interval: 102400,
            },
            acceptable: Some(Presence {
                duration: 20000,
                interval: 102400,
            }),
        }),
        &mut buf,
    )
    .unwrap();
}

#[test]
fn removing_a_client_says_which_of_its_two_addresses_it_was_given() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("P2P_REMOVE_CLIENT 02:00:00:00:01:00", "OK\n"),
            ("P2P_REMOVE_CLIENT iface=02:00:00:00:01:01", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.p2p_remove_client(PeerAddress::Device("02:00:00:00:01:00"), &mut buf)
        .unwrap();
    // Without iface= the daemon reads the value as a device address and
    // finds no such peer, rather than reporting the mix-up
    wpa.p2p_remove_client(PeerAddress::Interface("02:00:00:00:01:01"), &mut buf)
        .unwrap();
}

#[test]
fn the_bare_p2p_verbs_reach_the_daemon_as_written() {
    let verbs = [
        "P2P_CANCEL",
        "P2P_FLUSH",
        "P2P_UNAUTHORIZE 02:00:00:00:01:00",
        "P2P_REMOVE_IDENTITY",
        "P2P_LO_START 2437 500 1000 10",
        "P2P_LO_STOP",
    ];
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(verbs.iter().map(|verb| (*verb, "OK\n")).collect()),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.p2p_cancel(&mut buf).unwrap();
    wpa.p2p_flush(&mut buf).unwrap();
    wpa.p2p_unauthorize("02:00:00:00:01:00", &mut buf).unwrap();
    wpa.p2p_remove_identity(&mut buf).unwrap();
    // Four positional integers read with one sscanf: no names, only order
    wpa.p2p_lo_start(2437, 500, 1000, 10, &mut buf).unwrap();
    wpa.p2p_lo_stop(&mut buf).unwrap();

    assert_eq!(fake.received(), verbs);
}

#[test]
fn a_device_identity_attribute_is_read_out_and_checked_back_in() {
    let nonce = "0011223344556677";
    let tag = "8899aabbccddeeff";
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "P2P_GET_DIRA",
                "02:00:00:00:00:01 0011223344556677 8899aabbccddeeff\n",
            ),
            (
                "P2P_VALIDATE_DIRA 02:00:00:00:01:00 nonce=0011223344556677 tag=8899aabbccddeeff",
                "3\n",
            ),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let dira = wpa.p2p_get_dira(&mut buf).unwrap();
    assert_eq!(dira.address(), Some("02:00:00:00:00:01"));
    assert_eq!(dira.nonce(), Some(nonce));
    assert_eq!(dira.tag(), Some(tag));
    assert!(!dira.is_empty());

    let matched = wpa
        .p2p_validate_dira("02:00:00:00:01:00", nonce, tag, &mut buf)
        .unwrap();
    assert_eq!(matched, DeviceIdentityId(3));
}

#[test]
fn a_device_not_configured_for_pairing_reports_no_attribute() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("P2P_GET_DIRA", "\n")])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // The daemon writes nothing rather than refusing, so an empty reply is
    // "not configured for pairing" and not a failure
    let dira = wpa.p2p_get_dira(&mut buf).unwrap();
    assert!(dira.is_empty());
    assert_eq!(dira.address(), None);
}

#[test]
fn asp_provisioning_puts_info_last_and_status_before_it() {
    let provision = AspProvision {
        advertisement_id: 0x4de2_b6f1,
        session_id: 0x0a1b_2c3d,
        advertisement_mac: "02:00:00:00:01:00",
        session_mac: "02:00:00:00:02:00",
        method: Some(0x1000),
        cpt: Some("UDP"),
        role: Some(ConnectionCapability::GroupOwner),
        info: Some("page 3"),
    };

    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "P2P_ASP_PROVISION 02:00:00:00:01:00 adv_id=4de2b6f1 session=a1b2c3d \
                 adv_mac=02:00:00:00:01:00 session_mac=02:00:00:00:02:00 method=1000 \
                 cpt=UDP role=4 info=page 3",
                "OK\n",
            ),
            (
                "P2P_ASP_PROVISION_RESP 02:00:00:00:01:00 adv_id=4de2b6f1 session=a1b2c3d \
                 adv_mac=02:00:00:00:01:00 session_mac=02:00:00:00:02:00 method=1000 \
                 cpt=UDP role=4 status=0 info=page 3",
                "OK\n",
            ),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.p2p_asp_provision("02:00:00:00:01:00", provision, &mut buf)
        .unwrap();
    // Every field is found with os_strstr over the whole command, so a
    // status appended after info= would be read as part of its text
    wpa.p2p_asp_provision_resp("02:00:00:00:01:00", provision, 0, &mut buf)
        .unwrap();
}

#[test]
fn a_provisioning_role_carries_only_the_two_values_the_daemon_honours() {
    // role= is read with strtol and anything but client or group owner is
    // silently turned into "no role", so the other AutoAccept values have
    // no business here
    assert_eq!(ConnectionCapability::Client.as_u8(), 2);
    assert_eq!(ConnectionCapability::GroupOwner.as_u8(), 4);

    let minimal = AspProvision {
        advertisement_id: 1,
        session_id: 2,
        advertisement_mac: "02:00:00:00:01:00",
        session_mac: "02:00:00:00:02:00",
        method: None,
        cpt: None,
        role: None,
        info: None,
    };
    assert_eq!(
        minimal.to_string(),
        "adv_id=1 session=2 adv_mac=02:00:00:00:01:00 session_mac=02:00:00:00:02:00"
    );
}
