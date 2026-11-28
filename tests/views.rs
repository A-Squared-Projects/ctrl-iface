//! Typed views over the events that carry `key=value` payloads.

use ctrl_iface::event::views::*;
use ctrl_iface::event::{Event, EventKind, View};

#[test]
fn a_view_reads_the_fields_its_daemon_wrote() {
    let event =
        Event::parse("<3>CTRL-EVENT-SIGNAL-CHANGE above=1 signal=-45 noise=-92 txrate=65000\n");
    let view = SignalChange::from_event(&event).unwrap();
    assert!(view.above());
    assert_eq!(view.signal(), Some(-45));
    assert_eq!(view.noise(), Some(-92));
    assert_eq!(view.txrate(), Some(65000));
}

#[test]
fn a_view_refuses_an_event_of_another_name() {
    let event = Event::parse("<3>CTRL-EVENT-SCAN-FAILED ret=-22\n");
    assert!(SignalChange::from_event(&event).is_err());
    assert_eq!(ScanFailed::from_event(&event).unwrap().ret(), Some(-22));
}

#[test]
fn a_field_the_daemon_left_out_is_none_rather_than_an_error() {
    // CTRL-EVENT-EAP-PEER-CERT is written in three forms; the view carries
    // the union and answers None for what this one omits
    let event = Event::parse("<3>CTRL-EVENT-EAP-PEER-CERT depth=1 subject='/CN=Root CA'\n");
    let view = EapPeerCert::from_event(&event).unwrap();
    assert_eq!(view.depth(), Some(1));
    assert_eq!(view.subject(), Some("/CN=Root CA"));
    assert_eq!(view.cert(), None);
    assert_eq!(view.tod(), None);
}

#[test]
fn a_bare_word_is_a_field_too() {
    // `timeout` has no `=`, so iterating the pairs cannot see it, and
    // status_code=0 alone does not say the association went unanswered
    let event = Event::parse("<3>CTRL-EVENT-ASSOC-REJECT status_code=0 timeout\n");
    let view = AssocReject::from_event(&event).unwrap();
    assert_eq!(view.status_code(), Some(0));
    assert!(view.timed_out());

    let refused =
        Event::parse("<3>CTRL-EVENT-ASSOC-REJECT bssid=02:00:00:00:01:00 status_code=17\n");
    let view = AssocReject::from_event(&refused).unwrap();
    assert_eq!(view.status_code(), Some(17));
    assert!(!view.timed_out());
}

#[test]
fn a_hex_field_is_read_as_hex() {
    let event = Event::parse("<3>CTRL-EVENT-LINK-RECONFIG valid_links=0x5\n");
    assert_eq!(
        LinkReconfig::from_event(&event).unwrap().valid_links(),
        Some(5)
    );
}

#[test]
fn a_numeric_field_written_as_a_word_is_none_and_still_readable() {
    // The AP that never answered leaves `status_code=timedout` where a
    // number belongs. The typed accessor cannot answer, and the raw
    // payload still can
    let event = Event::parse(
        "<3>CTRL-EVENT-SCS-RESULT bssid=02:00:00:00:01:00 SCSID=7 status_code=timedout\n",
    );
    let view = ScsResult::from_event(&event).unwrap();
    assert_eq!(view.scsid(), Some(7));
    assert_eq!(view.status_code(), None);
    assert_eq!(view.variables().get("status_code"), Some("timedout"));
}

#[test]
fn a_dfs_event_about_another_interfaces_channel_is_its_own_shape() {
    // src/ap/dfs.c writes the same event name with prose in place of the
    // payload when the channel is not one this interface has - and that
    // prose carries a freq= of its own. Read as variables it would say a
    // radar was detected at 5260, on a channel this interface is not on
    let ignored =
        Event::parse("<3>DFS-RADAR-DETECTED Ignoring since freq=5260 info is out of own range\n");
    assert_eq!(ignored.variables().get("freq"), Some("5260"));
    assert_eq!(
        Dfs::<RadarDetected>::from_event(&ignored).unwrap(),
        Dfs::OutOfRange { freq: Some(5260) }
    );

    let ours = Event::parse(
        "<3>DFS-RADAR-DETECTED freq=5260 ht_enabled=1 chan_offset=0 chan_width=1 cf1=5270 cf2=0\n",
    );
    match Dfs::<RadarDetected>::from_event(&ours).unwrap() {
        Dfs::Own(channel) => {
            assert_eq!(channel.freq(), Some(5260));
            assert_eq!(channel.cf1(), Some(5270));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_dfs_markers_each_answer_for_their_own_name() {
    let event = Event::parse("<3>DFS-NOP-FINISHED freq=5500 ht_enabled=1\n");
    assert!(Dfs::<NopFinished>::from_event(&event).is_ok());
    // three events share a payload; the name still has to match
    assert!(Dfs::<RadarDetected>::from_event(&event).is_err());
}

#[test]
fn a_dscp_policy_means_nothing_until_its_keyword_is_read() {
    // `policy_id=3` is "install this" or "forget that" depending on a word
    // that is not a field
    let add = Event::parse(
        "<3>CTRL-EVENT-DSCP-POLICY add policy_id=3 dscp=46 ip_version=4 dst_port=5060\n",
    );
    match DscpPolicy::from_event(&add).unwrap() {
        DscpPolicy::Add(policy) => {
            assert_eq!(policy.policy_id(), Some(3));
            assert_eq!(policy.dscp(), Some(46));
            assert_eq!(policy.dst_port(), Some(5060));
            assert_eq!(policy.domain_name(), None);
        }
        other => panic!("{other:?}"),
    }

    let remove = Event::parse("<3>CTRL-EVENT-DSCP-POLICY remove policy_id=3\n");
    assert_eq!(
        DscpPolicy::from_event(&remove).unwrap(),
        DscpPolicy::Remove { policy_id: Some(3) }
    );
}

#[test]
fn the_dscp_keywords_that_carry_no_pairs_still_parse() {
    for (payload, want) in [
        ("clear_all", DscpPolicy::ClearAll),
        ("request_end", DscpPolicy::RequestEnd),
        ("request_wait start", DscpPolicy::RequestWait(Wait::Start)),
        ("request_wait end", DscpPolicy::RequestWait(Wait::End)),
        (
            "request_start clear_all more",
            DscpPolicy::RequestStart {
                clear_all: true,
                more: true,
            },
        ),
        (
            "request_start",
            DscpPolicy::RequestStart {
                clear_all: false,
                more: false,
            },
        ),
    ] {
        let text = format!("<3>CTRL-EVENT-DSCP-POLICY {payload}\n");
        let event = Event::parse(&text);
        assert_eq!(DscpPolicy::from_event(&event).unwrap(), want, "{payload}");
    }
}

#[test]
fn a_keyword_this_crate_has_not_heard_of_keeps_the_payload() {
    let event = Event::parse("<3>CTRL-EVENT-DSCP-POLICY rearrange policy_id=9\n");
    assert_eq!(
        DscpPolicy::from_event(&event).unwrap(),
        DscpPolicy::Other("rearrange policy_id=9")
    );
}

#[test]
fn a_report_that_never_came_is_not_a_report_of_success() {
    // result=0 is "it connected"; the timeout form has no result at all,
    // and reading it as an absent field would lose that distinction
    let timeout = Event::parse("<3>DPP-CONN-STATUS-RESULT timeout\n");
    assert_eq!(
        DppConnStatusResult::from_event(&timeout).unwrap(),
        DppConnStatusResult::Timeout
    );

    let reported = Event::parse("<3>DPP-CONN-STATUS-RESULT result=0 ssid=6578 channel_list=81/1\n");
    assert_eq!(
        DppConnStatusResult::from_event(&reported).unwrap(),
        DppConnStatusResult::Reported {
            result: Some(0),
            ssid: Some("6578"),
            channel_list: Some("81/1"),
        }
    );
}

#[test]
fn a_bare_word_after_the_pairs_is_read_as_a_flag() {
    let nak = Event::parse("<3>CTRL-EVENT-EAP-PROPOSED-METHOD vendor=0 method=21 -> NAK\n");
    let view = EapProposedMethod::from_event(&nak).unwrap();
    assert_eq!(view.method(), Some(21));
    assert!(view.nak());

    let proposed = Event::parse("<3>CTRL-EVENT-EAP-PROPOSED-METHOD method=25\n");
    assert!(!EapProposedMethod::from_event(&proposed).unwrap().nak());
}

#[test]
fn a_listed_payload_is_read_by_position() {
    let event = Event::parse("<3>CTRL-EVENT-BSS-ADDED 34 02:00:00:00:01:00\n");
    let view = BssAdded::from_event(&event).unwrap();
    assert_eq!(view.id(), Some(34));
    assert_eq!(view.bssid(), Some("02:00:00:00:01:00"));
}

#[test]
fn position_is_the_whole_contract() {
    // WPS-REG-SUCCESS leads with the enrollee and WPS-ER-ENROLLEE-REMOVE
    // with the UUID. Nothing in either payload says which, so a view that
    // counted wrong would hand back the other field rather than fail
    let success = Event::parse("<3>WPS-REG-SUCCESS 02:00:00:00:01:00 abcd-uuid\n");
    let view = WpsRegSuccess::from_event(&success).unwrap();
    assert_eq!(view.address(), Some("02:00:00:00:01:00"));
    assert_eq!(view.uuid(), Some("abcd-uuid"));

    let removed = Event::parse("<3>WPS-ER-ENROLLEE-REMOVE abcd-uuid 02:00:00:00:01:00\n");
    let view = WpsErEnrolleeRemove::from_event(&removed).unwrap();
    assert_eq!(view.uuid(), Some("abcd-uuid"));
    assert_eq!(view.address(), Some("02:00:00:00:01:00"));
}

#[test]
fn a_token_the_payload_does_not_have_is_none() {
    let event = Event::parse("<3>DPP-NET-ACCESS-KEY 30770201\n");
    let view = DppNetAccessKey::from_event(&event).unwrap();
    assert_eq!(view.key(), Some("30770201"));
    assert_eq!(view.expiry(), None);
}

#[test]
fn an_address_then_pairs_reads_as_both() {
    // AP-STA-CONNECTED leads with a positional address and appends only
    // the pairs the daemon has for that station
    let event = Event::parse(
        "<3>AP-STA-CONNECTED 02:00:00:00:02:00 ip_addr=192.0.2.5 keyid=guest vlanid=7\n",
    );
    let view = ApStaConnected::from_event(&event).unwrap();
    assert_eq!(view.address(), Some("02:00:00:00:02:00"));
    assert_eq!(view.ip_addr(), Some("192.0.2.5"));
    assert_eq!(view.keyid(), Some("guest"));
    assert_eq!(view.vlanid(), Some(7));
    assert_eq!(view.dpp_pkhash(), None);

    let bare = Event::parse("<3>AP-STA-CONNECTED 02:00:00:00:02:00\n");
    let view = ApStaConnected::from_event(&bare).unwrap();
    assert_eq!(view.address(), Some("02:00:00:00:02:00"));
    assert_eq!(view.keyid(), None);
}

#[test]
fn the_provision_discovery_peer_is_read_past_the_positional_head() {
    // wpas_prov_disc_req builds one description and every form appends it,
    // so the pairs are the same whatever the head. name= is single-quoted
    // and carries a space
    let event = Event::parse(
        "<3>P2P-PROV-DISC-SHOW-PIN 02:00:00:00:03:00 12345670 p2p_dev_addr=02:00:00:00:03:01 \
         pri_dev_type=1-0050F204-1 name='Bob Phone' config_methods=0x188 dev_capab=0x21 \
         group_capab=0x0 group=p2p-wlan0-0\n",
    );
    let view = P2pProvDiscShowPin::from_event(&event).unwrap();
    assert_eq!(view.address(), Some("02:00:00:00:03:00"));
    assert_eq!(view.pin(), Some("12345670"));
    assert_eq!(view.p2p_dev_addr(), Some("02:00:00:00:03:01"));
    assert_eq!(view.name(), Some("Bob Phone"));
    assert_eq!(view.config_methods(), Some(0x188));
    assert_eq!(view.dev_capab(), Some(0x21));
    assert_eq!(view.group(), Some("p2p-wlan0-0"));
}

#[test]
fn a_station_event_is_just_its_address() {
    for text in [
        "<3>AP-STA-DISCONNECTED 02:00:00:00:02:00\n",
        "<3>MESH-PEER-CONNECTED 02:00:00:00:02:00\n",
        "<3>EAPOL-4WAY-HS-COMPLETED 02:00:00:00:02:00\n",
    ] {
        let event = Event::parse(text);
        let address = match event.kind() {
            EventKind::ApStaDisconnected => {
                ApStaDisconnected::from_event(&event).unwrap().address()
            }
            EventKind::MeshPeerConnected => {
                MeshPeerConnected::from_event(&event).unwrap().address()
            }
            EventKind::Eapol4wayHsCompleted => {
                Eapol4wayHsCompleted::from_event(&event).unwrap().address()
            }
            other => panic!("{other:?}"),
        };
        assert_eq!(address, Some("02:00:00:00:02:00"));
    }
}

#[test]
fn a_chirp_from_a_stranger_is_minus_one_and_not_absent() {
    // dpp.c passes `peer_bi ? peer_bi->id : -1`, so the event fires for
    // every announcement heard and only the id says whether this device
    // holds the identity that sent it
    let known = Event::parse("<3>DPP-CHIRP-RX id=2 src=02:00:00:00:01:00 freq=2437 hash=abcd\n");
    assert_eq!(DppChirpRx::from_event(&known).unwrap().id(), Some(2));

    let stranger =
        Event::parse("<3>DPP-CHIRP-RX id=-1 src=02:00:00:00:09:00 freq=2437 hash=ffff\n");
    assert_eq!(DppChirpRx::from_event(&stranger).unwrap().id(), Some(-1));
}

#[test]
fn a_connection_names_the_ap_it_completed_to() {
    // wpa_supplicant.c's wpa_supplicant_set_state(), and ctrl_iface.c's
    // completion of an authentication-only association, which adds "(auth)"
    // before the bracket - the address is the fourth token in both
    for text in [
        "<3>CTRL-EVENT-CONNECTED - Connection to 02:00:00:00:0a:00 completed [id=2 id_str=]\n",
        "<3>CTRL-EVENT-CONNECTED - connection to 02:00:00:00:0a:00 completed (auth) [id=2 id_str=]\n",
        "<3>CTRL-EVENT-CONNECTED - Connection to 02:00:00:00:0a:00 completed [id=0 id_str=home] ap_mld_addr=02:00:00:00:03:00\n",
    ] {
        let event = Event::parse(text);
        assert_eq!(event.kind(), EventKind::CtrlEventConnected, "{text}");
        let view = Connected::from_event(&event).unwrap();
        assert_eq!(view.bssid(), Some("02:00:00:00:0a:00"), "{text}");
    }
}
