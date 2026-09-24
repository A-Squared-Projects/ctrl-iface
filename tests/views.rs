//! Typed views over the events that carry `key=value` payloads.

use ctrl_iface::event::views::*;
use ctrl_iface::event::{Event, View};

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
