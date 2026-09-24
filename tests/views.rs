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
