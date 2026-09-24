//! The interactive credential exchange: the one place a command is an
//! event's reply.

mod support;

use ctrl_iface::eap::{self, Field, Request, Verdict};
use ctrl_iface::{Buf, Client, Command, Event, NetworkId};
use std::time::Duration;
use support::{connect, replies, FakeSupplicant};

#[test]
fn a_request_is_parsed_out_of_the_name_because_that_is_where_it_lives() {
    // Event::parse splits at the first space, which falls in the middle of
    // the prompt - so the field, the network and the start of the prompt
    // all end up inside what it calls the name
    let event = Event::parse("<3>CTRL-REQ-PASSWORD-1:Password needed for SSID example\n");
    assert_eq!(event.name, "CTRL-REQ-PASSWORD-1:Password");

    let request = Request::parse(&event).unwrap();
    assert_eq!(request.field, Field::Password);
    assert_eq!(request.network, NetworkId(1));
    assert_eq!(request.prompt, "Password needed for SSID example");
}

#[test]
fn every_field_the_daemon_knows_round_trips() {
    let fields = [
        ("IDENTITY", Field::Identity),
        ("PASSWORD", Field::Password),
        ("NEW_PASSWORD", Field::NewPassword),
        ("PIN", Field::Pin),
        ("OTP", Field::Otp),
        ("PASSPHRASE", Field::Passphrase),
        ("SIM", Field::Sim),
        ("PSK_PASSPHRASE", Field::PskPassphrase),
        ("EXT_CERT_CHECK", Field::ExtCertCheck),
    ];
    for (name, field) in fields {
        assert_eq!(field.as_str(), name);
        assert_eq!(Field::from_name(name), Some(field));

        // The daemon terminates the field at the first hyphen, and the
        // compound names use underscores - so none of them is ambiguous
        assert!(!name.contains('-'));

        let message = format!("<3>CTRL-REQ-{name}-2:something\n");
        let event = Event::parse(&message);
        assert_eq!(Request::parse(&event).unwrap().field, field);
    }
    assert_eq!(Field::from_name("WHAT"), None);
}

#[test]
fn an_unknown_field_is_not_answered_at_all() {
    // A request that cannot be answered correctly is better not answered:
    // the daemon keeps waiting either way, and a wrong field is a FAIL that
    // reads like the credential was refused
    let event = Event::parse("<3>CTRL-REQ-SOMETHING_NEW-1:prompt\n");
    assert_eq!(Request::parse(&event), None);
}

#[test]
fn an_ordinary_event_is_not_a_request() {
    let event = Event::parse("<3>CTRL-EVENT-CONNECTED - Connection to 02:00:00:00:01:00\n");
    assert_eq!(Request::parse(&event), None);
}

#[test]
fn the_answer_carries_the_field_and_network_from_the_request() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![("CTRL-RSP-PASSWORD-1:hunter2", "OK\n")]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let event = Event::parse("<3>CTRL-REQ-PASSWORD-1:Password needed for SSID example\n");
    let request = Request::parse(&event).unwrap();
    // The pair comes from the request rather than the caller, so a right
    // value against a wrong id cannot happen
    wpa.ctrl_rsp(&request, "hunter2", &mut buf).unwrap();
}

#[test]
fn a_value_is_used_verbatim_spaces_and_colons_included() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("CTRL-RSP-PASSPHRASE-3:a pass: phrase", "OK\n"),
            ("CTRL-RSP-IDENTITY-0:", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // The daemon takes everything after the first colon, so a value needs
    // no quoting and must not be given any
    wpa.ctrl_rsp_to(Field::Passphrase, NetworkId(3), "a pass: phrase", &mut buf)
        .unwrap();
    wpa.ctrl_rsp_to(Field::Identity, NetworkId(0), "", &mut buf)
        .unwrap();
}

#[test]
fn a_certificate_verdict_is_two_words_and_not_free_text() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("CTRL-RSP-EXT_CERT_CHECK-2:good", "OK\n"),
            ("CTRL-RSP-EXT_CERT_CHECK-2:bad", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // The daemon accepts these two and refuses anything else, so the type
    // carries them rather than a caller guessing
    wpa.check_certificate(NetworkId(2), Verdict::Good, &mut buf)
        .unwrap();
    wpa.check_certificate(NetworkId(2), Verdict::Bad, &mut buf)
        .unwrap();
}

#[test]
fn a_request_arriving_on_a_monitor_is_answered_on_the_command_connection() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![("ATTACH", "OK\n"), ("CTRL-RSP-OTP-5:123456", "OK\n")]),
    )
    .unwrap();
    let mut buf = Buf::new();
    let monitor = Client::builder()
        .timeout(Duration::from_millis(500))
        .open_path(fake.path())
        .unwrap();
    let mut monitor = monitor.attach(&mut buf).map_err(|e| e.source).unwrap();

    fake.send_event("<3>CTRL-REQ-OTP-5:Enter your code needed for SSID example");
    let event = monitor
        .next_event(Duration::from_millis(500), &mut buf)
        .unwrap()
        .unwrap();
    let request = Request::parse(&event).unwrap();
    assert_eq!(request.field, Field::Otp);
    assert_eq!(request.network, NetworkId(5));

    // The daemon matches the answer to a network by id, not to a
    // connection, so it may go out on either
    let (mut wpa, mut other) = connect(&fake);
    wpa.ctrl_rsp(&request, "123456", &mut other).unwrap();
}

#[test]
fn the_free_functions_and_the_methods_build_the_same_text() {
    assert_eq!(
        eap::respond_to(Field::Pin, NetworkId(7), "0000").to_command(),
        "CTRL-RSP-PIN-7:0000"
    );
    assert_eq!(
        eap::check_certificate(NetworkId(1), Verdict::Good).to_command(),
        "CTRL-RSP-EXT_CERT_CHECK-1:good"
    );
}

#[test]
fn a_request_for_a_credential_is_told_from_an_event() {
    // CTRL-REQ- arrives on the same socket as the events and looks like
    // one, so `is_request` is what a monitor loop branches on before it
    // reaches for a view
    let request = Event::parse("<3>CTRL-REQ-PASSWORD-1:Password needed for SSID home\n");
    assert!(request.is_request());
    assert!(!Event::parse("<3>CTRL-EVENT-CONNECTED - Connection to x\n").is_request());
    // the response prefix is not the request prefix, and a monitor that
    // confused them would answer its own question
    assert!(!Event::parse("<3>CTRL-RSP-PASSWORD-1:hunter2\n").is_request());
}
