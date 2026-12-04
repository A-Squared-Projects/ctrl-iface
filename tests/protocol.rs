//! Protocol-level tests, driven against a real UNIX datagram socket.

mod support;

use ctrl_iface::event::View;
use ctrl_iface::{
    BssMask, Buf, Client, Error, Event, EventKind, Priority, ScanResult, Ssid, SsidTempDisabled,
};
use std::time::Duration;
use support::{connect, replies, silence, FakeSupplicant};

/// The doxygen documentation's own sample, so the parser is tested against
/// what the protocol's documentation says a reply looks like.
const SCAN_RESULTS: &str = "bssid / frequency / signal level / flags / ssid\n\
00:09:5b:95:e0:4e\t2412\t208\t[WPA2-PSK-CCMP][ESS]\tjkm private\n\
02:55:24:33:77:a3\t2462\t187\t[WPA2-PSK-CCMP][ESS]\tCaf\\xc3\\xa9\n";

#[test]
fn ping_answers_pong() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("PING", "PONG\n")])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    assert!(wpa.ping(&mut buf).unwrap());
    assert_eq!(fake.received(), vec!["PING"]);
}

#[test]
fn status_decodes_the_ssid_to_octets() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![(
            "STATUS",
            "bssid=02:00:01:02:03:04\nssid=Caf\\xc3\\xa9\nwpa_state=COMPLETED\n",
        )]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let status = wpa.status(&mut buf).unwrap();
    assert_eq!(status.wpa_state(), Some("COMPLETED"));

    let ssid = status.ssid().unwrap().expect("an ssid field");
    // The wire carried escaped ASCII; the octets are what the air carried
    assert_eq!(ssid.as_bytes(), "Café".as_bytes());
    assert_eq!(ssid.to_str(), Some("Café"));
    // And the two spellings of the same network meet as octets
    assert_eq!(ssid, Ssid::from_config("\"Café\"").unwrap());
}

#[test]
fn an_ssid_that_is_not_utf8_keeps_its_octets_and_refuses_to_be_text() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![("STATUS", "ssid=\\xff\\xfe\nwpa_state=COMPLETED\n")]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let ssid = wpa.status(&mut buf).unwrap().ssid().unwrap().unwrap();
    assert_eq!(ssid.as_bytes(), &[0xff, 0xfe]);
    assert_eq!(ssid.to_str(), None);
    assert_eq!(ssid.escaped().to_string(), "\\xff\\xfe");
}

#[test]
fn scan_results_parse_every_row() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("SCAN_RESULTS", SCAN_RESULTS)])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let results = wpa.scan_results(&mut buf).unwrap();
    let rows: Vec<ScanResult> = results.iter().collect();

    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].bssid, "00:09:5b:95:e0:4e");
    assert_eq!(rows[0].frequency, 2412);
    assert_eq!(rows[0].signal_level, 208);
    assert_eq!(rows[0].ssid().unwrap().to_str(), Some("jkm private"));
    assert_eq!(rows[1].ssid().unwrap().to_str(), Some("Café"));
}

#[test]
fn a_refusal_and_an_unknown_command_are_different_outcomes() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![("DISCONNECT", "FAIL\n"), ("SCAN", "OK\n")]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.command("SCAN", &mut buf).expect("OK is not an error");

    match wpa.command("DISCONNECT", &mut buf) {
        Err(Error::Refused { reply, .. }) => assert_eq!(reply, "FAIL"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    // The fake answers anything it does not know the way a daemon does
    match wpa.command("NONSENSE", &mut buf) {
        Err(Error::UnknownCommand { command }) => assert_eq!(command, "NONSENSE"),
        other => panic!("expected UNKNOWN COMMAND, got {other:?}"),
    }
    // try_command flattens both, but still fails on a dead socket
    assert!(!wpa.try_command("DISCONNECT", &mut buf).unwrap());
    assert!(wpa.try_command("SCAN", &mut buf).unwrap());
}

#[test]
fn a_silent_daemon_times_out_without_claiming_the_command_failed() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("SCAN", silence())])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    match wpa.command("SCAN", &mut buf) {
        Err(Error::Timeout { command }) => assert_eq!(command, "SCAN"),
        other => panic!("expected a timeout, got {other:?}"),
    }
    // The daemon did receive it - a timeout is not "did not happen"
    assert_eq!(fake.received(), vec!["SCAN"]);
}

#[test]
fn the_bss_walk_holds_its_place_by_id() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "BSS FIRST",
                "id=0\nbssid=00:00:00:00:00:01\nfreq=2412\nssid=one\n",
            ),
            (
                "BSS NEXT-0",
                "id=1\nbssid=00:00:00:00:00:02\nfreq=2437\nssid=two\n",
            ),
            (
                "BSS NEXT-1",
                "id=4\nbssid=00:00:00:00:00:03\nfreq=5180\nssid=three\n",
            ),
            // The table ends with an empty reply
            ("BSS NEXT-4", "\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let mut names = Vec::new();
    let mut walk = wpa.bss_walk(None);
    while let Some(bss) = walk.next(&mut buf).unwrap() {
        // Each step borrows the buffer, not the client, which is what lets the
        // walk read this entry and then issue the next command
        names.push(bss.ssid().unwrap().unwrap().to_str().unwrap().to_owned());
    }

    assert_eq!(names, ["one", "two", "three"]);
    assert_eq!(
        fake.received(),
        ["BSS FIRST", "BSS NEXT-0", "BSS NEXT-1", "BSS NEXT-4"]
    );
}

#[test]
fn the_walk_stops_rather_than_looping_on_a_repeated_id() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("BSS FIRST", "id=0\nssid=one\n"),
            // A daemon answering NEXT with the same entry is broken; looping
            // on it forever would be worse
            ("BSS NEXT-0", "id=0\nssid=one\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let mut seen = 0;
    let mut walk = wpa.bss_walk(None);
    while walk.next(&mut buf).unwrap().is_some() {
        seen += 1;
        assert!(seen < 10, "the walk did not terminate");
    }
    assert_eq!(seen, 1);
}

#[test]
fn the_mask_always_carries_id_because_the_walk_is_keyed_on_it() {
    let mask = BssMask::BSSID | BssMask::SSID;
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![(
            &format!("BSS FIRST MASK={:#x}", (mask | BssMask::ID).bits()),
            "id=0\nssid=one\n",
        )]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let mut walk = wpa.bss_walk(Some(mask));
    let bss = walk.next(&mut buf).unwrap().expect("the first BSS");
    assert_eq!(bss.id().unwrap(), Some(0));

    // ALL is every field bit except the delimiter, which is not a field
    assert!(!BssMask::ALL.contains(BssMask::DELIM));
    assert!(BssMask::ALL.contains(BssMask::SSID));
}

#[test]
fn an_event_arriving_mid_command_is_set_aside_not_mistaken_for_the_reply() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("ATTACH", vec!["OK\n"]),
            (
                "STATUS",
                // The event comes first, then the reply the caller asked for
                vec![
                    "<3>CTRL-EVENT-SCAN-STARTED ",
                    "ssid=example\nwpa_state=COMPLETED\n",
                ],
            ),
        ]),
    )
    .unwrap();
    let (client, mut buf) = connect(&fake);
    let mut monitor = client.attach(&mut buf).map_err(|e| e.source).unwrap();

    let reply = monitor.request("STATUS", &mut buf).unwrap();
    assert!(reply.as_str().contains("wpa_state=COMPLETED"));

    // The event was not lost, and it was not the reply
    assert!(monitor.has_pending());
    let event = monitor
        .next_event(Duration::from_millis(100), &mut buf)
        .unwrap()
        .expect("the event that arrived mid-command");
    assert_eq!(event.name, "CTRL-EVENT-SCAN-STARTED");
}

#[test]
fn an_unsolicited_event_reaches_an_attached_connection() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("ATTACH", "OK\n")])).unwrap();
    let (client, mut buf) = connect(&fake);
    let mut monitor = client.attach(&mut buf).map_err(|e| e.source).unwrap();

    fake.send_event(
        "<3>CTRL-EVENT-SSID-TEMP-DISABLED id=1 ssid=\"Caf\\xc3\\xa9\" \
         auth_failures=2 duration=10 reason=WRONG_KEY",
    );

    let event = monitor
        .next_event(Duration::from_secs(2), &mut buf)
        .unwrap()
        .expect("an event");

    let failure = SsidTempDisabled::from_event(&event).unwrap();
    assert_eq!(failure.reason(), Some("WRONG_KEY"));
    assert_eq!(failure.auth_failures(), Some(2));
    assert_eq!(failure.id(), Some(1));
    // Quoted, escaped, and still the octets the air carried
    assert_eq!(failure.ssid().unwrap().unwrap().to_str(), Some("Café"));
}

#[test]
fn a_typed_view_refuses_an_event_of_another_name() {
    let event = Event::parse("<3>CTRL-EVENT-CONNECTED - Connection to 00:11:22 completed");
    // A mismatched view would read as a payload whose every field is absent
    assert!(SsidTempDisabled::from_event(&event).is_err());
}

#[test]
fn a_payload_with_no_key_values_yields_nothing_rather_than_a_guess() {
    let event = Event::parse("<3>DPP-FAIL no PKEX code configured");
    assert_eq!(event.name, "DPP-FAIL");
    assert_eq!(event.params, "no PKEX code configured");
    assert_eq!(event.variables().iter().count(), 0);
}

#[test]
fn a_quoted_value_keeps_its_spaces() {
    let event =
        Event::parse("<3>CTRL-EVENT-SSID-TEMP-DISABLED id=0 ssid=\"two words\" reason=WRONG_KEY");
    assert_eq!(event.variables().get("ssid"), Some("two words"));
    assert_eq!(event.variables().get("reason"), Some("WRONG_KEY"));
    // Exact where a substring check is not
    assert_eq!(event.variables().get("id"), Some("0"));
}

#[test]
fn a_known_name_is_a_value_and_an_unknown_one_survives_verbatim() {
    let known = Event::parse("<3>CTRL-EVENT-CONNECTED - Connection to 00:11:22 completed");
    assert_eq!(known.kind(), EventKind::CtrlEventConnected);

    // An underscore is part of a name, not a separator
    let underscored = Event::parse("<3>AP-NO_IR ");
    assert_eq!(underscored.kind(), EventKind::ApNoIr);

    // A name added upstream after this list was generated costs a variant,
    // never the event
    let future = Event::parse("<3>CTRL-EVENT-SOMETHING-NEW foo=1");
    assert_eq!(future.kind(), EventKind::Other("CTRL-EVENT-SOMETHING-NEW"));
    assert_eq!(future.kind().as_str(), "CTRL-EVENT-SOMETHING-NEW");
    assert_eq!(future.variables().get("foo"), Some("1"));

    // Round trip, for every name in the generated list
    assert_eq!(EventKind::from_name("DPP-TX").as_str(), "DPP-TX");
    assert_eq!(
        EventKind::from_name("STA-OPMODE-N_SS-CHANGED"),
        EventKind::StaOpmodeNSsChanged
    );
}

#[test]
fn the_event_level_is_set_per_connection_and_only_once_attached() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![("ATTACH", "OK\n"), ("LEVEL 3", "OK\n")]),
    )
    .unwrap();
    let mut buf = Buf::new();
    let client = Client::builder()
        .timeout(Duration::from_millis(500))
        .open_path(fake.path())
        .unwrap();

    // The daemon looks the sender up among its attached monitors and
    // refuses one that is not there, so this cannot be sent before ATTACH -
    // which the typestate says rather than the documentation
    let mut monitor = client.attach(&mut buf).map_err(|e| e.source).unwrap();
    monitor.level(Priority::INFO, &mut buf).unwrap();

    assert_eq!(fake.received(), vec!["ATTACH", "LEVEL 3"]);
}

#[test]
fn the_daemons_log_arrives_by_the_same_route_as_its_events() {
    // wpa_msg carries both, and there is nothing in the framing or the
    // syntax to tell them apart - a log line beginning with a capitalised
    // word parses into a plausible-looking name and params
    let log = Event::parse("<3>TKIP countermeasures started\n");
    assert_eq!(log.name, "TKIP");
    assert_eq!(log.params, "countermeasures started");
    assert!(!log.is_known());

    let prose = Event::parse("<3>IEEE 802.1X: RSNE mismatch\n");
    assert_eq!(prose.name, "IEEE");
    assert!(!prose.is_known());

    let event = Event::parse("<3>CTRL-EVENT-CONNECTED - Connection completed\n");
    assert!(event.is_known());
    assert_eq!(event.kind(), EventKind::CtrlEventConnected);
}

#[test]
fn an_event_the_header_never_declared_is_still_named() {
    // src/ap/wpa_auth.c emits this with no #define behind it, so the
    // generator is given it explicitly rather than reading it from the
    // header - see UNDECLARED in xtask
    let event = Event::parse("<3>EAPOL-4WAY-HS-COMPLETED 02:00:00:00:01:00\n");
    assert_eq!(event.kind(), EventKind::Eapol4wayHsCompleted);
    assert!(event.is_known());
}

#[test]
fn a_value_arrives_in_either_quote() {
    // hostap's writers never agreed on one: `ssid="..."` in the supplicant's
    // network events, `subject='...'` in the EAP ones. A value quoted the
    // second way was being cut at its first space, and the tail of it read
    // back as a field nobody sent
    let event = Event::parse(
        "<3>CTRL-EVENT-EAP-PEER-CERT depth=0 subject='/C=GB/O=Example Ltd/CN=server' cert=ABCD\n",
    );
    let vars = event.variables();
    assert_eq!(vars.get("subject"), Some("/C=GB/O=Example Ltd/CN=server"));
    assert_eq!(vars.get("cert"), Some("ABCD"));
    assert_eq!(
        vars.iter().map(|(k, _)| k).collect::<Vec<_>>(),
        ["depth", "subject", "cert"]
    );
}

#[test]
fn an_apostrophe_inside_a_value_is_not_a_quote() {
    // A quote opens a span only where a value begins - at the head of a
    // token or just after its `=`. Were it a quote anywhere, the apostrophe
    // here would open a span that ran to the end of the payload and took
    // the field after it with it
    let event = Event::parse("<3>CTRL-EVENT-SOMETHING name=Bob's id=3\n");
    let vars = event.variables();
    assert_eq!(vars.get("name"), Some("Bob's"));
    assert_eq!(vars.get("id"), Some("3"));
}

#[test]
fn the_two_quote_characters_do_not_close_each_other() {
    // One event writes both spellings, and a `"` inside a `'` span is
    // content rather than the end of it
    let event = Event::parse("<3>CTRL-EVENT-EAP-STATUS status='say \"hi\"' parameter=\"ok\"\n");
    let vars = event.variables();
    assert_eq!(vars.get("status"), Some("say \"hi\""));
    assert_eq!(vars.get("parameter"), Some("ok"));
}

#[test]
fn a_double_space_after_the_name_is_not_a_field() {
    // CTRL-EVENT-FREQ-CONFLICT is written with two spaces before its one
    // field, and a run of them has to read as one separator
    let event = Event::parse("<3>CTRL-EVENT-FREQ-CONFLICT  id=7\n");
    assert_eq!(event.variables().get("id"), Some("7"));
    assert_eq!(event.variables().iter().count(), 1);
}

#[test]
fn a_buffer_never_prints_what_it_holds() {
    // The bytes are the daemon's last reply - a GET_NETWORK psk, a DPP
    // configuration - so a caller logging a struct that happens to hold a
    // Buf would put a credential in its log. The length is the useful part
    // and the only part
    let mut buf = Buf::new();
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![("GET_NETWORK 0 psk", "\"hunter2hunter2\"\n")]),
    )
    .unwrap();
    let mut client = ctrl_iface::Client::builder()
        .timeout(std::time::Duration::from_millis(500))
        .open_path(fake.path())
        .expect("connect to the fake");
    let _ = client
        .get_network(ctrl_iface::NetworkId(0), "psk", &mut buf)
        .unwrap();

    let printed = format!("{buf:?}");
    assert!(!printed.contains("hunter2"), "{printed}");
    assert!(printed.starts_with("Buf {"), "{printed}");
}

#[test]
fn every_declared_name_survives_the_round_trip() {
    // The generator writes two matches from one list - name to variant and
    // variant back to name - and nothing but this says they agree. A
    // mismatched pair would parse an event as the wrong kind, which no
    // type can catch
    for name in ctrl_iface::event::ALL_NAMES {
        let message = format!("<3>{name} some=payload\n");
        let event = Event::parse(&message);
        assert_eq!(event.name, name);
        let kind = event.kind();
        assert!(event.is_known(), "{name} parsed as Other");
        assert_eq!(kind.as_str(), name, "{name} did not come back as itself");
        assert_eq!(EventKind::from_name(name), kind);
    }
}

#[test]
fn a_name_the_list_has_never_heard_of_keeps_itself() {
    let event = Event::parse("<3>CTRL-EVENT-FROM-THE-FUTURE x=1\n");
    assert_eq!(event.kind(), EventKind::Other("CTRL-EVENT-FROM-THE-FUTURE"));
    assert!(!event.is_known());
    assert_eq!(event.kind().as_str(), "CTRL-EVENT-FROM-THE-FUTURE");
}

/// A caller that waits on the descriptor itself - poll(2), with other
/// descriptors beside it - takes an event once the socket is readable, and
/// must never be held up when it is not.
#[test]
fn an_attached_client_can_take_an_event_without_waiting() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("ATTACH", "OK\n")])).unwrap();
    let mut buf = Buf::new();
    let mut monitor = Client::builder()
        .timeout(Duration::from_millis(500))
        .open_path(fake.path())
        .unwrap()
        .attach(&mut buf)
        .map_err(|failed| failed.source)
        .unwrap();

    let started = std::time::Instant::now();
    assert!(monitor.try_next_event(&mut buf).unwrap().is_none());
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "nothing waiting is answered at once, not after the timeout"
    );

    fake.send_event(
        "<3>CTRL-EVENT-DISCONNECTED bssid=02:00:00:00:01:00 reason=3 locally_generated=1",
    );
    std::thread::sleep(Duration::from_millis(100));
    let event = monitor
        .try_next_event(&mut buf)
        .unwrap()
        .expect("the event that arrived");
    assert_eq!(event.kind(), ctrl_iface::EventKind::CtrlEventDisconnected);
    assert!(
        monitor.try_next_event(&mut buf).unwrap().is_none(),
        "and only it"
    );
}

/// wpa_supplicant restarting under a supervisor binds a new socket at the
/// same path. A connection opened before stays connected to the old one,
/// which nothing serves.
#[test]
fn the_first_request_after_a_restart_says_the_daemon_has_gone() {
    let mut fake = FakeSupplicant::new("wlan0", replies(vec![("PING", "PONG\n")])).unwrap();
    let (mut client, mut buf) = connect(&fake);
    client.request("PING", &mut buf).unwrap();
    fake.restart(replies(vec![("PING", "PONG\n")])).unwrap();
    assert!(matches!(
        client.request("PING", &mut buf),
        Err(ctrl_iface::Error::Gone { .. })
    ));
}

/// The next request opens a connection to the new daemon. Nothing is resent:
/// the command never reached a daemon, and sending it again is the caller's
/// decision.
#[test]
fn the_next_request_reaches_the_new_daemon() {
    let mut fake = FakeSupplicant::new("wlan0", replies(vec![("PING", "PONG\n")])).unwrap();
    let (mut client, mut buf) = connect(&fake);
    client.request("PING", &mut buf).unwrap();
    fake.restart(replies(vec![("PING", "PONG\n")])).unwrap();
    assert!(client.request("PING", &mut buf).is_err());
    assert_eq!(client.request("PING", &mut buf).unwrap().as_str(), "PONG");
    assert_eq!(fake.received(), ["PING"]);
}

/// The new daemon has no ATTACH from an attached connection, so it is not
/// quietly reopened: it says it has gone, every time, until the caller
/// attaches again - including a caller only waiting for events, which would
/// otherwise wait for ever.
#[test]
fn an_attached_connection_has_gone_for_good() {
    let mut fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![("ATTACH", "OK\n"), ("PING", "PONG\n")]),
    )
    .unwrap();
    let mut buf = Buf::new();
    let mut monitor = Client::builder()
        .timeout(Duration::from_millis(500))
        .open_path(fake.path())
        .unwrap()
        .attach(&mut buf)
        .map_err(|failed| failed.source)
        .unwrap();
    fake.restart(replies(vec![("PING", "PONG\n")])).unwrap();
    let gone = |r: &ctrl_iface::Result<_>| matches!(r, Err(ctrl_iface::Error::Gone { .. }));
    assert!(gone(&monitor.request("PING", &mut buf).map(|_| ())));
    assert!(
        gone(&monitor.request("PING", &mut buf).map(|_| ())),
        "not reopened"
    );
    assert!(gone(&monitor.try_next_event(&mut buf).map(|_| ())));
    assert!(gone(
        &monitor
            .next_event(Duration::from_millis(10), &mut buf)
            .map(|_| ())
    ));
    assert!(fake.received().is_empty(), "nothing reached the new daemon");
}

/// Nothing in a reply says which command it answers, so one that comes after
/// its request gave up must not be taken for the next request's.
#[test]
fn a_late_reply_is_not_taken_for_the_next_one() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![("STATUS", silence()), ("PING", "PONG\n".into())]),
    )
    .unwrap();
    let (mut client, mut buf) = connect(&fake);
    assert!(client.request("STATUS", &mut buf).is_err());
    // STATUS's reply, to the address that asked
    fake.send_event("wpa_state=COMPLETED\n");
    std::thread::sleep(Duration::from_millis(200));
    for _ in 0..2 {
        assert_eq!(client.request("PING", &mut buf).unwrap().as_str(), "PONG");
    }
}

/// The daemon sends events to the address that attached, so a connection
/// opened after a timeout would wait for them for ever. It says so instead,
/// also when the timeout came through the client it lends out.
#[test]
fn an_attached_connection_has_gone_after_a_timeout() {
    for lent in [false, true] {
        let fake = FakeSupplicant::new(
            "wlan0",
            replies(vec![
                ("ATTACH", "OK\n".into()),
                ("STATUS", silence()),
                ("PING", "PONG\n".into()),
            ]),
        )
        .unwrap();
        let (client, mut buf) = connect(&fake);
        let mut monitor = client.attach(&mut buf).map_err(|f| f.source).unwrap();
        if lent {
            assert!(monitor.client().request("STATUS", &mut buf).is_err());
            // This one reopens the connection, without its ATTACH
            monitor.client().request("PING", &mut buf).unwrap();
        } else {
            assert!(monitor.request("STATUS", &mut buf).is_err());
        }
        assert!(matches!(
            monitor.try_next_event(&mut buf).map(|_| ()),
            Err(ctrl_iface::Error::Gone { .. })
        ));
    }
}
