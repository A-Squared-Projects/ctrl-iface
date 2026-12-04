//! The tokio driver, against the same fake daemon and the same parsers.
//!
//! Deliberately a mirror of `protocol.rs`: if the async driver needed a
//! different expectation anywhere, the protocol handling would have leaked
//! into the I/O.

#![cfg(feature = "async")]

mod support;

use ctrl_iface::event::View;
use ctrl_iface::{BssMask, Error, ScanResult, Ssid, SsidTempDisabled};
use std::time::Duration;
use support::{connect_async, replies, silence, FakeSupplicant};

const SCAN_RESULTS: &str = "bssid / frequency / signal level / flags / ssid\n\
00:09:5b:95:e0:4e\t2412\t208\t[WPA2-PSK-CCMP][ESS]\tjkm private\n\
02:55:24:33:77:a3\t2462\t187\t[WPA2-PSK-CCMP][ESS]\tCaf\\xc3\\xa9\n";

#[tokio::test]
async fn ping_answers_pong() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("PING", "PONG\n")])).unwrap();
    let (mut wpa, mut buf) = connect_async(&fake);

    assert!(wpa.ping(&mut buf).await.unwrap());
    assert_eq!(fake.received(), vec!["PING"]);
}

#[tokio::test]
async fn status_decodes_the_ssid_to_octets() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![(
            "STATUS",
            "bssid=02:00:01:02:03:04\nssid=Caf\\xc3\\xa9\nwpa_state=COMPLETED\n",
        )]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect_async(&fake);

    let status = wpa.status(&mut buf).await.unwrap();
    assert_eq!(status.wpa_state(), Some("COMPLETED"));

    let ssid = status.ssid().unwrap().expect("an ssid field");
    assert_eq!(ssid.as_bytes(), "Café".as_bytes());
    assert_eq!(ssid, Ssid::from_config("\"Café\"").unwrap());
}

#[tokio::test]
async fn scan_results_parse_every_row() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("SCAN_RESULTS", SCAN_RESULTS)])).unwrap();
    let (mut wpa, mut buf) = connect_async(&fake);

    let results = wpa.scan_results(&mut buf).await.unwrap();
    let rows: Vec<ScanResult> = results.iter().collect();

    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].frequency, 2412);
    assert_eq!(rows[1].ssid().unwrap().to_str(), Some("Café"));
}

#[tokio::test]
async fn a_refusal_and_an_unknown_command_are_different_outcomes() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![("DISCONNECT", "FAIL\n"), ("SCAN", "OK\n")]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect_async(&fake);

    wpa.command("SCAN", &mut buf)
        .await
        .expect("OK is not an error");

    match wpa.command("DISCONNECT", &mut buf).await {
        Err(Error::Refused { reply, .. }) => assert_eq!(reply, "FAIL"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    match wpa.command("NONSENSE", &mut buf).await {
        Err(Error::UnknownCommand { command }) => assert_eq!(command, "NONSENSE"),
        other => panic!("expected UNKNOWN COMMAND, got {other:?}"),
    }
    assert!(!wpa.try_command("DISCONNECT", &mut buf).await.unwrap());
}

#[tokio::test]
async fn a_silent_daemon_times_out_without_claiming_the_command_failed() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("SCAN", silence())])).unwrap();
    let (mut wpa, mut buf) = connect_async(&fake);

    match wpa.command("SCAN", &mut buf).await {
        Err(Error::Timeout { command }) => assert_eq!(command, "SCAN"),
        other => panic!("expected a timeout, got {other:?}"),
    }
    assert_eq!(fake.received(), vec!["SCAN"]);
}

#[tokio::test]
async fn the_bss_walk_holds_its_place_by_id() {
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
            ("BSS NEXT-4", "\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect_async(&fake);

    let mut names = Vec::new();
    let mut walk = wpa.bss_walk(None);
    while let Some(bss) = walk.next(&mut buf).await.unwrap() {
        names.push(bss.ssid().unwrap().unwrap().to_str().unwrap().to_owned());
    }

    assert_eq!(names, ["one", "two", "three"]);
    assert_eq!(
        fake.received(),
        ["BSS FIRST", "BSS NEXT-0", "BSS NEXT-1", "BSS NEXT-4"]
    );
}

#[tokio::test]
async fn the_mask_always_carries_id_because_the_walk_is_keyed_on_it() {
    let mask = BssMask::BSSID | BssMask::SSID;
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![(
            &format!("BSS FIRST MASK={:#x}", (mask | BssMask::ID).bits()),
            "id=0\nssid=one\n",
        )]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect_async(&fake);

    let mut walk = wpa.bss_walk(Some(mask));
    let bss = walk.next(&mut buf).await.unwrap().expect("the first BSS");
    assert_eq!(bss.id().unwrap(), Some(0));
}

#[tokio::test]
async fn an_event_arriving_mid_command_is_set_aside_not_mistaken_for_the_reply() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("ATTACH", vec!["OK\n"]),
            (
                "STATUS",
                vec![
                    "<3>CTRL-EVENT-SCAN-STARTED ",
                    "ssid=example\nwpa_state=COMPLETED\n",
                ],
            ),
        ]),
    )
    .unwrap();
    let (client, mut buf) = connect_async(&fake);
    let mut monitor = client.attach(&mut buf).await.map_err(|e| e.source).unwrap();

    let reply = monitor.request("STATUS", &mut buf).await.unwrap();
    assert!(reply.as_str().contains("wpa_state=COMPLETED"));

    assert!(monitor.has_pending());
    let event = monitor
        .next_event(Duration::from_millis(100), &mut buf)
        .await
        .unwrap()
        .expect("the event that arrived mid-command");
    assert_eq!(event.name, "CTRL-EVENT-SCAN-STARTED");
}

#[tokio::test]
async fn an_unsolicited_event_reaches_an_attached_connection() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("ATTACH", "OK\n")])).unwrap();
    let (client, mut buf) = connect_async(&fake);
    let mut monitor = client.attach(&mut buf).await.map_err(|e| e.source).unwrap();

    fake.send_event(
        "<3>CTRL-EVENT-SSID-TEMP-DISABLED id=1 ssid=\"Caf\\xc3\\xa9\" \
         auth_failures=2 duration=10 reason=WRONG_KEY",
    );

    let event = monitor
        .next_event(Duration::from_secs(2), &mut buf)
        .await
        .unwrap()
        .expect("an event");

    let failure = SsidTempDisabled::from_event(&event).unwrap();
    assert_eq!(failure.reason(), Some("WRONG_KEY"));
    assert_eq!(failure.ssid().unwrap().unwrap().to_str(), Some("Café"));
}

/// Waiting for an event is cancel-safe: a datagram arrives whole or not at
/// all, so a dropped future cannot leave half a message behind.
#[tokio::test]
async fn a_cancelled_wait_loses_nothing() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("ATTACH", "OK\n")])).unwrap();
    let (client, mut buf) = connect_async(&fake);
    let mut monitor = client.attach(&mut buf).await.map_err(|e| e.source).unwrap();

    // Give up long before anything arrives
    let waited = tokio::time::timeout(
        Duration::from_millis(20),
        monitor.next_event(Duration::from_secs(30), &mut buf),
    )
    .await;
    assert!(waited.is_err(), "the wait should have been cancelled");

    // The event is sent only after the cancellation, and still arrives
    fake.send_event("<3>CTRL-EVENT-CONNECTED - Connection to 02:00:01:02:03:04 completed");
    let event = monitor
        .next_event(Duration::from_secs(2), &mut buf)
        .await
        .unwrap()
        .expect("the event that came after the cancelled wait");
    assert_eq!(event.name, "CTRL-EVENT-CONNECTED");
}

/// The same restart, driven by tokio: the first request says the daemon has
/// gone, and the next reaches its successor.
#[tokio::test]
async fn a_request_after_a_restart_says_gone_then_reaches_the_new_daemon() {
    let mut fake = FakeSupplicant::new("wlan0", replies(vec![("PING", "PONG\n")])).unwrap();
    let (mut wpa, mut buf) = connect_async(&fake);
    wpa.request("PING", &mut buf).await.unwrap();
    fake.restart(replies(vec![("PING", "PONG\n")])).unwrap();
    assert!(matches!(
        wpa.request("PING", &mut buf).await,
        Err(Error::Gone { .. })
    ));
    assert_eq!(
        wpa.request("PING", &mut buf).await.unwrap().as_str(),
        "PONG"
    );
    assert_eq!(fake.received(), ["PING"]);
}

/// And an attached one is not quietly reopened.
#[tokio::test]
async fn an_attached_async_connection_has_gone_for_good() {
    let mut fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![("ATTACH", "OK\n"), ("PING", "PONG\n")]),
    )
    .unwrap();
    let (wpa, mut buf) = connect_async(&fake);
    let mut monitor = wpa.attach(&mut buf).await.map_err(|f| f.source).unwrap();
    fake.restart(replies(vec![("PING", "PONG\n")])).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            monitor.request("PING", &mut buf).await.map(|_| ()),
            Err(Error::Gone { .. })
        ));
    }
    assert!(matches!(
        monitor
            .next_event(Duration::from_millis(10), &mut buf)
            .await
            .map(|_| ()),
        Err(Error::Gone { .. })
    ));
    assert!(fake.received().is_empty());
}

/// A reply that comes after its request timed out, or was cancelled, must not
/// be taken for the next request's.
#[tokio::test]
async fn a_late_reply_is_not_taken_for_the_next_one() {
    for wait in [Duration::from_millis(50), Duration::from_secs(5)] {
        let fake = FakeSupplicant::new(
            "wlan0",
            replies(vec![("STATUS", silence()), ("PING", "PONG\n".into())]),
        )
        .unwrap();
        let (mut wpa, mut buf) = connect_async(&fake);
        // Cancelled at 50 ms, or left to time out
        let asked = tokio::time::timeout(wait, wpa.request("STATUS", &mut buf)).await;
        assert!(!matches!(asked, Ok(Ok(_))));
        fake.send_event("wpa_state=COMPLETED\n");
        tokio::time::sleep(Duration::from_millis(200)).await;
        for _ in 0..2 {
            assert_eq!(
                wpa.request("PING", &mut buf).await.unwrap().as_str(),
                "PONG"
            );
        }
    }
}
