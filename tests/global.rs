//! The global control socket: one connection, every interface.
//!
//! `IFNAME=<name>` is a router in front of the per-interface dispatcher,
//! not a command, so the tests here are about what the router does with a
//! reply before the wrapped command sees it.

mod support;

use ctrl_iface::hostapd::Hostapd;
use ctrl_iface::{Buf, Client};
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
fn the_prefix_carries_a_command_to_one_interface() {
    let fake = FakeSupplicant::new(
        "global",
        replies(vec![
            ("IFNAME=wlan0 STATUS", "wpa_state=COMPLETED\nfreq=2412\n"),
            ("IFNAME=wlan1 PING", "PONG\n"),
        ]),
    )
    .unwrap();
    let (mut client, mut buf) = connect(&fake);

    let status = client.interface("wlan0").status(&mut buf).unwrap();
    assert_eq!(status.vars().get("wpa_state"), Some("COMPLETED"));

    client.interface("wlan1").ping(&mut buf).unwrap();
}

#[test]
fn the_routers_refusal_is_not_the_interfaces_answer() {
    let fake = FakeSupplicant::new(
        "global",
        replies(vec![("IFNAME=wlan9 STATUS", "FAIL-NO-IFNAME-MATCH\n")]),
    )
    .unwrap();
    let (mut client, mut buf) = connect(&fake);

    // STATUS parses into variables, and a line with no `=` in it is a block
    // of no fields - so without the router reading its own refusal first,
    // this would come back as an empty status rather than an error
    match client.interface("wlan9").status(&mut buf) {
        Err(ctrl_iface::Error::Refused { command, reply }) => {
            assert_eq!(reply, "FAIL-NO-IFNAME-MATCH");
            assert_eq!(command, "IFNAME=wlan9 STATUS");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_name_goes_out_verbatim() {
    // The daemon splits the prefix at the first space, so a name carrying
    // one addresses what precedes it and pushes the rest into the command.
    // Nothing here second-guesses that: the name is sent as given, and the
    // daemon reports what it made of it
    let fake = FakeSupplicant::new(
        "global",
        replies(vec![("IFNAME=wlan0 extra DISCONNECT", "UNKNOWN COMMAND\n")]),
    )
    .unwrap();
    let (mut client, mut buf) = connect(&fake);

    match client.interface("wlan0 extra").disconnect(&mut buf) {
        Err(ctrl_iface::Error::UnknownCommand { command }) => {
            assert_eq!(command, "IFNAME=wlan0 extra DISCONNECT");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_raw_request_is_routed_too() {
    let fake = FakeSupplicant::new(
        "global",
        replies(vec![("IFNAME=wlan0 UNDOCUMENTED", "whatever\n")]),
    )
    .unwrap();
    let (mut client, mut buf) = connect(&fake);

    let reply = client
        .interface("wlan0")
        .request("UNDOCUMENTED", &mut buf)
        .unwrap();
    assert_eq!(reply.as_str(), "whatever");
}

#[test]
fn hostapd_routes_to_a_bss_by_the_same_prefix() {
    let fake = FakeSupplicant::new(
        "global",
        replies(vec![
            ("IFNAME=wlan0-1 STATUS", "state=ENABLED\n"),
            ("IFNAME=wlan0-2 STOP_AP", "OK\n"),
            ("IFNAME=wlan0-9 STATUS", "FAIL-NO-IFNAME-MATCH\n"),
        ]),
    )
    .unwrap();
    let client = Client::builder()
        .timeout(Duration::from_millis(500))
        .open_path(fake.path())
        .expect("connect to the fake");
    let mut ap = Hostapd::from_client(client);
    let mut buf = Buf::new();

    let status = ap.interface("wlan0-1").status(&mut buf).unwrap();
    assert_eq!(status.vars().get("state"), Some("ENABLED"));

    ap.interface("wlan0-2").stop_ap(&mut buf).unwrap();

    match ap.interface("wlan0-9").status(&mut buf) {
        Err(ctrl_iface::Error::Refused { reply, .. }) => {
            assert_eq!(reply, "FAIL-NO-IFNAME-MATCH")
        }
        other => panic!("{other:?}"),
    }
}
