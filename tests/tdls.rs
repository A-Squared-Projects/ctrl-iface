//! TDLS: a direct link to another station on the same access point.

mod support;

use ctrl_iface::tdls::{self, ChannelSwitch, LinkStatus};
use ctrl_iface::{Buf, Client, Command};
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
fn the_wildcard_teardown_is_an_asterisk_not_all_or_any() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("TDLS_DISCOVER 02:00:00:00:01:00", "OK\n"),
            ("TDLS_SETUP 02:00:00:00:01:00", "OK\n"),
            ("TDLS_TEARDOWN 02:00:00:00:01:00", "OK\n"),
            ("TDLS_TEARDOWN *", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.tdls_discover("02:00:00:00:01:00", &mut buf).unwrap();
    wpa.tdls_setup("02:00:00:00:01:00", &mut buf).unwrap();
    wpa.tdls_teardown("02:00:00:00:01:00", &mut buf).unwrap();
    // Every other command in the interface spells this all or any
    wpa.tdls_teardown_all(&mut buf).unwrap();
}

#[test]
fn a_link_status_is_prose_behind_a_fixed_prefix() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "TDLS_LINK_STATUS 02:00:00:00:01:00",
                "TDLS link status: connected\n",
            ),
            (
                "TDLS_LINK_STATUS 02:00:00:00:02:00",
                "TDLS link status: peer does not exist\n",
            ),
            (
                "TDLS_LINK_STATUS 02:00:00:00:03:00",
                "TDLS link status: peer not connected\n",
            ),
            (
                "TDLS_LINK_STATUS 02:00:00:00:04:00",
                "TDLS link status: disabled\n",
            ),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let status = wpa.tdls_link_status("02:00:00:00:01:00", &mut buf).unwrap();
    assert_eq!(status.status(), LinkStatus::Connected);
    assert_eq!(status.text(), "connected");

    // "peer does not exist" is also what an address never heard of gives,
    // so it is not evidence a link went away
    assert_eq!(
        wpa.tdls_link_status("02:00:00:00:02:00", &mut buf)
            .unwrap()
            .status(),
        LinkStatus::NoSuchPeer
    );
    assert_eq!(
        wpa.tdls_link_status("02:00:00:00:03:00", &mut buf)
            .unwrap()
            .status(),
        LinkStatus::NotConnected
    );
    // Answered for any address, so one peer's answer is every peer's
    assert_eq!(
        wpa.tdls_link_status("02:00:00:00:04:00", &mut buf)
            .unwrap()
            .status(),
        LinkStatus::Disabled
    );
}

#[test]
fn a_reworded_status_is_kept_whole_rather_than_guessed_at() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![(
            "TDLS_LINK_STATUS 02:00:00:00:01:00",
            "TDLS link status: something new\n",
        )]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let status = wpa.tdls_link_status("02:00:00:00:01:00", &mut buf).unwrap();
    assert_eq!(status.status(), LinkStatus::Other("something new"));
}

#[test]
fn a_channel_switch_is_three_positional_fields_and_then_named_ones() {
    let switch = ChannelSwitch::new("02:00:00:00:01:00", 115, 5180);
    assert_eq!(switch.to_string(), "02:00:00:00:01:00 115 5180");

    let wide = switch
        .center_freq1(5210)
        .bandwidth(80)
        .sec_channel_offset(1)
        .ht()
        .vht();
    assert_eq!(
        wide.to_string(),
        "02:00:00:00:01:00 115 5180 center_freq1=5210 bandwidth=80 \
         sec_channel_offset=1 ht vht"
    );
}

#[test]
fn vht_does_not_imply_ht_because_the_daemon_looks_for_each_separately() {
    // os_strstr(pos, " ht") does not match inside " vht", so the two are
    // independent and both have to be written to be announced
    let only_vht = ChannelSwitch::new("02:00:00:00:01:00", 115, 5180).vht();
    assert!(only_vht.to_string().ends_with(" vht"));
    assert!(!only_vht.to_string().contains(" ht "));

    let only_ht = ChannelSwitch::new("02:00:00:00:01:00", 115, 5180).ht();
    assert!(only_ht.to_string().ends_with(" ht"));
}

#[test]
fn the_channel_switch_commands_reach_the_daemon_as_written() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "TDLS_CHAN_SWITCH 02:00:00:00:01:00 115 5180 bandwidth=40 ht",
                "OK\n",
            ),
            ("TDLS_CANCEL_CHAN_SWITCH 02:00:00:00:01:00", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.tdls_chan_switch(
        ChannelSwitch::new("02:00:00:00:01:00", 115, 5180)
            .bandwidth(40)
            .ht(),
        &mut buf,
    )
    .unwrap();
    wpa.tdls_cancel_chan_switch("02:00:00:00:01:00", &mut buf)
        .unwrap();
}

#[test]
fn a_daemon_without_external_setup_refuses_only_the_channel_switches() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("TDLS_SETUP 02:00:00:00:01:00", "OK\n"),
            ("TDLS_CANCEL_CHAN_SWITCH 02:00:00:00:01:00", "FAIL\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // The other four work with either setup mode; these two need
    // wpa_supplicant to be driving the exchange rather than the driver
    wpa.tdls_setup("02:00:00:00:01:00", &mut buf).unwrap();
    assert!(wpa
        .tdls_cancel_chan_switch("02:00:00:00:01:00", &mut buf)
        .is_err());
}

#[test]
fn the_free_functions_and_the_methods_build_the_same_text() {
    assert_eq!(tdls::teardown_all().to_command(), "TDLS_TEARDOWN *");
    assert_eq!(
        tdls::link_status("02:00:00:00:01:00").to_command(),
        "TDLS_LINK_STATUS 02:00:00:00:01:00"
    );
    assert_eq!(
        tdls::channel_switch(ChannelSwitch::new("02:00:00:00:01:00", 81, 2412)).to_command(),
        "TDLS_CHAN_SWITCH 02:00:00:00:01:00 81 2412"
    );
}
