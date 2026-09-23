//! Acting as an access point: everything here is refused unless one is
//! running, so what a fake proves is the wire format and nothing more.

mod support;

use ctrl_iface::ap::{self, Acl, AclAction, ChannelSwitch, Eviction, ALL_STATIONS};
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
fn an_eviction_carries_the_same_options_either_way() {
    // Upstream parses DEAUTHENTICATE and DISASSOCIATE with the same
    // options in the same order; only the frame differs
    let eviction = Eviction::new("02:00:00:00:01:00").reason(3);
    assert_eq!(eviction.to_string(), "02:00:00:00:01:00 reason=3");

    let full = Eviction::new("02:00:00:00:01:00")
        .reason(3)
        .test(true)
        .p2p(1)
        .silent();
    assert_eq!(
        full.to_string(),
        "02:00:00:00:01:00 reason=3 test=1 p2p=1 tx=0"
    );
}

#[test]
fn the_broadcast_address_evicts_everyone() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("DEAUTHENTICATE ff:ff:ff:ff:ff:ff", "OK\n"),
            ("DISASSOCIATE 02:00:00:00:01:00 reason=8", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // The daemon checks the first octet's group bit and frees every station
    wpa.deauthenticate(Eviction::new(ALL_STATIONS), &mut buf)
        .unwrap();
    wpa.disassociate(Eviction::new("02:00:00:00:01:00").reason(8), &mut buf)
        .unwrap();
}

#[test]
fn the_acl_subcommands_are_upper_case() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("DENY_ACL ADD_MAC 02:00:00:00:01:00", "OK\n"),
            ("ACCEPT_ACL ADD_MAC 02:00:00:00:02:00 VLAN_ID=3", "OK\n"),
            ("ACCEPT_ACL DEL_MAC 02:00:00:00:02:00", "OK\n"),
            ("DENY_ACL CLEAR", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // Alone among the interface's argument vocabularies
    wpa.acl(Acl::Deny, AclAction::add("02:00:00:00:01:00"), &mut buf)
        .unwrap();
    // VLAN_ID= is found without a leading space, unlike every other field
    // in these commands
    wpa.acl(
        Acl::Accept,
        AclAction::Add {
            address: "02:00:00:00:02:00",
            vlan_id: Some(3),
        },
        &mut buf,
    )
    .unwrap();
    wpa.acl(
        Acl::Accept,
        AclAction::delete("02:00:00:00:02:00"),
        &mut buf,
    )
    .unwrap();
    wpa.acl(Acl::Deny, AclAction::Clear, &mut buf).unwrap();
}

#[test]
fn an_acl_is_read_back_as_addresses_and_vlans() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "ACCEPT_ACL SHOW",
                "02:00:00:00:01:00 VLAN_ID=0\n02:00:00:00:02:00 VLAN_ID=3\n",
            ),
            ("DENY_ACL SHOW", "\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let list = wpa.acl_show(Acl::Accept, &mut buf).unwrap();
    let rows: Vec<_> = list.iter().collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].address, "02:00:00:00:01:00");
    assert_eq!(rows[0].vlan_id, 0);
    assert_eq!(rows[1].vlan_id, 3);

    // An empty list is an empty reply, not a refusal
    assert_eq!(wpa.acl_show(Acl::Deny, &mut buf).unwrap().iter().count(), 0);
}

#[test]
fn a_channel_switch_counts_beacons_before_it_moves() {
    let switch = ChannelSwitch::new(5, 5180);
    assert_eq!(switch.to_string(), "5 5180");

    let full = ChannelSwitch::new(5, 5180)
        .center_freq1(5210)
        .bandwidth(80)
        .sec_channel_offset(1)
        .punct_bitmap(0)
        .block_tx()
        .ht()
        .vht();
    assert_eq!(
        full.to_string(),
        "5 5180 center_freq1=5210 bandwidth=80 sec_channel_offset=1 \
         punct_bitmap=0 blocktx ht vht"
    );
}

#[test]
fn eht_is_the_only_one_of_the_four_that_carries_another() {
    // The daemon sets he_enabled from " he" OR eht_enabled, and finds each
    // of the four by searching for its own token - so only this pairing is
    // implied
    let eht = ChannelSwitch::new(1, 5955).eht();
    assert!(eht.to_string().ends_with(" eht"));
    assert!(!eht.to_string().contains(" he "));

    let he = ChannelSwitch::new(1, 5955).he();
    assert!(he.to_string().ends_with(" he"));

    // " ht" is not found inside " vht" or " eht", so neither implies it
    let vht = ChannelSwitch::new(1, 5180).vht();
    assert!(!vht.to_string().contains(" ht"));
}

#[test]
fn the_bare_commands_reach_the_daemon_as_written() {
    let verbs = [
        "CHAN_SWITCH 5 5180 bandwidth=40 ht",
        "STOP_AP",
        "UPDATE_BEACON",
    ];
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(verbs.iter().map(|verb| (*verb, "OK\n")).collect()),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.chan_switch(ChannelSwitch::new(5, 5180).bandwidth(40).ht(), &mut buf)
        .unwrap();
    // Stops beaconing without removing the interface, so it can start again
    wpa.stop_ap(&mut buf).unwrap();
    wpa.update_beacon(&mut buf).unwrap();

    assert_eq!(fake.received(), verbs);
}

#[test]
fn a_device_not_running_an_access_point_refuses_all_of_it() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![("STOP_AP", "FAIL\n"), ("ACCEPT_ACL SHOW", "FAIL\n")]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // Present in the build but refused at run time, which is a different
    // thing from UNKNOWN COMMAND and reads as one
    assert!(matches!(
        wpa.stop_ap(&mut buf),
        Err(ctrl_iface::Error::Refused { .. })
    ));
    assert!(matches!(
        wpa.acl_show(Acl::Accept, &mut buf),
        Err(ctrl_iface::Error::Refused { .. })
    ));
}

#[test]
fn the_free_functions_and_the_methods_build_the_same_text() {
    assert_eq!(ap::stop().to_command(), "STOP_AP");
    assert_eq!(ap::update_beacon().to_command(), "UPDATE_BEACON");
    assert_eq!(ap::acl_show(Acl::Deny).to_command(), "DENY_ACL SHOW");
    assert_eq!(
        ap::channel_switch(ChannelSwitch::new(1, 2412)).to_command(),
        "CHAN_SWITCH 1 2412"
    );
}
