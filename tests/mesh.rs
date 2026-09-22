//! 802.11s mesh: the eight commands, and the two asymmetries in them.

mod support;

use ctrl_iface::mesh::{self, Peer};
use ctrl_iface::{Buf, Client, NetworkId};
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
fn an_interface_is_added_by_name_or_named_by_the_daemon() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("MESH_INTERFACE_ADD", "mesh0\n"),
            ("MESH_INTERFACE_ADD ifname=mesh7", "mesh7\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // Both forms exist in the dispatcher, and both answer the name - which
    // is the only way to learn the one the daemon picked
    assert_eq!(wpa.mesh_interface_add(None, &mut buf).unwrap(), "mesh0");
    assert_eq!(
        wpa.mesh_interface_add(Some("mesh7"), &mut buf).unwrap(),
        "mesh7"
    );
}

#[test]
fn a_mesh_is_joined_by_network_id_and_left_by_interface_name() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("MESH_INTERFACE_ADD", "mesh0\n"),
            ("MESH_GROUP_ADD 3", "OK\n"),
            ("MESH_GROUP_REMOVE mesh0", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let ifname = wpa.mesh_interface_add(None, &mut buf).unwrap().to_owned();
    // The one asymmetry in the pair: an id in, a name out
    wpa.mesh_group_add(NetworkId(3), &mut buf).unwrap();
    wpa.mesh_group_remove(&ifname, &mut buf).unwrap();
}

#[test]
fn a_network_that_is_not_a_mesh_is_refused_by_the_daemon() {
    let fake = FakeSupplicant::new("wlan0", replies(vec![("MESH_GROUP_ADD 1", "FAIL\n")])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // mode must be mesh and key_mgmt one of NONE, SAE or SAE-EXT-KEY; the
    // daemon says none of that, only FAIL
    assert!(wpa.mesh_group_add(NetworkId(1), &mut buf).is_err());
}

#[test]
fn a_peer_and_its_duration_are_separated_by_exactly_one_space() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("MESH_PEER_ADD 02:00:00:00:01:00", "OK\n"),
            ("MESH_PEER_ADD 02:00:00:00:01:00 duration=300", "OK\n"),
            ("MESH_PEER_REMOVE 02:00:00:00:01:00", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.mesh_peer_add("02:00:00:00:01:00", None, &mut buf)
        .unwrap();
    // The daemon finds " duration=" with its leading space and cuts the
    // command there, so the address comes first and one space follows it
    wpa.mesh_peer_add("02:00:00:00:01:00", Some(300), &mut buf)
        .unwrap();
    wpa.mesh_peer_remove("02:00:00:00:01:00", &mut buf).unwrap();
}

#[test]
fn a_link_probe_carries_an_optional_payload() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("MESH_LINK_PROBE 02:00:00:00:01:00", "OK\n"),
            ("MESH_LINK_PROBE 02:00:00:00:01:00 payload=deadbeef", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.mesh_link_probe("02:00:00:00:01:00", None, &mut buf)
        .unwrap();
    // An odd digit count is refused here rather than rounded down, which is
    // not what the frame classifier in MSCS does with one
    wpa.mesh_link_probe("02:00:00:00:01:00", Some("deadbeef"), &mut buf)
        .unwrap();
}

#[test]
fn the_sae_cache_round_trips_one_peer_or_all_of_them() {
    let entry = "02:00:00:00:01:00 00112233445566778899aabbccddeeff \
                 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f 43200";
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("MESH_PMKSA_GET any", entry),
            ("MESH_PMKSA_GET 02:00:00:00:01:00", entry),
            (
                "MESH_PMKSA_ADD 02:00:00:00:01:00 00112233445566778899aabbccddeeff \
                 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f 43200",
                "OK\n",
            ),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let all = wpa.mesh_pmksa_get(Peer::Any, &mut buf).unwrap().to_owned();
    let one = wpa
        .mesh_pmksa_get(Peer::Address("02:00:00:00:01:00"), &mut buf)
        .unwrap();
    assert_eq!(all, one);

    // The text goes back verbatim, so a key crosses a restart without this
    // crate ever reading it
    wpa.mesh_pmksa_add(&all, &mut buf).unwrap();
}

#[test]
fn a_daemon_without_the_external_cache_answers_unknown_command() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![("MESH_PMKSA_GET any", "UNKNOWN COMMAND\n")]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // These two need CONFIG_PMKSA_CACHE_EXTERNAL on top of CONFIG_MESH, so
    // a daemon can answer the other six and not these - which is a build
    // this crate cannot use rather than a request the daemon declined
    assert!(matches!(
        wpa.mesh_pmksa_get(Peer::Any, &mut buf),
        Err(ctrl_iface::Error::UnknownCommand { .. })
    ));
}

#[test]
fn the_free_functions_and_the_methods_build_the_same_text() {
    use ctrl_iface::Command;

    assert_eq!(mesh::interface_add(None).to_command(), "MESH_INTERFACE_ADD");
    assert_eq!(
        mesh::group_add(NetworkId(0)).to_command(),
        "MESH_GROUP_ADD 0"
    );
    assert_eq!(
        mesh::pmksa_get(Peer::Any).to_command(),
        "MESH_PMKSA_GET any"
    );
}
