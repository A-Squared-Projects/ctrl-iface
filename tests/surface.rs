//! Every command method the family tests do not reach.
//!
//! The rule in `CLAUDE.md` is to assert the exact command text, because
//! most of these parsers answer a bare `FAIL` that says nothing about what
//! was wrong. These are the methods no other test called, so a verb spelt
//! wrong in one of them would have been a failure on hardware and nowhere
//! else. One assertion each, against a fake that records what it received.

mod support;

use ctrl_iface::command::AddInterface;
use ctrl_iface::hostapd::{VendorCommand, WpsConfig};
use ctrl_iface::{Buf, Client, FreqRange, Hostapd, NetworkId};
use std::time::Duration;
use support::{replies, FakeSupplicant};

#[test]
fn the_shared_commands_reach_both_daemons_as_written() {
    let sent = [
        ("MIB", "dot11RSNAOptionImplemented=TRUE\n"),
        ("PMKSA", "Index / AA / PMKID\n"),
        ("INTERFACE_LIST", "wlan0\n"),
        ("STA 02:00:00:00:02:00", "02:00:00:00:02:00\nflags=[AUTH]\n"),
        ("TERMINATE", "OK\n"),
        ("DRIVER_FLAGS2", "0000000000000001\n"),
    ];
    let fake = FakeSupplicant::new("wlan0", replies(sent.to_vec())).unwrap();
    let (mut wpa, mut buf) = support::connect(&fake);

    wpa.mib(&mut buf).unwrap();
    wpa.pmksa(&mut buf).unwrap();
    wpa.interface_list(&mut buf).unwrap();
    wpa.station("02:00:00:00:02:00", &mut buf).unwrap();
    wpa.terminate(&mut buf).unwrap();
    wpa.driver_flags2(&mut buf).unwrap();

    assert_eq!(
        fake.received(),
        [
            "MIB",
            "PMKSA",
            "INTERFACE_LIST",
            "STA 02:00:00:00:02:00",
            "TERMINATE",
            "DRIVER_FLAGS2",
        ]
    );
}

#[test]
fn the_supplicant_only_commands_reach_the_daemon_as_written() {
    let sent = [
        ("INTERFACES", "wlan0\n"),
        ("STATUS-VERBOSE", "wpa_state=COMPLETED\n"),
        ("LIST_NETWORKS", "network id / ssid / bssid / flags\n"),
        ("P2P_PEER 02:00:00:00:03:00", "02:00:00:00:03:00\n"),
        ("DISABLE_NETWORK 2", "OK\n"),
        ("REMOVE_NETWORK all", "OK\n"),
        ("REMOVE_CRED all", "OK\n"),
        ("PREAUTH 02:00:00:00:01:00", "OK\n"),
        ("REASSOCIATE", "OK\n"),
        ("RECONFIGURE", "OK\n"),
        ("LOGON", "OK\n"),
        ("LOGOFF", "OK\n"),
        ("INTERFACE_ADD wlan1", "OK\n"),
        ("INTERFACE_REMOVE wlan1", "OK\n"),
        ("INTERWORKING_SELECT auto freq=2412", "OK\n"),
    ];
    let fake = FakeSupplicant::new("wlan0", replies(sent.to_vec())).unwrap();
    let (mut wpa, mut buf) = support::connect(&fake);

    wpa.interfaces(&mut buf).unwrap();
    wpa.status_verbose(&mut buf).unwrap();
    wpa.list_networks(&mut buf).unwrap();
    wpa.p2p_peer("02:00:00:00:03:00", &mut buf).unwrap();
    wpa.disable_network(NetworkId(2), &mut buf).unwrap();
    wpa.remove_all_networks(&mut buf).unwrap();
    wpa.remove_all_creds(&mut buf).unwrap();
    wpa.preauth("02:00:00:00:01:00", &mut buf).unwrap();
    wpa.reassociate(&mut buf).unwrap();
    wpa.reconfigure(&mut buf).unwrap();
    wpa.logon(&mut buf).unwrap();
    wpa.logoff(&mut buf).unwrap();
    wpa.add_interface(AddInterface::new("wlan1"), &mut buf)
        .unwrap();
    wpa.remove_interface("wlan1", &mut buf).unwrap();
    wpa.interworking_select(true, &[FreqRange::at(2412)], &mut buf)
        .unwrap();

    let received = fake.received();
    for (command, _) in sent {
        assert!(
            received.iter().any(|r| r == command),
            "{command} never sent"
        );
    }
}

#[test]
fn the_hostapd_only_commands_reach_the_daemon_as_written() {
    let sent = [
        ("GET_CONFIG", "bssid=02:00:00:00:01:00\n"),
        ("WPS_GET_STATUS", "PBC Status: Disabled\n"),
        ("TRACK_STA_LIST", "02:00:00:00:04:00\n"),
        ("DUMP_BEACON", "8000\n"),
        ("SIGNATURE 02:00:00:00:02:00", "wifi4|probe:0000\n"),
        ("GET_RXKHS", "r0kh=ff:ff:ff:ff:ff:ff * 00\n"),
        ("AFC_GET_REQUEST", "{}\n"),
        ("AFC_GET_RESPONSE", "{}\n"),
        ("REQ_BEACON 02:00:00:00:02:00 51000000", "3\n"),
        ("RELOAD_RXKHS", "OK\n"),
        ("ENABLE_MLD", "OK\n"),
        ("DISABLE_MLD", "OK\n"),
        ("CLOSE_LOG", "OK\n"),
        ("AFC_SEND_REQUEST", "OK\n"),
        ("NOTIFY_CW_CHANGE 1", "OK\n"),
        ("COLOR_CHANGE 7", "OK\n"),
        ("SET_QOS_MAP_SET 22,6,8,15", "OK\n"),
        ("SEND_QOS_MAP_CONF 02:00:00:00:02:00", "OK\n"),
        ("COLOC_INTF_REQ 02:00:00:00:02:00 1 5", "OK\n"),
        ("SAE_PASSWORD_BIND 02:00:00:00:02:00 1", "OK\n"),
        ("DSCP_POLICY add policy_id=1", "OK\n"),
        ("SEND_UNSOLICITED_DSCP_REQ 02:00:00:00:02:00", "OK\n"),
        ("DAC_REQUEST enroll", "OK\n"),
        ("VENDOR 1a11fe 13", "00\n"),
        ("WPS_CONFIG 6578 WPA2PSK CCMP 68756e74657232", "OK\n"),
    ];
    let fake = FakeSupplicant::new("wlan0", replies(sent.to_vec())).unwrap();
    let client = Client::builder()
        .timeout(Duration::from_millis(500))
        .open_path(fake.path())
        .expect("connect to the fake");
    let mut ap = Hostapd::from_client(client);
    let mut buf = Buf::new();

    ap.get_config(&mut buf).unwrap();
    ap.wps_get_status(&mut buf).unwrap();
    ap.track_sta_list(&mut buf).unwrap();
    ap.dump_beacon(&mut buf).unwrap();
    ap.signature("02:00:00:00:02:00", &mut buf).unwrap();
    ap.get_rxkhs(&mut buf).unwrap();
    ap.afc_get_request(&mut buf).unwrap();
    ap.afc_get_response(&mut buf).unwrap();
    ap.req_beacon("02:00:00:00:02:00", "51000000", &mut buf)
        .unwrap();
    ap.reload_rxkhs(&mut buf).unwrap();
    ap.enable_mld(&mut buf).unwrap();
    ap.disable_mld(&mut buf).unwrap();
    ap.close_log(&mut buf).unwrap();
    ap.afc_send_request(&mut buf).unwrap();
    ap.notify_cw_change(1, &mut buf).unwrap();
    ap.color_change(7, &mut buf).unwrap();
    ap.set_qos_map_set("22,6,8,15", &mut buf).unwrap();
    ap.send_qos_map_conf("02:00:00:00:02:00", &mut buf).unwrap();
    ap.coloc_intf_req("02:00:00:00:02:00", 1, 5, &mut buf)
        .unwrap();
    ap.sae_password_bind("02:00:00:00:02:00 1", &mut buf)
        .unwrap();
    ap.dscp_policy("add policy_id=1", &mut buf).unwrap();
    ap.send_unsolicited_dscp_req("02:00:00:00:02:00", &mut buf)
        .unwrap();
    ap.dac_request("enroll", &mut buf).unwrap();
    ap.vendor(
        VendorCommand {
            vendor_id: 0x1a11fe,
            subcommand: 13,
            data: None,
            nested: None,
        },
        &mut buf,
    )
    .unwrap();

    ap.wps_config(
        WpsConfig {
            ssid: "6578",
            auth: "WPA2PSK",
            encr: "CCMP",
            key: "68756e74657232",
        },
        &mut buf,
    )
    .unwrap();

    let received = fake.received();
    for (command, _) in sent {
        assert!(
            received.iter().any(|r| r == command),
            "{command} never sent"
        );
    }
}
