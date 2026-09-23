//! WPS: four nested build options, and the handful of replies that say more
//! than `OK` or `FAIL`.

mod support;

use ctrl_iface::wps::{
    self, ApPin, ApSettings, Format, Handover, PinCheck, PinCredentials, PushButtonTarget, Refusal,
    Role, Target,
};
use ctrl_iface::{Buf, Client, Error, NetworkId};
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
fn push_button_takes_a_bssid_a_peer_or_anything() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("WPS_PBC any", "OK\n"),
            ("WPS_PBC 02:00:00:00:01:00", "OK\n"),
            ("WPS_PBC p2p_dev_addr=02:00:00:00:02:00", "OK\n"),
            ("WPS_PBC any multi_ap=1", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.wps_pbc(PushButtonTarget::Any, None, &mut buf).unwrap();
    wpa.wps_pbc(PushButtonTarget::Bssid("02:00:00:00:01:00"), None, &mut buf)
        .unwrap();
    // A P2P device address is a case only this command has
    wpa.wps_pbc(
        PushButtonTarget::P2pDevice("02:00:00:00:02:00"),
        None,
        &mut buf,
    )
    .unwrap();
    wpa.wps_pbc(PushButtonTarget::Any, Some(1), &mut buf)
        .unwrap();
}

#[test]
fn an_overlap_is_the_specification_working_not_the_daemon_failing() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("WPS_PBC any", "FAIL-PBC-OVERLAP\n"),
            ("WPS_ER_PBC 1234", "FAIL-UNKNOWN-UUID\n"),
            ("WPS_ER_PBC 5678", "FAIL-NO-AP-SETTINGS\n"),
            ("WPS_CANCEL", "FAIL\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // Two buttons pressed at once cannot be told apart, so neither is
    // joined - and the remedy is to wait rather than to give up
    let error = wpa
        .wps_pbc(PushButtonTarget::Any, None, &mut buf)
        .unwrap_err();
    assert_eq!(Refusal::of(&error), Some(Refusal::PbcOverlap));

    let error = wpa.wps_er_pbc("1234", &mut buf).unwrap_err();
    assert_eq!(Refusal::of(&error), Some(Refusal::UnknownUuid));

    let error = wpa.wps_er_pbc("5678", &mut buf).unwrap_err();
    assert_eq!(Refusal::of(&error), Some(Refusal::NoApSettings));

    // A bare FAIL has no name to read
    let error = wpa.wps_cancel(&mut buf).unwrap_err();
    assert_eq!(Refusal::of(&error), None);
}

#[test]
fn a_pin_comes_back_whether_the_daemon_made_it_or_the_caller_did() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("WPS_PIN any", "48916542\n"),
            ("WPS_PIN 02:00:00:00:01:00 12345670", "12345670\n"),
            ("WPS_PIN any 12345670 120", "12345670\n"),
            ("WPS_PIN get", "30755982\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // Generated and answered with, so it can be read out at the AP
    assert_eq!(
        wpa.wps_pin(Target::Any, None, &mut buf).unwrap(),
        "48916542"
    );
    assert_eq!(
        wpa.wps_pin(
            Target::Bssid("02:00:00:00:01:00"),
            Some(PinCredentials {
                pin: "12345670",
                timeout: None
            }),
            &mut buf
        )
        .unwrap(),
        "12345670"
    );
    // The timeout is read only in access point mode
    wpa.wps_pin(
        Target::Any,
        Some(PinCredentials {
            pin: "12345670",
            timeout: Some(120),
        }),
        &mut buf,
    )
    .unwrap();
    // "get" starts nothing at all - a pure generator
    assert_eq!(wpa.wps_generate_pin(&mut buf).unwrap(), "30755982");
}

#[test]
fn a_bad_checksum_is_a_verdict_and_a_bad_length_is_a_failure() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("WPS_CHECK_PIN 1234-5670", "12345670\n"),
            ("WPS_CHECK_PIN 12345678", "FAIL-CHECKSUM\n"),
            ("WPS_CHECK_PIN 123", "FAIL\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // Everything that is not a digit is ignored, and the reply is the
    // digits alone
    assert_eq!(
        wpa.wps_check_pin("1234-5670", &mut buf).unwrap(),
        PinCheck::Valid("12345670")
    );
    // The command worked; this is its answer
    assert_eq!(
        wpa.wps_check_pin("12345678", &mut buf).unwrap(),
        PinCheck::BadChecksum
    );
    // A wrong length is the command failing, not a verdict
    assert!(matches!(
        wpa.wps_check_pin("123", &mut buf),
        Err(Error::Refused { .. })
    ));
}

#[test]
fn registrar_settings_go_in_all_together_or_not_at_all() {
    let settings = ApSettings {
        ssid: "6578616d706c65",
        auth: "WPA2PSK",
        encr: "CCMP",
        key: "70617373776f7264",
    };
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("WPS_REG 02:00:00:00:01:00 12345670", "OK\n"),
            (
                "WPS_REG 02:00:00:00:01:00 12345670 6578616d706c65 WPA2PSK CCMP \
                 70617373776f7264",
                "OK\n",
            ),
            (
                "WPS_ER_CONFIG 1234 12345670 6578616d706c65 WPA2PSK CCMP 70617373776f7264",
                "OK\n",
            ),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // Without them the Registrar learns the access point's own settings
    wpa.wps_reg("02:00:00:00:01:00", "12345670", None, &mut buf)
        .unwrap();
    wpa.wps_reg("02:00:00:00:01:00", "12345670", Some(settings), &mut buf)
        .unwrap();
    // Required here: there would be nothing to configure without them
    wpa.wps_er_config("1234", "12345670", settings, &mut buf)
        .unwrap();
}

#[test]
fn the_access_point_pin_answers_a_pin_except_when_disabling() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("WPS_AP_PIN disable", "OK\n"),
            ("WPS_AP_PIN random", "62094054\n"),
            ("WPS_AP_PIN random 600", "18830289\n"),
            ("WPS_AP_PIN get", "18830289\n"),
            ("WPS_AP_PIN set 12345670 300", "12345670\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    assert_eq!(wpa.wps_ap_pin(ApPin::Disable, &mut buf).unwrap(), "OK");
    assert_eq!(
        wpa.wps_ap_pin(ApPin::Random { timeout: None }, &mut buf)
            .unwrap(),
        "62094054"
    );
    wpa.wps_ap_pin(ApPin::Random { timeout: Some(600) }, &mut buf)
        .unwrap();
    assert_eq!(wpa.wps_ap_pin(ApPin::Get, &mut buf).unwrap(), "18830289");
    assert_eq!(
        wpa.wps_ap_pin(
            ApPin::Set {
                pin: "12345670",
                timeout: Some(300)
            },
            &mut buf
        )
        .unwrap(),
        "12345670"
    );
}

#[test]
fn the_nfc_commands_take_one_of_two_framings() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("WPS_NFC any", "OK\n"),
            ("WPS_NFC_CONFIG_TOKEN NDEF", "d20000\n"),
            ("WPS_NFC_TOKEN WPS", "100e0053\n"),
            ("WPS_NFC_TAG_READ d20000 freq=2412", "OK\n"),
            ("WPS_ER_NFC_CONFIG_TOKEN NDEF 1234", "D20000\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.wps_nfc(Target::Any, &mut buf).unwrap();
    wpa.wps_nfc_config_token(Format::Ndef, &mut buf).unwrap();
    wpa.wps_nfc_token(Format::Wps, &mut buf).unwrap();
    // " freq=" is found with its leading space, so the hexdump comes first
    wpa.wps_nfc_tag_read("d20000", Some(2412), &mut buf)
        .unwrap();
    wpa.wps_er_nfc_config_token(Format::Ndef, "1234", &mut buf)
        .unwrap();
}

#[test]
fn a_handover_names_its_kind_and_its_role_in_the_daemons_own_words() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("NFC_GET_HANDOVER_REQ NDEF WPS-CR", "d20000\n"),
            ("NFC_GET_HANDOVER_SEL NDEF WPS-CR 1234", "d20001\n"),
            (
                "NFC_REPORT_HANDOVER INIT WPS d20000 d20001 freq=2412",
                "OK\n",
            ),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.nfc_get_handover_req(Format::Ndef, Handover::WpsCr, &mut buf)
        .unwrap();
    // The WPS kinds are refused unless the framing is NDEF: a carrier
    // record only exists inside an NDEF message
    wpa.nfc_get_handover_sel(Format::Ndef, Handover::WpsCr, Some("1234"), &mut buf)
        .unwrap();
    // INIT and RESP, not the words the other commands use for the same idea
    assert_eq!(Role::Initiator.as_str(), "INIT");
    assert_eq!(Role::Responder.as_str(), "RESP");
    wpa.nfc_report_handover(
        Role::Initiator,
        Handover::Wps,
        "d20000",
        "d20001",
        Some(2412),
        &mut buf,
    )
    .unwrap();
}

#[test]
fn the_external_registrar_drives_an_access_point_it_does_not_own() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("WPS_ER_START", "OK\n"),
            ("WPS_ER_START 192.0.2.1", "OK\n"),
            ("WPS_ER_PIN any 12345670", "OK\n"),
            ("WPS_ER_PIN 1234 12345670 02:00:00:00:01:00", "OK\n"),
            ("WPS_ER_LEARN 1234 12345670", "OK\n"),
            ("WPS_ER_SET_CONFIG 1234 2", "OK\n"),
            ("WPS_ER_STOP", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    wpa.wps_er_start(None, &mut buf).unwrap();
    wpa.wps_er_start(Some("192.0.2.1"), &mut buf).unwrap();
    wpa.wps_er_pin("any", "12345670", None, &mut buf).unwrap();
    wpa.wps_er_pin("1234", "12345670", Some("02:00:00:00:01:00"), &mut buf)
        .unwrap();
    wpa.wps_er_learn("1234", "12345670", &mut buf).unwrap();
    wpa.wps_er_set_config("1234", NetworkId(2), &mut buf)
        .unwrap();
    wpa.wps_er_stop(&mut buf).unwrap();
}

#[test]
fn a_daemon_built_without_wps_says_so() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("WPS_PIN any", "UNKNOWN COMMAND\n"),
            ("WPS_ER_START", "UNKNOWN COMMAND\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    // Four build options nest here, so a daemon can answer some of these
    // and not others
    assert!(matches!(
        wpa.wps_pin(Target::Any, None, &mut buf),
        Err(Error::UnknownCommand { .. })
    ));
    assert!(matches!(
        wpa.wps_er_start(None, &mut buf),
        Err(Error::UnknownCommand { .. })
    ));
}

#[test]
fn the_free_functions_and_the_methods_build_the_same_text() {
    use ctrl_iface::Command;

    assert_eq!(wps::cancel().to_command(), "WPS_CANCEL");
    assert_eq!(wps::generate_pin().to_command(), "WPS_PIN get");
    assert_eq!(wps::check_pin("1234").to_command(), "WPS_CHECK_PIN 1234");
    assert_eq!(
        wps::ap_pin(ApPin::Disable).to_command(),
        "WPS_AP_PIN disable"
    );
}
