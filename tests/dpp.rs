//! DPP: the parameters the control interface will accept and then fail
//! silently over, and the commands built from them.

mod support;

use ctrl_iface::dpp::{self, hex_field, Params};
use ctrl_iface::{
    BootstrapId, Command, ConfiguratorId, Credential, DppConf, OperatingChannel, Psk, Ssid,
};
use support::{connect, replies, FakeSupplicant};

#[test]
fn a_frequency_becomes_the_channel_a_uri_advertises() {
    let channel = |mhz: u32| OperatingChannel::try_from(mhz).map(|c| c.to_string());

    assert_eq!(channel(2412).unwrap(), "81/1");
    assert_eq!(channel(2437).unwrap(), "81/6");
    assert_eq!(channel(2484).unwrap(), "82/14");
    assert_eq!(channel(5180).unwrap(), "115/36");
    assert_eq!(channel(5500).unwrap(), "121/100");
    // 6 GHz, on the 20 MHz grid from 5955
    assert_eq!(channel(5955).unwrap(), "131/1");
    assert_eq!(channel(5975).unwrap(), "131/5");
    // The one outside that grid, with a class of its own
    assert_eq!(channel(5935).unwrap(), "136/2");

    // Between the centres is not a channel a peer can announce on, so it is
    // refused rather than rounded to a neighbour nobody is listening on
    assert!(channel(5965).is_err());
    assert!(channel(2413).is_err());
    assert!(channel(1000).is_err());
}

#[test]
fn an_empty_field_is_refused_rather_than_sent() {
    // The daemon accepts an empty field and tears the exchange down later
    // with no event and no log line, which is the failure this prevents
    assert!(hex_field("").is_err());
    assert!(hex_field(Ssid::default().as_bytes()).is_err());
    assert_eq!(hex_field("example").unwrap(), "6578616d706c65");
}

#[test]
fn a_psk_is_a_derived_key_or_it_is_not_a_psk() {
    let key = "a".repeat(64);
    assert!(Psk::try_from(key.as_str()).is_ok());

    // A passphrase is not a key, whatever its length
    assert!(Psk::try_from("hunter2").is_err());
    assert!(Psk::try_from("z".repeat(64).as_str()).is_err());
    assert!(Psk::try_from("a".repeat(63).as_str()).is_err());
}

#[test]
fn the_network_to_hand_over_encodes_what_must_be_encoded() {
    let ssid = Ssid::try_from(&b"example"[..]).unwrap();

    let with_passphrase = Params::new()
        .network(
            DppConf::StaPskSae,
            &ssid,
            Credential::Passphrase("hunter2hunter2"),
        )
        .unwrap()
        .set("configurator", ConfiguratorId(1));
    assert_eq!(
        with_passphrase.as_str(),
        "conf=sta-psk-sae ssid=6578616d706c65 pass=68756e7465723268756e74657232 configurator=1"
    );

    // Only the passphrase is encoded; the key is hex already
    let key = Psk::try_from("f".repeat(64).as_str()).unwrap();
    let with_key = Params::new()
        .network(DppConf::StaPsk, &ssid, Credential::Psk(key))
        .unwrap();
    assert_eq!(
        with_key.as_str(),
        format!("conf=sta-psk ssid=6578616d706c65 psk={}", "f".repeat(64))
    );
}

#[test]
fn an_ssid_that_is_not_text_still_hex_encodes() {
    let ssid = Ssid::try_from(&[0xff, 0x00, 0xfe][..]).unwrap();
    let params = Params::new()
        .network(DppConf::ApSae, &ssid, Credential::Passphrase("secret12"))
        .unwrap();
    assert!(params.as_str().contains("ssid=ff00fe"));
}

#[test]
fn a_configurator_is_added_and_its_key_read_back() {
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            ("DPP_CONFIGURATOR_ADD", "2\n"),
            ("DPP_CONFIGURATOR_GET_KEY 2", "30570201010420...\n"),
            ("DPP_CONFIGURATOR_REMOVE 2", "OK\n"),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let id = wpa
        .send(dpp::configurator_add(&Params::new()), &mut buf)
        .unwrap();
    assert_eq!(id, ConfiguratorId(2));

    let key = wpa.send(dpp::configurator_get_key(id), &mut buf).unwrap();
    assert_eq!(key, "30570201010420...");

    wpa.send(dpp::configurator_remove(id), &mut buf).unwrap();
}

#[test]
fn a_refused_add_is_an_error_rather_than_an_id() {
    let fake =
        FakeSupplicant::new("wlan0", replies(vec![("DPP_CONFIGURATOR_ADD", "FAIL\n")])).unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    assert!(wpa
        .send(dpp::configurator_add(&Params::new()), &mut buf)
        .is_err());
}

#[test]
fn the_onboarding_commands_read_as_the_daemon_documents_them() {
    let ssid = Ssid::try_from(&b"example"[..]).unwrap();
    let channel = OperatingChannel::try_from(2412).unwrap();

    let bootstrap = Params::new()
        .set("type", "qrcode")
        .set("mac", "001122334455")
        .set("chan", channel);
    let fake = FakeSupplicant::new(
        "wlan0",
        replies(vec![
            (
                "DPP_BOOTSTRAP_GEN type=qrcode mac=001122334455 chan=81/1",
                "1\n",
            ),
            (
                "DPP_BOOTSTRAP_GET_URI 1",
                "DPP:C:81/1;M:001122334455;K:MDkw...;;\n",
            ),
            ("DPP_LISTEN 2412", "OK\n"),
            ("DPP_STOP_LISTEN", "OK\n"),
            (
                "DPP_AUTH_INIT peer=1 conf=sta-sae ssid=6578616d706c65 pass=7365637265743132",
                "OK\n",
            ),
        ]),
    )
    .unwrap();
    let (mut wpa, mut buf) = connect(&fake);

    let id = wpa.send(dpp::bootstrap_gen(&bootstrap), &mut buf).unwrap();
    let uri = wpa.send(dpp::bootstrap_get_uri(id), &mut buf).unwrap();
    assert!(uri.starts_with("DPP:C:81/1;"));

    wpa.send(dpp::listen(2412, &Params::new()), &mut buf)
        .unwrap();
    wpa.send(dpp::stop_listen(), &mut buf).unwrap();

    let provision = Params::new()
        .set("peer", id)
        .network(DppConf::StaSae, &ssid, Credential::Passphrase("secret12"))
        .unwrap();
    wpa.send(dpp::auth_init(&provision), &mut buf).unwrap();

    assert_eq!(fake.received().len(), 5);
}

#[test]
fn the_pkex_code_is_written_last_because_it_eats_the_rest() {
    // wpas_dpp_pkex_add reads the code with os_strdup(pos + 6) - everything
    // after " code=" to the end of the command - so a parameter written
    // after it becomes part of the code, and the exchange then fails as a
    // code mismatch rather than as a malformed command. The code is an
    // argument here, so there is nowhere else to put it
    let params = Params::new().set("own", BootstrapId(3)).set("init", 1);
    assert_eq!(
        dpp::pkex_add(&params, "123456").to_command(),
        "DPP_PKEX_ADD own=3 init=1 code=123456"
    );
}

#[test]
fn a_pkex_code_may_carry_spaces_because_the_daemon_takes_them() {
    // Not a recommendation - it is what the parser does, and a code the
    // caller chose has to arrive as chosen
    let code = "two words";
    assert_eq!(
        dpp::pkex_add(&Params::new(), code).to_command(),
        "DPP_PKEX_ADD code=two words"
    );
}

#[test]
fn everything_of_a_kind_is_removed_with_a_star() {
    // The daemon outlives the process driving it, so a previous attempt's
    // bootstrap, configurator and code are all still there when the next
    // one starts. Each command compares its argument against "*" before
    // reading it as a number
    assert_eq!(
        dpp::bootstrap_remove(dpp::Only::All).to_command(),
        "DPP_BOOTSTRAP_REMOVE *"
    );
    assert_eq!(
        dpp::configurator_remove(dpp::Only::All).to_command(),
        "DPP_CONFIGURATOR_REMOVE *"
    );
    assert_eq!(
        dpp::pkex_remove(dpp::Only::All).to_command(),
        "DPP_PKEX_REMOVE *"
    );
}

#[test]
fn an_id_still_names_one_of_them() {
    assert_eq!(
        dpp::bootstrap_remove(BootstrapId(7)).to_command(),
        "DPP_BOOTSTRAP_REMOVE 7"
    );
}

#[test]
fn a_credential_is_not_printed_by_debugging_it() {
    // These types exist to carry a secret. A derived Debug would put one
    // wherever a caller logged a struct that happens to hold it, and the
    // whole point of passing a passphrase through the control interface is
    // that it goes to the daemon and nowhere else
    let psk = Psk::try_from("a".repeat(64).as_str()).unwrap();
    assert_eq!(format!("{psk:?}"), "Psk(<redacted>)");
    assert_eq!(
        psk.to_string(),
        "a".repeat(64),
        "the wire form is unchanged"
    );

    assert_eq!(
        format!("{:?}", Credential::Passphrase("hunter2hunter2")),
        "Passphrase(<redacted>)"
    );

    let ssid = Ssid::try_from(&b"home"[..]).unwrap();
    let params = Params::new()
        .set("peer", 3)
        .network(
            DppConf::StaPskSae,
            &ssid,
            Credential::Passphrase("hunter2hunter2"),
        )
        .unwrap();
    let printed = format!("{params:?}");
    assert!(
        !printed.contains(&hex_field("hunter2hunter2").unwrap()),
        "{printed}"
    );
    assert!(printed.contains("pass=<redacted>"), "{printed}");
    // the keys are still there, or it would be no use for debugging
    assert!(printed.contains("peer=3") && printed.contains("conf=sta-psk-sae"));
    // and the wire form still carries it
    assert!(params
        .as_str()
        .contains(&hex_field("hunter2hunter2").unwrap()));
}

#[test]
fn every_dpp_command_is_the_verb_the_daemon_matches() {
    // The rule this file exists for: assert the exact command text. Most of
    // these parsers answer a bare FAIL that says nothing about which of
    // thirty parameters was wrong, so a verb spelt wrong here is a silent
    // failure on hardware and nowhere else
    let params = Params::new().set("own", BootstrapId(1));
    let text = |command: &dyn Fn() -> String| command();

    assert_eq!(
        text(&|| dpp::stop_listen().to_command().into_owned()),
        "DPP_STOP_LISTEN"
    );
    assert_eq!(
        text(&|| dpp::stop_chirp().to_command().into_owned()),
        "DPP_STOP_CHIRP"
    );
    assert_eq!(
        text(&|| dpp::controller_stop().to_command().into_owned()),
        "DPP_CONTROLLER_STOP"
    );
    assert_eq!(
        dpp::chirp(&params).to_command(),
        "DPP_CHIRP own=1",
        "the example's announce role sends this"
    );
    assert_eq!(
        dpp::push_button(&Params::new()).to_command(),
        "DPP_PUSH_BUTTON"
    );
    assert_eq!(
        dpp::controller_start(&Params::new()).to_command(),
        "DPP_CONTROLLER_START"
    );
    assert_eq!(dpp::ca_set(&params).to_command(), "DPP_CA_SET own=1");
    assert_eq!(dpp::conf_set(&params).to_command(), "DPP_CONF_SET own=1");
    assert_eq!(
        dpp::configurator_sign(&params).to_command(),
        "DPP_CONFIGURATOR_SIGN own=1"
    );
}

#[test]
fn a_uri_reaches_the_daemon_whichever_way_it_was_read() {
    // Four commands for one job, because where the URI came from decides
    // what the daemon does with it: a scanned QR is a peer to authenticate,
    // an NFC handover is half of an exchange already under way
    let uri = "DPP:C:81/6;M:020000000100;K:MDkw;;";
    assert_eq!(dpp::qr_code(uri).to_command(), format!("DPP_QR_CODE {uri}"));
    assert_eq!(dpp::nfc_uri(uri).to_command(), format!("DPP_NFC_URI {uri}"));
    assert_eq!(
        dpp::nfc_handover_req(uri).to_command(),
        format!("DPP_NFC_HANDOVER_REQ {uri}")
    );
    assert_eq!(
        dpp::nfc_handover_sel(uri).to_command(),
        format!("DPP_NFC_HANDOVER_SEL {uri}")
    );
}

#[test]
fn an_entry_is_read_back_and_written_to_by_id() {
    let id = BootstrapId(4);
    assert_eq!(dpp::bootstrap_info(id).to_command(), "DPP_BOOTSTRAP_INFO 4");
    assert_eq!(
        dpp::bootstrap_set(id, &Params::new().set("conf", "sta-psk")).to_command(),
        "DPP_BOOTSTRAP_SET 4 conf=sta-psk"
    );
    assert_eq!(
        dpp::configurator_set(ConfiguratorId(2), &Params::new().set("conf", "sta-sae"))
            .to_command(),
        "DPP_CONFIGURATOR_SET 2 conf=sta-sae"
    );
    assert_eq!(
        dpp::configurator_get_key(ConfiguratorId(2)).to_command(),
        "DPP_CONFIGURATOR_GET_KEY 2"
    );
}

#[test]
fn the_pass_through_commands_are_sent_as_written() {
    // Arguments rather than parameters: these three take shapes that have
    // not settled upstream, and a builder frozen against a moving target
    // would be wrong more often than it helped
    assert_eq!(
        dpp::reconfig("1 iter=5").to_command(),
        "DPP_RECONFIG 1 iter=5"
    );
    assert_eq!(
        dpp::relay_add_controller("192.0.2.1 hash").to_command(),
        "DPP_RELAY_ADD_CONTROLLER 192.0.2.1 hash"
    );
    assert_eq!(
        dpp::relay_remove_controller("192.0.2.1").to_command(),
        "DPP_RELAY_REMOVE_CONTROLLER 192.0.2.1"
    );
}

#[test]
fn a_value_that_carries_no_bytes_is_refused_rather_than_sent_empty() {
    // The daemon takes `ssid=` with nothing after it and fails the exchange
    // later, with no event and no log line
    assert!(hex_field("").is_err());
    assert_eq!(hex_field("home").unwrap(), "686f6d65");
}
