//! DPP (Wi-Fi Easy Connect): the parameter vocabulary, and what has to be
//! right before a command is sent.
//!
//! The control interface reports almost none of this. A DPP command with an
//! empty or unencoded field is accepted, and the exchange is built and torn
//! down later with no event and no log line to say why - so the types here
//! refuse what the daemon would take and then fail silently over.

use crate::command::{GetVars, Ok_, ReturnsId, ReturnsText};
use crate::error::Result;
use crate::id::{BootstrapId, ConfiguratorId, PkexId};
use crate::ssid::Ssid;
use core::fmt;

/// The kind of network a Configurator hands to an Enrollee - the `conf=`
/// parameter of `DPP_CONFIGURATOR_PARAMS` and `DPP_PKEX_ADD`.
///
/// The choice decides which AKMs the provisioned network offers, and a wrong
/// one is not reported anywhere: an Enrollee given [`DppConf::StaPsk`] simply
/// associates over WPA2 against an access point that would have offered SAE,
/// and stays there, because a stored network is never rewritten.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DppConf {
    /// A station, WPA2 only.
    StaPsk,
    /// A station, WPA3 only.
    StaSae,
    /// A station offering both, for an access point in transition mode - and
    /// for one that is not, since the Enrollee uses whichever is offered.
    StaPskSae,
    /// A station, DPP AKM.
    StaDpp,
    /// A station, DPP and SAE.
    StaSaeDpp,
    /// A station, all three.
    StaPskSaeDpp,
    /// A station, 802.1X.
    StaDot1x,
    /// An access point, WPA2.
    ApPsk,
    /// An access point, WPA3.
    ApSae,
    /// An access point in transition mode.
    ApPskSae,
    /// An access point, DPP AKM.
    ApDpp,
}

impl DppConf {
    /// The value as the daemon spells it.
    pub fn as_str(&self) -> &'static str {
        match self {
            DppConf::StaPsk => "sta-psk",
            DppConf::StaSae => "sta-sae",
            DppConf::StaPskSae => "sta-psk-sae",
            DppConf::StaDpp => "sta-dpp",
            DppConf::StaSaeDpp => "sta-sae-dpp",
            DppConf::StaPskSaeDpp => "sta-psk-sae-dpp",
            DppConf::StaDot1x => "sta-dot1x",
            DppConf::ApPsk => "ap-psk",
            DppConf::ApSae => "ap-sae",
            DppConf::ApPskSae => "ap-psk-sae",
            DppConf::ApDpp => "ap-dpp",
        }
    }
}

impl fmt::Display for DppConf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A field this crate refuses to send empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a DPP field cannot be empty; the daemon accepts one and then fails silently")]
pub struct Empty;

/// A 256-bit key, as the `psk=` parameter and the `psk` network variable
/// carry it: 64 hex characters.
///
/// Its own type because a passphrase and a derived key are not
/// interchangeable. SAE derives its key from the password, so a passphrase
/// can serve WPA2 and WPA3 while a derived key can only ever serve WPA2 - and
/// only the passphrase is hex-encoded, the key being hex already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Psk([u8; 64]);

/// A value offered as a raw key that is not one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a psk is 64 hex characters; pass a passphrase as a passphrase")]
pub struct NotAPsk;

impl<'a> TryFrom<&'a str> for Psk {
    type Error = NotAPsk;

    fn try_from(text: &'a str) -> Result<Self, NotAPsk> {
        if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(NotAPsk);
        }
        let mut octets = [0u8; 64];
        octets.copy_from_slice(text.as_bytes());
        Ok(Psk(octets))
    }
}

impl fmt::Display for Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // ASCII hex by construction
        f.write_str(core::str::from_utf8(&self.0).unwrap_or_default())
    }
}

/// The secret a Configurator hands over.
///
/// A sum type rather than two optional arguments, because exactly one of them
/// is right: supplying both, neither, or a key where a passphrase belongs is
/// the mistake this prevents - and in the Python this crate follows, it could
/// only be caught at run time.
#[derive(Debug, Clone, Copy)]
pub enum Credential<'a> {
    /// A passphrase, hex-encoded on the way out.
    Passphrase(&'a str),
    /// A derived 256-bit key, already hex.
    Psk(Psk),
}

/// Hex-encode a value the way DPP carries SSIDs and passphrases.
///
/// Not a convenience. The control interface takes these fields as hex, and
/// supplying anything else fails silently in the worst way: the command is
/// accepted, and the exchange is torn down later with nothing said.
pub fn hex_field(value: impl AsRef<[u8]>) -> Result<String, Empty> {
    let bytes = value.as_ref();
    if bytes.is_empty() {
        return Err(Empty);
    }
    Ok(hex::encode(bytes))
}

/// The global operating classes for 5 GHz, as (class, first channel, last).
///
/// Only the global classes are listed. A bootstrapping URI is read by whatever
/// scans it, which may be in another regulatory domain, so a class that means
/// different things in different places would be worse than none.
const FIVE_GHZ: [(u16, u16, u16); 4] = [
    (115, 36, 48),
    (118, 52, 64),
    (121, 100, 144),
    (125, 149, 177),
];

/// The channel a DPP bootstrapping URI advertises, as `operating-class/channel`.
///
/// A peer announces itself on the channel its own URI names, so a listener
/// anywhere else hears nothing at all - a failure indistinguishable from a
/// peer that never announced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatingChannel {
    /// The global operating class.
    pub class: u16,
    /// The channel number within it.
    pub channel: u16,
}

/// A frequency with no global operating class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{0} MHz is not a channel a peer can announce on")]
pub struct NoSuchChannel(pub u32);

impl TryFrom<u32> for OperatingChannel {
    type Error = NoSuchChannel;

    /// From a frequency in MHz.
    fn try_from(frequency: u32) -> Result<Self, NoSuchChannel> {
        let at = |class, channel| Ok(OperatingChannel { class, channel });
        if (2412..=2472).contains(&frequency) && (frequency - 2412) % 5 == 0 {
            return at(81, ((frequency - 2412) / 5 + 1) as u16);
        }
        if frequency == 2484 {
            return at(82, 14);
        }
        if (5180..=5885).contains(&frequency) && (frequency - 5180) % 5 == 0 {
            let channel = ((frequency - 5000) / 5) as u16;
            for (class, low, high) in FIVE_GHZ {
                if (low..=high).contains(&channel) {
                    return at(class, channel);
                }
            }
        }
        // 6 GHz: class 131 holds the 20 MHz primaries, channels 1, 5, 9 ...
        // 233 on a 20 MHz grid from 5955. A frequency between those centres
        // is not a channel a peer can announce on, so it is refused rather
        // than rounded. 5935 sits outside the grid and has a class of its own
        if frequency == 5935 {
            return at(136, 2);
        }
        if (5955..=7115).contains(&frequency) && (frequency - 5955) % 20 == 0 {
            return at(131, ((frequency - 5950) / 5) as u16);
        }
        Err(NoSuchChannel(frequency))
    }
}

impl fmt::Display for OperatingChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.class, self.channel)
    }
}

/// The `key=value` parameters most DPP commands take.
///
/// Values are used verbatim: a key, an SSID hexdump or a passphrase hexdump
/// means exactly what its bytes say, and quoting or case-folding one would
/// corrupt it.
#[derive(Debug, Clone, Default)]
pub struct Params(String);

impl Params {
    /// No parameters.
    pub fn new() -> Self {
        Params::default()
    }

    /// Add one parameter.
    pub fn set(mut self, key: &str, value: impl fmt::Display) -> Self {
        if !self.0.is_empty() {
            self.0.push(' ');
        }
        self.0.push_str(key);
        self.0.push('=');
        let _ = fmt::Write::write_fmt(&mut self.0, format_args!("{value}"));
        self
    }

    /// Add one parameter if there is a value for it.
    pub fn maybe(self, key: &str, value: Option<impl fmt::Display>) -> Self {
        match value {
            Some(value) => self.set(key, value),
            None => self,
        }
    }

    /// Describe the network to hand over: `conf=`, `ssid=` and the secret.
    ///
    /// The three parameters easiest to get wrong, and the ones the control
    /// interface says nothing about.
    pub fn network(
        self,
        conf: DppConf,
        ssid: &Ssid,
        credential: Credential<'_>,
    ) -> Result<Self, Empty> {
        let params = self
            .set("conf", conf)
            .set("ssid", hex_field(ssid.as_bytes())?);
        Ok(match credential {
            // Only the passphrase is encoded; the key is hex already
            Credential::Passphrase(pass) => params.set("pass", hex_field(pass)?),
            Credential::Psk(psk) => params.set("psk", psk),
        })
    }

    /// The parameters as they go on the wire.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// True when nothing has been set.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The command text: a verb, then these parameters if there are any.
    pub fn command(&self, verb: &str) -> String {
        match self.0.is_empty() {
            true => verb.to_owned(),
            false => format!("{verb} {}", self.0),
        }
    }
}

impl fmt::Display for Params {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `DPP_CONFIGURATOR_PARAMS`, for answering a chirp: the same parameter
/// string, set as a global variable rather than sent with a command.
pub fn configurator_params_variable(params: &Params) -> &str {
    params.as_str()
}

/// Build the DPP commands, which are all a verb plus parameters.
macro_rules! dpp {
    ($($(#[$meta:meta])* $name:ident -> $out:ty = $verb:literal;)*) => {
        $(
            $(#[$meta])*
            pub fn $name(params: &Params) -> $out {
                <$out>::new(params.command($verb))
            }
        )*
    };
}

dpp! {
    /// `DPP_CONFIGURATOR_ADD` - create a Configurator, answering its id.
    configurator_add -> ReturnsId<ConfiguratorId> = "DPP_CONFIGURATOR_ADD";
    /// `DPP_CONFIGURATOR_SIGN` - sign a configuration for this device itself.
    configurator_sign -> Ok_ = "DPP_CONFIGURATOR_SIGN";
    /// `DPP_BOOTSTRAP_GEN` - generate a bootstrapping key, answering its id.
    bootstrap_gen -> ReturnsId<BootstrapId> = "DPP_BOOTSTRAP_GEN";
    /// `DPP_AUTH_INIT` - start an authentication exchange with a peer.
    auth_init -> Ok_ = "DPP_AUTH_INIT";
    /// `DPP_CHIRP` - announce presence, for an Enrollee with no Configurator
    /// in reach yet.
    chirp -> Ok_ = "DPP_CHIRP";
    /// `DPP_PUSH_BUTTON` - the push-button bootstrapping method.
    push_button -> Ok_ = "DPP_PUSH_BUTTON";
    /// `DPP_PKEX_ADD` - add a PKEX code exchange, answering its id.
    pkex_add -> ReturnsId<PkexId> = "DPP_PKEX_ADD";
    /// `DPP_CONTROLLER_START` - listen for DPP over TCP.
    controller_start -> Ok_ = "DPP_CONTROLLER_START";
    /// `DPP_CA_SET` - configure the certificate authority parameters.
    ca_set -> Ok_ = "DPP_CA_SET";
    /// `DPP_CONF_SET` - set the configuration to hand out.
    conf_set -> Ok_ = "DPP_CONF_SET";
}

/// `DPP_LISTEN <freq>` - wait for a peer on one channel.
pub fn listen(frequency: u32, params: &Params) -> Ok_ {
    Ok_(params.command(&format!("DPP_LISTEN {frequency}")))
}

/// `DPP_STOP_LISTEN`.
pub fn stop_listen() -> Ok_ {
    Ok_(String::from("DPP_STOP_LISTEN"))
}

/// `DPP_STOP_CHIRP`.
pub fn stop_chirp() -> Ok_ {
    Ok_(String::from("DPP_STOP_CHIRP"))
}

/// `DPP_CONTROLLER_STOP`.
pub fn controller_stop() -> Ok_ {
    Ok_(String::from("DPP_CONTROLLER_STOP"))
}

/// `DPP_CONFIGURATOR_GET_KEY <id>` - the Configurator's private key, for
/// storing and restoring it across restarts.
pub fn configurator_get_key(id: ConfiguratorId) -> ReturnsText {
    ReturnsText::new(format!("DPP_CONFIGURATOR_GET_KEY {id}"))
}

/// `DPP_CONFIGURATOR_SET <id>`.
pub fn configurator_set(id: ConfiguratorId, params: &Params) -> Ok_ {
    Ok_(params.command(&format!("DPP_CONFIGURATOR_SET {id}")))
}

/// `DPP_CONFIGURATOR_REMOVE <id>`.
pub fn configurator_remove(id: ConfiguratorId) -> Ok_ {
    Ok_(format!("DPP_CONFIGURATOR_REMOVE {id}"))
}

/// `DPP_BOOTSTRAP_GET_URI <id>` - the `DPP:` URI to publish, usually as a QR
/// code.
pub fn bootstrap_get_uri(id: BootstrapId) -> ReturnsText {
    ReturnsText::new(format!("DPP_BOOTSTRAP_GET_URI {id}"))
}

/// `DPP_BOOTSTRAP_INFO <id>`.
pub fn bootstrap_info(id: BootstrapId) -> GetVars {
    GetVars::new(format!("DPP_BOOTSTRAP_INFO {id}"))
}

/// `DPP_BOOTSTRAP_SET <id>`.
pub fn bootstrap_set(id: BootstrapId, params: &Params) -> Ok_ {
    Ok_(params.command(&format!("DPP_BOOTSTRAP_SET {id}")))
}

/// `DPP_BOOTSTRAP_REMOVE <id>`.
pub fn bootstrap_remove(id: BootstrapId) -> Ok_ {
    Ok_(format!("DPP_BOOTSTRAP_REMOVE {id}"))
}

/// `DPP_PKEX_REMOVE <id>`.
pub fn pkex_remove(id: PkexId) -> Ok_ {
    Ok_(format!("DPP_PKEX_REMOVE {id}"))
}

/// `DPP_QR_CODE <uri>` - hand over a URI read from a QR code, answering the
/// peer's bootstrapping id.
pub fn qr_code(uri: &str) -> ReturnsId<BootstrapId> {
    ReturnsId::new(format!("DPP_QR_CODE {uri}"))
}

/// `DPP_NFC_URI <uri>`.
pub fn nfc_uri(uri: &str) -> ReturnsId<BootstrapId> {
    ReturnsId::new(format!("DPP_NFC_URI {uri}"))
}

/// `DPP_NFC_HANDOVER_REQ <uri>`.
pub fn nfc_handover_req(uri: &str) -> ReturnsId<BootstrapId> {
    ReturnsId::new(format!("DPP_NFC_HANDOVER_REQ {uri}"))
}

/// `DPP_NFC_HANDOVER_SEL <uri>`.
pub fn nfc_handover_sel(uri: &str) -> ReturnsId<BootstrapId> {
    ReturnsId::new(format!("DPP_NFC_HANDOVER_SEL {uri}"))
}

/// `DPP_RECONFIG <arguments>` - wpa_supplicant's, for re-provisioning a
/// network the Configurator already knows.
pub fn reconfig(arguments: &str) -> Ok_ {
    Ok_(format!("DPP_RECONFIG {arguments}"))
}

/// `DPP_RELAY_ADD_CONTROLLER <arguments>` - hostapd's.
pub fn relay_add_controller(arguments: &str) -> Ok_ {
    Ok_(format!("DPP_RELAY_ADD_CONTROLLER {arguments}"))
}

/// `DPP_RELAY_REMOVE_CONTROLLER <arguments>` - hostapd's.
pub fn relay_remove_controller(arguments: &str) -> Ok_ {
    Ok_(format!("DPP_RELAY_REMOVE_CONTROLLER {arguments}"))
}

/// `DPP-TX`: a DPP frame went out to a peer.
///
/// `dst` names the peer - the address a monitor keys an exchange on - and
/// `type` is the frame number in DPP's public-action vocabulary: 11 a
/// Configuration Result, 12 a Connection Status, 18 a PKEX Exchange Request.
#[derive(Debug, Clone, Copy)]
pub struct DppTx<'a>(crate::event::Variables<'a>);

impl<'a> crate::event::View<'a> for DppTx<'a> {
    const NAME: &'static str = "DPP-TX";

    fn from_variables(variables: crate::event::Variables<'a>) -> Self {
        DppTx(variables)
    }
}

impl<'a> DppTx<'a> {
    /// The peer.
    pub fn dst(&self) -> Option<&'a str> {
        self.0.get("dst")
    }

    /// MHz.
    pub fn frequency(&self) -> Option<u32> {
        self.0.get("freq").and_then(|v| v.parse().ok())
    }

    /// The DPP frame type number.
    pub fn frame_type(&self) -> Option<u32> {
        self.0.get("type").and_then(|v| v.parse().ok())
    }
}

/// `DPP-TX-STATUS`: what became of that frame on the air.
#[derive(Debug, Clone, Copy)]
pub struct DppTxStatus<'a>(crate::event::Variables<'a>);

impl<'a> crate::event::View<'a> for DppTxStatus<'a> {
    const NAME: &'static str = "DPP-TX-STATUS";

    fn from_variables(variables: crate::event::Variables<'a>) -> Self {
        DppTxStatus(variables)
    }
}

impl<'a> DppTxStatus<'a> {
    /// The peer.
    pub fn dst(&self) -> Option<&'a str> {
        self.0.get("dst")
    }

    /// `SUCCESS`, `no-ACK` or `FAILED`, as the daemon spells them.
    pub fn result(&self) -> Option<&'a str> {
        self.0.get("result")
    }

    /// True when the peer acknowledged the frame.
    pub fn acknowledged(&self) -> bool {
        self.result() == Some("SUCCESS")
    }
}
