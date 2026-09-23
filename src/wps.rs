//! Wi-Fi Protected Setup: push-button and PIN enrolment, NFC, and the
//! External Registrar.
//!
//! Four build options nested inside each other, so which of these a daemon
//! answers varies more than in any other family. `CONFIG_WPS` is the whole
//! module; `CONFIG_WPS_NFC` adds the NFC commands; `CONFIG_AP` adds
//! [`ap_pin`]; `CONFIG_WPS_ER` adds the `er_*` set, and
//! [`er_nfc_config_token`] needs both of the last two.
//!
//! ```no_run
//! use ctrl_iface::wps::{self, Target};
//! use ctrl_iface::{Buf, Client};
//!
//! let mut buf = Buf::new();
//! let mut wpa = Client::open("wlan0")?;
//! // The daemon generates a PIN and answers with it, so it can be read out
//! // to whoever is standing at the access point
//! let pin = wpa.send(wps::pin(Target::Any, None), &mut buf)?;
//! println!("{pin}");
//! # Ok::<(), ctrl_iface::Error>(())
//! ```

use crate::command::{read_text, Command, Ok_, ReturnsText};
use crate::error::{Error, Result};
use crate::id::NetworkId;
use core::fmt;
use std::borrow::Cow;

/// Which access point to enrol with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target<'a> {
    /// Whichever one is offering enrolment.
    Any,
    /// One in particular.
    Bssid(&'a str),
}

impl fmt::Display for Target<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Any => f.write_str("any"),
            Target::Bssid(bssid) => f.write_str(bssid),
        }
    }
}

/// Which access point to run push-button enrolment with.
///
/// One more case than [`Target`]: a P2P device address, which only this
/// command accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushButtonTarget<'a> {
    /// Whichever one has its button pressed.
    Any,
    /// One in particular.
    Bssid(&'a str),
    /// A P2P peer, by device address.
    P2pDevice(&'a str),
}

impl fmt::Display for PushButtonTarget<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PushButtonTarget::Any => f.write_str("any"),
            PushButtonTarget::Bssid(bssid) => f.write_str(bssid),
            PushButtonTarget::P2pDevice(address) => write!(f, "p2p_dev_addr={address}"),
        }
    }
}

/// `WPS_PBC [any|<bssid>|p2p_dev_addr=<addr>] [multi_ap=<n>]` - push-button
/// enrolment.
///
/// Answered `FAIL-PBC-OVERLAP` where more than one access point has its
/// button pressed, which is the specification working rather than the daemon
/// failing: two at once cannot be told apart, so neither is joined.
/// [`Refusal::of`] reads that back out of the error.
pub fn push_button(target: PushButtonTarget<'_>, multi_ap: Option<u8>) -> Ok_ {
    Ok_::new(match multi_ap {
        Some(profile) => format!("WPS_PBC {target} multi_ap={profile}"),
        None => format!("WPS_PBC {target}"),
    })
}

/// `WPS_PIN <any|<bssid>> [pin] [timeout]` - PIN enrolment, answering the
/// PIN.
///
/// Without a PIN the daemon generates one and answers with it, which is what
/// gets read out to whoever is at the access point. With one, it answers the
/// same PIN back, so the reply is the PIN either way.
///
/// The timeout is read only while this device is itself acting as an access
/// point, and ignored otherwise.
pub fn pin(target: Target<'_>, credentials: Option<PinCredentials<'_>>) -> ReturnsText {
    ReturnsText::new(match credentials {
        Some(PinCredentials {
            pin,
            timeout: Some(timeout),
        }) => format!("WPS_PIN {target} {pin} {timeout}"),
        Some(PinCredentials { pin, timeout: None }) => format!("WPS_PIN {target} {pin}"),
        None => format!("WPS_PIN {target}"),
    })
}

/// A PIN to enrol with, and how long to accept it for.
#[derive(Debug, Clone, Copy)]
pub struct PinCredentials<'a> {
    /// The PIN.
    pub pin: &'a str,
    /// Seconds to accept it for. Read only in access point mode.
    pub timeout: Option<u32>,
}

/// `WPS_PIN get` - generate a PIN without starting anything.
///
/// A pure generator: the daemon makes a valid eight-digit PIN, answers with
/// it and does nothing else, which is how a caller gets one to show before
/// deciding which access point to use it on.
pub fn generate_pin() -> ReturnsText {
    ReturnsText::new(String::from("WPS_PIN get"))
}

/// What `WPS_CHECK_PIN` made of a PIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinCheck<'a> {
    /// A usable PIN, with everything that is not a digit stripped out - the
    /// spaces and hyphens people write them with.
    Valid(&'a str),
    /// Eight digits whose last does not check out. A verdict rather than a
    /// failure: the command worked and this is its answer.
    BadChecksum,
}

/// `WPS_CHECK_PIN <pin>` - normalise and check a PIN.
#[derive(Debug, Clone)]
pub struct CheckPin(String);

impl Command for CheckPin {
    type Output<'a> = PinCheck<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.0)
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<PinCheck<'a>> {
        let text = reply.trim();
        // FAIL-CHECKSUM is what the daemon writes on success when the digits
        // do not check out; a bare FAIL is the length being wrong, which is
        // the command failing
        if text == "FAIL-CHECKSUM" {
            return Ok(PinCheck::BadChecksum);
        }
        Ok(PinCheck::Valid(read_text(&self.0, reply)?))
    }
}

/// `WPS_CHECK_PIN <pin>` - see [`CheckPin`].
///
/// Everything that is not a digit is ignored, so a PIN written `1234-5670`
/// checks the same as `12345670`, and the reply is the digits alone. Four or
/// eight digits; any other length is a refusal.
pub fn check_pin(pin: &str) -> CheckPin {
    CheckPin(format!("WPS_CHECK_PIN {pin}"))
}

/// `WPS_CANCEL` - stop enrolment in progress.
pub fn cancel() -> Ok_ {
    Ok_::new(String::from("WPS_CANCEL"))
}

/// New settings to write into an access point, as the Registrar.
///
/// All four together or none: the daemon reads them positionally and refuses
/// the command where it runs out of fields, so there is no way to set the
/// SSID alone.
#[derive(Debug, Clone, Copy)]
pub struct ApSettings<'a> {
    /// The SSID, as a hexdump.
    pub ssid: &'a str,
    /// The authentication type - `OPEN`, `WPAPSK`, `WPA2PSK` and the rest
    /// of the WPS vocabulary, which is not `key_mgmt`'s.
    pub auth: &'a str,
    /// The encryption type - `NONE`, `TKIP`, `CCMP`.
    pub encr: &'a str,
    /// The key, as a hexdump.
    pub key: &'a str,
}

impl fmt::Display for ApSettings<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {} {}", self.ssid, self.auth, self.encr, self.key)
    }
}

/// `WPS_REG <bssid> <pin> [<ssid> <auth> <encr> <key>]` - act as the
/// Registrar towards an access point.
///
/// The other direction from [`pin`]: this device holds the PIN the access
/// point displayed, and either learns that access point's settings or writes
/// new ones into it.
pub fn register(bssid: &str, pin: &str, settings: Option<ApSettings<'_>>) -> Ok_ {
    Ok_::new(match settings {
        Some(settings) => format!("WPS_REG {bssid} {pin} {settings}"),
        None => format!("WPS_REG {bssid} {pin}"),
    })
}

/// What [`ap_pin`] should do with this device's own access point PIN.
#[derive(Debug, Clone, Copy)]
pub enum ApPin<'a> {
    /// Stop accepting one. Answers `OK` where the rest answer a PIN.
    Disable,
    /// Generate one, for this many seconds. The daemon's own default is 300.
    Random {
        /// Seconds to accept it for.
        timeout: Option<u32>,
    },
    /// Report the one in force.
    Get,
    /// Use this one, for this many seconds.
    Set {
        /// The PIN.
        pin: &'a str,
        /// Seconds to accept it for.
        timeout: Option<u32>,
    },
}

impl fmt::Display for ApPin<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApPin::Disable => f.write_str("disable"),
            ApPin::Random {
                timeout: Some(timeout),
            } => write!(f, "random {timeout}"),
            ApPin::Random { timeout: None } => f.write_str("random"),
            ApPin::Get => f.write_str("get"),
            ApPin::Set {
                pin,
                timeout: Some(timeout),
            } => write!(f, "set {pin} {timeout}"),
            ApPin::Set { pin, timeout: None } => write!(f, "set {pin}"),
        }
    }
}

/// `WPS_AP_PIN <disable|random|get|set>` - this device's own access point
/// PIN.
///
/// Needs `CONFIG_AP`, and refused unless this device is actually running an
/// access point.
pub fn ap_pin(action: ApPin<'_>) -> ReturnsText {
    ReturnsText::new(format!("WPS_AP_PIN {action}"))
}

/// How an NFC message is framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// The bare WPS attribute, unwrapped.
    Wps,
    /// Wrapped in an NDEF record, which is what goes on a tag.
    Ndef,
}

impl Format {
    /// The name as the daemon spells it. It matches these two exactly.
    pub fn as_str(&self) -> &'static str {
        match self {
            Format::Wps => "WPS",
            Format::Ndef => "NDEF",
        }
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `WPS_NFC [any|<bssid>]` - enrol using a PIN carried over NFC.
pub fn nfc(target: Target<'_>) -> Ok_ {
    Ok_::new(format!("WPS_NFC {target}"))
}

/// `WPS_NFC_CONFIG_TOKEN <WPS|NDEF>` - this device's configuration as a
/// token to write to a tag, as a hexdump.
pub fn nfc_config_token(format: Format) -> ReturnsText {
    ReturnsText::new(format!("WPS_NFC_CONFIG_TOKEN {format}"))
}

/// `WPS_NFC_TOKEN <WPS|NDEF>` - this device's own password token, as a
/// hexdump.
pub fn nfc_token(format: Format) -> ReturnsText {
    ReturnsText::new(format!("WPS_NFC_TOKEN {format}"))
}

/// `WPS_NFC_TAG_READ <hexdump> [freq=<MHz>]` - hand the daemon what was read
/// off a tag.
///
/// An odd number of digits is refused. The frequency is found as
/// `" freq="` with its leading space, so the hexdump comes first.
pub fn nfc_tag_read(payload: &str, frequency: Option<u32>) -> Ok_ {
    Ok_::new(match frequency {
        Some(mhz) => format!("WPS_NFC_TAG_READ {payload} freq={mhz}"),
        None => format!("WPS_NFC_TAG_READ {payload}"),
    })
}

/// Which kind of connection handover message to build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handover {
    /// A WPS carrier record.
    Wps,
    /// A WPS connection handover record.
    WpsCr,
    /// A P2P connection handover record.
    P2pCr,
    /// The same, for writing to a tag.
    P2pCrTag,
}

impl Handover {
    /// The name as the daemon spells it.
    pub fn as_str(&self) -> &'static str {
        match self {
            Handover::Wps => "WPS",
            Handover::WpsCr => "WPS-CR",
            Handover::P2pCr => "P2P-CR",
            Handover::P2pCrTag => "P2P-CR-TAG",
        }
    }
}

/// `NFC_GET_HANDOVER_REQ <WPS|NDEF> <kind>` - build a handover request, as a
/// hexdump.
///
/// [`Handover::P2pCrTag`] is a select-only kind, so it is refused here.
pub fn nfc_get_handover_req(format: Format, kind: Handover) -> ReturnsText {
    ReturnsText::new(format!("NFC_GET_HANDOVER_REQ {format} {}", kind.as_str()))
}

/// `NFC_GET_HANDOVER_SEL <WPS|NDEF> <kind> [uuid]` - build a handover
/// select, as a hexdump.
///
/// The WPS kinds are refused unless the format is [`Format::Ndef`]: a
/// carrier record only exists inside an NDEF message, so the two arguments
/// are not independent.
pub fn nfc_get_handover_sel(format: Format, kind: Handover, uuid: Option<&str>) -> ReturnsText {
    ReturnsText::new(match uuid {
        Some(uuid) => format!("NFC_GET_HANDOVER_SEL {format} {} {uuid}", kind.as_str()),
        None => format!("NFC_GET_HANDOVER_SEL {format} {}", kind.as_str()),
    })
}

/// Which end of a handover this device was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// This device started it.
    Initiator,
    /// The peer did.
    Responder,
}

impl Role {
    /// The name as the daemon spells it - abbreviated, and not the words
    /// the other commands use for the same idea.
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Initiator => "INIT",
            Role::Responder => "RESP",
        }
    }
}

/// `NFC_REPORT_HANDOVER <role> <type> <request> <select> [freq=<MHz>]` -
/// report a handover that has already happened, with both messages as
/// hexdumps.
pub fn nfc_report_handover(
    role: Role,
    kind: Handover,
    request: &str,
    select: &str,
    frequency: Option<u32>,
) -> Ok_ {
    let text = format!(
        "NFC_REPORT_HANDOVER {} {} {request} {select}",
        role.as_str(),
        kind.as_str()
    );
    Ok_::new(match frequency {
        Some(mhz) => format!("{text} freq={mhz}"),
        None => text,
    })
}

/// `WPS_ER_START [<address>]` - become an External Registrar, optionally
/// looking only at one address.
pub fn er_start(filter: Option<&str>) -> Ok_ {
    Ok_::new(match filter {
        Some(filter) => format!("WPS_ER_START {filter}"),
        None => String::from("WPS_ER_START"),
    })
}

/// `WPS_ER_STOP` - stop being one.
pub fn er_stop() -> Ok_ {
    Ok_::new(String::from("WPS_ER_STOP"))
}

/// `WPS_ER_PIN <uuid|any> <pin> [address]` - accept a PIN from an enrollee.
///
/// The address is optional and, where it does not parse, is silently
/// ignored rather than refused - so a mistyped one enrols anything that
/// offers the PIN.
pub fn er_pin(uuid: &str, pin: &str, address: Option<&str>) -> Ok_ {
    Ok_::new(match address {
        Some(address) => format!("WPS_ER_PIN {uuid} {pin} {address}"),
        None => format!("WPS_ER_PIN {uuid} {pin}"),
    })
}

/// `WPS_ER_PBC <uuid>` - run push-button enrolment towards an enrollee.
///
/// Three named refusals, which [`Refusal::of`] reads: `FAIL-PBC-OVERLAP`,
/// `FAIL-UNKNOWN-UUID` and `FAIL-NO-AP-SETTINGS`.
pub fn er_pbc(uuid: &str) -> Ok_ {
    Ok_::new(format!("WPS_ER_PBC {uuid}"))
}

/// `WPS_ER_LEARN <uuid> <pin>` - read an access point's settings out of it.
pub fn er_learn(uuid: &str, pin: &str) -> Ok_ {
    Ok_::new(format!("WPS_ER_LEARN {uuid} {pin}"))
}

/// `WPS_ER_SET_CONFIG <uuid> <network id>` - use a configured network's
/// settings for an access point, rather than ones learned from it.
pub fn er_set_config(uuid: &str, id: NetworkId) -> Ok_ {
    Ok_::new(format!("WPS_ER_SET_CONFIG {uuid} {id}"))
}

/// `WPS_ER_CONFIG <uuid> <pin> <ssid> <auth> <encr> <key>` - write new
/// settings into an access point.
///
/// The settings are required here, where [`register`] takes them or leaves
/// them: there would be nothing to configure without them.
pub fn er_config(uuid: &str, pin: &str, settings: ApSettings<'_>) -> Ok_ {
    Ok_::new(format!("WPS_ER_CONFIG {uuid} {pin} {settings}"))
}

/// `WPS_ER_NFC_CONFIG_TOKEN <WPS|NDEF> <uuid>` - an access point's
/// configuration as a token, as an uppercase hexdump.
///
/// Needs `CONFIG_WPS_ER` and `CONFIG_WPS_NFC` together.
pub fn er_nfc_config_token(format: Format, uuid: &str) -> ReturnsText {
    ReturnsText::new(format!("WPS_ER_NFC_CONFIG_TOKEN {format} {uuid}"))
}

/// A refusal the daemon gave a name to.
///
/// Most commands answer a bare `FAIL`. These few say why, and the why is
/// worth acting on differently - an overlap is waited out and retried, where
/// an unknown UUID never will be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// More than one access point had its button pressed, so neither could
    /// be told from the other. Wait and try again.
    PbcOverlap,
    /// No enrollee is known by that UUID.
    UnknownUuid,
    /// The access point's settings are not known yet, so there is nothing
    /// to enrol anyone with - [`er_learn`] or [`er_set_config`] first.
    NoApSettings,
    /// The PIN's checksum digit is wrong. Seen from commands other than
    /// [`check_pin`], which reports it as a [`PinCheck`] instead.
    BadChecksum,
}

impl Refusal {
    /// Read a named refusal out of an error, or `None` where the daemon
    /// gave no name - a bare `FAIL`, a timeout, a dead socket.
    pub fn of(error: &Error) -> Option<Refusal> {
        let Error::Refused { reply, .. } = error else {
            return None;
        };
        match reply.trim() {
            "FAIL-PBC-OVERLAP" => Some(Refusal::PbcOverlap),
            "FAIL-UNKNOWN-UUID" => Some(Refusal::UnknownUuid),
            "FAIL-NO-AP-SETTINGS" => Some(Refusal::NoApSettings),
            "FAIL-CHECKSUM" => Some(Refusal::BadChecksum),
            _ => None,
        }
    }
}
