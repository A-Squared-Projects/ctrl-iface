//! The interactive credential exchange: `CTRL-REQ-` and `CTRL-RSP-`.
//!
//! A network whose credential is not in the configuration - an enterprise
//! password kept out of a file, a SIM response, a token's one-time code -
//! stalls mid-authentication while the daemon asks for it. It asks by
//! emitting a request event and waits; a caller answers with [`respond`],
//! and the authentication carries on from where it stopped.
//!
//! This is the one place in the interface where a command is an event's
//! reply. The request arrives on an attached connection; the answer may go
//! out on either, because the daemon matches it to a network by id rather
//! than to a connection.
//!
//! ```no_run
//! use ctrl_iface::eap::{self, Request};
//! use ctrl_iface::{Buf, Client};
//!
//! # fn password_for(_: &str) -> String { String::new() }
//! let mut buf = Buf::new();
//! let mut monitor = Client::open("wlan0")?.attach(&mut buf).map_err(|e| e.source)?;
//! let mut wpa = Client::open("wlan0")?;
//!
//! # let timeout = std::time::Duration::from_secs(10);
//! while let Some(event) = monitor.next_event(timeout, &mut buf)? {
//!     if let Some(request) = Request::parse(&event) {
//!         let secret = password_for(request.prompt);
//!         wpa.send(eap::respond(&request, &secret), &mut buf)?;
//!     }
//! }
//! # Ok::<(), ctrl_iface::Error>(())
//! ```
//!
//! Needs `IEEE8021X_EAPOL`, without which the daemon refuses the response
//! rather than the request - it simply never asks.

use crate::command::Ok_;
use crate::event::Event;
use crate::id::NetworkId;
use core::fmt;

/// What the daemon is asking for.
///
/// A closed set: the daemon matches the name against these nine and refuses
/// anything else, so a response naming a field it does not know is a bare
/// `FAIL` rather than a stored value nobody reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// The EAP identity to present.
    Identity,
    /// The EAP password.
    Password,
    /// A replacement password, where the server demanded a change.
    NewPassword,
    /// A PIN, for a smartcard or a SIM.
    Pin,
    /// A one-time password.
    Otp,
    /// The passphrase protecting a private key.
    Passphrase,
    /// A response computed by an external SIM.
    Sim,
    /// A WPA passphrase for a network configured without one, so the key
    /// lives in memory and never reaches the configuration file.
    PskPassphrase,
    /// A verdict on the server certificate, which the daemon has handed out
    /// for checking. Answered with [`Verdict`] rather than free text.
    ExtCertCheck,
}

impl Field {
    /// The name as the daemon spells it, on both sides of the exchange.
    pub fn as_str(&self) -> &'static str {
        match self {
            Field::Identity => "IDENTITY",
            Field::Password => "PASSWORD",
            Field::NewPassword => "NEW_PASSWORD",
            Field::Pin => "PIN",
            Field::Otp => "OTP",
            Field::Passphrase => "PASSPHRASE",
            Field::Sim => "SIM",
            Field::PskPassphrase => "PSK_PASSPHRASE",
            Field::ExtCertCheck => "EXT_CERT_CHECK",
        }
    }

    /// Read a name off the wire, or `None` for one this crate does not know.
    pub fn from_name(name: &str) -> Option<Field> {
        Some(match name {
            "IDENTITY" => Field::Identity,
            "PASSWORD" => Field::Password,
            "NEW_PASSWORD" => Field::NewPassword,
            "PIN" => Field::Pin,
            "OTP" => Field::Otp,
            "PASSPHRASE" => Field::Passphrase,
            "SIM" => Field::Sim,
            "PSK_PASSPHRASE" => Field::PskPassphrase,
            "EXT_CERT_CHECK" => Field::ExtCertCheck,
            _ => return None,
        })
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The prefix a request event carries.
pub const REQUEST_PREFIX: &str = "CTRL-REQ-";

/// The prefix its answer carries.
pub const RESPONSE_PREFIX: &str = "CTRL-RSP-";

/// A `CTRL-REQ-` event: the daemon asking for a credential.
///
/// Read with [`Request::parse`] rather than through
/// [`View`](crate::event::View), because the name is not a name: the field,
/// the network and the start of the prompt are all inside it, and
/// [`Event::parse`] splits a message at its first space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    /// What is being asked for.
    pub field: Field,
    /// Which configured network is waiting on it.
    pub network: NetworkId,
    /// What to put to whoever can answer - the daemon's own wording,
    /// including the SSID it appends.
    pub prompt: &'a str,
}

impl<'a> Request<'a> {
    /// Read a request out of an event, or `None` where it is not one.
    ///
    /// `None` also covers a field this crate does not know: a request that
    /// cannot be answered correctly is better not answered at all, since
    /// the daemon keeps waiting either way and a wrong field is a `FAIL`
    /// that looks like the credential was refused.
    pub fn parse(event: &Event<'a>) -> Option<Request<'a>> {
        // The whole message matters, not the name: Event::parse splits at
        // the first space, which falls in the middle of the prompt
        let body = strip_priority(event.raw).trim_end_matches('\n');
        let rest = body.strip_prefix(REQUEST_PREFIX)?;

        // <field>-<id>:<prompt>, and the field's own name never contains a
        // hyphen - the compound ones use underscores
        let (field, rest) = rest.split_once('-')?;
        let (id, prompt) = rest.split_once(':')?;
        Some(Request {
            field: Field::from_name(field)?,
            network: NetworkId(id.trim().parse().ok()?),
            prompt,
        })
    }
}

/// Take a `<n>` priority prefix off a message, if it has one.
fn strip_priority(message: &str) -> &str {
    message
        .strip_prefix('<')
        .and_then(|rest| rest.split_once('>'))
        .filter(|(level, _)| level.parse::<u8>().is_ok())
        .map(|(_, tail)| tail)
        .unwrap_or(message)
}

/// `CTRL-RSP-<field>-<id>:<value>` - answer a request.
///
/// The field and the network come from the request rather than from the
/// caller, so the two cannot be mismatched - a right value against a wrong
/// id is a refusal that reads like a rejected credential.
///
/// The value is used verbatim, spaces, colons and all: the daemon takes
/// everything after the first `:`, so a passphrase needs no quoting and
/// must not be given any.
pub fn respond(request: &Request<'_>, value: &str) -> Ok_ {
    respond_to(request.field, request.network, value)
}

/// The same, for a caller holding the field and network rather than the
/// request - a request recorded earlier, or one parsed elsewhere.
pub fn respond_to(field: Field, network: NetworkId, value: &str) -> Ok_ {
    Ok_::new(format!("{RESPONSE_PREFIX}{field}-{network}:{value}"))
}

/// What to make of a server certificate the daemon handed out for checking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Accept it and carry on.
    Good,
    /// Reject it and fail the authentication.
    Bad,
}

impl Verdict {
    /// The word the daemon reads. It accepts these two and refuses anything
    /// else, so a free-text answer to [`Field::ExtCertCheck`] fails.
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Good => "good",
            Verdict::Bad => "bad",
        }
    }
}

/// Answer a [`Field::ExtCertCheck`] request.
///
/// Refused unless a check is actually outstanding for that network: the
/// daemon marks the network pending when it asks, and an answer arriving
/// otherwise has nothing to apply to.
pub fn check_certificate(network: NetworkId, verdict: Verdict) -> Ok_ {
    respond_to(Field::ExtCertCheck, network, verdict.as_str())
}
