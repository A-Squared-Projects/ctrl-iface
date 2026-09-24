//! Unsolicited event messages.
//!
//! A connection only receives these after `ATTACH`. Each message arrives as
//! its own datagram, prefixed with a syslog-style priority in angle brackets:
//!
//! ```text
//! <3>CTRL-EVENT-CONNECTED - Connection to 00:11:22:33:44:55 completed
//! ```
//!
//! The full list of event names is generated from hostap's `wpa_ctrl.h`; what
//! is here is the message shape and the typed views over the payloads that
//! have a real consumer. Everything else stays raw in [`Event::params`],
//! because payloads have no single grammar: most modern events carry
//! space-separated `key=value` pairs, but some are prose and one is a bare
//! number.

mod generated;

pub use generated::EventKind;

use crate::error::ParseError;
use crate::ssid::Ssid;

/// Priority prefix on an event message. wpa_supplicant uses the syslog levels;
/// anything at or below [`Priority::MSGDUMP`] is debug chatter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Priority(pub u8);

impl Priority {
    /// Per-frame debug output.
    pub const EXCESSIVE: Priority = Priority(0);
    /// Message dumps.
    pub const MSGDUMP: Priority = Priority(1);
    /// Debug.
    pub const DEBUG: Priority = Priority(2);
    /// Informational - what an event a caller cares about arrives at.
    pub const INFO: Priority = Priority(3);
    /// Warning.
    pub const WARNING: Priority = Priority(4);
    /// Error.
    pub const ERROR: Priority = Priority(5);
}

/// True if a received datagram is an unsolicited event rather than a reply to
/// a command. Replies never carry the priority prefix.
pub fn is_event(message: &str) -> bool {
    message.starts_with('<')
}

/// One unsolicited message.
///
/// Not necessarily an event. The daemons deliver their *log* to attached
/// connections through the same call that carries events, so a monitor sees
/// `TKIP countermeasures started` and `IEEE 802.1X: RSNE mismatch` alongside
/// `CTRL-EVENT-CONNECTED`, with nothing in the framing to tell them apart.
/// There is no reliable syntactic difference either - a log line beginning
/// with a capitalised word parses into a plausible-looking `name` and
/// `params`.
///
/// So [`name`](Event::name) is what came before the first space, not a
/// promise that it names anything. Match on [`kind`](Event::kind) and let
/// [`EventKind::Other`] absorb both the log and the events a release added
/// after this one, or filter the noise at the source with
/// [`Attached::level`](crate::Attached::level), which is what it is for.
#[derive(Debug, Clone, Copy)]
pub struct Event<'a> {
    /// The syslog-style level from the `<n>` prefix, [`Priority::INFO`] when
    /// the message carried no prefix.
    pub priority: Priority,
    /// Whatever came before the first space - an event name for an event,
    /// and the first word of the text for a log line.
    pub name: &'a str,
    /// Whatever followed it, unparsed.
    pub params: &'a str,
    /// The message exactly as received, prefix included.
    pub raw: &'a str,
}

impl<'a> Event<'a> {
    /// Parse one event message off the wire.
    ///
    /// Anything unrecognised still comes back as an `Event` rather than being
    /// dropped: this interface gains messages between releases, and a caller
    /// filtering on name is better placed to ignore them than this crate is.
    pub fn parse(message: &'a str) -> Self {
        let raw = message;
        let mut priority = Priority::INFO;
        let mut body = message;

        if let Some(rest) = message.strip_prefix('<') {
            if let Some((level, tail)) = rest.split_once('>') {
                if let Ok(value) = level.parse::<u8>() {
                    priority = Priority(value);
                    body = tail;
                }
                // Not a priority prefix after all - leave the body alone
            }
        }

        let body = body.trim_end_matches('\n');
        let (name, params) = body.split_once(' ').unwrap_or((body, ""));
        Event {
            priority,
            name,
            params,
            raw,
        }
    }

    /// The event name as a value, for matching.
    ///
    /// A name this crate has never heard of comes back as
    /// [`EventKind::Other`] rather than being lost - this interface gains
    /// messages between releases, and a caller filtering on the name is
    /// better placed to ignore them than this crate is.
    ///
    /// `Other` also covers the daemon's log, which arrives by the same
    /// route: see [`Event`].
    pub fn kind(&self) -> EventKind<'a> {
        EventKind::from_name(self.name)
    }

    /// True where [`kind`](Event::kind) named this message.
    ///
    /// The one-line filter for "anything I recognise": it drops the
    /// daemon's log lines and the events a later release added, which are
    /// the same thing as far as this crate can tell them apart.
    pub fn is_known(&self) -> bool {
        !matches!(self.kind(), EventKind::Other(_))
    }

    /// True if this is a request for information from the user, e.g.
    /// `CTRL-REQ-PASSWORD-1:Password needed for SSID foo`.
    ///
    /// [`crate::eap::Request::parse`] takes it apart and
    /// [`crate::eap::respond`] answers it. Note what
    /// [`name`](Event::name) holds for one of these: the field, the network
    /// and the first word of the prompt, because the message has no space
    /// until part-way through the prompt and this splits at the first one.
    pub fn is_request(&self) -> bool {
        self.name.starts_with(crate::eap::REQUEST_PREFIX)
    }

    /// The `key=value` pairs in [`Event::params`], for the events that carry
    /// them.
    ///
    /// A quoted value keeps its spaces and loses only the quotes; the content
    /// is untouched, so a printf-escaped SSID stays escaped. A token without
    /// an `=` is skipped rather than guessed at, so a prose payload
    /// (`DPP-FAIL`) or a bare value (`DPP-NETWORK-ID`) yields nothing at all
    /// and no error.
    ///
    /// This is exact where a substring check is not: `params.contains("type=11")`
    /// also matches `type=110` and `subtype=11`.
    pub fn variables(&self) -> Variables<'a> {
        Variables(self.params)
    }
}

/// The `key=value` pairs of an event payload - see [`Event::variables`].
#[derive(Debug, Clone, Copy)]
pub struct Variables<'a>(&'a str);

impl<'a> Variables<'a> {
    /// Every pair, in payload order.
    pub fn iter(&self) -> impl Iterator<Item = (&'a str, &'a str)> + 'a {
        split_params(self.0).filter_map(|token| {
            let (key, value) = token.split_once('=')?;
            if key.is_empty() {
                return None;
            }
            Some((key, unquote(value)))
        })
    }

    /// One field's value. The last occurrence of a key wins, as the daemon's
    /// own writers never repeat one.
    pub fn get(&self, key: &str) -> Option<&'a str> {
        self.iter()
            .filter(|(k, _)| *k == key)
            .last()
            .map(|(_, v)| v)
    }
}

/// Strip the quotes a value arrived in.
///
/// Both kinds: the daemon writes `ssid="..."` in some events and
/// `subject='...'` in others, from writers that never agreed on one.
fn unquote(value: &str) -> &str {
    let bytes = value.as_bytes();
    let quoted = bytes.len() >= 2
        && (bytes[0] == b'"' || bytes[0] == b'\'')
        && bytes[bytes.len() - 1] == bytes[0];
    match quoted {
        true => &value[1..value.len() - 1],
        false => value,
    }
}

/// Split a payload on spaces, except inside a quoted span, where a space is
/// content and `\"` is an escaped quote rather than the closing one.
///
/// Either quote character opens a span, and only where a value begins - at
/// the head of a token or just after an `=`. Anywhere else a quote is
/// content, which is what keeps an apostrophe in a name (`DPP-FAIL Peer's
/// key is invalid`) from swallowing the rest of the payload.
fn split_params(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    core::iter::from_fn(move || {
        let bytes = rest.as_bytes();
        let mut start = 0;
        while start < bytes.len() && bytes[start] == b' ' {
            start += 1;
        }
        if start >= bytes.len() {
            return None;
        }
        let mut i = start;
        let mut quote: Option<u8> = None;
        let mut value = true;
        let mut escaped = false;
        while i < bytes.len() {
            let byte = bytes[i];
            if escaped {
                escaped = false;
            } else if quote.is_some() && byte == b'\\' {
                escaped = true;
            } else if quote == Some(byte) {
                quote = None;
            } else if quote.is_some() {
                // content, including a space
            } else if value && (byte == b'"' || byte == b'\'') {
                quote = Some(byte);
                value = false;
            } else if byte == b' ' {
                break;
            } else {
                value = byte == b'=';
            }
            i += 1;
        }
        let token = &rest[start..i];
        rest = &rest[i..];
        Some(token)
    })
}

/// A typed view over one event's payload.
///
/// Views exist only for events with a real consumer; everything else stays raw
/// in [`Event::params`]. Each is a [`TryFrom`] over an [`Event`], refusing one
/// of any other name - a mismatched view would otherwise read as a payload
/// whose every field is absent, which is a silent kind of wrong.
pub trait View<'a>: Sized {
    /// The event name this view reads.
    const NAME: &'static str;

    /// Build the view from an already-checked payload.
    fn from_variables(variables: Variables<'a>) -> Self;

    /// Check the name, then build the view.
    fn from_event(event: &Event<'a>) -> Result<Self, ParseError> {
        if event.name != Self::NAME {
            return Err(ParseError::WrongEvent {
                got: event.name.to_owned(),
                want: Self::NAME,
            });
        }
        Ok(Self::from_variables(event.variables()))
    }
}

/// `CTRL-EVENT-DISCONNECTED`: the association ended.
///
/// The wire carries `bssid=` and `reason=`, and `locally_generated=1` only
/// when this side ended it - so [`Disconnected::locally_generated`] is a plain
/// bool, absence meaning the AP's doing.
#[derive(Debug, Clone, Copy)]
pub struct Disconnected<'a>(Variables<'a>);

impl<'a> View<'a> for Disconnected<'a> {
    const NAME: &'static str = "CTRL-EVENT-DISCONNECTED";

    fn from_variables(variables: Variables<'a>) -> Self {
        Disconnected(variables)
    }
}

impl<'a> Disconnected<'a> {
    /// The AP that was left.
    pub fn bssid(&self) -> Option<&'a str> {
        self.0.get("bssid")
    }

    /// The 802.11 reason code.
    pub fn reason(&self) -> Option<u16> {
        self.0.get("reason").and_then(|v| v.parse().ok())
    }

    /// True when this side ended the association rather than the AP.
    pub fn locally_generated(&self) -> bool {
        self.0.get("locally_generated") == Some("1")
    }
}

/// `CTRL-EVENT-SSID-TEMP-DISABLED`: the daemon has given up on a network.
///
/// The event that says why joining failed, emitted when the daemon stops
/// trying rather than once per attempt. `reason=WRONG_KEY` is the
/// wrong-passphrase signal a joining UI wants, and `auth_failures` tells one
/// fat-fingered attempt from a systematically refused association.
#[derive(Debug, Clone, Copy)]
pub struct SsidTempDisabled<'a>(Variables<'a>);

impl<'a> View<'a> for SsidTempDisabled<'a> {
    const NAME: &'static str = "CTRL-EVENT-SSID-TEMP-DISABLED";

    fn from_variables(variables: Variables<'a>) -> Self {
        SsidTempDisabled(variables)
    }
}

impl<'a> SsidTempDisabled<'a> {
    /// The network id, as `LIST_NETWORKS` spells it.
    pub fn id(&self) -> Option<u32> {
        self.0.get("id").and_then(|v| v.parse().ok())
    }

    /// The name as the octet string it is. The value arrives quoted and
    /// printf-escaped; this undoes both.
    pub fn ssid(&self) -> Result<Option<Ssid>, ParseError> {
        self.0
            .get("ssid")
            .map(|value| {
                Ssid::from_printf(value).map_err(|source| ParseError::Ssid {
                    key: "ssid".to_owned(),
                    source,
                })
            })
            .transpose()
    }

    /// Failed attempts before the daemon gave up.
    pub fn auth_failures(&self) -> Option<u32> {
        self.0.get("auth_failures").and_then(|v| v.parse().ok())
    }

    /// Why, as the daemon spells it: `WRONG_KEY`, `AUTH_FAILED`,
    /// `CONN_FAILED` or `NO_PSK_AVAILABLE`.
    pub fn reason(&self) -> Option<&'a str> {
        self.0.get("reason")
    }
}
