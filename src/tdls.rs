//! Tunneled Direct Link Setup: a direct link to another station on the same
//! access point.
//!
//! The two stations stay associated to the access point throughout - TDLS
//! only moves their traffic off it, so there is no group, no role and
//! nothing to join. Which is why these six commands are all one peer
//! address and little else.
//!
//! All six need `CONFIG_TDLS`. The two channel-switch commands need more
//! than that: the daemon refuses them outright unless TDLS is running in
//! external-setup mode, where wpa_supplicant drives the exchange rather
//! than the driver.
//!
//! ```no_run
//! use ctrl_iface::tdls::{self, LinkStatus};
//! use ctrl_iface::{Buf, Client};
//!
//! let mut buf = Buf::new();
//! let mut wpa = Client::open("wlan0")?;
//! wpa.send(tdls::setup("02:00:00:00:01:00"), &mut buf)?;
//! let status = wpa.send(tdls::link_status("02:00:00:00:01:00"), &mut buf)?;
//! assert_eq!(status.status(), LinkStatus::Connected);
//! # Ok::<(), ctrl_iface::Error>(())
//! ```

use crate::command::{read_text, Command, Ok_};
use crate::error::Result;
use core::fmt;
use core::fmt::Write as _;
use std::borrow::Cow;

/// `TDLS_DISCOVER <peer>` - ask whether a station can do TDLS.
///
/// Answers `OK` as soon as the request goes out; whether the peer is capable
/// arrives as a `TDLS-DISCOVERY-RESPONSE` event, or not at all.
pub fn discover(peer: &str) -> Ok_ {
    Ok_::new(format!("TDLS_DISCOVER {peer}"))
}

/// `TDLS_SETUP <peer>` - set up a direct link.
///
/// Any existing link to the peer is torn down first, so this is also how a
/// link is restarted.
pub fn setup(peer: &str) -> Ok_ {
    Ok_::new(format!("TDLS_SETUP {peer}"))
}

/// `TDLS_TEARDOWN <peer>` - take one link down.
pub fn teardown(peer: &str) -> Ok_ {
    Ok_::new(format!("TDLS_TEARDOWN {peer}"))
}

/// `TDLS_TEARDOWN *` - take every link down.
///
/// The wildcard is an asterisk rather than the `all` or `any` the rest of
/// the interface uses for the same idea.
pub fn teardown_all() -> Ok_ {
    Ok_::new(String::from("TDLS_TEARDOWN *"))
}

/// What the daemon says about a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkStatus<'a> {
    /// The link is up.
    Connected,
    /// The peer is known but the key exchange has not finished.
    NotConnected,
    /// No such peer - which is also what an address that has never been
    /// heard of gives, so it is not evidence the link went away.
    NoSuchPeer,
    /// TDLS is off, or this driver does not do it. Answered for any
    /// address, so a caller checking one peer learns it about all of them.
    Disabled,
    /// Something this crate has not seen. The daemon's wording, kept whole.
    Other(&'a str),
}

/// The `TDLS_LINK_STATUS` reply.
///
/// Prose with a fixed prefix - `TDLS link status: connected` - so unlike
/// `WMM_AC_STATUS` there is something to read reliably. The wording after
/// the prefix is a closed set, which [`Status::status`] matches, and is kept
/// whole for anything else.
#[derive(Debug, Clone, Copy)]
pub struct Status<'a>(&'a str);

impl<'a> Status<'a> {
    /// Read the reply text.
    pub fn new(text: &'a str) -> Self {
        Status(text.trim())
    }

    /// What the daemon said, after the prefix.
    pub fn status(&self) -> LinkStatus<'a> {
        match self.text() {
            "connected" => LinkStatus::Connected,
            "peer not connected" => LinkStatus::NotConnected,
            "peer does not exist" => LinkStatus::NoSuchPeer,
            "disabled" => LinkStatus::Disabled,
            other => LinkStatus::Other(other),
        }
    }

    /// The wording alone, with `TDLS link status: ` taken off.
    pub fn text(&self) -> &'a str {
        self.0
            .strip_prefix("TDLS link status: ")
            .unwrap_or(self.0)
            .trim()
    }

    /// The reply text, exactly as it arrived.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

/// `TDLS_LINK_STATUS <peer>` - see [`Status`].
#[derive(Debug, Clone)]
pub struct GetLinkStatus(String);

impl Command for GetLinkStatus {
    type Output<'a> = Status<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.0)
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Status<'a>> {
        Ok(Status::new(read_text(&self.0, reply)?))
    }
}

/// `TDLS_LINK_STATUS <peer>` - what the daemon makes of a link.
pub fn link_status(peer: &str) -> GetLinkStatus {
    GetLinkStatus(format!("TDLS_LINK_STATUS {peer}"))
}

/// Build a `TDLS_CHAN_SWITCH`.
///
/// Moves a direct link onto its own channel, so the two stations stop
/// sharing the access point's. The peer, operating class and frequency are
/// positional and required; everything after them is found by searching for
/// a leading space, which is why nothing here is optional in the parser's
/// sense - an absent field is simply not found.
#[derive(Debug, Clone, Copy)]
pub struct ChannelSwitch<'a> {
    peer: &'a str,
    op_class: u8,
    frequency: u32,
    center_freq1: Option<u32>,
    center_freq2: Option<u32>,
    bandwidth: Option<u32>,
    sec_channel_offset: Option<i32>,
    ht: bool,
    vht: bool,
}

impl<'a> ChannelSwitch<'a> {
    /// The peer, the global operating class, and the frequency in MHz.
    ///
    /// A frequency of zero is refused: the daemon reads it with `atoi` and
    /// treats the zero a non-numeric value also gives as invalid, so the
    /// two are one error.
    pub fn new(peer: &'a str, op_class: u8, frequency: u32) -> Self {
        ChannelSwitch {
            peer,
            op_class,
            frequency,
            center_freq1: None,
            center_freq2: None,
            bandwidth: None,
            sec_channel_offset: None,
            ht: false,
            vht: false,
        }
    }

    /// The centre of the channel in use, in MHz.
    pub fn center_freq1(mut self, mhz: u32) -> Self {
        self.center_freq1 = Some(mhz);
        self
    }

    /// The centre of the second segment, for an 80+80 MHz channel.
    pub fn center_freq2(mut self, mhz: u32) -> Self {
        self.center_freq2 = Some(mhz);
        self
    }

    /// The channel width, in MHz.
    pub fn bandwidth(mut self, mhz: u32) -> Self {
        self.bandwidth = Some(mhz);
        self
    }

    /// Which side of the primary channel the secondary one sits on.
    pub fn sec_channel_offset(mut self, offset: i32) -> Self {
        self.sec_channel_offset = Some(offset);
        self
    }

    /// Announce HT. A bare token, and present-or-absent: the daemon finds
    /// it by searching for `" ht"`, so there is no way to spell it off.
    pub fn ht(mut self) -> Self {
        self.ht = true;
        self
    }

    /// Announce VHT, likewise. Setting this does not imply
    /// [`ht`](Self::ht) - the daemon looks for each separately, and `" ht"`
    /// is not found inside `" vht"`.
    pub fn vht(mut self) -> Self {
        self.vht = true;
        self
    }
}

impl fmt::Display for ChannelSwitch<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.peer, self.op_class, self.frequency)?;
        // Each of these is found as " <name>=" with its leading space, so
        // the separators matter as much as the names
        if let Some(mhz) = self.center_freq1 {
            write!(f, " center_freq1={mhz}")?;
        }
        if let Some(mhz) = self.center_freq2 {
            write!(f, " center_freq2={mhz}")?;
        }
        if let Some(mhz) = self.bandwidth {
            write!(f, " bandwidth={mhz}")?;
        }
        if let Some(offset) = self.sec_channel_offset {
            write!(f, " sec_channel_offset={offset}")?;
        }
        if self.ht {
            f.write_str(" ht")?;
        }
        if self.vht {
            f.write_str(" vht")?;
        }
        Ok(())
    }
}

/// `TDLS_CHAN_SWITCH` - move a direct link onto its own channel.
///
/// Refused unless TDLS is in external-setup mode.
pub fn channel_switch(request: ChannelSwitch<'_>) -> Ok_ {
    let mut text = String::from("TDLS_CHAN_SWITCH ");
    let _ = write!(text, "{request}");
    Ok_::new(text)
}

/// `TDLS_CANCEL_CHAN_SWITCH <peer>` - put the link back on the access
/// point's channel.
///
/// Refused unless TDLS is in external-setup mode, like
/// [`channel_switch`].
pub fn cancel_channel_switch(peer: &str) -> Ok_ {
    Ok_::new(format!("TDLS_CANCEL_CHAN_SWITCH {peer}"))
}
