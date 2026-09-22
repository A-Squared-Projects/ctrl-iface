//! Quality of service: admission control, stream classification and DSCP
//! policy.
//!
//! Two features under one subject, with different histories and different
//! build guards - but both `#ifndef`, so unlike NAN or WPS these are in a
//! stock daemon unless someone compiled them *out*.
//!
//! `CONFIG_NO_WMM_AC` turns off WMM admission control: [`addts`], [`delts`]
//! and [`status`], which ask an access point to reserve airtime for a
//! traffic stream. `CONFIG_NO_ROBUST_AV` turns off the newer stream
//! classification: [`mscs`], and the [`dscp_query`] / [`dscp_resp`] pair that
//! carries DSCP policy with the access point.
//!
//! ```no_run
//! use ctrl_iface::qos::{self, Direction, Traffic, Tsid, UserPriority};
//! use ctrl_iface::{Buf, Client};
//!
//! let mut buf = Buf::new();
//! let mut wpa = Client::open("wlan0")?;
//! wpa.send(
//!     qos::addts(
//!         Traffic::new(Tsid::try_from(5)?, UserPriority::try_from(6)?, Direction::Uplink)
//!             .nominal_msdu_size(1500, false),
//!     ),
//!     &mut buf,
//! )?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::command::{read_text, Command, Ok_};
use crate::error::Result;
use core::fmt;
use core::fmt::Write as _;
use std::borrow::Cow;

/// A traffic stream identifier, 0 to 7.
///
/// Its own type because the daemon checks the range and answers a bare
/// `FAIL` - the same answer it gives for a stream the access point refused,
/// which is the one thing worth telling apart before the command goes out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tsid(u8);

/// A traffic stream identifier outside the range the daemon accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a TSID is 0 to 7")]
pub struct BadTsid;

impl TryFrom<u8> for Tsid {
    type Error = BadTsid;

    fn try_from(value: u8) -> Result<Self, BadTsid> {
        match value <= 7 {
            true => Ok(Tsid(value)),
            false => Err(BadTsid),
        }
    }
}

impl fmt::Display for Tsid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// An 802.1D user priority, 0 to 7.
///
/// It picks the access category the request is made in, and the daemon
/// refuses the request where that category has no admission control - so
/// this is not a hint but the thing being asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UserPriority(u8);

/// A user priority outside the range the daemon accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a user priority is 0 to 7")]
pub struct BadUserPriority;

impl TryFrom<u8> for UserPriority {
    type Error = BadUserPriority;

    fn try_from(value: u8) -> Result<Self, BadUserPriority> {
        match value <= 7 {
            true => Ok(UserPriority(value)),
            false => Err(BadUserPriority),
        }
    }
}

impl fmt::Display for UserPriority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Which way a traffic stream runs.
///
/// A downlink stream can be set up without driver support; the other two
/// cannot, and the daemon refuses them outright on a driver that lacks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// From the access point to this device.
    Downlink,
    /// From this device to the access point.
    Uplink,
    /// Both.
    Bidirectional,
}

impl Direction {
    /// The word the daemon reads. A bare token, not a `key=value`, and
    /// compared case-insensitively.
    pub fn as_str(&self) -> &'static str {
        match self {
            Direction::Downlink => "downlink",
            Direction::Uplink => "uplink",
            Direction::Bidirectional => "bidi",
        }
    }
}

/// Unity in the surplus bandwidth allowance's 13.3 fixed-point encoding.
///
/// The allowance is the ratio of airtime to data time, so it can never be
/// less than 1.0 - and the daemon enforces exactly that, refusing anything
/// below this value.
pub const SBA_UNITY: u32 = 0x2000;

/// The largest nominal MSDU size the daemon accepts.
pub const MAX_NOMINAL_MSDU: u16 = 32767;

/// Build a `WMM_AC_ADDTS`.
///
/// The three identifying fields are required, and the daemon supplies no
/// default for the rest that would pass its own range check - it refuses a
/// nominal MSDU size, mean data rate, minimum PHY rate or surplus bandwidth
/// allowance of zero, which is what an unset field is.
#[derive(Debug, Clone, Copy)]
pub struct Traffic {
    tsid: Tsid,
    user_priority: UserPriority,
    direction: Direction,
    nominal_msdu_size: Option<u16>,
    fixed_nominal_msdu: bool,
    mean_data_rate: Option<u32>,
    minimum_phy_rate: Option<u32>,
    surplus_bandwidth_allowance: Option<u32>,
}

impl Traffic {
    /// Start from the three fields that identify the stream.
    pub fn new(tsid: Tsid, user_priority: UserPriority, direction: Direction) -> Self {
        Traffic {
            tsid,
            user_priority,
            direction,
            nominal_msdu_size: None,
            fixed_nominal_msdu: false,
            mean_data_rate: None,
            minimum_phy_rate: None,
            surplus_bandwidth_allowance: None,
        }
    }

    /// The nominal MAC service data unit size in octets, 1 to
    /// [`MAX_NOMINAL_MSDU`], and whether every frame is that size.
    ///
    /// `fixed` is the bare `fixed_nominal_msdu` token, which the daemon has
    /// no way to spell as off - so it is emitted only when true.
    pub fn nominal_msdu_size(mut self, octets: u16, fixed: bool) -> Self {
        self.nominal_msdu_size = Some(octets);
        self.fixed_nominal_msdu = fixed;
        self
    }

    /// The mean data rate, in bits per second.
    pub fn mean_data_rate(mut self, bps: u32) -> Self {
        self.mean_data_rate = Some(bps);
        self
    }

    /// The lowest PHY rate the stream can use, in bits per second.
    pub fn minimum_phy_rate(mut self, bps: u32) -> Self {
        self.minimum_phy_rate = Some(bps);
        self
    }

    /// The surplus bandwidth allowance, in the 13.3 fixed-point encoding
    /// [`SBA_UNITY`] describes - `SBA_UNITY * 13 / 10` for 1.3.
    pub fn surplus_bandwidth_allowance(mut self, fixed_point: u32) -> Self {
        self.surplus_bandwidth_allowance = Some(fixed_point);
        self
    }
}

impl fmt::Display for Traffic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The numbers go through sscanf %i, which reads 0x for hex and a
        // leading 0 as octal - so they are written plainly here, where a
        // caller's own zero-padding would silently change the value
        write!(
            f,
            "tsid={} up={} {}",
            self.tsid,
            self.user_priority,
            self.direction.as_str()
        )?;
        if let Some(size) = self.nominal_msdu_size {
            write!(f, " nominal_msdu_size={size}")?;
        }
        if self.fixed_nominal_msdu {
            f.write_str(" fixed_nominal_msdu")?;
        }
        if let Some(rate) = self.mean_data_rate {
            write!(f, " mean_data_rate={rate}")?;
        }
        if let Some(rate) = self.minimum_phy_rate {
            write!(f, " min_phy_rate={rate}")?;
        }
        if let Some(sba) = self.surplus_bandwidth_allowance {
            write!(f, " sba={sba}")?;
        }
        Ok(())
    }
}

/// `WMM_AC_ADDTS` - ask the access point to admit a traffic stream.
pub fn addts(traffic: Traffic) -> Ok_ {
    Ok_::new(format!("WMM_AC_ADDTS {traffic}"))
}

/// `WMM_AC_DELTS <tsid>` - tear a traffic stream down.
pub fn delts(tsid: Tsid) -> Ok_ {
    Ok_::new(format!("WMM_AC_DELTS {tsid}"))
}

/// The `WMM_AC_STATUS` reply.
///
/// Prose, not `key=value`: a sentence, then a line per access category, then
/// tab-indented blocks per traffic stream. Deliberately left as text rather
/// than parsed - the layout is a human-readable dump upstream rewords freely,
/// and a parser for it would report a reworded line as an absent stream.
#[derive(Debug, Clone, Copy)]
pub struct WmmStatus<'a>(&'a str);

impl<'a> WmmStatus<'a> {
    /// Read the reply text.
    pub fn new(text: &'a str) -> Self {
        WmmStatus(text.trim_end())
    }

    /// Whether the access point this device is associated to offers WMM at
    /// all.
    ///
    /// The one fact the reply states plainly enough to read: the daemon
    /// writes either `WMM AC is Enabled` or a sentence saying it is not
    /// associated to a WMM access point.
    pub fn enabled(&self) -> bool {
        self.0.lines().next() == Some("WMM AC is Enabled")
    }

    /// The reply text, exactly as it arrived.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

/// `WMM_AC_STATUS` - see [`WmmStatus`].
#[derive(Debug, Clone, Copy)]
pub struct GetWmmStatus;

impl Command for GetWmmStatus {
    type Output<'a> = WmmStatus<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed("WMM_AC_STATUS")
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<WmmStatus<'a>> {
        Ok(WmmStatus::new(read_text("WMM_AC_STATUS", reply)?))
    }
}

/// `WMM_AC_STATUS` - the access categories and the streams admitted on them.
pub fn status() -> GetWmmStatus {
    GetWmmStatus
}

/// An MSCS request's parameters.
///
/// All four are mandatory: the daemon looks each one up with `os_strstr` and
/// fails the command where it is absent, so there is no partial form and no
/// default.
#[derive(Debug, Clone, Copy)]
pub struct Mscs<'a> {
    /// Which user priorities the access point should mirror, as a bitmap.
    /// Written as exactly two hex digits, which is what `hex2byte` reads.
    pub up_bitmap: u8,
    /// The highest user priority the mirroring may raise traffic to.
    pub up_limit: u8,
    /// How long a classified stream stays classified, in TU. Zero is
    /// refused rather than meaning "forever".
    pub stream_timeout: u32,
    /// The frame classifier, as a hexdump.
    ///
    /// Read to the next space, with its length taken as half the digit
    /// count - so an odd number of digits loses the last one silently
    /// rather than being refused.
    pub frame_classifier: &'a str,
}

impl fmt::Display for Mscs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "up_bitmap={:02x} up_limit={} stream_timeout={} frame_classifier={}",
            self.up_bitmap, self.up_limit, self.stream_timeout, self.frame_classifier
        )
    }
}

/// What an [`mscs`] command does to the access point's mirrored
/// classification.
#[derive(Debug, Clone, Copy)]
pub enum MscsRequest<'a> {
    /// Set up mirroring.
    Add(Mscs<'a>),
    /// Change mirroring already set up.
    Change(Mscs<'a>),
    /// Stop mirroring. Takes no parameters, and the daemon matches the word
    /// on its own - a `remove` with anything after it is not this command.
    Remove,
}

impl fmt::Display for MscsRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MscsRequest::Add(mscs) => write!(f, "add {mscs}"),
            MscsRequest::Change(mscs) => write!(f, "change {mscs}"),
            MscsRequest::Remove => f.write_str("remove"),
        }
    }
}

/// `MSCS` - Mirrored Stream Classification Service.
///
/// Asks the access point to apply this device's own uplink classification to
/// the downlink traffic of the same stream, which is the simple way to get
/// both directions prioritised without describing the traffic twice.
pub fn mscs(request: MscsRequest<'_>) -> Ok_ {
    Ok_::new(format!("MSCS {request}"))
}

/// `DSCP_QUERY` - ask the access point for its DSCP policies.
///
/// A domain name asks for the policies that apply to it; `None` is the
/// wildcard query, for all of them. An empty domain name is refused, which
/// is why it is not the same thing as the wildcard.
pub fn dscp_query(domain_name: Option<&str>) -> Ok_ {
    Ok_::new(match domain_name {
        Some(domain) => format!("DSCP_QUERY domain_name={domain}"),
        None => String::from("DSCP_QUERY wildcard"),
    })
}

/// How one DSCP policy was acted on, for [`dscp_resp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyStatus {
    /// The policy's identifier. Zero is refused: the daemon reads it with
    /// `atoi` and treats the zero that a non-numeric value also gives as
    /// invalid, so the two are one error.
    pub id: u8,
    /// The status code to report for it.
    pub status: u8,
}

/// What a [`dscp_resp`] says.
#[derive(Debug, Clone, Copy)]
pub enum DscpResponse<'a> {
    /// Every policy has been discarded. Sent on its own - the daemon acts on
    /// `reset` and never reads the policies after it.
    Reset,
    /// What became of each policy in a query this device asked for.
    Solicited(&'a [PolicyStatus]),
    /// The same, for policies the access point offered unprompted.
    Unsolicited(&'a [PolicyStatus]),
}

/// `DSCP_RESP` - report what became of the access point's DSCP policies.
///
/// `more` says another response follows, so an access point knows not to act
/// until the last one arrives.
///
/// The keywords are found with `os_strstr` over the whole command rather than
/// by tokenising it, and each policy's `status=` is searched for *after* its
/// `policy_id=`, so the pairs have to be written in that order and in step.
pub fn dscp_resp(response: DscpResponse<'_>, more: bool) -> Ok_ {
    let mut text = String::from("DSCP_RESP");
    let policies = match response {
        // reset is acted on where it is found and the policies after it are
        // never read, so there are none to write
        DscpResponse::Reset => {
            text.push_str(" reset");
            &[][..]
        }
        DscpResponse::Solicited(policies) => {
            text.push_str(" solicited");
            policies
        }
        DscpResponse::Unsolicited(policies) => policies,
    };
    for policy in policies {
        let _ = write!(text, " policy_id={} status={}", policy.id, policy.status);
    }
    if more {
        text.push_str(" more");
    }
    Ok_::new(text)
}
