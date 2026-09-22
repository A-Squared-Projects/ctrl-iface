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
use core::num::{NonZeroU16, NonZeroU8};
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

/// A higher-layer protocol a classifier can match.
///
/// Three names and no numbers: the daemon reads `udp`, `tcp` and `esp` and
/// refuses anything else, including the protocol numbers it turns them into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// UDP, which the daemon sends as 17.
    Udp,
    /// TCP, sent as 6.
    Tcp,
    /// ESP, sent as 50.
    Esp,
}

impl Protocol {
    /// The name as the daemon spells it.
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Udp => "udp",
            Protocol::Tcp => "tcp",
            Protocol::Esp => "esp",
        }
    }
}

/// Which IP version a type 4 classifier matches.
///
/// It decides more than the address family: the daemon reads the port, DSCP
/// and protocol fields into a different structure for each, and only IPv6
/// has a flow label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpVersion {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl IpVersion {
    /// The value as the daemon spells it.
    pub fn as_str(&self) -> &'static str {
        match self {
            IpVersion::V4 => "ipv4",
            IpVersion::V6 => "ipv6",
        }
    }
}

/// A TCLAS type 4 classifier: match on the IP header.
///
/// Every field but the version is optional, and an absent one matches
/// anything. The ports and the DSCP are [`NonZeroU16`] and [`NonZeroU8`]
/// because the daemon takes them only when they are above zero - a
/// `dscp=0` is read, found to be zero and dropped, so best-effort traffic
/// cannot be singled out this way and a type that let you try would be
/// lying.
#[derive(Debug, Clone, Copy)]
pub struct Ip<'a> {
    /// Which version, and so which structure the rest is read into.
    pub version: IpVersion,
    /// The source address, in the usual text form for the version.
    pub source: Option<&'a str>,
    /// The destination address.
    pub destination: Option<&'a str>,
    /// The source port.
    pub source_port: Option<NonZeroU16>,
    /// The destination port.
    pub destination_port: Option<NonZeroU16>,
    /// The DSCP value.
    pub dscp: Option<NonZeroU8>,
    /// The protocol carried. Written as `protocol=` for IPv4 and
    /// `next_header=` for IPv6 - the same field under two names.
    pub protocol: Option<Protocol>,
    /// The IPv6 flow label, as exactly six hex digits whose first must be
    /// `0` to `f` - the field is twenty bits. Ignored for IPv4, which has
    /// no such field for the daemon to read it into.
    pub flow_label: Option<&'a str>,
}

impl Ip<'_> {
    /// An IPv4 classifier matching anything, to narrow from.
    pub fn v4() -> Self {
        Ip::new(IpVersion::V4)
    }

    /// An IPv6 classifier matching anything.
    pub fn v6() -> Self {
        Ip::new(IpVersion::V6)
    }

    fn new(version: IpVersion) -> Self {
        Ip {
            version,
            source: None,
            destination: None,
            source_port: None,
            destination_port: None,
            dscp: None,
            protocol: None,
            flow_label: None,
        }
    }
}

impl fmt::Display for Ip<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ip_version={}", self.version.as_str())?;
        if let Some(address) = self.source {
            write!(f, " src_ip={address}")?;
        }
        if let Some(address) = self.destination {
            write!(f, " dst_ip={address}")?;
        }
        if let Some(port) = self.source_port {
            write!(f, " src_port={port}")?;
        }
        if let Some(port) = self.destination_port {
            write!(f, " dst_port={port}")?;
        }
        if let Some(dscp) = self.dscp {
            write!(f, " dscp={dscp}")?;
        }
        if let Some(protocol) = self.protocol {
            // The same field, under the name that version's parser reads
            let key = match self.version {
                IpVersion::V4 => "protocol",
                IpVersion::V6 => "next_header",
            };
            write!(f, " {key}={}", protocol.as_str())?;
        }
        // IPv4 has no flow label and its parser never looks for one
        if let (Some(label), IpVersion::V6) = (self.flow_label, self.version) {
            write!(f, " flow_label={label}")?;
        }
        Ok(())
    }
}

/// A TCLAS type 10 classifier: match on a higher-layer protocol's own
/// fields.
///
/// All four are mandatory, and the daemon refuses a mask whose length
/// differs from the value's.
#[derive(Debug, Clone, Copy)]
pub struct ProtocolFilter<'a> {
    /// Which instance of the protocol within the frame.
    pub instance: u8,
    /// The protocol carried.
    pub protocol: Protocol,
    /// The bytes to match, as a hexdump.
    pub value: &'a str,
    /// Which of their bits count, as a hexdump of the same length.
    pub mask: &'a str,
}

impl fmt::Display for ProtocolFilter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "prot_instance={} prot_number={} filter_value={} filter_mask={}",
            self.instance,
            self.protocol.as_str(),
            self.value,
            self.mask
        )
    }
}

/// One TCLAS element of a stream classification.
#[derive(Debug, Clone, Copy)]
pub enum Classifier<'a> {
    /// Type 4: the IP header.
    Ip(Ip<'a>),
    /// Type 10: a higher-layer protocol's fields.
    Protocol(ProtocolFilter<'a>),
}

impl fmt::Display for Classifier<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Classifier::Ip(ip) => write!(f, "classifier_type=4 {ip}"),
            Classifier::Protocol(filter) => write!(f, "classifier_type=10 {filter}"),
        }
    }
}

/// How several classifiers combine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TclasProcessing {
    /// A frame must match every one of them.
    #[default]
    All,
    /// Matching any one is enough.
    Any,
}

impl TclasProcessing {
    /// The value as the daemon reads it. It accepts 0 and 1 and no others.
    pub fn as_u8(&self) -> u8 {
        match self {
            TclasProcessing::All => 0,
            TclasProcessing::Any => 1,
        }
    }
}

/// Which way an SCS stream runs.
///
/// `Up` is refused where the descriptor also carries classifiers: uplink
/// traffic is classified by this device, so a classifier for the access
/// point to apply would have nothing to apply it to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamDirection {
    /// From this device.
    Up,
    /// To this device.
    Down,
    /// Direct, between peers.
    Direct,
}

impl StreamDirection {
    /// The word the daemon reads.
    pub fn as_str(&self) -> &'static str {
        match self {
            StreamDirection::Up => "up",
            StreamDirection::Down => "down",
            StreamDirection::Direct => "direct",
        }
    }
}

/// The largest `min_data_rate` or `delay_bound` the daemon accepts: both
/// fields are twenty-four bits.
pub const MAX_QOS_RATE: u32 = (1 << 24) - 1;

/// What a stream needs of the medium.
///
/// The four in [`QosCharacteristics::new`] are mandatory - the daemon looks
/// each one up in turn and fails the command where it is missing - and the
/// rest are optional, each setting a bit in the element's mask.
#[derive(Debug, Clone, Copy)]
pub struct QosCharacteristics {
    direction: StreamDirection,
    min_si: u32,
    max_si: u32,
    min_data_rate: u32,
    delay_bound: u32,
    max_msdu: Option<u16>,
    service_start_time: Option<u32>,
    service_start_time_link_id: Option<u8>,
    mean_data_rate: Option<u32>,
    burst_size: Option<u32>,
    msdu_lifetime: Option<u16>,
    msdu_delivery_info: Option<u8>,
    medium_time: Option<u16>,
}

impl QosCharacteristics {
    /// The four fields the daemon requires: the direction, the shortest and
    /// longest service interval in microseconds, the minimum data rate in
    /// kilobits per second, and the delay bound in microseconds.
    ///
    /// A `max_si` below `min_si` is refused where both are non-zero, and a
    /// rate or bound above [`MAX_QOS_RATE`] is refused outright.
    pub fn new(
        direction: StreamDirection,
        min_si: u32,
        max_si: u32,
        min_data_rate: u32,
        delay_bound: u32,
    ) -> Self {
        QosCharacteristics {
            direction,
            min_si,
            max_si,
            min_data_rate,
            delay_bound,
            max_msdu: None,
            service_start_time: None,
            service_start_time_link_id: None,
            mean_data_rate: None,
            burst_size: None,
            msdu_lifetime: None,
            msdu_delivery_info: None,
            medium_time: None,
        }
    }

    /// The largest MSDU the stream sends, in octets.
    pub fn max_msdu(mut self, octets: u16) -> Self {
        self.max_msdu = Some(octets);
        self
    }

    /// When the first service period starts, in microseconds.
    pub fn service_start_time(mut self, microseconds: u32) -> Self {
        self.service_start_time = Some(microseconds);
        self
    }

    /// Which link of a multi-link association that time is measured on.
    pub fn service_start_time_link_id(mut self, link_id: u8) -> Self {
        self.service_start_time_link_id = Some(link_id);
        self
    }

    /// The mean data rate, in kilobits per second.
    pub fn mean_data_rate(mut self, kbps: u32) -> Self {
        self.mean_data_rate = Some(kbps);
        self
    }

    /// The largest burst the delay bound still holds for, in octets.
    pub fn burst_size(mut self, octets: u32) -> Self {
        self.burst_size = Some(octets);
        self
    }

    /// How long an MSDU is worth delivering, in microseconds.
    pub fn msdu_lifetime(mut self, microseconds: u16) -> Self {
        self.msdu_lifetime = Some(microseconds);
        self
    }

    /// The delivery ratio and count the stream needs.
    pub fn msdu_delivery_info(mut self, info: u8) -> Self {
        self.msdu_delivery_info = Some(info);
        self
    }

    /// The medium time, in units of 32 microseconds per second.
    pub fn medium_time(mut self, units: u16) -> Self {
        self.medium_time = Some(units);
        self
    }
}

impl fmt::Display for QosCharacteristics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The four required fields are searched for one after another from
        // where the last was found, so this order is the only one that
        // parses; the optional ones are all searched from the last of them
        // and so may follow in any order
        write!(
            f,
            "qos_characteristics {} min_si={} max_si={} min_data_rate={} delay_bound={}",
            self.direction.as_str(),
            self.min_si,
            self.max_si,
            self.min_data_rate,
            self.delay_bound
        )?;
        if let Some(octets) = self.max_msdu {
            write!(f, " max_msdu={octets}")?;
        }
        if let Some(time) = self.service_start_time {
            write!(f, " service_start_time={time}")?;
        }
        if let Some(link) = self.service_start_time_link_id {
            write!(f, " service_start_time_link_id={link}")?;
        }
        if let Some(rate) = self.mean_data_rate {
            write!(f, " mean_data_rate={rate}")?;
        }
        if let Some(size) = self.burst_size {
            write!(f, " burst_size={size}")?;
        }
        if let Some(lifetime) = self.msdu_lifetime {
            write!(f, " msdu_lifetime={lifetime}")?;
        }
        if let Some(info) = self.msdu_delivery_info {
            write!(f, " msdu_delivery_info={info}")?;
        }
        if let Some(time) = self.medium_time {
            write!(f, " medium_time={time}")?;
        }
        Ok(())
    }
}

/// What one SCS descriptor asks the access point to classify.
///
/// At least one of the classifiers and the characteristics has to be there:
/// a descriptor with neither is refused, which is why there is no
/// constructor that produces one.
#[derive(Debug, Clone, Copy)]
pub struct Stream<'a> {
    scs_up: UserPriority,
    classifiers: &'a [Classifier<'a>],
    tclas_processing: TclasProcessing,
    qos: Option<QosCharacteristics>,
}

impl<'a> Stream<'a> {
    /// A stream identified by its classifiers.
    pub fn classified(scs_up: UserPriority, classifiers: &'a [Classifier<'a>]) -> Self {
        Stream {
            scs_up,
            classifiers,
            tclas_processing: TclasProcessing::default(),
            qos: None,
        }
    }

    /// A stream described by what it needs of the medium.
    pub fn described(scs_up: UserPriority, qos: QosCharacteristics) -> Self {
        Stream {
            scs_up,
            classifiers: &[],
            tclas_processing: TclasProcessing::default(),
            qos: Some(qos),
        }
    }

    /// Add the characteristics to a classified stream, or the classifiers to
    /// a described one.
    pub fn and_qos(mut self, qos: QosCharacteristics) -> Self {
        self.qos = Some(qos);
        self
    }

    /// The classifiers, for a stream built from its characteristics.
    pub fn and_classifiers(mut self, classifiers: &'a [Classifier<'a>]) -> Self {
        self.classifiers = classifiers;
        self
    }

    /// How several classifiers combine. Written only where there is more
    /// than one, which is the only case the daemon reads it in - and the
    /// case it requires it in.
    pub fn tclas_processing(mut self, processing: TclasProcessing) -> Self {
        self.tclas_processing = processing;
        self
    }
}

impl fmt::Display for Stream<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "scs_up={}", self.scs_up)?;
        for classifier in self.classifiers {
            write!(f, " {classifier}")?;
        }
        // Required with more than one element, never read with one or none
        if self.classifiers.len() > 1 {
            write!(f, " tclas_processing={}", self.tclas_processing.as_u8())?;
        }
        if let Some(qos) = self.qos {
            write!(f, " {qos}")?;
        }
        Ok(())
    }
}

/// One descriptor of an [`scs`] request.
///
/// The daemon checks each against the descriptors already active: an `Add`
/// whose id is active is refused, and a `Change` or `Remove` whose id is not.
#[derive(Debug, Clone, Copy)]
pub enum Descriptor<'a> {
    /// Classify a new stream.
    Add {
        /// The identifier to give it.
        scs_id: u8,
        /// What to classify.
        stream: Stream<'a>,
    },
    /// Replace an active stream's classification.
    Change {
        /// The active identifier.
        scs_id: u8,
        /// What to classify now.
        stream: Stream<'a>,
    },
    /// Stop classifying. Carries nothing else: the daemon reads the id and
    /// the word and nothing after them.
    Remove {
        /// The active identifier.
        scs_id: u8,
    },
}

impl fmt::Display for Descriptor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Descriptor::Add { scs_id, stream } => write!(f, "scs_id={scs_id} add {stream}"),
            Descriptor::Change { scs_id, stream } => write!(f, "scs_id={scs_id} change {stream}"),
            Descriptor::Remove { scs_id } => write!(f, "scs_id={scs_id} remove"),
        }
    }
}

/// `SCS` - Stream Classification Service.
///
/// The one command in the interface that batches several operations into a
/// single datagram: each descriptor is delimited by the next `scs_id=`, and
/// the daemon truncates at the character before it - so they are joined with
/// exactly one space. It refuses the whole command where two descriptors
/// share an id, which it detects by looking for `scs_id=<n> ` in the text
/// that follows; the trailing space is what stops `scs_id=1` matching inside
/// `scs_id=12`.
///
/// One request at a time: the daemon refuses this outright while an earlier
/// one is still outstanding.
pub fn scs(descriptors: &[Descriptor<'_>]) -> Ok_ {
    let mut text = String::from("SCS");
    for descriptor in descriptors {
        let _ = write!(text, " {descriptor}");
    }
    Ok_::new(text)
}
