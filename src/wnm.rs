//! Wireless Network Management: sleep mode, and moving a station between
//! access points.
//!
//! Two halves under two build options, and they face opposite ways.
//! `CONFIG_WNM` is the station side - [`sleep`], [`bss_query`] and
//! [`coloc_intf_report`], which this device sends to the access point it is
//! associated to. `CONFIG_WNM_AP` is the other side: [`disassoc_imminent`],
//! [`ess_disassoc`] and [`bss_transition_request`], which this device sends
//! to a station of *its* access point, and which are refused unless it is
//! running one.
//!
//! The station side asks to be moved; the access point side does the
//! moving.
//!
//! ```no_run
//! use ctrl_iface::wnm::{self, Candidates};
//! use ctrl_iface::{Buf, Client};
//!
//! let mut buf = Buf::new();
//! let mut wpa = Client::open("wlan0")?;
//! // Ask the access point where else to go, offering what this device can see
//! wpa.send(wnm::bss_query(16, Candidates::Scanned), &mut buf)?;
//! # Ok::<(), ctrl_iface::Error>(())
//! ```

use crate::command::Ok_;
use core::fmt;
use core::fmt::Write as _;

/// Whether to enter or leave WNM sleep mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sleep {
    /// Stop listening for beacons for a while, without disassociating.
    Enter,
    /// Start listening again.
    Exit,
}

impl Sleep {
    /// The word the daemon reads.
    pub fn as_str(&self) -> &'static str {
        match self {
            Sleep::Enter => "enter",
            Sleep::Exit => "exit",
        }
    }
}

/// `WNM_SLEEP <enter|exit> [interval=<n>] [tfs_req=<hexdump>]` - ask the
/// access point for sleep mode.
///
/// The interval is in beacon intervals, and only means anything when
/// entering. Both optional fields are found with a leading space, so the
/// mode comes first.
pub fn sleep(mode: Sleep, interval: Option<u32>, tfs_request: Option<&str>) -> Ok_ {
    let mut text = format!("WNM_SLEEP {}", mode.as_str());
    if let Some(interval) = interval {
        let _ = write!(text, " interval={interval}");
    }
    if let Some(request) = tfs_request {
        let _ = write!(text, " tfs_req={request}");
    }
    Ok_::new(text)
}

/// One neighbour offered as somewhere to go.
///
/// The same five fields in the same order for both [`bss_query`] and
/// [`bss_transition_request`]: upstream parses them with one function, so
/// they are one type here.
#[derive(Debug, Clone, Copy)]
pub struct Neighbor<'a> {
    /// The access point's address.
    pub bssid: &'a str,
    /// The BSSID Information field. Read with base-zero `strtol`, so it is
    /// written in hex with the `0x` prefix that tells it so.
    pub info: u32,
    /// The global operating class.
    pub op_class: u8,
    /// The channel within it.
    pub channel: u8,
    /// The PHY type.
    pub phy_type: u8,
    /// Optional subelements, as a hexdump.
    pub subelements: Option<&'a str>,
}

impl fmt::Display for Neighbor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Found as " neighbor=" with its leading space, then five
        // comma-separated fields with no spaces among them - a space ends
        // the entry
        write!(
            f,
            " neighbor={},0x{:x},{},{},{}",
            self.bssid, self.info, self.op_class, self.channel, self.phy_type
        )?;
        if let Some(subelements) = self.subelements {
            write!(f, ",{subelements}")?;
        }
        Ok(())
    }
}

/// What a [`bss_query`] offers the access point to choose from.
#[derive(Debug, Clone, Copy)]
pub enum Candidates<'a> {
    /// Nothing - let the access point decide on its own.
    None,
    /// The candidates this device has scanned, which the daemon builds
    /// from its own BSS table.
    Scanned,
    /// A list of this caller's choosing.
    Neighbors(&'a [Neighbor<'a>]),
}

/// `WNM_BSS_QUERY <reason> [list|<neighbors>]` - ask the access point where
/// else this device could go.
///
/// The reason is the specification's BSS Transition Query Reason - 16 for
/// "better access point found", 19 for a low signal. The two candidate
/// forms are exclusive: the daemon reads `list` or a neighbour list, never
/// both.
pub fn bss_query(reason: u8, candidates: Candidates<'_>) -> Ok_ {
    let mut text = format!("WNM_BSS_QUERY {reason}");
    match candidates {
        Candidates::None => {}
        Candidates::Scanned => text.push_str(" list"),
        Candidates::Neighbors(neighbors) => {
            for neighbor in neighbors {
                let _ = write!(text, "{neighbor}");
            }
        }
    }
    Ok_::new(text)
}

/// `COLOC_INTF_REPORT <hexdump>` - report interference from a radio in this
/// same device, so the access point can move away from it.
pub fn coloc_intf_report(elements: &str) -> Ok_ {
    Ok_::new(format!("COLOC_INTF_REPORT {elements}"))
}

/// `DISASSOC_IMMINENT <station> <seconds>` - tell a station of this
/// device's access point that it is about to be disassociated.
///
/// Refused where this device is not running an access point, or where the
/// address is not one of its stations.
pub fn disassoc_imminent(station: &str, seconds: u32) -> Ok_ {
    Ok_::new(format!("DISASSOC_IMMINENT {station} {seconds}"))
}

/// `ESS_DISASSOC <station> <seconds> <url>` - tell a station the whole ESS
/// is going away, and where to find out why.
///
/// The URL is required, unlike the one in [`TransitionRequest::url`]: the
/// point of this message is to send somebody somewhere.
pub fn ess_disassoc(station: &str, seconds: u16, url: &str) -> Ok_ {
    Ok_::new(format!("ESS_DISASSOC {station} {seconds} {url}"))
}

/// Build a `BSS_TM_REQ`.
///
/// A BSS Transition Management request: this device's access point telling
/// one of its stations to consider moving, and where to.
///
/// Every field is found by searching the whole command rather than by
/// tokenising it, which has one sharp edge: `mbo=` is searched for *without*
/// a leading space, unlike everything else here, so a URL containing
/// `mbo=` is read as the MBO fields. Nothing this builder can do prevents
/// that - it is the daemon's parser, and worth knowing before putting a
/// query string in [`TransitionRequest::url`].
#[derive(Debug, Clone, Copy)]
pub struct TransitionRequest<'a> {
    station: &'a str,
    disassoc_timer: Option<u16>,
    valid_int: Option<u8>,
    dialog_token: Option<u8>,
    bss_term: Option<(u64, u16)>,
    url: Option<&'a str>,
    preferred: bool,
    abridged: bool,
    disassoc_imminent: bool,
    link_removal_imminent: bool,
    mbo: Option<Mbo>,
    neighbors: &'a [Neighbor<'a>],
}

/// The MBO fields of a [`TransitionRequest`].
#[derive(Debug, Clone, Copy)]
pub struct Mbo {
    /// Why the station is being moved.
    pub reason: u8,
    /// How long to wait before trying to come back, in seconds. Only valid
    /// where [`TransitionRequest::disassoc_imminent`] is set, and refused
    /// otherwise.
    pub reassoc_delay: u16,
    /// What the station should make of cellular. The daemon accepts 0, 1
    /// and 255 alone.
    pub cell_pref: u8,
}

impl<'a> TransitionRequest<'a> {
    /// The station to send it to.
    pub fn new(station: &'a str) -> Self {
        TransitionRequest {
            station,
            disassoc_timer: None,
            valid_int: None,
            dialog_token: None,
            bss_term: None,
            url: None,
            preferred: false,
            abridged: false,
            disassoc_imminent: false,
            link_removal_imminent: false,
            mbo: None,
            neighbors: &[],
        }
    }

    /// How long until disassociation, in beacon intervals.
    pub fn disassoc_timer(mut self, intervals: u16) -> Self {
        self.disassoc_timer = Some(intervals);
        self
    }

    /// How long the candidate list stays worth using, in beacon intervals.
    pub fn valid_int(mut self, intervals: u8) -> Self {
        self.valid_int = Some(intervals);
        self
    }

    /// The dialog token to match the station's answer against.
    pub fn dialog_token(mut self, token: u8) -> Self {
        self.dialog_token = Some(token);
        self
    }

    /// Say the access point itself is shutting down: when, as a TSF, and
    /// for how long, in minutes.
    pub fn bss_term(mut self, tsf: u64, minutes: u16) -> Self {
        self.bss_term = Some((tsf, minutes));
        self
    }

    /// Where the station can find out more.
    ///
    /// Setting this changes what the message means as well as what it
    /// carries: the daemon marks the request ESS-disassociation-imminent
    /// because a URL was given. It also reads to the next space, so a URL
    /// containing one is truncated rather than refused.
    pub fn url(mut self, url: &'a str) -> Self {
        self.url = Some(url);
        self
    }

    /// Say the candidate list is in preference order. `pref=1`, and
    /// present-or-absent: the daemon searches for that whole token.
    pub fn preferred(mut self) -> Self {
        self.preferred = true;
        self
    }

    /// Say the list is the only one worth trying. `abridged=1`.
    pub fn abridged(mut self) -> Self {
        self.abridged = true;
        self
    }

    /// Say disassociation is imminent. `disassoc_imminent=1`, and what
    /// [`Mbo::reassoc_delay`] needs before it will be accepted.
    pub fn disassoc_imminent(mut self) -> Self {
        self.disassoc_imminent = true;
        self
    }

    /// Say the link is being removed. `link_removal_imminent=1`.
    pub fn link_removal_imminent(mut self) -> Self {
        self.link_removal_imminent = true;
        self
    }

    /// The MBO fields.
    pub fn mbo(mut self, mbo: Mbo) -> Self {
        self.mbo = Some(mbo);
        self
    }

    /// Where the station might go instead.
    pub fn neighbors(mut self, neighbors: &'a [Neighbor<'a>]) -> Self {
        self.neighbors = neighbors;
        self
    }
}

impl fmt::Display for TransitionRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.station)?;
        if let Some(intervals) = self.disassoc_timer {
            write!(f, " disassoc_timer={intervals}")?;
        }
        if let Some(intervals) = self.valid_int {
            write!(f, " valid_int={intervals}")?;
        }
        if let Some(token) = self.dialog_token {
            write!(f, " dialog_token={token}")?;
        }
        if let Some((tsf, minutes)) = self.bss_term {
            // Two values with a comma between them, and the daemon refuses
            // the field outright where the comma is missing
            write!(f, " bss_term={tsf},{minutes}")?;
        }
        // Each of these is searched for as a whole token, so there is no
        // spelling for off
        if self.preferred {
            f.write_str(" pref=1")?;
        }
        if self.abridged {
            f.write_str(" abridged=1")?;
        }
        if self.disassoc_imminent {
            f.write_str(" disassoc_imminent=1")?;
        }
        if self.link_removal_imminent {
            f.write_str(" link_removal_imminent=1")?;
        }
        if let Some(mbo) = self.mbo {
            write!(
                f,
                " mbo={}:{}:{}",
                mbo.reason, mbo.reassoc_delay, mbo.cell_pref
            )?;
        }
        for neighbor in self.neighbors {
            write!(f, "{neighbor}")?;
        }
        // Last, because the daemon reads it to the next space and would
        // otherwise swallow whatever followed
        if let Some(url) = self.url {
            write!(f, " url={url}")?;
        }
        Ok(())
    }
}

/// `BSS_TM_REQ` - tell a station of this device's access point to consider
/// moving.
pub fn bss_transition_request(request: TransitionRequest<'_>) -> Ok_ {
    Ok_::new(format!("BSS_TM_REQ {request}"))
}
