//! Acting as an access point: evicting stations, access control lists, and
//! moving the whole BSS.
//!
//! `CONFIG_AP` builds wpa_supplicant's ability to *be* an access point - a
//! `mode=2` network, a P2P group owner, a softAP - and every command here is
//! refused unless one is actually running. Most of them hand straight over
//! to hostapd's own handlers, which is what "one protocol, two daemons"
//! looks like from inside: the same verbs reach a hostapd control socket,
//! alongside a much larger set this crate does not cover.
//!
//! ```no_run
//! use ctrl_iface::ap::{self, Acl, AclAction, Eviction};
//! use ctrl_iface::{Buf, Client};
//!
//! let mut buf = Buf::new();
//! let mut wpa = Client::open("wlan0")?;
//! wpa.send(ap::acl(Acl::Deny, AclAction::add("02:00:00:00:01:00")), &mut buf)?;
//! wpa.send(ap::deauthenticate(Eviction::new("02:00:00:00:01:00")), &mut buf)?;
//! # Ok::<(), ctrl_iface::Error>(())
//! ```

use crate::command::{read_text, Command, Ok_};
use crate::error::Result;
use core::fmt;
use core::fmt::Write as _;
use std::borrow::Cow;

/// The address that means every station at once.
///
/// [`deauthenticate`] and [`disassociate`] check only the first octet for a
/// group bit, so any multicast address does this - but this is the one the
/// daemon's own tests use, and the one a reader will recognise.
pub const ALL_STATIONS: &str = "ff:ff:ff:ff:ff:ff";

/// Build a `DEAUTHENTICATE` or a `DISASSOCIATE`.
///
/// One type for both: upstream parses them with the same options in the
/// same order, and the only difference is which frame goes out.
#[derive(Debug, Clone, Copy)]
pub struct Eviction<'a> {
    station: &'a str,
    reason: Option<u16>,
    test: Option<bool>,
    p2p: Option<u8>,
    silent: bool,
}

impl<'a> Eviction<'a> {
    /// The station to evict, or [`ALL_STATIONS`].
    ///
    /// Without a reason the daemon sends 2, "previous authentication no
    /// longer valid".
    pub fn new(station: &'a str) -> Self {
        Eviction {
            station,
            reason: None,
            test: None,
            p2p: None,
            silent: false,
        }
    }

    /// The 802.11 reason code to give.
    pub fn reason(mut self, reason: u16) -> Self {
        self.reason = Some(reason);
        self
    }

    /// Send a frame built by hand instead of going through the normal
    /// path, encrypted or not.
    ///
    /// Test scaffolding: it does not touch the station's state, so the
    /// station stays associated as far as this device is concerned.
    pub fn test(mut self, encrypt: bool) -> Self {
        self.test = Some(encrypt);
        self
    }

    /// Send it as the P2P Manager, with this reason.
    ///
    /// Needs `CONFIG_P2P_MANAGER`; the daemon ignores the parameter rather
    /// than refusing it on a build without.
    pub fn p2p(mut self, reason: u8) -> Self {
        self.p2p = Some(reason);
        self
    }

    /// Drop the station without sending anything. `tx=0`, and
    /// present-or-absent - the daemon searches for that whole token, so
    /// there is no `tx=1`.
    pub fn silent(mut self) -> Self {
        self.silent = true;
        self
    }
}

impl fmt::Display for Eviction<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.station)?;
        // Each is found by searching the whole command for its name with a
        // leading space, so the order here is for a reader rather than the
        // parser
        if let Some(reason) = self.reason {
            write!(f, " reason={reason}")?;
        }
        if let Some(encrypt) = self.test {
            write!(f, " test={}", u8::from(encrypt))?;
        }
        if let Some(reason) = self.p2p {
            write!(f, " p2p={reason}")?;
        }
        if self.silent {
            f.write_str(" tx=0")?;
        }
        Ok(())
    }
}

/// `DEAUTHENTICATE <station> [...]` - throw a station off, back to
/// unauthenticated.
pub fn deauthenticate(eviction: Eviction<'_>) -> Ok_ {
    Ok_::new(format!("DEAUTHENTICATE {eviction}"))
}

/// `DISASSOCIATE <station> [...]` - drop the association but leave the
/// station authenticated, so it can come back without a full handshake.
pub fn disassociate(eviction: Eviction<'_>) -> Ok_ {
    Ok_::new(format!("DISASSOCIATE {eviction}"))
}

/// Which access control list to work on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acl {
    /// An allowlist: deny unless accepted.
    Accept,
    /// A blocklist: accept unless denied.
    Deny,
}

impl Acl {
    /// The verb the daemon reads.
    pub fn as_str(&self) -> &'static str {
        match self {
            Acl::Accept => "ACCEPT_ACL",
            Acl::Deny => "DENY_ACL",
        }
    }
}

/// What to do to an access control list.
///
/// The subcommands are upper case, alone among the interface's argument
/// vocabularies.
#[derive(Debug, Clone, Copy)]
pub enum AclAction<'a> {
    /// Add an address, optionally in a VLAN.
    Add {
        /// The station's address.
        address: &'a str,
        /// The VLAN to put it in. Spelt `VLAN_ID=`, and found *without* a
        /// leading space unlike every other field in these commands.
        vlan_id: Option<u16>,
    },
    /// Remove an address.
    Delete {
        /// The station's address.
        address: &'a str,
    },
    /// Empty the list.
    Clear,
}

impl<'a> AclAction<'a> {
    /// Add an address with no VLAN.
    pub fn add(address: &'a str) -> Self {
        AclAction::Add {
            address,
            vlan_id: None,
        }
    }

    /// Remove an address.
    pub fn delete(address: &'a str) -> Self {
        AclAction::Delete { address }
    }
}

impl fmt::Display for AclAction<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AclAction::Add {
                address,
                vlan_id: Some(vlan),
            } => write!(f, "ADD_MAC {address} VLAN_ID={vlan}"),
            AclAction::Add {
                address,
                vlan_id: None,
            } => write!(f, "ADD_MAC {address}"),
            AclAction::Delete { address } => write!(f, "DEL_MAC {address}"),
            AclAction::Clear => f.write_str("CLEAR"),
        }
    }
}

/// `ACCEPT_ACL` or `DENY_ACL` - change one of the access control lists.
///
/// Three of the four combinations also evict whoever the change now
/// disallows, and the daemon does that without being asked: removing from
/// the allowlist, clearing the allowlist, and adding to the blocklist. The
/// other three only ever widen who may connect, so there is nobody to
/// evict.
pub fn acl(list: Acl, action: AclAction<'_>) -> Ok_ {
    Ok_::new(format!("{} {action}", list.as_str()))
}

/// One row of an access control list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AclEntry<'a> {
    /// The station's address.
    pub address: &'a str,
    /// The VLAN it is in, or zero for none.
    pub vlan_id: u16,
}

impl<'a> AclEntry<'a> {
    /// Read every row of an `ACCEPT_ACL SHOW` or `DENY_ACL SHOW` reply.
    pub fn parse(text: &'a str) -> impl Iterator<Item = AclEntry<'a>> {
        text.lines().filter_map(|line| {
            let (address, vlan) = line.trim().split_once(" VLAN_ID=")?;
            Some(AclEntry {
                address,
                vlan_id: vlan.trim().parse().ok()?,
            })
        })
    }
}

/// The reply to an `ACCEPT_ACL SHOW` or `DENY_ACL SHOW`.
#[derive(Debug, Clone, Copy)]
pub struct AclList<'a>(&'a str);

impl<'a> AclList<'a> {
    /// Read the reply text.
    pub fn new(text: &'a str) -> Self {
        AclList(text)
    }

    /// One [`AclEntry`] per row.
    pub fn iter(&self) -> impl Iterator<Item = AclEntry<'a>> {
        AclEntry::parse(self.0)
    }

    /// The reply text, exactly as it arrived.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

/// `ACCEPT_ACL SHOW` or `DENY_ACL SHOW` - read a list back.
#[derive(Debug, Clone)]
pub struct ShowAcl(String);

impl Command for ShowAcl {
    type Output<'a> = AclList<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.0)
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<AclList<'a>> {
        Ok(AclList::new(read_text(&self.0, reply)?))
    }
}

/// `ACCEPT_ACL SHOW` or `DENY_ACL SHOW` - see [`ShowAcl`].
///
/// An empty list is an empty reply, which is a list with nothing in it
/// rather than a refusal.
pub fn acl_show(list: Acl) -> ShowAcl {
    ShowAcl(format!("{} SHOW", list.as_str()))
}

/// Build a `CHAN_SWITCH`.
///
/// Moves the whole BSS to another channel, announcing it in beacons for
/// `count` beacon intervals first so the stations follow rather than fall
/// off. Also accepted on a mesh interface, not only an access point.
#[derive(Debug, Clone, Copy)]
pub struct ChannelSwitch {
    count: u8,
    frequency: u32,
    center_freq1: Option<u32>,
    center_freq2: Option<u32>,
    bandwidth: Option<u32>,
    sec_channel_offset: Option<i32>,
    punct_bitmap: Option<u32>,
    block_tx: bool,
    ht: bool,
    vht: bool,
    he: bool,
    eht: bool,
}

impl ChannelSwitch {
    /// How many beacon intervals to announce for, and where to go, in MHz.
    ///
    /// A count of zero switches immediately, and a frequency of zero is
    /// refused - the daemon reads it with `atoi` and treats the zero a
    /// non-numeric value also gives as invalid.
    pub fn new(count: u8, frequency: u32) -> Self {
        ChannelSwitch {
            count,
            frequency,
            center_freq1: None,
            center_freq2: None,
            bandwidth: None,
            sec_channel_offset: None,
            punct_bitmap: None,
            block_tx: false,
            ht: false,
            vht: false,
            he: false,
            eht: false,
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

    /// Which 20 MHz subchannels to puncture, as a bitmap.
    pub fn punct_bitmap(mut self, bitmap: u32) -> Self {
        self.punct_bitmap = Some(bitmap);
        self
    }

    /// Stop transmitting until the switch happens. `blocktx`, a bare token.
    pub fn block_tx(mut self) -> Self {
        self.block_tx = true;
        self
    }

    /// Announce HT.
    pub fn ht(mut self) -> Self {
        self.ht = true;
        self
    }

    /// Announce VHT. Does not imply [`ht`](Self::ht): the daemon searches
    /// for each separately and `" ht"` is not found inside `" vht"`.
    pub fn vht(mut self) -> Self {
        self.vht = true;
        self
    }

    /// Announce HE.
    pub fn he(mut self) -> Self {
        self.he = true;
        self
    }

    /// Announce EHT. This one *does* imply [`he`](Self::he), which the
    /// daemon sets itself - the only one of the four that carries another.
    pub fn eht(mut self) -> Self {
        self.eht = true;
        self
    }
}

impl fmt::Display for ChannelSwitch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.count, self.frequency)?;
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
        if let Some(bitmap) = self.punct_bitmap {
            write!(f, " punct_bitmap={bitmap}")?;
        }
        if self.block_tx {
            f.write_str(" blocktx")?;
        }
        if self.ht {
            f.write_str(" ht")?;
        }
        if self.vht {
            f.write_str(" vht")?;
        }
        if self.he {
            f.write_str(" he")?;
        }
        if self.eht {
            f.write_str(" eht")?;
        }
        Ok(())
    }
}

/// `CHAN_SWITCH` - move the whole BSS to another channel.
pub fn channel_switch(request: ChannelSwitch) -> Ok_ {
    let mut text = String::from("CHAN_SWITCH ");
    let _ = write!(text, "{request}");
    Ok_::new(text)
}

/// `STOP_AP` - stop beaconing and drop the stations, leaving the interface
/// up.
///
/// Not the same as removing the interface: the access point can be started
/// again without one being created.
pub fn stop() -> Ok_ {
    Ok_::new(String::from("STOP_AP"))
}

/// `UPDATE_BEACON` - rebuild the beacon and association response after the
/// elements they carry have changed.
///
/// How a caller rotates what it advertises - the vendor elements set with
/// `ap_vendor_elements` and `ap_assocresp_elements` - without restarting
/// the access point and dropping everyone on it.
pub fn update_beacon() -> Ok_ {
    Ok_::new(String::from("UPDATE_BEACON"))
}
