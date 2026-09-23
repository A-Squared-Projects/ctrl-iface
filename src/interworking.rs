//! Interworking and Hotspot 2.0: finding a network by what it offers rather
//! than by its name.
//!
//! A station normally picks a network from a list of SSIDs. Interworking
//! picks one by asking each access point, before associating, what realms it
//! can authenticate against and what networks it reaches - so a credential
//! matches an access point never seen before. The asking is done with ANQP
//! over GAS, which is what most of these commands are.
//!
//! `CONFIG_INTERWORKING` builds all but [`hs20_anqp_get`] and
//! [`nai_home_realm_list`], which need `CONFIG_HS20`.
//!
//! The credentials matched against are the [`Cred`](crate::Cred) family the
//! client already carries - `ADD_CRED`, `SET_CRED`, `LIST_CREDS` - which is
//! why they are numbered separately from networks.
//!
//! ```no_run
//! use ctrl_iface::interworking as iw;
//! use ctrl_iface::{Buf, Client};
//!
//! let mut buf = Buf::new();
//! let mut wpa = Client::open("wlan0")?;
//! // Answers immediately; the matches arrive as INTERWORKING-AP events
//! wpa.send(iw::select(true, &[]), &mut buf)?;
//! # Ok::<(), ctrl_iface::Error>(())
//! ```

use crate::command::{FreqRange, Ok_, ReturnsId, ReturnsText};
use crate::id::NetworkId;
use core::fmt;
use core::fmt::Write as _;

/// `FETCH_ANQP` - ask every access point in the scan results for its ANQP
/// information.
///
/// Answers as soon as the fetching starts. What comes back arrives as
/// `ANQP-QUERY-DONE` and `RX-ANQP` events, one set per access point, so a
/// caller wanting the results needs an attached connection.
pub fn fetch_anqp() -> Ok_ {
    Ok_::new(String::from("FETCH_ANQP"))
}

/// `STOP_FETCH_ANQP` - stop part-way through.
pub fn stop_fetch_anqp() -> Ok_ {
    Ok_::new(String::from("STOP_FETCH_ANQP"))
}

/// `INTERWORKING_SELECT [auto] [freq=<ranges>]` - look for an access point a
/// configured credential matches.
///
/// `auto` connects to the best match rather than reporting it. Without it
/// the matches arrive as `INTERWORKING-AP` events and the choice is the
/// caller's, made with [`connect`].
///
/// The daemon finds `auto` by searching the whole command, so it is written
/// first here; an empty range list leaves the frequencies unrestricted.
pub fn select(auto: bool, frequencies: &[FreqRange]) -> Ok_ {
    let mut text = String::from("INTERWORKING_SELECT");
    if auto {
        text.push_str(" auto");
    }
    if !frequencies.is_empty() {
        text.push_str(" freq=");
        for (index, range) in frequencies.iter().enumerate() {
            if index > 0 {
                text.push(',');
            }
            let _ = write!(text, "{range}");
        }
    }
    Ok_::new(text)
}

/// `INTERWORKING_CONNECT <bssid>` - associate to a match, building the
/// network from the credential that matched it.
///
/// The access point has to be in the BSS table with its SSID known, which
/// [`select`] or a scan puts there - the daemon looks it up rather than
/// taking the caller's word for it.
pub fn connect(bssid: &str) -> Ok_ {
    Ok_::new(format!("INTERWORKING_CONNECT {bssid}"))
}

/// `INTERWORKING_ADD_NETWORK <bssid>` - build the network without
/// associating, answering its id.
///
/// The same work as [`connect`] stopping one step short, which is how a
/// caller inspects or amends what Interworking would have joined before it
/// joins it.
pub fn add_network(bssid: &str) -> ReturnsId<NetworkId> {
    ReturnsId::new(format!("INTERWORKING_ADD_NETWORK {bssid}"))
}

/// One entry of an [`anqp_get`] query.
///
/// Three vocabularies in one comma-separated list: the standard Info IDs as
/// numbers, and the Hotspot 2.0 and MBO subtypes under their own prefixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Element {
    /// A standard ANQP Info ID - 257 for the Venue Name, 263 for the NAI
    /// Realm, 268 for the Domain Name.
    Id(u16),
    /// A Hotspot 2.0 subtype, 1 to 31. Needs `CONFIG_HS20`, without which
    /// the daemon refuses the whole query rather than skipping the entry.
    Hs20(u8),
    /// An MBO subtype. Needs `CONFIG_MBO`, and likewise.
    Mbo(u8),
}

impl fmt::Display for Element {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Element::Id(id) => id.fmt(f),
            Element::Hs20(subtype) => write!(f, "hs20:{subtype}"),
            Element::Mbo(subtype) => write!(f, "mbo:{subtype}"),
        }
    }
}

/// `ANQP_GET <addr> [freq=<MHz>] <elements>` - ask one access point for
/// particular ANQP elements.
///
/// The list is comma-separated with no spaces: a space ends it, and what
/// follows is not read. An `Id(0)` is dropped rather than sent, and a query
/// that ends up empty is refused.
///
/// Answers as soon as the query is sent; the elements themselves arrive as
/// `RX-ANQP` events.
pub fn anqp_get(address: &str, frequency: Option<u32>, elements: &[Element]) -> Ok_ {
    let mut text = match frequency {
        Some(mhz) => format!("ANQP_GET {address} freq={mhz} "),
        None => format!("ANQP_GET {address} "),
    };
    for (index, element) in elements.iter().enumerate() {
        if index > 0 {
            text.push(',');
        }
        let _ = write!(text, "{element}");
    }
    Ok_::new(text)
}

/// `GAS_REQUEST <addr> <advertisement protocol> [query]` - send a GAS query
/// of this caller's own devising.
///
/// The escape hatch under [`anqp_get`]: both hexdumps go out as they are,
/// so an advertisement protocol this crate has never heard of works the
/// same as one it has. An odd number of digits in either is refused.
pub fn gas_request(address: &str, advertisement_protocol: &str, query: Option<&str>) -> Ok_ {
    Ok_::new(match query {
        Some(query) => format!("GAS_REQUEST {address} {advertisement_protocol} {query}"),
        None => format!("GAS_REQUEST {address} {advertisement_protocol}"),
    })
}

/// Which part of a GAS response to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    /// The first octet to read, counted from zero.
    pub start: usize,
    /// How many octets to read. A range past the end of the response is
    /// refused with `FAIL-Invalid range`, and one too long for a single
    /// datagram with `FAIL-Too long response`.
    pub length: usize,
}

/// `GAS_RESPONSE_GET <addr> <dialog token> [<start>,<length>]` - read a GAS
/// response the daemon is holding, as a hexdump.
///
/// Only the last two responses are kept, and only for the address and
/// dialog token they arrived under - the pair comes from the
/// `GAS-RESPONSE-INFO` event.
///
/// **Reading to the end frees it.** The daemon drops the response once the
/// last octet has been fetched, so a caller reading it in pieces gets one
/// pass and no second chance; a reply lost to a short buffer is a response
/// gone. Reading it whole, where it fits, has no such edge.
pub fn gas_response_get(address: &str, dialog_token: u8, range: Option<Range>) -> ReturnsText {
    ReturnsText::new(match range {
        Some(range) => format!(
            "GAS_RESPONSE_GET {address} {dialog_token} {},{}",
            range.start, range.length
        ),
        None => format!("GAS_RESPONSE_GET {address} {dialog_token}"),
    })
}

/// `HS20_ANQP_GET <addr> <subtypes>` - ask for Hotspot 2.0 elements alone.
///
/// The same as naming [`Element::Hs20`] entries in [`anqp_get`], in the
/// spelling that predates that command growing the `hs20:` prefix. Subtypes
/// are 1 to 31; a zero or an empty list is refused.
pub fn hs20_anqp_get(address: &str, subtypes: &[u8]) -> Ok_ {
    let mut text = format!("HS20_ANQP_GET {address} ");
    for (index, subtype) in subtypes.iter().enumerate() {
        if index > 0 {
            text.push(',');
        }
        let _ = write!(text, "{subtype}");
    }
    Ok_::new(text)
}

/// Which home realms to ask an access point about.
#[derive(Debug, Clone, Copy)]
pub enum HomeRealm<'a> {
    /// A realm by name, which the daemon encodes.
    Name(&'a str),
    /// An already-encoded NAI Home Realm Query, as a hexdump.
    Encoded(&'a str),
}

impl fmt::Display for HomeRealm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HomeRealm::Name(realm) => write!(f, "realm={realm}"),
            HomeRealm::Encoded(hex) => f.write_str(hex),
        }
    }
}

/// `HS20_GET_NAI_HOME_REALM_LIST <addr> [realm=<name>|<hexdump>]` - ask
/// whether an access point can reach a realm.
///
/// `None` uses the realm of the first configured credential, and is refused
/// where there is none - so it is a shorthand rather than a wildcard.
pub fn nai_home_realm_list(address: &str, realm: Option<HomeRealm<'_>>) -> Ok_ {
    Ok_::new(match realm {
        Some(realm) => format!("HS20_GET_NAI_HOME_REALM_LIST {address} {realm}"),
        None => format!("HS20_GET_NAI_HOME_REALM_LIST {address}"),
    })
}
