//! Pre-Association Security Negotiation: a key with an access point this
//! device is not associated to.
//!
//! The point of it is that there is no association: PASN establishes a PTK
//! with a peer over authentication frames alone, which is what secure FTM
//! ranging and 802.11az are built on. The keys it produces live in the PTKSA
//! cache, which [`cache_list`] reads and which nothing else in the interface
//! exposes.
//!
//! All four need `CONFIG_PASN`.
//!
//! ```no_run
//! use ctrl_iface::pasn::{self, Akm, Cipher, Start};
//! use ctrl_iface::{Buf, Client};
//!
//! let mut buf = Buf::new();
//! let mut wpa = Client::open("wlan0")?;
//! wpa.send(
//!     pasn::start(Start::new("02:00:00:00:01:00", Akm::Pasn, Cipher::Ccmp, 19)),
//!     &mut buf,
//! )?;
//! for entry in wpa.send(pasn::cache_list(), &mut buf)?.iter() {
//!     println!("{} {}", entry.address, entry.cipher);
//! }
//! # Ok::<(), ctrl_iface::Error>(())
//! ```

use crate::command::{read_text, Command, Ok_};
use crate::error::Result;
use core::fmt;
use std::borrow::Cow;

/// The authentication and key management suite a PASN exchange uses.
///
/// A closed list, matched as whole tokens: the daemon compares
/// `akmp=<name>` against each of these and refuses anything else. Several
/// are themselves behind a build option - `Ft*` needs `CONFIG_IEEE80211R`,
/// `Sae*` needs `CONFIG_SAE`, `Fils*` needs `CONFIG_FILS` - so which of
/// them a daemon accepts is narrower than this type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Akm {
    /// PASN itself, with no prior relationship - the unauthenticated case.
    Pasn,
    /// Fast transition with a pre-shared key.
    FtPsk,
    /// Fast transition with 802.1X.
    FtEap,
    /// The same over SHA-384.
    FtEapSha384,
    /// SAE, using a password already shared with the access point.
    Sae,
    /// SAE with a variable-length key.
    SaeExtKey,
    /// FILS over SHA-256.
    FilsSha256,
    /// FILS over SHA-384.
    FilsSha384,
}

impl Akm {
    /// The name as the daemon spells it.
    pub fn as_str(&self) -> &'static str {
        match self {
            Akm::Pasn => "PASN",
            Akm::FtPsk => "FT-PSK",
            Akm::FtEap => "FT-EAP",
            Akm::FtEapSha384 => "FT-EAP-SHA384",
            Akm::Sae => "SAE",
            Akm::SaeExtKey => "SAE-EXT-KEY",
            Akm::FilsSha256 => "FILS-SHA256",
            Akm::FilsSha384 => "FILS-SHA384",
        }
    }
}

impl fmt::Display for Akm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The pairwise cipher a PASN exchange protects with.
///
/// Four, matched as whole tokens like [`Akm`]. Not
/// [`crate::security::Security`]'s vocabulary: that describes what an access
/// point advertises, where this is what one exchange is being asked to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    /// CCMP-128.
    Ccmp,
    /// CCMP-256.
    Ccmp256,
    /// GCMP-128.
    Gcmp,
    /// GCMP-256.
    Gcmp256,
}

impl Cipher {
    /// The name as the daemon spells it.
    pub fn as_str(&self) -> &'static str {
        match self {
            Cipher::Ccmp => "CCMP",
            Cipher::Ccmp256 => "CCMP-256",
            Cipher::Gcmp => "GCMP",
            Cipher::Gcmp256 => "GCMP-256",
        }
    }
}

impl fmt::Display for Cipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Build a `PASN_START`.
///
/// The four in [`Start::new`] are required together: the daemon checks all
/// of them once the tokens are read and fails the command where any is
/// missing, so there is no useful partial form.
#[derive(Debug, Clone, Copy)]
pub struct Start<'a> {
    bssid: &'a str,
    akmp: Akm,
    cipher: Cipher,
    group: u16,
    network_id: Option<crate::id::NetworkId>,
    comeback: Option<&'a str>,
}

impl<'a> Start<'a> {
    /// The peer, the suite, the cipher, and the finite cyclic group to
    /// derive over - 19 for the 256-bit elliptic curve the specification
    /// makes mandatory.
    pub fn new(bssid: &'a str, akmp: Akm, cipher: Cipher, group: u16) -> Self {
        Start {
            bssid,
            akmp,
            cipher,
            group,
            network_id: None,
            comeback: None,
        }
    }

    /// The configured network to take credentials from, for a suite that
    /// needs them.
    pub fn network(mut self, id: crate::id::NetworkId) -> Self {
        self.network_id = Some(id);
        self
    }

    /// A comeback token from an earlier attempt the access point deferred,
    /// as a hexdump.
    ///
    /// An empty one, or an odd number of digits, is refused - and so is a
    /// second, which this builder cannot produce.
    pub fn comeback(mut self, hex: &'a str) -> Self {
        self.comeback = Some(hex);
        self
    }
}

impl fmt::Display for Start<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "bssid={} akmp={} cipher={} group={}",
            self.bssid, self.akmp, self.cipher, self.group
        )?;
        if let Some(id) = self.network_id {
            write!(f, " nid={id}")?;
        }
        if let Some(comeback) = self.comeback {
            write!(f, " comeback={comeback}")?;
        }
        Ok(())
    }
}

/// `PASN_START` - negotiate a key with an access point without associating
/// to it.
pub fn start(request: Start<'_>) -> Ok_ {
    Ok_::new(format!("PASN_START {request}"))
}

/// `PASN_STOP` - abandon the exchanges in flight.
pub fn stop() -> Ok_ {
    Ok_::new(String::from("PASN_STOP"))
}

/// `PASN_DEAUTH bssid=<address>` - tear down an established PASN
/// association.
///
/// Spelt `bssid=` rather than taking the address bare, unlike most commands
/// that name one peer.
pub fn deauthenticate(bssid: &str) -> Ok_ {
    Ok_::new(format!("PASN_DEAUTH bssid={bssid}"))
}

/// One row of a `PTKSA_CACHE_LIST` reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheEntry<'a> {
    /// The row's position in the cache, counted from zero as it is printed.
    pub index: u32,
    /// The peer the key is with.
    pub address: &'a str,
    /// The cipher, as the daemon names it.
    pub cipher: &'a str,
    /// Seconds until the entry expires.
    pub expiration: u64,
    /// The temporal key, as a hexdump.
    pub tk: &'a str,
    /// The key derivation key, as a hexdump, where the exchange produced
    /// one. Empty otherwise - the daemon writes the separator either way,
    /// so an absent KDK is a row one field short rather than a malformed
    /// one.
    pub kdk: &'a str,
}

impl<'a> CacheEntry<'a> {
    /// Read every row of a `PTKSA_CACHE_LIST` reply.
    ///
    /// Not [`crate::reply::table`]: this is the one table in the interface
    /// whose columns are separated by spaces and whose header is a sentence
    /// (`Index / ADDR / Cipher / ...`) rather than the column names.
    pub fn parse(text: &'a str) -> impl Iterator<Item = CacheEntry<'a>> {
        text.lines().skip(1).filter_map(|line| {
            let mut fields = line.split_whitespace();
            let entry = CacheEntry {
                index: fields.next()?.parse().ok()?,
                address: fields.next()?,
                cipher: fields.next()?,
                expiration: fields.next()?.parse().ok()?,
                tk: fields.next()?,
                // Written as an empty hexdump where the exchange derived no
                // KDK, which leaves nothing for split_whitespace to yield
                kdk: fields.next().unwrap_or(""),
            };
            Some(entry)
        })
    }
}

/// The `PTKSA_CACHE_LIST` reply.
#[derive(Debug, Clone, Copy)]
pub struct Cache<'a>(&'a str);

impl<'a> Cache<'a> {
    /// Read the reply text.
    pub fn new(text: &'a str) -> Self {
        Cache(text)
    }

    /// One [`CacheEntry`] per row.
    pub fn iter(&self) -> impl Iterator<Item = CacheEntry<'a>> {
        CacheEntry::parse(self.0)
    }

    /// The reply text, exactly as it arrived.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

/// `PTKSA_CACHE_LIST` - the keys PASN has established.
#[derive(Debug, Clone, Copy)]
pub struct GetCache;

impl Command for GetCache {
    type Output<'a> = Cache<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed("PTKSA_CACHE_LIST")
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Cache<'a>> {
        Ok(Cache::new(read_text("PTKSA_CACHE_LIST", reply)?))
    }
}

/// `PTKSA_CACHE_LIST` - see [`GetCache`].
///
/// The keys themselves are in the reply, so what a caller does with it is
/// worth thinking about: this is the one command in the interface that hands
/// out live temporal keys.
pub fn cache_list() -> GetCache {
    GetCache
}
