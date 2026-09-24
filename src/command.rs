//! The command vocabulary, written once and free of I/O.
//!
//! A command is a value that knows two things: the text to send, and how to
//! read the reply. Neither involves a socket, so the sync and async drivers
//! are two callers of this module rather than two implementations of it - and
//! a command added here is available to both without being written twice.

use crate::error::{Error, ParseError, Result};
use crate::id::{CredId, NetworkId};
use crate::reply::{
    addressed, Bss, BssMask, Cred, DriverFlags, Links, LogLevel, LogSettings, Network, P2pPeer,
    PmksaEntry, ScanResult, SignalPoll, Station, Status, Vars,
};
use core::fmt;
use core::marker::PhantomData;
use core::str::FromStr;
use std::borrow::Cow;
use std::collections::HashSet;

/// The daemon did as asked.
pub const REPLY_OK: &str = "OK";
/// A refusal. `FAIL-BUSY` and friends share the prefix.
pub const REPLY_FAIL: &str = "FAIL";
/// The answer to `PING`.
pub const REPLY_PONG: &str = "PONG";
/// The daemon does not know this command.
pub const REPLY_UNKNOWN: &str = "UNKNOWN COMMAND";

/// A reply, still in the caller's buffer.
#[derive(Debug, Clone, Copy)]
pub struct Reply<'a>(pub(crate) &'a str);

impl<'a> Reply<'a> {
    /// The reply text, exactly as it arrived bar a trailing newline.
    pub fn as_str(&self) -> &'a str {
        self.0
    }

    /// True where the daemon answered `OK`.
    pub fn is_ok(&self) -> bool {
        self.0.trim() == REPLY_OK
    }

    /// Read the reply as a `variable=value` block.
    pub fn vars(&self) -> Vars<'a> {
        Vars::new(self.0)
    }
}

/// The rows of a `SCAN_RESULTS` reply.
#[derive(Debug, Clone, Copy)]
pub struct ScanResults<'a>(&'a str);

impl<'a> ScanResults<'a> {
    /// One [`ScanResult`] per row. Unparsable rows are skipped.
    pub fn iter(&self) -> impl Iterator<Item = ScanResult<'a>> {
        ScanResult::parse(self.0)
    }

    /// The reply text, exactly as it arrived.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

/// Decide what an `OK`/`FAIL` reply means.
///
/// `UNKNOWN COMMAND` is separated from a refusal because the remedy differs:
/// the command is not wrong, this daemon is older than it or is the other
/// daemon, and an optional walk ends on it rather than failing.
pub fn classify(command: &str, reply: &str) -> Result<()> {
    let text = reply.trim();
    if text == REPLY_OK {
        Ok(())
    } else if text.starts_with(REPLY_UNKNOWN) {
        Err(Error::UnknownCommand {
            command: command.to_owned(),
        })
    } else {
        Err(Error::Refused {
            command: command.to_owned(),
            reply: text.to_owned(),
        })
    }
}

/// One control-interface command: the text to send, and how to read the reply.
///
/// The output borrows the reply, so it borrows the caller's buffer rather than
/// the connection - which is what lets a walk hold one reply while issuing the
/// next command.
pub trait Command {
    /// What reading the reply produces.
    type Output<'a>;

    /// The command text. Borrowed where the command is a constant, so the
    /// common case allocates nothing.
    fn to_command(&self) -> Cow<'_, str>;

    /// Read the reply.
    fn parse<'a>(&self, reply: &'a str) -> Result<Self::Output<'a>>;
}

/// Send a command verbatim and take its reply unread - the escape hatch for
/// anything without a typed method.
#[derive(Debug, Clone, Copy)]
pub struct Raw<'c>(pub &'c str);

impl Command for Raw<'_> {
    type Output<'a> = Reply<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.0)
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Reply<'a>> {
        Ok(Reply(reply))
    }
}

/// Where a command has to pass through a router before it reaches a
/// dispatcher.
///
/// Both daemons put one in front of some sockets: the global socket reads
/// `IFNAME=<name>` and hands the rest to that interface, hostapd's MLD
/// socket reads `LINKID <n>` and hands the rest to that link. A router is
/// not a command, and what it answers is not the command's answer - so the
/// prefix and the refusals travel together, and [`Routed`] tells one from
/// the other before the wrapped command sees either.
pub trait Router {
    /// The text that goes in front of a routed command.
    fn prefix(&self) -> Cow<'_, str>;

    /// What this router answers instead of passing the command down.
    ///
    /// These are the router's own words, not the dispatcher's, and they are
    /// matched whole: a reply that merely starts with one is the
    /// dispatcher's business.
    fn refusals(&self) -> &'static [&'static str];
}

/// What a global control socket answers for an interface it does not have.
pub const REPLY_NO_IFNAME_MATCH: &str = "FAIL-NO-IFNAME-MATCH";

/// One interface of a daemon, addressed through a global control socket.
///
/// A global socket - wpa_supplicant's `-g`, hostapd's `-g` - has a
/// vocabulary of its own and reaches the per-interface dispatcher only
/// through this prefix, which it strips before handing the rest down. Both
/// daemons read it the same way and both check it before anything else, so
/// the prefix wins over a global verb of the same name.
///
/// The name goes out verbatim, as every value here does. The daemon splits
/// it at the first space, so a name carrying one addresses whatever precedes
/// it and pushes the remainder into the command, where it fails as a command
/// rather than silently succeeding as the wrong one.
#[derive(Debug, Clone, Copy)]
pub struct Ifname<'n>(pub &'n str);

impl Router for Ifname<'_> {
    fn prefix(&self) -> Cow<'_, str> {
        Cow::Owned(format!("IFNAME={}", self.0))
    }

    fn refusals(&self) -> &'static [&'static str] {
        &[REPLY_NO_IFNAME_MATCH]
    }
}

/// A command with a router's prefix in front of it.
///
/// The prefix is not the whole of it. A router answers refusals of its own,
/// and they have to be told from the wrapped command's reply *before* that
/// command reads it: `STATUS` parses into variables, and a refusal with no
/// `=` in it is a block of no fields - an empty status rather than an error.
/// Every permissive parser here has that failure mode, so the check belongs
/// at the router rather than in each of them.
///
/// The error also names the text that went out, prefix and all. A wrapped
/// command knows only its own spelling, and which interface or link was
/// addressed is the first thing a reader of the error wants.
#[derive(Debug, Clone, Copy)]
pub struct Routed<R, C> {
    /// Where to send it.
    pub router: R,
    /// What to send.
    pub command: C,
}

impl<R: Router, C: Command> Command for Routed<R, C> {
    type Output<'a> = C::Output<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Owned(format!(
            "{} {}",
            self.router.prefix(),
            self.command.to_command()
        ))
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<C::Output<'a>> {
        let text = reply.trim();
        if self.router.refusals().contains(&text) {
            return Err(Error::Refused {
                command: self.to_command().into_owned(),
                reply: text.to_owned(),
            });
        }
        self.command
            .parse(reply)
            .map_err(|error| error.sent_as(&self.to_command()))
    }
}

/// A command that answers `OK` or `FAIL`.
#[derive(Debug, Clone)]
pub struct Ok_(pub String);

impl Command for Ok_ {
    type Output<'a> = ();

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.0)
    }

    fn parse(&self, reply: &str) -> Result<()> {
        classify(&self.0, reply)
    }
}

/// `PING` - check the daemon is answering.
#[derive(Debug, Clone, Copy)]
pub struct Ping;

impl Command for Ping {
    type Output<'a> = bool;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed("PING")
    }

    fn parse(&self, reply: &str) -> Result<bool> {
        Ok(reply.trim() == REPLY_PONG)
    }
}

/// `STATUS`, or `STATUS-VERBOSE`.
#[derive(Debug, Clone, Copy, Default)]
pub struct GetStatus {
    /// Ask for the verbose block, which carries rather more variables.
    pub verbose: bool,
}

impl Command for GetStatus {
    type Output<'a> = Status<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed(if self.verbose {
            "STATUS-VERBOSE"
        } else {
            "STATUS"
        })
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Status<'a>> {
        Ok(Status(Vars::new(reply)))
    }
}

/// `SCAN_RESULTS`.
#[derive(Debug, Clone, Copy)]
pub struct GetScanResults;

impl Command for GetScanResults {
    type Output<'a> = ScanResults<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed("SCAN_RESULTS")
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<ScanResults<'a>> {
        Ok(ScanResults(reply))
    }
}

/// `BSS <selector>`, optionally with a field mask.
///
/// The documented selectors are a BSSID and an index into the scan results;
/// the daemon also takes `ID-<id>`, `FIRST`, `LAST`, `NEXT-<id>`, `CURRENT`
/// and `p2p_dev_addr=<addr>`.
#[derive(Debug, Clone, Copy)]
pub struct GetBss<'s> {
    /// Which BSS.
    pub selector: &'s str,
    /// The fields wanted; every field when `None`, which is also how the
    /// daemon reads an explicit mask of 0.
    pub mask: Option<BssMask>,
}

impl Command for GetBss<'_> {
    type Output<'a> = Bss<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        match self.mask {
            Some(mask) => Cow::Owned(format!("BSS {} MASK={:#x}", self.selector, mask.bits())),
            None => Cow::Owned(format!("BSS {}", self.selector)),
        }
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Bss<'a>> {
        Ok(Bss(Vars::new(reply)))
    }
}

/// The state of a walk over the daemon's BSS table, without the I/O.
///
/// Held by both drivers' walks, so the rule for what to ask next and when to
/// stop is written once.
#[derive(Debug)]
pub(crate) struct BssCursor {
    mask: Option<BssMask>,
    selector: String,
    seen: HashSet<u32>,
}

impl BssCursor {
    pub(crate) fn new(mask: Option<BssMask>) -> Self {
        BssCursor {
            // ID is added when missing, since the walk is keyed on it
            mask: mask.map(|mask| mask | BssMask::ID),
            selector: String::from("FIRST"),
            seen: HashSet::new(),
        }
    }

    pub(crate) fn command(&self) -> GetBss<'_> {
        GetBss {
            selector: &self.selector,
            mask: self.mask,
        }
    }

    /// Record this entry and aim at the next, or say the walk is over.
    ///
    /// An expiry mid-walk costs the tail: `NEXT-<id>` on an id that has just
    /// been dropped answers empty, indistinguishable from the end of the
    /// table. An id seen twice would walk forever; a daemon answering `NEXT`
    /// with the same BSS is broken, but looping on it is worse.
    pub(crate) fn advance(&mut self, bss: &Bss<'_>) -> Result<bool, ParseError> {
        if bss.is_empty() {
            return Ok(false);
        }
        let Some(id) = bss.id()? else {
            return Ok(false);
        };
        if !self.seen.insert(id) {
            return Ok(false);
        }
        self.selector = format!("NEXT-{id}");
        Ok(true)
    }
}

/// A reply read as a `variable=value` block and nothing more - `MIB`, and
/// anything undocumented that answers in the same shape.
#[derive(Debug, Clone, Copy)]
pub struct GetMib;

impl Command for GetMib {
    type Output<'a> = Vars<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed("MIB")
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Vars<'a>> {
        Ok(Vars::new(reply))
    }
}

/// `SIGNAL_POLL`.
#[derive(Debug, Clone, Copy)]
pub struct GetSignalPoll;

impl Command for GetSignalPoll {
    type Output<'a> = SignalPoll<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed("SIGNAL_POLL")
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<SignalPoll<'a>> {
        // Not associated is not a variable: the command answers FAIL, which
        // parses to a block whose every accessor is None
        Ok(SignalPoll(Vars::new(reply)))
    }
}

/// `SET <variable> <value>`.
///
/// The value is used verbatim - case and encoding are meaningful, and a
/// credential that is re-cased is a different credential.
#[derive(Debug, Clone, Copy)]
pub struct SetVariable<'v> {
    /// The variable to set.
    pub variable: &'v str,
    /// Its new value.
    pub value: &'v str,
}

impl Command for SetVariable<'_> {
    type Output<'a> = ();

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Owned(format!("SET {} {}", self.variable, self.value))
    }

    fn parse(&self, reply: &str) -> Result<()> {
        classify(&self.to_command(), reply)
    }
}

/// The rows of a `PMKSA` reply.
#[derive(Debug, Clone, Copy)]
pub struct Pmksa<'a>(&'a str);

impl<'a> Pmksa<'a> {
    /// One entry per row.
    pub fn iter(&self) -> impl Iterator<Item = PmksaEntry<'a>> {
        PmksaEntry::parse(self.0)
    }
}

/// `PMKSA` - the PMKSA cache.
#[derive(Debug, Clone, Copy)]
pub struct GetPmksa;

impl Command for GetPmksa {
    type Output<'a> = Pmksa<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed("PMKSA")
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Pmksa<'a>> {
        Ok(Pmksa(reply))
    }
}

/// A whitespace-separated list reply - `GET_CAPABILITY`, `INTERFACES`.
#[derive(Debug, Clone, Copy)]
pub struct Words<'a>(&'a str);

impl<'a> Words<'a> {
    /// The entries.
    pub fn iter(&self) -> impl Iterator<Item = &'a str> {
        self.0.split_whitespace()
    }

    /// Whether a given entry is present. Exact, where a substring check on
    /// the raw reply is not: `SAE` also appears inside `FT-SAE`.
    pub fn contains(&self, entry: &str) -> bool {
        self.iter().any(|word| word == entry)
    }

    /// The reply text, exactly as it arrived.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

/// `GET_CAPABILITY <option>`, optionally `strict`.
#[derive(Debug, Clone, Copy)]
pub struct GetCapability<'o> {
    /// What to ask about: `eap`, `pairwise`, `group`, `key_mgmt`, `proto`,
    /// `auth_alg`, `modes`, `channels`, `freq`.
    pub option: &'o str,
    /// Ask for only what this build really supports, rather than everything
    /// the daemon knows how to name.
    pub strict: bool,
}

impl Command for GetCapability<'_> {
    type Output<'a> = Words<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Owned(match self.strict {
            true => format!("GET_CAPABILITY {} strict", self.option),
            false => format!("GET_CAPABILITY {}", self.option),
        })
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Words<'a>> {
        Ok(Words(reply))
    }
}

/// `INTERFACES` - which interfaces this daemon is managing. Answered by the
/// global control socket wpa_supplicant is given with `-g`.
#[derive(Debug, Clone, Copy)]
pub struct GetInterfaces;

impl Command for GetInterfaces {
    type Output<'a> = Words<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed("INTERFACES")
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Words<'a>> {
        Ok(Words(reply))
    }
}

/// The rows of a `LIST_NETWORKS` reply.
#[derive(Debug, Clone, Copy)]
pub struct Networks<'a>(&'a str);

impl<'a> Networks<'a> {
    /// One [`Network`] per row.
    pub fn iter(&self) -> impl Iterator<Item = Network<'a>> {
        Network::parse(self.0)
    }

    /// The reply text, exactly as it arrived.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

/// `LIST_NETWORKS`, optionally continued from the last id seen.
#[derive(Debug, Clone, Copy, Default)]
pub struct ListNetworks {
    /// Continue after this id. The daemon's `LAST_ID=` continuation exists
    /// because the reply is one datagram and a long list is cut short.
    pub after: Option<NetworkId>,
}

impl Command for ListNetworks {
    type Output<'a> = Networks<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        match self.after {
            Some(id) => Cow::Owned(format!("LIST_NETWORKS LAST_ID={id}")),
            None => Cow::Borrowed("LIST_NETWORKS"),
        }
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Networks<'a>> {
        Ok(Networks(reply))
    }
}

/// `ADD_NETWORK` - create a new, empty, disabled network.
#[derive(Debug, Clone, Copy)]
pub struct AddNetwork;

impl Command for AddNetwork {
    type Output<'a> = NetworkId;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed("ADD_NETWORK")
    }

    fn parse(&self, reply: &str) -> Result<NetworkId> {
        read_id("ADD_NETWORK", reply)
    }
}

/// `GET_NETWORK <id> <variable>`.
#[derive(Debug, Clone, Copy)]
pub struct GetNetwork<'v> {
    /// Which network.
    pub id: NetworkId,
    /// Which variable.
    pub variable: &'v str,
}

impl Command for GetNetwork<'_> {
    type Output<'a> = &'a str;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Owned(format!("GET_NETWORK {} {}", self.id, self.variable))
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<&'a str> {
        read_text(&self.to_command(), reply)
    }
}

/// `SET_NETWORK <id> <variable> <value>`.
///
/// The value is used verbatim, quoting included: a string variable wants
/// [`crate::ssid::quote`] around it, and a raw psk must stay unquoted or the
/// daemon reads it as an over-long passphrase.
#[derive(Debug, Clone, Copy)]
pub struct SetNetwork<'v> {
    /// Which network.
    pub id: NetworkId,
    /// Which variable.
    pub variable: &'v str,
    /// Its new value, already in the daemon's spelling.
    pub value: &'v str,
}

impl Command for SetNetwork<'_> {
    type Output<'a> = ();

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Owned(format!(
            "SET_NETWORK {} {} {}",
            self.id, self.variable, self.value
        ))
    }

    fn parse(&self, reply: &str) -> Result<()> {
        // The value can hold a credential, so the error carries the command
        // without it
        classify(&format!("SET_NETWORK {} {}", self.id, self.variable), reply)
    }
}

/// Which entry of an address-headed table to fetch.
#[derive(Debug, Clone, Copy)]
pub enum Which<'a> {
    /// A named entry.
    Address(&'a str),
    /// The first entry, to begin a walk.
    First,
    /// The entry after this address.
    Next(&'a str),
}

/// One station - `STA <addr>`, `STA-FIRST`, `STA-NEXT <addr>`.
///
/// hostapd's command first, but wpa_supplicant answers it too in AP and mesh
/// modes. Anything else answers `UNKNOWN COMMAND`, and a walk simply yields
/// nothing.
#[derive(Debug, Clone, Copy)]
pub struct GetStation<'a>(pub Which<'a>);

impl Command for GetStation<'_> {
    type Output<'a> = Option<Station<'a>>;

    fn to_command(&self) -> Cow<'_, str> {
        match self.0 {
            Which::Address(address) => Cow::Owned(format!("STA {address}")),
            Which::First => Cow::Borrowed("STA-FIRST"),
            Which::Next(address) => Cow::Owned(format!("STA-NEXT {address}")),
        }
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Option<Station<'a>>> {
        Ok(addressed(reply).map(|(address, vars)| Station { address, vars }))
    }
}

/// One P2P peer - `P2P_PEER <addr>`, `P2P_PEER FIRST`, `P2P_PEER NEXT-<addr>`.
#[derive(Debug, Clone, Copy)]
pub struct GetP2pPeer<'a>(pub Which<'a>);

impl Command for GetP2pPeer<'_> {
    type Output<'a> = Option<P2pPeer<'a>>;

    fn to_command(&self) -> Cow<'_, str> {
        match self.0 {
            Which::Address(address) => Cow::Owned(format!("P2P_PEER {address}")),
            Which::First => Cow::Borrowed("P2P_PEER FIRST"),
            Which::Next(address) => Cow::Owned(format!("P2P_PEER NEXT-{address}")),
        }
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Option<P2pPeer<'a>>> {
        Ok(addressed(reply).map(|(address, vars)| P2pPeer { address, vars }))
    }
}

/// The state of a walk over an address-headed table, without the I/O.
#[derive(Debug, Default)]
pub(crate) struct AddressCursor {
    last: Option<String>,
    seen: HashSet<String>,
}

impl AddressCursor {
    /// What to ask for next.
    pub(crate) fn which(&self) -> Which<'_> {
        match &self.last {
            Some(address) => Which::Next(address),
            None => Which::First,
        }
    }

    /// Record this entry, or say the walk is over. An address seen twice
    /// would walk forever; a daemon answering NEXT with the same entry is
    /// broken, but looping on it is worse.
    pub(crate) fn advance(&mut self, address: Option<&str>) -> bool {
        let Some(address) = address else {
            return false;
        };
        if !self.seen.insert(address.to_owned()) {
            return false;
        }
        self.last = Some(address.to_owned());
        true
    }
}

/// The state of a walk over `LIST_NETWORKS`, without the I/O.
///
/// A page that brings no id not already seen ends the walk, which also covers
/// a daemon old enough to answer the continuation with `UNKNOWN COMMAND` -
/// such a daemon yields its first page and stops, which is every network it
/// was ever going to show.
#[derive(Debug, Default)]
pub(crate) struct NetworkCursor {
    after: Option<NetworkId>,
    seen: HashSet<u32>,
    done: bool,
}

impl NetworkCursor {
    pub(crate) fn command(&self) -> ListNetworks {
        ListNetworks { after: self.after }
    }

    pub(crate) fn is_done(&self) -> bool {
        self.done
    }

    /// Keep the rows of this page that are new, and aim at the next page.
    pub(crate) fn page<'a>(&mut self, networks: Networks<'a>) -> Vec<Network<'a>> {
        let fresh: Vec<Network<'a>> = networks
            .iter()
            .filter(|network| !self.seen.contains(&network.id.0))
            .collect();
        match fresh.last() {
            Some(last) => self.after = Some(last.id),
            None => self.done = true,
        }
        for network in &fresh {
            self.seen.insert(network.id.0);
        }
        fresh
    }
}

impl Ok_ {
    /// A command that answers `OK` or `FAIL`.
    pub fn new(text: String) -> Self {
        Ok_(text)
    }
}

/// A command whose reply is an identifier and nothing else.
#[derive(Debug, Clone)]
pub struct ReturnsId<T>(String, PhantomData<T>);

impl<T> ReturnsId<T> {
    /// Build it from the command text.
    pub fn new(text: String) -> Self {
        ReturnsId(text, PhantomData)
    }
}

impl<T: FromStr> Command for ReturnsId<T> {
    type Output<'a> = T;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.0)
    }

    fn parse(&self, reply: &str) -> Result<T> {
        read_id(&self.0, reply)
    }
}

/// A command whose reply is a line of text - a URI, a key.
#[derive(Debug, Clone)]
pub struct ReturnsText(String);

impl ReturnsText {
    /// Build it from the command text.
    pub fn new(text: String) -> Self {
        ReturnsText(text)
    }
}

impl Command for ReturnsText {
    type Output<'a> = &'a str;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.0)
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<&'a str> {
        read_text(&self.0, reply)
    }
}

/// Read a reply that is data rather than an acknowledgement - a URI, a key, a
/// PIN, a query identifier.
///
/// A refusal is still a refusal: `FAIL` and `UNKNOWN COMMAND` are errors
/// rather than the text they look like, and they are told apart the way
/// [`classify`] tells them apart. The remedies differ: a daemon built
/// without the feature answers `UNKNOWN COMMAND` to every command in it,
/// which is worth knowing from one command rather than discovering across
/// several.
pub fn read_text<'a>(command: &str, reply: &'a str) -> Result<&'a str> {
    let text = reply.trim();
    if text.starts_with(REPLY_UNKNOWN) {
        return Err(Error::UnknownCommand {
            command: command.to_owned(),
        });
    }
    if text.starts_with(REPLY_FAIL) {
        return Err(Error::Refused {
            command: command.to_owned(),
            reply: text.to_owned(),
        });
    }
    Ok(text)
}

/// Read a reply that is an identifier and nothing else.
///
/// No id was created either way, but the remedies differ, so `UNKNOWN
/// COMMAND` is told from a refusal exactly as [`read_text`] tells them
/// apart. Anything else that is not a number is this command's own answer.
pub fn read_id<T: FromStr>(command: &str, reply: &str) -> Result<T> {
    let text = reply.trim();
    if text.starts_with(REPLY_UNKNOWN) {
        return Err(Error::UnknownCommand {
            command: command.to_owned(),
        });
    }
    text.parse().map_err(|_| Error::Refused {
        command: command.to_owned(),
        reply: text.to_owned(),
    })
}

/// A command whose reply is a `variable=value` block.
#[derive(Debug, Clone)]
pub struct GetVars(String);

impl GetVars {
    /// Build it from the command text.
    pub fn new(text: String) -> Self {
        GetVars(text)
    }
}

impl Command for GetVars {
    type Output<'a> = Vars<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.0)
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Vars<'a>> {
        Ok(Vars::new(reply))
    }
}

/// The rows of a `LIST_CREDS` reply.
#[derive(Debug, Clone, Copy)]
pub struct Creds<'a>(&'a str);

impl<'a> Creds<'a> {
    /// One [`Cred`] per row.
    pub fn iter(&self) -> impl Iterator<Item = Cred<'a>> {
        Cred::parse(self.0)
    }

    /// The reply text, exactly as it arrived.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

/// `LIST_CREDS` - the configured credentials.
#[derive(Debug, Clone, Copy)]
pub struct ListCreds;

impl Command for ListCreds {
    type Output<'a> = Creds<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed("LIST_CREDS")
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Creds<'a>> {
        Ok(Creds(reply))
    }
}

/// `SET_CRED <id> <variable> <value>`.
///
/// The value is used verbatim, quoting included, exactly as
/// [`SetNetwork`] takes it.
#[derive(Debug, Clone, Copy)]
pub struct SetCred<'v> {
    /// Which credential.
    pub id: CredId,
    /// Which variable.
    pub variable: &'v str,
    /// Its new value, already in the daemon's spelling.
    pub value: &'v str,
}

impl Command for SetCred<'_> {
    type Output<'a> = ();

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Owned(format!(
            "SET_CRED {} {} {}",
            self.id, self.variable, self.value
        ))
    }

    fn parse(&self, reply: &str) -> Result<()> {
        // A credential holds passwords, so the error names the variable and
        // not what was put in it
        classify(&format!("SET_CRED {} {}", self.id, self.variable), reply)
    }
}

/// `GET_CRED <id> <variable>`.
#[derive(Debug, Clone, Copy)]
pub struct GetCred<'v> {
    /// Which credential.
    pub id: CredId,
    /// Which variable.
    pub variable: &'v str,
}

impl Command for GetCred<'_> {
    type Output<'a> = &'a str;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Owned(format!("GET_CRED {} {}", self.id, self.variable))
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<&'a str> {
        read_text(&self.to_command(), reply)
    }
}

/// `DUP_NETWORK <src> <dst> <variable>` - copy one variable between networks.
///
/// Copies the value the daemon holds rather than one the caller has to read
/// back first, which for a `psk` is the difference between moving a
/// credential and handling it.
#[derive(Debug, Clone, Copy)]
pub struct DupNetwork<'v> {
    /// The network to copy from.
    pub from: NetworkId,
    /// The network to copy to.
    pub to: NetworkId,
    /// Which variable.
    pub variable: &'v str,
}

impl Command for DupNetwork<'_> {
    type Output<'a> = ();

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Owned(format!(
            "DUP_NETWORK {} {} {}",
            self.from, self.to, self.variable
        ))
    }

    fn parse(&self, reply: &str) -> Result<()> {
        classify(&self.to_command(), reply)
    }
}

/// What kind of interface `INTERFACE_ADD` should create.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceKind {
    /// A station.
    Station,
    /// An access point.
    AccessPoint,
}

impl InterfaceKind {
    /// The value as the daemon spells it.
    pub fn as_str(&self) -> &'static str {
        match self {
            InterfaceKind::Station => "sta",
            InterfaceKind::AccessPoint => "ap",
        }
    }
}

/// `INTERFACE_ADD` - bring another interface under this daemon.
///
/// A *global* command: it goes to the socket wpa_supplicant was given with
/// `-g`, not to a per-interface one.
///
/// The parameters are separated by tabs rather than spaces, which is not
/// what the command's own help suggests and is the one thing that makes this
/// fail silently: a space-separated form arrives as a single over-long
/// interface name. An absent field is an empty one, and trailing absences
/// are simply left off.
#[derive(Debug, Clone, Copy)]
pub struct AddInterface<'a> {
    /// The interface to add.
    pub ifname: &'a str,
    /// Its configuration file.
    pub confname: Option<&'a str>,
    /// The driver to use.
    pub driver: Option<&'a str>,
    /// Where to put its control socket.
    pub ctrl_interface: Option<&'a str>,
    /// Driver parameters.
    pub driver_param: Option<&'a str>,
    /// A bridge to attach it to.
    pub bridge: Option<&'a str>,
    /// Whether to create the interface rather than adopt an existing one.
    pub create: Option<&'a str>,
    /// Station or access point.
    pub kind: Option<InterfaceKind>,
}

impl<'a> AddInterface<'a> {
    /// The interface name, everything else left out.
    pub fn new(ifname: &'a str) -> Self {
        AddInterface {
            ifname,
            confname: None,
            driver: None,
            ctrl_interface: None,
            driver_param: None,
            bridge: None,
            create: None,
            kind: None,
        }
    }
}

impl Command for AddInterface<'_> {
    type Output<'a> = ();

    fn to_command(&self) -> Cow<'_, str> {
        let kind = self.kind.map(|kind| kind.as_str());
        let fields = [
            Some(self.ifname),
            self.confname,
            self.driver,
            self.ctrl_interface,
            self.driver_param,
            self.bridge,
            self.create,
            kind,
        ];
        // Everything up to the last field that was given; the daemon stops
        // reading at the first missing tab, so trailing gaps cost nothing
        let last = fields.iter().rposition(Option::is_some).unwrap_or(0);
        let joined = fields[..=last]
            .iter()
            .map(|field| field.unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\t");
        Cow::Owned(format!("INTERFACE_ADD {joined}"))
    }

    fn parse(&self, reply: &str) -> Result<()> {
        classify(&format!("INTERFACE_ADD {}", self.ifname), reply)
    }
}

/// `ADD_CRED` - create a new, empty credential.
#[derive(Debug, Clone, Copy)]
pub struct AddCred;

impl Command for AddCred {
    type Output<'a> = CredId;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed("ADD_CRED")
    }

    fn parse(&self, reply: &str) -> Result<CredId> {
        read_id("ADD_CRED", reply)
    }
}

/// A comma-separated list of frequencies in MHz - `GET_PREF_FREQ_LIST`.
///
/// Empty where the driver has no preference, which is an answer rather than a
/// refusal: the daemon writes nothing and returns success.
#[derive(Debug, Clone, Copy)]
pub struct Frequencies<'a>(&'a str);

impl<'a> Frequencies<'a> {
    /// The frequencies, in the driver's order of preference.
    pub fn iter(&self) -> impl Iterator<Item = Result<u32, ParseError>> + 'a {
        self.0
            .split(',')
            .map(str::trim)
            .filter(|field| !field.is_empty())
            .map(|field| {
                field.parse().map_err(|_| ParseError::Number {
                    key: "GET_PREF_FREQ_LIST".to_owned(),
                    value: field.to_owned(),
                })
            })
    }

    /// The reply text, exactly as it arrived.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

/// A frequency, or a range of them, in MHz.
///
/// `2412-2432` or a single `2462`. A comma-separated list of these is the
/// form both `P2P_SET disallow_freq` and `INTERWORKING_SELECT freq=` take,
/// which is why it lives here rather than with either of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreqRange {
    /// The lowest frequency in the range.
    pub min: u32,
    /// The highest. Equal to `min` for a single frequency.
    pub max: u32,
}

impl FreqRange {
    /// One frequency.
    pub fn at(frequency: u32) -> Self {
        FreqRange {
            min: frequency,
            max: frequency,
        }
    }

    /// A range, inclusive at both ends.
    pub fn between(min: u32, max: u32) -> Self {
        FreqRange { min, max }
    }
}

impl fmt::Display for FreqRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.min == self.max {
            true => write!(f, "{}", self.min),
            false => write!(f, "{}-{}", self.min, self.max),
        }
    }
}

/// Which role `GET_PREF_FREQ_LIST` is being asked about.
///
/// The driver's preference differs by role: a group owner and a station on
/// the same radio are not offered the same channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// An infrastructure station.
    Station,
    /// An access point.
    AccessPoint,
    /// A P2P group owner.
    P2pGroupOwner,
    /// A P2P client.
    P2pClient,
    /// An IBSS (ad-hoc) interface.
    Ibss,
    /// A TDLS direct link.
    Tdls,
}

impl Role {
    /// The name as the daemon spells it.
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Station => "STATION",
            Role::AccessPoint => "AP",
            Role::P2pGroupOwner => "P2P_GO",
            Role::P2pClient => "P2P_CLIENT",
            Role::Ibss => "IBSS",
            Role::Tdls => "TDLS",
        }
    }
}

/// `GET_PREF_FREQ_LIST <role>` - what the driver would rather use.
#[derive(Debug, Clone, Copy)]
pub struct GetPrefFreqList(pub Role);

impl Command for GetPrefFreqList {
    type Output<'a> = Frequencies<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Owned(format!("GET_PREF_FREQ_LIST {}", self.0.as_str()))
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Frequencies<'a>> {
        Ok(Frequencies(read_text(&self.to_command(), reply)?))
    }
}

/// `DRIVER_FLAGS`, or `DRIVER_FLAGS2` for the second word of them.
#[derive(Debug, Clone, Copy)]
pub struct GetDriverFlags {
    /// Read the second word rather than the first.
    pub extended: bool,
}

impl Command for GetDriverFlags {
    type Output<'a> = DriverFlags<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed(match self.extended {
            true => "DRIVER_FLAGS2",
            false => "DRIVER_FLAGS",
        })
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<DriverFlags<'a>> {
        Ok(DriverFlags::new(read_text(&self.to_command(), reply)?))
    }
}

/// `LOG_LEVEL` with no argument - what the level and timestamping are now.
#[derive(Debug, Clone, Copy)]
pub struct GetLogLevel;

impl Command for GetLogLevel {
    type Output<'a> = LogSettings<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed("LOG_LEVEL")
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<LogSettings<'a>> {
        Ok(LogSettings::new(read_text("LOG_LEVEL", reply)?))
    }
}

/// `LOG_LEVEL <level> [<timestamp>]` - set the daemon's verbosity.
#[derive(Debug, Clone, Copy)]
pub struct SetLogLevel {
    /// How verbose to be.
    pub level: LogLevel,
    /// Whether to timestamp each line. `None` leaves it as it is: the daemon
    /// reads the two fields separately and ignores an absent second one.
    pub timestamps: Option<bool>,
}

impl Command for SetLogLevel {
    type Output<'a> = ();

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Owned(match self.timestamps {
            Some(stamp) => format!("LOG_LEVEL {} {}", self.level, u8::from(stamp)),
            None => format!("LOG_LEVEL {}", self.level),
        })
    }

    fn parse(&self, reply: &str) -> Result<()> {
        classify(&self.to_command(), reply)
    }
}

/// `MLO_STATUS` or `MLO_SIGNAL_POLL` - one block per radio link.
#[derive(Debug, Clone, Copy)]
pub struct GetLinks {
    /// `MLO_SIGNAL_POLL` rather than `MLO_STATUS`.
    pub signal: bool,
}

impl Command for GetLinks {
    type Output<'a> = Links<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed(match self.signal {
            true => "MLO_SIGNAL_POLL",
            false => "MLO_STATUS",
        })
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Links<'a>> {
        // An association over a single link answers FAIL, which is no links
        // rather than a failure - as SIGNAL_POLL's FAIL is no reading
        let text = match reply.trim_start().starts_with(REPLY_FAIL) {
            true => "",
            false => reply,
        };
        Ok(Links::new(
            text,
            match self.signal {
                true => "LINK_ID=",
                false => "link_id=",
            },
        ))
    }
}

bitflags::bitflags! {
    /// Which scans `MAC_RAND_SCAN` applies to.
    ///
    /// A set rather than a choice: the daemon ORs the types named in one
    /// command, and randomising connected scans while leaving PNO alone is a
    /// deliberate position rather than an oversight.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Scans: u8 {
        /// Scans the caller asks for.
        const SCAN = 0x01;
        /// Scheduled scans.
        const SCHED = 0x02;
        /// Preferred-network-offload scans, run by the driver.
        const PNO = 0x04;
    }
}

/// `MAC_RAND_SCAN` - randomise the address scans are sent from.
///
/// The address and mask say which bits are drawn and which are kept, so a
/// caller that must keep an OUI can. Both absent asks for the daemon's own
/// default, which fixes only the locally-administered and unicast bits.
#[derive(Debug, Clone, Copy)]
pub struct MacRandScan<'a> {
    /// Which scans to apply it to. Empty is refused by the daemon rather
    /// than read as all of them.
    pub scans: Scans,
    /// False turns randomisation off for those scans.
    pub enable: bool,
    /// The address to draw from.
    pub address: Option<&'a str>,
    /// Which of its bits are fixed.
    pub mask: Option<&'a str>,
}

impl Command for MacRandScan<'_> {
    type Output<'a> = ();

    fn to_command(&self) -> Cow<'_, str> {
        let mut text = String::from("MAC_RAND_SCAN");
        for (flag, name) in [
            (Scans::SCAN, "scan"),
            (Scans::SCHED, "sched"),
            (Scans::PNO, "pno"),
        ] {
            if self.scans.contains(flag) {
                text.push(' ');
                text.push_str(name);
            }
        }
        text.push_str(match self.enable {
            true => " enable=1",
            false => " enable=0",
        });
        if let Some(address) = self.address {
            text.push_str(" addr=");
            text.push_str(address);
        }
        if let Some(mask) = self.mask {
            text.push_str(" mask=");
            text.push_str(mask);
        }
        Cow::Owned(text)
    }

    fn parse(&self, reply: &str) -> Result<()> {
        classify(&self.to_command(), reply)
    }
}

/// `SIGNAL_MONITOR` - ask the driver to report crossings of a signal level.
///
/// The daemon refuses this outright while a bgscan module is running, because
/// both want the same driver event. Zero for both turns monitoring off.
#[derive(Debug, Clone, Copy)]
pub struct SignalMonitor {
    /// dBm: the level to report crossings of.
    pub threshold: i32,
    /// dB: how far past the threshold the signal must go before it counts,
    /// so a signal sitting on the line does not report continuously.
    pub hysteresis: u32,
}

impl Command for SignalMonitor {
    type Output<'a> = ();

    fn to_command(&self) -> Cow<'_, str> {
        // The daemon looks for these two with os_strstr, in upper case
        Cow::Owned(format!(
            "SIGNAL_MONITOR THRESHOLD={} HYSTERESIS={}",
            self.threshold, self.hysteresis
        ))
    }

    fn parse(&self, reply: &str) -> Result<()> {
        classify(&self.to_command(), reply)
    }
}

/// A command whose reply is a whitespace-separated list.
#[derive(Debug, Clone)]
pub struct GetWords(String);

impl GetWords {
    /// Build it from the command text.
    pub fn new(text: String) -> Self {
        GetWords(text)
    }
}

impl Command for GetWords {
    type Output<'a> = Words<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.0)
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Words<'a>> {
        Ok(Words(read_text(&self.0, reply)?))
    }
}
