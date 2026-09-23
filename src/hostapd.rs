//! A connection to hostapd.
//!
//! One protocol serves both daemons - the same datagram socket, the same
//! framing, the same event stream - so this shares [`crate::transport`],
//! [`crate::command`] and [`crate::event`] with [`crate::Client`] entire.
//! What differs is the vocabulary: hostapd answers the commands an access
//! point has and not the ones a station has, so the two clients expand
//! different halves of the same command list.
//!
//! The practical difference is which socket directory to look in
//! ([`HOSTAPD_CTRL_DIR`] rather than
//! `DEFAULT_CTRL_DIR`) and which methods exist. Everything else - walks,
//! `ATTACH`, the typestate, the borrow rules - is the same.
//!
//! ```no_run
//! use ctrl_iface::hostapd::Hostapd;
//! use ctrl_iface::Buf;
//!
//! let mut buf = Buf::new();
//! let mut ap = Hostapd::open("wlan0")?;
//! println!("{:?}", ap.status(&mut buf)?.vars().get("state"));
//! # Ok::<(), ctrl_iface::Error>(())
//! ```
//!
//! wpa_supplicant running its own access point proxies a few of these -
//! `DEAUTHENTICATE`, the ACL pair, `CHAN_SWITCH` - to the hostapd code
//! inside it, which is why those appear on [`crate::Client`] too. The rest
//! of what is here has no such proxy.

use crate::client::{AttachError, Attached, Builder, Client};
use crate::command::{
    Command, GetCapability, GetInterfaces, GetMib, GetPmksa, GetStation, GetStatus, Ok_,
    OnInterface, Ping, Pmksa, Raw, Reply, ReturnsText, SetVariable, Which, Words,
};
use crate::error::{Error, Result};
use crate::pasn::Cache;
use crate::reply::{DriverFlags, LogLevel, LogSettings, Station, Status, Vars};
use crate::transport::{Buf, HOSTAPD_CTRL_DIR};
use core::fmt;
use core::fmt::Write as _;
use std::borrow::Cow;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

/// Emit a command list as methods on [`Hostapd`].
macro_rules! sync_hostapd_commands {
    ($lt:lifetime => $(
        $(#[$meta:meta])* $name:ident ( $($arg:ident : $ty:ty),* ) -> $out:ty = $ctor:expr;
    )*) => {
        $(
            $(#[$meta])*
            #[allow(clippy::needless_lifetimes)]
            pub fn $name<$lt>(
                &mut self,
                $($arg: $ty,)*
                buf: &$lt mut Buf,
            ) -> Result<$out> {
                self.send($ctor, buf)
            }
        )*
    };
}

/// A connection to a hostapd control socket.
///
/// The same machinery as [`Client`] with a different vocabulary, so it is a
/// wrapper rather than a reimplementation: one socket loop, one set of
/// parsers, one place for a framing bug to live.
#[derive(Debug)]
pub struct Hostapd {
    client: Client,
}

impl Hostapd {
    /// Start building a connection, in hostapd's control directory rather
    /// than wpa_supplicant's.
    pub fn builder() -> Builder {
        Client::builder().ctrl_dir(HOSTAPD_CTRL_DIR)
    }

    /// Connect to an interface's socket in hostapd's control directory.
    pub fn open(ifname: &str) -> Result<Self> {
        Ok(Hostapd {
            client: Hostapd::builder().open(ifname)?,
        })
    }

    /// Connect to a socket by path.
    pub fn open_path(path: &Path) -> Result<Self> {
        Ok(Hostapd {
            client: Client::builder().open_path(path)?,
        })
    }

    /// Wrap a connection already open on a hostapd socket.
    ///
    /// For a caller that built one with [`Client::builder`] - a different
    /// directory, a different timeout - and wants hostapd's vocabulary over
    /// it.
    pub fn from_client(client: Client) -> Self {
        Hostapd { client }
    }

    /// The control socket this connection talks to.
    pub fn path(&self) -> &Path {
        self.client.path()
    }

    /// Run one command.
    pub fn send<'b, C: Command>(&mut self, command: C, buf: &'b mut Buf) -> Result<C::Output<'b>> {
        self.client.send(command, buf)
    }

    /// Send a command verbatim and take its reply unread.
    pub fn request<'b>(&mut self, command: &str, buf: &'b mut Buf) -> Result<Reply<'b>> {
        self.client.request(command, buf)
    }

    /// Send a command that answers `OK` or `FAIL`.
    pub fn command(&mut self, command: &str, buf: &mut Buf) -> Result<()> {
        self.client.command(command, buf)
    }

    /// Send a command where a refusal is an expected answer.
    pub fn try_command(&mut self, command: &str, buf: &mut Buf) -> Result<bool> {
        self.client.try_command(command, buf)
    }

    /// Start receiving unsolicited events, as [`Client::attach`] does.
    #[allow(clippy::result_large_err)]
    pub fn attach(self, buf: &mut Buf) -> std::result::Result<Attached, AttachError> {
        self.client.attach(buf)
    }

    /// Walk the associated stations, as [`Client::station_walk`] does.
    pub fn station_walk(&mut self) -> crate::client::StationWalk<'_> {
        self.client.station_walk()
    }

    for_each_shared_command!(sync_hostapd_commands, 'b);
    for_each_hostapd_command!(sync_hostapd_commands, 'b);
}

impl AsFd for Hostapd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.client.as_fd()
    }
}

/// A neighbouring access point, for the reports this one hands out.
///
/// The neighbour report is what a station uses to decide where to go next,
/// so an access point that hands out a good one saves every station on it a
/// scan. `nr`, `lci` and `civic` are the specification's own elements as
/// hexdumps: there is more variation inside them than a type would capture
/// usefully, and they are usually copied from the neighbouring access
/// point's own report.
#[derive(Debug, Clone, Copy)]
pub struct NeighborReport<'a> {
    /// The neighbour's BSSID.
    pub bssid: &'a str,
    /// Its SSID, quoted as the daemon expects - `ssid=` reads a quoted
    /// string or a hexdump, so [`crate::ssid::quote`] applies here too.
    pub ssid: &'a str,
    /// The Neighbor Report element, as a hexdump.
    pub nr: &'a str,
    /// The LCI element, as a hexdump.
    pub lci: Option<&'a str>,
    /// The civic location element, as a hexdump.
    pub civic: Option<&'a str>,
    /// Whether this entry is only a statistic rather than somewhere to
    /// send a station. The daemon finds the bare word `stat` anywhere in
    /// the command, so it is present-or-absent.
    pub stationary: bool,
    /// The BSS parameters field.
    pub bss_parameters: Option<u32>,
}

impl fmt::Display for NeighborReport<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ssid={} nr={}", self.bssid, self.ssid, self.nr)?;
        if let Some(lci) = self.lci {
            write!(f, " lci={lci}")?;
        }
        if let Some(civic) = self.civic {
            write!(f, " civic={civic}")?;
        }
        if self.stationary {
            f.write_str(" stat")?;
        }
        if let Some(parameters) = self.bss_parameters {
            write!(f, " bss_parameter={parameters}")?;
        }
        Ok(())
    }
}

/// `SET_NEIGHBOR` - describe a neighbouring access point.
pub fn set_neighbor(request: NeighborReport<'_>) -> Ok_ {
    Ok_::new(format!("SET_NEIGHBOR {request}"))
}

/// `REMOVE_NEIGHBOR <bssid> ssid=<ssid>` - forget one.
///
/// Both are needed because one access point can carry several SSIDs, and a
/// neighbour report describes a BSS rather than a radio.
pub fn remove_neighbor(bssid: &str, ssid: &str) -> Ok_ {
    Ok_::new(format!("REMOVE_NEIGHBOR {bssid} ssid={ssid}"))
}

/// Ask a station to range against its neighbours.
#[derive(Debug, Clone, Copy)]
pub struct RangeRequest<'a> {
    /// The station to ask.
    pub address: &'a str,
    /// How long it may randomise the start by, in TU.
    pub random_interval: u16,
    /// The fewest access points to range against.
    pub min_ap: u8,
    /// The access points to range against, by address.
    pub responders: &'a [&'a str],
}

/// `REQ_RANGE <addr> <random interval> <min ap> <responder>...` - ask a
/// station to range, answering the measurement token to match the report
/// against.
pub fn req_range(request: RangeRequest<'_>) -> ReturnsText {
    let mut text = format!(
        "REQ_RANGE {} {} {}",
        request.address, request.random_interval, request.min_ap
    );
    for responder in request.responders {
        text.push(' ');
        text.push_str(responder);
    }
    ReturnsText::new(text)
}

/// `REQ_BEACON <addr> [req_mode=<hex>] <request>` - ask a station for a
/// beacon report.
pub fn req_beacon(address: &str, request: &str) -> ReturnsText {
    ReturnsText::new(format!("REQ_BEACON {address} {request}"))
}

/// New settings to write into this access point over WPS.
#[derive(Debug, Clone, Copy)]
pub struct WpsConfig<'a> {
    /// The SSID, as a hexdump.
    pub ssid: &'a str,
    /// The authentication type - the WPS vocabulary, not `key_mgmt`'s.
    pub auth: &'a str,
    /// The encryption type.
    pub encr: &'a str,
    /// The key, as a hexdump.
    pub key: &'a str,
}

/// `WPS_CONFIG <ssid> <auth> <encr> <key>` - configure this access point as
/// an External Registrar would.
///
/// The same four fields as [`crate::wps::ApSettings`], which is what the
/// other end of this exchange sends.
pub fn wps_config(request: WpsConfig<'_>) -> Ok_ {
    Ok_::new(format!(
        "WPS_CONFIG {} {} {} {}",
        request.ssid, request.auth, request.encr, request.key
    ))
}

/// Tell a Hotspot 2.0 station it is being deauthenticated.
#[derive(Debug, Clone, Copy)]
pub struct DeauthRequest<'a> {
    /// The station.
    pub address: &'a str,
    /// Whether the whole subscription is at fault (1) or only this access
    /// point (0).
    pub code: u8,
    /// How long before it should try again, in seconds.
    pub reauth_delay: u16,
    /// Where the user can find out why.
    pub url: Option<&'a str>,
}

/// `HS20_DEAUTH_REQ <addr> <code> <delay> [url]`.
pub fn hs20_deauth_req(request: DeauthRequest<'_>) -> Ok_ {
    let mut text = format!(
        "HS20_DEAUTH_REQ {} {} {}",
        request.address, request.code, request.reauth_delay
    );
    if let Some(url) = request.url {
        text.push(' ');
        text.push_str(url);
    }
    Ok_::new(text)
}

/// A driver-specific vendor command.
#[derive(Debug, Clone, Copy)]
pub struct VendorCommand<'a> {
    /// The vendor's OUI. Written as hex, which is how the daemon reads it.
    pub vendor_id: u32,
    /// The subcommand. Written as decimal, which is how the daemon reads
    /// *it* - the two adjacent numbers are in different bases.
    pub subcommand: u32,
    /// The command's data, as a hexdump.
    pub data: Option<&'a str>,
    /// Whether the reply's attributes are nested.
    pub nested: Option<bool>,
}

/// `VENDOR <vendor id> <subcommand> [<data>] [nested=<0|1>]` - send a
/// driver-specific command, answering its reply as a hexdump.
pub fn vendor(request: VendorCommand<'_>) -> ReturnsText {
    // strtoul base 16 for the first and base 10 for the second
    let mut text = format!("VENDOR {:x} {}", request.vendor_id, request.subcommand);
    if let Some(data) = request.data {
        text.push(' ');
        text.push_str(data);
    }
    if let Some(nested) = request.nested {
        let _ = write!(text, " nested={}", u8::from(nested));
    }
    ReturnsText::new(text)
}

/// One link of a multi-link device, 0 to 14.
///
/// Four bits on the wire, so 15 would fit - but the daemon refuses it, and
/// this refuses it here rather than letting `INVALID LINK ID` come back from
/// a round trip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinkId(u8);

/// A link id the daemon will not accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a link id is 0 to 14")]
pub struct BadLinkId;

impl TryFrom<u8> for LinkId {
    type Error = BadLinkId;

    fn try_from(value: u8) -> std::result::Result<Self, BadLinkId> {
        match value < 15 {
            true => Ok(LinkId(value)),
            false => Err(BadLinkId),
        }
    }
}

impl fmt::Display for LinkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Emit a command list as methods on [`Link`], each prefixed with `LINKID`.
macro_rules! link_commands {
    ($lt:lifetime => $(
        $(#[$meta:meta])* $name:ident ( $($arg:ident : $ty:ty),* ) -> $out:ty = $ctor:expr;
    )*) => {
        $(
            $(#[$meta])*
            #[allow(clippy::needless_lifetimes)]
            pub fn $name<$lt>(
                &mut self,
                $($arg: $ty,)*
                buf: &$lt mut Buf,
            ) -> Result<$out> {
                self.send($ctor, buf)
            }
        )*
    };
}

/// A command routed to one link, with `LINKID <n>` in front of it.
///
/// The prefix is not the whole of it: the MLD socket answers two refusals of
/// its own, and they have to be told from the wrapped command's reply before
/// that command sees them. `STATUS` parses into variables and would read
/// `NO LINKS ACTIVE` as a block with no fields - an empty status rather than
/// an error - which is exactly the confusion the router's refusals would
/// otherwise cause on every permissive parser here.
#[derive(Debug, Clone)]
struct Routed<C> {
    id: LinkId,
    command: C,
}

/// What the MLD socket answers instead of passing a command down.
const ROUTER_REFUSALS: [&str; 2] = ["INVALID LINK ID", "NO LINKS ACTIVE"];

impl<C: Command> Command for Routed<C> {
    type Output<'a> = C::Output<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Owned(format!("LINKID {} {}", self.id, self.command.to_command()))
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<C::Output<'a>> {
        let text = reply.trim();
        if ROUTER_REFUSALS.contains(&text) {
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

/// One link of a multi-link device, addressed through hostapd's MLD socket.
///
/// The MLD socket is a wrapper rather than a vocabulary of its own: it reads
/// `LINKID <n>` off the front of a command and hands the rest to the
/// ordinary per-BSS dispatcher. So every command [`Hostapd`] has works here,
/// against one link.
///
/// **Without the prefix the daemon picks the first link BSS**, silently -
/// it writes a debug line and carries on - so a caller that means one
/// particular link has to say which, and this type is how it does.
///
/// `PING`, `ATTACH` and `DETACH` are answered by the MLD socket itself
/// rather than passed down, which is why they are on [`Hostapd`] and not
/// here: a monitor attached to that socket hears every link, not one.
#[derive(Debug)]
pub struct Link<'a> {
    hostapd: &'a mut Hostapd,
    id: LinkId,
}

impl Link<'_> {
    /// Which link this addresses.
    pub fn id(&self) -> LinkId {
        self.id
    }

    /// Run one command against this link.
    ///
    /// `INVALID LINK ID` and `NO LINKS ACTIVE` come back as
    /// [`Error::Refused`] carrying that text: neither
    /// is `FAIL`, and the difference between a link that cannot exist and a
    /// device with none up yet is worth keeping.
    pub fn send<'b, C: Command>(&mut self, command: C, buf: &'b mut Buf) -> Result<C::Output<'b>> {
        self.hostapd.send(
            Routed {
                id: self.id,
                command,
            },
            buf,
        )
    }

    /// Send a command verbatim to this link and take its reply unread.
    pub fn request<'b>(&mut self, command: &str, buf: &'b mut Buf) -> Result<Reply<'b>> {
        self.send(Raw(command), buf)
    }

    for_each_shared_command!(link_commands, 'b);
    for_each_hostapd_command!(link_commands, 'b);
}

/// One BSS addressed through hostapd's global control socket.
///
/// The global socket - the one `-g` opens - reads `IFNAME=<name>` off the
/// front of a command and hands the rest to that BSS's own dispatcher, so
/// every command [`Hostapd`] has works here against one BSS. It is the
/// same shape as [`Link`], one layer out: `LINKID` picks a link of a
/// multi-link device, `IFNAME=` picks a BSS of a daemon.
///
/// The global verbs read the other way round. `ADD`, `REMOVE` and `FLUSH`
/// are answered by the global socket itself, so they belong on the
/// [`Hostapd`] and are refused through the prefix.
///
/// `ATTACH` is not offered here although hostapd would route it: attaching
/// through the prefix would put this connection on one BSS's monitor list,
/// and the typestate that makes an attached connection a distinct type
/// lives on the client. [`Hostapd::attach`] on a global socket hears every
/// BSS.
#[derive(Debug)]
pub struct Interface<'a> {
    hostapd: &'a mut Hostapd,
    name: &'a str,
}

impl Interface<'_> {
    /// Which BSS this addresses.
    pub fn name(&self) -> &str {
        self.name
    }

    /// Run one command against this BSS.
    ///
    /// A name the daemon does not hold comes back as [`Error::Refused`]
    /// carrying `FAIL-NO-IFNAME-MATCH`, which is the router's own answer and
    /// not the BSS's: the command never ran.
    pub fn send<'b, C: Command>(&mut self, command: C, buf: &'b mut Buf) -> Result<C::Output<'b>> {
        let ifname = self.name;
        self.hostapd.send(OnInterface { ifname, command }, buf)
    }

    /// Send a command verbatim to this BSS and take its reply unread.
    pub fn request<'b>(&mut self, command: &str, buf: &'b mut Buf) -> Result<Reply<'b>> {
        self.send(Raw(command), buf)
    }

    for_each_shared_command!(link_commands, 'b);
    for_each_hostapd_command!(link_commands, 'b);
}

impl Hostapd {
    /// Address one link of a multi-link device.
    ///
    /// Only meaningful on hostapd's MLD control socket, which lives in its
    /// own directory named for the MLD rather than for an interface. On an
    /// ordinary per-BSS socket the prefix is not understood and the command
    /// is refused.
    pub fn link(&mut self, id: LinkId) -> Link<'_> {
        Link { hostapd: self, id }
    }

    /// Address one BSS through a global control socket.
    ///
    /// Only meaningful on the socket `-g` opens. An ordinary per-BSS socket
    /// has no router in front of its dispatcher, so the prefix reaches it as
    /// part of the command and is refused.
    pub fn interface<'a>(&'a mut self, name: &'a str) -> Interface<'a> {
        Interface {
            hostapd: self,
            name,
        }
    }
}
