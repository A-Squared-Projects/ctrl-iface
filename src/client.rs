//! The blocking driver: a connection, and the commands run over it.

use crate::command::{
    AddNetwork, AddressCursor, BssCursor, Command, FreqRange, Frequencies, GetBss, GetCapability,
    GetInterfaces, GetMib, GetNetwork, GetP2pPeer, GetPmksa, GetScanResults, GetSignalPoll,
    GetStation, GetStatus, Ifname, ListNetworks, NetworkCursor, Networks, Ok_, Ping, Pmksa, Raw,
    Reply, Routed, ScanResults, SetNetwork, SetVariable, Which, Words,
};
use crate::error::{Error, Result};
use crate::event::{is_event, Event, Priority};
use crate::id::{CredId, DeviceIdentityId, NetworkId};
use crate::p2p::Dira;
use crate::pasn::Cache;
use crate::qos::WmmStatus;
use crate::reply::{Bss, BssMask, DriverFlags, Links, LogLevel, LogSettings, Status};
use crate::reply::{Network, P2pPeer, SignalPoll, Station, Vars};
use crate::transport::{
    interface_path, Buf, Transport, DEFAULT_CLIENT_DIR, DEFAULT_CTRL_DIR, DEFAULT_TIMEOUT,
};
use std::collections::VecDeque;
use std::fmt;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How to reach a control socket.
#[derive(Debug, Clone)]
pub struct Builder {
    path: Option<PathBuf>,
    ctrl_dir: PathBuf,
    client_dir: PathBuf,
    timeout: Duration,
}

impl Default for Builder {
    fn default() -> Self {
        Builder {
            path: None,
            ctrl_dir: PathBuf::from(DEFAULT_CTRL_DIR),
            client_dir: PathBuf::from(DEFAULT_CLIENT_DIR),
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

impl Builder {
    /// Address a socket directly - that is how to reach the global socket
    /// wpa_supplicant is given with `-g`.
    pub fn path(mut self, path: impl Into<PathBuf>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// Where the daemon keeps its interface sockets. Point this at
    /// [`crate::HOSTAPD_CTRL_DIR`] to talk to hostapd; everything else is
    /// unchanged, because one protocol serves both.
    pub fn ctrl_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.ctrl_dir = dir.into();
        self
    }

    /// A writable directory for this client's own socket. Only consulted
    /// where the abstract namespace is unavailable.
    pub fn client_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.client_dir = dir.into();
        self
    }

    /// How long to wait for a reply.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The socket this builder resolves to.
    pub(crate) fn resolve(&mut self, ifname: &str) -> PathBuf {
        match self.path.take() {
            Some(path) => path,
            None => interface_path(ifname, &self.ctrl_dir.to_string_lossy()),
        }
    }

    /// Connect to an interface's socket, driven by tokio.
    ///
    /// Not itself `async` - binding and connecting a datagram socket do not
    /// block - but it must be called from inside a runtime, since the socket
    /// is registered with the reactor here.
    #[cfg(feature = "async")]
    pub fn open_async(mut self, ifname: &str) -> Result<crate::asynchronous::AsyncClient> {
        let path = self.resolve(ifname);
        self.open_path_async(&path)
    }

    /// Connect to a socket by path, driven by tokio.
    #[cfg(feature = "async")]
    pub fn open_path_async(self, path: &Path) -> Result<crate::asynchronous::AsyncClient> {
        crate::asynchronous::AsyncClient::from_parts(path, &self.client_dir, self.timeout)
    }

    /// Connect to an interface's socket.
    pub fn open(mut self, ifname: &str) -> Result<Client> {
        let path = self.resolve(ifname);
        self.open_path(&path)
    }

    /// Connect to a socket by path.
    pub fn open_path(self, path: &Path) -> Result<Client> {
        Ok(Client {
            transport: Transport::open(path, &self.client_dir, self.timeout)?,
            timeout: self.timeout,
            client_dir: self.client_dir,
            reopen: false,
            reopened: 0,
        })
    }
}

/// A connection to one control socket.
///
/// Not shareable between callers: every call takes `&mut self`, because a
/// datagram socket carrying one command at a time cannot serve two. Use two
/// connections where commands and unsolicited events are both wanted - it is
/// what the interface documentation recommends, and it keeps a command's reply
/// from being interleaved with events.
#[derive(Debug)]
pub struct Client {
    transport: Transport,
    timeout: Duration,
    /// Where the transport binds its end, to open another.
    client_dir: PathBuf,
    /// The next request opens another connection. Set while a command waits
    /// for its reply, and left set by anything that ends the wait without
    /// one: nothing in a reply says which command it answers, so one that
    /// comes late would be taken for the next command's.
    reopen: bool,
    /// How many times it has been reopened, for an attached connection to
    /// know that its ATTACH went with the old one.
    reopened: u64,
}

impl Client {
    /// Start building a connection.
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// Connect to an interface's socket in the default control directory.
    pub fn open(ifname: &str) -> Result<Self> {
        Builder::default().open(ifname)
    }

    /// The control socket this connection talks to.
    pub fn path(&self) -> &Path {
        self.transport.path()
    }

    /// Run one command.
    ///
    /// The whole typed surface is this method plus a [`Command`]; the methods
    /// below are its shorthand.
    pub fn send<'b, C: Command>(&mut self, command: C, buf: &'b mut Buf) -> Result<C::Output<'b>> {
        let text = command.to_command();
        let len = self.exchange(&text, buf, None)?;
        command.parse(buf.finish(len).trim_end_matches('\n'))
    }

    /// Send a command and return its reply verbatim.
    pub fn request<'b>(&mut self, command: &str, buf: &'b mut Buf) -> Result<Reply<'b>> {
        self.send(Raw(command), buf)
    }

    /// Send a command that answers `OK` or `FAIL`.
    pub fn command(&mut self, command: &str, buf: &mut Buf) -> Result<()> {
        self.send(Ok_(command.to_owned()), buf)
    }

    /// Send a command that answers `OK` or `FAIL`, where a refusal is an
    /// expected answer rather than an error.
    ///
    /// Unlike a bool, this still fails for a dead socket: "the daemon said no"
    /// and "the daemon is gone" stay different outcomes.
    pub fn try_command(&mut self, command: &str, buf: &mut Buf) -> Result<bool> {
        match self.command(command, buf) {
            Ok(()) => Ok(true),
            Err(Error::Refused { .. } | Error::UnknownCommand { .. }) => Ok(false),
            Err(other) => Err(other),
        }
    }

    /// Every BSS the daemon holds, in full - the iteration `wpa_cli all_bss`
    /// performs: `BSS FIRST`, then `BSS NEXT-<id>` until the reply is empty.
    ///
    /// Walking is the point, not a convenience. A reply is one datagram, so
    /// asking for the whole table at once (`BSS RANGE=ALL`) is answered with
    /// as many BSSes as fit and no sign that the rest exist; walking by id
    /// gives each BSS a datagram of its own, and holds the place properly
    /// where an index would slip when the table changes underneath.
    pub fn bss_walk(&mut self, mask: Option<BssMask>) -> BssWalk<'_> {
        BssWalk {
            client: self,
            cursor: BssCursor::new(mask),
        }
    }

    /// Every configured network, however many there are.
    ///
    /// `LIST_NETWORKS` answers in one datagram like `SCAN_RESULTS` does, so a
    /// long list is cut short with no sign the rest exist. The daemon's
    /// `LAST_ID=` continuation exists for exactly that, and this walks it.
    pub fn network_walk(&mut self) -> NetworkWalk<'_> {
        NetworkWalk {
            client: self,
            cursor: NetworkCursor::default(),
        }
    }

    /// Every associated station - the iteration `hostapd_cli all_sta`
    /// performs. Against anything that is not an AP or a mesh the first
    /// command answers `UNKNOWN COMMAND` and the walk yields nothing.
    pub fn station_walk(&mut self) -> StationWalk<'_> {
        StationWalk {
            client: self,
            cursor: AddressCursor::default(),
        }
    }

    /// Every P2P peer - the iteration `wpa_cli p2p_peers` performs.
    pub fn p2p_peer_walk(&mut self) -> P2pPeerWalk<'_> {
        P2pPeerWalk {
            client: self,
            cursor: AddressCursor::default(),
        }
    }

    /// Ask to receive unsolicited event messages on this connection.
    ///
    /// Consumes the client, because an attached connection answers
    /// differently: events now interleave with replies. On failure the client
    /// comes back unchanged, rather than being lost with the error.
    // The error is large because it carries the whole connection back, which
    // is the point: losing the client on a refused ATTACH would be worse than
    // a wide Result.
    #[allow(clippy::result_large_err)]
    pub fn attach(mut self, buf: &mut Buf) -> std::result::Result<Attached, AttachError> {
        match self.command("ATTACH", buf) {
            Ok(()) => Ok(Attached {
                reopened: self.reopened,
                client: self,
                pending: VecDeque::new(),
            }),
            Err(source) => Err(AttachError {
                client: self,
                source,
            }),
        }
    }

    /// Receive datagrams until one is a reply rather than an event, returning
    /// its length in `buf`.
    ///
    /// Returns a length rather than a `&str` so that the borrow of `buf` ends
    /// here and the caller can decode it once, for the lifetime it wants.
    fn exchange(
        &mut self,
        command: &str,
        buf: &mut Buf,
        mut sink: Option<&mut VecDeque<String>>,
    ) -> Result<usize> {
        if self.reopen {
            let path = self.transport.path().to_owned();
            self.transport = Transport::open(&path, &self.client_dir, self.timeout)?;
            self.reopened += 1;
        }
        self.reopen = true;
        self.transport.send(command)?;
        let deadline = Instant::now() + self.timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let len = self.transport.receive(buf, Some(remaining), command)?;
            let text = buf.finish(len);
            if !is_event(text) {
                self.reopen = false;
                return Ok(len);
            }
            match sink.as_deref_mut() {
                Some(pending) => pending.push_back(text.to_owned()),
                None => log::debug!("Discarding event during {command:?}: {text:?}"),
            }
            if Instant::now() >= deadline {
                return Err(Error::Timeout {
                    command: command.to_owned(),
                });
            }
        }
    }

    /// Receive one event, or `None` if none arrived in time.
    fn receive_event(&mut self, timeout: Duration, buf: &mut Buf) -> Result<Option<usize>> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let len = match self.transport.receive(buf, Some(remaining), "event") {
                Ok(len) => len,
                Err(Error::Timeout { .. }) => return Ok(None),
                Err(other) => return Err(other),
            };
            if is_event(buf.finish(len)) {
                return Ok(Some(len));
            }
            // A reply with no outstanding request: nothing sane to do with it,
            // and dropping it keeps the event stream honest
            log::debug!("Discarding unsolicited reply");
            if Instant::now() >= deadline {
                return Ok(None);
            }
        }
    }

    /// Receive one event if one is already waiting, discarding any stray
    /// reply ahead of it, as [`Client::receive_event`] does.
    fn try_receive_event(&mut self, buf: &mut Buf) -> Result<Option<usize>> {
        loop {
            let Some(len) = self.transport.try_receive(buf)? else {
                return Ok(None);
            };
            if is_event(buf.finish(len)) {
                return Ok(Some(len));
            }
            log::debug!("Discarding unsolicited reply");
        }
    }
}

impl AsFd for Client {
    /// The control socket, for driving events from an event loop instead of
    /// polling. Register it for read and drain while datagrams keep arriving:
    /// one readable socket can hold more than one.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.transport.as_fd()
    }
}

impl Client {
    for_each_shared_command!(blocking_commands, 'b);
    for_each_supplicant_command!(blocking_commands, 'b);
}

/// One interface addressed through wpa_supplicant's global control socket.
///
/// The global socket - the one `-g` opens - is a wrapper as much as a
/// vocabulary: it reads `IFNAME=<name>` off the front of a command and hands
/// the rest to that interface's own dispatcher. So every command [`Client`]
/// has works here, against one interface, without a second socket.
///
/// The global verbs are the exception, and they read the other way round:
/// `INTERFACE_ADD`, `INTERFACE_REMOVE`, `INTERFACES` and `INTERFACE_LIST`
/// are answered by the global socket itself, so they belong on the
/// [`Client`] and are refused through the prefix.
///
/// So is the monitor: wpa_supplicant answers `ATTACH`, `DETACH` and `LEVEL`
/// in its socket layer, above the dispatcher the prefix reaches, and a
/// monitor on the global socket hears every interface rather than this one.
/// Attach the client, not the interface.
#[derive(Debug)]
pub struct Interface<'a> {
    client: &'a mut Client,
    name: &'a str,
}

impl Interface<'_> {
    /// Which interface this addresses.
    pub fn name(&self) -> &str {
        self.name
    }

    /// Run one command against this interface.
    ///
    /// A name the daemon does not hold comes back as [`Error::Refused`]
    /// carrying `FAIL-NO-IFNAME-MATCH`, which is the router's own answer and
    /// not the interface's: the command never ran.
    pub fn send<'b, C: Command>(&mut self, command: C, buf: &'b mut Buf) -> Result<C::Output<'b>> {
        let router = Ifname(self.name);
        self.client.send(Routed { router, command }, buf)
    }

    /// Send a command verbatim to this interface and take its reply unread.
    pub fn request<'b>(&mut self, command: &str, buf: &'b mut Buf) -> Result<Reply<'b>> {
        self.send(Raw(command), buf)
    }

    for_each_shared_command!(blocking_commands, 'b);
    for_each_supplicant_command!(blocking_commands, 'b);
}

impl Client {
    /// Address one interface through a global control socket.
    ///
    /// Only meaningful on the socket `-g` opens. An ordinary per-interface
    /// socket has no router in front of its dispatcher, so the prefix
    /// reaches it as part of the command and is refused.
    pub fn interface<'a>(&'a mut self, name: &'a str) -> Interface<'a> {
        Interface { client: self, name }
    }
}

/// A walk over the daemon's BSS table - see [`Client::bss_walk`].
///
/// Not an [`Iterator`]: each item borrows the buffer the caller passes in, and
/// each step is a round trip that can fail. `while let Some(bss) =
/// walk.next(&mut buf)?` reads the same and keeps both facts visible.
#[derive(Debug)]
pub struct BssWalk<'c> {
    client: &'c mut Client,
    cursor: BssCursor,
}

impl BssWalk<'_> {
    /// The next BSS, or `None` at the end of the table.
    #[allow(clippy::should_implement_trait)]
    pub fn next<'b>(&mut self, buf: &'b mut Buf) -> Result<Option<Bss<'b>>> {
        let bss = self.client.send(self.cursor.command(), buf)?;
        Ok(self.cursor.advance(&bss)?.then_some(bss))
    }
}

/// `ATTACH` was refused, and here is the connection back.
#[derive(Debug)]
pub struct AttachError {
    /// The connection, unchanged.
    pub client: Client,
    /// Why the daemon refused.
    pub source: Error,
}

impl AttachError {
    /// Take the connection back.
    pub fn into_client(self) -> Client {
        self.client
    }
}

impl fmt::Display for AttachError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ATTACH refused: {}", self.source)
    }
}

impl std::error::Error for AttachError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// A connection that receives unsolicited events.
///
/// Commands still work: an event arriving mid-command is set aside for
/// [`Attached::next_event`] rather than mistaken for the reply, which is what
/// makes one attached connection usable for both, as `wpa_cli` does.
#[derive(Debug)]
pub struct Attached {
    client: Client,
    pending: VecDeque<String>,
    /// The client's count when it attached. A connection opened since has no
    /// ATTACH, so this says it has gone until the caller attaches again.
    reopened: u64,
}

impl Attached {
    /// Stop receiving events.
    #[allow(clippy::result_large_err)]
    pub fn detach(mut self, buf: &mut Buf) -> std::result::Result<Client, AttachError> {
        match self.client.command("DETACH", buf) {
            Ok(()) => Ok(self.client),
            Err(source) => Err(AttachError {
                client: self.client,
                source,
            }),
        }
    }

    /// `LEVEL <priority>` - how much this connection is told.
    ///
    /// Every event carries a priority in its `<n>` prefix, and this drops
    /// the ones below the level given, for this connection alone. A second
    /// connection attached to the same daemon keeps its own.
    ///
    /// It belongs here rather than on [`Client`] because the daemon
    /// looks the sender up among its attached monitors and refuses a
    /// connection that is not one - there is nothing to set the level of
    /// until `ATTACH` has been sent.
    ///
    /// Distinct from
    /// [`Client::set_log_level`], which sets what the daemon writes to
    /// its own log rather than what it sends here. wpa_supplicant handles
    /// this one before its command dispatcher ever sees it, in
    /// `ctrl_iface_unix.c`, which is why it is absent from the table of
    /// commands in `ctrl_iface.c`.
    pub fn level(&mut self, priority: Priority, buf: &mut Buf) -> Result<()> {
        self.send(Ok_(format!("LEVEL {}", priority.0)), buf)
    }

    /// The command surface, unchanged.
    pub fn client(&mut self) -> &mut Client {
        &mut self.client
    }

    /// Run one command, setting aside any event that arrives while waiting.
    ///
    /// A connection that only waits for events learns that its daemon has
    /// gone only by sending something: a receive on the old socket is never
    /// answered, but a send on it fails. So a monitor that must notice a
    /// restart sends a `PING` now and then, and attaches again on
    /// [`Error::Gone`].
    pub fn send<'b, C: Command>(&mut self, command: C, buf: &'b mut Buf) -> Result<C::Output<'b>> {
        self.still_attached()?;
        let text = command.to_command();
        let len = match self.client.exchange(&text, buf, Some(&mut self.pending)) {
            Ok(len) => len,
            Err(error) => {
                // What was set aside came over the connection that went
                self.pending.clear();
                return Err(error);
            }
        };
        command.parse(buf.finish(len).trim_end_matches('\n'))
    }

    /// `Gone`, once the daemon this connection attached to has gone.
    fn still_attached(&self) -> Result<()> {
        if self.client.reopen || self.client.reopened != self.reopened {
            return Err(Error::Gone {
                path: self.client.path().to_owned(),
            });
        }
        Ok(())
    }

    /// Send a command and return its reply verbatim.
    pub fn request<'b>(&mut self, command: &str, buf: &'b mut Buf) -> Result<Reply<'b>> {
        self.send(Raw(command), buf)
    }

    /// True if an event is already waiting.
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Take the next event if one is already here, without waiting: for a
    /// caller that polls this connection's descriptor (see [`AsFd`]) beside
    /// others, and takes the event once the descriptor is readable.
    ///
    /// [`Attached::next_event`] cannot serve it: its timeout is a deadline,
    /// and a zero one has passed before anything is read.
    pub fn try_next_event<'b>(&mut self, buf: &'b mut Buf) -> Result<Option<Event<'b>>> {
        self.still_attached()?;
        let len = match self.pending.pop_front() {
            Some(raw) => Some(buf.fill(raw.as_bytes())),
            None => self.client.try_receive_event(buf)?,
        };
        Ok(len.map(|len| Event::parse(buf.finish(len))))
    }

    /// Take the next event, or `None` if none arrived in time.
    pub fn next_event<'b>(
        &mut self,
        timeout: Duration,
        buf: &'b mut Buf,
    ) -> Result<Option<Event<'b>>> {
        self.still_attached()?;
        // One length, whichever branch produced it, so only one borrow of buf
        // escapes this call
        let len = match self.pending.pop_front() {
            Some(raw) => Some(buf.fill(raw.as_bytes())),
            None => self.client.receive_event(timeout, buf)?,
        };
        Ok(len.map(|len| Event::parse(buf.finish(len))))
    }
}

impl AsFd for Attached {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.client.as_fd()
    }
}

/// A walk over the configured networks - see [`Client::network_walk`].
///
/// A page at a time, because a page is one datagram and its rows all borrow
/// it. A page that brings no id not already seen ends the walk, which also
/// covers a daemon too old for `LAST_ID=`: it answers the continuation with
/// `UNKNOWN COMMAND`, and the walk stops with the first page - every network
/// such a daemon was ever going to show.
#[derive(Debug)]
pub struct NetworkWalk<'c> {
    client: &'c mut Client,
    cursor: NetworkCursor,
}

impl NetworkWalk<'_> {
    /// The next page of networks, or `None` at the end.
    pub fn next_page<'b>(&mut self, buf: &'b mut Buf) -> Result<Option<Vec<Network<'b>>>> {
        if self.cursor.is_done() {
            return Ok(None);
        }
        let networks = match self.client.send(self.cursor.command(), buf) {
            Ok(networks) => networks,
            Err(Error::UnknownCommand { .. }) => return Ok(None),
            Err(other) => return Err(other),
        };
        let fresh = self.cursor.page(networks);
        Ok((!fresh.is_empty()).then_some(fresh))
    }
}

/// A walk over the associated stations - see [`Client::station_walk`].
#[derive(Debug)]
pub struct StationWalk<'c> {
    client: &'c mut Client,
    cursor: AddressCursor,
}

impl StationWalk<'_> {
    /// The next station, or `None` at the end of the table.
    #[allow(clippy::should_implement_trait)]
    pub fn next<'b>(&mut self, buf: &'b mut Buf) -> Result<Option<Station<'b>>> {
        let station = match self.client.send(GetStation(self.cursor.which()), buf) {
            Ok(station) => station,
            // Not an AP or mesh, so there is no table to walk
            Err(Error::UnknownCommand { .. }) => return Ok(None),
            Err(other) => return Err(other),
        };
        Ok(self
            .cursor
            .advance(station.as_ref().map(|s| s.address))
            .then_some(station)
            .flatten())
    }
}

/// A walk over the P2P peers - see [`Client::p2p_peer_walk`].
#[derive(Debug)]
pub struct P2pPeerWalk<'c> {
    client: &'c mut Client,
    cursor: AddressCursor,
}

impl P2pPeerWalk<'_> {
    /// The next peer, or `None` at the end of the table.
    #[allow(clippy::should_implement_trait)]
    pub fn next<'b>(&mut self, buf: &'b mut Buf) -> Result<Option<P2pPeer<'b>>> {
        let peer = match self.client.send(GetP2pPeer(self.cursor.which()), buf) {
            Ok(peer) => peer,
            Err(Error::UnknownCommand { .. }) => return Ok(None),
            Err(other) => return Err(other),
        };
        Ok(self
            .cursor
            .advance(peer.as_ref().map(|p| p.address))
            .then_some(peer)
            .flatten())
    }
}
