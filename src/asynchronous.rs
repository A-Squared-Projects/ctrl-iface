//! The tokio driver.
//!
//! The same commands, parsers and walk rules as the blocking client: this
//! module holds a socket and a loop, and nothing else. Anything it needed to
//! change in [`crate::command`], [`crate::reply`], [`crate::event`] or
//! [`crate::ssid`] would mean the protocol handling had leaked into the I/O.

use crate::command::{
    AddNetwork, AddressCursor, BssCursor, Command, FreqRange, Frequencies, GetBss, GetCapability,
    GetInterfaces, GetMib, GetNetwork, GetP2pPeer, GetPmksa, GetScanResults, GetSignalPoll,
    GetStation, GetStatus, ListNetworks, NetworkCursor, Networks, Ok_, Ping, Pmksa, Raw, Reply,
    ScanResults, SetNetwork, SetVariable, Which, Words,
};
use crate::error::{Error, Result};
use crate::event::{is_event, Event, Priority};
use crate::id::{CredId, DeviceIdentityId, NetworkId};
use crate::p2p::Dira;
use crate::pasn::Cache;
use crate::qos::WmmStatus;
use crate::reply::{Bss, BssMask, DriverFlags, Links, LogLevel, LogSettings, Status};
use crate::reply::{Network, P2pPeer, SignalPoll, Station, Vars};
use crate::transport::{open_socket, Buf};
use std::collections::VecDeque;
use std::fmt;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::UnixDatagram;

/// A datagram connection driven by tokio.
#[derive(Debug)]
pub struct AsyncClient {
    socket: UnixDatagram,
    path: PathBuf,
    _address: crate::transport::ClientAddress,
    timeout: Duration,
    /// Where the socket binds its end, to open another.
    client_dir: PathBuf,
    /// The next request opens another connection, as
    /// [`Client`](crate::Client)'s does - here for a cancelled request too.
    reopen: bool,
    /// How many times it has been reopened, for an attached connection to
    /// know that its ATTACH went with the old one.
    reopened: u64,
}

impl AsyncClient {
    /// Connect to an interface's socket in the default control directory.
    ///
    /// Must be called from inside a tokio runtime: the socket is registered
    /// with the reactor here.
    pub fn open(ifname: &str) -> Result<Self> {
        crate::client::Builder::default().open_async(ifname)
    }

    pub(crate) fn from_parts(path: &Path, client_dir: &Path, timeout: Duration) -> Result<Self> {
        // The same bind-and-connect as the blocking driver, abstract namespace
        // included - only the reactor registration differs
        let (socket, address) = open_socket(path, client_dir)?;
        socket
            .set_nonblocking(true)
            .map_err(|source| Error::Connect {
                path: path.to_owned(),
                source,
            })?;
        let socket = UnixDatagram::from_std(socket).map_err(|source| Error::Connect {
            path: path.to_owned(),
            source,
        })?;
        Ok(AsyncClient {
            socket,
            path: path.to_owned(),
            _address: address,
            timeout,
            client_dir: client_dir.to_owned(),
            reopen: false,
            reopened: 0,
        })
    }

    /// The control socket this connection talks to.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Run one command.
    pub async fn send<'b, C: Command>(
        &mut self,
        command: C,
        buf: &'b mut Buf,
    ) -> Result<C::Output<'b>> {
        let text = command.to_command();
        let len = self.exchange(&text, buf, None).await?;
        command.parse(buf.finish(len).trim_end_matches('\n'))
    }

    /// Send a command and return its reply verbatim.
    pub async fn request<'b>(&mut self, command: &str, buf: &'b mut Buf) -> Result<Reply<'b>> {
        self.send(Raw(command), buf).await
    }

    /// Send a command that answers `OK` or `FAIL`.
    pub async fn command(&mut self, command: &str, buf: &mut Buf) -> Result<()> {
        self.send(Ok_(command.to_owned()), buf).await
    }

    /// Send a command that answers `OK` or `FAIL`, where a refusal is an
    /// expected answer rather than an error.
    pub async fn try_command(&mut self, command: &str, buf: &mut Buf) -> Result<bool> {
        match self.command(command, buf).await {
            Ok(()) => Ok(true),
            Err(Error::Refused { .. } | Error::UnknownCommand { .. }) => Ok(false),
            Err(other) => Err(other),
        }
    }

    /// Every BSS the daemon holds - see [`crate::Client::bss_walk`].
    pub fn bss_walk(&mut self, mask: Option<BssMask>) -> AsyncBssWalk<'_> {
        AsyncBssWalk {
            client: self,
            cursor: BssCursor::new(mask),
        }
    }

    /// Every configured network - see [`crate::Client::network_walk`].
    pub fn network_walk(&mut self) -> AsyncNetworkWalk<'_> {
        AsyncNetworkWalk {
            client: self,
            cursor: NetworkCursor::default(),
        }
    }

    /// Every associated station - see [`crate::Client::station_walk`].
    pub fn station_walk(&mut self) -> AsyncStationWalk<'_> {
        AsyncStationWalk {
            client: self,
            cursor: AddressCursor::default(),
        }
    }

    /// Every P2P peer - see [`crate::Client::p2p_peer_walk`].
    pub fn p2p_peer_walk(&mut self) -> AsyncP2pPeerWalk<'_> {
        AsyncP2pPeerWalk {
            client: self,
            cursor: AddressCursor::default(),
        }
    }

    /// Ask to receive unsolicited event messages on this connection.
    #[allow(clippy::result_large_err)]
    pub async fn attach(
        mut self,
        buf: &mut Buf,
    ) -> std::result::Result<AsyncAttached, AsyncAttachError> {
        match self.command("ATTACH", buf).await {
            Ok(()) => Ok(AsyncAttached {
                reopened: self.reopened,
                client: self,
                pending: VecDeque::new(),
            }),
            Err(source) => Err(AsyncAttachError {
                client: self,
                source,
            }),
        }
    }

    /// Receive one datagram, or time out.
    ///
    /// Cancel-safe: a datagram is delivered whole or not at all, so dropping
    /// this future cannot leave half a message behind. `send` followed by this
    /// is not: the command has gone out, so the next request opens another
    /// connection, where the reply to this one cannot be taken for its own.
    async fn receive(&mut self, buf: &mut Buf, timeout: Duration, command: &str) -> Result<usize> {
        match tokio::time::timeout(timeout, self.socket.recv(buf.as_mut_slice())).await {
            Ok(Ok(len)) => Ok(len),
            Ok(Err(error)) => Err(error.into()),
            Err(_elapsed) => Err(Error::Timeout {
                command: command.to_owned(),
            }),
        }
    }

    async fn exchange(
        &mut self,
        command: &str,
        buf: &mut Buf,
        mut sink: Option<&mut VecDeque<String>>,
    ) -> Result<usize> {
        if self.reopen {
            let reopened = self.reopened + 1;
            *self = Self::from_parts(&self.path.clone(), &self.client_dir.clone(), self.timeout)?;
            self.reopened = reopened;
        }
        // Set before the first await, so a cancelled request leaves it set
        self.reopen = true;
        if let Err(error) = self.socket.send(command.as_bytes()).await {
            return Err(crate::transport::send_failed(error, &self.path));
        }
        let deadline = tokio::time::Instant::now() + self.timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let len = self.receive(buf, remaining, command).await?;
            let text = buf.finish(len);
            if !is_event(text) {
                self.reopen = false;
                return Ok(len);
            }
            match sink.as_deref_mut() {
                Some(pending) => pending.push_back(text.to_owned()),
                None => log::debug!("Discarding event during {command:?}: {text:?}"),
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Timeout {
                    command: command.to_owned(),
                });
            }
        }
    }

    async fn receive_event(&mut self, timeout: Duration, buf: &mut Buf) -> Result<Option<usize>> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let len = match self.receive(buf, remaining, "event").await {
                Ok(len) => len,
                Err(Error::Timeout { .. }) => return Ok(None),
                Err(other) => return Err(other),
            };
            if is_event(buf.finish(len)) {
                return Ok(Some(len));
            }
            log::debug!("Discarding unsolicited reply");
            if tokio::time::Instant::now() >= deadline {
                return Ok(None);
            }
        }
    }
}

impl AsFd for AsyncClient {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

/// Emit the command list as tokio methods.
macro_rules! async_commands {
    ($lt:lifetime => $(
        $(#[$meta:meta])* $name:ident ( $($arg:ident : $ty:ty),* ) -> $out:ty = $ctor:expr;
    )*) => {
        $(
            $(#[$meta])*
            #[allow(clippy::needless_lifetimes)]
            pub async fn $name<$lt>(
                &mut self,
                $($arg: $ty,)*
                buf: &$lt mut Buf,
            ) -> Result<$out> {
                self.send($ctor, buf).await
            }
        )*
    };
}

impl AsyncClient {
    for_each_shared_command!(async_commands, 'b);
    for_each_supplicant_command!(async_commands, 'b);
}

/// A walk over the daemon's BSS table - see [`AsyncClient::bss_walk`].
#[derive(Debug)]
pub struct AsyncBssWalk<'c> {
    client: &'c mut AsyncClient,
    cursor: BssCursor,
}

impl AsyncBssWalk<'_> {
    /// The next BSS, or `None` at the end of the table.
    #[allow(clippy::should_implement_trait)]
    pub async fn next<'b>(&mut self, buf: &'b mut Buf) -> Result<Option<Bss<'b>>> {
        let bss = self.client.send(self.cursor.command(), buf).await?;
        Ok(self.cursor.advance(&bss)?.then_some(bss))
    }
}

/// `ATTACH` was refused, and here is the connection back.
#[derive(Debug)]
pub struct AsyncAttachError {
    /// The connection, unchanged.
    pub client: AsyncClient,
    /// Why the daemon refused.
    pub source: Error,
}

impl AsyncAttachError {
    /// Take the connection back.
    pub fn into_client(self) -> AsyncClient {
        self.client
    }
}

impl fmt::Display for AsyncAttachError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ATTACH refused: {}", self.source)
    }
}

impl std::error::Error for AsyncAttachError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// A connection that receives unsolicited events.
#[derive(Debug)]
pub struct AsyncAttached {
    client: AsyncClient,
    pending: VecDeque<String>,
    /// The client's count when it attached, as
    /// [`Attached`](crate::Attached) keeps.
    reopened: u64,
}

impl AsyncAttached {
    /// Stop receiving events.
    #[allow(clippy::result_large_err)]
    pub async fn detach(
        mut self,
        buf: &mut Buf,
    ) -> std::result::Result<AsyncClient, AsyncAttachError> {
        match self.client.command("DETACH", buf).await {
            Ok(()) => Ok(self.client),
            Err(source) => Err(AsyncAttachError {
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
    /// It belongs here rather than on [`AsyncClient`] because the daemon
    /// looks the sender up among its attached monitors and refuses a
    /// connection that is not one - there is nothing to set the level of
    /// until `ATTACH` has been sent.
    ///
    /// Distinct from
    /// [`AsyncClient::set_log_level`], which sets what the daemon writes to
    /// its own log rather than what it sends here. wpa_supplicant handles
    /// this one before its command dispatcher ever sees it, in
    /// `ctrl_iface_unix.c`, which is why it is absent from the table of
    /// commands in `ctrl_iface.c`.
    pub async fn level(&mut self, priority: Priority, buf: &mut Buf) -> Result<()> {
        self.send(Ok_(format!("LEVEL {}", priority.0)), buf).await
    }

    /// The command surface, unchanged.
    pub fn client(&mut self) -> &mut AsyncClient {
        &mut self.client
    }

    /// Run one command, setting aside any event that arrives while waiting.
    pub async fn send<'b, C: Command>(
        &mut self,
        command: C,
        buf: &'b mut Buf,
    ) -> Result<C::Output<'b>> {
        self.still_attached()?;
        let text = command.to_command();
        let len = match self
            .client
            .exchange(&text, buf, Some(&mut self.pending))
            .await
        {
            Ok(len) => len,
            Err(error) => {
                // What was set aside came over the connection that went
                self.pending.clear();
                return Err(error);
            }
        };
        command.parse(buf.finish(len).trim_end_matches('\n'))
    }

    /// `Gone`, once the daemon this connection attached to has gone - see
    /// [`Attached::send`](crate::Attached::send) for how a monitor notices.
    fn still_attached(&self) -> Result<()> {
        if self.client.reopen || self.client.reopened != self.reopened {
            return Err(Error::Gone {
                path: self.client.path().to_owned(),
            });
        }
        Ok(())
    }

    /// Send a command and return its reply verbatim.
    pub async fn request<'b>(&mut self, command: &str, buf: &'b mut Buf) -> Result<Reply<'b>> {
        self.send(Raw(command), buf).await
    }

    /// True if an event is already waiting.
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Take the next event, or `None` if none arrived in time.
    ///
    /// Cancel-safe while it is waiting on the socket: a datagram arrives whole
    /// or not at all. An event already set aside is taken from the queue
    /// first, and that cannot be lost to a cancellation either.
    pub async fn next_event<'b>(
        &mut self,
        timeout: Duration,
        buf: &'b mut Buf,
    ) -> Result<Option<Event<'b>>> {
        self.still_attached()?;
        let len = match self.pending.pop_front() {
            Some(raw) => Some(buf.fill(raw.as_bytes())),
            None => self.client.receive_event(timeout, buf).await?,
        };
        Ok(len.map(|len| Event::parse(buf.finish(len))))
    }
}

impl AsFd for AsyncAttached {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.client.as_fd()
    }
}

/// A walk over the configured networks - see [`AsyncClient::network_walk`].
#[derive(Debug)]
pub struct AsyncNetworkWalk<'c> {
    client: &'c mut AsyncClient,
    cursor: NetworkCursor,
}

impl AsyncNetworkWalk<'_> {
    /// The next page of networks, or `None` at the end.
    pub async fn next_page<'b>(&mut self, buf: &'b mut Buf) -> Result<Option<Vec<Network<'b>>>> {
        if self.cursor.is_done() {
            return Ok(None);
        }
        let networks = match self.client.send(self.cursor.command(), buf).await {
            Ok(networks) => networks,
            Err(Error::UnknownCommand { .. }) => return Ok(None),
            Err(other) => return Err(other),
        };
        let fresh = self.cursor.page(networks);
        Ok((!fresh.is_empty()).then_some(fresh))
    }
}

/// A walk over the associated stations - see [`AsyncClient::station_walk`].
#[derive(Debug)]
pub struct AsyncStationWalk<'c> {
    client: &'c mut AsyncClient,
    cursor: AddressCursor,
}

impl AsyncStationWalk<'_> {
    /// The next station, or `None` at the end of the table.
    #[allow(clippy::should_implement_trait)]
    pub async fn next<'b>(&mut self, buf: &'b mut Buf) -> Result<Option<Station<'b>>> {
        let station = match self.client.send(GetStation(self.cursor.which()), buf).await {
            Ok(station) => station,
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

/// A walk over the P2P peers - see [`AsyncClient::p2p_peer_walk`].
#[derive(Debug)]
pub struct AsyncP2pPeerWalk<'c> {
    client: &'c mut AsyncClient,
    cursor: AddressCursor,
}

impl AsyncP2pPeerWalk<'_> {
    /// The next peer, or `None` at the end of the table.
    #[allow(clippy::should_implement_trait)]
    pub async fn next<'b>(&mut self, buf: &'b mut Buf) -> Result<Option<P2pPeer<'b>>> {
        let peer = match self.client.send(GetP2pPeer(self.cursor.which()), buf).await {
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
