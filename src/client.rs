//! The connection and the commands.

use crate::error::{Error, Result};
use crate::event::{is_event, Event};
use crate::reply::{Bss, BssMask, ScanResult, Status, Vars};
use crate::transport::{
    interface_path, Buf, Transport, DEFAULT_CLIENT_DIR, DEFAULT_CTRL_DIR, DEFAULT_TIMEOUT,
};
use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Replies that mean "did as asked" and "would not".
pub const REPLY_OK: &str = "OK";
/// A refusal. `FAIL-BUSY` and friends share the prefix.
pub const REPLY_FAIL: &str = "FAIL";
/// The answer to `PING`.
pub const REPLY_PONG: &str = "PONG";
/// The daemon does not know this command.
pub const REPLY_UNKNOWN: &str = "UNKNOWN COMMAND";

/// A reply, still in the caller's buffer.
#[derive(Debug, Clone, Copy)]
pub struct Reply<'a>(&'a str);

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

    /// Connect to an interface's socket.
    pub fn open(mut self, ifname: &str) -> Result<Client> {
        let path = match self.path.take() {
            Some(path) => path,
            None => interface_path(ifname, &self.ctrl_dir.to_string_lossy()),
        };
        self.open_path(&path)
    }

    /// Connect to a socket by path.
    pub fn open_path(self, path: &Path) -> Result<Client> {
        Ok(Client {
            transport: Transport::open(path, &self.client_dir, self.timeout)?,
            timeout: self.timeout,
        })
    }
}

/// A connection to one control socket.
///
/// Not shareable between callers: every call takes `&mut self`, because a
/// datagram socket carrying one command at a time cannot serve two.
/// Use two connections where commands and unsolicited events are both wanted -
/// it is what the interface documentation recommends, and it keeps a command's
/// reply from being interleaved with events.
#[derive(Debug)]
pub struct Client {
    transport: Transport,
    timeout: Duration,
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

    /// Send a command and return its reply verbatim.
    ///
    /// Unsolicited events arriving while we wait are discarded here, and kept
    /// for [`Attached::next_event`] on an attached connection.
    pub fn request<'b>(&mut self, command: &str, buf: &'b mut Buf) -> Result<Reply<'b>> {
        let len = self.exchange(command, buf, None)?;
        Ok(Reply(buf.finish(len).trim_end_matches('\n')))
    }

    /// Send a command that answers `OK` or `FAIL`.
    pub fn command(&mut self, command: &str, buf: &mut Buf) -> Result<()> {
        let reply = self.request(command, buf)?;
        classify(command, reply)
    }

    /// Send a command that answers `OK` or `FAIL`, where a refusal is an
    /// expected answer rather than an error.
    ///
    /// Unlike a bool, this still fails for a dead socket: "the daemon said no"
    /// and "the daemon is gone" stay different outcomes.
    pub fn try_command(&mut self, command: &str, buf: &mut Buf) -> Result<bool> {
        match self.command(command, buf) {
            Ok(()) => Ok(true),
            Err(Error::Refused { .. }) | Err(Error::UnknownCommand { .. }) => Ok(false),
            Err(other) => Err(other),
        }
    }

    /// Check the daemon is answering.
    pub fn ping(&mut self, buf: &mut Buf) -> Result<bool> {
        Ok(self.request("PING", buf)?.as_str().trim() == REPLY_PONG)
    }

    /// The `STATUS` reply.
    pub fn status<'b>(&mut self, buf: &'b mut Buf) -> Result<Status<'b>> {
        Ok(Status(self.request("STATUS", buf)?.vars()))
    }

    /// The latest scan results.
    ///
    /// Answered in one datagram, so a long list is cut short with no sign the
    /// rest exist - use [`Client::bss_walk`] where completeness matters.
    pub fn scan_results<'b>(&mut self, buf: &'b mut Buf) -> Result<ScanResults<'b>> {
        Ok(ScanResults(self.request("SCAN_RESULTS", buf)?.as_str()))
    }

    /// Ask the daemon to scan.
    pub fn scan(&mut self, buf: &mut Buf) -> Result<()> {
        self.command("SCAN", buf)
    }

    /// Detailed results for one BSS.
    ///
    /// The documented selectors are a BSSID and an index into the scan
    /// results; the daemon also takes `ID-<id>`, `FIRST`, `LAST`, `NEXT-<id>`,
    /// `CURRENT` and `p2p_dev_addr=<addr>`.
    pub fn bss<'b>(
        &mut self,
        selector: &str,
        mask: Option<BssMask>,
        buf: &'b mut Buf,
    ) -> Result<Bss<'b>> {
        let command = match mask {
            Some(mask) => format!("BSS {selector} MASK={:#x}", mask.bits()),
            None => format!("BSS {selector}"),
        };
        Ok(Bss(self.request(&command, buf)?.vars()))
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
        // ID is added when missing, since the walk is keyed on it
        let mask = mask.map(|mask| mask | BssMask::ID);
        BssWalk {
            client: self,
            mask,
            selector: String::from("FIRST"),
            seen: HashSet::new(),
        }
    }

    /// Ask to receive unsolicited event messages on this connection.
    ///
    /// Consumes the client, because an attached connection answers differently:
    /// events now interleave with replies. On failure the client comes back
    /// unchanged, rather than being lost with the error.
    // The error is large because it carries the whole connection back, which
    // is the point: losing the client on a refused ATTACH would be worse than
    // a wide Result.
    #[allow(clippy::result_large_err)]
    pub fn attach(mut self, buf: &mut Buf) -> std::result::Result<Attached, AttachError> {
        match self.command("ATTACH", buf) {
            Ok(()) => Ok(Attached {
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
        self.transport.send(command)?;
        let deadline = Instant::now() + self.timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let len = self.transport.receive(buf, Some(remaining), command)?;
            let text = buf.finish(len);
            if !is_event(text) {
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
}

impl AsFd for Client {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.transport.as_fd()
    }
}

fn classify(command: &str, reply: Reply<'_>) -> Result<()> {
    let text = reply.as_str().trim();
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

/// A walk over the daemon's BSS table - see [`Client::bss_walk`].
///
/// Not an [`Iterator`]: each item borrows the buffer the caller passes in, and
/// each step is a round trip that can fail. `while let Some(bss) =
/// walk.next(&mut buf)?` reads the same and keeps both facts visible.
#[derive(Debug)]
pub struct BssWalk<'c> {
    client: &'c mut Client,
    mask: Option<BssMask>,
    selector: String,
    seen: HashSet<u32>,
}

impl BssWalk<'_> {
    /// The next BSS, or `None` at the end of the table.
    ///
    /// What an expiry mid-walk costs is the tail: `NEXT-<id>` on an id that has
    /// just been dropped answers empty, indistinguishable from the end.
    #[allow(clippy::should_implement_trait)]
    pub fn next<'b>(&mut self, buf: &'b mut Buf) -> Result<Option<Bss<'b>>> {
        let bss = self.client.bss(&self.selector, self.mask, buf)?;
        if bss.is_empty() {
            return Ok(None);
        }
        // An id seen twice would walk forever; a daemon answering NEXT with
        // the same BSS is broken, but looping on it is worse
        let Some(id) = bss.id()? else {
            return Ok(None);
        };
        if !self.seen.insert(id) {
            return Ok(None);
        }
        self.selector = format!("NEXT-{id}");
        Ok(Some(bss))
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

    /// The command surface, unchanged.
    pub fn client(&mut self) -> &mut Client {
        &mut self.client
    }

    /// Send a command, setting aside any event that arrives while waiting.
    pub fn request<'b>(&mut self, command: &str, buf: &'b mut Buf) -> Result<Reply<'b>> {
        let len = self
            .client
            .exchange(command, buf, Some(&mut self.pending))?;
        Ok(Reply(buf.finish(len).trim_end_matches('\n')))
    }

    /// True if an event is already waiting.
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Take the next event, or `None` if none arrived in time.
    pub fn next_event<'b>(
        &mut self,
        timeout: Duration,
        buf: &'b mut Buf,
    ) -> Result<Option<Event<'b>>> {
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
