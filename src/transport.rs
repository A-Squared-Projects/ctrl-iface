//! Socket mechanics, and no knowledge of the commands themselves.
//!
//! The interface is a UNIX *datagram* socket, not a stream: the client binds
//! its own socket, connects to the daemon's, and every command and reply is
//! one datagram. That is why the client needs an address of its own - the
//! daemon replies to it by name, and a datagram socket resolves that address
//! afresh for every reply.
//!
//! This layer exists apart from the command surface so the same protocol
//! handling can later be driven by an async transport without touching it.

use crate::error::{Error, Result};
use core::fmt;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Where wpa_supplicant keeps its per-interface sockets by default, per
/// `CONFIG_CTRL_IFACE_DIR` in `wpa_cli.c`.
pub const DEFAULT_CTRL_DIR: &str = "/var/run/wpa_supplicant";

/// The same for hostapd, per `CONFIG_CTRL_IFACE_DIR` in `hostapd_cli.c`. The
/// protocol either side of the socket is identical - upstream serves both from
/// one `wpa_ctrl.c`.
pub const HOSTAPD_CTRL_DIR: &str = "/var/run/hostapd";

/// Where this client puts its own socket, when it needs one on disk at all.
/// Only used where the abstract namespace is unavailable.
pub const DEFAULT_CLIENT_DIR: &str = "/tmp";

/// Prefix marking an abstract-namespace address, as `wpa_ctrl.c` spells it.
pub const ABSTRACT_PREFIX: &str = "@abstract:";

/// Long enough for a busy supplicant to answer a scan, short enough that a
/// caller blocked on a dead daemon notices.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// One datagram. Scan results on a crowded band are the big ones; the daemon
/// itself caps replies well below this.
pub const RECV_BUFFER: usize = 65536;

/// Build the socket path for an interface.
pub fn interface_path(ifname: &str, ctrl_dir: &str) -> PathBuf {
    Path::new(ctrl_dir).join(ifname)
}

/// A receive buffer, owned by the caller rather than the connection.
///
/// Replies borrow from this, not from the [`crate::Client`], which is what
/// lets a walk hold one reply while issuing the next command.
pub struct Buf {
    bytes: Vec<u8>,
    len: usize,
}

impl fmt::Debug for Buf {
    /// How much is held, never what is in it.
    ///
    /// A derived `Debug` would print 64 KiB of bytes, and those bytes are
    /// the daemon's last reply - a `GET_NETWORK psk`, a DPP configuration -
    /// so a caller logging a struct that happens to hold one would put a
    /// credential in its log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Buf")
            .field("len", &self.len)
            .field("capacity", &self.bytes.len())
            .finish()
    }
}

impl Default for Buf {
    fn default() -> Self {
        Self::new()
    }
}

impl Buf {
    /// A buffer large enough for any datagram the daemon will send.
    pub fn new() -> Self {
        Buf {
            bytes: vec![0; RECV_BUFFER],
            len: 0,
        }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    /// Copy an already-received message in, returning its length. Returns a
    /// length rather than a `&str` so no borrow escapes: the caller decodes
    /// once, at the end, whichever branch produced the bytes.
    pub(crate) fn fill(&mut self, source: &[u8]) -> usize {
        let len = source.len().min(self.bytes.len());
        self.bytes[..len].copy_from_slice(&source[..len]);
        len
    }

    /// Decode the first `len` bytes as text.
    ///
    /// Bytes that are not UTF-8 are replaced rather than rejected: SSIDs reach
    /// us printf-escaped so this should never fire, but losing a byte of an
    /// access point's name must not lose the whole message.
    pub(crate) fn finish(&mut self, len: usize) -> &str {
        self.len = len;
        let bytes = &mut self.bytes[..len];
        loop {
            match std::str::from_utf8(bytes) {
                Ok(_) => break,
                Err(error) => {
                    let start = error.valid_up_to();
                    let width = error.error_len().unwrap_or(bytes.len() - start);
                    log::warn!("Replacing {width} non-UTF-8 byte(s) at offset {start}");
                    bytes[start..start + width].fill(b'?');
                }
            }
        }
        std::str::from_utf8(&self.bytes[..self.len]).unwrap_or_default()
    }
}

/// The address this client bound, removed when the connection goes.
///
/// Only the filesystem fallback leaves anything behind; an abstract address
/// goes with the socket. Deliberately no `DETACH` here: blocking I/O in
/// `Drop` is a trap, and closing the socket ends the daemon's registration
/// anyway.
#[derive(Debug)]
pub(crate) struct ClientAddress(Option<PathBuf>);

impl Drop for ClientAddress {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            if let Err(error) = std::fs::remove_file(path) {
                log::warn!("Could not unlink {}: {error}", path.display());
            }
        }
    }
}

/// Bind our own socket and connect it to the daemon's.
///
/// Linux's abstract namespace avoids the client-address problem rather than
/// managing it: the address lives outside the filesystem, needs no writable
/// directory, and disappears with the socket even if the process is killed
/// outright. A filesystem path is the fallback, and then the address is a real
/// file that a `SIGKILL`ed process leaves behind.
///
/// Returns a blocking `std` socket. Both drivers start here - the async one
/// makes it non-blocking and hands it to its runtime - so the namespace
/// handling is written once.
pub(crate) fn open_socket(path: &Path, client_dir: &Path) -> Result<(UnixDatagram, ClientAddress)> {
    let name = format!("ctrl_iface_{}-{}", std::process::id(), next_counter());
    let (socket, bound) = bind(&name, client_dir).map_err(|source| Error::Connect {
        path: path.to_owned(),
        source,
    })?;
    let address = ClientAddress(bound);

    connect(&socket, path).map_err(|source| Error::Connect {
        path: path.to_owned(),
        source,
    })?;

    log::debug!(
        "Opened {} as {}",
        path.display(),
        address
            .0
            .as_deref()
            .map_or_else(|| format!("@{name}"), |p| p.display().to_string())
    );
    Ok((socket, address))
}

/// A datagram connection to one control socket.
#[derive(Debug)]
pub struct Transport {
    socket: UnixDatagram,
    path: PathBuf,
    /// Held only so the bound address is removed when the connection goes.
    _address: ClientAddress,
    timeout: Duration,
}

impl Transport {
    /// Connect to a control socket.
    pub fn open(path: &Path, client_dir: &Path, timeout: Duration) -> Result<Self> {
        let (socket, address) = open_socket(path, client_dir)?;
        socket
            .set_read_timeout(Some(timeout))
            .map_err(|source| Error::Connect {
                path: path.to_owned(),
                source,
            })?;
        Ok(Transport {
            socket,
            path: path.to_owned(),
            _address: address,
            timeout,
        })
    }

    /// The control socket this connection talks to.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Send one command. No terminator: the datagram boundary is the frame.
    ///
    /// Retries where a signal interrupted the call, for the reason
    /// [`Transport::receive`] gives.
    pub fn send(&self, command: &str) -> Result<()> {
        loop {
            match self.socket.send(command.as_bytes()) {
                Ok(_) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(send_failed(error, &self.path)),
            }
        }
    }

    /// Receive one datagram into `buf`, returning how many bytes arrived.
    ///
    /// A signal arriving mid-wait is not a failure. `set_read_timeout` sets
    /// `SO_RCVTIMEO`, which makes the receive non-restartable, so *any*
    /// signal - a job-control stop and continue, a child exiting, a window
    /// resize - returns `EINTR` rather than resuming. Reporting that to the
    /// caller would make a caller that does nothing unusual fail whenever the
    /// shell did something ordinary.
    ///
    /// The deadline is kept across retries, so an interrupted wait resumes
    /// with the time it had left rather than starting again.
    pub fn receive(
        &self,
        buf: &mut Buf,
        timeout: Option<Duration>,
        command: &str,
    ) -> Result<usize> {
        let deadline = Instant::now() + timeout.unwrap_or(self.timeout);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Timeout {
                    command: command.to_owned(),
                });
            }
            self.socket.set_read_timeout(Some(remaining))?;

            match self.socket.recv(buf.as_mut_slice()) {
                Ok(len) => return Ok(len),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                // Which of the two arrives depends on the platform, so treat
                // both as the timeout they are
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(Error::Timeout {
                        command: command.to_owned(),
                    })
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// Receive one datagram if one is already waiting, without waiting.
    ///
    /// For a caller that waits on the descriptor itself: `poll(2)` has said
    /// the socket is readable, or the caller is only checking. A read timeout
    /// cannot say "do not wait" - `SO_RCVTIMEO` of zero means wait for ever -
    /// so this switches the socket to non-blocking for the one receive.
    pub fn try_receive(&self, buf: &mut Buf) -> Result<Option<usize>> {
        self.socket.set_nonblocking(true)?;
        let got = loop {
            match self.socket.recv(buf.as_mut_slice()) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                other => break other,
            }
        };
        self.socket.set_nonblocking(false)?;
        match got {
            Ok(len) => Ok(Some(len)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}

impl AsFd for Transport {
    /// The control socket, for driving events from an event loop instead of
    /// polling. Register it for read and drain while datagrams keep arriving:
    /// one readable socket can hold more than one.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

fn next_counter() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

#[cfg(target_os = "linux")]
pub(crate) fn bind(name: &str, client_dir: &Path) -> io::Result<(UnixDatagram, Option<PathBuf>)> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::SocketAddr;

    match SocketAddr::from_abstract_name(name.as_bytes())
        .and_then(|address| UnixDatagram::bind_addr(&address))
    {
        Ok(socket) => Ok((socket, None)),
        Err(error) => {
            log::debug!("Abstract namespace unavailable ({error}); binding a file");
            bind_file(name, client_dir)
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn bind(name: &str, client_dir: &Path) -> io::Result<(UnixDatagram, Option<PathBuf>)> {
    bind_file(name, client_dir)
}

fn bind_file(name: &str, client_dir: &Path) -> io::Result<(UnixDatagram, Option<PathBuf>)> {
    let path = client_dir.join(name);
    // A crashed predecessor's leftover, if any
    let _ = std::fs::remove_file(&path);
    let socket = UnixDatagram::bind(&path)?;
    Ok((socket, Some(path)))
}

pub(crate) fn connect(socket: &UnixDatagram, path: &Path) -> io::Result<()> {
    // "@abstract:name" addresses the abstract namespace, the spelling
    // wpa_ctrl.c uses; anything else is a filesystem path
    #[cfg(target_os = "linux")]
    if let Some(name) = path.to_str().and_then(|p| p.strip_prefix(ABSTRACT_PREFIX)) {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;
        let address = SocketAddr::from_abstract_name(name.as_bytes())?;
        return socket.connect_addr(&address);
    }
    socket.connect(path)
}

/// What a failed send means: the daemon has gone, when the error is one a
/// socket left connected to a dead daemon's address gives - `ENOTCONN` or
/// `ECONNREFUSED` on Linux, `ECONNRESET` on the BSDs - and otherwise the
/// error as it is.
pub(crate) fn send_failed(error: io::Error, path: &Path) -> Error {
    match error.kind() {
        io::ErrorKind::NotConnected
        | io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionReset => Error::Gone {
            path: path.to_owned(),
        },
        _ => error.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `finish` replaces non-UTF-8 bytes in place and retries, so its
    /// termination rests on every replacement making progress. Hammer it with
    /// bytes designed to produce truncated and invalid sequences.
    #[test]
    fn decoding_arbitrary_bytes_terminates_and_yields_text() {
        let mut state = 0x243F_6A88_85A3_08D3u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        let mut buf = Buf::new();
        for _ in 0..20_000 {
            let len = (next() % 64) as usize;
            let bytes: Vec<u8> = (0..len)
                .map(|_| match next() % 4 {
                    // Lead bytes and continuation bytes on their own, which
                    // is where truncated sequences come from
                    0 => 0xC0 | (next() % 0x20) as u8,
                    1 => 0x80 | (next() % 0x40) as u8,
                    2 => 0xF0 | (next() % 0x08) as u8,
                    _ => (next() % 0x80) as u8,
                })
                .collect();

            let written = buf.fill(&bytes);
            assert_eq!(written, bytes.len());
            let text = buf.finish(written);
            // It always produces text, and never more bytes than it was given
            assert!(text.len() <= bytes.len());
        }
    }

    #[test]
    fn a_datagram_larger_than_the_buffer_is_truncated_not_refused() {
        let mut buf = Buf::new();
        let huge = vec![b'a'; RECV_BUFFER * 2];
        assert_eq!(buf.fill(&huge), RECV_BUFFER);
    }
}
