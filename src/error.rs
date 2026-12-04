//! What can go wrong, split by what the caller can do about it.

use std::io;
use std::path::PathBuf;

/// A failure parsing something the daemon sent.
///
/// Distinct from a field simply being absent, which every typed accessor
/// reports as `None`: absent means "not asked for" or "this daemon predates
/// it", while this means the field arrived in a shape the parser does not
/// understand.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ParseError {
    /// A `key=value` field held something other than the expected number.
    #[error("{key}={value:?} is not a number")]
    Number {
        /// The field's name on the wire.
        key: String,
        /// What arrived in it.
        value: String,
    },
    /// A hexdump field (`ie`, `beacon_ie`, ...) was not valid hex.
    #[error("{key} is not a hexdump")]
    Hex {
        /// The field's name on the wire.
        key: String,
    },
    /// An SSID field was longer than 802.11 allows.
    #[error("{key}: {source}")]
    Ssid {
        /// The field's name on the wire.
        key: String,
        /// Why the octets were refused.
        #[source]
        source: crate::ssid::TooLong,
    },
    /// A field held a value outside the vocabulary the daemon reads back.
    ///
    /// Distinct from [`ParseError::Number`]: the text is well formed, it is
    /// simply not one of the names this daemon's own parser accepts, so
    /// sending it back would be refused.
    #[error("{key}: {value:?} is not one this crate knows")]
    Value {
        /// The field's name on the wire.
        key: &'static str,
        /// What arrived in it.
        value: String,
    },

    /// A typed event view was handed an event of a different name, which would
    /// otherwise read as a payload whose every field is absent.
    #[error("{got} is not {want}")]
    WrongEvent {
        /// The event that was offered.
        got: String,
        /// The event the view reads.
        want: &'static str,
    },
}

/// Anything this crate can fail with.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The control socket could not be opened - the daemon is not running, the
    /// interface does not exist, or this process cannot reach the socket.
    #[error("{path}: {source}")]
    Connect {
        /// The socket that could not be reached.
        path: PathBuf,
        /// The underlying failure.
        #[source]
        source: io::Error,
    },

    /// The daemon this connection was open to has gone: it restarted or
    /// stopped. wpa_supplicant restarting under a supervisor binds a new
    /// socket at the same path, and a connection opened before stays
    /// connected to the old one, which nothing serves, so every send on it
    /// fails - `ENOTCONN` or `ECONNREFUSED` on Linux, `ECONNRESET` on the
    /// BSDs.
    ///
    /// The command never reached a daemon, and nothing is resent. A
    /// [`Client`](crate::Client) opens a connection to the new daemon on its
    /// next request. An [`Attached`](crate::Attached) one does not: the new
    /// daemon has no `ATTACH` from it, so it answers `Gone` until the caller
    /// attaches again. It answers the same once a request on it has gone
    /// unanswered, as [`Timeout`](Error::Timeout) explains.
    #[error("{path}: the connection has gone")]
    Gone {
        /// The control socket whose daemon went.
        path: PathBuf,
    },

    /// A send or receive failed once the connection was open.
    #[error(transparent)]
    Io(#[from] io::Error),

    /// No reply arrived within the timeout.
    ///
    /// The request may still have been acted on: the control interface gives
    /// no way to know, so retrying is the caller's decision rather than this
    /// crate's.
    ///
    /// Nothing in a reply says which command it answers, so one that comes
    /// late would be taken for the next command's. The next request on a
    /// [`Client`](crate::Client) therefore opens another connection. An
    /// [`Attached`](crate::Attached) one answers [`Gone`](Error::Gone) until
    /// the caller attaches again.
    #[error("no reply to {command:?}")]
    Timeout {
        /// The command that went unanswered.
        command: String,
    },

    /// The daemon answered, and the answer was a refusal - `FAIL`, `FAIL-BUSY`
    /// and the rest.
    #[error("{command:?} failed: {reply:?}")]
    Refused {
        /// The command that was refused.
        command: String,
        /// What came back.
        reply: String,
    },

    /// The daemon does not know this command.
    ///
    /// Its own variant because the remedy differs from a refusal: the command
    /// is not wrong, this daemon is older than it, or is the other daemon.
    /// Walks over optional tables end on this rather than failing.
    #[error("{command:?}: unknown command")]
    UnknownCommand {
        /// The command the daemon did not recognise.
        command: String,
    },

    /// A reply arrived but could not be read.
    #[error(transparent)]
    Parse(#[from] ParseError),
}

impl Error {
    /// Name the command as it went out, rather than as it was written.
    ///
    /// A router - `IFNAME=`, `LINKID` - sends more than the command it
    /// wraps, and the wrapped command knows only its own text, so a refusal
    /// it reads names half of what was sent. Which interface or link was
    /// addressed is the first thing a reader of the error wants.
    pub(crate) fn sent_as(self, command: &str) -> Error {
        match self {
            Error::Refused { reply, .. } => Error::Refused {
                command: command.to_owned(),
                reply,
            },
            Error::UnknownCommand { .. } => Error::UnknownCommand {
                command: command.to_owned(),
            },
            other => other,
        }
    }
}

/// The result type every fallible call in this crate returns.
pub type Result<T, E = Error> = std::result::Result<T, E>;
