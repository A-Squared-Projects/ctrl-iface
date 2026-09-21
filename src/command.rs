//! The command vocabulary, written once and free of I/O.
//!
//! A command is a value that knows two things: the text to send, and how to
//! read the reply. Neither involves a socket, so the sync and async drivers
//! are two callers of this module rather than two implementations of it - and
//! a command added here is available to both without being written twice.

use crate::error::{Error, ParseError, Result};
use crate::reply::{Bss, BssMask, ScanResult, Status, Vars};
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
