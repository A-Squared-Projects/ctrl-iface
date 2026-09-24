//! The `key=value` parameter string most of the richer commands take.
//!
//! DPP and NAN both spell their arguments this way: space-separated
//! `key=value` tokens after the verb, in any order. Both daemons' parsers
//! *reject* a token they do not know rather than ignoring it, so a parameter
//! string is built from what the command accepts rather than assembled by
//! the caller and hoped over.
//!
//! Values are used verbatim. A key, a hexdump or a passphrase means exactly
//! what its bytes say, and quoting or case-folding one would corrupt it.

use core::fmt;

/// A `key=value` parameter string.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Params(String);

impl Params {
    /// No parameters.
    pub fn new() -> Self {
        Params::default()
    }

    /// Add one parameter.
    pub fn set(mut self, key: &str, value: impl fmt::Display) -> Self {
        self.separate();
        self.0.push_str(key);
        self.0.push('=');
        let _ = fmt::Write::write_fmt(&mut self.0, format_args!("{value}"));
        self
    }

    /// Add one parameter if there is a value for it.
    pub fn maybe(self, key: &str, value: Option<impl fmt::Display>) -> Self {
        match value {
            Some(value) => self.set(key, value),
            None => self,
        }
    }

    /// Add a bare token - a parameter that is its own value.
    ///
    /// `auth` and `responder` in the NAN commands, `persistent` and `join`
    /// in the P2P ones, and the bare duration `P2P_FIND` takes before its
    /// named parameters: the daemon compares the whole token, so there is
    /// nothing to put on the right of an `=`.
    pub fn flag(mut self, token: impl fmt::Display) -> Self {
        self.separate();
        let _ = fmt::Write::write_fmt(&mut self.0, format_args!("{token}"));
        self
    }

    /// Add a bare token only when `set` is true.
    pub fn flag_if(self, token: impl fmt::Display, set: bool) -> Self {
        match set {
            true => self.flag(token),
            false => self,
        }
    }

    /// Add a bare token if there is one.
    pub fn maybe_flag(self, token: Option<impl fmt::Display>) -> Self {
        match token {
            Some(token) => self.flag(token),
            None => self,
        }
    }

    /// The parameters as they go on the wire.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// True when nothing has been set.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The command text: a verb, then these parameters if there are any.
    pub fn command(&self, verb: &str) -> String {
        match self.0.is_empty() {
            true => verb.to_owned(),
            false => format!("{verb} {}", self.0),
        }
    }

    /// The command text for a verb whose first argument is positional - a
    /// peer address, a map id - with these parameters after it.
    pub fn command_with(&self, verb: &str, first: impl fmt::Display) -> String {
        match self.0.is_empty() {
            true => format!("{verb} {first}"),
            false => format!("{verb} {first} {}", self.0),
        }
    }

    fn separate(&mut self) {
        if !self.0.is_empty() {
            self.0.push(' ');
        }
    }
}

impl fmt::Display for Params {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
