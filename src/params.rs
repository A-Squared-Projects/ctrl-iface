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

/// The parameter names this crate writes a secret under.
///
/// `Params::network` writes `pass` or `psk`, the NAN builders write
/// `nd_pmk` and `pmk`, and `dpp::pkex_add` appends `code`. A caller who
/// invents a name of their own for a secret is on their own, which is
/// stated rather than guessed at by pattern.
const SECRETS: [&str; 5] = ["pass", "psk", "nd_pmk", "pmk", "code"];

/// A `key=value` parameter string.
///
/// `Debug` shows the keys and hides the values of the parameters this
/// crate carries secrets in - a `Params` built for a DPP configuration
/// holds a passphrase, and a caller logging the struct that holds it
/// should not thereby log the network's key. `Display` and
/// [`Params::as_str`] give the whole string, because that is what goes on
/// the wire.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Params(String);

impl fmt::Debug for Params {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut list = f.debug_list();
        for token in self.0.split(' ').filter(|token| !token.is_empty()) {
            match token.split_once('=') {
                Some((key, _)) if SECRETS.contains(&key) => {
                    list.entry(&format_args!("{key}=<redacted>"))
                }
                _ => list.entry(&format_args!("{token}")),
            };
        }
        list.finish()
    }
}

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
