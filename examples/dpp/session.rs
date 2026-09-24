//! The part of DPP that is neither a command nor a reply.
//!
//! Almost nothing here is about issuing commands. The exchange succeeds or
//! fails on *when* things happen, and the control interface reports that
//! only as a sequence of events — several of which mean the opposite of
//! what they appear to.

use ctrl_iface::command::Ok_;
use ctrl_iface::dpp;
use ctrl_iface::event::views::{DppChirpRx, DppNetworkId, DppTx, DppTxStatus};
use ctrl_iface::event::View;
use ctrl_iface::{Attached, Buf, Client, Command, Error, EventKind, NetworkId, Result};
use std::path::Path;
use std::time::{Duration, Instant};

/// The frame that tells the other side the configuration arrived, as
/// `DPP_PA_CONFIGURATION_RESULT` is numbered in `dpp.h`.
///
/// Nothing else acknowledges the handover, so a phone that does not get
/// this reports a failure over a device that has just joined the network.
const CONFIGURATION_RESULT: u32 = 11;

/// The frame by which a Configurator is told how the connection went.
///
/// It leaves an Enrollee as a `DPP-TX` carrying this type rather than
/// arriving as a `DPP-CONN-STATUS-RESULT`: that event belongs to the
/// Configurator, raised when it receives one of these or gives up waiting.
const CONNECTION_STATUS: u32 = 12;

/// Reasons `DPP-FAIL` carries that are not this exchange failing.
///
/// The daemon says this when a peer *resends* a request while the exchange
/// it belongs to is already running — which a phone does routinely, twenty
/// milliseconds apart, because it has not seen the answer yet. Treating it
/// as a failure tears down the authentication that was working, and the
/// Confirm that arrives moments later then has no session to complete.
///
/// What makes ignoring it safe is the `DPP_STOP_LISTEN` in `prepare`, not
/// anything here: the daemon words two situations identically, a peer's
/// duplicate against a *running* exchange, and a *stale* exchange of this
/// device's own refusing every new peer. Clearing at the start of every
/// session is what leaves only the first meaning possible.
const IGNORED_DUPLICATES: [&str; 3] = [
    "ignore new one",
    "ignore new request",
    "ignore new pkex request",
];

/// Digits in a PKEX code.
///
/// Six is enough because PKEX is a PAKE: there is no offline attack, so an
/// attacker has to run a live exchange per guess, and the responder allows
/// five of them (`PKEX_COUNTER_T_LIMIT` in `dpp.h`) before it stops
/// answering. Five guesses against a million is the whole budget, not a
/// rate.
const CODE_DIGITS: u32 = 6;

/// A fresh code for one onboarding attempt, from the operating system.
///
/// Never derived from a serial number or a MAC: those are printed on the
/// case and knowable without any exchange at all, which would hand away the
/// only secret in the flow. Never from the clock either - the five guesses
/// above are only a budget against a code drawn evenly from a million, and
/// an attacker who knows within a second when a device was put into
/// onboarding knows most of a clock-derived one.
///
/// `getrandom` rather than reading `/dev/urandom` here, for one reason
/// worth naming: on Linux it calls the `getrandom(2)` syscall with flags
/// of 0, which *blocks until the pool is seeded*. Opening the file does
/// not - early in boot it returns output that is not yet random, which is
/// exactly when a device is likely to be onboarding. The crate keeps the
/// file only as a fallback for kernels before 3.17, and polls
/// `/dev/random` first even then.
///
/// Rejection rather than `% 1_000_000`: `u32::MAX` is not a whole number of
/// millions, so the remainder would make the low codes likelier than the
/// high ones. The bias is small and there is no reason to carry it.
pub fn generate_code() -> String {
    const LIMIT: u32 = 10u32.pow(CODE_DIGITS);
    // The largest multiple of LIMIT that fits, so everything above it is
    // the part that would skew the answer
    const CEILING: u32 = u32::MAX - (u32::MAX % LIMIT) - 1;

    loop {
        let mut bytes = [0u8; 4];
        getrandom::fill(&mut bytes).expect("the operating system has no randomness");
        let value = u32::from_le_bytes(bytes);
        if value <= CEILING {
            return format!("{:0width$}", value % LIMIT, width = CODE_DIGITS as usize);
        }
    }
}

/// How an attempt ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Credentials arrived and the daemon has been asked to use them.
    Configured,
    /// A configuration was sent to the other device.
    ///
    /// Not a failure even where the daemon later reports one: the
    /// credentials are on the other device and it has gone off to use them.
    /// Only the acknowledgement can still be missing.
    HandedOver,
    /// The daemon said it failed, in these words.
    Failed(String),
    /// Nothing more arrived within the time allowed.
    TimedOut,
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Outcome::Configured => f.write_str("configured"),
            Outcome::HandedOver => f.write_str("configuration sent"),
            Outcome::Failed(why) => write!(f, "failed: {why}"),
            Outcome::TimedOut => f.write_str("nothing more arrived"),
        }
    }
}

/// One onboarding attempt: a command connection, an attached one, and the
/// state the events move through.
pub struct Session {
    wpa: Client,
    monitor: Attached,
    buf: Buf,
    events: Buf,
    frequency: Option<u32>,
    /// A Configuration Result is in the air; its transmit status is what
    /// releases the join.
    result_pending: bool,
    /// A Connection Status report is in the air.
    status_pending: bool,
    network: Option<NetworkId>,
    handed_over: bool,
    joined: bool,
}

impl Session {
    /// Two connections, as the protocol documentation recommends: one for
    /// commands, one attached for events, so a reply is never mistaken for
    /// progress.
    pub fn open(ifname: &str, timeout: Duration, ctrl_dir: Option<&Path>) -> Result<Self> {
        let builder = || {
            let builder = Client::builder().timeout(timeout);
            match ctrl_dir {
                Some(dir) => builder.ctrl_dir(dir),
                None => builder,
            }
        };
        let mut events = Buf::new();
        let wpa = builder().open(ifname)?;
        let monitor = builder()
            .open(ifname)?
            .attach(&mut events)
            .map_err(|failed| failed.source)?;
        Ok(Session {
            wpa,
            monitor,
            buf: Buf::new(),
            events,
            frequency: None,
            result_pending: false,
            status_pending: false,
            network: None,
            handed_over: false,
            joined: false,
        })
    }

    /// Run a command and read its reply.
    pub fn send<C: Command>(&mut self, command: C) -> Result<C::Output<'_>> {
        self.wpa.send(command, &mut self.buf)
    }

    /// Run a command whose reply is text, taking a copy of it.
    pub fn text<C>(&mut self, command: C) -> Result<String>
    where
        C: for<'a> Command<Output<'a> = &'a str>,
    {
        Ok(self.wpa.send(command, &mut self.buf)?.trim().to_owned())
    }

    /// Run a command whose refusal is expected and means nothing.
    pub fn tidy<C: Command>(&mut self, command: C) {
        let _ = self.wpa.send(command, &mut self.buf);
    }

    /// The interface's MAC as DPP wants it: hex, no separators.
    pub fn mac(&mut self) -> Result<String> {
        let status = self.wpa.status(&mut self.buf)?;
        let address = status.vars().get("address").unwrap_or_default();
        Ok(address.replace(':', ""))
    }

    /// Clear everything a previous attempt may have left behind.
    ///
    /// wpa_supplicant outlives the process driving it, so anything that
    /// killed a session mid-exchange leaves its authentication behind, and
    /// the daemon then answers every future peer with "Already in DPP
    /// authentication exchange - ignore new one". **Nothing expires it.**
    /// `DPP_STOP_LISTEN` frees the exchange as well as the listen, and both
    /// commands cost nothing when there is nothing to clear.
    fn prepare(&mut self) -> Result<()> {
        self.tidy(dpp::stop_listen());
        self.tidy(dpp::bootstrap_remove(dpp::Only::All));
        Ok(())
    }

    /// The Enrollee also wants the daemon to act on what it is given.
    ///
    /// With `dpp_config_processing` at 2 the daemon creates the network
    /// itself; without it the exchange succeeds and nothing happens, which
    /// is a hard failure to see from outside.
    pub fn prepare_enrollee(&mut self) -> Result<()> {
        self.wpa
            .set("dpp_config_processing", "2", &mut self.buf)
            .or_else(|error| match error {
                // An older daemon may not know the variable; the image is
                // expected to set it in the interface configuration anyway
                Error::UnknownCommand { .. } | Error::Refused { .. } => Ok(()),
                other => Err(other),
            })?;
        self.prepare()
    }

    /// The Configurator clears its own leftovers too.
    pub fn prepare_configurator(&mut self) -> Result<()> {
        self.prepare()?;
        self.tidy(dpp::pkex_remove(dpp::Only::All));
        self.tidy(dpp::configurator_remove(dpp::Only::All));
        Ok(())
    }

    /// Forget a configuration left set for answering a chirp.
    ///
    /// It holds a network's passphrase, and leaving it set would have the
    /// daemon hand it to the next device that announces itself, at a moment
    /// nobody chose.
    pub fn clear_configurator_params(&mut self) {
        let _ = self.wpa.set("dpp_configurator_params", "", &mut self.buf);
    }

    /// Set the configuration to hand to whoever announces themselves.
    ///
    /// A global variable rather than a command's parameters, because the
    /// exchange this answers has not started yet: the daemon builds it from
    /// the announcement and reads this on the way through.
    pub fn set_configurator_params(&mut self, params: &str) -> Result<()> {
        self.wpa
            .set("dpp_configurator_params", params, &mut self.buf)
    }

    /// Park the radio and remember where, so it can be parked again.
    pub fn listen(&mut self, frequency: u32) -> Result<()> {
        self.frequency = Some(frequency);
        self.send(dpp::listen(frequency, &Default::default()))
    }

    /// Watch the exchange until it settles.
    pub fn run(&mut self, patience: Duration) -> Result<Outcome> {
        let deadline = Instant::now() + patience;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(match self.handed_over {
                    true => Outcome::HandedOver,
                    false => Outcome::TimedOut,
                });
            }
            let Some(event) = self.monitor.next_event(remaining, &mut self.events)? else {
                continue;
            };

            let kind = event.kind();
            let params = event.params.to_owned();
            eprintln!("  {} {}", event.name, params);

            match kind {
                EventKind::DppTx => {
                    let tx = DppTx::from_event(&event).ok();
                    match tx.and_then(|tx| tx.type_()) {
                        // The type is on DPP-TX and nowhere else: every
                        // DPP-TX-STATUS is "dst= freq= result=" and carries
                        // no type at all, so it has to be remembered here
                        Some(CONFIGURATION_RESULT) => self.result_pending = true,
                        Some(CONNECTION_STATUS) => self.status_pending = true,
                        _ => {}
                    }
                }
                EventKind::DppTxStatus if self.result_pending => {
                    // Whether it was acknowledged or not, the frame is off
                    // the radio and associating can no longer spoil it
                    self.result_pending = false;
                    self.join();
                }
                EventKind::DppTxStatus if self.status_pending => {
                    self.status_pending = false;
                    if DppTxStatus::from_event(&event)
                        .map(|status| status.acknowledged())
                        .unwrap_or(false)
                    {
                        eprintln!("  (the other side has the connection status)");
                    }
                }
                EventKind::DppAuthSuccess => {
                    // wpa_supplicant stops listening the moment
                    // authentication succeeds and builds the configuration
                    // request in the same millisecond. On some drivers the
                    // two collide: the request is accepted and then lost
                    // with the channel that was carrying it. Asking to
                    // listen again puts a remain-on-channel back under the
                    // exchange — nothing is expected to arrive on it
                    if let Some(frequency) = self.frequency {
                        self.tidy(dpp::listen(frequency, &Default::default()));
                    }
                }
                EventKind::DppChirpRx => {
                    // The event fires for every announcement heard, and
                    // `id=-1` is one whose identity this device does not
                    // hold - somebody else's device, announcing to whoever
                    // stored its URI. The daemon does nothing more with it
                    match DppChirpRx::from_event(&event).ok().and_then(|rx| rx.id()) {
                        Some(id) if id >= 0 => {
                            eprintln!("  (that is the device we are waiting for)")
                        }
                        _ => eprintln!("  (another device's announcement, ignored)"),
                    }
                }
                EventKind::DppConfReqRx => self.handed_over = true,
                EventKind::DppConfSent => return Ok(Outcome::HandedOver),
                EventKind::DppNetworkId => {
                    // Deliberately not joining yet - see join()
                    self.network = DppNetworkId::from_event(&event)
                        .ok()
                        .and_then(|view| view.id())
                        .map(NetworkId);
                }
                EventKind::DppConfReceived => {
                    // The credentials are here. The join still waits for
                    // the Configuration Result to leave the radio
                }
                EventKind::DppFail
                    if IGNORED_DUPLICATES
                        .iter()
                        .any(|word| params.to_lowercase().contains(word)) =>
                {
                    // Somebody else's duplicate being declined
                }
                EventKind::DppFail
                | EventKind::DppAuthInitFailed
                | EventKind::DppConfFailed
                | EventKind::DppNotCompatible
                | EventKind::DppPkexTLimit => {
                    if self.handed_over {
                        // The other device asked for a configuration and
                        // was answered: the credentials are on it. Only the
                        // acknowledgement is missing, and a device that is
                        // on the network should not be called unadded
                        return Ok(Outcome::HandedOver);
                    }
                    return Ok(Outcome::Failed(match params.is_empty() {
                        true => event.name.to_owned(),
                        false => params,
                    }));
                }
                _ => {}
            }

            if self.joined {
                return Ok(Outcome::Configured);
            }
        }
    }

    /// Ask for the network just handed over.
    ///
    /// Timing is the whole of this. wpa_supplicant postpones its own
    /// connection attempt until the Configuration Result has been
    /// transmitted, because that frame is the only thing telling the other
    /// side the handover worked — and associating means scanning, which
    /// takes the radio off the channel the frame has to go out on.
    ///
    /// So this is driven from that frame's transmit status rather than from
    /// the network appearing. Asking a few hundred milliseconds earlier
    /// costs the acknowledgement: the phone says "couldn't add device" over
    /// a device that has joined the network and is sitting there working.
    ///
    /// `ENABLE_NETWORK` and not `SELECT_NETWORK`, which disables every other
    /// network — and a disabled network is written out disabled when the
    /// configuration is saved, so a device onboarded twice would silently
    /// lose the network it had.
    fn join(&mut self) {
        match self.network {
            Some(id) => {
                let _ = self.wpa.enable_network(id, &mut self.buf);
            }
            // The safety net: the id can be missing where DPP-NETWORK-ID
            // has not been drained yet, and `all` only ever enables -
            // unlike SELECT_NETWORK, which disables everything else
            None => self.tidy(Ok_(String::from("ENABLE_NETWORK all"))),
        }
        let _ = self.wpa.reconnect(&mut self.buf);
        self.joined = true;
    }
}
