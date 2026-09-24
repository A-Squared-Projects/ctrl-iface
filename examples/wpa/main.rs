//! A small wpa_supplicant client: scan, join and watch.
//!
//! ```text
//! wpa --iface wlan0 scan
//! wpa --iface wlan0 join "Café" --passphrase hunter2hunter2
//! wpa --iface wlan0 join 6578616d706c65 --hex --passphrase hunter2hunter2
//! wpa --iface wlan0 status
//! wpa --iface wlan0 monitor
//! wpa --iface wlan0 forget "Café"
//! ```
//!
//! Two connections, as the protocol documentation recommends: one issuing
//! commands, one attached for events. A command's reply is then never
//! interleaved with an event, and joining can be watched as it happens.

mod plan;
mod show;

use clap::{Args, Parser, Subcommand};
use ctrl_iface::event::View;
use ctrl_iface::{
    Attached, Buf, Client, Error, EventKind, NetworkId, Security, Ssid, SsidTempDisabled,
};
use show::{pad, show};
use std::cmp::Reverse;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// Report progress without ever being able to panic.
///
/// Between selecting a network and knowing whether it associated, a panic
/// would skip the undo that stops a failed join stranding the device - and
/// `eprintln!` panics on a closed pipe. This drops the line instead, which
/// is the right trade when the alternative is a lost machine.
macro_rules! progress {
    ($($arg:tt)*) => {{
        let mut err = std::io::stderr();
        let _ = writeln!(err, $($arg)*);
        let _ = err.flush();
    }};
}

/// How long to wait for the daemon to say a scan finished.
///
/// Not a flag: a scan takes as long as the radio takes, and a caller wanting
/// to tune this wants `--timeout` on the commands instead.
const SCAN_WAIT: Duration = Duration::from_secs(20);

/// How long to wait on events before asking the daemon what it is doing.
const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// How long to wait where a scan was already running.
///
/// Short, because the event may already have been sent to whoever asked for
/// that scan before this connection attached, and the results are cached
/// either way.
const BUSY_SCAN_WAIT: Duration = Duration::from_secs(3);

/// A small wpa_supplicant client.
#[derive(Debug, Parser)]
#[command(name = "wpa", version, about, long_about = None)]
struct Cli {
    /// Interface to talk to.
    #[arg(short, long, default_value = "wlan0", global = true)]
    iface: String,

    /// Where the daemon keeps its interface sockets.
    #[arg(long, value_name = "DIR", global = true)]
    ctrl_dir: Option<PathBuf>,

    /// Address a control socket directly, rather than by interface name.
    ///
    /// This is how to reach the global socket wpa_supplicant is given with
    /// `-g`, or a socket somewhere unusual.
    #[arg(long, value_name = "SOCKET", global = true, conflicts_with_all = ["iface", "ctrl_dir"])]
    path: Option<PathBuf>,

    /// Seconds to wait for a reply before giving up on a command.
    #[arg(long, value_name = "SECONDS", default_value_t = 5, global = true)]
    timeout: u64,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Trigger a scan and list what is on air.
    Scan,

    /// Configure a network and select it.
    Join(Join),

    /// The current association.
    Status,

    /// Print events until interrupted.
    Monitor,

    /// Remove a configured network.
    Forget {
        #[command(flatten)]
        target: Target,

        /// Write the configuration file afterwards.
        #[arg(long)]
        save: bool,
    },

    /// Write the running configuration back to its file.
    ///
    /// The daemon refuses unless its own configuration carries
    /// `update_config=1`.
    Save,

    /// Enable every configured network and let the daemon choose one.
    ///
    /// The way back from a join that left the daemon with nothing it may
    /// associate to: selecting a network disables all the others, and a
    /// client that dies before it can undo that leaves them disabled.
    /// `SELECT_NETWORK any` clears both the disable and any temporary
    /// disable a failed authentication added.
    Recover,
}

/// An SSID typed as text.
fn ssid_from_text(text: &str) -> Result<Ssid, String> {
    Ssid::try_from(text.as_bytes()).map_err(|error| error.to_string())
}

/// An SSID given as hex, for a name that is not text.
///
/// `from_config` reads the configuration spelling, of which bare hex is one -
/// the same parser the daemon uses.
fn ssid_from_hex(hex: &str) -> Result<Ssid, String> {
    Ssid::from_config(hex).map_err(|error| error.to_string())
}

/// Which network, named either way an SSID can be spelled.
///
/// Both are parsed while the arguments are read, so a name too long or hex
/// that is not hex is reported with the usage and before any socket is
/// opened.
#[derive(Debug, Args)]
struct Target {
    /// The network name, as text.
    #[arg(
        required_unless_present = "hex",
        conflicts_with = "hex",
        value_parser = ssid_from_text
    )]
    ssid: Option<Ssid>,

    /// The network name as hex, for a name that is not text.
    ///
    /// An SSID is 0-32 arbitrary octets and need not be UTF-8 at all, so a
    /// name that cannot be typed is given this way instead.
    #[arg(long, value_name = "HEX", value_parser = ssid_from_hex)]
    hex: Option<Ssid>,
}

impl Target {
    /// The octets, however the name was spelled. clap has already insisted
    /// on exactly one of the two.
    fn ssid(&self) -> Ssid {
        self.hex
            .or(self.ssid)
            .expect("clap requires one of the two")
    }
}

#[derive(Debug, Args)]
struct Join {
    #[command(flatten)]
    target: Target,

    /// The passphrase, or 64 hex characters for a derived key.
    ///
    /// Prefer the environment variable: a command line is readable by any
    /// process on the machine.
    #[arg(short, long, env = "WPA_PASSPHRASE", hide_env_values = true)]
    passphrase: Option<String>,

    /// The AP does not broadcast its name.
    #[arg(long)]
    hidden: bool,

    /// Seconds to wait for the association to complete.
    #[arg(long, value_name = "SECONDS", default_value_t = 30)]
    wait: u64,

    /// Write the configuration file once associated, so the network
    /// survives a restart.
    #[arg(long)]
    save: bool,

    /// Report every event the daemon sends while waiting, not only the ones
    /// that decide the outcome.
    #[arg(short, long)]
    verbose: bool,
}

/// Exit 1 on any refusal, with the daemon's own words on stderr.
fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Open the command connection and a second, attached, for events.
///
/// Two connections is what the protocol documentation recommends: a
/// command's reply is then never interleaved with an event.
fn open(cli: &Cli) -> Result<(Client, Attached, Buf, Buf), Error> {
    let builder = || {
        let mut builder = Client::builder().timeout(Duration::from_secs(cli.timeout));
        if let Some(dir) = &cli.ctrl_dir {
            builder = builder.ctrl_dir(dir);
        }
        if let Some(path) = &cli.path {
            builder = builder.path(path);
        }
        builder
    };

    let mut buf = Buf::new();
    let mut events = Buf::new();

    let mut commands = builder().open(&cli.iface)?;
    if !commands.ping(&mut buf)? {
        eprintln!("warning: the daemon answered PING with something else");
    }

    let monitor = builder()
        .open(&cli.iface)?
        .attach(&mut events)
        .map_err(|failed| failed.source)?;

    Ok((commands, monitor, buf, events))
}

/// Open both connections and dispatch the subcommand.
fn run(cli: Cli) -> Result<(), String> {
    let (mut wpa, mut monitor, mut buf, mut events) =
        open(&cli).map_err(|error| error.to_string())?;

    match &cli.command {
        Command::Scan => scan(&mut wpa, &mut monitor, &mut buf, &mut events),
        Command::Status => status(&mut wpa, &mut buf),
        Command::Monitor => watch(&mut monitor, &mut events),
        Command::Forget { target, save } => forget(&mut wpa, &mut buf, target.ssid(), *save),
        Command::Save => save_config(&mut wpa, &mut buf),
        Command::Recover => {
            wpa.select_any(&mut buf)
                .map_err(|error| error.to_string())?;
            println!("every configured network enabled; the daemon will choose");
            Ok(())
        }
        Command::Join(join) => {
            let ssid = join.target.ssid();
            join_network(
                &mut wpa,
                &mut monitor,
                &mut buf,
                &mut events,
                ssid,
                join.passphrase.as_deref(),
                join.hidden,
                Duration::from_secs(join.wait),
                join.save,
                join.verbose,
            )
        }
    }
}

/// Scan, then print what is on air, strongest first.
///
/// The scan is watched rather than slept through: `CTRL-EVENT-SCAN-RESULTS`
/// is the only thing that says the table has been refreshed, and a fixed
/// wait is either too short on a busy radio or wasted on a quiet one.
fn scan(
    wpa: &mut Client,
    monitor: &mut Attached,
    buf: &mut Buf,
    events: &mut Buf,
) -> Result<(), String> {
    trigger_scan(wpa, monitor, buf, events)?;
    report(wpa, buf)
}

/// Ask for a scan and wait for the daemon to say it finished.
///
/// A scan takes seconds, and the results command answers immediately with
/// whatever is cached - so without waiting for the event, a scan and a read
/// of the results are unrelated operations.
fn trigger_scan(
    wpa: &mut Client,
    monitor: &mut Attached,
    buf: &mut Buf,
    events: &mut Buf,
) -> Result<(), String> {
    // A scan already in flight may have finished before this connection
    // attached, in which case its results are cached and its event is gone.
    // Waiting the full time for an event that already happened is the one
    // way this command reliably wastes twenty seconds
    let busy = match wpa.scan(buf) {
        Ok(()) => false,
        Err(Error::Refused { reply, .. }) if reply.starts_with("FAIL-BUSY") => {
            progress!("a scan is already running");
            true
        }
        Err(error) => return Err(error.to_string()),
    };

    let deadline = Instant::now() + if busy { BUSY_SCAN_WAIT } else { SCAN_WAIT };
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let Some(event) = monitor
            .next_event(remaining, events)
            .map_err(|error| error.to_string())?
        else {
            break;
        };
        match event.kind() {
            EventKind::CtrlEventScanResults => return Ok(()),
            EventKind::CtrlEventScanFailed => return Err(format!("scan failed: {}", event.params)),
            _ => continue,
        }
    }
    // Not a warning where a scan was already running: its event may simply
    // predate this connection
    match busy {
        true => progress!("using the cached results"),
        false => progress!("warning: no scan-results event; using what is cached"),
    }
    Ok(())
}

/// Print the scan table as a person reads it: strongest first, the
/// security each AP offers, and the SSID rendered safely.
fn report(wpa: &mut Client, buf: &mut Buf) -> Result<(), String> {
    let results = wpa.scan_results(buf).map_err(|error| error.to_string())?;

    let mut rows: Vec<_> = results
        .iter()
        .map(|result| {
            let security = Security::parse(result.flags);
            let what = match plan::classify(&security) {
                Ok(variant) => variant.label().to_owned(),
                Err(unsupported) => format!("unsupported: {}", unsupported.reason()),
            };
            let name = match result.ssid() {
                Ok(ssid) => show(&ssid),
                Err(error) => format!("<unreadable: {error}>"),
            };
            (
                result.signal_level,
                name,
                result.bssid.to_owned(),
                what,
                result.frequency,
            )
        })
        .collect();

    // Strongest first, which is the order a person wants to read
    rows.sort_by_key(|row| Reverse(row.0));

    println!(
        "{} {:>5} {:>7}  {:<18} security",
        pad("SSID", 32),
        "dBm",
        "MHz",
        "BSSID"
    );
    for (level, name, bssid, what, frequency) in rows {
        println!(
            "{} {level:>5} {frequency:>7}  {bssid:<18} {what}",
            pad(&name, 32)
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn join_network(
    wpa: &mut Client,
    monitor: &mut Attached,
    buf: &mut Buf,
    events: &mut Buf,
    ssid: Ssid,
    secret: Option<&str>,
    hidden: bool,
    wait: Duration,
    save: bool,
    verbose: bool,
) -> Result<(), String> {
    trigger_scan(wpa, monitor, buf, events)?;

    // Find the BSS and copy out what is needed before issuing more commands:
    // a scan result borrows the buffer the next command will overwrite
    let found = {
        let results = wpa.scan_results(buf).map_err(|error| error.to_string())?;
        results
            .iter()
            .filter(|result| result.ssid().map(|found| found == ssid).unwrap_or(false))
            // The strongest BSS advertising this name
            .max_by_key(|result| result.signal_level)
            .map(|result| result.flags.to_owned())
    };

    let variant = match found {
        Some(flags) => {
            let security = Security::parse(&flags);
            plan::classify(&security)
                .map_err(|unsupported| format!("cannot join: {}", unsupported.reason()))?
        }
        None if hidden => {
            // A hidden AP is absent from the results by design, so its
            // security cannot be read - the caller says what it is
            eprintln!("not in scan results; assuming it is hidden");
            match secret {
                Some(_) => plan::Variant::Psk,
                None => plan::Variant::Open,
            }
        }
        None => {
            return Err(format!(
                "no BSS advertising {:?}",
                ssid.escaped().to_string()
            ))
        }
    };

    println!("{} is {}", show(&ssid), variant.label());

    let settings = plan::settings(variant, &ssid, secret, hidden).map_err(describe_refusal)?;

    // Already on it? Then selecting it gives the daemon nothing to do, and
    // hearing no events afterwards is the right answer rather than a fault
    let already = associated_to(wpa, buf, ssid)?;

    // SELECT_NETWORK disables every other network, so a join that fails
    // leaves the daemon with nothing it is allowed to associate to. Note
    // what was enabled first, to put it back if this does not work
    let was_enabled = enabled_networks(wpa, buf)?;

    // Reuse a network already configured for this name rather than adding a
    // second one the daemon would have to choose between
    let (id, added) = match existing(wpa, buf, &ssid)? {
        Some(id) => {
            println!("reconfiguring network {id}");
            (id, false)
        }
        None => (
            wpa.add_network(buf).map_err(|error| error.to_string())?,
            true,
        ),
    };

    for (variable, value) in &settings {
        // The value is used verbatim, quoting included - so it is already in
        // the daemon's spelling by the time it gets here
        wpa.set_network(id, variable, value, buf).map_err(|error| {
            // Never echo the value: it may be the passphrase
            format!("setting {variable} on network {id}: {error}")
        })?;
    }

    wpa.select_network(id, buf)
        .map_err(|error| error.to_string())?;

    // A failed join must not be a lockout: selecting this network disabled
    // every other one, so put them back before reporting why it failed
    progress!("selected network {id}; waiting up to {}s", wait.as_secs());
    if let Err(problem) = watch_join(wpa, buf, monitor, events, ssid, id, wait, verbose, already) {
        restore(wpa, buf, id, added, &was_enabled);
        return Err(problem);
    }

    // Only once it worked: writing a network that does not associate is a
    // worse outcome than not writing one
    match save {
        true => save_config(wpa, buf),
        false => Ok(()),
    }
}

/// Write the running configuration back to its file.
///
/// A refusal is almost always one thing, and the reply does not say so: the
/// daemon refuses unless its configuration carries `update_config=1`, and
/// puts that reason only in its own debug log.
fn save_config(wpa: &mut Client, buf: &mut Buf) -> Result<(), String> {
    match wpa.save_config(buf) {
        Ok(()) => {
            println!("configuration written");
            Ok(())
        }
        Err(Error::Refused { .. }) => Err(String::from(
            "the daemon would not write its configuration: wpa_supplicant.conf \
             needs update_config=1 before SAVE_CONFIG is allowed",
        )),
        Err(error) => Err(error.to_string()),
    }
}

/// Turn a refused join into a sentence that says what to do about it.
///
/// The daemon answers `FAIL` and nothing else, so everything useful here
/// comes from what was asked rather than from what came back.
fn describe_refusal(refused: plan::Refused) -> String {
    match refused {
        plan::Refused::SecretRequired => String::from("this network needs --passphrase"),
        plan::Refused::SecretNotWanted => String::from("this network takes no passphrase"),
        plan::Refused::NotAPassphrase => format!(
            "a WPA2 passphrase is {}-{} characters",
            ctrl_iface::PASSPHRASE_MIN_LEN,
            ctrl_iface::PASSPHRASE_MAX_LEN
        ),
        plan::Refused::RawKeyCannotServeSae => {
            String::from("a derived key cannot serve WPA3, which derives its own from the password")
        }
    }
}

/// The networks the daemon is currently allowed to associate to.
fn enabled_networks(wpa: &mut Client, buf: &mut Buf) -> Result<Vec<NetworkId>, String> {
    let mut enabled = Vec::new();
    let mut walk = wpa.network_walk();
    while let Some(page) = walk.next_page(buf).map_err(|error| error.to_string())? {
        enabled.extend(
            page.iter()
                .filter(|network| !network.is_disabled())
                .map(|network| network.id),
        );
    }
    Ok(enabled)
}

/// Put the daemon back as it was after a join that did not work.
///
/// Without this a failed join is a lockout: the network just configured
/// cannot associate, and every other one was disabled by selecting it. On a
/// device reached over the air that is the difference between a failed
/// command and a lost machine.
///
/// Best effort throughout. Each step is reported but none of them replaces
/// the failure that brought us here, which is what the caller needs to read.
fn restore(wpa: &mut Client, buf: &mut Buf, id: NetworkId, added: bool, was_enabled: &[NetworkId]) {
    let plan::Recovery { remove, enable } = plan::recovery(id, added, was_enabled);

    if let Some(id) = remove {
        match wpa.remove_network(id, buf) {
            Ok(()) => eprintln!("removed network {id}, which did not associate"),
            Err(error) => eprintln!("warning: could not remove network {id}: {error}"),
        }
    }

    for other in &enable {
        if let Err(error) = wpa.enable_network(*other, buf) {
            eprintln!("warning: could not re-enable network {other}: {error}");
        }
    }
    if !enable.is_empty() {
        eprintln!(
            "re-enabled {} network(s) that were enabled before",
            enable.len()
        );
    }
}

/// A network already configured for this SSID, if there is one.
fn existing(wpa: &mut Client, buf: &mut Buf, ssid: &Ssid) -> Result<Option<NetworkId>, String> {
    let mut walk = wpa.network_walk();
    while let Some(page) = walk.next_page(buf).map_err(|error| error.to_string())? {
        for network in page {
            if network.ssid().map(|found| found == *ssid).unwrap_or(false) {
                return Ok(Some(network.id));
            }
        }
    }
    Ok(None)
}

/// Watch the join until it succeeds, fails, or nothing more is said.
///
/// Events are watched *and* `STATUS` is polled, because the events are an
/// optimisation and the status is the truth. A monitor that hears nothing -
/// for whatever reason - would otherwise have this report a failure for an
/// association that plainly worked, and then undo a network that is carrying
/// traffic. Asking the daemon what it is actually doing costs one command a
/// second and cannot be wrong.
#[allow(clippy::too_many_arguments)]
fn watch_join(
    wpa: &mut Client,
    buf: &mut Buf,
    monitor: &mut Attached,
    events: &mut Buf,
    ssid: Ssid,
    id: NetworkId,
    wait: Duration,
    verbose: bool,
    already: bool,
) -> Result<(), String> {
    let deadline = Instant::now() + wait;
    let mut heard_anything = false;

    while Instant::now() < deadline {
        // Short, so the status below is asked often rather than only once
        // the whole wait has elapsed
        let slice = POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now()));

        while let Some(event) = monitor
            .next_event(slice, events)
            .map_err(|error| error.to_string())?
        {
            heard_anything = true;
            match event.kind() {
                EventKind::CtrlEventConnected => {
                    progress!("connected: {}", event.params);
                    return Ok(());
                }
                // The event that says why joining failed. The daemon emits
                // it when it gives up rather than once per attempt
                EventKind::CtrlEventSsidTempDisabled => {
                    let failure =
                        SsidTempDisabled::from_event(&event).map_err(|e| e.to_string())?;
                    if failure.id() != Some(id.0) {
                        continue;
                    }
                    let attempts = match failure.auth_failures().unwrap_or(0) {
                        1 => String::from("after 1 attempt"),
                        n => format!("after {n} attempts"),
                    };
                    return Err(match failure.reason() {
                        Some("WRONG_KEY") => format!("wrong passphrase ({attempts})"),
                        Some("NO_PSK_AVAILABLE") => String::from("no passphrase configured"),
                        Some(other) => format!("{other} ({attempts})"),
                        None => format!("refused: {}", event.params),
                    });
                }
                EventKind::CtrlEventNetworkNotFound => {
                    progress!("not found yet; the daemon is still looking");
                }
                EventKind::CtrlEventAssocReject | EventKind::CtrlEventAuthReject => {
                    progress!("rejected: {}", event.params);
                }
                other => {
                    if verbose {
                        progress!("  {} {}", other.as_str(), event.params);
                    }
                }
            }
        }

        // No event said so; ask the daemon directly
        if associated_to(wpa, buf, ssid)? {
            if already {
                // Selecting the network it is already on gives the daemon
                // nothing to do, so hearing nothing is the correct outcome
                // rather than a symptom
                progress!("already associated; nothing to wait for");
            } else {
                progress!("associated");
                if !heard_anything {
                    progress!(
                        "note: it associated but sent no event saying so - \
                         the attached connection may not be receiving them"
                    );
                }
            }
            return Ok(());
        }
    }

    match heard_anything {
        true => Err(String::from("timed out waiting to associate")),
        // Distinguishing these matters: one is a network that would not have
        // us, the other is this client not hearing the answer. The status was
        // polled throughout, so this really is not associated either way
        false => Err(String::from(
            "timed out having heard no events at all - the attached \
             connection may not be receiving them; `wpa monitor` in another \
             shell during a scan will say which",
        )),
    }
}

/// Whether the daemon is now associated to this network.
///
/// The status is what the daemon is actually doing, as against what it said
/// it was going to do.
fn associated_to(wpa: &mut Client, buf: &mut Buf, ssid: Ssid) -> Result<bool, String> {
    let status = wpa.status(buf).map_err(|error| error.to_string())?;
    if status.wpa_state() != Some("COMPLETED") {
        return Ok(false);
    }
    // Octets, not text: the name here and the name scanned meet as bytes
    Ok(status.ssid().map_err(|error| error.to_string())? == Some(ssid))
}

/// Remove every network with this name, and optionally persist that.
///
/// Every one, not the first: a device onboarded more than once carries
/// several blocks for one SSID, and leaving the others behind means the
/// daemon can still associate with what was meant to be forgotten.
fn forget(wpa: &mut Client, buf: &mut Buf, ssid: Ssid, save: bool) -> Result<(), String> {
    let Some(id) = existing(wpa, buf, &ssid)? else {
        return Err(format!("no network configured for {}", show(&ssid)));
    };
    wpa.remove_network(id, buf)
        .map_err(|error| error.to_string())?;
    println!("removed network {id}");
    // Removing a network and persisting that removal are separate decisions,
    // and rewriting someone's configuration file uninvited is not this
    // client's to take
    match save {
        true => save_config(wpa, buf),
        false => Ok(()),
    }
}

/// Print what the daemon says about the current association.
fn status(wpa: &mut Client, buf: &mut Buf) -> Result<(), String> {
    {
        let status = wpa.status(buf).map_err(|error| error.to_string())?;
        let state = status.wpa_state().unwrap_or("UNKNOWN");
        match status.ssid().map_err(|error| error.to_string())? {
            Some(ssid) => println!("{state} on {}", show(&ssid)),
            None => println!("{state}, not associated"),
        }
        if let Some(bssid) = status.bssid() {
            println!("  bssid     {bssid}");
        }
    }

    // FAIL here simply means there is nothing to measure, and parses to a
    // block whose every field is absent
    let signal = wpa.signal_poll(buf).map_err(|error| error.to_string())?;

    if let Ok(Some(rssi)) = signal.rssi() {
        // The averages are what a display wants: an instantaneous RSSI
        // swings several dB between one poll and the next
        let smoothed = match (signal.avg_rssi(), signal.avg_beacon_rssi()) {
            (Ok(Some(average)), Ok(Some(beacons))) => {
                format!(" (average {average}, beacons {beacons})")
            }
            (Ok(Some(average)), _) => format!(" (average {average})"),
            _ => String::new(),
        };
        println!("  signal    {rssi} dBm{smoothed}");
    }
    // Absent where the driver cannot measure it, which it says with a value
    // no radio could report rather than by leaving the field out
    if let Ok(Some(noise)) = signal.noise() {
        println!("  noise     {noise} dBm");
    }
    if let Ok(Some(speed)) = signal.linkspeed() {
        println!("  linkspeed {speed} Mbps");
    }
    if let Ok(Some(frequency)) = signal.frequency() {
        let width = signal.width().unwrap_or("unknown width");
        // The centre only says something on a channel wider than 20 MHz;
        // below that it is the primary and repeating it is noise
        match signal.center_frq1() {
            Ok(Some(centre)) if centre != frequency => {
                println!("  channel   {frequency} MHz, {width}, centred {centre} MHz");
            }
            _ => println!("  channel   {frequency} MHz, {width}"),
        }
    }
    Ok(())
}

/// Print events as they arrive, until interrupted.
///
/// The attached connection receives whatever the daemon sends, including
/// its log where the priority allows - so a line here is not necessarily
/// an event.
fn watch(monitor: &mut Attached, events: &mut Buf) -> Result<(), String> {
    println!("watching for events; interrupt to stop");
    loop {
        let Some(event) = monitor
            .next_event(Duration::from_secs(3600), events)
            .map_err(|error| error.to_string())?
        else {
            continue;
        };
        match event.params.is_empty() {
            true => println!("{}", event.name),
            false => println!("{} {}", event.name, event.params),
        }
    }
}
