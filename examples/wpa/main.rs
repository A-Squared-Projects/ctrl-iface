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

use clap::{Args, Parser, Subcommand};
use ctrl_iface::event::View;
use ctrl_iface::{
    Attached, Buf, Client, Error, EventKind, NetworkId, Security, Ssid, SsidTempDisabled,
};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// How long to wait for the daemon to say a scan finished.
///
/// Not a flag: a scan takes as long as the radio takes, and a caller wanting
/// to tune this wants `--timeout` on the commands instead.
const SCAN_WAIT: Duration = Duration::from_secs(20);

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
    },
}

/// An SSID for a person.
///
/// Its text where the octets are UTF-8, and the daemon's own escaping where
/// they are not - never a lossy rendering, under which two different networks
/// could look identical.
fn show(ssid: &Ssid) -> String {
    if ssid.is_empty() {
        return String::from("<hidden>");
    }
    match ssid.to_str() {
        Some(text) => text.to_owned(),
        None => format!("<{}>", ssid.escaped()),
    }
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
}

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

fn run(cli: Cli) -> Result<(), String> {
    let (mut wpa, mut monitor, mut buf, mut events) =
        open(&cli).map_err(|error| error.to_string())?;

    match &cli.command {
        Command::Scan => scan(&mut wpa, &mut monitor, &mut buf, &mut events),
        Command::Status => status(&mut wpa, &mut buf),
        Command::Monitor => watch(&mut monitor, &mut events),
        Command::Forget { target } => forget(&mut wpa, &mut buf, target.ssid()),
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
            )
        }
    }
}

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
    match wpa.scan(buf) {
        Ok(()) => {}
        // FAIL-BUSY: a scan is already running, which is what we wanted
        Err(Error::Refused { reply, .. }) if reply.starts_with("FAIL-BUSY") => {
            eprintln!("a scan is already running; waiting for it");
        }
        Err(error) => return Err(error.to_string()),
    }

    let deadline = Instant::now() + SCAN_WAIT;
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
    eprintln!("warning: no scan-results event; reporting what is cached");
    Ok(())
}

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
    rows.sort_by(|a, b| b.0.cmp(&a.0));

    println!(
        "{:<32} {:>5} {:>7}  {:<18} security",
        "SSID", "dBm", "MHz", "BSSID"
    );
    for (level, name, bssid, what, frequency) in rows {
        println!("{name:<32} {level:>5} {frequency:>7}  {bssid:<18} {what}");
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

    // Reuse a network already configured for this name rather than adding a
    // second one the daemon would have to choose between
    let id = match existing(wpa, buf, &ssid)? {
        Some(id) => {
            println!("reconfiguring network {id}");
            id
        }
        None => wpa.add_network(buf).map_err(|error| error.to_string())?,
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
    watch_join(monitor, events, id, wait)
}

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
fn watch_join(
    monitor: &mut Attached,
    events: &mut Buf,
    id: NetworkId,
    wait: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let Some(event) = monitor
            .next_event(remaining, events)
            .map_err(|error| error.to_string())?
        else {
            continue;
        };

        match event.kind() {
            EventKind::CtrlEventConnected => {
                println!("connected: {}", event.params);
                return Ok(());
            }
            // The event that says why joining failed. The daemon emits it
            // when it gives up rather than once per attempt, and reason
            // carries the answer a person needs
            EventKind::CtrlEventSsidTempDisabled => {
                let failure =
                    SsidTempDisabled::from_event(&event).map_err(|error| error.to_string())?;
                if failure.id() != Some(id.0) {
                    continue;
                }
                let attempts = failure.auth_failures().unwrap_or(0);
                return Err(match failure.reason() {
                    Some("WRONG_KEY") => {
                        format!("wrong passphrase (after {attempts} attempts)")
                    }
                    Some("NO_PSK_AVAILABLE") => String::from("no passphrase configured"),
                    Some(other) => format!("{other} (after {attempts} attempts)"),
                    None => format!("refused: {}", event.params),
                });
            }
            EventKind::CtrlEventNetworkNotFound => {
                eprintln!("not found yet; the daemon is still looking");
            }
            EventKind::CtrlEventAssocReject | EventKind::CtrlEventAuthReject => {
                eprintln!("rejected: {}", event.params);
            }
            _ => continue,
        }
    }
    Err(String::from("timed out waiting to associate"))
}

fn forget(wpa: &mut Client, buf: &mut Buf, ssid: Ssid) -> Result<(), String> {
    let Some(id) = existing(wpa, buf, &ssid)? else {
        return Err(format!("no network configured for {}", show(&ssid)));
    };
    wpa.remove_network(id, buf)
        .map_err(|error| error.to_string())?;
    wpa.save_config(buf).map_err(|error| error.to_string())?;
    println!("removed network {id}");
    Ok(())
}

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
        println!("  signal    {rssi} dBm");
    }
    if let Ok(Some(noise)) = signal.noise() {
        println!("  noise     {noise} dBm");
    }
    if let Ok(Some(speed)) = signal.linkspeed() {
        println!("  linkspeed {speed} Mbps");
    }
    if let Some(width) = signal.width() {
        println!("  width     {width}");
    }
    Ok(())
}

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
