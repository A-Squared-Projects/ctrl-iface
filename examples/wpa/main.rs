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

use ctrl_iface::event::View;
use ctrl_iface::{
    Attached, Buf, Client, Error, EventKind, NetworkId, Security, Ssid, SsidTempDisabled,
};
use std::process::ExitCode;
use std::time::{Duration, Instant};

const JOIN_TIMEOUT: Duration = Duration::from_secs(30);
const SCAN_TIMEOUT: Duration = Duration::from_secs(20);

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

struct Args {
    iface: String,
    path: Option<String>,
    ctrl_dir: Option<String>,
    command: String,
    target: Option<String>,
    secret: Option<String>,
    hex: bool,
    hidden: bool,
}

fn usage() -> String {
    String::from(
        "usage: wpa [--iface NAME] [--ctrl-dir DIR] [--path SOCKET] <command>\n\
         \n\
         commands:\n  \
           scan                       trigger a scan and list what is on air\n  \
           join TARGET [options]      configure and select a network\n  \
           status                     the current association\n  \
           monitor                    print events until interrupted\n  \
           forget TARGET              remove a configured network\n\
         \n\
         join options:\n  \
           --passphrase SECRET        a passphrase, or 64 hex for a derived key\n  \
           --hex                      TARGET is a hex SSID rather than text\n  \
           --hidden                   the AP does not broadcast its name",
    )
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        iface: String::from("wlan0"),
        path: None,
        ctrl_dir: None,
        command: String::new(),
        target: None,
        secret: None,
        hex: false,
        hidden: false,
    };
    let mut positional = Vec::new();
    let mut argv = std::env::args().skip(1);

    while let Some(arg) = argv.next() {
        let mut value = |name: &str| argv.next().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "--iface" | "-i" => args.iface = value("--iface")?,
            "--ctrl-dir" => args.ctrl_dir = Some(value("--ctrl-dir")?),
            "--path" => args.path = Some(value("--path")?),
            "--passphrase" | "-p" => args.secret = Some(value("--passphrase")?),
            "--hex" => args.hex = true,
            "--hidden" => args.hidden = true,
            "--help" | "-h" => return Err(usage()),
            other if other.starts_with('-') => return Err(format!("unknown option {other}")),
            other => positional.push(other.to_owned()),
        }
    }

    let mut positional = positional.into_iter();
    args.command = positional.next().ok_or_else(usage)?;
    args.target = positional.next();
    Ok(args)
}

/// Open the command connection and a second, attached, for events.
///
/// Two connections is what the protocol documentation recommends: a
/// command's reply is then never interleaved with an event.
fn open(args: &Args) -> Result<(Client, Attached, Buf, Buf), Error> {
    let builder = || {
        let mut builder = Client::builder();
        if let Some(dir) = &args.ctrl_dir {
            builder = builder.ctrl_dir(dir);
        }
        if let Some(path) = &args.path {
            builder = builder.path(path);
        }
        builder
    };

    let mut buf = Buf::new();
    let mut events = Buf::new();

    let mut commands = builder().open(&args.iface)?;
    if !commands.ping(&mut buf)? {
        eprintln!("warning: the daemon answered PING with something else");
    }

    let monitor = builder()
        .open(&args.iface)?
        .attach(&mut events)
        .map_err(|failed| failed.source)?;

    Ok((commands, monitor, buf, events))
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let (mut wpa, mut monitor, mut buf, mut events) =
        open(&args).map_err(|error| error.to_string())?;

    match args.command.as_str() {
        "scan" => scan(&mut wpa, &mut monitor, &mut buf, &mut events),
        "status" => status(&mut wpa, &mut buf),
        "monitor" => watch(&mut monitor, &mut events),
        "join" => {
            let target = args.target.as_deref().ok_or("join needs a target SSID")?;
            let ssid = read_ssid(target, args.hex)?;
            join(
                &mut wpa,
                &mut monitor,
                &mut buf,
                &mut events,
                ssid,
                args.secret.as_deref(),
                args.hidden,
            )
        }
        "forget" => {
            let target = args.target.as_deref().ok_or("forget needs a target SSID")?;
            forget(&mut wpa, &mut buf, read_ssid(target, args.hex)?)
        }
        other => Err(format!("unknown command {other:?}\n\n{}", usage())),
    }
}

/// An SSID from the command line: text, or hex where the name is not text.
fn read_ssid(target: &str, hex: bool) -> Result<Ssid, String> {
    match hex {
        // from_config reads the configuration spelling, of which bare hex is
        // one - the same parser the daemon uses
        true => Ssid::from_config(target).map_err(|error| format!("{target:?}: {error}")),
        false => Ssid::try_from(target.as_bytes()).map_err(|error| error.to_string()),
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

    let deadline = Instant::now() + SCAN_TIMEOUT;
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
                // Show the daemon's own escaping for a name that is not text,
                // rather than a lossy rendering two networks could share
                Ok(ssid) => match ssid.is_empty() {
                    true => String::from("<hidden>"),
                    false => ssid
                        .to_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("<{}>", ssid.escaped())),
                },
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
fn join(
    wpa: &mut Client,
    monitor: &mut Attached,
    buf: &mut Buf,
    events: &mut Buf,
    ssid: Ssid,
    secret: Option<&str>,
    hidden: bool,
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

    println!("{} is {}", ssid.escaped(), variant.label());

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
    watch_join(monitor, events, id)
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
fn watch_join(monitor: &mut Attached, events: &mut Buf, id: NetworkId) -> Result<(), String> {
    let deadline = Instant::now() + JOIN_TIMEOUT;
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
        return Err(format!("no network configured for {}", ssid.escaped()));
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
            Some(ssid) => println!("{state} on {}", ssid.escaped()),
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
