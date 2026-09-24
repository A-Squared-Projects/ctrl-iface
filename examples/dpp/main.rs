//! DPP (Wi-Fi Easy Connect) onboarding, both ends of it.
//!
//! ```text
//! # the device being added, showing a QR code for a phone to scan
//! dpp --iface wlan0 enrollee qr --freq 2412
//!
//! # the device being added, showing a code for somebody to type elsewhere
//! dpp --iface wlan0 enrollee pkex
//!
//! # the device handing its network over, given that code
//! dpp --iface wlan0 configurator --code 123456 --ssid "Café" \
//!     --passphrase hunter2hunter2
//! ```
//!
//! The Enrollee is the device joining and the Configurator is the device
//! that already has a network and hands it over. Which one shows a QR code
//! and which one scans it is a separate question: here the Enrollee shows
//! one, because a device with a screen and no keyboard is the case DPP is
//! worth the trouble for.
//!
//! What the control interface reports about DPP is thin, and most of what
//! goes wrong is a timing problem rather than a refused command. The
//! comments say which parts are load-bearing; they come from a deployment,
//! not from reading the specification.

mod session;

use clap::{Parser, Subcommand};
use ctrl_iface::dpp::{self, Params};
use ctrl_iface::{Credential, DppConf, Error, OperatingChannel, Psk, Ssid};
use session::{Outcome, Session};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

/// Where to listen when the device is not associated to anything, which is
/// what onboarding usually means. One frequency, not a list: `DPP_LISTEN`
/// parks the radio on a single channel.
const DEFAULT_FREQUENCY: u32 = 2412;

/// Where a PKEX responder has to sit to be heard at all.
///
/// The initiator's frequency is hardcoded upstream — `dpp_supplicant.c`
/// sets `pkex->freq = 2437` and retries by cycling 2437, 5745, 5220 — and
/// `DPP_PKEX_ADD` has no frequency option. This is not a preference.
const PKEX_FREQUENCY: u32 = 2437;

#[derive(Parser)]
#[command(name = "dpp", about = "Onboard a device with Wi-Fi Easy Connect")]
struct Cli {
    /// The interface to work on.
    #[arg(long, default_value = "wlan0")]
    iface: String,

    /// Seconds to wait for each reply.
    #[arg(long, default_value_t = 5)]
    timeout: u64,

    /// Seconds to wait for the exchange to finish once it has started.
    #[arg(long, default_value_t = 120)]
    patience: u64,

    /// The daemon's control directory, where it is not the default.
    #[arg(long)]
    ctrl_dir: Option<PathBuf>,

    #[command(subcommand)]
    role: Role,
}

#[derive(Subcommand)]
enum Role {
    /// Be the device joining: publish a bootstrap, listen, take what comes.
    Enrollee {
        #[command(subcommand)]
        how: Bootstrap,
    },
    /// Be the device handing its network over, by a code read off the other
    /// device's screen.
    Configurator(Configure),
}

#[derive(Subcommand)]
enum Bootstrap {
    /// Show a URI for a phone to scan.
    Qr {
        /// The frequency to listen on, in MHz.
        #[arg(long, default_value_t = DEFAULT_FREQUENCY)]
        freq: u32,
    },
    /// Show a code for somebody to type on the other device.
    Pkex {
        /// The code, if it should be a particular one.
        #[arg(long)]
        code: Option<String>,
    },
}

#[derive(clap::Args)]
struct Configure {
    /// The code shown on the device being added.
    #[arg(long)]
    code: String,

    /// The network to hand over.
    #[arg(long)]
    ssid: String,

    /// Read the SSID as hex rather than as text, for a name that is not
    /// valid UTF-8.
    #[arg(long)]
    hex: bool,

    /// The passphrase. Serves WPA2 and WPA3, because SAE derives its key
    /// from the passphrase itself.
    #[arg(long, conflicts_with = "psk")]
    passphrase: Option<String>,

    /// A derived 64-hex-character key instead. Serves WPA2 only: there is
    /// nothing for SAE to derive from, so offering SAE with one would
    /// advertise something the device cannot do.
    #[arg(long)]
    psk: Option<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(Outcome::Configured) => ExitCode::SUCCESS,
        Ok(Outcome::HandedOver) => ExitCode::SUCCESS,
        Ok(other) => {
            eprintln!("dpp: {other}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("dpp: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<Outcome, String> {
    let patience = Duration::from_secs(cli.patience);
    let mut session = Session::open(
        &cli.iface,
        Duration::from_secs(cli.timeout),
        cli.ctrl_dir.as_deref(),
    )
    .map_err(|error| error.to_string())?;

    match &cli.role {
        Role::Enrollee {
            how: Bootstrap::Qr { freq },
        } => {
            let uri = start_qr(&mut session, *freq).map_err(|e| e.to_string())?;
            println!("{uri}");
            eprintln!("Scan that, or render it as a QR code. Listening on {freq} MHz.");
            session.run(patience).map_err(|e| e.to_string())
        }
        Role::Enrollee {
            how: Bootstrap::Pkex { code },
        } => {
            let code = code.clone().unwrap_or_else(session::generate_code);
            start_pkex_enrollee(&mut session, &code).map_err(|e| e.to_string())?;
            println!("{code}");
            eprintln!("Type that on the device handing the network over.");
            session.run(patience).map_err(|e| e.to_string())
        }
        Role::Configurator(configure) => {
            start_configurator(&mut session, configure)?;
            eprintln!("Offering the network to whichever device is showing that code.");
            session.run(patience).map_err(|e| e.to_string())
        }
    }
}

/// Publish a bootstrapping key and listen: the QR half of the Enrollee.
fn start_qr(session: &mut Session, frequency: u32) -> Result<String, Error> {
    session.prepare_enrollee()?;

    // A frequency with no operating class cannot be named in the URI, and a
    // peer comes to the channel the URI names — so this is refused here
    // rather than rounded to a neighbour the peer will never visit
    let channel = OperatingChannel::try_from(frequency).map_err(|_| Error::Refused {
        command: format!("chan for {frequency} MHz"),
        reply: "no global operating class".to_owned(),
    })?;

    let bootstrap = Params::new()
        .set("type", "qrcode")
        .set("mac", session.mac()?)
        .set("chan", channel);
    let id = session.send(dpp::bootstrap_gen(&bootstrap))?;
    let uri = session.text(dpp::bootstrap_get_uri(id))?;

    session.listen(frequency)?;
    Ok(uri)
}

/// Accept a code and listen: the PKEX half of the Enrollee.
fn start_pkex_enrollee(session: &mut Session, code: &str) -> Result<(), Error> {
    session.prepare_enrollee()?;

    // A responder still holding `dpp_configurator_params` takes the
    // Configurator role in the exchange, and then tries to configure the
    // device that is configuring it
    session.tidy(dpp::pkex_remove(dpp::Only::All));
    session.clear_configurator_params();

    let own = session.send(dpp::bootstrap_gen(&Params::new().set("type", "pkex")))?;
    session.send(dpp::pkex_add(&Params::new().set("own", own), code))?;
    session.listen(PKEX_FREQUENCY)
}

/// Offer a network to whichever device is showing the code.
fn start_configurator(session: &mut Session, configure: &Configure) -> Result<(), String> {
    let ssid = match configure.hex {
        true => {
            let bytes = hex_bytes(&configure.ssid)?;
            Ssid::try_from(bytes.as_slice()).map_err(|_| "the SSID is too long".to_owned())?
        }
        false => Ssid::try_from(configure.ssid.as_bytes())
            .map_err(|_| "the SSID is too long".to_owned())?,
    };

    // SAE derives its key from the passphrase, so a passphrase serves both
    // WPA2 and WPA3 and a device given one uses whichever the access point
    // offers. A derived key can only ever serve WPA2
    let (conf, credential) = match (&configure.passphrase, &configure.psk) {
        (Some(pass), None) => (DppConf::StaPskSae, Credential::Passphrase(pass)),
        (None, Some(psk)) => (
            DppConf::StaPsk,
            Credential::Psk(Psk::try_from(psk.as_str()).map_err(|e| e.to_string())?),
        ),
        _ => return Err("give exactly one of --passphrase and --psk".to_owned()),
    };

    session.prepare_configurator().map_err(|e| e.to_string())?;

    let configurator = session
        .send(dpp::configurator_add(&Params::new()))
        .map_err(|e| e.to_string())?;
    let own = session
        .send(dpp::bootstrap_gen(&Params::new().set("type", "pkex")))
        .map_err(|e| e.to_string())?;

    // The configuration travels in this command and not in
    // `dpp_configurator_params`: the authentication after PKEX is built from
    // what was passed here, and a Configurator without it answers "No
    // configuration available for Enrollee(sta)"
    let params = Params::new()
        .set("own", own)
        .set("init", 1)
        .network(conf, &ssid, credential)
        .map_err(|_| "the SSID and the secret must both be non-empty".to_owned())?
        .set("configurator", configurator);

    session
        .send(dpp::pkex_add(&params, &configure.code))
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Read a hex SSID from the command line.
fn hex_bytes(text: &str) -> Result<Vec<u8>, String> {
    (text.len() % 2 == 0)
        .then(|| {
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
                .collect::<Option<Vec<u8>>>()
        })
        .flatten()
        .ok_or_else(|| "--hex wants an even number of hex digits".to_owned())
}
