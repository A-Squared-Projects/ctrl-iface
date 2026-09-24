//! DPP (Wi-Fi Easy Connect) onboarding, both ends of it.
//!
//! ```text
//! # the device being added, showing a QR code for a phone to scan
//! dpp --iface wlan0 --qr enrollee qr --freq 2412
//!
//! # the device being added, showing a code for somebody to type elsewhere
//! dpp --iface wlan0 enrollee pkex
//!
//! # the device handing its network over, given that code
//! dpp --iface wlan0 configurator --code 123456 --ssid "Café" \
//!     --passphrase hunter2hunter2
//!
//! # a device whose network changed under it, announcing itself
//! dpp --iface wlan0 announce --key 30770201...
//!
//! # a device that stored that announcement's URI, answering it
//! dpp --iface wlan0 rescue --peer-uri "DPP:C:81/6;M:...;K:...;;" \
//!     --ssid "Café" --passphrase hunter2hunter2
//! ```
//!
//! The last pair is for a device nobody is standing in front of. It cannot
//! be shown a code, so instead it announces an identity it published while
//! it was still reachable, and a device that stored that identity answers
//! with whatever network it is on now.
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
use qrcode::{render::unicode, QrCode};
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

    /// Draw the URI as a QR code on stderr as well as printing it.
    ///
    /// For the roles that publish one. The URI still goes to stdout by
    /// itself, so a script can read it while a person reads the code.
    #[arg(long)]
    qr: bool,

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
    /// Be a device that has lost its network: publish a lasting identity
    /// and announce it, for a peer that already holds that identity to
    /// answer.
    Announce {
        /// The private key to build the identity from, as a hex DER
        /// ECPrivateKey. Without one the identity is new each time, and a
        /// peer that stored the old URI will not recognise this device.
        #[arg(long)]
        key: Option<String>,

        /// The channel to announce on, in MHz. The peer has to be
        /// listening on the same one, and the URI says which it is.
        #[arg(long, default_value_t = PKEX_FREQUENCY)]
        freq: u32,

        /// How many times to cycle the announcement.
        #[arg(long, default_value_t = 10)]
        iterations: u32,
    },
    /// Answer a device that has lost its network, whose identity this one
    /// already holds.
    Rescue(Rescue),
}

#[derive(clap::Args)]
struct Rescue {
    /// The lost device's DPP URI, as it published while it was still
    /// reachable.
    #[arg(long)]
    peer_uri: String,

    /// The channel to listen on, in MHz. It has to be the one the peer's
    /// own URI names, or the announcement is never heard - which looks
    /// exactly like a device that never announced.
    #[arg(long, default_value_t = PKEX_FREQUENCY)]
    freq: u32,

    #[command(flatten)]
    network: Network,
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

    #[command(flatten)]
    network: Network,
}

/// The network a Configurator hands over, however it was asked to.
#[derive(clap::Args)]
struct Network {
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

/// Both success outcomes exit 0: a device that handed its network over
/// did its job whether or not the other side acknowledged, and calling
/// that a failure is what makes a working onboarding look broken.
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

/// Start the role, then watch until the exchange settles.
///
/// Every role is the same two steps, because a DPP session is a setup
/// followed by a sequence of events - the commands are the small part.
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
            publish(&uri, cli.qr);
            eprintln!("Listening on {freq} MHz for a Configurator to answer.");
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
        Role::Announce {
            key,
            freq,
            iterations,
        } => {
            let uri = start_announce(&mut session, key.as_deref(), *freq, *iterations)
                .map_err(|e| e.to_string())?;
            publish(&uri, cli.qr);
            eprintln!("Announcing on {freq} MHz. A peer holding that URI can answer.");
            session.run(patience).map_err(|e| e.to_string())
        }
        Role::Rescue(rescue) => {
            start_rescue(&mut session, rescue)?;
            eprintln!(
                "Listening on {} MHz for that device to announce itself.",
                rescue.freq
            );
            let outcome = session.run(patience);
            // The configuration holds this network's passphrase, and
            // leaving it set would have the daemon hand it to the next
            // device that announces a matching identity, at a moment
            // nobody chose
            session.clear_configurator_params();
            outcome.map_err(|e| e.to_string())
        }
    }
}

/// Put the URI where both a script and a person can get at it.
///
/// The URI alone on stdout, so `dpp enrollee qr > uri` still does what it
/// looks like, and the code on stderr beside the rest of the progress.
fn publish(uri: &str, qr: bool) {
    println!("{uri}");
    if qr {
        match render_qr(uri) {
            Ok(code) => eprint!("{code}"),
            // Not expected: a DPP URI is about a hundred characters and
            // the limit is in the thousands, varying with the content's
            // encoding mode. Reported rather than swallowed, because a
            // silent absence would read as the flag not working
            Err(error) => eprintln!("(no QR code: {error})"),
        }
    }
}

/// A QR code for a terminal, two module rows to a line of half blocks.
///
/// The colours are forced rather than left to the terminal. `Dense1x2`
/// draws a dark module as a block glyph, which takes the terminal's
/// foreground colour - so on a dark theme the dark modules come out light
/// and the code is inverted. Some scanners cope and some do not, and the
/// one thing this has to do is scan. Black on white, set explicitly, is
/// right on any theme.
///
/// Only where stderr is a terminal: piped, the escapes would be noise in
/// whatever is reading it.
fn render_qr(uri: &str) -> Result<String, qrcode::types::QrError> {
    use std::io::IsTerminal;

    let code = QrCode::new(uri.as_bytes())?;
    let image = code.render::<unicode::Dense1x2>().quiet_zone(true).build();

    if !std::io::stderr().is_terminal() {
        return Ok(format!("{image}\n"));
    }
    // Black on white, one line at a time, so the background covers the
    // whole code and not just the glyphs
    let mut out = String::with_capacity(image.len() * 2);
    for line in image.lines() {
        out.push_str("\u{1b}[30;107m");
        out.push_str(line);
        out.push_str("\u{1b}[0m\n");
    }
    Ok(out)
}

/// Publish a lasting identity and announce it: the lost device's half.
///
/// The key is what makes the identity lasting. Generated afresh each time,
/// the URI changes at every boot and a peer that stored the old one no
/// longer recognises the announcement - which is the whole mechanism.
fn start_announce(
    session: &mut Session,
    key: Option<&str>,
    frequency: u32,
    iterations: u32,
) -> Result<String, Error> {
    session.prepare_enrollee()?;

    let channel = operating_channel(frequency)?;
    let mut bootstrap = Params::new()
        .set("type", "qrcode")
        .set("mac", session.mac()?)
        .set("chan", channel);
    if let Some(key) = key {
        bootstrap = bootstrap.set("key", key);
    }

    let own = session.send(dpp::bootstrap_gen(&bootstrap))?;
    let uri = session.text(dpp::bootstrap_get_uri(own))?;

    // The announcement carries a hash of this key, and a peer answers only
    // where it holds the bootstrap that hash belongs to. Everyone else
    // hears it, raises DPP-CHIRP-RX with id=-1, and does nothing
    let chirp = Params::new().set("own", own).set("iter", iterations);
    session.send(dpp::chirp(&chirp))?;
    Ok(uri)
}

/// Listen for one device's announcement and configure it.
fn start_rescue(session: &mut Session, rescue: &Rescue) -> Result<(), String> {
    let (conf, credential, ssid) = network(&rescue.network)?;

    session.prepare_configurator().map_err(|e| e.to_string())?;

    // The peer's identity first: the daemon matches an announcement's hash
    // against the bootstraps it holds, and without this one there is
    // nothing to match. It still raises DPP-CHIRP-RX for the announcement
    // it then ignores, which is the only sign it was heard at all
    session
        .send(dpp::qr_code(&rescue.peer_uri))
        .map_err(|_| "that does not look like a DPP URI".to_owned())?;

    let configurator = session
        .send(dpp::configurator_add(&Params::new()))
        .map_err(|e| e.to_string())?;

    // Then the configuration, and only then the listen.
    //
    // `wpas_dpp_rx_presence_announcement` takes the Configurator role by
    // itself and calls `dpp_set_configurator` with whatever this variable
    // holds. A *malformed* value fails there and the exchange is torn down
    // with `dpp_auth_deinit` and no event at all. An *unset* one passes
    // that check and fails later instead, when the peer asks: "No
    // configuration available for Enrollee(sta) - reject configuration
    // request". Neither is reported as a refused command, which is why the
    // order here is worth stating
    let params = Params::new()
        .network(conf, &ssid, credential)
        .map_err(|_| "the SSID and the secret must both be non-empty".to_owned())?
        .set("configurator", configurator);
    session
        .set_configurator_params(dpp::configurator_params_variable(&params))
        .map_err(|e| e.to_string())?;

    session.listen(rescue.freq).map_err(|e| e.to_string())
}

/// The frequency as an operating class the URI can name.
fn operating_channel(frequency: u32) -> Result<OperatingChannel, Error> {
    OperatingChannel::try_from(frequency).map_err(|_| Error::Refused {
        command: format!("chan for {frequency} MHz"),
        reply: "no global operating class".to_owned(),
    })
}

/// Publish a bootstrapping key and listen: the QR half of the Enrollee.
fn start_qr(session: &mut Session, frequency: u32) -> Result<String, Error> {
    session.prepare_enrollee()?;

    // A frequency with no operating class cannot be named in the URI, and a
    // peer comes to the channel the URI names — so this is refused here
    // rather than rounded to a neighbour the peer will never visit
    let channel = operating_channel(frequency)?;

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

/// The network to hand over, as the three values a Configurator states.
///
/// SAE derives its key from the passphrase, so a passphrase serves both
/// WPA2 and WPA3 and a device given one uses whichever the access point
/// offers. A derived key can only ever serve WPA2 - there is nothing for
/// SAE to derive from - so offering SAE with one would advertise something
/// the device cannot do.
fn network(network: &Network) -> Result<(DppConf, Credential<'_>, Ssid), String> {
    let ssid = match network.hex {
        true => {
            let bytes = hex_bytes(&network.ssid)?;
            Ssid::try_from(bytes.as_slice()).map_err(|_| "the SSID is too long".to_owned())?
        }
        false => Ssid::try_from(network.ssid.as_bytes())
            .map_err(|_| "the SSID is too long".to_owned())?,
    };

    let (conf, credential) = match (&network.passphrase, &network.psk) {
        (Some(pass), None) => (DppConf::StaPskSae, Credential::Passphrase(pass)),
        (None, Some(psk)) => (
            DppConf::StaPsk,
            Credential::Psk(Psk::try_from(psk.as_str()).map_err(|e| e.to_string())?),
        ),
        _ => return Err("give exactly one of --passphrase and --psk".to_owned()),
    };
    Ok((conf, credential, ssid))
}

/// Offer a network to whichever device is showing the code.
fn start_configurator(session: &mut Session, configure: &Configure) -> Result<(), String> {
    let (conf, credential, ssid) = network(&configure.network)?;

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
