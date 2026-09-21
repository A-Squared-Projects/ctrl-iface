//! Choosing how to configure a network for what a BSS advertises.
//!
//! Deliberately not in the library. What to do about an enterprise network,
//! whether to touch WEP at all, and which of two workable settings to prefer
//! are policy, and the library's position is that it does not decide policy -
//! it reports what the AP offers and writes what it is told.

use ctrl_iface::{is_passphrase, is_raw_psk, psk_value, quote, KeyMgmt, Pmf, Security, Ssid};

/// The kind of network to configure, once the flags have been read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    /// No encryption.
    Open,
    /// WPA2 Personal.
    Psk,
    /// WPA2 and WPA3 on one BSS.
    Transition,
    /// WPA3 Personal, and nothing older.
    SaeOnly,
    /// Opportunistic Wireless Encryption: encrypted, but keyless.
    Owe,
}

impl Variant {
    /// How to describe it to a person.
    pub fn label(&self) -> &'static str {
        match self {
            Variant::Open => "open",
            Variant::Psk => "WPA2",
            Variant::Transition => "WPA2/WPA3",
            Variant::SaeOnly => "WPA3",
            Variant::Owe => "OWE",
        }
    }

    /// Whether joining needs a secret from the caller.
    pub fn needs_secret(&self) -> bool {
        matches!(self, Variant::Psk | Variant::Transition | Variant::SaeOnly)
    }
}

/// A BSS this client will not try to join.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsupported {
    /// WEP, which is not worth carrying code for.
    Wep,
    /// 802.1X, which needs credentials a passphrase cannot express.
    Enterprise,
    /// A protocol is advertised but its suites are ones this build cannot
    /// name. Not open - just not something to guess at.
    Unrecognised,
}

impl Unsupported {
    /// Why, for a person.
    pub fn reason(&self) -> &'static str {
        match self {
            Unsupported::Wep => "WEP",
            Unsupported::Enterprise => "802.1X, which needs more than a passphrase",
            Unsupported::Unrecognised => "key management this build does not recognise",
        }
    }
}

/// Read what the AP offers and decide what to configure.
///
/// Order matters. WEP is checked before anything else because a WEP-only BSS
/// advertises no key management at all, and enterprise last among the secured
/// ones because a BSS offering both EAP and PSK can be joined with the
/// passphrase.
pub fn classify(security: &Security<'_>) -> Result<Variant, Unsupported> {
    if security.wep() {
        return Err(Unsupported::Wep);
    }
    if security.is_open() {
        return Ok(Variant::Open);
    }
    if security.owe() {
        return Ok(Variant::Owe);
    }
    if security.transition_mode() {
        return Ok(Variant::Transition);
    }
    if security.sae_only() {
        return Ok(Variant::SaeOnly);
    }
    if security.psk() {
        return Ok(Variant::Psk);
    }
    if security.enterprise() {
        return Err(Unsupported::Enterprise);
    }
    // A protocol with no suite this build can name. Emphatically not open
    Err(Unsupported::Unrecognised)
}

/// Why a secret will not do for the network it was offered for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// This variant needs a secret and none was given.
    SecretRequired,
    /// This variant takes no secret.
    SecretNotWanted,
    /// WPA2 accepts 8 to 63 characters, and this is outside that.
    NotAPassphrase,
    /// A derived key cannot serve SAE, which derives its own from the
    /// password. Offering one advertises something the station cannot do.
    RawKeyCannotServeSae,
}

/// The network variables to write, in the order to write them.
///
/// The SSID goes first because it is what the daemon matches on, and a
/// network with a key but no name is a network that will never be selected.
pub fn settings(
    variant: Variant,
    ssid: &Ssid,
    secret: Option<&str>,
    hidden: bool,
) -> Result<Vec<(&'static str, String)>, Refused> {
    if variant.needs_secret() && secret.is_none() {
        return Err(Refused::SecretRequired);
    }
    if !variant.needs_secret() && secret.is_some() {
        return Err(Refused::SecretNotWanted);
    }

    // The daemon's own rule: quoted where every octet is printable ASCII,
    // hex for anything else - so an SSID that is not text still configures
    let mut settings = vec![("ssid", ssid.config_value())];

    match variant {
        Variant::Open => settings.push(("key_mgmt", KeyMgmt::None.to_string())),

        Variant::Owe => {
            settings.push(("key_mgmt", KeyMgmt::Owe.to_string()));
            // OWE is an RSN AKM and requires management frame protection
            settings.push(("ieee80211w", Pmf::Required.to_string()));
        }

        Variant::Psk => {
            let secret = secret.expect("checked above");
            if !is_passphrase(secret) && !is_raw_psk(secret) {
                return Err(Refused::NotAPassphrase);
            }
            settings.push(("key_mgmt", KeyMgmt::WpaPsk.to_string()));
            settings.push(("psk", psk_value(secret)));
        }

        Variant::Transition => {
            let secret = secret.expect("checked above");
            if is_raw_psk(secret) {
                // A derived key can only ever serve WPA2, so offer WPA2 only
                // rather than advertising an SAE this station cannot perform
                settings.push(("key_mgmt", KeyMgmt::WpaPsk.to_string()));
                settings.push(("psk", secret.to_owned()));
            } else {
                if !is_passphrase(secret) {
                    return Err(Refused::NotAPassphrase);
                }
                settings.push(("key_mgmt", format!("{} {}", KeyMgmt::WpaPsk, KeyMgmt::Sae)));
                settings.push(("psk", quote(secret)));
                // Optional, not required: SAE insists on protection and WPA2
                // predates it, so a network serving both wants the middle
                settings.push(("ieee80211w", Pmf::Optional.to_string()));
            }
        }

        Variant::SaeOnly => {
            let secret = secret.expect("checked above");
            if is_raw_psk(secret) {
                return Err(Refused::RawKeyCannotServeSae);
            }
            settings.push(("key_mgmt", KeyMgmt::Sae.to_string()));
            // sae_password rather than psk: SAE derives its key from the
            // password itself, so the 8-63 limit does not apply and a longer
            // or non-ASCII one is perfectly good
            settings.push(("sae_password", quote(secret)));
            settings.push(("ieee80211w", Pmf::Required.to_string()));
        }
    }

    if hidden {
        // Without this the daemon only ever passively scans for the name, and
        // a hidden AP never answers a broadcast probe
        settings.push(("scan_ssid", String::from("1")));
    }
    Ok(settings)
}

/// What to undo after a join that did not associate.
///
/// Selecting a network disables every other one, so a failed join leaves the
/// daemon with nothing it is allowed to associate to. On a device reached
/// over the air that is the difference between a failed command and a lost
/// machine, which is why this is worked out rather than improvised.
#[derive(Debug, PartialEq, Eq)]
pub struct Recovery {
    /// The network to remove, where this attempt is what created it.
    pub remove: Option<ctrl_iface::NetworkId>,
    /// The networks to enable again.
    pub enable: Vec<ctrl_iface::NetworkId>,
}

/// Decide what to put back.
///
/// A network that was already disabled stays disabled: it was not this
/// attempt that disabled it, and enabling it would be a change nobody asked
/// for. A network configured before this attempt stays configured, because
/// removing it would discard a credential that was there first.
pub fn recovery(
    id: ctrl_iface::NetworkId,
    added: bool,
    was_enabled: &[ctrl_iface::NetworkId],
) -> Recovery {
    Recovery {
        remove: added.then_some(id),
        enable: was_enabled
            .iter()
            .copied()
            .filter(|other| *other != id)
            .collect(),
    }
}
