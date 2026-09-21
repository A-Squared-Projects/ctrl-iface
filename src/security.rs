//! What an AP advertises, read from the flags a scan result or a BSS carries,
//! and the other vocabulary: the one used when configuring the answer, which
//! spells the same ideas differently.
//!
//! Two vocabularies are in play and they are not the same. A scan result
//! spells WPA2 Personal `PSK`, while the `key_mgmt` network variable and
//! `GET_CAPABILITY key_mgmt` spell it `WPA-PSK`. [`Security`] reports the
//! first; [`KeyMgmt`] holds the second, for configuring a network.

use core::fmt;

/// Key management suites, spelled the way the `key_mgmt` network variable and
/// `GET_CAPABILITY key_mgmt` spell them.
///
/// Scan results use a different, shorter vocabulary for the same things - an
/// AP offering `WPA-PSK` advertises it as `PSK` - so these are not the names
/// [`Security::key_mgmt`] reports. Use these when configuring a network, and
/// the [`Security`] predicates when reading what an AP offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyMgmt {
    /// No key management: an open network.
    None,
    /// WPA/WPA2 Personal.
    WpaPsk,
    /// WPA/WPA2 Enterprise.
    WpaEap,
    /// Plain IEEE 802.1X without WPA.
    Ieee8021x,
    /// WPA3 Personal.
    Sae,
    /// Fast transition, Personal.
    FtPsk,
    /// Fast transition, Enterprise.
    FtEap,
    /// Fast transition, WPA3 Personal.
    FtSae,
    /// Opportunistic Wireless Encryption.
    Owe,
    /// DPP AKM.
    Dpp,
}

impl KeyMgmt {
    /// The value as the daemon spells it.
    pub fn as_str(&self) -> &'static str {
        match self {
            KeyMgmt::None => "NONE",
            KeyMgmt::WpaPsk => "WPA-PSK",
            KeyMgmt::WpaEap => "WPA-EAP",
            KeyMgmt::Ieee8021x => "IEEE8021X",
            KeyMgmt::Sae => "SAE",
            KeyMgmt::FtPsk => "FT-PSK",
            KeyMgmt::FtEap => "FT-EAP",
            KeyMgmt::FtSae => "FT-SAE",
            KeyMgmt::Owe => "OWE",
            KeyMgmt::Dpp => "DPP",
        }
    }
}

impl fmt::Display for KeyMgmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Values for the `ieee80211w` network variable, which selects management
/// frame protection.
///
/// SAE requires it and WPA2 predates it, so a network that has to work with
/// both wants [`Pmf::Optional`] rather than either extreme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pmf {
    /// Off.
    Disabled,
    /// Used where the AP supports it.
    Optional,
    /// Insisted on.
    Required,
}

impl Pmf {
    /// Read the value the daemon reports, as `STATUS` carries it for the
    /// current association.
    pub fn from_value(value: &str) -> Option<Self> {
        match value.trim() {
            "0" => Some(Pmf::Disabled),
            "1" => Some(Pmf::Optional),
            "2" => Some(Pmf::Required),
            _ => None,
        }
    }

    /// The value as the daemon spells it.
    pub fn as_str(&self) -> &'static str {
        match self {
            Pmf::Disabled => "0",
            Pmf::Optional => "1",
            Pmf::Required => "2",
        }
    }
}

impl fmt::Display for Pmf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The protocol names a flag group can start with. WPA2 before WPA, so the
/// longer one wins where both would match.
///
/// wpa_supplicant passes `WPA` for a WPA IE and `WPA2` for an RSNE, except on
/// a mesh where the RSNE is labelled `RSN`. `OSEN` is kept for the Hotspot
/// 2.0 OSU case, which this version does not print here.
const PROTOCOLS: [&str; 4] = ["WPA2", "WPA", "RSN", "OSEN"];

/// Key management names as they appear inside a scan-result flag group, i.e.
/// what `wpa_supplicant_ie_txt()` prints. Longest first, so `PSK-SHA256` is
/// not read as `PSK` followed by a cipher called `SHA256`.
///
/// Every name that function can print, read from it directly at hostap
/// `hostap_2_11-2649-gd05533d5`. Note that the fast-transition FILS suites
/// are hyphenated where the other fast-transition ones take a slash -
/// `FT-FILS-SHA256` beside `FT/PSK` - which is upstream's spelling and not a
/// transcription slip here.
///
/// `?` is real: the function prints `[WPA2-?]` where it recognises none of
/// the suites the BSS advertises.
const SCAN_KEY_MGMT: [&str; 21] = [
    "FT-FILS-SHA256",
    "FT-FILS-SHA384",
    "EAP-SUITE-B-192",
    "FT/SAE-EXT-KEY",
    "FILS-SHA256",
    "FILS-SHA384",
    "EAP-SUITE-B",
    "SAE-EXT-KEY",
    "PSK-SHA256",
    "EAP-SHA256",
    "EAP-SHA384",
    "FT/EAP",
    "FT/PSK",
    "FT/SAE",
    "None",
    "EAP",
    "PSK",
    "SAE",
    "OWE",
    "DPP",
    "?",
];

/// Read the key management names off the front of a group body, i.e. the part
/// after the protocol.
///
/// The names run until the first token that is not one, which is where the
/// cipher list starts - and since a key management name can itself contain a
/// dash (`PSK-SHA256`) and so can a cipher (`CCMP-256`), splitting on
/// punctuation cannot tell the two apart.
fn scan_key_mgmt(body: &str) -> impl Iterator<Item = &str> {
    let mut rest = body;
    let mut done = false;
    core::iter::from_fn(move || {
        if done || rest.is_empty() {
            return None;
        }
        for name in SCAN_KEY_MGMT {
            let Some(tail) = rest.strip_prefix(name) else {
                continue;
            };
            // A name only counts if what follows is a separator: PSK must not
            // match the first three characters of a longer word
            if !tail.is_empty() && !tail.starts_with(['+', '-']) {
                continue;
            }
            match tail.strip_prefix('+') {
                Some(next) => rest = next,
                // A '-' or the end means the ciphers begin here
                None => done = true,
            }
            return Some(name);
        }
        // Not a key management name, so the ciphers begin here
        done = true;
        None
    })
}

/// The `[...]` groups of a flags string.
fn groups(flags: &str) -> impl Iterator<Item = &str> {
    flags
        .split(']')
        .filter_map(|group| group.split_once('[').map(|(_, body)| body))
        .filter(|body| !body.is_empty())
}

/// The protocol a group announces, and the rest of the group after it.
fn split_protocol(body: &str) -> Option<(&str, &str)> {
    PROTOCOLS.iter().find_map(|protocol| {
        body.strip_prefix(protocol)
            .and_then(|tail| tail.strip_prefix('-'))
            .map(|tail| (*protocol, tail))
    })
}

/// What an AP advertises, read from the flags column of a scan result.
///
/// A view over the flags text: nothing is copied, and a group this crate has
/// never heard of is still there in [`Security::other_flags`] rather than
/// dropped. This runs against whatever wpa_supplicant is on the device, and a
/// name added upstream should not turn into silence here.
///
/// Deliberately without a `Default`: a default-constructed value would have
/// no key management and no protocol, which [`Security::is_open`] would read
/// as an open network - the worst wrong answer this type can give.
#[derive(Debug, Clone, Copy)]
pub struct Security<'a>(&'a str);

impl<'a> Security<'a> {
    /// Read a flags string, e.g. `[WPA2-PSK+SAE-CCMP][MFPC][ESS]`.
    pub fn parse(flags: &'a str) -> Self {
        Security(flags)
    }

    /// The flags exactly as they arrived.
    pub fn as_str(&self) -> &'a str {
        self.0
    }

    /// Key management names as the scan result spelled them: `PSK`, `SAE`,
    /// `EAP`, `OWE`, `DPP`, `FT/PSK`, `PSK-SHA256`, ...
    pub fn key_mgmt(&self) -> impl Iterator<Item = &'a str> {
        groups(self.0)
            .filter_map(split_protocol)
            .flat_map(|(_, rest)| scan_key_mgmt(rest))
    }

    /// Protocols offered: `WPA`, `WPA2`, `RSN`, `OSEN`.
    pub fn protocols(&self) -> impl Iterator<Item = &'a str> {
        groups(self.0).filter_map(|body| split_protocol(body).map(|(protocol, _)| protocol))
    }

    /// Every other group, unparsed: `ESS`, `MFPR`, `MFPC`, `WPS`, `WEP`,
    /// `HS20`, and anything upstream adds.
    pub fn other_flags(&self) -> impl Iterator<Item = &'a str> {
        groups(self.0).filter(|body| split_protocol(body).is_none())
    }

    fn has_flag(&self, flag: &str) -> bool {
        self.other_flags().any(|other| other == flag)
    }

    /// No encryption at all.
    ///
    /// DO NOT SIMPLIFY THE PROTOCOL CLAUSE AWAY. It looks redundant next to
    /// the key management one and is not: a BSS advertising a WPA/RSN
    /// protocol whose only suite is one this code cannot name has no key
    /// management names at all, and without the protocol check it would
    /// report as open. "No key needed" is the single worst wrong answer this
    /// type can give - a caller acting on it would configure
    /// [`KeyMgmt::None`] against a secured network - and a suite added
    /// upstream is exactly how that arises. There is a test for it.
    ///
    /// WEP is not open either, though it is not usable here in any case.
    pub fn is_open(&self) -> bool {
        self.key_mgmt().next().is_none() && self.protocols().next().is_none() && !self.wep()
    }

    /// Offers WPA/WPA2 Personal, i.e. a passphrase in the `psk` variable.
    pub fn psk(&self) -> bool {
        self.key_mgmt()
            .any(|name| name == "PSK" || name.ends_with("/PSK") || name.starts_with("PSK-"))
    }

    /// Offers WPA3 Personal.
    pub fn sae(&self) -> bool {
        self.key_mgmt()
            .any(|name| name == "SAE" || name.ends_with("/SAE") || name.starts_with("SAE-"))
    }

    /// Offers 802.1X, which needs credentials a passphrase cannot express.
    pub fn enterprise(&self) -> bool {
        self.key_mgmt()
            .any(|name| name == "EAP" || name.contains("/EAP") || name.starts_with("EAP-"))
    }

    /// Offers Opportunistic Wireless Encryption, i.e. encrypted but keyless.
    pub fn owe(&self) -> bool {
        self.key_mgmt().any(|name| name == "OWE")
    }

    /// WPA2/WPA3 transition mode: one BSS running PSK and SAE together, so
    /// older clients keep working while newer ones get SAE.
    pub fn transition_mode(&self) -> bool {
        self.psk() && self.sae()
    }

    /// SAE and nothing older, so a WPA2-only client cannot associate.
    pub fn sae_only(&self) -> bool {
        self.sae() && !self.psk()
    }

    /// The flags say management frame protection is required.
    ///
    /// False means the flags did not say so, which is not the same as the AP
    /// not requiring it: wpa_supplicant does not print `MFPR` in scan flags
    /// at `hostap_2_11-2649-gd05533d5`, and nothing else in the tree does
    /// either. Treat a false here as "not stated" and read it from the RSNE
    /// in [`crate::Bss::ie`] where it matters.
    ///
    /// SAE requires protection whatever the flags say, so [`Security::sae`]
    /// already implies it.
    pub fn pmf_required(&self) -> bool {
        self.has_flag("MFPR")
    }

    /// The flags say management frame protection is supported.
    ///
    /// Carries the same caveat as [`Security::pmf_required`]: upstream does
    /// not print `MFPC` here, so false means "not stated".
    pub fn pmf_capable(&self) -> bool {
        self.has_flag("MFPC")
    }

    /// WEP, which is not encryption worth the name but is not open either.
    pub fn wep(&self) -> bool {
        self.has_flag("WEP")
    }
}
