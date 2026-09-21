//! What the daemon's replies parse into.
//!
//! Every type here is a *view* over the datagram still sitting in the caller's
//! buffer: nothing is copied, and nothing the daemon sent is discarded. Typed
//! accessors answer `None` for a field that was not reported, because "not
//! asked for" must not read as a value, and a [`ParseError`] for one that is
//! present but not in the daemon's own format.

use crate::error::ParseError;
use crate::ssid::Ssid;
use core::str::FromStr;

/// A `variable=value` block (`STATUS`, `MIB`, `BSS`, ...), read lazily.
///
/// Deliberately not a map: most callers want one or two fields, a linear scan
/// over a few dozen lines beats building a `HashMap` per reply, and keeping
/// the text means a field this crate has never heard of is still readable
/// through [`Vars::get`].
#[derive(Debug, Clone, Copy)]
pub struct Vars<'a>(&'a str);

impl<'a> Vars<'a> {
    /// Read a block of `key=value` lines. Lines without an `=` are skipped
    /// rather than guessed at.
    pub fn new(text: &'a str) -> Self {
        Vars(text)
    }

    /// Every pair, in the order the daemon sent them.
    pub fn iter(&self) -> impl Iterator<Item = (&'a str, &'a str)> + 'a {
        self.0.lines().filter_map(|line| line.split_once('='))
    }

    /// One field's value, or `None` where the daemon did not report it.
    ///
    /// Where a key appears twice the first wins, matching the order the
    /// daemon's own writer emits.
    pub fn get(&self, key: &str) -> Option<&'a str> {
        self.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    /// The block's text, exactly as it arrived.
    pub fn as_str(&self) -> &'a str {
        self.0
    }

    pub(crate) fn num<T: FromStr>(&self, key: &str) -> Result<Option<T>, ParseError> {
        self.get(key)
            .map(|value| {
                value.parse().map_err(|_| ParseError::Number {
                    key: key.to_owned(),
                    value: value.to_owned(),
                })
            })
            .transpose()
    }

    pub(crate) fn hex_num(&self, key: &str) -> Result<Option<u32>, ParseError> {
        self.get(key)
            .map(|value| {
                u32::from_str_radix(value, 16).map_err(|_| ParseError::Number {
                    key: key.to_owned(),
                    value: value.to_owned(),
                })
            })
            .transpose()
    }

    pub(crate) fn hex_bytes(&self, key: &str) -> Result<Option<Vec<u8>>, ParseError> {
        self.get(key)
            .map(|value| {
                hex::decode(value).map_err(|_| ParseError::Hex {
                    key: key.to_owned(),
                })
            })
            .transpose()
    }

    pub(crate) fn ssid(&self, key: &str) -> Result<Option<Ssid>, ParseError> {
        self.get(key)
            .map(|value| {
                Ssid::from_printf(value).map_err(|source| ParseError::Ssid {
                    key: key.to_owned(),
                    source,
                })
            })
            .transpose()
    }
}

/// Parse a tab-separated table with a header line (`LIST_NETWORKS`,
/// `SCAN_RESULTS`).
///
/// The header is discarded: the column order is fixed by the interface, and
/// the header text has changed between releases. A row with too few fields is
/// skipped rather than guessed at; a row with too many has its surplus rejoined
/// into the last column, since truncating a name is worse than keeping a
/// separator that should have been escaped.
pub fn table(text: &str, columns: usize) -> impl Iterator<Item = Vec<&str>> {
    text.lines().skip(1).filter_map(move |line| {
        if line.trim().is_empty() {
            return None;
        }
        let fields: Vec<&str> = line.splitn(columns, '\t').collect();
        if fields.len() < columns {
            log::debug!("Ignoring short row: {line:?}");
            return None;
        }
        Some(fields)
    })
}

/// The `STATUS` reply.
#[derive(Debug, Clone, Copy)]
pub struct Status<'a>(pub Vars<'a>);

impl<'a> Status<'a> {
    /// The SSID as the octet string the air carried.
    ///
    /// The `ssid` field is printed through `wpa_ssid_txt()` like everything
    /// else's, so on the wire it is printf-escaped ASCII; this undoes that.
    /// `None` when there is no `ssid` field, i.e. not associated.
    pub fn ssid(&self) -> Result<Option<Ssid>, ParseError> {
        self.0.ssid("ssid")
    }

    /// The daemon's state machine, as `wpa_state` spells it.
    pub fn wpa_state(&self) -> Option<&'a str> {
        self.0.get("wpa_state")
    }

    /// The BSSID of the current association.
    pub fn bssid(&self) -> Option<&'a str> {
        self.0.get("bssid")
    }
}

/// One row of `SCAN_RESULTS`.
#[derive(Debug, Clone, Copy)]
pub struct ScanResult<'a> {
    /// The BSSID, as the daemon spells it.
    pub bssid: &'a str,
    /// MHz.
    pub frequency: u32,
    /// dBm.
    pub signal_level: i32,
    /// The flags column, e.g. `[WPA2-PSK+SAE-CCMP][ESS]`.
    pub flags: &'a str,
    /// The SSID as the wire carried it: printf-escaped ASCII, which matches
    /// against itself and nothing else. Use [`ScanResult::ssid`] for octets.
    pub ssid_raw: &'a str,
}

impl<'a> ScanResult<'a> {
    /// The SSID as the octet string the air carried.
    pub fn ssid(&self) -> Result<Ssid, ParseError> {
        Ssid::from_printf(self.ssid_raw).map_err(|source| ParseError::Ssid {
            key: "ssid".to_owned(),
            source,
        })
    }

    /// Read every row of a `SCAN_RESULTS` reply. Unparsable rows are skipped,
    /// so one odd entry does not lose the whole scan.
    pub fn parse(text: &'a str) -> impl Iterator<Item = ScanResult<'a>> {
        table(text, 5).filter_map(|row| {
            Some(ScanResult {
                bssid: row[0],
                frequency: row[1].parse().ok()?,
                signal_level: row[2].parse().ok()?,
                flags: row[3],
                ssid_raw: row[4],
            })
        })
    }
}

bitflags::bitflags! {
    /// Field-selection bits for the `BSS` command's `MASK=` argument.
    ///
    /// The values come from `src/common/wpa_ctrl.h` in hostap: they are what
    /// the daemon reads off the wire, so no other values would work. hostap's
    /// notice is in NOTICE.
    ///
    /// Generated from hostap `2_12-bp-305-g168f9755d9d0`. A daemon ignores bits
    /// it does not know, so a stale list costs a caller a constant rather than
    /// a wrong reply.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct BssMask: u32 {
        /// The daemon's id for the entry - the key [`crate::BssWalk`] walks on.
        const ID = 0x0000_0001;
        /// The BSSID.
        const BSSID = 0x0000_0002;
        /// Frequency, in MHz.
        const FREQ = 0x0000_0004;
        /// Beacon interval, in TUs.
        const BEACON_INT = 0x0000_0008;
        /// The 802.11 capability field.
        const CAPABILITIES = 0x0000_0010;
        /// Link quality.
        const QUAL = 0x0000_0020;
        /// Noise floor, in dBm.
        const NOISE = 0x0000_0040;
        /// Signal level, in dBm.
        const LEVEL = 0x0000_0080;
        /// The BSS timestamp.
        const TSF = 0x0000_0100;
        /// Seconds since the daemon last saw this BSS.
        const AGE = 0x0000_0200;
        /// Probe response / beacon information elements.
        const IE = 0x0000_0400;
        /// The flags column.
        const FLAGS = 0x0000_0800;
        /// The SSID.
        const SSID = 0x0000_1000;
        /// WPS scan data.
        const WPS_SCAN = 0x0000_2000;
        /// P2P scan data.
        const P2P_SCAN = 0x0000_4000;
        /// Interworking data.
        const INTERNETW = 0x0000_8000;
        /// Wi-Fi Display subelements.
        const WIFI_DISPLAY = 0x0001_0000;
        /// Not a field: asks for `====` between entries in a multi-BSS reply,
        /// which is why [`BssMask::ALL`] leaves it out.
        const DELIM = 0x0002_0000;
        /// Mesh scan data.
        const MESH_SCAN = 0x0004_0000;
        /// Signal-to-noise ratio.
        const SNR = 0x0008_0000;
        /// Estimated throughput, in kbps.
        const EST_THROUGHPUT = 0x0010_0000;
        /// FST data.
        const FST = 0x0020_0000;
        /// The BSS table's update counter.
        const UPDATE_IDX = 0x0040_0000;
        /// Beacon information elements.
        const BEACON_IE = 0x0080_0000;
        /// FILS indication.
        const FILS_INDICATION = 0x0100_0000;
        /// Reduced neighbour report.
        const RNR = 0x0200_0000;
        /// Multi-link data.
        const ML = 0x0400_0000;
        /// The AP MLD address.
        const AP_MLD_ADDR = 0x0800_0000;
        /// Every field bit, as `wpa_ctrl.h` spells it: everything except
        /// [`BssMask::DELIM`]. The daemon also reads a mask of 0 as this.
        const ALL = 0xFFFD_FFFF;
    }
}

/// One BSS, as the `BSS` command reports it.
///
/// A view over the `variable=value` block rather than a fixed record, because
/// the block is open-ended: the `MASK=` argument decides which fields are
/// present, and upstream adds fields without ceremony. Every field the daemon
/// sent is readable through [`Bss::vars`]; the accessors type the ones worth
/// typing, spelled as [`ScanResult`] spells them - `frequency` and
/// `signal_level`, not the wire's `freq` and `level`.
#[derive(Debug, Clone, Copy)]
pub struct Bss<'a>(pub Vars<'a>);

impl<'a> Bss<'a> {
    /// Everything the daemon sent, under its own names.
    pub fn vars(&self) -> Vars<'a> {
        self.0
    }

    /// True where the reply held no BSS at all, which is how the daemon spells
    /// "no such entry" and, for a walk, the end of the table.
    pub fn is_empty(&self) -> bool {
        self.0.as_str().trim().is_empty()
    }

    /// The daemon's id for this entry, stable while the entry lives.
    pub fn id(&self) -> Result<Option<u32>, ParseError> {
        self.0.num("id")
    }

    /// The BSSID.
    pub fn bssid(&self) -> Option<&'a str> {
        self.0.get("bssid")
    }

    /// MHz, from the wire's `freq` field.
    pub fn frequency(&self) -> Result<Option<u32>, ParseError> {
        self.0.num("freq")
    }

    /// dBm, from the wire's `level` field.
    pub fn signal_level(&self) -> Result<Option<i32>, ParseError> {
        self.0.num("level")
    }

    /// The 802.11 capability field, reported as hex on the wire.
    pub fn capabilities(&self) -> Result<Option<u32>, ParseError> {
        self.0.hex_num("capabilities")
    }

    /// The SSID as the octet string the air carried.
    pub fn ssid(&self) -> Result<Option<Ssid>, ParseError> {
        self.0.ssid("ssid")
    }

    /// The flags column, as a scan result spells it.
    pub fn flags(&self) -> Option<&'a str> {
        self.0.get("flags")
    }

    /// The probe response / beacon information elements, from their hexdump.
    pub fn ie(&self) -> Result<Option<Vec<u8>>, ParseError> {
        self.0.hex_bytes("ie")
    }
}
