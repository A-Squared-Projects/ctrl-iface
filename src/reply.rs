//! What the daemon's replies parse into.
//!
//! Every type here is a *view* over the datagram still sitting in the caller's
//! buffer: nothing is copied, and nothing the daemon sent is discarded. Typed
//! accessors answer `None` for a field that was not reported, because "not
//! asked for" must not read as a value, and a [`ParseError`] for one that is
//! present but not in the daemon's own format.

use crate::error::ParseError;
use crate::id::{CredId, NetworkId};
use crate::security::{Pmf, Security};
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
                // The daemon prints capabilities=0x%04x, and from_str_radix
                // refuses the prefix it writes
                let digits = value.strip_prefix("0x").unwrap_or(value);
                let digits = digits.strip_prefix("0X").unwrap_or(digits);
                u32::from_str_radix(digits, 16).map_err(|_| ParseError::Number {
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
    /// Everything the daemon sent, under its own names.
    ///
    /// The block is open-ended and partly conditional on how the daemon was
    /// built, so a field with no accessor here is still readable.
    pub fn vars(&self) -> Vars<'a> {
        self.0
    }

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

    /// This interface's own MAC address.
    pub fn address(&self) -> Option<&'a str> {
        self.0.get("address")
    }

    /// The associated network's id, as `LIST_NETWORKS` numbers it.
    pub fn id(&self) -> Result<Option<NetworkId>, ParseError> {
        self.0.num("id")
    }

    /// MHz.
    pub fn frequency(&self) -> Result<Option<u32>, ParseError> {
        self.0.num("freq")
    }

    /// `station`, `AP`, `mesh`, `P2P GO`, ...
    pub fn mode(&self) -> Option<&'a str> {
        self.0.get("mode")
    }

    /// The address a configured `ip_address` gave this interface, where the
    /// daemon is managing one.
    pub fn ip_address(&self) -> Option<&'a str> {
        self.0.get("ip_address")
    }

    /// Whether the SSID was verified, which SAE and OWE can do and an open
    /// network cannot.
    pub fn ssid_verified(&self) -> bool {
        self.0.get("ssid_verified") == Some("1")
    }

    /// The suite in use, in the configuring vocabulary rather than the one a
    /// scan result advertises: `SAE`, `WPA-PSK`, `WPA2-PSK+FT-PSK`, ...
    ///
    /// This and the three ciphers below reach `STATUS` from the RSN
    /// supplicant rather than from the control interface itself, so they are
    /// present only once there is an association to describe.
    pub fn key_mgmt(&self) -> Option<&'a str> {
        self.0.get("key_mgmt")
    }

    /// The pairwise cipher in use, e.g. `CCMP`.
    pub fn pairwise_cipher(&self) -> Option<&'a str> {
        self.0.get("pairwise_cipher")
    }

    /// The group cipher in use.
    pub fn group_cipher(&self) -> Option<&'a str> {
        self.0.get("group_cipher")
    }

    /// The management group cipher, e.g. `BIP`, present where management
    /// frame protection is in use.
    pub fn mgmt_group_cipher(&self) -> Option<&'a str> {
        self.0.get("mgmt_group_cipher")
    }

    /// Management frame protection, for the association actually in place.
    ///
    /// This is the answer scan flags cannot give: wpa_supplicant does not
    /// print `MFPR`/`MFPC` there, but it does report the state here.
    /// `None` where the field was absent or held something unexpected.
    pub fn pmf(&self) -> Option<Pmf> {
        self.0.get("pmf").and_then(Pmf::from_value)
    }

    /// The channel width in MHz, as a bare number - unlike
    /// [`SignalPoll::width`], which spells it `20 MHz`.
    pub fn channel_width(&self) -> Result<Option<u32>, ParseError> {
        self.0.num("channel_width")
    }

    /// The Wi-Fi generation in use: 4 for 802.11n, 5 for ac, 6 for ax.
    pub fn wifi_generation(&self) -> Result<Option<u32>, ParseError> {
        self.0.num("wifi_generation")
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
    /// What this BSS advertises, read from its flags.
    pub fn security(&self) -> Security<'a> {
        Security::parse(self.flags)
    }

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
    /// Taken from hostap `hostap_2_11-2649-gd05533d5`. A daemon ignores bits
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

    /// What this BSS advertises, read from its flags.
    ///
    /// `None` where flags was not reported, because "not asked for" must not
    /// read as "open network" - a `Bss` fetched without
    /// [`BssMask::FLAGS`] knows nothing about its security.
    pub fn security(&self) -> Option<Security<'a>> {
        self.flags().map(Security::parse)
    }

    /// The probe response / beacon information elements, from their hexdump.
    pub fn ie(&self) -> Result<Option<Vec<u8>>, ParseError> {
        self.0.hex_bytes("ie")
    }

    /// The beacon's information elements, from their hexdump.
    pub fn beacon_ie(&self) -> Result<Option<Vec<u8>>, ParseError> {
        self.0.hex_bytes("beacon_ie")
    }

    /// dBm.
    ///
    /// Signed because the daemon prints it signed, here and below: reading a
    /// field more narrowly than it is written turns a value the daemon can
    /// emit into a parse error.
    pub fn noise(&self) -> Result<Option<i32>, ParseError> {
        self.0.num("noise")
    }

    /// Signal-to-noise ratio, in dB.
    pub fn snr(&self) -> Result<Option<i32>, ParseError> {
        self.0.num("snr")
    }

    /// Link quality, as the driver scores it.
    pub fn qual(&self) -> Result<Option<i32>, ParseError> {
        self.0.num("qual")
    }

    /// Seconds since the daemon last saw this BSS.
    pub fn age(&self) -> Result<Option<i32>, ParseError> {
        self.0.num("age")
    }

    /// The beacon interval, in TUs.
    pub fn beacon_interval(&self) -> Result<Option<i32>, ParseError> {
        self.0.num("beacon_int")
    }

    /// Estimated throughput, in kbps.
    pub fn est_throughput(&self) -> Result<Option<i32>, ParseError> {
        self.0.num("est_throughput")
    }

    /// The BSS timestamp. Printed as decimal, not hex, despite its width.
    pub fn tsf(&self) -> Result<Option<u64>, ParseError> {
        self.0.num("tsf")
    }

    /// The BSS table's update counter when this entry last changed - compare
    /// across fetches to see whether an entry moved.
    pub fn update_idx(&self) -> Result<Option<u32>, ParseError> {
        self.0.num("update_idx")
    }

    /// The AP MLD address, present where the BSS is a link of an 802.11be
    /// multi-link device.
    pub fn ap_mld_addr(&self) -> Option<&'a str> {
        self.0.get("ap_mld_addr")
    }

    /// The concatenated Wi-Fi Display subelements, from their hexdump.
    pub fn wfd_subelems(&self) -> Result<Option<Vec<u8>>, ParseError> {
        self.0.hex_bytes("wfd_subelems")
    }
}

/// One row of `LIST_NETWORKS`.
#[derive(Debug, Clone, Copy)]
pub struct Network<'a> {
    /// The network's id.
    pub id: NetworkId,
    /// The SSID as the wire carried it: printf-escaped ASCII. Use
    /// [`Network::ssid`] for the octets.
    pub ssid_raw: &'a str,
    /// The BSSID this network is pinned to, or `any`.
    pub bssid: &'a str,
    /// The flags column, e.g. `[CURRENT]` or `[DISABLED]`.
    pub flags: &'a str,
}

impl<'a> Network<'a> {
    /// The SSID as the octet string it configures.
    ///
    /// `LIST_NETWORKS` prints the name printf-escaped like a scan result
    /// does, so matching a configured network against a scanned or associated
    /// one is an octets comparison, not a text one.
    pub fn ssid(&self) -> Result<Ssid, ParseError> {
        Ssid::from_printf(self.ssid_raw).map_err(|source| ParseError::Ssid {
            key: "ssid".to_owned(),
            source,
        })
    }

    /// True for the network the daemon is currently associated with.
    pub fn is_current(&self) -> bool {
        self.flags.contains("[CURRENT]")
    }

    /// True for a network that has been administratively disabled.
    pub fn is_disabled(&self) -> bool {
        self.flags.contains("[DISABLED]")
    }

    /// Read every row of a `LIST_NETWORKS` reply.
    pub fn parse(text: &'a str) -> impl Iterator<Item = Network<'a>> {
        table(text, 4).filter_map(|row| {
            Some(Network {
                id: row[0].parse().ok()?,
                ssid_raw: row[1],
                bssid: row[2],
                flags: row[3],
            })
        })
    }
}

/// The daemon's "no reading" sentinel, `WPA_INVALID_NOISE` in `driver.h`.
///
/// `SIGNAL_POLL` spells an unknown noise floor as `NOISE=9999` and an unknown
/// RSSI as `RSSI=-9999`, neither being a level any radio could report.
const INVALID_NOISE: i32 = 9999;

/// The `SIGNAL_POLL` reply: the current association's signal.
///
/// `RSSI`, `LINKSPEED`, `NOISE` and `FREQUENCY` are always present in a
/// successful reply - the daemon prints all four in one block - so a caller
/// never sees some of them missing. What it sees instead, when there is no
/// association to measure, is `FAIL` for the whole command, which parses to an
/// empty block whose every accessor is `None`. `WIDTH`, the centre frequencies
/// and the averages are genuinely conditional: absent when the driver does not
/// report them.
#[derive(Debug, Clone, Copy)]
pub struct SignalPoll<'a>(pub Vars<'a>);

impl<'a> SignalPoll<'a> {
    /// Everything the daemon sent, under its own names.
    pub fn vars(&self) -> Vars<'a> {
        self.0
    }

    /// dBm. `None` for the daemon's -9999, which means "no reading", not a
    /// signal 9999 dB below a milliwatt.
    pub fn rssi(&self) -> Result<Option<i32>, ParseError> {
        Ok(self.0.num("RSSI")?.filter(|value| *value != -INVALID_NOISE))
    }

    /// Mbps.
    pub fn linkspeed(&self) -> Result<Option<u32>, ParseError> {
        self.0.num("LINKSPEED")
    }

    /// dBm. `None` for the daemon's 9999, which means the driver cannot
    /// measure the noise floor, not a floor of +9999 dBm.
    pub fn noise(&self) -> Result<Option<i32>, ParseError> {
        Ok(self.0.num("NOISE")?.filter(|value| *value != INVALID_NOISE))
    }

    /// MHz.
    pub fn frequency(&self) -> Result<Option<u32>, ParseError> {
        self.0.num("FREQUENCY")
    }

    /// The channel width as the daemon spells it, e.g. `80 MHz`.
    pub fn width(&self) -> Option<&'a str> {
        self.0.get("WIDTH")
    }

    /// MHz: the centre of the channel in use.
    ///
    /// Equal to [`SignalPoll::frequency`] on a 20 MHz channel, and different
    /// from it on anything wider - which is what makes it worth reporting
    /// separately rather than folding into the primary frequency.
    pub fn center_frq1(&self) -> Result<Option<u32>, ParseError> {
        self.0.num("CENTER_FRQ1")
    }

    /// MHz: the centre of the second segment, for an 80+80 MHz channel.
    pub fn center_frq2(&self) -> Result<Option<u32>, ParseError> {
        self.0.num("CENTER_FRQ2")
    }

    /// dBm.
    pub fn avg_rssi(&self) -> Result<Option<i32>, ParseError> {
        self.0.num("AVG_RSSI")
    }

    /// dBm.
    pub fn avg_beacon_rssi(&self) -> Result<Option<i32>, ParseError> {
        self.0.num("AVG_BEACON_RSSI")
    }
}

/// One station, as the `STA` commands report it.
///
/// hostapd's bread and butter, and wpa_supplicant answers the same commands in
/// AP and mesh modes. The address is not a variable - the daemon puts the MAC
/// alone on the reply's first line - so it rides beside the block rather than
/// being invented as an `address=` the wire never carried.
///
/// The `flags` variable here speaks hostapd's station vocabulary
/// (`[AUTH][ASSOC][AUTHORIZED]`), not the BSS one, so
/// [`crate::security`]-style parsing does not apply to it.
#[derive(Debug, Clone, Copy)]
pub struct Station<'a> {
    /// The station's MAC address.
    pub address: &'a str,
    /// Everything else the daemon sent.
    pub vars: Vars<'a>,
}

/// One P2P peer, as `P2P_PEER` reports it: the device address alone on the
/// first line, then variables (`device_name`, `config_methods`, ...).
#[derive(Debug, Clone, Copy)]
pub struct P2pPeer<'a> {
    /// The peer's device address.
    pub address: &'a str,
    /// Everything else the daemon sent.
    pub vars: Vars<'a>,
}

/// Whether text is a MAC address as the control interface spells one.
fn is_address(text: &str) -> bool {
    let mut parts = 0;
    for part in text.split(':') {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        parts += 1;
    }
    parts == 6
}

/// Split an address-headed reply (`STA`, `P2P_PEER`).
///
/// `FAIL`, `UNKNOWN COMMAND` and an empty reply all mean "no such entry", and
/// none of them parse as an address - which is the one check that covers them
/// all.
pub(crate) fn addressed(reply: &str) -> Option<(&str, Vars<'_>)> {
    let (line, rest) = reply.split_once('\n').unwrap_or((reply, ""));
    let address = line.trim();
    is_address(address).then(|| (address, Vars::new(rest)))
}

/// One row of the PMKSA cache.
#[derive(Debug, Clone, Copy)]
pub struct PmksaEntry<'a> {
    /// The cache index.
    pub index: u32,
    /// The authenticator address.
    pub aa: &'a str,
    /// The PMK identifier.
    pub pmkid: &'a str,
    /// Seconds until the entry expires.
    pub expiration: i64,
    /// Whether the entry came from opportunistic key caching.
    pub opportunistic: u32,
}

impl<'a> PmksaEntry<'a> {
    /// Read every row of a `PMKSA` reply.
    pub fn parse(text: &'a str) -> impl Iterator<Item = PmksaEntry<'a>> {
        table(text, 5).filter_map(|row| {
            Some(PmksaEntry {
                index: row[0].parse().ok()?,
                aa: row[1],
                pmkid: row[2],
                expiration: row[3].parse().ok()?,
                opportunistic: row[4].parse().ok()?,
            })
        })
    }
}

/// One row of `LIST_CREDS`.
///
/// A credential is matched against what an access point advertises - a realm
/// it can authenticate against, a domain it belongs to, an IMSI it serves -
/// rather than against a name, which is what makes it a different thing from
/// a network and not just a network with more fields.
#[derive(Debug, Clone, Copy)]
pub struct Cred<'a> {
    /// The credential's id.
    pub id: CredId,
    /// The realm it authenticates against.
    pub realm: &'a str,
    /// The username, where it has one.
    pub username: &'a str,
    /// The home domain.
    pub domain: &'a str,
    /// The IMSI, for a SIM credential.
    pub imsi: &'a str,
}

impl<'a> Cred<'a> {
    /// Read every row of a `LIST_CREDS` reply.
    pub fn parse(text: &'a str) -> impl Iterator<Item = Cred<'a>> {
        table(text, 5).filter_map(|row| {
            Some(Cred {
                id: row[0].parse().ok()?,
                realm: row[1],
                username: row[2],
                domain: row[3],
                imsi: row[4],
            })
        })
    }
}

/// How verbose the daemon's own logging is.
///
/// A name, not a number: `LOG_LEVEL` prints `debug_level_str` and reads it
/// back through `str_to_debug_level`, which rejects digits. The ordering is
/// the daemon's own - `Excessive` is the most verbose and `Error` the least,
/// and each level includes everything below it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogLevel {
    /// Everything, including per-frame detail.
    Excessive,
    /// Hexdumps of the messages themselves.
    MsgDump,
    /// The protocol's own progress.
    Debug,
    /// What a daemon reports in normal running.
    Info,
    /// Something recoverable went wrong.
    Warning,
    /// Something did not.
    Error,
}

impl LogLevel {
    /// The name as the daemon spells it.
    pub fn as_str(&self) -> &'static str {
        match self {
            LogLevel::Excessive => "EXCESSIVE",
            LogLevel::MsgDump => "MSGDUMP",
            LogLevel::Debug => "DEBUG",
            LogLevel::Info => "INFO",
            LogLevel::Warning => "WARNING",
            LogLevel::Error => "ERROR",
        }
    }
}

impl core::fmt::Display for LogLevel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LogLevel {
    type Err = ParseError;

    /// The daemon compares case-insensitively, so this does too.
    fn from_str(text: &str) -> Result<Self, ParseError> {
        [
            LogLevel::Excessive,
            LogLevel::MsgDump,
            LogLevel::Debug,
            LogLevel::Info,
            LogLevel::Warning,
            LogLevel::Error,
        ]
        .into_iter()
        .find(|level| level.as_str().eq_ignore_ascii_case(text))
        .ok_or_else(|| ParseError::Value {
            key: "LOG_LEVEL",
            value: text.to_owned(),
        })
    }
}

/// The `LOG_LEVEL` reply, when the command is sent with no argument.
///
/// `Current level: <name>` and `Timestamp: <0|1>`, colon-separated rather
/// than `key=value` - the one reply in the interface that spells its fields
/// this way, which is why it does not go through [`Vars`].
#[derive(Debug, Clone, Copy)]
pub struct LogSettings<'a>(&'a str);

impl<'a> LogSettings<'a> {
    /// Read the reply text.
    pub fn new(text: &'a str) -> Self {
        LogSettings(text)
    }

    /// The level now in force.
    pub fn level(&self) -> Result<Option<LogLevel>, ParseError> {
        self.field("Current level")
            .map(LogLevel::from_str)
            .transpose()
    }

    /// Whether each line is timestamped.
    pub fn timestamps(&self) -> Result<Option<bool>, ParseError> {
        self.field("Timestamp")
            .map(|value| match value {
                "0" => Ok(false),
                "1" => Ok(true),
                _ => Err(ParseError::Value {
                    key: "Timestamp",
                    value: value.to_owned(),
                }),
            })
            .transpose()
    }

    /// The reply text, exactly as it arrived.
    pub fn as_str(&self) -> &'a str {
        self.0
    }

    fn field(&self, name: &str) -> Option<&'a str> {
        self.0.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key.trim() == name).then(|| value.trim())
        })
    }
}

/// The `DRIVER_FLAGS` reply: what the driver told the daemon it can do.
///
/// A hexadecimal word followed by one line per bit set in it. The names are
/// the driver's own capability constants and change between releases, so they
/// are left as text; the word is the part worth reading as a number.
#[derive(Debug, Clone, Copy)]
pub struct DriverFlags<'a>(&'a str);

impl<'a> DriverFlags<'a> {
    /// Read the reply text.
    pub fn new(text: &'a str) -> Self {
        DriverFlags(text)
    }

    /// The flags as one word.
    pub fn bits(&self) -> Result<Option<u64>, ParseError> {
        self.0
            .lines()
            .next()
            .and_then(|line| line.strip_suffix(':'))
            .map(|digits| {
                u64::from_str_radix(digits, 16).map_err(|_| ParseError::Number {
                    key: "DRIVER_FLAGS".to_owned(),
                    value: digits.to_owned(),
                })
            })
            .transpose()
    }

    /// One name per bit set, as the daemon spells it.
    pub fn names(&self) -> impl Iterator<Item = &'a str> {
        self.0
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|line| !line.is_empty())
    }

    /// Whether a given capability is among them.
    pub fn contains(&self, name: &str) -> bool {
        self.names().any(|flag| flag == name)
    }

    /// The reply text, exactly as it arrived.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

/// The per-link blocks of an `MLO_STATUS` or `MLO_SIGNAL_POLL` reply.
///
/// One association, several radio links: the daemon writes a `key=value`
/// block per link, back to back in one datagram, each opening with the key
/// this splits on. [`Vars`] alone would read only the first link's value for
/// every field, so the split has to happen before the fields are read.
#[derive(Debug, Clone, Copy)]
pub struct Links<'a> {
    text: &'a str,
    first: &'static str,
}

impl<'a> Links<'a> {
    pub(crate) fn new(text: &'a str, first: &'static str) -> Self {
        Links { text, first }
    }

    /// One block per link, in the order the daemon wrote them.
    pub fn iter(&self) -> impl Iterator<Item = Vars<'a>> {
        split_blocks(self.text, self.first)
    }

    /// The reply text, exactly as it arrived.
    pub fn as_str(&self) -> &'a str {
        self.text
    }
}

/// Split a reply into the blocks each `first` line opens.
///
/// Anything before the first such line is not a block and is dropped: it
/// belongs to no link, and guessing which one would be worse than losing it.
fn split_blocks<'a>(text: &'a str, first: &'static str) -> impl Iterator<Item = Vars<'a>> {
    let mut starts: Vec<usize> = Vec::new();
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        if line.starts_with(first) {
            starts.push(offset);
        }
        offset += line.len();
    }
    let ends: Vec<usize> = starts
        .iter()
        .skip(1)
        .copied()
        .chain(core::iter::once(text.len()))
        .collect();
    starts
        .into_iter()
        .zip(ends)
        .map(move |(from, to)| Vars::new(&text[from..to]))
}

/// A run of `key=value` pairs on a single line, whitespace-separated.
///
/// Distinct from [`Vars`], which reads one pair per line: `NAN_STATUS` writes
/// a peer or a service as several pairs on one line, so the line is the
/// record and the newline is the separator between records rather than
/// between fields.
#[derive(Debug, Clone, Copy)]
pub struct Pairs<'a>(&'a str);

impl<'a> Pairs<'a> {
    /// Read one line's pairs.
    pub fn new(line: &'a str) -> Self {
        Pairs(line.trim())
    }

    /// Every pair, in the order the daemon wrote them.
    pub fn iter(&self) -> impl Iterator<Item = (&'a str, &'a str)> {
        self.0
            .split_whitespace()
            .filter_map(|field| field.split_once('='))
    }

    /// One field's value, or `None` where the daemon did not write it.
    pub fn get(&self, key: &str) -> Option<&'a str> {
        self.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    /// The line, exactly as it arrived.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

/// The lines of a reply that open with a given key, each read as [`Pairs`].
pub(crate) fn records<'a>(text: &'a str, key: &'static str) -> impl Iterator<Item = Pairs<'a>> {
    text.lines()
        .filter(move |line| line.starts_with(key))
        .map(Pairs::new)
}
