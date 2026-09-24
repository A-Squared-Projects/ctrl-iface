//! The spelling of octet strings and secrets on the wire.
//!
//! An SSID is 0-32 octets that the daemon spells several ways - printf-escaped
//! on its way out, quoted literal, `P"..."` or hex in configuration. This
//! module holds those spellings and nothing else; what the octets mean is the
//! caller's business.

use core::fmt;

/// The longest SSID 802.11 allows.
pub const MAX_LEN: usize = 32;

/// Decode the printf-style escaping wpa_supplicant applies to octet strings on
/// their way out - SSIDs above all.
///
/// The daemon keeps printable ASCII and escapes everything else, so the wire
/// form is pure ASCII and every byte outside it arrives as `\xNN` - whether it
/// is half of a UTF-8 character or arbitrary binary. Undoing that yields
/// bytes, not text: which bytes they are is only known once decoded, so
/// decoding straight to characters would turn UTF-8 into mojibake.
///
/// The dialect is `printf_encode()`/`printf_decode()` in hostap's
/// `src/utils/common.c`, including what the encoder never emits but the decoder
/// accepts - a single-digit `\xN`, octal escapes, an unknown escape standing
/// for its character, a `\x` with no digits or a trailing backslash dropped -
/// so both ends read the wire the same way.
pub fn printf_decode(text: &str) -> Vec<u8> {
    let src = text.as_bytes();
    let mut out = Vec::with_capacity(src.len());
    let mut i = 0;
    while i < src.len() {
        let byte = src[i];
        i += 1;
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        if i >= src.len() {
            // A trailing backslash is dropped, as the daemon's decoder drops it
            break;
        }
        let escape = src[i];
        match escape {
            b'\\' => {
                out.push(b'\\');
                i += 1;
            }
            b'"' => {
                out.push(b'"');
                i += 1;
            }
            b'n' => {
                out.push(b'\n');
                i += 1;
            }
            b'r' => {
                out.push(b'\r');
                i += 1;
            }
            b't' => {
                out.push(b'\t');
                i += 1;
            }
            b'e' => {
                out.push(0x1b);
                i += 1;
            }
            b'x' => {
                i += 1;
                let mut value = 0u8;
                let mut digits = 0;
                while i < src.len() && digits < 2 {
                    match (src[i] as char).to_digit(16) {
                        Some(d) => {
                            value = value * 16 + d as u8;
                            i += 1;
                            digits += 1;
                        }
                        None => break,
                    }
                }
                // "\x" with no digits at all encodes nothing, and is dropped
                if digits > 0 {
                    out.push(value);
                }
            }
            b'0'..=b'7' => {
                let mut value: u32 = 0;
                let mut digits = 0;
                while i < src.len() && digits < 3 && (b'0'..=b'7').contains(&src[i]) {
                    value = value * 8 + u32::from(src[i] - b'0');
                    i += 1;
                    digits += 1;
                }
                out.push((value & 0xFF) as u8);
            }
            // An unknown escape stands for its own character
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    out
}

/// An SSID is longer than the 32 octets 802.11 allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("SSID is {0} octets; the maximum is 32")]
pub struct TooLong(pub usize);

/// A value that is neither a quoted string nor hex, where a network variable's
/// configured spelling was expected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// A quoted form whose closing quote is missing, or which has trailing text.
    #[error("unterminated quoted string")]
    Unterminated,
    /// Neither a quoted string nor valid hex.
    #[error("neither a quoted string nor hex")]
    NotHex,
    /// Valid, but longer than an SSID may be.
    #[error(transparent)]
    TooLong(#[from] TooLong),
}

/// An SSID: the 0-32 octets the air carries.
///
/// Its own type because the octets have one identity and several wire
/// spellings - the daemon prints them printf-escaped, DPP takes a hexdump, a
/// config file quotes them - and because what the octets mean is not the
/// type's to decide: a person's SSID is almost always UTF-8, an embedded
/// system's can be any bytes at all. Equality and hashing are over the octets,
/// which is the only identity two spellings share.
///
/// Deliberately not [`fmt::Display`]: rendering octets that are not UTF-8
/// loses the distinction between two different networks. Use [`Ssid::to_str`]
/// for the strict reading, or [`Ssid::escaped`] for the daemon's own printable
/// spelling.
#[derive(Clone, Copy)]
pub struct Ssid {
    len: u8,
    octets: [u8; MAX_LEN],
}

impl Ssid {
    /// The octets themselves.
    pub fn as_bytes(&self) -> &[u8] {
        &self.octets[..self.len as usize]
    }

    /// How many octets this SSID carries.
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// True for the zero-length SSID, i.e. a wildcard or a hidden network.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The UTF-8 reading, when there is one - a person's SSID almost always is
    /// UTF-8, but 802.11 promises nothing. `None` otherwise, rather than a
    /// replacement-character rendering under which two different networks
    /// could look identical; the octets are always the truth.
    pub fn to_str(&self) -> Option<&str> {
        core::str::from_utf8(self.as_bytes()).ok()
    }

    /// Parse the printf-escaped spelling the daemon uses on the way out, e.g.
    /// the `ssid` field of a `BSS` reply or a `SCAN_RESULTS` row.
    pub fn from_printf(text: &str) -> Result<Self, TooLong> {
        Self::try_from(printf_decode(text).as_slice())
    }

    /// Parse the spelling a configuration file, a `GET_NETWORK` reply or a
    /// `SET_NETWORK` value uses for a string network variable. Three forms,
    /// per `wpa_config_parse_string()` in hostap's `src/utils/common.c`:
    /// `"..."` is the literal bytes between the first quote and the last, with
    /// no escape processing at all; `P"..."` is the same with the printf
    /// escapes; anything else is read as hex.
    ///
    /// This is a different spelling from the one `STATUS` and scan results
    /// use - the config side quotes, the event side escapes - and comparing
    /// the two as text is the classic mistake this type exists to end. Go
    /// through octets instead.
    pub fn from_config(value: &str) -> Result<Self, ConfigError> {
        for (prefix, printf) in [("\"", false), ("P\"", true)] {
            if let Some(rest) = value.strip_prefix(prefix) {
                let end = rest.rfind('"').ok_or(ConfigError::Unterminated)?;
                if end + 1 != rest.len() {
                    return Err(ConfigError::Unterminated);
                }
                let body = &rest[..end];
                let octets = if printf {
                    printf_decode(body)
                } else {
                    body.as_bytes().to_vec()
                };
                return Ok(Self::try_from(octets.as_slice())?);
            }
        }
        let octets = hex::decode(value).map_err(|_| ConfigError::NotHex)?;
        Ok(Self::try_from(octets.as_slice())?)
    }

    /// The spelling for a configuration file or `SET_NETWORK`, chosen by the
    /// daemon's own rule when it writes a config out: the quoted literal when
    /// every octet is printable ASCII, hex for anything else.
    /// `wpa_config_write_string()` hexes any octet below 32 or above 126,
    /// UTF-8 included. Hex is never wrong; the quoted form is offered only
    /// where it reads back to exactly these octets.
    pub fn config_value(&self) -> String {
        if self.as_bytes().iter().all(|b| (32..=126).contains(b)) {
            // Printable ASCII by the test above, so this cannot fail
            format!(
                "\"{}\"",
                core::str::from_utf8(self.as_bytes()).unwrap_or_default()
            )
        } else {
            hex::encode(self.as_bytes())
        }
    }

    /// The daemon's own printf-escaped spelling, for showing an SSID whose
    /// octets may not be text. Printable ASCII passes through; everything else
    /// is escaped, so the result is always printable and always reversible.
    pub fn escaped(&self) -> Escaped<'_> {
        Escaped(self.as_bytes())
    }
}

impl TryFrom<&[u8]> for Ssid {
    type Error = TooLong;

    fn try_from(source: &[u8]) -> Result<Self, TooLong> {
        if source.len() > MAX_LEN {
            return Err(TooLong(source.len()));
        }
        let mut octets = [0u8; MAX_LEN];
        octets[..source.len()].copy_from_slice(source);
        Ok(Ssid {
            len: source.len() as u8,
            octets,
        })
    }
}

impl AsRef<[u8]> for Ssid {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Default for Ssid {
    fn default() -> Self {
        Ssid {
            len: 0,
            octets: [0; MAX_LEN],
        }
    }
}

// Equality, ordering and hashing are over the octets alone. Deriving them
// would compare the unused tail of the array too, so two equal SSIDs built
// different ways could compare unequal.
impl PartialEq for Ssid {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for Ssid {}

impl PartialOrd for Ssid {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Ssid {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl core::hash::Hash for Ssid {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

/// The printf-escaped rendering of an SSID - see [`Ssid::escaped`].
pub struct Escaped<'a>(&'a [u8]);

impl fmt::Debug for Escaped<'_> {
    /// The escaped form in quotes, which is what it is for.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{self}\"")
    }
}

impl fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for &byte in self.0 {
            match byte {
                b'\\' => f.write_str("\\\\")?,
                b'"' => f.write_str("\\\"")?,
                b'\n' => f.write_str("\\n")?,
                b'\r' => f.write_str("\\r")?,
                b'\t' => f.write_str("\\t")?,
                0x1b => f.write_str("\\e")?,
                32..=126 => f.write_str(core::str::from_utf8(&[byte]).unwrap_or("?"))?,
                other => write!(f, "\\x{other:02x}")?,
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Ssid {
    /// Shows the escaped octets, and the UTF-8 reading only where there is one.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to_str() {
            Some(text) => write!(f, "Ssid(\"{}\" = {text:?})", self.escaped()),
            None => write!(f, "Ssid(\"{}\", not UTF-8)", self.escaped()),
        }
    }
}

/// Wrap a value in the quotes wpa_supplicant expects for string network
/// variables (`ssid`, `psk`, `identity`, ...).
///
/// Nothing inside is escaped, because nothing inside is decoded.
/// `wpa_config_parse_string` reads the `"..."` form as the bytes between
/// the opening quote and the *last* quote in the value, verbatim; the
/// printf escapes live in the `P"..."` form and only there. A value quoted
/// with `\"` therefore reaches the daemon with the backslash still in it -
/// a passphrase one character too long, and an association that fails with
/// nothing said about why.
///
/// Using the last quote rather than the first is what makes this safe: the
/// closing quote added here is always the final character, so a value
/// carrying quotes of its own still ends where it should.
pub fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    out.push_str(value);
    out.push('"');
    out
}

/// The lengths WPA2 accepts for a `psk` passphrase.
///
/// SAE has no such limit - it derives its key from the password whatever the
/// length - so a secret outside this range can still serve a WPA3 network
/// through `sae_password`, just not a WPA2 one through `psk`.
pub const PASSPHRASE_MIN_LEN: usize = 8;
/// See [`PASSPHRASE_MIN_LEN`].
pub const PASSPHRASE_MAX_LEN: usize = 63;

/// Whether a secret can serve as a WPA2 passphrase.
pub fn is_passphrase(secret: &str) -> bool {
    (PASSPHRASE_MIN_LEN..=PASSPHRASE_MAX_LEN).contains(&secret.len())
}

/// Whether a secret is a raw 256-bit key rather than a passphrase.
///
/// The `psk` network variable takes either: a passphrase in quotes, or the
/// key itself as 64 hex digits, unquoted. The distinction decides more than
/// quoting - SAE derives its key from the password, so a raw key can only
/// ever serve WPA2, and offering it to SAE advertises something the station
/// cannot do.
pub fn is_raw_psk(secret: &str) -> bool {
    secret.len() == 64 && secret.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The wire form of a secret for the `psk` network variable: a raw key
/// unquoted, anything else quoted.
///
/// Quoting a raw key gets it refused as an over-long passphrase, which is the
/// mistake this exists to prevent.
pub fn psk_value(secret: &str) -> String {
    match is_raw_psk(secret) {
        true => secret.to_owned(),
        false => quote(secret),
    }
}
