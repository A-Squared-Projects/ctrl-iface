//! Typed views over the events whose payload is `key=value` pairs.
//!
//! A view is a newtype over [`Variables`] and nothing else, so reading one
//! costs what reading the payload costs: no allocation, no eager parse, and
//! every field still borrows the caller's buffer. Every accessor answers
//! `Option`, because a field the daemon left out and a field this crate has
//! never heard of look the same on the wire and neither is an error.
//!
//! The field lists come from a sweep of every `wpa_msg*` emission site in
//! hostap `2_12-bp-510-g24c033de`, with the `wpa_ctrl.h` macros resolved -
//! the format string of an event usually *begins* with one, so reading the
//! literals alone finds nothing. Where one name is written in several forms,
//! the view carries the union of their fields and each accessor answers
//! `None` for the forms that omit it.
//!
//! Events whose payload is positional, prose, or a keyword-led choice of
//! shapes have no view here: [`Event::params`](crate::event::Event::params)
//! is the honest answer for those.

use crate::error::ParseError;
use crate::event::{Fields, Variables, View};
use crate::ssid::Ssid;

/// One accessor, in the spelling its kind calls for.
macro_rules! view_field {
    ($(#[$meta:meta])* $name:ident, text, $key:literal) => {
        $(#[$meta])*
        pub fn $name(&self) -> Option<&'a str> {
            self.0.get($key)
        }
    };
    ($(#[$meta:meta])* $name:ident, num($ty:ty), $key:literal) => {
        $(#[$meta])*
        pub fn $name(&self) -> Option<$ty> {
            self.0.get($key).and_then(|value| value.trim_end_matches(',').parse().ok())
        }
    };
    ($(#[$meta:meta])* $name:ident, hex($ty:ty), $key:literal) => {
        $(#[$meta])*
        pub fn $name(&self) -> Option<$ty> {
            let value = self.0.get($key)?;
            let digits = value.trim_end_matches(',');
            let digits = digits.strip_prefix("0x").unwrap_or(digits);
            <$ty>::from_str_radix(digits, 16).ok()
        }
    };
    ($(#[$meta:meta])* $name:ident, ssid, $key:literal) => {
        $(#[$meta])*
        pub fn $name(&self) -> Result<Option<Ssid>, ParseError> {
            self.0
                .get($key)
                .map(|value| {
                    Ssid::from_printf(value).map_err(|source| ParseError::Ssid {
                        key: $key.to_owned(),
                        source,
                    })
                })
                .transpose()
        }
    };
    ($(#[$meta:meta])* $name:ident, set, $key:literal) => {
        $(#[$meta])*
        pub fn $name(&self) -> bool {
            self.0.get($key) == Some("1")
        }
    };
    ($(#[$meta:meta])* $name:ident, flag, $key:literal) => {
        $(#[$meta])*
        pub fn $name(&self) -> bool {
            self.0.has($key)
        }
    };
}

/// One accessor over a token read by position.
macro_rules! field_at {
    ($(#[$meta:meta])* $name:ident, text, $index:literal) => {
        $(#[$meta])*
        pub fn $name(&self) -> Option<&'a str> {
            self.0.get($index)
        }
    };
    ($(#[$meta:meta])* $name:ident, num($ty:ty), $index:literal) => {
        $(#[$meta])*
        pub fn $name(&self) -> Option<$ty> {
            self.0.get($index).and_then(|value| value.parse().ok())
        }
    };
    ($(#[$meta:meta])* $name:ident, hex($ty:ty), $index:literal) => {
        $(#[$meta])*
        pub fn $name(&self) -> Option<$ty> {
            let value = self.0.get($index)?;
            let digits = value.strip_prefix("0x").unwrap_or(value);
            <$ty>::from_str_radix(digits, 16).ok()
        }
    };
    ($(#[$meta:meta])* $name:ident, ssid, $index:literal) => {
        $(#[$meta])*
        pub fn $name(&self) -> Result<Option<Ssid>, ParseError> {
            self.0
                .get($index)
                .map(|value| {
                    Ssid::from_printf(value).map_err(|source| ParseError::Ssid {
                        key: stringify!($name).to_owned(),
                        source,
                    })
                })
                .transpose()
        }
    };
}

/// Emit a view per event whose payload is a list rather than pairs.
///
/// Position *is* the contract for these: the daemon writes the tokens in
/// one order and names none of them, so a field is the nth token and a
/// reader that counted wrong gets another field's value rather than an
/// error. The index is written out for that reason - it is the whole of
/// what the daemon promised.
macro_rules! listed {
    ($(
        $(#[$meta:meta])*
        $type:ident($wire:literal) {
            $(
                $(#[$field:meta])*
                $name:ident: $kind:ident $(($ty:ty))? = $index:literal,
            )*
        }
    )*) => {
        $(
            $(#[$meta])*
            #[derive(Debug, Clone, Copy, PartialEq, Eq)]
            pub struct $type<'a>(Fields<'a>);

            impl<'a> View<'a> for $type<'a> {
                const NAME: &'static str = $wire;

                fn from_payload(payload: &'a str) -> Self {
                    $type(Fields(payload))
                }
            }

            impl<'a> $type<'a> {
                /// The payload's tokens, for one this view does not name.
                pub fn fields(&self) -> Fields<'a> {
                    self.0
                }

                /// Whatever pairs the payload carries after its listed
                /// tokens. Empty for most of these events; the few that
                /// append optional fields name them here.
                pub fn variables(&self) -> Variables<'a> {
                    Variables(self.0.as_str())
                }

                $(
                    field_at!($(#[$field])* $name, $kind $(($ty))?, $index);
                )*
            }
        )*
    };
}

/// Emit a payload type: the newtype over [`Variables`] and its accessors.
///
/// Separate from [`views`] because not every payload is a whole event: the
/// events written in several shapes carry one of these inside a variant,
/// where the name has already been matched and there is nothing for a
/// [`View`] impl to check.
macro_rules! payloads {
    ($(
        $(#[$meta:meta])*
        $type:ident {
            $(
                $(#[$field:meta])*
                $name:ident: $kind:ident $(($ty:ty))? = $key:literal,
            )*
        }
    )*) => {
        $(
            $(#[$meta])*
            #[derive(Debug, Clone, Copy, PartialEq, Eq)]
            pub struct $type<'a>(Variables<'a>);

            impl<'a> From<Variables<'a>> for $type<'a> {
                fn from(variables: Variables<'a>) -> Self {
                    $type(variables)
                }
            }

            impl<'a> $type<'a> {
                /// The payload as it arrived, for a field this view has no
                /// accessor for - a daemon newer than this crate, or one of
                /// the forms where a numeric field is written as a word.
                pub fn variables(&self) -> Variables<'a> {
                    self.0
                }

                $(
                    view_field!($(#[$field])* $name, $kind $(($ty))?, $key);
                )*
            }
        )*
    };
}

/// Emit a view per event: a payload type, plus the [`View`] impl that
/// checks the name before building one.
macro_rules! views {
    ($(
        $(#[$meta:meta])*
        $type:ident($wire:literal) { $($body:tt)* }
    )*) => {
        $(
            payloads! { $(#[$meta])* $type { $($body)* } }

            impl<'a> View<'a> for $type<'a> {
                const NAME: &'static str = $wire;

                fn from_payload(payload: &'a str) -> Self {
                    $type(Variables(payload))
                }
            }
        )*
    };
}

views! {
    /// `ACS-COMPLETED`: automatic channel selection picked one.
    AcsCompleted("ACS-COMPLETED") {
        /// The frequency chosen, in MHz.
        freq: num(u32) = "freq",
        /// The channel chosen.
        channel: num(u32) = "channel",
    }

    /// `ANQP-QUERY-DONE`: an ANQP query finished, well or badly.
    AnqpQueryDone("ANQP-QUERY-DONE") {
        /// The AP that was asked.
        addr: text = "addr",
        /// `SUCCESS`, or the reason it was not.
        result: text = "result",
    }

    /// `AP-CSA-FINISHED`: the channel switch announced earlier has happened.
    ApCsaFinished("AP-CSA-FINISHED") {
        /// The frequency now in use, in MHz.
        freq: num(u32) = "freq",
        /// Whether the new channel is a DFS one.
        dfs: set = "dfs",
    }

    /// `AP-MGMT-FRAME-RECEIVED`: a management frame, as a hexdump.
    ApMgmtFrameReceived("AP-MGMT-FRAME-RECEIVED") {
        /// The frame, hex-encoded.
        buf: text = "buf",
    }

    /// `CTRL-EVENT-ASSOC-REJECT`: the AP refused the association.
    ///
    /// `status_code` is the 802.11 status, and `0` where the association
    /// timed out rather than being answered - which is what
    /// [`AssocReject::timed_out`] distinguishes. It arrives as a bare word,
    /// not a pair, so only a whole-token check sees it.
    AssocReject("CTRL-EVENT-ASSOC-REJECT") {
        /// The AP that refused, absent where none was reached.
        bssid: text = "bssid",
        /// The 802.11 status code.
        status_code: num(u16) = "status_code",
        /// True where no answer came at all.
        timed_out: flag = "timeout",
        /// A driver-specific reason, where the driver gave one.
        qca_driver_reason: text = "qca_driver_reason",
    }

    /// `CTRL-EVENT-AVOID-FREQ`: the driver asked for frequencies to be left
    /// alone.
    AvoidFreq("CTRL-EVENT-AVOID-FREQ") {
        /// Ranges in the `start-end,start-end` spelling `SET` takes back.
        ranges: text = "ranges",
    }

    /// `CTRL-EVENT-DO-ROAM`: the daemon has decided to roam.
    ///
    /// The `cur_` fields describe the association being left and the `sel_`
    /// fields the one being taken. `CTRL-EVENT-SKIP-ROAM` carries the same
    /// fields for the decision not to move - the two are written by one
    /// call, chosen by a ternary.
    DoRoam("CTRL-EVENT-DO-ROAM") {
        /// The current AP.
        cur_bssid: text = "cur_bssid",
        /// Its frequency, in MHz.
        cur_freq: num(u32) = "cur_freq",
        /// Its signal level, in dBm.
        cur_level: num(i32) = "cur_level",
        /// Its estimated throughput.
        cur_est: num(i32) = "cur_est",
        /// The candidate AP.
        sel_bssid: text = "sel_bssid",
        /// Its frequency, in MHz.
        sel_freq: num(u32) = "sel_freq",
        /// Its signal level, in dBm.
        sel_level: num(i32) = "sel_level",
        /// Its estimated throughput.
        sel_est: num(i32) = "sel_est",
    }

    /// `CTRL-EVENT-SKIP-ROAM`: the daemon considered roaming and stayed.
    ///
    /// The same fields as [`DoRoam`], for the other branch of the same
    /// decision.
    SkipRoam("CTRL-EVENT-SKIP-ROAM") {
        /// The current AP.
        cur_bssid: text = "cur_bssid",
        /// Its frequency, in MHz.
        cur_freq: num(u32) = "cur_freq",
        /// Its signal level, in dBm.
        cur_level: num(i32) = "cur_level",
        /// Its estimated throughput.
        cur_est: num(i32) = "cur_est",
        /// The candidate that was not taken.
        sel_bssid: text = "sel_bssid",
        /// Its frequency, in MHz.
        sel_freq: num(u32) = "sel_freq",
        /// Its signal level, in dBm.
        sel_level: num(i32) = "sel_level",
        /// Its estimated throughput.
        sel_est: num(i32) = "sel_est",
    }

    /// `CTRL-EVENT-EAP-PEER-CERT`: one certificate of the server's chain.
    ///
    /// Emitted once per certificate as the chain is validated, deepest
    /// last. `subject` is single-quoted on the wire and can carry spaces.
    EapPeerCert("CTRL-EVENT-EAP-PEER-CERT") {
        /// How far up the chain, 0 being the server's own certificate.
        depth: num(u32) = "depth",
        /// The subject name, quotes stripped.
        subject: text = "subject",
        /// The certificate itself, hex-encoded, where the configuration
        /// asked for it.
        cert: text = "cert",
        /// A hash of the certificate, where one was computed.
        hash: text = "hash",
        /// The Trust Override Domain policy the certificate carries, `1` or
        /// `2`, absent where it carries none.
        tod: num(u8) = "tod",
    }

    /// `CTRL-EVENT-EAP-STATUS`: where the EAP exchange has got to.
    EapStatus("CTRL-EVENT-EAP-STATUS") {
        /// The phase, as the daemon names it.
        status: text = "status",
        /// What it was doing, where it said.
        parameter: text = "parameter",
    }

    /// `CTRL-EVENT-EAP-TLS-CERT-ERROR`: a certificate in the chain was
    /// rejected.
    EapTlsCertError("CTRL-EVENT-EAP-TLS-CERT-ERROR") {
        /// The TLS alert or library reason code.
        reason: num(i32) = "reason",
        /// How far up the chain the bad certificate was.
        depth: num(u32) = "depth",
        /// Its subject name.
        subject: text = "subject",
        /// What was wrong with it, in the library's words.
        err: text = "err",
    }

    /// `CTRL-EVENT-FREQ-CONFLICT`: a network was disabled for wanting a
    /// frequency another interface already holds.
    FreqConflict("CTRL-EVENT-FREQ-CONFLICT") {
        /// The network that lost.
        id: num(u32) = "id",
    }

    /// `CTRL-EVENT-LINK-CHANNEL-SWITCH`: one link of a multi-link
    /// association moved.
    LinkChannelSwitch("CTRL-EVENT-LINK-CHANNEL-SWITCH") {
        /// The frequency now in use, in MHz.
        freq: num(u32) = "freq",
        /// Which link moved.
        link_id: num(u8) = "link_id",
        /// Whether HT is on.
        ht_enabled: set = "ht_enabled",
        /// The secondary channel offset.
        ch_offset: num(i32) = "ch_offset",
        /// The channel width, as the daemon spells it.
        ch_width: text = "ch_width",
        /// The first centre frequency, in MHz.
        cf1: num(u32) = "cf1",
        /// The second centre frequency, for the widths that have one.
        cf2: num(u32) = "cf2",
    }

    /// `CTRL-EVENT-LINK-RECONFIG`: the set of usable links changed.
    LinkReconfig("CTRL-EVENT-LINK-RECONFIG") {
        /// A bitmap of the links still up, written in hex.
        valid_links: hex(u16) = "valid_links",
    }

    /// `CTRL-EVENT-LINK-STA-ADDED`: a link was added to the association.
    LinkStaAdded("CTRL-EVENT-LINK-STA-ADDED") {
        /// The link's own address.
        sta: text = "sta",
        /// Which link.
        link_id: num(u8) = "link_id",
    }

    /// `CTRL-EVENT-LINK-STA-REMOVED`: a link left the association.
    LinkStaRemoved("CTRL-EVENT-LINK-STA-REMOVED") {
        /// The link's own address.
        sta: text = "sta",
        /// Which link.
        link_id: num(u8) = "link_id",
    }

    /// `CTRL-EVENT-REGDOM-CHANGE`: the regulatory domain moved.
    RegdomChange("CTRL-EVENT-REGDOM-CHANGE") {
        /// What prompted it - `CORE`, `USER`, `DRIVER`, `COUNTRY_IE`.
        init: text = "init",
        /// The scope of the change - `WORLD`, `COUNTRY`, `CUSTOM`,
        /// `INTERSECTION`.
        type_: text = "type",
        /// The two-letter country, where the change named one.
        alpha2: text = "alpha2",
    }

    /// `CTRL-EVENT-SCAN-FAILED`: the scan request was refused.
    ScanFailed("CTRL-EVENT-SCAN-FAILED") {
        /// The driver's error, negative.
        ret: num(i32) = "ret",
        /// True where the daemon means to try again by itself.
        retry: set = "retry",
    }

    /// `CTRL-EVENT-SCS-RESULT`: the AP answered a stream classification
    /// request.
    ///
    /// `status_code` is a number where the AP answered and a word -
    /// `timedout`, `response_not_received` - where it did not, so the typed
    /// accessor answers `None` for those and
    /// [`ScsResult::variables`] has the text.
    ScsResult("CTRL-EVENT-SCS-RESULT") {
        /// The AP that answered.
        bssid: text = "bssid",
        /// Which request, as `SCS` numbered it.
        scsid: num(u32) = "SCSID",
        /// The 802.11 status, where one came back.
        status_code: num(u16) = "status_code",
    }

    /// `CTRL-EVENT-SIGNAL-CHANGE`: the signal crossed a threshold set by
    /// `SIGNAL_MONITOR`.
    SignalChange("CTRL-EVENT-SIGNAL-CHANGE") {
        /// Whether the signal is now above the threshold or below it.
        above: set = "above",
        /// The current level, in dBm.
        signal: num(i32) = "signal",
        /// The current noise floor, in dBm.
        noise: num(i32) = "noise",
        /// The current transmit rate.
        txrate: num(u64) = "txrate",
    }

    /// `CTRL-EVENT-SSID-REENABLED`: a network the daemon had given up on is
    /// back in the running.
    SsidReenabled("CTRL-EVENT-SSID-REENABLED") {
        /// The network id, as `LIST_NETWORKS` spells it.
        id: num(u32) = "id",
        /// The name as the octet string it is, printf-escaping undone.
        ssid: ssid = "ssid",
    }

    /// `CTRL-EVENT-STATE-CHANGE`: the supplicant state machine moved.
    StateChange("CTRL-EVENT-STATE-CHANGE") {
        /// The network being worked on, `-1` where there is none.
        id: num(i32) = "id",
        /// The new state, as `wpa_states` numbers it.
        state: num(u8) = "state",
        /// The AP, where one is selected.
        bssid: text = "BSSID",
        /// The network name. Written without quotes here, unlike the events
        /// that spell it `ssid=`.
        ssid: text = "SSID",
    }

    /// `CTRL-EVENT-SUBNET-STATUS-UPDATE`: whether the subnet survived a
    /// roam.
    SubnetStatusUpdate("CTRL-EVENT-SUBNET-STATUS-UPDATE") {
        /// 0 unknown, 1 unchanged, 2 changed.
        status: num(u8) = "status",
    }

    /// `DFS-NEW-CHANNEL`: radar handling picked a new channel.
    DfsNewChannel("DFS-NEW-CHANNEL") {
        /// The frequency chosen, in MHz.
        freq: num(u32) = "freq",
        /// The channel chosen.
        chan: num(u32) = "chan",
        /// The secondary channel, 0 where there is none.
        sec_chan: num(i32) = "sec_chan",
    }
}

views! {
    /// `DPP-AUTH-DIRECTION`: whether the authentication was mutual.
    DppAuthDirection("DPP-AUTH-DIRECTION") {
        /// True where both sides authenticated each other.
        mutual: set = "mutual",
    }

    /// `DPP-AUTH-SUCCESS`: the DPP authentication exchange completed.
    DppAuthSuccess("DPP-AUTH-SUCCESS") {
        /// True where this side started it.
        init: set = "init",
        /// A hash of the public key, where one was carried.
        pkhash: text = "pkhash",
        /// This side's bootstrapping id.
        own: num(u32) = "own",
        /// The peer's bootstrapping id.
        peer: num(u32) = "peer",
    }

    /// `DPP-CHIRP-RX`: a presence announcement arrived.
    DppChirpRx("DPP-CHIRP-RX") {
        /// The bootstrapping id the hash matched, or `-1` where nothing
        /// did.
        ///
        /// Signed because the daemon writes `id=%d` and passes -1 for a
        /// hash it does not hold - a device announcing itself to someone
        /// who has never been told its identity. The event fires either
        /// way, and only the id tells the two apart.
        id: num(i32) = "id",
        /// Who sent it.
        src: text = "src",
        /// Where it was heard, in MHz.
        freq: num(u32) = "freq",
        /// The bootstrapping key hash it carried.
        hash: text = "hash",
    }

    /// `DPP-CONF-NEEDED`: an enrollee is asking to be configured.
    DppConfNeeded("DPP-CONF-NEEDED") {
        /// The peer's bootstrapping id.
        peer: num(u32) = "peer",
        /// Who asked, where the exchange knew.
        src: text = "src",
        /// The role asked for - `sta` or `ap`.
        net_role: text = "net_role",
        /// The name the enrollee gave for itself.
        name: text = "name",
        /// The operating classes it supports.
        opclass: text = "opclass",
        /// Its MUD URL, where it gave one.
        mud_url: text = "mud_url",
    }

    /// `DPP-CONF-SENT`: a configuration object went to the enrollee.
    ///
    /// The status is written under two spellings by different callers, so
    /// both accessors exist and one of them answers.
    DppConfSent("DPP-CONF-SENT") {
        /// The status carried in the configuration response.
        conf_resp_status: num(i32) = "conf_resp_status",
        /// The same status, as the other writer spells it.
        conf_status: num(i32) = "conf_status",
        /// True where the configurator will wait for the enrollee to report
        /// whether it connected.
        wait_conn_status: set = "wait_conn_status",
    }

    /// `DPP-CSR`: the enrollee sent a certificate signing request.
    DppCsr("DPP-CSR") {
        /// The peer's bootstrapping id.
        peer: num(u32) = "peer",
        /// The request itself, base64.
        csr: text = "csr",
    }

    /// `DPP-INTRO`: a network introduction exchange, successful or not.
    ///
    /// Either `status` or `fail` is present, never both: a protocol status
    /// where the peer answered, a word where the exchange could not get
    /// that far.
    DppIntro("DPP-INTRO") {
        /// The peer.
        peer: text = "peer",
        /// The DPP status, where the exchange produced one.
        status: num(u32) = "status",
        /// Why it did not, in the daemon's words - `missing_connector`,
        /// `transaction_id_mismatch` and the rest.
        fail: text = "fail",
        /// The protocol version, where it was carried.
        version: num(u32) = "version",
    }

    /// `DPP-NOT-COMPATIBLE`: the two sides' roles do not fit.
    DppNotCompatible("DPP-NOT-COMPATIBLE") {
        /// The initiator's capabilities, hex.
        initiator_capabilities: hex(u8) = "i-capab",
        /// The responder's capabilities, hex.
        responder_capabilities: hex(u8) = "r-capab",
    }

    /// `DPP-PKEX-T-LIMIT`: too many failed PKEX attempts; the code is burnt.
    DppPkexTLimit("DPP-PKEX-T-LIMIT") {
        /// The bootstrapping id, always 0 as written.
        id: num(u32) = "id",
    }

    /// `DPP-RX`: a DPP frame arrived.
    DppRx("DPP-RX") {
        /// Who sent it.
        src: text = "src",
        /// Where it was heard, in MHz.
        freq: num(u32) = "freq",
        /// The DPP frame type.
        type_: num(u32) = "type",
        /// Why it was dropped, where it was.
        ignore: text = "ignore",
    }

        /// `DPP-TX`: a DPP frame went out.
    ///
    /// `dst` names the peer - the address a monitor keys an exchange on -
    /// and `type` is the frame number in DPP's public-action vocabulary: 11
    /// a Configuration Result, 12 a Connection Status, 18 a PKEX Exchange
    /// Request.
    DppTx("DPP-TX") {
        /// Who it went to.
        dst: text = "dst",
        /// On what frequency, in MHz.
        freq: num(u32) = "freq",
        /// The DPP frame type.
        type_: num(u32) = "type",
        /// The send status, where the driver reported one here.
        status: num(i32) = "status",
    }

    /// `DPP-TX-STATUS`: what became of a frame sent earlier.
    ///
    /// See [`DppTxStatus::acknowledged`] for the question most callers are
    /// actually asking.
    DppTxStatus("DPP-TX-STATUS") {
        /// Who it was for.
        dst: text = "dst",
        /// On what frequency, in MHz.
        freq: num(u32) = "freq",
        /// `SUCCESS`, `no-ACK` or `FAILED`, as the daemon spells them.
        result: text = "result",
    }

    /// `FILS-HLP-RX`: a higher-layer packet rode in on a FILS association.
    FilsHlpRx("FILS-HLP-RX") {
        /// The destination in the encapsulated frame.
        dst: text = "dst",
        /// Its source.
        src: text = "src",
        /// The frame, hex-encoded.
        frame: text = "frame",
    }

    /// `GAS-QUERY-START`: a GAS query went out.
    GasQueryStart("GAS-QUERY-START") {
        /// The AP being asked.
        addr: text = "addr",
        /// The token that ties the answer to this question.
        dialog_token: num(u32) = "dialog_token",
        /// The frequency it went out on, in MHz.
        freq: num(u32) = "freq",
    }

    /// `GAS-QUERY-DONE`: a GAS query finished.
    GasQueryDone("GAS-QUERY-DONE") {
        /// The AP that was asked.
        addr: text = "addr",
        /// The token from the matching `GAS-QUERY-START`.
        dialog_token: num(u32) = "dialog_token",
        /// The frequency, in MHz.
        freq: num(u32) = "freq",
        /// The GAS status code.
        status_code: num(u16) = "status_code",
        /// `SUCCESS`, or why not.
        result: text = "result",
    }

    /// `GAS-RESPONSE-INFO`: a GAS response arrived and is ready to fetch.
    GasResponseInfo("GAS-RESPONSE-INFO") {
        /// Who answered.
        addr: text = "addr",
        /// The token from the matching query.
        dialog_token: num(i32) = "dialog_token",
        /// The GAS status code.
        status_code: num(i32) = "status_code",
        /// How many bytes the response holds.
        resp_len: num(i32) = "resp_len",
    }

    /// `MBO-CELL-PREFERENCE`: the AP said what it thinks of cellular.
    MboCellPreference("MBO-CELL-PREFERENCE") {
        /// 0 to avoid cellular, 1 no preference, 255 to prefer it.
        preference: num(u8) = "preference",
    }

    /// `MBO-TRANSITION-REASON`: why the AP wants the station to move.
    MboTransitionReason("MBO-TRANSITION-REASON") {
        /// The MBO transition reason code.
        reason: num(u8) = "reason",
    }

    /// `MESH-SAE-AUTH-BLOCKED`: a mesh peer is locked out after failing SAE.
    MeshSaeAuthBlocked("MESH-SAE-AUTH-BLOCKED") {
        /// The peer.
        addr: text = "addr",
        /// For how long, in seconds.
        duration: num(u32) = "duration",
    }

    /// `MESH-SAE-AUTH-FAILURE`: SAE with a mesh peer failed.
    MeshSaeAuthFailure("MESH-SAE-AUTH-FAILURE") {
        /// The peer.
        addr: text = "addr",
    }

    /// `OCV-FAILURE`: operating channel validation rejected a frame.
    OcvFailure("OCV-FAILURE") {
        /// Who sent it.
        addr: text = "addr",
        /// Which frame, as the daemon names it - `eapol-key-m2`,
        /// `ft-assoc`, `saquery-req` and the rest.
        frame: text = "frame",
        /// What was wrong with the channel information.
        error: text = "error",
    }

    /// `RRM-NEIGHBOR-REP-RECEIVED`: one row of a neighbour report.
    RrmNeighborRepReceived("RRM-NEIGHBOR-REP-RECEIVED") {
        /// The neighbour.
        bssid: text = "bssid",
        /// The BSSID information field, hex.
        info: hex(u32) = "info",
        /// Its operating class.
        op_class: num(u8) = "op_class",
        /// Its channel.
        chan: num(u8) = "chan",
        /// Its PHY type.
        phy_type: num(u8) = "phy_type",
        /// Location configuration information, where the report carried it.
        lci: text = "lci",
        /// Civic location, where the report carried it.
        civic: text = "civic",
    }

    /// `TSPEC-ADDED`: a traffic stream was admitted.
    TspecAdded("TSPEC-ADDED") {
        /// The traffic stream id.
        tsid: num(u8) = "tsid",
        /// The station it belongs to.
        addr: text = "addr",
        /// The medium time granted.
        admitted_time: num(u32) = "admitted_time",
    }

    /// `TSPEC-REMOVED`: a traffic stream was torn down.
    TspecRemoved("TSPEC-REMOVED") {
        /// The traffic stream id.
        tsid: num(u8) = "tsid",
        /// The station it belonged to.
        addr: text = "addr",
    }

    /// `TSPEC-REQ-FAILED`: a traffic stream request was refused.
    TspecReqFailed("TSPEC-REQ-FAILED") {
        /// The traffic stream id that was asked for.
        tsid: num(u8) = "tsid",
    }

    /// `WDS-STA-INTERFACE-ADDED`: a 4-address station got its own interface.
    WdsStaInterfaceAdded("WDS-STA-INTERFACE-ADDED") {
        /// The interface created for it.
        ifname: text = "ifname",
        /// The station.
        sta_addr: text = "sta_addr",
    }

    /// `WDS-STA-INTERFACE-REMOVED`: that interface has gone.
    WdsStaInterfaceRemoved("WDS-STA-INTERFACE-REMOVED") {
        /// The interface removed.
        ifname: text = "ifname",
        /// The station it belonged to.
        sta_addr: text = "sta_addr",
    }

    /// `WPS-ER-AP-SET-SEL-REG`: an external registrar changed its selected
    /// registrar state on an AP.
    WpsErApSetSelReg("WPS-ER-AP-SET-SEL-REG") {
        /// The AP's UUID.
        uuid: text = "uuid",
        /// `START`, `DONE` or `FAILED`.
        state: text = "state",
        /// Whether a registrar is selected.
        sel_reg: set = "sel_reg",
        /// The device password id in force.
        dev_passwd_id: num(u16) = "dev_passwd_id",
        /// The configuration methods offered, hex.
        sel_reg_config_methods: hex(u16) = "sel_reg_config_methods",
    }

    /// `WPS-ER-AP-SETTINGS`: the credentials read back from an AP.
    WpsErApSettings("WPS-ER-AP-SETTINGS") {
        /// The AP's UUID.
        uuid: text = "uuid",
        /// The network name, hex-encoded here rather than quoted.
        ssid: text = "ssid",
        /// The authentication types, hex.
        auth_type: hex(u16) = "auth_type",
        /// The encryption types, hex.
        encr_type: hex(u16) = "encr_type",
        /// The network key, hex-encoded.
        key: text = "key",
    }
}

views! {
    /// `NAN-BOOTSTRAP-REQUEST`: a peer wants to start a pairing bootstrap.
    NanBootstrapRequest("NAN-BOOTSTRAP-REQUEST") {
        /// The peer's NAN management address.
        peer_nmi: text = "peer_nmi",
        /// The bootstrapping methods offered, hex.
        pbm: hex(u16) = "pbm",
        /// The local handle for this exchange.
        handle: num(i32) = "handle",
        /// The instance id the requestor used.
        requestor_instance_id: num(u32) = "requestor_instance_id",
        /// The name the peer offers for pairing, where it gave one.
        pairing_name: text = "pairingName",
        /// Its model name.
        model_name: text = "modelName",
        /// Its vendor.
        vendor_name: text = "vendorName",
        /// The locale those names are in.
        locale: text = "locale",
    }

    /// `NAN-BOOTSTRAP-SUCCESS`: the bootstrap finished.
    NanBootstrapSuccess("NAN-BOOTSTRAP-SUCCESS") {
        /// The peer's NAN management address.
        peer_nmi: text = "peer_nmi",
        /// The bootstrapping method used, hex.
        pbm: hex(u16) = "pbm",
        /// The local handle for this exchange.
        handle: num(i32) = "handle",
        /// The instance id the requestor used.
        requestor_instance_id: num(u32) = "requestor_instance_id",
    }

    /// `NAN-BOOTSTRAP-FAILURE`: it did not.
    NanBootstrapFailure("NAN-BOOTSTRAP-FAILURE") {
        /// The peer's NAN management address.
        peer_nmi: text = "peer_nmi",
        /// The bootstrapping method attempted, hex.
        pbm: hex(u16) = "pbm",
        /// Why it failed.
        reason: num(u32) = "reason",
        /// The local handle for this exchange.
        handle: num(i32) = "handle",
        /// The instance id the requestor used.
        requestor_instance_id: num(u32) = "requestor_instance_id",
    }

    /// `NAN-CHAN-EVACUATION`: the cluster is leaving a channel.
    NanChanEvacuation("NAN-CHAN-EVACUATION") {
        /// Which availability map.
        map_id: num(u32) = "map_id",
        /// The frequency being vacated, in MHz.
        freq: num(u32) = "freq",
    }

    /// `NAN-CLUSTER-JOIN`: this device joined a NAN cluster.
    NanClusterJoin("NAN-CLUSTER-JOIN") {
        /// The cluster's id, an address.
        cluster_id: text = "cluster_id",
        /// True where this device started the cluster rather than joined an
        /// existing one. `new=` on the wire.
        new_cluster: set = "new",
    }

    /// `NAN-DISCOVERY-RESULT`: a subscribe matched a publisher.
    NanDiscoveryResult("NAN-DISCOVERY-RESULT") {
        /// The subscribe this answers.
        subscribe_id: num(u32) = "subscribe_id",
        /// The publisher's instance id.
        publish_id: num(u32) = "publish_id",
        /// The publisher.
        address: text = "address",
        /// Whether further service discovery is offered.
        fsd: set = "fsd",
        /// Whether that discovery goes over GAS.
        fsd_gas: set = "fsd_gas",
        /// The service protocol type.
        srv_proto_type: num(u8) = "srv_proto_type",
        /// Service-specific information, hex-encoded.
        ssi: text = "ssi",
        /// Whether the publisher supports pairing setup.
        pairing_setup_supp: set = "pairing_setup_supp",
        /// Whether it supports caching the pairing identity key.
        npk_nik_caching_supp: set = "npk_nik_caching_supp",
        /// The bootstrapping methods it offers, hex.
        pbm: hex(u16) = "pbm",
        /// Its cipher suites.
        cipher_suites: text = "cipher_suites",
        /// A PMKID, where one was carried.
        pmkid: text = "pmkid",
        /// True where the match came by way of a proxy rather than direct.
        proxied: flag = "proxied",
        /// The name the peer offers for pairing.
        pairing_name: text = "pairingName",
        /// Its model name.
        model_name: text = "modelName",
        /// Its vendor.
        vendor_name: text = "vendorName",
        /// The locale those names are in.
        locale: text = "locale",
    }

    /// `NAN-NDP-REQUEST`: a peer asks for a data path.
    NanNdpRequest("NAN-NDP-REQUEST") {
        /// The peer's NAN management address.
        peer_nmi: text = "peer_nmi",
        /// The initiator's data interface address.
        init_ndi: text = "init_ndi",
        /// The data path id.
        ndp_id: num(u32) = "ndp_id",
        /// The publish instance it belongs to.
        publish_inst_id: num(u32) = "publish_inst_id",
        /// Service-specific information, hex-encoded.
        ssi: text = "ssi",
        /// The cipher suite id.
        csid: num(u32) = "csid",
    }

    /// `NAN-NDP-COUNTER-REQUEST`: the peer countered with its own terms.
    NanNdpCounterRequest("NAN-NDP-COUNTER-REQUEST") {
        /// The peer's NAN management address.
        peer_nmi: text = "peer_nmi",
        /// The initiator's data interface address.
        init_ndi: text = "init_ndi",
        /// The data path id.
        ndp_id: num(u32) = "ndp_id",
        /// Service-specific information, hex-encoded.
        ssi: text = "ssi",
    }

    /// `NAN-NDP-CONNECTED`: the data path is up.
    NanNdpConnected("NAN-NDP-CONNECTED") {
        /// The peer's NAN management address.
        peer: text = "peer",
        /// The data path id.
        ndp_id: num(u32) = "ndp_id",
        /// This side's data interface address.
        local_ndi: text = "local_ndi",
        /// The peer's.
        peer_ndi: text = "peer_ndi",
        /// Service-specific information, hex-encoded.
        ssi: text = "ssi",
        /// The interface the data path runs on.
        interface_id: text = "interface_id",
    }

    /// `NAN-NDP-DISCONNECTED`: the data path is down.
    ///
    /// `locally_generated` is written with a trailing comma by the daemon,
    /// which the numeric accessors strip.
    NanNdpDisconnected("NAN-NDP-DISCONNECTED") {
        /// The peer's NAN management address.
        peer: text = "peer",
        /// The data path id.
        ndp_id: num(u32) = "ndp_id",
        /// This side's data interface address.
        local_ndi: text = "local_ndi",
        /// The peer's.
        peer_ndi: text = "peer_ndi",
        /// Why it ended.
        reason: num(u32) = "reason",
        /// Whether this side ended it.
        locally_generated: num(u8) = "locally_generated",
        /// Whether it ended in failure rather than by request.
        failure: num(u8) = "failure",
    }

    /// `NAN-NIK-RECEIVED`: a peer's pairing identity key arrived.
    NanNikReceived("NAN-NIK-RECEIVED") {
        /// The identity key, hex.
        nik: text = "nik",
        /// The cipher version it belongs to.
        cipher_version: num(u32) = "cipher_version",
        /// The key management in use.
        akmp: text = "akmp",
        /// The pairwise key, hex.
        pmk: text = "pmk",
        /// How long it is good for, in seconds.
        lifetime: num(u32) = "lifetime",
        /// The identity it belongs to.
        identity_id: num(u32) = "identity_id",
    }

    /// `NAN-PAIRING-REQUEST`: a peer wants to pair.
    NanPairingRequest("NAN-PAIRING-REQUEST") {
        /// The peer's NAN management address.
        peer_nmi: text = "peer_nmi",
        /// The cipher suite id.
        csid: num(u32) = "csid",
        /// The instance id it used.
        instance_id: num(u32) = "instance_id",
        /// The key management proposed.
        key_mgmt: text = "key_mgmt",
        /// Whether this is a verification of an existing pairing rather than
        /// a new one.
        verify: set = "verify",
    }

    /// `NAN-PAIRING-STATUS`: how a pairing attempt ended.
    ///
    /// `akmp` is written with a trailing comma, which the numeric accessors
    /// strip and the text ones do not - the value is
    /// [`Variables::get`](crate::event::Variables::get)'s to hand back as it
    /// arrived.
    NanPairingStatus("NAN-PAIRING-STATUS") {
        /// The peer.
        addr: text = "addr",
        /// The key management used, with the daemon's trailing comma.
        akmp: text = "akmp",
        /// The cipher.
        cipher: text = "cipher",
        /// The outcome.
        status: text = "status",
        /// A pairwise key for the data path, where one was established.
        nd_pmk: text = "nd_pmk",
        /// The name the peer offers for pairing.
        pairing_name: text = "pairingName",
        /// Its model name.
        model_name: text = "modelName",
        /// Its vendor.
        vendor_name: text = "vendorName",
        /// The locale those names are in.
        locale: text = "locale",
    }

    /// `NAN-PEER-SCHEDULE-CHANGED`: a peer moved its availability.
    NanPeerScheduleChanged("NAN-PEER-SCHEDULE-CHANGED") {
        /// The peer's NAN management address.
        peer_nmi: text = "peer_nmi",
    }

    /// `NAN-PUBLISH-TERMINATED`: a publish stopped.
    NanPublishTerminated("NAN-PUBLISH-TERMINATED") {
        /// Which publish.
        publish_id: num(u32) = "publish_id",
        /// Why - `timeout`, `user-request` and the rest.
        reason: text = "reason",
    }

    /// `NAN-SUBSCRIBE-TERMINATED`: a subscribe stopped.
    NanSubscribeTerminated("NAN-SUBSCRIBE-TERMINATED") {
        /// Which subscribe.
        subscribe_id: num(u32) = "subscribe_id",
        /// Why.
        reason: text = "reason",
    }

    /// `NAN-RECEIVE`: a follow-up message arrived.
    NanReceive("NAN-RECEIVE") {
        /// The local instance it was addressed to.
        id: num(u32) = "id",
        /// The peer's instance id.
        peer_instance_id: num(u32) = "peer_instance_id",
        /// The peer.
        address: text = "address",
        /// The message, hex-encoded.
        ssi: text = "ssi",
    }

    /// `NAN-REPLIED`: a publish answered a subscriber.
    NanReplied("NAN-REPLIED") {
        /// The publish that answered.
        publish_id: num(u32) = "publish_id",
        /// Who it answered.
        address: text = "address",
        /// The subscribe being answered.
        subscribe_id: num(u32) = "subscribe_id",
        /// The service protocol type.
        srv_proto_type: num(u8) = "srv_proto_type",
        /// Service-specific information, hex-encoded.
        ssi: text = "ssi",
    }

    /// `NAN-SCHEDULE-UPDATE-DONE`: an availability change took effect.
    NanScheduleUpdateDone("NAN-SCHEDULE-UPDATE-DONE") {
        /// How it went.
        status: text = "status",
    }

    /// `NAN-STOPPED`: NAN was switched off on an interface.
    NanStopped("NAN-STOPPED") {
        /// Which interface.
        ifname: text = "ifname",
    }

    /// `NAN-TRANSMIT-STATUS`: what became of a follow-up message.
    NanTransmitStatus("NAN-TRANSMIT-STATUS") {
        /// The cookie from the command that sent it.
        cookie: num(u32) = "cookie",
        /// Whether the peer acknowledged it.
        acked: set = "acked",
    }

    /// `P2P-FALLBACK-TO-GO-NEG`: joining failed, so group owner negotiation
    /// will be tried instead.
    P2pFallbackToGoNeg("P2P-FALLBACK-TO-GO-NEG") {
        /// Why joining did not work - `GO-not-found`, `PD-failed`,
        /// `join-failed`, `no-ACK-to-PD-Req`, `peer-not-running-GO`.
        reason: text = "reason",
    }

    /// `P2P-GO-NEG-SUCCESS`: group owner negotiation settled.
    P2pGoNegSuccess("P2P-GO-NEG-SUCCESS") {
        /// Which side this device ended up on - `GO` or `client`.
        role: text = "role",
        /// The operating frequency, in MHz.
        freq: num(u32) = "freq",
        /// Whether 40 MHz was agreed.
        ht40: set = "ht40",
        /// The peer's device address.
        peer_dev: text = "peer_dev",
        /// Its interface address.
        peer_iface: text = "peer_iface",
        /// The WPS method that will provision the group.
        wps_method: text = "wps_method",
    }

    /// `P2P-PERSISTENT-PSK-FAIL`: a persistent group's key could not be
    /// stored.
    P2pPersistentPskFail("P2P-PERSISTENT-PSK-FAIL") {
        /// The network the key belonged to.
        id: num(u32) = "id",
    }

    /// `P2P-PRESENCE-RESPONSE`: a group owner answered a presence request.
    P2pPresenceResponse("P2P-PRESENCE-RESPONSE") {
        /// The group owner.
        src: text = "src",
        /// Whether the request was granted.
        status: num(u8) = "status",
        /// The notice of absence schedule, hex-encoded.
        noa: text = "noa",
    }

    /// `P2P-PROV-DISC-FAILURE`: provision discovery got no usable answer.
    ///
    /// `status` is a number where the peer answered and `N/A` where it did
    /// not, so the accessor is `None` for the second case.
    P2pProvDiscFailure("P2P-PROV-DISC-FAILURE") {
        /// The peer.
        p2p_dev_addr: text = "p2p_dev_addr",
        /// The status, where one came back.
        status: num(u8) = "status",
        /// The advertisement id, hex, for a P2PS exchange.
        adv_id: hex(u32) = "adv_id",
        /// The deferred session response, where one was carried.
        deferred_session_resp: text = "deferred_session_resp",
    }

    /// `P2P-NFC-BOTH-GO`: both devices are already group owners, so NFC
    /// cannot join them.
    P2pNfcBothGo("P2P-NFC-BOTH-GO") {
        /// The peer.
        peer: text = "peer",
    }

    /// `P2P-NFC-WHILE-CLIENT`: the peer is a client of another group.
    P2pNfcWhileClient("P2P-NFC-WHILE-CLIENT") {
        /// The peer.
        peer: text = "peer",
    }

    /// `P2P-NFC-PEER-CLIENT`: the peer can be joined as a client of its
    /// group.
    P2pNfcPeerClient("P2P-NFC-PEER-CLIENT") {
        /// The peer.
        peer: text = "peer",
        /// The group's frequency, in MHz.
        freq: num(u32) = "freq",
        /// The group owner's device address.
        go_dev_addr: text = "go_dev_addr",
        /// The group's name, printf-escaping undone.
        ssid: ssid = "ssid",
    }

    /// `PR-PEER-FOUND`: a proximity ranging peer was discovered.
    PrPeerFound("PR-PEER-FOUND") {
        /// The peer.
        peer_addr: text = "peer_addr",
        /// The PASN types it supports, hex.
        pasn_type: hex(u8) = "pasn_type",
        /// The name it gave.
        name: text = "name",
        /// Whether EDCA-based ranging is supported.
        edca: set = "edca",
        /// As the initiating station.
        edca_ista: set = "edca_ista",
        /// As the responding station.
        edca_rsta: set = "edca_rsta",
        /// Whether non-trigger-based ranging is supported.
        ntb: set = "ntb",
        /// As the initiating station.
        ntb_ista: set = "ntb_ista",
        /// As the responding station.
        ntb_rsta: set = "ntb_rsta",
        /// Whether secure LTF is supported.
        secure_ltf: set = "secure_ltf",
        /// Whether the peer supports 6 GHz.
        six_ghz: set = "6ghz",
        /// Where it was heard, in MHz.
        freq: num(u32) = "freq",
        /// Whether its device identity key is valid.
        dik_valid: set = "dik_valid",
    }

    /// `PR-PEER-MEASUREMENT`: one ranging measurement came back.
    PrPeerMeasurement("PR-PEER-MEASUREMENT") {
        /// The peer measured.
        addr: text = "addr",
        /// The measurement status.
        status: num(u8) = "status",
        /// Which burst this is.
        burst_index: num(u32) = "burst_index",
        /// True where the burst failed.
        fail: set = "fail",
        /// Why it failed.
        fail_reason: num(u32) = "fail_reason",
    }

    /// `PR-PASN-NEGOTIATION-STARTED`: a secure ranging handshake began.
    PrPasnNegotiationStarted("PR-PASN-NEGOTIATION-STARTED") {
        /// The peer.
        peer_addr: text = "peer_addr",
        /// This side's role.
        role: num(u8) = "role",
        /// The ranging protocol.
        protocol: num(u8) = "protocol",
    }

    /// `PR-RANGING-PARAMS`: the terms a ranging session settled on.
    PrRangingParams("PR-RANGING-PARAMS") {
        /// This device.
        dev_addr: text = "dev_addr",
        /// The peer.
        peer_addr: text = "peer_addr",
        /// This side's role.
        role: num(u8) = "role",
        /// The ranging protocol.
        protocol: num(u8) = "protocol",
        /// The frequency, in MHz.
        freq: num(u32) = "freq",
        /// The channel.
        channel: num(u32) = "channel",
        /// The bandwidth.
        bw: num(u32) = "bw",
        /// The format and bandwidth code.
        format_bw: num(u32) = "format_bw",
    }

    /// `PR-RANGING-COMPLETE`: a ranging session finished.
    PrRangingComplete("PR-RANGING-COMPLETE") {
        /// The cookie from the command that started it.
        cookie: num(u64) = "cookie",
    }

    /// `PR-RANGING-TERMINATED`: a ranging session stopped early.
    PrRangingTerminated("PR-RANGING-TERMINATED") {
        /// Why.
        reason: num(u32) = "reason",
    }
}

views! {
    /// `CTRL-EVENT-DISCONNECTED`: the association ended.
    ///
    /// The wire carries `bssid=` and `reason=`, and `locally_generated=1`
    /// only when this side ended it - so
    /// [`Disconnected::locally_generated`] is a plain bool, absence meaning
    /// the AP's doing.
    Disconnected("CTRL-EVENT-DISCONNECTED") {
        /// The AP that was left.
        bssid: text = "bssid",
        /// The 802.11 reason code.
        reason: num(u16) = "reason",
        /// True when this side ended the association rather than the AP.
        locally_generated: set = "locally_generated",
    }

    /// `CTRL-EVENT-SSID-TEMP-DISABLED`: the daemon has given up on a
    /// network.
    ///
    /// The event that says why joining failed, emitted when the daemon
    /// stops trying rather than once per attempt. `reason=WRONG_KEY` is the
    /// wrong-passphrase signal a joining UI wants, and `auth_failures` tells
    /// one fat-fingered attempt from a systematically refused association.
    SsidTempDisabled("CTRL-EVENT-SSID-TEMP-DISABLED") {
        /// The network id, as `LIST_NETWORKS` spells it.
        id: num(u32) = "id",
        /// The name as the octet string it is. The value arrives quoted and
        /// printf-escaped; this undoes both.
        ssid: ssid = "ssid",
        /// Failed attempts before the daemon gave up.
        auth_failures: num(u32) = "auth_failures",
        /// How long it stays disabled, in seconds.
        duration: num(i32) = "duration",
        /// Why, as the daemon spells it: `WRONG_KEY`, `AUTH_FAILED`,
        /// `CONN_FAILED` or `NO_PSK_AVAILABLE`.
        reason: text = "reason",
    }
}

views! {
    /// `CTRL-EVENT-CHANNEL-SWITCH`: the association's channel moved.
    ChannelSwitch("CTRL-EVENT-CHANNEL-SWITCH") {
        /// The frequency now in use, in MHz.
        freq: num(u32) = "freq",
        /// Whether HT is on.
        ht_enabled: set = "ht_enabled",
        /// The secondary channel offset.
        ch_offset: num(i32) = "ch_offset",
        /// The channel width, as the daemon spells it.
        ch_width: text = "ch_width",
        /// The first centre frequency, in MHz.
        cf1: num(u32) = "cf1",
        /// The second, for the widths that have one.
        cf2: num(u32) = "cf2",
        /// Whether the first segment is a DFS channel.
        is_dfs0: set = "is_dfs0",
        /// Whether the new channel is a DFS one.
        dfs: set = "dfs",
        /// The punctured sub-channels, hex.
        puncturing_bitmap: hex(u16) = "puncturing_bitmap",
    }

    /// `CTRL-EVENT-STARTED-CHANNEL-SWITCH`: the move was announced and has
    /// not happened yet.
    ///
    /// The same fields as [`ChannelSwitch`], written by the same call.
    StartedChannelSwitch("CTRL-EVENT-STARTED-CHANNEL-SWITCH") {
        /// The frequency being moved to, in MHz.
        freq: num(u32) = "freq",
        /// Whether HT is on.
        ht_enabled: set = "ht_enabled",
        /// The secondary channel offset.
        ch_offset: num(i32) = "ch_offset",
        /// The channel width, as the daemon spells it.
        ch_width: text = "ch_width",
        /// The first centre frequency, in MHz.
        cf1: num(u32) = "cf1",
        /// The second, for the widths that have one.
        cf2: num(u32) = "cf2",
        /// Whether the first segment is a DFS channel.
        is_dfs0: set = "is_dfs0",
        /// Whether the new channel is a DFS one.
        dfs: set = "dfs",
        /// The punctured sub-channels, hex.
        puncturing_bitmap: hex(u16) = "puncturing_bitmap",
    }

    /// `MESH-GROUP-STARTED`: a mesh was joined or created.
    MeshGroupStarted("MESH-GROUP-STARTED") {
        /// The mesh id, printf-escaping undone.
        ssid: ssid = "ssid",
        /// The network it was configured as.
        id: num(u32) = "id",
    }

    /// `P2P-DEVICE-LOST`: a peer stopped answering discovery.
    P2pDeviceLost("P2P-DEVICE-LOST") {
        /// The peer's device address.
        p2p_dev_addr: text = "p2p_dev_addr",
    }

    /// `P2P-GO-NEG-FAILURE`: group owner negotiation did not settle.
    P2pGoNegFailure("P2P-GO-NEG-FAILURE") {
        /// The P2P status code.
        status: num(i32) = "status",
    }

    /// `CTRL-EVENT-SCAN-STARTED`: a scan began.
    ///
    /// `id=` only where the driver gave the scan one, so the daemon writes
    /// this event bare more often than not.
    ScanStarted("CTRL-EVENT-SCAN-STARTED") {
        /// The scan's id, where the driver supplied one.
        id: num(u32) = "id",
    }

    /// `CTRL-EVENT-SCAN-RESULTS`: a scan's results are ready to fetch.
    ScanResults("CTRL-EVENT-SCAN-RESULTS") {
        /// The scan's id, where the driver supplied one.
        id: num(u32) = "id",
    }

    /// `DPP-CONF-REQ-RX`: an enrollee's configuration request arrived.
    DppConfReqRx("DPP-CONF-REQ-RX") {
        /// Who sent it, where the exchange knew.
        src: text = "src",
    }

    /// `P2P-GROUP-FORMATION-FAILURE`: forming a group failed.
    P2pGroupFormationFailure("P2P-GROUP-FORMATION-FAILURE") {
        /// Why, where the daemon named a reason - only `FREQ_CONFLICT` so
        /// far.
        reason: text = "reason",
    }

    /// `RX-PROBE-REQUEST`: a station probed for a network.
    RxProbeRequest("RX-PROBE-REQUEST") {
        /// The station.
        sa: text = "sa",
        /// Its signal level, in dBm.
        signal: num(i32) = "signal",
    }

    /// `WPS-M2D`: the registrar refused the enrollee at M2.
    WpsM2d("WPS-M2D") {
        /// Which password the registrar expected.
        dev_password_id: num(u16) = "dev_password_id",
        /// What it objected to.
        config_error: num(u16) = "config_error",
    }

    /// `WPS-FAIL`: the WPS exchange failed.
    ///
    /// The reason, where there is one, is followed by the same reason in
    /// words and in brackets - which is prose, not a field, and is left in
    /// [`WpsFail::variables`].
    WpsFail("WPS-FAIL") {
        /// The message number it failed at.
        msg: num(u16) = "msg",
        /// The WPS configuration error.
        config_error: num(u16) = "config_error",
        /// The error reason, where one was carried.
        reason: num(u16) = "reason",
    }

    /// `CTRL-EVENT-EAP-PROPOSED-METHOD`: the server proposed an EAP method.
    EapProposedMethod("CTRL-EVENT-EAP-PROPOSED-METHOD") {
        /// The vendor, where the method is a vendor-specific one.
        vendor: num(u32) = "vendor",
        /// The method number.
        method: num(u32) = "method",
        /// True where this side refused it. `-> NAK` on the wire, which is
        /// two bare words rather than a field.
        nak: flag = "NAK",
    }

    /// `CTRL-EVENT-MSCS-RESULT`: the AP answered a stream classification
    /// setup.
    MscsResult("CTRL-EVENT-MSCS-RESULT") {
        /// The AP that answered.
        bssid: text = "bssid",
        /// The 802.11 status code.
        status_code: num(u16) = "status_code",
        /// True where the AP changed the terms rather than taking them, in
        /// which case the fields below say to what. `change` is a bare word.
        change: flag = "change",
        /// The user priorities the AP will classify.
        up_bitmap: num(u8) = "up_bitmap",
        /// The highest user priority it will assign.
        up_limit: num(u8) = "up_limit",
        /// How long a stream may be idle, in seconds.
        stream_timeout: num(u32) = "stream_timeout",
    }

    /// `P2P-INVITATION-RECEIVED`: a peer invited this device to a group.
    P2pInvitationReceived("P2P-INVITATION-RECEIVED") {
        /// Who sent the invitation.
        sa: text = "sa",
        /// The persistent group it names, where it names one.
        persistent: num(u32) = "persistent",
        /// The group's frequency, in MHz.
        freq: num(u32) = "freq",
        /// The group owner's device address.
        go_dev_addr: text = "go_dev_addr",
        /// The group's BSSID.
        bssid: text = "bssid",
        /// True where the invitation names a persistent group this device
        /// does not have. `unknown-network` is a bare word.
        unknown_network: flag = "unknown-network",
    }

    /// `P2P-INVITATION-ACCEPTED`: a peer accepted an invitation.
    P2pInvitationAccepted("P2P-INVITATION-ACCEPTED") {
        /// Who accepted.
        sa: text = "sa",
        /// The persistent group, where the invitation named one.
        persistent: num(u32) = "persistent",
        /// The group's frequency, in MHz.
        freq: num(u32) = "freq",
        /// The group's name, printf-escaping undone.
        ssid: ssid = "ssid",
        /// The group owner's device address.
        go_dev_addr: text = "go_dev_addr",
        /// The group's BSSID.
        bssid: text = "bssid",
    }
}

payloads! {
    /// What `DFS-CAC-COMPLETED` carries when the channel is this
    /// interface's own.
    CacCompletedFields {
        /// Whether the availability check finished cleanly.
        success: set = "success",
        /// The channel checked, in MHz.
        freq: num(u32) = "freq",
        /// Whether HT is on.
        ht_enabled: set = "ht_enabled",
        /// The secondary channel offset.
        chan_offset: num(i32) = "chan_offset",
        /// The channel width.
        chan_width: num(u32) = "chan_width",
        /// The first centre frequency, in MHz.
        cf1: num(u32) = "cf1",
        /// The second, for the widths that have one.
        cf2: num(u32) = "cf2",
        /// Whether the check ended because radar was seen.
        radar_detected: set = "radar_detected",
    }

    /// What `DFS-CAC-START` carries when the channel is this interface's
    /// own.
    CacStartFields {
        /// The channel being checked, in MHz.
        freq: num(u32) = "freq",
        /// Its channel number.
        chan: num(u32) = "chan",
        /// The secondary channel offset.
        chan_offset: num(i32) = "chan_offset",
        /// The channel width.
        width: num(u32) = "width",
        /// The first segment's centre channel.
        seg0: num(u32) = "seg0",
        /// The second segment's.
        seg1: num(u32) = "seg1",
        /// How long the check will take. Written with a trailing `s` for
        /// seconds, which the numeric accessor does not read - see
        /// [`CacStartFields::variables`] for the text.
        cac_time: num(u32) = "cac_time",
    }

    /// What the radar and NOP events carry when the channel is this
    /// interface's own.
    ///
    /// `DFS-RADAR-DETECTED`, `DFS-NOP-FINISHED` and `DFS-PRE-CAC-EXPIRED`
    /// are written by one call each with the same fields.
    DfsChannel {
        /// The channel, in MHz.
        freq: num(u32) = "freq",
        /// Whether HT is on.
        ht_enabled: set = "ht_enabled",
        /// The secondary channel offset.
        chan_offset: num(i32) = "chan_offset",
        /// The channel width.
        chan_width: num(u32) = "chan_width",
        /// The first centre frequency, in MHz.
        cf1: num(u32) = "cf1",
        /// The second, for the widths that have one.
        cf2: num(u32) = "cf2",
    }
}

/// What the daemon says when it saw a channel it is not on.
const OUT_OF_RANGE: &str = "Ignoring since";

/// One of the five DFS events, naming what it carries.
///
/// A marker rather than a payload, because three of the five - the radar
/// and NOP events - are written by calls with identical fields and share
/// [`DfsChannel`]. The name cannot live on the payload when three events
/// have the same one.
pub trait DfsEvent {
    /// The event name.
    const NAME: &'static str;

    /// What it carries where the channel is this interface's own.
    type Payload<'a>: From<Variables<'a>>;
}

/// A DFS event, in the two shapes `src/ap/dfs.c` writes it.
///
/// The daemon is told about channel events for the whole radio, and where
/// the channel is not one this interface has, it writes the *same event
/// name* with `Ignoring since freq=%d info is out of own range` in place of
/// the payload.
///
/// That text carries a `freq=` of its own, so a reader that went straight
/// to the variables would take the frequency being ignored for one being
/// reported - a radar detection on a channel this interface is not even on.
/// The two shapes are separate variants here so that reading cannot happen
/// by accident.
///
/// ```
/// use ctrl_iface::event::views::{Dfs, RadarDetected};
/// use ctrl_iface::event::{Event, View};
///
/// let event = Event::parse("<3>DFS-RADAR-DETECTED freq=5260 ht_enabled=1 chan_offset=0 chan_width=1 cf1=5270 cf2=0\n");
/// match Dfs::<RadarDetected>::from_event(&event)? {
///     Dfs::Own(radar) => assert_eq!(radar.freq(), Some(5260)),
///     Dfs::OutOfRange { .. } => unreachable!("this one is ours"),
/// }
/// # Ok::<(), ctrl_iface::ParseError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dfs<'a, E: DfsEvent> {
    /// The event, about a channel this interface has.
    Own(E::Payload<'a>),
    /// A channel outside this interface's range, named and let pass.
    OutOfRange {
        /// The frequency being ignored, in MHz. Not a channel this
        /// interface is on.
        freq: Option<u32>,
    },
}

impl<'a, E: DfsEvent> View<'a> for Dfs<'a, E> {
    const NAME: &'static str = E::NAME;

    fn from_payload(payload: &'a str) -> Self {
        let variables = Variables(payload);
        match variables.as_str().trim_start().starts_with(OUT_OF_RANGE) {
            true => Dfs::OutOfRange {
                freq: variables.get("freq").and_then(|value| value.parse().ok()),
            },
            false => Dfs::Own(E::Payload::from(variables)),
        }
    }
}

/// Declare a DFS event marker and what it carries.
macro_rules! dfs_events {
    ($( $(#[$meta:meta])* $marker:ident($wire:literal) -> $payload:ident; )*) => {
        $(
            $(#[$meta])*
            #[derive(Debug, Clone, Copy, PartialEq, Eq)]
            pub struct $marker;

            impl DfsEvent for $marker {
                const NAME: &'static str = $wire;
                type Payload<'a> = $payload<'a>;
            }
        )*
    };
}

dfs_events! {
    /// `DFS-CAC-COMPLETED`: a channel availability check finished.
    CacCompleted("DFS-CAC-COMPLETED") -> CacCompletedFields;
    /// `DFS-CAC-START`: a channel availability check began.
    CacStart("DFS-CAC-START") -> CacStartFields;
    /// `DFS-RADAR-DETECTED`: radar was seen on a channel.
    RadarDetected("DFS-RADAR-DETECTED") -> DfsChannel;
    /// `DFS-NOP-FINISHED`: a channel's non-occupancy period is over.
    NopFinished("DFS-NOP-FINISHED") -> DfsChannel;
    /// `DFS-PRE-CAC-EXPIRED`: a pre-CAC result has aged out.
    PreCacExpired("DFS-PRE-CAC-EXPIRED") -> DfsChannel;
}

payloads! {
    /// The policy `CTRL-EVENT-DSCP-POLICY add` describes.
    ///
    /// Everything after `ip_version=` is optional and says which traffic
    /// the policy matches; a policy with none matches everything.
    DscpAdd {
        /// The policy's id, which `remove` and `reject` name later.
        policy_id: num(u32) = "policy_id",
        /// The DSCP value to mark matching traffic with.
        dscp: num(u8) = "dscp",
        /// 4 or 6.
        ip_version: num(u8) = "ip_version",
        /// The source address it matches.
        src_ip: text = "src_ip",
        /// The destination address.
        dst_ip: text = "dst_ip",
        /// The source port.
        src_port: num(u16) = "src_port",
        /// The destination port.
        dst_port: num(u16) = "dst_port",
        /// The IP protocol number.
        protocol: num(u8) = "protocol",
        /// The bottom of a destination port range.
        start_port: num(u16) = "start_port",
        /// The top of it.
        end_port: num(u16) = "end_port",
        /// The domain name it matches.
        domain_name: text = "domain_name",
    }
}

/// Which end of a request the daemon is waiting on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// The daemon has begun waiting.
    Start,
    /// It has stopped.
    End,
}

/// `CTRL-EVENT-DSCP-POLICY`: what to do about a QoS policy the AP sent.
///
/// Eight shapes under one name, told apart by a leading keyword rather than
/// by a field - so the pairs after it mean nothing until the keyword is
/// read. `policy_id=3` means "add this policy" or "forget that policy"
/// depending on a word the payload's variables do not contain.
///
/// The caller is expected to act: the daemon reports what the AP asked for
/// and applies nothing itself, because which traffic to mark is policy and
/// this crate does not decide policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DscpPolicy<'a> {
    /// Install a policy.
    Add(DscpAdd<'a>),
    /// Forget one, by the id `add` gave it.
    Remove {
        /// Which policy.
        policy_id: Option<u32>,
    },
    /// The daemon could not build the policy the AP described, and said so
    /// rather than installing something else.
    Reject {
        /// Which policy.
        policy_id: Option<u32>,
    },
    /// Forget all of them.
    ClearAll,
    /// A run of policies follows, and these are its terms.
    RequestStart {
        /// True where the AP asked for the existing policies to go first.
        /// `clear_all` on the wire, a bare word.
        clear_all: bool,
        /// True where more requests follow this one. `more` on the wire.
        more: bool,
    },
    /// The run is over; every policy in it has been reported.
    RequestEnd,
    /// The daemon is waiting for the caller to finish acting, or has
    /// stopped waiting.
    RequestWait(Wait),
    /// A keyword this crate has never heard of, with the payload whole.
    Other(&'a str),
}

impl<'a> View<'a> for DscpPolicy<'a> {
    const NAME: &'static str = "CTRL-EVENT-DSCP-POLICY";

    fn from_payload(payload: &'a str) -> Self {
        let variables = Variables(payload);
        let rest = variables.as_str().trim();
        match variables.keyword() {
            Some("add") => DscpPolicy::Add(DscpAdd::from(variables)),
            Some("remove") => DscpPolicy::Remove {
                policy_id: variables.get("policy_id").and_then(|v| v.parse().ok()),
            },
            Some("reject") => DscpPolicy::Reject {
                policy_id: variables.get("policy_id").and_then(|v| v.parse().ok()),
            },
            Some("clear_all") => DscpPolicy::ClearAll,
            Some("request_start") => DscpPolicy::RequestStart {
                clear_all: variables.has("clear_all"),
                more: variables.has("more"),
            },
            Some("request_end") => DscpPolicy::RequestEnd,
            Some("request_wait") if variables.has("start") => DscpPolicy::RequestWait(Wait::Start),
            Some("request_wait") if variables.has("end") => DscpPolicy::RequestWait(Wait::End),
            _ => DscpPolicy::Other(rest),
        }
    }
}

/// `DPP-CONN-STATUS-RESULT`: what the enrollee reported about connecting.
///
/// Two shapes: the enrollee's own report, or the word `timeout` where it
/// never sent one. A `result=` of 0 means it connected, so an absent
/// result and a successful one are not the same answer and are not the
/// same variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DppConnStatusResult<'a> {
    /// The enrollee reported.
    Reported {
        /// The DPP connection status code, 0 for success.
        result: Option<i32>,
        /// The network it tried, where it named one.
        ssid: Option<&'a str>,
        /// The channels it tried.
        channel_list: Option<&'a str>,
    },
    /// It never did, and the configurator stopped waiting.
    Timeout,
}

impl<'a> View<'a> for DppConnStatusResult<'a> {
    const NAME: &'static str = "DPP-CONN-STATUS-RESULT";

    fn from_payload(payload: &'a str) -> Self {
        let variables = Variables(payload);
        match variables.as_str().trim() {
            "timeout" => DppConnStatusResult::Timeout,
            _ => DppConnStatusResult::Reported {
                result: variables.get("result").and_then(|v| v.parse().ok()),
                ssid: variables.get("ssid"),
                channel_list: variables.get("channel_list"),
            },
        }
    }
}

impl DppTxStatus<'_> {
    /// True where the peer acknowledged the frame.
    ///
    /// The question `result` is usually asked to answer, and the daemon
    /// spells the yes as `SUCCESS`.
    pub fn acknowledged(&self) -> bool {
        self.result() == Some("SUCCESS")
    }
}

listed! {
    /// `CTRL-EVENT-CONNECTED`: the association completed, keys and all.
    ///
    /// The payload is prose, `- Connection to <bssid> completed [id=N
    /// id_str=S]`, which the daemon also writes as `- connection to <bssid>
    /// completed (auth) [...]` when an authentication-only association
    /// finishes; the address is the fourth token in both, and the network id
    /// is inside the bracket, which is not a pair this crate can read.
    Connected("CTRL-EVENT-CONNECTED") {
        /// The AP associated with.
        bssid: text = 3,
    }

    /// `CTRL-EVENT-NETWORK-ADDED`: a network was configured.
    NetworkAdded("CTRL-EVENT-NETWORK-ADDED") {
        /// The network id, as `LIST_NETWORKS` spells it.
        id: num(u32) = 0,
    }

    /// `CTRL-EVENT-NETWORK-REMOVED`: a network was forgotten.
    NetworkRemoved("CTRL-EVENT-NETWORK-REMOVED") {
        /// The network id it had.
        id: num(u32) = 0,
    }

    /// `CRED-ADDED`: a Hotspot 2.0 credential was configured.
    CredAdded("CRED-ADDED") {
        /// The credential id, as `LIST_CREDS` spells it.
        id: num(u32) = 0,
    }

    /// `CRED-REMOVED`: one was forgotten.
    CredRemoved("CRED-REMOVED") {
        /// The credential id it had.
        id: num(u32) = 0,
    }

    /// `CRED-MODIFIED`: a field of one was set.
    CredModified("CRED-MODIFIED") {
        /// The credential.
        id: num(u32) = 0,
        /// Which field.
        field: text = 1,
    }

    /// `CTRL-EVENT-EAP-NOTIFICATION`: the server sent a notification.
    EapNotification("CTRL-EVENT-EAP-NOTIFICATION") {
        /// The text it sent. A single token only where it has no spaces -
        /// [`EapNotification::fields`] has the whole payload.
        message: text = 0,
    }

    /// `CTRL-EVENT-T2LM-UPDATE`: the traffic-to-link mapping changed.
    T2lmUpdate("CTRL-EVENT-T2LM-UPDATE") {
        /// The mapping, as the daemon prints it.
        mapping: text = 0,
    }

    /// `EAP-ERROR-CODE`: the server reported an error code.
    EapErrorCode("EAP-ERROR-CODE") {
        /// The code.
        code: num(i32) = 0,
    }

    /// `EXT-RADIO-WORK-START`: an external radio work item began.
    ExtRadioWorkStart("EXT-RADIO-WORK-START") {
        /// The work item's id, as `RADIO_WORK add` returned it.
        id: num(u32) = 0,
    }

    /// `EXT-RADIO-WORK-TIMEOUT`: one ran past its timeout.
    ExtRadioWorkTimeout("EXT-RADIO-WORK-TIMEOUT") {
        /// The work item's id.
        id: num(u32) = 0,
    }

    /// `MESH-GROUP-REMOVED`: a mesh interface left.
    MeshGroupRemoved("MESH-GROUP-REMOVED") {
        /// The interface.
        ifname: text = 0,
    }

    /// `P2P-INVITATION-RESULT`: what came of an invitation.
    P2pInvitationResult("P2P-INVITATION-RESULT") {
        /// `status=<n>` as one token - the daemon writes the pair itself,
        /// so [`P2pInvitationResult::variables`] reads it as a field too.
        status: text = 0,
    }

    /// `HS20-T-C-ACCEPTANCE`: the network wants terms and conditions
    /// accepted.
    Hs20TcAcceptance("HS20-T-C-ACCEPTANCE") {
        /// The URL to send the user to.
        url: text = 0,
    }

    /// `WPS-ER-AP-REMOVE`: an external registrar lost sight of an AP.
    WpsErApRemove("WPS-ER-AP-REMOVE") {
        /// The AP's UUID.
        uuid: text = 0,
    }

    /// `DPP-CONFIGURATOR-ID`: a configurator was created.
    DppConfiguratorId("DPP-CONFIGURATOR-ID") {
        /// Its id, for the commands that take one.
        id: num(u32) = 0,
    }

    /// `DPP-NETWORK-ID`: configuration produced a network.
    DppNetworkId("DPP-NETWORK-ID") {
        /// The network id, as `LIST_NETWORKS` spells it.
        id: num(u32) = 0,
    }

    /// `DPP-ENROLLEE-CAPABILITY`: what role the enrollee asked for.
    DppEnrolleeCapability("DPP-ENROLLEE-CAPABILITY") {
        /// The capability value.
        capability: num(u8) = 0,
    }

    /// `DPP-CONFOBJ-SSID-CHARSET`: how to read the configuration object's
    /// SSID.
    DppConfobjSsidCharset("DPP-CONFOBJ-SSID-CHARSET") {
        /// The IANA character set number.
        charset: num(u32) = 0,
    }

    /// `DPP-CONFOBJ-SSID`: the network name a configuration object names.
    DppConfobjSsid("DPP-CONFOBJ-SSID") {
        /// The name, printf-escaping undone.
        ssid: ssid = 0,
    }

    /// `DPP-CONFOBJ-PASS`: its passphrase.
    DppConfobjPass("DPP-CONFOBJ-PASS") {
        /// The passphrase, hex-encoded.
        passphrase: text = 0,
    }

    /// `DPP-CONFOBJ-PSK`: its pre-shared key.
    DppConfobjPsk("DPP-CONFOBJ-PSK") {
        /// The key, hex-encoded.
        psk: text = 0,
    }

    /// `DPP-CONFOBJ-AKM`: the key management it names.
    DppConfobjAkm("DPP-CONFOBJ-AKM") {
        /// The AKM, as DPP spells it.
        akm: text = 0,
    }

    /// `DPP-CONFOBJ-IDPASS`: the identity and password for a
    /// username-and-password configuration.
    DppConfobjIdpass("DPP-CONFOBJ-IDPASS") {
        /// Both, hex-encoded.
        idpass: text = 0,
    }

    /// `DPP-CONNECTOR`: the connector a configuration object carries.
    DppConnector("DPP-CONNECTOR") {
        /// The connector, base64.
        connector: text = 0,
    }

    /// `DPP-C-SIGN-KEY`: the configurator's signing key.
    DppCSignKey("DPP-C-SIGN-KEY") {
        /// The key, hex-encoded.
        key: text = 0,
    }

    /// `DPP-PP-KEY`: the privacy protection key.
    DppPpKey("DPP-PP-KEY") {
        /// The key, hex-encoded.
        key: text = 0,
    }

    /// `DPP-CACERT`: a CA certificate for an enterprise configuration.
    DppCacert("DPP-CACERT") {
        /// The certificate, base64.
        certificate: text = 0,
    }

    /// `DPP-CERTBAG`: the certificate bag for one.
    DppCertbag("DPP-CERTBAG") {
        /// The bag, base64.
        certbag: text = 0,
    }

    /// `DPP-MUD-URL`: the enrollee's MUD URL.
    DppMudUrl("DPP-MUD-URL") {
        /// The URL.
        url: text = 0,
    }

    /// `DPP-SERVER-NAME`: the server name an enterprise configuration
    /// expects.
    DppServerName("DPP-SERVER-NAME") {
        /// The name.
        name: text = 0,
    }

    /// `DPP-BAND-SUPPORT`: the bands the peer says it has.
    DppBandSupport("DPP-BAND-SUPPORT") {
        /// The operating classes, comma-separated.
        op_classes: text = 0,
    }

    /// `DPP-RESPONSE-PENDING`: the responder is not ready yet.
    DppResponsePending("DPP-RESPONSE-PENDING") {
        /// The bootstrapping key hash it is waiting on.
        hash: text = 0,
    }

    /// `DPP-SCAN-PEER-QR-CODE`: the peer's QR code needs scanning.
    DppScanPeerQrCode("DPP-SCAN-PEER-QR-CODE") {
        /// The bootstrapping key hash to look for.
        hash: text = 0,
    }

    /// `DPP-NET-ACCESS-KEY`: the network access key for a configuration.
    DppNetAccessKey("DPP-NET-ACCESS-KEY") {
        /// The key, hex-encoded.
        key: text = 0,
        /// When it expires, as seconds since the epoch, where the
        /// configuration set a lifetime.
        expiry: num(u64) = 1,
    }

    /// `CTRL-EVENT-BSS-ADDED`: a BSS entered the scan table.
    BssAdded("CTRL-EVENT-BSS-ADDED") {
        /// Its index in the table, which `BSS <n>` takes.
        id: num(u32) = 0,
        /// Its BSSID.
        bssid: text = 1,
    }

    /// `CTRL-EVENT-BSS-REMOVED`: one aged out of it.
    BssRemoved("CTRL-EVENT-BSS-REMOVED") {
        /// The index it had.
        id: num(u32) = 0,
        /// Its BSSID.
        bssid: text = 1,
    }

    /// `PMKSA-CACHE-ADDED`: an entry entered the PMKSA cache.
    PmksaCacheAdded("PMKSA-CACHE-ADDED") {
        /// The AP it is for.
        bssid: text = 0,
        /// The network it belongs to.
        network_id: num(i32) = 1,
    }

    /// `PMKSA-CACHE-REMOVED`: one left it.
    PmksaCacheRemoved("PMKSA-CACHE-REMOVED") {
        /// The AP it was for.
        bssid: text = 0,
        /// The network it belonged to.
        network_id: num(i32) = 1,
    }

    /// `STA-OPMODE-N_SS-CHANGED`: a station changed its spatial streams.
    StaOpmodeNSsChanged("STA-OPMODE-N_SS-CHANGED") {
        /// The station.
        address: text = 0,
        /// How many now.
        streams: num(u8) = 1,
    }

    /// `STA-OPMODE-MAX-BW-CHANGED`: a station changed its bandwidth.
    StaOpmodeMaxBwChanged("STA-OPMODE-MAX-BW-CHANGED") {
        /// The station.
        address: text = 0,
        /// The new bandwidth, as the daemon spells it.
        bandwidth: text = 1,
    }

    /// `STA-OPMODE-SMPS-MODE-CHANGED`: a station changed its spatial
    /// multiplexing power save mode.
    StaOpmodeSmpsModeChanged("STA-OPMODE-SMPS-MODE-CHANGED") {
        /// The station.
        address: text = 0,
        /// The new mode, as the daemon spells it.
        mode: text = 1,
    }

    /// `WFA-GEN-CAPAB`: a station's Wi-Fi Alliance generational capability.
    WfaGenCapab("WFA-GEN-CAPAB") {
        /// The station.
        address: text = 0,
        /// The capability, as the daemon spells it.
        capability: text = 1,
    }

    /// `WPS-REG-SUCCESS`: the registrar provisioned an enrollee.
    WpsRegSuccess("WPS-REG-SUCCESS") {
        /// The enrollee.
        address: text = 0,
        /// Its UUID.
        uuid: text = 1,
    }

    /// `WPS-ER-ENROLLEE-REMOVE`: an external registrar lost sight of an
    /// enrollee.
    WpsErEnrolleeRemove("WPS-ER-ENROLLEE-REMOVE") {
        /// Its UUID. Written first here, unlike `WPS-REG-SUCCESS`.
        uuid: text = 0,
        /// The enrollee.
        address: text = 1,
    }

    /// `RX-VENUE-URL`: one of the venue URLs an AP advertises.
    RxVenueUrl("RX-VENUE-URL") {
        /// Which one, counting from 1.
        number: num(u32) = 0,
        /// The URL.
        url: text = 1,
    }

    /// `COLOC-INTF-REQ`: an AP asked for a co-located interference report.
    ColocIntfReq("COLOC-INTF-REQ") {
        /// The dialog token to answer with.
        dialog_token: num(u32) = 0,
        /// How long automatic reporting should run, in seconds.
        auto_report: num(u32) = 1,
        /// The timeout for it.
        timeout: num(u32) = 2,
    }

    /// `COLOC-INTF-REPORT`: a station's report came back.
    ColocIntfReport("COLOC-INTF-REPORT") {
        /// The station.
        address: text = 0,
        /// The dialog token it answers.
        dialog_token: num(i32) = 1,
        /// The report elements, hex-encoded.
        elements: text = 2,
    }

    /// `BEACON-RESP-RX`: a beacon measurement report arrived.
    BeaconRespRx("BEACON-RESP-RX") {
        /// The station that measured.
        address: text = 0,
        /// The dialog token it answers.
        dialog_token: num(u32) = 1,
        /// The report mode, hex.
        report_mode: hex(u8) = 2,
        /// The report itself, hex-encoded.
        report: text = 3,
    }

    /// `LINK-MSR-RESP-RX`: a link measurement report arrived.
    LinkMsrRespRx("LINK-MSR-RESP-RX") {
        /// The station that measured.
        address: text = 0,
        /// The dialog token it answers.
        dialog_token: num(u32) = 1,
        /// The report, hex-encoded.
        report: text = 2,
    }

    /// `DPP-RELAY-NEEDS-CONTROLLER`: a relay has no controller for a peer.
    DppRelayNeedsController("DPP-RELAY-NEEDS-CONTROLLER") {
        /// The peer.
        address: text = 0,
        /// The frequency it was heard on, in MHz.
        freq: num(u32) = 1,
    }

    /// `ESS-DISASSOC-IMMINENT`: the whole ESS is going away.
    EssDisassocImminent("ESS-DISASSOC-IMMINENT") {
        /// The reason code.
        reason: num(i32) = 0,
        /// How long until it does, in TBTTs.
        duration: num(u32) = 1,
        /// A URL explaining why.
        url: text = 2,
    }

    /// `HS20-DEAUTH-IMMINENT-NOTICE`: the AP is about to deauthenticate.
    Hs20DeauthImminentNotice("HS20-DEAUTH-IMMINENT-NOTICE") {
        /// 0 for this BSS, 1 for the whole ESS.
        code: num(u8) = 0,
        /// How long the block lasts, in minutes.
        reauth_delay: num(u32) = 1,
        /// A URL explaining why.
        url: text = 2,
    }

    /// `TRANSITION-DISABLE`: the AP forbids falling back to weaker security.
    TransitionDisable("TRANSITION-DISABLE") {
        /// The bitmap of what is disabled, hex.
        bitmap: hex(u8) = 0,
    }

    /// `P2P-CROSS-CONNECT-ENABLE`: cross connection was set up.
    P2pCrossConnectEnable("P2P-CROSS-CONNECT-ENABLE") {
        /// The group interface being served.
        group: text = 0,
        /// The interface carrying the uplink.
        uplink: text = 1,
    }

    /// `P2P-CROSS-CONNECT-DISABLE`: it was torn down.
    P2pCrossConnectDisable("P2P-CROSS-CONNECT-DISABLE") {
        /// The group interface.
        group: text = 0,
        /// The interface that carried the uplink.
        uplink: text = 1,
    }

    /// `P2P-GROUP-REMOVED`: a group interface went away.
    P2pGroupRemoved("P2P-GROUP-REMOVED") {
        /// The interface.
        ifname: text = 0,
        /// Which side this device was - `GO` or `client`.
        role: text = 1,
    }
}

/// Emit a view whose whole payload is one station address.
macro_rules! station_events {
    ($( $(#[$meta:meta])* $type:ident($wire:literal); )*) => {
        listed! {
            $(
                $(#[$meta])*
                $type($wire) {
                    /// The station.
                    address: text = 0,
                }
            )*
        }
    };
}

station_events! {
    /// `AP-STA-DISCONNECTED`: a station left.
    ApStaDisconnected("AP-STA-DISCONNECTED");
    /// `AP-STA-POLL-OK`: a station answered a poll.
    ApStaPollOk("AP-STA-POLL-OK");
    /// `AP-STA-POSSIBLE-PSK-MISMATCH`: a station failed in the way a wrong
    /// passphrase looks.
    ApStaPossiblePskMismatch("AP-STA-POSSIBLE-PSK-MISMATCH");
    /// `AP-REJECTED-MAX-STA`: a station was turned away because the BSS is
    /// full.
    ApRejectedMaxSta("AP-REJECTED-MAX-STA");
    /// `AP-REJECTED-BLOCKED-STA`: a station was turned away by the ACL.
    ApRejectedBlockedSta("AP-REJECTED-BLOCKED-STA");
    /// `EAPOL-4WAY-HS-COMPLETED`: the authenticator's four-way handshake
    /// finished - the AP-side counterpart of `CTRL-EVENT-CONNECTED`.
    Eapol4wayHsCompleted("EAPOL-4WAY-HS-COMPLETED");
    /// `CTRL-EVENT-EAP-FAILURE2`: EAP failed, naming the peer.
    EapFailure2("CTRL-EVENT-EAP-FAILURE2");
    /// `CTRL-EVENT-EAP-SUCCESS2`: EAP succeeded, naming the peer.
    EapSuccess2("CTRL-EVENT-EAP-SUCCESS2");
    /// `CTRL-EVENT-EAP-RETRANSMIT`: an EAP frame was sent again.
    EapRetransmit("CTRL-EVENT-EAP-RETRANSMIT");
    /// `CTRL-EVENT-EAP-RETRANSMIT2`: the same, naming the peer.
    EapRetransmit2("CTRL-EVENT-EAP-RETRANSMIT2");
    /// `CTRL-EVENT-EAP-TIMEOUT-FAILURE`: EAP gave up waiting.
    EapTimeoutFailure("CTRL-EVENT-EAP-TIMEOUT-FAILURE");
    /// `CTRL-EVENT-EAP-TIMEOUT-FAILURE2`: the same, naming the peer.
    EapTimeoutFailure2("CTRL-EVENT-EAP-TIMEOUT-FAILURE2");
    /// `MESH-PEER-CONNECTED`: a mesh peer came up.
    MeshPeerConnected("MESH-PEER-CONNECTED");
    /// `MESH-PEER-DISCONNECTED`: one went away.
    MeshPeerDisconnected("MESH-PEER-DISCONNECTED");
    /// `IBSS-RSN-COMPLETED`: an IBSS peer finished its handshake.
    IbssRsnCompleted("IBSS-RSN-COMPLETED");
    /// `INTERWORKING-SELECTED`: a network was chosen by ANQP.
    InterworkingSelected("INTERWORKING-SELECTED");
    /// `INTERWORKING-ALREADY-CONNECTED`: the chosen network is the current
    /// one.
    InterworkingAlreadyConnected("INTERWORKING-ALREADY-CONNECTED");
    /// `HS20-T-C-FILTERING-ADD`: traffic is being filtered until terms are
    /// accepted.
    Hs20TcFilteringAdd("HS20-T-C-FILTERING-ADD");
    /// `HS20-T-C-FILTERING-REMOVE`: the filter is off.
    Hs20TcFilteringRemove("HS20-T-C-FILTERING-REMOVE");
}

listed! {
    /// `AP-STA-CONNECTED`: a station finished associating.
    ///
    /// The address is positional and everything after it is a pair, added
    /// only where the daemon has it (`src/ap/sta_info.c`): the accessors
    /// below read those, and [`ApStaConnected::variables`] has any a newer
    /// daemon adds.
    ApStaConnected("AP-STA-CONNECTED") {
        /// The station.
        address: text = 0,
    }

    /// `P2P-PROV-DISC-PBC-REQ`: a peer asked to provision by button.
    P2pProvDiscPbcReq("P2P-PROV-DISC-PBC-REQ") {
        /// The peer.
        address: text = 0,
    }

    /// `P2P-PROV-DISC-PBC-RESP`: a peer agreed to.
    P2pProvDiscPbcResp("P2P-PROV-DISC-PBC-RESP") {
        /// The peer.
        address: text = 0,
    }

    /// `P2P-PROV-DISC-ENTER-PIN`: the peer will display a PIN for this
    /// device to be told.
    P2pProvDiscEnterPin("P2P-PROV-DISC-ENTER-PIN") {
        /// The peer.
        address: text = 0,
    }

    /// `P2P-PROV-DISC-SHOW-PIN`: this device should display a PIN.
    P2pProvDiscShowPin("P2P-PROV-DISC-SHOW-PIN") {
        /// The peer.
        address: text = 0,
        /// The PIN to show, eight digits and zero-padded.
        pin: text = 1,
    }
}

/// The pairs `AP-STA-CONNECTED` appends after the address.
impl<'a> ApStaConnected<'a> {
    /// The station's IP address, where the daemon assigned one through P2P.
    pub fn ip_addr(&self) -> Option<&'a str> {
        self.variables().get("ip_addr")
    }

    /// Which configured key the station authenticated with.
    pub fn keyid(&self) -> Option<&'a str> {
        self.variables().get("keyid")
    }

    /// The DPP public key hash it authenticated with, hex.
    pub fn dpp_pkhash(&self) -> Option<&'a str> {
        self.variables().get("dpp_pkhash")
    }

    /// The VLAN it was put in, where it was put in one.
    pub fn vlanid(&self) -> Option<u32> {
        self.variables().get("vlanid").and_then(|v| v.parse().ok())
    }
}

/// The peer description every provision discovery event appends.
///
/// `wpas_prov_disc_req` builds one string and hands it to all four calls,
/// so the fields are the same for each and only the positional head
/// differs. `name=` is single-quoted on the wire and can carry spaces.
macro_rules! prov_disc_peer {
    ($($type:ident,)*) => {
        $(
            impl<'a> $type<'a> {
                /// The peer's P2P device address, which is not always the
                /// address the event leads with.
                pub fn p2p_dev_addr(&self) -> Option<&'a str> {
                    self.variables().get("p2p_dev_addr")
                }

                /// Its primary device type.
                pub fn pri_dev_type(&self) -> Option<&'a str> {
                    self.variables().get("pri_dev_type")
                }

                /// The name it gives for itself, quotes stripped.
                pub fn name(&self) -> Option<&'a str> {
                    self.variables().get("name")
                }

                /// The WPS configuration methods it supports, hex.
                pub fn config_methods(&self) -> Option<u16> {
                    hex_field(self.variables().get("config_methods"))
                }

                /// Its device capabilities, hex.
                pub fn dev_capab(&self) -> Option<u8> {
                    hex_field(self.variables().get("dev_capab"))
                }

                /// Its group capabilities, hex.
                pub fn group_capab(&self) -> Option<u8> {
                    hex_field(self.variables().get("group_capab"))
                }

                /// The group interface this concerns, where the exchange
                /// named one.
                pub fn group(&self) -> Option<&'a str> {
                    self.variables().get("group")
                }
            }
        )*
    };
}

prov_disc_peer!(
    P2pProvDiscPbcReq,
    P2pProvDiscPbcResp,
    P2pProvDiscEnterPin,
    P2pProvDiscShowPin,
);

/// Read a `0x`-prefixed value, as the daemon writes its bitfields.
fn hex_field<T: TryFrom<u64>>(value: Option<&str>) -> Option<T> {
    let value = value?;
    let digits = value.strip_prefix("0x").unwrap_or(value);
    T::try_from(u64::from_str_radix(digits, 16).ok()?).ok()
}
