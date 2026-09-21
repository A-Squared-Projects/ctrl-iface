//! The command list, and the machinery that turns it into methods.
//!
//! Every command appears once, here. Each driver passes its own emitter to
//! [`for_each_command`], so the blocking and tokio surfaces are generated from
//! one list rather than kept in step by hand - the failure mode that a
//! hundred-and-fifty-command protocol makes inevitable otherwise.
//!
//! The lifetime is passed in rather than named in the expansion, so the
//! output type a command names (`Status<'b>`) and the buffer it borrows are
//! the same lifetime by construction.

/// Apply `$emit` to every command, with `$lt` as the buffer's lifetime.
macro_rules! for_each_command {
    ($emit:ident, $lt:lifetime) => {
        $emit! { $lt =>
            /// Check the daemon is answering.
            ping() -> bool = Ping;

            /// The `STATUS` reply.
            status() -> Status<$lt> = GetStatus { verbose: false };

            /// The `STATUS-VERBOSE` reply, which carries rather more.
            status_verbose() -> Status<$lt> = GetStatus { verbose: true };

            /// The dot1x/dot11 MIB variables.
            mib() -> Vars<$lt> = GetMib;

            /// The current association's signal.
            ///
            /// Not associated is not a variable: the command answers `FAIL`,
            /// which parses to a block whose every accessor is `None`.
            signal_poll() -> SignalPoll<$lt> = GetSignalPoll;

            /// The PMKSA cache.
            pmksa() -> Pmksa<$lt> = GetPmksa;

            /// The latest scan results.
            ///
            /// Answered in one datagram, so a long list is cut short with no
            /// sign the rest exist - walk the BSS table where completeness
            /// matters.
            scan_results() -> ScanResults<$lt> = GetScanResults;

            /// Detailed results for one BSS.
            bss(selector: &str, mask: Option<BssMask>) -> Bss<$lt> =
                GetBss { selector, mask };

            /// Which interfaces this daemon is managing.
            ///
            /// Answered by the global control socket wpa_supplicant is given
            /// with `-g`.
            interfaces() -> Words<$lt> = GetInterfaces;

            /// What this build supports: `eap`, `pairwise`, `group`,
            /// `key_mgmt`, `proto`, `auth_alg`, `modes`, `channels`, `freq`.
            ///
            /// `strict` asks for only what is really supported, rather than
            /// everything the daemon knows how to name.
            capability(option: &str, strict: bool) -> Words<$lt> =
                GetCapability { option, strict };

            /// The configured networks, in one reply.
            ///
            /// Cut short like any other single datagram - walk them where
            /// completeness matters.
            list_networks() -> Networks<$lt> = ListNetworks::default();

            /// Create a new, empty, disabled network.
            add_network() -> NetworkId = AddNetwork;

            /// Read one network variable.
            get_network(id: NetworkId, variable: &str) -> &$lt str =
                GetNetwork { id, variable };

            /// Set one network variable.
            ///
            /// The value is used verbatim, quoting included: a string
            /// variable wants [`crate::ssid::quote`] around it, and a raw psk
            /// must stay unquoted or the daemon reads it as an over-long
            /// passphrase.
            set_network(id: NetworkId, variable: &str, value: &str) -> () =
                SetNetwork { id, variable, value };

            /// Set one global variable.
            set(variable: &str, value: &str) -> () = SetVariable { variable, value };

            /// One associated station, by address, or `None` if there is no
            /// such station.
            station(address: &str) -> Option<Station<$lt>> =
                GetStation(Which::Address(address));

            /// One P2P peer, by device address.
            p2p_peer(address: &str) -> Option<P2pPeer<$lt>> =
                GetP2pPeer(Which::Address(address));

            /// Ask the daemon to scan.
            scan() -> () = Ok_(String::from("SCAN"));

            /// Disconnect and stay disconnected until told otherwise.
            disconnect() -> () = Ok_(String::from("DISCONNECT"));

            /// Reconnect, if disconnected.
            reconnect() -> () = Ok_(String::from("RECONNECT"));

            /// Reassociate, whether or not currently associated.
            reassociate() -> () = Ok_(String::from("REASSOCIATE"));

            /// Re-read the configuration file.
            reconfigure() -> () = Ok_(String::from("RECONFIGURE"));

            /// Write the running configuration back to the file.
            save_config() -> () = Ok_(String::from("SAVE_CONFIG"));

            /// Ask the daemon to shut down.
            terminate() -> () = Ok_(String::from("TERMINATE"));

            /// IEEE 802.1X EAPOL state machine logon.
            logon() -> () = Ok_(String::from("LOGON"));

            /// IEEE 802.1X EAPOL state machine logoff.
            logoff() -> () = Ok_(String::from("LOGOFF"));

            /// Enable a configured network, leaving the others as they are.
            enable_network(id: NetworkId) -> () = Ok_(format!("ENABLE_NETWORK {id}"));

            /// Disable a configured network.
            disable_network(id: NetworkId) -> () = Ok_(format!("DISABLE_NETWORK {id}"));

            /// Select one network and disable the others.
            select_network(id: NetworkId) -> () = Ok_(format!("SELECT_NETWORK {id}"));

            /// Remove a configured network.
            remove_network(id: NetworkId) -> () = Ok_(format!("REMOVE_NETWORK {id}"));

            /// Remove every configured network.
            remove_all_networks() -> () = Ok_(String::from("REMOVE_NETWORK all"));

            /// Pin a network to one BSSID, or pass `any` to unpin it.
            set_network_bssid(id: NetworkId, bssid: &str) -> () =
                Ok_(format!("BSSID {id} {bssid}"));

            /// Start RSN pre-authentication with a BSSID.
            preauth(bssid: &str) -> () = Ok_(format!("PREAUTH {bssid}"));

            /// Set the daemon's debug verbosity.
            log_level(level: u8) -> () = Ok_(format!("LEVEL {level}"));

            /// Set the interface's scanning mode.
            ap_scan(mode: u8) -> () = Ok_(format!("AP_SCAN {mode}"));

            /// How many scans a BSS may go unseen before it is dropped.
            bss_expire_count(count: u32) -> () = Ok_(format!("BSS_EXPIRE_COUNT {count}"));
        }
    };
}
