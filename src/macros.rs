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
            ///
            /// Refused with `FAIL-BUSY` where one is already running, which
            /// is not a failure so much as an answer.
            scan() -> () = Ok_(String::from("SCAN"));

            /// Abort a scan already in progress.
            abort_scan() -> () = Ok_(String::from("ABORT_SCAN"));

            /// Copy one variable from one configured network to another.
            ///
            /// The daemon copies the value it holds, so a secret moves
            /// without this crate or its caller ever reading it.
            dup_network(request: $crate::command::DupNetwork<'_>) -> () = request;

            /// The configured credentials.
            ///
            /// Interworking and Hotspot 2.0: matched against what an AP
            /// advertises rather than against a name, which is why they are
            /// numbered separately from networks.
            list_creds() -> $crate::command::Creds<$lt> = $crate::command::ListCreds;

            /// Create a new, empty credential.
            add_cred() -> CredId = $crate::command::AddCred;

            /// Remove a credential.
            remove_cred(id: CredId) -> () = Ok_(format!("REMOVE_CRED {id}"));

            /// Remove every credential.
            remove_all_creds() -> () = Ok_(String::from("REMOVE_CRED all"));

            /// Set one credential variable.
            set_cred(request: $crate::command::SetCred<'_>) -> () = request;

            /// Read one credential variable.
            get_cred(id: CredId, variable: &str) -> &$lt str =
                $crate::command::GetCred { id, variable };

            /// Bring another interface under this daemon.
            ///
            /// A global command: send it to the socket wpa_supplicant was
            /// given with `-g`, not to a per-interface one.
            add_interface(request: $crate::command::AddInterface<'_>) -> () = request;

            /// Remove an interface from this daemon. Global, like the above.
            remove_interface(ifname: &str) -> () =
                Ok_(format!("INTERFACE_REMOVE {ifname}"));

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

            /// Enable every configured network and let the daemon choose.
            ///
            /// `SELECT_NETWORK any`, which clears each network's disabled
            /// flag *and* any temporary disable a failed authentication left
            /// on it. This is how a daemon left with nothing it may
            /// associate to is put right - the state a selected network that
            /// then failed leaves behind.
            select_any() -> () = Ok_(String::from("SELECT_NETWORK any"));

            /// Enable every configured network.
            ///
            /// Unlike [`select_any`](Self::select_any) this leaves a
            /// temporary disable in place, so a network that just failed
            /// authentication stays out until it expires.
            enable_all_networks() -> () = Ok_(String::from("ENABLE_NETWORK all"));

            /// Disable every configured network.
            disable_all_networks() -> () = Ok_(String::from("DISABLE_NETWORK all"));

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

            /// Start P2P device discovery.
            ///
            /// Without a duration it runs until stopped or until a connect
            /// ends it.
            p2p_find(request: $crate::p2p::Find) -> () = request;

            /// Stop discovery, or any other ongoing P2P operation.
            p2p_stop_find() -> () = $crate::p2p::stop_find();

            /// Start group formation with a discovered peer.
            ///
            /// The reply is the generated PIN where the method asked for one,
            /// and `OK` otherwise - the daemon's own behaviour rather than
            /// this crate's choice.
            p2p_connect(request: $crate::p2p::Connect<'_>) -> &$lt str = request;

            /// Listen-only state, for a number of seconds.
            p2p_listen(duration: Option<u32>) -> () = $crate::p2p::listen(duration);

            /// Set up a group owner without negotiating - an autonomous GO.
            p2p_group_add(request: $crate::p2p::GroupAdd) -> () = request;

            /// Terminate a group, by the group interface's name.
            p2p_group_remove(ifname: &str) -> () = $crate::p2p::group_remove(ifname);

            /// Ask a peer to show or accept a PIN.
            p2p_prov_disc(peer: &str, method: $crate::p2p::PinRole) -> () =
                $crate::p2p::prov_disc(peer, method);

            /// The group's passphrase, available only while acting as the
            /// group owner.
            p2p_get_passphrase() -> &$lt str = $crate::p2p::get_passphrase();

            /// Invite a peer to join a group, or restart a persistent one.
            p2p_invite(request: $crate::p2p::Invite<'_>) -> () = request;

            /// Reject a pending negotiation and block the peer from
            /// connecting or being discovered again.
            p2p_reject(peer: &str) -> () = $crate::p2p::reject(peer);

            /// Enable extended listen timing, or disable it with `None`.
            p2p_ext_listen(timing: Option<$crate::p2p::ListenTiming>) -> () =
                $crate::p2p::ExtListen(timing);

            /// Schedule a service discovery request, answering an identifier
            /// for the pending query.
            p2p_serv_disc_req(request: $crate::p2p::ServDiscReq<'_>) -> &$lt str = request;

            /// Cancel a pending query, by the identifier it answered with.
            p2p_serv_disc_cancel_req(query: &str) -> () =
                $crate::p2p::serv_disc_cancel_req(query);

            /// Reply to a service discovery query.
            p2p_serv_disc_resp(request: $crate::p2p::ServDiscResp<'_>) -> () = request;

            /// Say that local services have changed, so peers know their
            /// cached information may be stale.
            p2p_service_update() -> () = $crate::p2p::service_update();

            /// Whether an external program answers service discovery
            /// requests. With false, the default, the daemon rejects each one
            /// itself.
            p2p_serv_disc_external(external: bool) -> () =
                $crate::p2p::serv_disc_external(external);
        }
    };
}
