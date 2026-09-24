//! The command lists, and the machinery that turns them into methods.
//!
//! Split three ways, because one protocol serves two daemons but not with
//! one vocabulary. [`for_each_shared_command`] holds what both answer,
//! [`for_each_supplicant_command`] what only wpa_supplicant does, and
//! [`for_each_hostapd_command`] what only hostapd does. [`crate::Client`]
//! expands the first two and [`crate::hostapd::Hostapd`] the first and
//! third, so a method exists exactly where the daemon behind it does.
//!
//! Each driver passes its own emitter, so the blocking and tokio surfaces
//! are generated from these lists rather than kept in step by hand - the
//! failure mode that a two-hundred-command protocol makes inevitable
//! otherwise.
//!
//! The lifetime is passed in rather than named in the expansion, so the
//! output type a command names (`Status<'b>`) and the buffer it borrows are
//! the same lifetime by construction.
//!
//! There are two emitters, not one per type: [`blocking_commands`] serves
//! every type that reaches a daemon by a blocking `send` - the two clients
//! and the three routed handles - and [`crate::asynchronous`] has the only
//! one that differs, because `.await` cannot be written into a body shared
//! with a blocking caller.

/// Emit a command list as inherent methods calling `self.send`.
///
/// Every blocking type that carries the command surface uses this: a
/// client, or a handle that routes through one. What differs between them
/// is which lists they expand, not how a method is written.
macro_rules! blocking_commands {
    ($lt:lifetime => $(
        $(#[$meta:meta])* $name:ident ( $($arg:ident : $ty:ty),* ) -> $out:ty = $ctor:expr;
    )*) => {
        $(
            $(#[$meta])*
            // The macro emits one shape; a command whose output does not
            // borrow the buffer simply does not use the lifetime
            #[allow(clippy::needless_lifetimes)]
            pub fn $name<$lt>(
                &mut self,
                $($arg: $ty,)*
                buf: &$lt mut Buf,
            ) -> Result<$out> {
                self.send($ctor, buf)
            }
        )*
    };
}

/// Count a command list, so the numbers in the documentation are checked
/// rather than remembered.
///
/// Every emitter takes a lifetime it does not use here, which is why this
/// one takes and ignores it too.
#[cfg(test)]
macro_rules! count_commands {
    ($lt:lifetime => $(
        $(#[$meta:meta])* $name:ident ( $($arg:ident : $ty:ty),* ) -> $out:ty = $ctor:expr;
    )*) => {
        [$(stringify!($name)),*].len()
    };
}

/// The commands both daemons answer.
macro_rules! for_each_shared_command {
    ($emit:ident, $lt:lifetime) => {
        $emit! { $lt =>

            /// Check the daemon is answering.
            ping() -> bool = Ping;

            /// The `STATUS` reply.
            status() -> Status<$lt> = GetStatus { verbose: false };

            /// The dot1x/dot11 MIB variables.
            mib() -> Vars<$lt> = GetMib;

            /// The PMKSA cache.
            pmksa() -> Pmksa<$lt> = GetPmksa;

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

            /// Set one global variable.
            set(variable: &str, value: &str) -> () = SetVariable { variable, value };

            /// Throw a station off this device's access point, back to
            /// unauthenticated.
            ///
            /// Refused unless this device is running one.
            deauthenticate(eviction: $crate::ap::Eviction<'_>) -> () =
                $crate::ap::deauthenticate(eviction);

            /// Drop the association but leave the station authenticated.
            disassociate(eviction: $crate::ap::Eviction<'_>) -> () =
                $crate::ap::disassociate(eviction);

            /// Change one of the access point's access control lists.
            acl(list: $crate::ap::Acl, action: $crate::ap::AclAction<'_>) -> () =
                $crate::ap::acl(list, action);

            /// Read one of them back.
            acl_show(list: $crate::ap::Acl) -> $crate::ap::AclList<$lt> =
                $crate::ap::acl_show(list);

            /// Move the whole BSS to another channel, announcing it in
            /// beacons first so the stations follow.
            chan_switch(request: $crate::ap::ChannelSwitch) -> () =
                $crate::ap::channel_switch(request);

            /// Stop beaconing and drop the stations, leaving the interface
            /// up.
            stop_ap() -> () = $crate::ap::stop();

            /// Rebuild the beacon and association response after the
            /// elements they carry have changed.
            update_beacon() -> () = $crate::ap::update_beacon();

            /// One associated station, by address, or `None` if there is no
            /// such station.
            station(address: &str) -> Option<Station<$lt>> =
                GetStation(Which::Address(address));

            /// Copy one variable from one configured network to another.
            ///
            /// The daemon copies the value it holds, so a secret moves
            /// without this crate or its caller ever reading it.
            dup_network(request: $crate::command::DupNetwork<'_>) -> () = request;

            /// Ask the daemon to shut down.
            terminate() -> () = Ok_(String::from("TERMINATE"));

            /// Push-button enrolment.
            ///
            /// Refused `FAIL-PBC-OVERLAP` where more than one access point
            /// has its button pressed - read it with
            /// [`Refusal::of`](crate::wps::Refusal::of).
            wps_pbc(target: $crate::wps::PushButtonTarget<'_>, multi_ap: Option<u8>) -> () =
                $crate::wps::push_button(target, multi_ap);

            /// PIN enrolment, answering the PIN.
            ///
            /// Without one the daemon generates it and answers with it;
            /// with one it answers the same back.
            wps_pin(
                target: $crate::wps::Target<'_>,
                credentials: Option<$crate::wps::PinCredentials<'_>>
            ) -> &$lt str = $crate::wps::pin(target, credentials);

            /// Generate a PIN without starting anything.
            wps_generate_pin() -> &$lt str = $crate::wps::generate_pin();

            /// Normalise and check a PIN.
            wps_check_pin(pin: &str) -> $crate::wps::PinCheck<$lt> =
                $crate::wps::check_pin(pin);

            /// Stop enrolment in progress.
            wps_cancel() -> () = $crate::wps::cancel();

            /// This device's own access point PIN.
            wps_ap_pin(action: $crate::wps::ApPin<'_>) -> &$lt str =
                $crate::wps::ap_pin(action);

            /// This device's configuration as a token to write to a tag.
            wps_nfc_config_token(format: $crate::wps::Format) -> &$lt str =
                $crate::wps::nfc_config_token(format);

            /// This device's own password token.
            wps_nfc_token(format: $crate::wps::Format) -> &$lt str =
                $crate::wps::nfc_token(format);

            /// Hand the daemon what was read off a tag.
            wps_nfc_tag_read(payload: &str, frequency: Option<u32>) -> () =
                $crate::wps::nfc_tag_read(payload, frequency);

            /// Build a connection handover select.
            nfc_get_handover_sel(
                format: $crate::wps::Format,
                kind: $crate::wps::Handover,
                uuid: Option<&str>
            ) -> &$lt str = $crate::wps::nfc_get_handover_sel(format, kind, uuid);

            /// Report a handover that has already happened.
            nfc_report_handover(
                role: $crate::wps::Role,
                kind: $crate::wps::Handover,
                request: &str,
                select: &str,
                frequency: Option<u32>
            ) -> () = $crate::wps::nfc_report_handover(role, kind, request, select, frequency);

            /// Tell a station of this device's access point that it is
            /// about to be disassociated.
            disassoc_imminent(station: &str, seconds: u32) -> () =
                $crate::wnm::disassoc_imminent(station, seconds);

            /// Tell a station the whole ESS is going away, and where to
            /// find out why.
            ess_disassoc(station: &str, seconds: u16, url: &str) -> () =
                $crate::wnm::ess_disassoc(station, seconds, url);

            /// Tell a station to consider moving, and where to.
            bss_tm_req(request: $crate::wnm::TransitionRequest<'_>) -> () =
                $crate::wnm::bss_transition_request(request);

            /// The keys PASN has established.
            ///
            /// The only command in the interface that answers with live
            /// temporal keys, so what a caller does with the reply is worth
            /// deciding deliberately.
            ptksa_cache_list() -> Cache<$lt> = $crate::pasn::cache_list();

            /// Read one global configuration variable.
            get(variable: &str) -> &$lt str =
                $crate::command::ReturnsText::new(format!("GET {variable}"));

            /// Which interface this connection is talking to.
            ///
            /// Worth asking where the socket path came from somewhere other
            /// than the caller - a discovery pass, a passed-in fd.
            ifname() -> &$lt str =
                $crate::command::ReturnsText::new(String::from("IFNAME"));

            /// Reopen the debug log file, so it can be rotated under a
            /// running daemon.
            relog() -> () = Ok_(String::from("RELOG"));

            /// Write a line into the daemon's log.
            ///
            /// Marks the log where a test or a deployment step began, which
            /// is the only way to line a daemon's log up against an external
            /// one.
            note(text: &str) -> () = Ok_(format!("NOTE {text}"));

            /// Empty the PMKSA cache, so the next association authenticates
            /// in full.
            pmksa_flush() -> () = Ok_(String::from("PMKSA_FLUSH"));

            /// Put an entry back into the PMKSA cache, in the form
            /// `PMKSA_GET` reports it.
            ///
            /// The verb is shared, the readback is not: `PMKSA_GET` is
            /// wpa_supplicant's alone, so a caller seeding hostapd's cache
            /// has the entry from somewhere else.
            pmksa_add(entry: &str) -> () = Ok_(format!("PMKSA_ADD {entry}"));

            /// Discard the ERP keys, so FILS and ERP re-authentication start
            /// over.
            erp_flush() -> () = Ok_(String::from("ERP_FLUSH"));

            /// Discard scan results, BSS table, PMKSA cache and pending
            /// operations.
            ///
            /// Configured networks survive: this clears what the daemon has
            /// learned, not what it was told.
            flush() -> () = Ok_(String::from("FLUSH"));

            /// What the driver told the daemon it can do.
            driver_flags() -> DriverFlags<$lt> =
                $crate::command::GetDriverFlags { extended: false };

            /// The second word of driver capabilities, for the bits that
            /// outgrew the first.
            driver_flags2() -> DriverFlags<$lt> =
                $crate::command::GetDriverFlags { extended: true };

            /// The daemon's debug verbosity, and whether it timestamps.
            log_level() -> LogSettings<$lt> = $crate::command::GetLogLevel;

            /// Attach an interface to a Fast Session Transfer group.
            ///
            /// A *global* command on both daemons: it goes to the socket
            /// the daemon was given with `-g`.
            fst_attach(request: $crate::fst::Attach<'_>) -> () =
                $crate::fst::attach(request);

            /// Detach one from its group. Global, like the above.
            fst_detach(ifname: &str) -> () = $crate::fst::detach(ifname);

            /// Send a command to the FST manager, whose argument is a
            /// language of its own.
            ///
            /// Passed through: `LIST_GROUPS`, `SESSION_ADD`,
            /// `SESSION_INITIATE` and the rest are a nested vocabulary that
            /// a type here would sit in front of rather than help with.
            fst_manager(request: &str) -> &$lt str =
                $crate::fst::manager(request);

            /// Set the daemon's debug verbosity.
            ///
            /// Not [`Attached::level`](crate::Attached::level), which the
            /// interface's documentation lists next to this one: that sets
            /// how much one connection is told, and this sets how much the
            /// daemon writes to its own log.
            set_log_level(level: LogLevel, timestamps: Option<bool>) -> () =
                $crate::command::SetLogLevel { level, timestamps };
        }
    };
}

/// The commands only wpa_supplicant answers.
macro_rules! for_each_supplicant_command {
    ($emit:ident, $lt:lifetime) => {
        $emit! { $lt =>

            /// The `STATUS-VERBOSE` reply, which carries rather more.
            status_verbose() -> Status<$lt> = GetStatus { verbose: true };

            /// The current association's signal.
            ///
            /// Not associated is not a variable: the command answers `FAIL`,
            /// which parses to a block whose every accessor is `None`.
            signal_poll() -> SignalPoll<$lt> = GetSignalPoll;

            /// The latest scan results.
            ///
            /// Answered in one datagram, so a long list is cut short with no
            /// sign the rest exist - walk the BSS table where completeness
            /// matters.
            scan_results() -> ScanResults<$lt> = GetScanResults;

            /// Detailed results for one BSS.
            bss(selector: &str, mask: Option<BssMask>) -> Bss<$lt> =
                GetBss { selector, mask };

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

            /// One P2P peer, by device address.
            p2p_peer(address: &str) -> Option<P2pPeer<$lt>> =
                GetP2pPeer(Which::Address(address));

            /// Ask the daemon to scan.
            ///
            /// Refused with `FAIL-BUSY` where one is already running, which
            /// is not a failure so much as an answer.
            scan() -> () = Ok_(String::from("SCAN"));

            /// Ask the access point to admit a traffic stream.
            ///
            /// WMM admission control, which is present unless the daemon was
            /// built with `CONFIG_NO_WMM_AC`.
            wmm_ac_addts(traffic: $crate::qos::Traffic) -> () = $crate::qos::addts(traffic);

            /// Tear an admitted traffic stream down.
            wmm_ac_delts(tsid: $crate::qos::Tsid) -> () = $crate::qos::delts(tsid);

            /// The access categories, and the streams admitted on them.
            wmm_ac_status() -> WmmStatus<$lt> = $crate::qos::status();

            /// Mirrored Stream Classification Service: ask the access point
            /// to apply this device's uplink classification to the downlink
            /// traffic of the same stream.
            mscs(request: $crate::qos::MscsRequest<'_>) -> () = $crate::qos::mscs(request);

            /// Stream Classification Service: describe streams for the
            /// access point to classify.
            ///
            /// Several descriptors go in one datagram, and the daemon
            /// refuses the whole command where two share an identifier or
            /// where an earlier request is still outstanding.
            scs(descriptors: &[$crate::qos::Descriptor<'_>]) -> () =
                $crate::qos::scs(descriptors);

            /// Ask the access point for its DSCP policies, for one domain
            /// name or, with `None`, for all of them.
            dscp_query(domain_name: Option<&str>) -> () =
                $crate::qos::dscp_query(domain_name);

            /// Report what became of the access point's DSCP policies.
            ///
            /// `more` says another response follows, so the access point
            /// knows not to act until the last one arrives.
            dscp_resp(response: $crate::qos::DscpResponse<'_>, more: bool) -> () =
                $crate::qos::dscp_resp(response, more);

            /// Abort a scan already in progress.
            abort_scan() -> () = Ok_(String::from("ABORT_SCAN"));

            /// Ask every access point in the scan results for its ANQP
            /// information.
            ///
            /// Answers as soon as the fetching starts; the results arrive
            /// as `ANQP-QUERY-DONE` and `RX-ANQP` events.
            fetch_anqp() -> () = $crate::interworking::fetch_anqp();

            /// Stop fetching part-way through.
            stop_fetch_anqp() -> () = $crate::interworking::stop_fetch_anqp();

            /// Look for an access point a configured credential matches.
            ///
            /// With `auto` the daemon connects to the best match; without
            /// it the matches arrive as `INTERWORKING-AP` events and the
            /// choice is the caller's.
            interworking_select(auto: bool, frequencies: &[FreqRange]) -> () =
                $crate::interworking::select(auto, frequencies);

            /// Associate to a match, building the network from the
            /// credential that matched it.
            interworking_connect(bssid: &str) -> () =
                $crate::interworking::connect(bssid);

            /// Build that network without associating, answering its id.
            interworking_add_network(bssid: &str) -> NetworkId =
                $crate::interworking::add_network(bssid);

            /// Ask one access point for particular ANQP elements.
            anqp_get(
                address: &str,
                frequency: Option<u32>,
                elements: &[$crate::interworking::Element]
            ) -> () = $crate::interworking::anqp_get(address, frequency, elements);

            /// Send a GAS query of the caller's own devising.
            gas_request(
                address: &str,
                advertisement_protocol: &str,
                query: Option<&str>
            ) -> () = $crate::interworking::gas_request(
                address, advertisement_protocol, query);

            /// Read a GAS response the daemon is holding.
            ///
            /// Reading to the end frees it: the daemon drops the response
            /// once its last octet has been fetched.
            gas_response_get(
                address: &str,
                dialog_token: u8,
                range: Option<$crate::interworking::Range>
            ) -> &$lt str = $crate::interworking::gas_response_get(
                address, dialog_token, range);

            /// Ask for Hotspot 2.0 elements alone.
            hs20_anqp_get(address: &str, subtypes: &[u8]) -> () =
                $crate::interworking::hs20_anqp_get(address, subtypes);

            /// Ask whether an access point can reach a realm.
            hs20_get_nai_home_realm_list(
                address: &str,
                realm: Option<$crate::interworking::HomeRealm<'_>>
            ) -> () = $crate::interworking::nai_home_realm_list(address, realm);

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

            /// Act as the Registrar towards an access point, learning its
            /// settings or writing new ones.
            wps_reg(bssid: &str, pin: &str, settings: Option<$crate::wps::ApSettings<'_>>) -> () =
                $crate::wps::register(bssid, pin, settings);

            /// Enrol using a PIN carried over NFC.
            wps_nfc(target: $crate::wps::Target<'_>) -> () = $crate::wps::nfc(target);

            /// Build a connection handover request.
            nfc_get_handover_req(
                format: $crate::wps::Format,
                kind: $crate::wps::Handover
            ) -> &$lt str = $crate::wps::nfc_get_handover_req(format, kind);

            /// Become an External Registrar.
            wps_er_start(filter: Option<&str>) -> () = $crate::wps::er_start(filter);

            /// Stop being one.
            wps_er_stop() -> () = $crate::wps::er_stop();

            /// Accept a PIN from an enrollee.
            wps_er_pin(uuid: &str, pin: &str, address: Option<&str>) -> () =
                $crate::wps::er_pin(uuid, pin, address);

            /// Run push-button enrolment towards an enrollee.
            wps_er_pbc(uuid: &str) -> () = $crate::wps::er_pbc(uuid);

            /// Read an access point's settings out of it.
            wps_er_learn(uuid: &str, pin: &str) -> () = $crate::wps::er_learn(uuid, pin);

            /// Use a configured network's settings for an access point.
            wps_er_set_config(uuid: &str, id: NetworkId) -> () =
                $crate::wps::er_set_config(uuid, id);

            /// Write new settings into an access point.
            wps_er_config(uuid: &str, pin: &str, settings: $crate::wps::ApSettings<'_>) -> () =
                $crate::wps::er_config(uuid, pin, settings);

            /// An access point's configuration as a token.
            wps_er_nfc_config_token(format: $crate::wps::Format, uuid: &str) -> &$lt str =
                $crate::wps::er_nfc_config_token(format, uuid);

            /// Answer a `CTRL-REQ-` request for a credential.
            ///
            /// The field and network come from the request, so the answer
            /// cannot be aimed at the wrong one.
            ctrl_rsp(request: &$crate::eap::Request<'_>, value: &str) -> () =
                $crate::eap::respond(request, value);

            /// The same, from a field and network held separately.
            ctrl_rsp_to(
                field: $crate::eap::Field,
                network: NetworkId,
                value: &str
            ) -> () = $crate::eap::respond_to(field, network, value);

            /// Accept or reject a server certificate the daemon handed out
            /// for checking.
            check_certificate(network: NetworkId, verdict: $crate::eap::Verdict) -> () =
                $crate::eap::check_certificate(network, verdict);

            /// IEEE 802.1X EAPOL state machine logon.
            logon() -> () = Ok_(String::from("LOGON"));

            /// Ask the access point for WNM sleep mode.
            wnm_sleep(
                mode: $crate::wnm::Sleep,
                interval: Option<u32>,
                tfs_request: Option<&str>
            ) -> () = $crate::wnm::sleep(mode, interval, tfs_request);

            /// Ask the access point where else this device could go.
            wnm_bss_query(reason: u8, candidates: $crate::wnm::Candidates<'_>) -> () =
                $crate::wnm::bss_query(reason, candidates);

            /// Report interference from a radio in this same device.
            coloc_intf_report(elements: &str) -> () =
                $crate::wnm::coloc_intf_report(elements);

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

            /// Ask whether a station on this access point can do TDLS.
            ///
            /// Answers as soon as the request goes out; capability arrives
            /// as a `TDLS-DISCOVERY-RESPONSE` event, or not at all.
            tdls_discover(peer: &str) -> () = $crate::tdls::discover(peer);

            /// Set up a direct link to a station, tearing down any link
            /// already there.
            tdls_setup(peer: &str) -> () = $crate::tdls::setup(peer);

            /// Take one direct link down.
            tdls_teardown(peer: &str) -> () = $crate::tdls::teardown(peer);

            /// Take every direct link down.
            tdls_teardown_all() -> () = $crate::tdls::teardown_all();

            /// What the daemon makes of a direct link.
            tdls_link_status(peer: &str) -> $crate::tdls::Status<$lt> =
                $crate::tdls::link_status(peer);

            /// Move a direct link onto its own channel.
            ///
            /// Refused unless TDLS is running in external-setup mode.
            tdls_chan_switch(request: $crate::tdls::ChannelSwitch<'_>) -> () =
                $crate::tdls::channel_switch(request);

            /// Put the link back on the access point's channel.
            tdls_cancel_chan_switch(peer: &str) -> () =
                $crate::tdls::cancel_channel_switch(peer);

            /// Add vendor elements to a frame this device sends.
            vendor_elem_add(frame: u8, elements: &str) -> () =
                $crate::vendor::add(frame, elements);

            /// What a frame carries now, as a hexdump.
            vendor_elem_get(frame: u8) -> &$lt str = $crate::vendor::get(frame);

            /// Take particular elements out of a frame.
            vendor_elem_remove(frame: u8, elements: &str) -> () =
                $crate::vendor::remove(frame, elements);

            /// Take them all out.
            vendor_elem_remove_all(frame: u8) -> () =
                $crate::vendor::remove_all(frame);

            /// Start proximity ranging with a peer.
            pr_pasn_start(params: &$crate::Params) -> () = $crate::pr::pasn_start(params);

            /// Set the device identity key context for ranging.
            pr_set_dik_context(params: &$crate::Params) -> () =
                $crate::pr::set_dik_context(params);

            /// Forget every stored ranging identity key.
            pr_clear_dik_context() -> () = $crate::pr::clear_dik_context();

            /// Give up on a ranging exchange in progress.
            pr_ranging_abort() -> () = $crate::pr::ranging_abort();

            /// Queue a FILS higher-layer setup packet, to be sent inside
            /// the association exchange.
            ///
            /// The saving FILS exists for: DHCP inside association rather
            /// than after it. The packet starts at its ethertype.
            fils_hlp_req_add(destination: &str, packet: &str) -> () =
                Ok_(format!("FILS_HLP_REQ_ADD {destination} {packet}"));

            /// Drop the queued ones.
            fils_hlp_req_flush() -> () = Ok_(String::from("FILS_HLP_REQ_FLUSH"));

            /// Move to another access point over the distribution system,
            /// without going off-channel.
            ///
            /// `force` skips the check that the target is in the BSS table.
            ft_ds(target: &str, force: bool) -> () = Ok_(match force {
                true => format!("FT_DS {target} force"),
                false => format!("FT_DS {target}"),
            });

            /// Start RSN authentication with an IBSS peer.
            ibss_rsn(peer: &str) -> () = Ok_(format!("IBSS_RSN {peer}"));

            /// Ask the access point for a neighbour report.
            ///
            /// `ssid=` narrows it to one network, and the bare `lci` and
            /// `civic` tokens ask for location alongside.
            neighbor_rep_request(params: &str) -> () =
                Ok_(format!("NEIGHBOR_REP_REQUEST {params}"));

            /// The radio work queue, for coordinating off-channel time with
            /// another program driving the same radio.
            radio_work_show() -> &$lt str =
                $crate::command::ReturnsText::new(String::from("RADIO_WORK show"));

            /// Claim the radio, answering the work's id.
            radio_work_add(request: &str) -> &$lt str =
                $crate::command::ReturnsText::new(format!("RADIO_WORK add {request}"));

            /// Give it back, by that id.
            radio_work_done(id: &str) -> () = Ok_(format!("RADIO_WORK done {id}"));

            /// Add or remove links of a multi-link association, by link id.
            setup_link_reconfig(params: &str) -> () =
                Ok_(format!("SETUP_LINK_RECONFIG {params}"));

            /// Set a Wi-Fi Display subelement, or `all` at once.
            ///
            /// A *global* command: it goes to the socket wpa_supplicant was
            /// given with `-g`.
            wfd_subelem_set(subelement: &str, value: &str) -> () =
                Ok_(format!("WFD_SUBELEM_SET {subelement} {value}"));

            /// Read one back, as a hexdump. Global, like the above.
            wfd_subelem_get(subelement: &str) -> &$lt str =
                $crate::command::ReturnsText::new(
                    format!("WFD_SUBELEM_GET {subelement}"));

            /// Start RSN pre-authentication with a BSSID.
            preauth(bssid: &str) -> () = Ok_(format!("PREAUTH {bssid}"));

            /// Negotiate a key with an access point without associating to
            /// it.
            ///
            /// Pre-Association Security Negotiation, which is what secure
            /// ranging is built on. Needs `CONFIG_PASN`.
            pasn_start(request: $crate::pasn::Start<'_>) -> () = $crate::pasn::start(request);

            /// Abandon the PASN exchanges in flight.
            pasn_stop() -> () = $crate::pasn::stop();

            /// Tear down an established PASN association.
            pasn_deauthenticate(bssid: &str) -> () = $crate::pasn::deauthenticate(bssid);

            /// Every global configuration variable the daemon can print.
            ///
            /// Only those with a getter: a write-only variable - a key, a
            /// password - is absent rather than blank.
            dump() -> Vars<$lt> = $crate::command::GetVars::new(String::from("DUMP"));

            /// Which interfaces this daemon is managing, one per line.
            ///
            /// Global, like [`interfaces`](Self::interfaces), and answering
            /// the same thing in a different spelling - both exist upstream
            /// and a given daemon may be old enough to know only one.
            interface_list() -> Words<$lt> =
                $crate::command::GetWords::new(String::from("INTERFACE_LIST"));

            /// Roam to a BSSID within the current ESS.
            roam(bssid: &str) -> () = Ok_(format!("ROAM {bssid}"));

            /// Re-run association without a fresh scan, using what the
            /// daemon already knows.
            reattach() -> () = Ok_(String::from("REATTACH"));

            /// Re-run 802.1X authentication on the current association.
            reauthenticate() -> () = Ok_(String::from("REAUTHENTICATE"));

            /// Whether the daemon reconnects by itself after a disconnect.
            ///
            /// Off leaves a disconnected daemon disconnected until told
            /// otherwise, which is what a caller driving association itself
            /// wants.
            sta_autoconnect(enabled: bool) -> () =
                Ok_(format!("STA_AUTOCONNECT {}", u8::from(enabled)));

            /// Seconds between scans while looking for a network to join.
            scan_interval(seconds: u32) -> () = Ok_(format!("SCAN_INTERVAL {seconds}"));

            /// Hand scanning to an autoscan module, as `<module>:<params>` -
            /// `periodic:10`, `exponential:3:300`.
            ///
            /// An empty string stops it. The daemon reads the argument even
            /// when it is empty, so the trailing space this sends is the
            /// form it expects rather than an accident.
            autoscan(params: &str) -> () = Ok_(format!("AUTOSCAN {params}"));

            /// Randomise the address scans are sent from.
            mac_rand_scan(request: $crate::command::MacRandScan<'_>) -> () = request;

            /// Ask the driver to report crossings of a signal level.
            signal_monitor(threshold: i32, hysteresis: u32) -> () =
                $crate::command::SignalMonitor { threshold, hysteresis };

            /// Stop reporting signal level crossings.
            signal_monitor_off() -> () =
                $crate::command::SignalMonitor { threshold: 0, hysteresis: 0 };

            /// The driver's packet counters.
            pktcnt_poll() -> Vars<$lt> =
                $crate::command::GetVars::new(String::from("PKTCNT_POLL"));

            /// The BSSIDs the daemon is refusing to associate to.
            bssid_ignore() -> Words<$lt> =
                $crate::command::GetWords::new(String::from("BSSID_IGNORE"));

            /// Refuse to associate to a BSSID.
            ///
            /// Added with the count a repeated failure would have given it,
            /// so one call is enough to have it skipped.
            bssid_ignore_add(bssid: &str) -> () = Ok_(format!("BSSID_IGNORE {bssid}"));

            /// Stop refusing any of them.
            ///
            /// `BLACKLIST` is a deprecated alias upstream keeps for the
            /// three verbs above and is deliberately not offered: it is the
            /// same command under a name the project has moved off.
            bssid_ignore_clear() -> () = Ok_(String::from("BSSID_IGNORE clear"));

            /// How long a BSS may go unseen before it is dropped, in seconds.
            bss_expire_age(seconds: u32) -> () = Ok_(format!("BSS_EXPIRE_AGE {seconds}"));

            /// Drop every BSS not seen within this many seconds. Zero empties
            /// the table.
            bss_flush(age: u32) -> () = Ok_(format!("BSS_FLUSH {age}"));

            /// The PMKSA entries held for one network, for a caller keeping
            /// the cache itself.
            ///
            /// One entry per line, in the form
            /// [`pmksa_add`](Self::pmksa_add) reads back: the text is meant
            /// to be round-tripped rather than taken apart, and doing so
            /// moves a PMK without this crate reading it.
            pmksa_get(id: NetworkId) -> &$lt str =
                $crate::command::ReturnsText::new(format!("PMKSA_GET {id}"));

            /// Tell the daemon the host is suspending.
            suspend() -> () = Ok_(String::from("SUSPEND"));

            /// Tell the daemon the host has resumed.
            resume() -> () = Ok_(String::from("RESUME"));

            /// Draw a fresh random address to use before associating.
            new_random_mac_address() -> () =
                Ok_(String::from("NEW_RANDOM_MAC_ADDRESS"));

            /// The frequencies the driver would rather use for a given role.
            pref_freq_list(role: $crate::command::Role) -> Frequencies<$lt> =
                $crate::command::GetPrefFreqList(role);

            /// The links of a multi-link association.
            ///
            /// Empty where the association is over a single link, which the
            /// daemon reports as `FAIL` rather than as no links.
            mlo_status() -> Links<$lt> = $crate::command::GetLinks { signal: false };

            /// Per-link signal readings for a multi-link association.
            mlo_signal_poll() -> Links<$lt> = $crate::command::GetLinks { signal: true };

            /// Set the interface's scanning mode.
            ap_scan(mode: u8) -> () = Ok_(format!("AP_SCAN {mode}"));

            /// How many scans a BSS may go unseen before it is dropped.
            bss_expire_count(count: u32) -> () = Ok_(format!("BSS_EXPIRE_COUNT {count}"));

            /// Create a virtual interface for a mesh, answering its name.
            ///
            /// The daemon names it when the caller does not, and that name
            /// is what [`mesh_group_remove`](Self::mesh_group_remove) needs.
            mesh_interface_add(ifname: Option<&str>) -> &$lt str =
                $crate::mesh::interface_add(ifname);

            /// Join a mesh, using a configured network.
            ///
            /// Refused unless the network's `mode` is mesh and its
            /// `key_mgmt` is `NONE`, `SAE` or `SAE-EXT-KEY`.
            mesh_group_add(id: NetworkId) -> () = $crate::mesh::group_add(id);

            /// Leave a mesh, by interface name rather than by network id.
            mesh_group_remove(ifname: &str) -> () = $crate::mesh::group_remove(ifname);

            /// Open a link to a peer the daemon found but did not peer with.
            mesh_peer_add(peer: &str, duration: Option<u32>) -> () =
                $crate::mesh::peer_add(peer, duration);

            /// Close a link to a peer.
            mesh_peer_remove(peer: &str) -> () = $crate::mesh::peer_remove(peer);

            /// Send a frame to measure a link.
            mesh_link_probe(peer: &str, payload: Option<&str>) -> () =
                $crate::mesh::link_probe(peer, payload);

            /// The cached SAE keys, for a caller keeping the cache itself.
            mesh_pmksa_get(peer: $crate::mesh::Peer<'_>) -> &$lt str =
                $crate::mesh::pmksa_get(peer);

            /// Put a cached SAE key back, as
            /// [`mesh_pmksa_get`](Self::mesh_pmksa_get) reported it.
            mesh_pmksa_add(entry: &str) -> () = $crate::mesh::pmksa_add(entry);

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

            /// Set one P2P configuration variable.
            p2p_set(setting: $crate::p2p::Setting<'_>) -> () = $crate::p2p::set(setting);

            /// Advertise a service, so the daemon answers a peer's query
            /// itself.
            ///
            /// Without this, or
            /// [`p2p_serv_disc_external`](Self::p2p_serv_disc_external), the
            /// daemon refuses every service discovery query it receives.
            p2p_service_add(service: $crate::p2p::Service<'_>) -> () =
                $crate::p2p::service_add(service);

            /// Replace an ASP service already advertised.
            p2p_service_replace(asp: $crate::p2p::Asp<'_>) -> () =
                $crate::p2p::service_replace(asp);

            /// Withdraw one advertised service.
            p2p_service_del(service: $crate::p2p::ServiceKey<'_>) -> () =
                $crate::p2p::service_del(service);

            /// Withdraw every advertised service.
            p2p_service_flush() -> () = $crate::p2p::service_flush();

            /// A group client's interface address, from its device address.
            ///
            /// The only way across: events name a peer by device address and
            /// the group's station table is keyed by interface address.
            p2p_group_member(device_address: &str) -> &$lt str =
                $crate::p2p::group_member(device_address);

            /// Abandon group formation in progress.
            ///
            /// Not [`p2p_stop_find`](Self::p2p_stop_find), which ends
            /// discovery: this drops a negotiation or invitation under way.
            p2p_cancel() -> () = $crate::p2p::cancel();

            /// Drop discovered peers and stop pending operations.
            ///
            /// Advertised services and persistent groups survive: this
            /// clears what the daemon learned about others.
            p2p_flush() -> () = $crate::p2p::flush();

            /// Withdraw an authorization a connect with `auth` left waiting.
            p2p_unauthorize(peer: &str) -> () = $crate::p2p::unauthorize(peer);

            /// Evict a client and stop it rejoining any persistent group.
            p2p_remove_client(peer: $crate::p2p::PeerAddress<'_>) -> () =
                $crate::p2p::remove_client(peer);

            /// Forget every stored P2P2 pairing identity.
            p2p_remove_identity() -> () = $crate::p2p::remove_identity();

            /// Ask the group owner for presence, or cancel a request.
            p2p_presence_req(request: Option<$crate::p2p::PresenceRequest>) -> () =
                $crate::p2p::presence_req(request);

            /// Hand the listen state to the driver, so discovery continues
            /// while the host sleeps.
            p2p_lo_start(frequency: u32, period: u32, interval: u32, count: u32) -> () =
                $crate::p2p::lo_start(frequency, period, interval, count);

            /// Take the listen state back from the driver.
            p2p_lo_stop() -> () = $crate::p2p::lo_stop();

            /// This device's own Device Identity Resolution Attribute.
            p2p_get_dira() -> Dira<$lt> = $crate::p2p::get_dira();

            /// Check a peer's identity attribute against the identities this
            /// device has stored, answering the one it matched.
            p2p_validate_dira(peer: &str, nonce: &str, tag: &str) -> DeviceIdentityId =
                $crate::p2p::validate_dira(peer, nonce, tag);

            /// Start ASP provisioning with a peer, as the seeker.
            p2p_asp_provision(peer: &str, provision: $crate::p2p::AspProvision<'_>) -> () =
                $crate::p2p::asp_provision(peer, provision);

            /// Answer a seeker's provisioning request, as the advertiser.
            ///
            /// `status` is required here and absent from
            /// [`p2p_asp_provision`](Self::p2p_asp_provision).
            p2p_asp_provision_resp(
                peer: &str,
                provision: $crate::p2p::AspProvision<'_>,
                status: i32
            ) -> () = $crate::p2p::asp_provision_resp(peer, provision, status);
        }
    };
}

/// The commands only hostapd answers.
macro_rules! for_each_hostapd_command {
    ($emit:ident, $lt:lifetime) => {
        $emit! { $lt =>
            /// Bring the access point up, using the configuration already
            /// loaded.
            enable() -> () = Ok_(String::from("ENABLE"));

            /// Take it down, leaving the interface and the configuration.
            disable() -> () = Ok_(String::from("DISABLE"));

            /// Re-read the configuration file and apply what changed.
            reload() -> () = Ok_(String::from("RELOAD"));

            /// Re-read it without restarting the radio, for the settings
            /// that can be changed in place.
            reload_config() -> () = Ok_(String::from("RELOAD_CONFIG"));

            /// Reload this BSS alone, leaving the others on the radio up.
            reload_bss() -> () = Ok_(String::from("RELOAD_BSS"));

            /// Re-read the PSK file, so a station's key can be added or
            /// revoked without dropping anyone.
            reload_wpa_psk() -> () = Ok_(String::from("RELOAD_WPA_PSK"));

            /// The configuration as the access point advertises it -
            /// `bssid`, `ssid`, `key_mgmt`, the ciphers.
            ///
            /// What a station would learn by associating, rather than the
            /// whole of the configuration file.
            get_config() -> Vars<$lt> =
                $crate::command::GetVars::new(String::from("GET_CONFIG"));

            /// What the driver reports about itself.
            ///
            /// Spelt `STATUS-DRIVER`, where wpa_supplicant's suffix on the
            /// same verb is `STATUS-VERBOSE` - and hostapd matches `STATUS`
            /// exactly, so it has no verbose form at all.
            status_driver() -> Vars<$lt> =
                $crate::command::GetVars::new(String::from("STATUS-DRIVER"));

            /// Add a station the access point has not heard from, so it can
            /// be talked to before it associates.
            new_sta(address: &str) -> () = Ok_(format!("NEW_STA {address}"));

            /// Poll a station with a QoS null frame, to find out whether it
            /// is still there.
            poll_sta(address: &str) -> () = Ok_(format!("POLL_STA {address}"));

            /// Send an SA Query to a station, the protected-management-frame
            /// way of asking the same question.
            sa_query(address: &str) -> () = Ok_(format!("SA_QUERY {address}"));

            /// Make a station authenticate again, without disassociating it.
            eapol_reauth(address: &str) -> () = Ok_(format!("EAPOL_REAUTH {address}"));

            /// Set one EAPOL state machine parameter for a station.
            ///
            /// The address is positional and the daemon checks for a space
            /// at exactly offset 17, so only the full colon-separated form
            /// is read.
            eapol_set(address: &str, parameter: &str, value: &str) -> () =
                Ok_(format!("EAPOL_SET {address} {parameter} {value}"));

            /// The stations this access point has seen but not associated,
            /// where tracking is on.
            track_sta_list() -> &$lt str =
                $crate::command::ReturnsText::new(String::from("TRACK_STA_LIST"));

            /// The beacon frame this access point is sending, as a hexdump.
            dump_beacon() -> &$lt str =
                $crate::command::ReturnsText::new(String::from("DUMP_BEACON"));

            /// A station's taxonomy signature - what its probe and
            /// association frames say about what it is.
            signature(address: &str) -> &$lt str =
                $crate::command::ReturnsText::new(format!("SIGNATURE {address}"));

            /// Describe a neighbouring access point, for the reports this
            /// one hands out.
            set_neighbor(request: $crate::hostapd::NeighborReport<'_>) -> () =
                $crate::hostapd::set_neighbor(request);

            /// Forget one, by BSSID and SSID - both, because one access
            /// point can carry several.
            remove_neighbor(bssid: &str, ssid: &str) -> () =
                $crate::hostapd::remove_neighbor(bssid, ssid);

            /// The neighbour report database, one entry per line.
            show_neighbor() -> &$lt str =
                $crate::command::ReturnsText::new(String::from("SHOW_NEIGHBOR"));

            /// Ask a station where it is.
            req_lci(address: &str) -> () = Ok_(format!("REQ_LCI {address}"));

            /// Ask a station to range against others, answering the
            /// measurement token.
            req_range(request: $crate::hostapd::RangeRequest<'_>) -> &$lt str =
                $crate::hostapd::req_range(request);

            /// Ask a station for a beacon report, answering the measurement
            /// token.
            ///
            /// The request body is the specification's own measurement
            /// request, as a hexdump: too much of it varies by measurement
            /// mode to be worth a type that would only be in the way.
            req_beacon(address: &str, request: &str) -> &$lt str =
                $crate::hostapd::req_beacon(address, request);

            /// Ask a station for a link measurement, answering the token.
            req_link_measurement(address: &str) -> &$lt str =
                $crate::command::ReturnsText::new(
                    format!("REQ_LINK_MEASUREMENT {address}"));

            /// Announce a channel-width change to the stations.
            notify_cw_change(channel_width: u8) -> () =
                Ok_(format!("NOTIFY_CW_CHANGE {channel_width}"));

            /// Change the BSS colour, 1 to 63. Zero disables colouring.
            color_change(color: u8) -> () = Ok_(format!("COLOR_CHANGE {color}"));

            /// Configure the access point over WPS, as an External
            /// Registrar would.
            wps_config(request: $crate::hostapd::WpsConfig<'_>) -> () =
                $crate::hostapd::wps_config(request);

            /// What WPS is doing now.
            wps_get_status() -> Vars<$lt> =
                $crate::command::GetVars::new(String::from("WPS_GET_STATUS"));

            /// The QoS Map Set to advertise, as the specification spells it.
            set_qos_map_set(map: &str) -> () = Ok_(format!("SET_QOS_MAP_SET {map}"));

            /// Send the QoS Map Configure frame to one station.
            send_qos_map_conf(address: &str) -> () =
                Ok_(format!("SEND_QOS_MAP_CONF {address}"));

            /// Tell a Hotspot 2.0 station it is being deauthenticated, and
            /// where to find out why.
            hs20_deauth_req(request: $crate::hostapd::DeauthRequest<'_>) -> () =
                $crate::hostapd::hs20_deauth_req(request);

            /// Ask a station to report interference from its own other
            /// radios.
            coloc_intf_req(address: &str, auto_report: u8, timeout: u8) -> () =
                Ok_(format!("COLOC_INTF_REQ {address} {auto_report} {timeout}"));

            /// Bind an SAE password to one station's address.
            sae_password_bind(request: &str) -> () =
                Ok_(format!("SAE_PASSWORD_BIND {request}"));

            /// Set the DSCP policy for a station.
            dscp_policy(request: &str) -> () = Ok_(format!("DSCP_POLICY {request}"));

            /// Offer a station a DSCP policy it did not ask for.
            send_unsolicited_dscp_req(request: &str) -> () =
                Ok_(format!("SEND_UNSOLICITED_DSCP_REQ {request}"));

            /// The RxKH list, for fast transition between access points.
            get_rxkhs() -> &$lt str =
                $crate::command::ReturnsText::new(String::from("GET_RXKHS"));

            /// Re-read it from the configuration file.
            reload_rxkhs() -> () = Ok_(String::from("RELOAD_RXKHS"));

            /// Bring up every BSS of a multi-link device together.
            enable_mld() -> () = Ok_(String::from("ENABLE_MLD"));

            /// Take them all down.
            disable_mld() -> () = Ok_(String::from("DISABLE_MLD"));

            /// Send a RADIUS Disconnect or Change-of-Authorization request.
            ///
            /// Needs hostapd built as a RADIUS server.
            dac_request(request: &str) -> () = Ok_(format!("DAC_REQUEST {request}"));

            /// Send a driver-specific vendor command, answering its reply as
            /// a hexdump.
            ///
            /// The vendor id is read as hex and the subcommand as decimal -
            /// two adjacent numbers in two bases, which is the one thing
            /// here that will not survive being guessed at.
            vendor(request: $crate::hostapd::VendorCommand<'_>) -> &$lt str =
                $crate::hostapd::vendor(request);

            /// Stop writing to the debug log file, so it can be rotated.
            close_log() -> () = Ok_(String::from("CLOSE_LOG"));

            /// The AFC request this access point would send, as JSON.
            afc_get_request() -> &$lt str =
                $crate::command::ReturnsText::new(String::from("AFC_GET_REQUEST"));

            /// The last response from the AFC coordinator.
            afc_get_response() -> &$lt str =
                $crate::command::ReturnsText::new(String::from("AFC_GET_RESPONSE"));

            /// Send the request now, rather than waiting for the timer.
            afc_send_request() -> () = Ok_(String::from("AFC_SEND_REQUEST"));

            /// Bring up a BSS from a configuration file.
            ///
            /// A *global* command: it goes to the socket hostapd was given
            /// with `-g`, not to a per-BSS one, because there is no BSS yet
            /// to send it to.
            add_bss(config: &str) -> () = Ok_(format!("ADD {config}"));

            /// Take one down and remove it. Global, like the above.
            remove_bss(ifname: &str) -> () = Ok_(format!("REMOVE {ifname}"));
        }
    };
}

#[cfg(test)]
mod tests {
    /// The counts `CLAUDE.md` and `README.md` quote.
    ///
    /// A command added to a list without the documentation being told is
    /// the rot this catches. Update both when this fails - the numbers are
    /// how a reader judges what the crate covers.
    #[test]
    fn the_documented_command_counts_are_the_real_ones() {
        assert_eq!(for_each_shared_command!(count_commands, 'a), 47, "shared");
        assert_eq!(
            for_each_supplicant_command!(count_commands, 'a),
            167,
            "wpa_supplicant-only"
        );
        assert_eq!(
            for_each_hostapd_command!(count_commands, 'a),
            46,
            "hostapd-only"
        );
    }
}
