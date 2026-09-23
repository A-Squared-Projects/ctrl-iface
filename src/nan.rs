//! Neighbor Awareness Networking: service discovery, data paths and pairing.
//!
//! Two features under one prefix, which is why a daemon can answer some of
//! these and `UNKNOWN COMMAND` to the rest. `CONFIG_NAN_USD` builds
//! Unsynchronized Service Discovery - publish a service, subscribe to one,
//! send a follow-up - and needs no cluster. `CONFIG_NAN` builds the rest:
//! joining a cluster, NAN data paths, and pairing. The publish and subscribe
//! commands belong to both.
//!
//! Like DPP, the commands are values built from a [`Params`] string and sent
//! with `send`, rather than methods on the client: the parameter sets are
//! large, mostly optional, and better checked by a builder than by a method
//! signature with twenty arguments.
//!
//! ```no_run
//! use ctrl_iface::nan::{self, Publish};
//! use ctrl_iface::{Buf, Client};
//!
//! let mut buf = Buf::new();
//! let mut wpa = Client::open("wlan0")?;
//! let id = wpa.send(nan::publish(&Publish::new("_printer").ttl(60).build()), &mut buf)?;
//! # Ok::<(), ctrl_iface::Error>(())
//! ```
//!
//! # Rejected, not ignored
//!
//! Every one of these parsers refuses a token it does not recognise and fails
//! the whole command, so a parameter this crate spells wrongly is a `FAIL`
//! rather than a setting quietly dropped. Several parameters are compared as
//! whole tokens - `p2p=1`, `solicited=0`, `auth` - so `p2p=0` is not "off",
//! it is an invalid parameter. The builders here only emit the spellings the
//! daemon matches.

use crate::command::{Command, Ok_, ReturnsId, REPLY_FAIL};
use crate::error::Result;
use crate::id::{NdpId, PublishId, SubscribeId};
use crate::params::Params;
use crate::reply::{records, Pairs, Vars};
use std::borrow::Cow;

/// What a service is offered over: the publish and subscribe parameters
/// shared by both commands.
///
/// Held separately from the two builders because the daemon reads the same
/// spellings for both, and a parameter that works for a publish and not for a
/// subscribe would be a difference worth seeing rather than guessing at.
#[derive(Debug, Clone, Default)]
struct Service {
    params: Params,
}

impl Service {
    fn new(service_name: &str) -> Self {
        Service {
            params: Params::new().set("service_name", service_name),
        }
    }
}

/// Build a `NAN_PUBLISH`.
///
/// Publishing makes a service discoverable: the daemon answers a subscriber's
/// query and, with `unsolicited` left on, announces the service unprompted.
#[derive(Debug, Clone)]
pub struct Publish(Service);

/// Build a `NAN_SUBSCRIBE`.
///
/// Subscribing looks for a service. Passive by default - the daemon listens
/// for the announcements a publisher makes unless
/// [`Publish::no_unsolicited`] stopped them; [`Subscribe::active`] makes it
/// ask instead.
#[derive(Debug, Clone)]
pub struct Subscribe(Service);

/// The parameters both builders take, generated so the two stay in step.
macro_rules! shared {
    ($kind:ident) => {
        impl $kind {
            /// Start from a service name. It goes on the wire as written:
            /// the name is hashed into the service id, so its case and
            /// encoding are what a peer has to match.
            pub fn new(service_name: &str) -> Self {
                $kind(Service::new(service_name))
            }

            /// Seconds to run for. Absent, or zero, runs until cancelled.
            pub fn ttl(mut self, seconds: u32) -> Self {
                self.0.params = self.0.params.set("ttl", seconds);
                self
            }

            /// The channel to use, in MHz. The daemon's own default is the
            /// NAN social channel, 2437.
            pub fn freq(mut self, mhz: u32) -> Self {
                self.0.params = self.0.params.set("freq", mhz);
                self
            }

            /// Further channels to use, in MHz.
            pub fn freq_list(mut self, mhz: &[u32]) -> Self {
                let list: Vec<String> = mhz.iter().map(u32::to_string).collect();
                self.0.params = self.0.params.set("freq_list", list.join(","));
                self
            }

            /// Every channel this daemon may use, rather than a list.
            pub fn all_freqs(mut self) -> Self {
                self.0.params = self.0.params.set("freq_list", "all");
                self
            }

            /// The service protocol type, as the NAN specification numbers
            /// them - 2 for Generic, 3 for CSA Matchmaking, 4 for UPnP.
            pub fn srv_proto_type(mut self, kind: u8) -> Self {
                self.0.params = self.0.params.set("srv_proto_type", kind);
                self
            }

            /// Service-specific information, as a hexdump.
            pub fn ssi(mut self, hex: &str) -> Self {
                self.0.params = self.0.params.set("ssi", hex);
                self
            }

            /// Offer the service to P2P peers.
            ///
            /// Emitted only when set: the daemon matches the whole token
            /// `p2p=1`, so there is no `p2p=0` to send.
            pub fn p2p(mut self) -> Self {
                self.0.params = self.0.params.flag("p2p=1");
                self
            }

            /// Take part in proximity ranging. `pr=1`, and likewise
            /// present-or-absent.
            pub fn proximity_ranging(mut self) -> Self {
                self.0.params = self.0.params.flag("pr=1");
                self
            }

            /// Use synchronized NAN rather than USD. `sync=1`.
            pub fn synchronized(mut self) -> Self {
                self.0.params = self.0.params.flag("sync=1");
                self
            }

            /// Only match peers in close proximity.
            /// `close_proximity=1`.
            pub fn close_proximity(mut self) -> Self {
                self.0.params = self.0.params.flag("close_proximity=1");
                self
            }

            /// A matching filter to send, so a peer can tell before
            /// answering whether it is a match.
            pub fn match_filter_tx(mut self, filter: &str) -> Self {
                self.0.params = self.0.params.set("match_filter_tx", filter);
                self
            }

            /// A matching filter to apply to what arrives.
            pub fn match_filter_rx(mut self, filter: &str) -> Self {
                self.0.params = self.0.params.set("match_filter_rx", filter);
                self
            }

            /// The bootstrapping methods offered, as a bitmap.
            pub fn pbm(mut self, bitmap: u16) -> Self {
                self.0.params = self.0.params.set("pbm", bitmap);
                self
            }

            /// The extended bootstrapping methods offered.
            pub fn extended_pbm(mut self, bitmap: u32) -> Self {
                self.0.params = self.0.params.set("extended_pbm", bitmap);
                self
            }

            /// Randomise the service id between transmissions.
            pub fn randomized_service_id(mut self, on: bool) -> Self {
                self.0.params = self.0.params.set("randomized_service_id", u8::from(on));
                self
            }

            /// Whether a data path is required for this service.
            pub fn dp_required(mut self, required: bool) -> Self {
                self.0.params = self.0.params.set("dp_required", u8::from(required));
                self
            }

            /// The data path type.
            pub fn dp_type(mut self, kind: u8) -> Self {
                self.0.params = self.0.params.set("dp_type", kind);
                self
            }

            /// Whether the data path must be secured.
            ///
            /// The daemon turns this on by itself once cipher suites are
            /// named, so setting it is only needed to turn it back off.
            pub fn security_required(mut self, required: bool) -> Self {
                self.0.params = self.0.params.set("security_required", u8::from(required));
                self
            }

            /// The address to transmit from, rather than the one the daemon
            /// would pick.
            pub fn forced_addr(mut self, address: &str) -> Self {
                self.0.params = self.0.params.set("forced_addr", address);
                self
            }

            /// The parameters as the command will send them.
            pub fn build(self) -> Params {
                self.0.params
            }
        }
    };
}

shared!(Publish);
shared!(Subscribe);

impl Publish {
    /// Stop announcing the service unprompted, leaving it discoverable only
    /// by a query. `unsolicited=0`.
    pub fn no_unsolicited(mut self) -> Self {
        self.0.params = self.0.params.flag("unsolicited=0");
        self
    }

    /// Stop answering queries, leaving only the unprompted announcements.
    /// `solicited=0`.
    pub fn no_solicited(mut self) -> Self {
        self.0.params = self.0.params.flag("solicited=0");
        self
    }

    /// Turn off Further Service Discovery. `fsd=0`.
    pub fn no_fsd(mut self) -> Self {
        self.0.params = self.0.params.flag("fsd=0");
        self
    }

    /// The cipher suites offered for a data path, as the specification
    /// numbers them.
    ///
    /// Naming any of these turns [`security_required`](Self::security_required)
    /// on unless it has been set explicitly - which
    /// [`Subscribe::cipher_suites`] does *not* do, so the two sides of the
    /// same service are not configured the same way.
    pub fn cipher_suites(mut self, suites: &[u8]) -> Self {
        let list: Vec<String> = suites.iter().map(u8::to_string).collect();
        self.0.params = self.0.params.set("cipher_suites", list.join(","));
        self
    }

    /// A pre-shared PMK for the data path, as a 32-byte hexdump.
    pub fn nd_pmk(mut self, hex: &str) -> Self {
        self.0.params = self.0.params.set("nd_pmk", hex);
        self
    }

    /// Require a group key on the data path. `gtk_required=1`.
    ///
    /// Refused unless [`cipher_suites`](Self::cipher_suites) names one that
    /// carries a GTK.
    pub fn gtk_required(mut self) -> Self {
        self.0.params = self.0.params.flag("gtk_required=1");
        self
    }

    /// Set up a data path for this service. `data_path=1`.
    pub fn data_path(mut self) -> Self {
        self.0.params = self.0.params.flag("data_path=1");
        self
    }

    /// The NAN management address to publish under.
    pub fn orig_nmi(mut self, address: &str) -> Self {
        self.0.params = self.0.params.set("orig_nmi", address);
        self
    }

    /// The instance id to publish under.
    pub fn instance_id(mut self, id: u32) -> Self {
        self.0.params = self.0.params.set("instance_id", id);
        self
    }

    /// Pairing setup information, as a hexdump.
    ///
    /// Always last on the wire, and it has to be: the daemon reads this one
    /// by searching the whole command for `pairing_setup_info=` and taking
    /// *everything after it* as the value, then blanks that span out before
    /// splitting the rest into tokens. A parameter placed after it is eaten.
    /// So it is set by building rather than by a setter: there is no way to
    /// call this and then add a parameter after it.
    pub fn build_with_pairing_setup_info(self, hex: &str) -> Params {
        self.0.params.set("pairing_setup_info", hex)
    }
}

impl Subscribe {
    /// The cipher suites this side accepts for a data path, as the
    /// specification numbers them.
    ///
    /// Unlike [`Publish::cipher_suites`], naming these does *not* turn
    /// [`security_required`](Self::security_required) on: the subscribe
    /// parser has no such default, so a subscriber that needs security has
    /// to say so.
    pub fn cipher_suites(mut self, suites: &[u8]) -> Self {
        let list: Vec<String> = suites.iter().map(u8::to_string).collect();
        self.0.params = self.0.params.set("cipher_suites", list.join(","));
        self
    }

    /// Ask for the service rather than waiting to be told about it.
    /// `active=1`.
    pub fn active(mut self) -> Self {
        self.0.params = self.0.params.flag("active=1");
        self
    }

    /// Whether the service response filter lists peers to include or to
    /// exclude.
    pub fn srf_include(mut self, include: bool) -> Self {
        self.0.params = self.0.params.set("srf_include", u8::from(include));
        self
    }

    /// The addresses the service response filter names.
    pub fn srf_mac_list(mut self, addresses: &[&str]) -> Self {
        self.0.params = self.0.params.set("srf_mac_list", addresses.join(","));
        self
    }

    /// The Bloom filter's length, for a filter given as one.
    pub fn srf_bf_len(mut self, len: u32) -> Self {
        self.0.params = self.0.params.set("srf_bf_len", len);
        self
    }

    /// The Bloom filter's index.
    pub fn srf_bf_idx(mut self, index: u32) -> Self {
        self.0.params = self.0.params.set("srf_bf_idx", index);
        self
    }
}

/// `NAN_PUBLISH` - make a service discoverable, answering its instance id.
pub fn publish(params: &Params) -> ReturnsId<PublishId> {
    ReturnsId::new(params.command("NAN_PUBLISH"))
}

/// `NAN_SUBSCRIBE` - look for a service, answering the instance id.
pub fn subscribe(params: &Params) -> ReturnsId<SubscribeId> {
    ReturnsId::new(params.command("NAN_SUBSCRIBE"))
}

/// `NAN_CANCEL_PUBLISH` - stop publishing one instance.
pub fn cancel_publish(id: PublishId) -> Ok_ {
    Ok_::new(format!("NAN_CANCEL_PUBLISH publish_id={id}"))
}

/// `NAN_CANCEL_SUBSCRIBE` - stop looking.
pub fn cancel_subscribe(id: SubscribeId) -> Ok_ {
    Ok_::new(format!("NAN_CANCEL_SUBSCRIBE subscribe_id={id}"))
}

/// `NAN_UPDATE_PUBLISH` - replace a running publish's service-specific
/// information, as a hexdump, without cancelling and re-publishing.
pub fn update_publish(id: PublishId, ssi: &str) -> Ok_ {
    Ok_::new(format!("NAN_UPDATE_PUBLISH publish_id={id} ssi={ssi}"))
}

/// `NAN_PUBLISH_STOP_LISTEN` - stop listening for a publish instance while
/// leaving it published.
///
/// Spelt `id=`, not `publish_id=`, unlike every other command that names one.
pub fn publish_stop_listen(id: PublishId) -> Ok_ {
    Ok_::new(format!("NAN_PUBLISH_STOP_LISTEN id={id}"))
}

/// `NAN_SUBSCRIBE_STOP_LISTEN` - as above, for a subscribe instance.
pub fn subscribe_stop_listen(id: SubscribeId) -> Ok_ {
    Ok_::new(format!("NAN_SUBSCRIBE_STOP_LISTEN id={id}"))
}

/// `NAN_UNPAUSE_PUBLISH` - resume a publish instance paused for one peer.
pub fn unpause_publish(id: PublishId, peer: &str, peer_instance_id: u32) -> Ok_ {
    Ok_::new(format!(
        "NAN_UNPAUSE_PUBLISH publish_id={id} peer_instance_id={peer_instance_id} peer={peer}"
    ))
}

/// `NAN_TRANSMIT` - send a follow-up to a peer that matched.
///
/// `handle` is this device's own publish or subscribe instance;
/// `req_instance_id` is the peer's, as the match event reported it.
pub fn transmit(handle: u32, req_instance_id: u32, address: &str, ssi: Option<&str>) -> Ok_ {
    Ok_::new(
        Params::new()
            .set("handle", handle)
            .set("req_instance_id", req_instance_id)
            .set("address", address)
            .maybe("ssi", ssi)
            .command("NAN_TRANSMIT"),
    )
}

/// `NAN_FLUSH` - drop every USD service, published and subscribed.
pub fn flush() -> Ok_ {
    Ok_::new(String::from("NAN_FLUSH"))
}

/// `NAN_SEND_NIK <peer>` - send this device's NAN identity key to a peer.
///
/// How a paired peer is given what it needs to recognise this device again
/// behind a changed address. Needs `CONFIG_PASN` on top of `CONFIG_NAN`.
pub fn send_nik(peer: &str) -> Ok_ {
    Ok_::new(format!("NAN_SEND_NIK {peer}"))
}

/// `NAN_NIK_FLUSH` - drop the stored NAN identity keys, so pairings have to
/// be established again.
pub fn nik_flush() -> Ok_ {
    Ok_::new(String::from("NAN_NIK_FLUSH"))
}

/// `NAN_START` - join or start a NAN cluster with the current configuration.
pub fn start() -> Ok_ {
    Ok_::new(String::from("NAN_START"))
}

/// `NAN_STOP` - leave the cluster.
pub fn stop() -> Ok_ {
    Ok_::new(String::from("NAN_STOP"))
}

/// `NAN_SET <variable> <value>` - set one cluster configuration variable.
///
/// Space-separated rather than `key=value`: the daemon splits at the first
/// space and takes everything after it as the value, so a value may itself
/// contain spaces.
pub fn set(variable: &str, value: &str) -> Ok_ {
    Ok_::new(format!("NAN_SET {variable} {value}"))
}

/// `NAN_UPDATE_CONF` - apply configuration changed since the cluster started.
pub fn update_conf() -> Ok_ {
    Ok_::new(String::from("NAN_UPDATE_CONF"))
}

/// `NAN_SCHED_CONFIG_MAP` - configure one availability map.
///
/// `map_id` has to come first; the daemon checks for it before tokenising.
/// Bitmaps are `freq:hex` pairs, and none at all clears the map.
pub fn sched_config_map(map_id: u32, bitmaps: &[&str]) -> Ok_ {
    let mut text = format!("NAN_SCHED_CONFIG_MAP map_id={map_id}");
    for bitmap in bitmaps {
        text.push(' ');
        text.push_str(bitmap);
    }
    Ok_::new(text)
}

/// `NAN_NDP_REQUEST` - ask a peer for a data path.
///
/// `handle` is a subscribe instance of this device's; `peer_id` is the peer's
/// instance id from the match. `ndi` names the local data interface, which
/// has to be an interface this daemon already manages.
pub fn ndp_request(params: &Params) -> Ok_ {
    Ok_::new(params.command("NAN_NDP_REQUEST"))
}

/// `NAN_NDP_RESPONSE` - accept or reject a peer's request for a data path.
///
/// The verdict is positional and comes first; everything after it is
/// `key=value`.
pub fn ndp_response(accept: bool, params: &Params) -> Ok_ {
    Ok_::new(params.command_with(
        "NAN_NDP_RESPONSE",
        match accept {
            true => "accept",
            false => "reject",
        },
    ))
}

/// `NAN_NDP_TERMINATE` - tear a data path down.
pub fn ndp_terminate(peer_nmi: &str, init_ndi: &str, ndp_id: NdpId) -> Ok_ {
    Ok_::new(format!(
        "NAN_NDP_TERMINATE peer_nmi={peer_nmi} init_ndi={init_ndi} ndp_id={ndp_id}"
    ))
}

/// `NAN_BOOTSTRAP` - request or authorize bootstrapping with a peer.
///
/// The address is positional and the daemon requires a parameter after it, so
/// `method` is not optional in practice as well as in the parser.
pub fn bootstrap(peer_nmi: &str, handle: u32, method: u16, authorize: bool) -> Ok_ {
    Ok_::new(
        Params::new()
            .set("handle", handle)
            .set("method", method)
            .flag_if("auth", authorize)
            .command_with("NAN_BOOTSTRAP", peer_nmi),
    )
}

/// `NAN_BOOTSTRAP_RESET` - forget bootstrapping state for a peer.
pub fn bootstrap_reset(peer_nmi: &str) -> Ok_ {
    Ok_::new(format!("NAN_BOOTSTRAP_RESET {peer_nmi}"))
}

/// The cipher a NAN pairing uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingCipher {
    /// CCMP-128.
    Ccmp,
    /// GCMP-256.
    Gcmp256,
}

impl PairingCipher {
    /// The name as the daemon spells it. The two it accepts, and no others.
    pub fn as_str(&self) -> &'static str {
        match self {
            PairingCipher::Ccmp => "CCMP",
            PairingCipher::Gcmp256 => "GCMP-256",
        }
    }
}

/// `NAN_PAIR` - request or authorize pairing with a peer.
///
/// The address is positional. `auth` is the pairing method the specification
/// numbers - opportunistic, PASN with a password, or PASN with a stored
/// identity key - rather than a boolean, and is not the bare `auth` token
/// [`bootstrap`] takes.
pub fn pair(peer: &str, params: &Params) -> Ok_ {
    Ok_::new(params.command_with("NAN_PAIR", peer))
}

/// `NAN_PAIR_ABORT` - give up on a pairing in progress.
pub fn pair_abort(peer: &str) -> Ok_ {
    Ok_::new(format!("NAN_PAIR_ABORT {peer}"))
}

/// Build a `NAN_NDP_REQUEST` or the accepting side of a `NAN_NDP_RESPONSE`.
///
/// The two parsers read almost the same keys, so one builder serves both;
/// what only one of them accepts is on that one's own method. Every value is
/// `key=value` despite the daemon comparing the key alone - it splits the
/// token at the `=` first, and a token without one is refused outright, so
/// there are no bare flags here.
#[derive(Debug, Clone, Default)]
pub struct Ndp(Params);

impl Ndp {
    /// Nothing set.
    pub fn new() -> Self {
        Ndp::default()
    }

    /// A local publish or subscribe instance this path belongs to.
    pub fn handle(mut self, handle: u32) -> Self {
        self.0 = self.0.set("handle", handle);
        self
    }

    /// The local data interface to run the path over. It has to be an
    /// interface this daemon already manages.
    pub fn ndi(mut self, ifname: &str) -> Self {
        self.0 = self.0.set("ndi", ifname);
        self
    }

    /// The peer's NAN management address.
    pub fn peer_nmi(mut self, address: &str) -> Self {
        self.0 = self.0.set("peer_nmi", address);
        self
    }

    /// Service-specific information, as a hexdump.
    pub fn ssi(mut self, hex: &str) -> Self {
        self.0 = self.0.set("ssi", hex);
        self
    }

    /// The quality of service asked for: slots per availability window, and
    /// the longest acceptable latency.
    pub fn qos(mut self, min_slots: u8, max_latency: u16) -> Self {
        self.0 = self.0.set("qos", format!("{min_slots}:{max_latency}"));
        self
    }

    /// The cipher suite id for the path.
    pub fn csid(mut self, csid: u8) -> Self {
        self.0 = self.0.set("csid", csid);
        self
    }

    /// A password to derive the key from.
    pub fn password(mut self, password: &str) -> Self {
        self.0 = self.0.set("password", password);
        self
    }

    /// The same, as a hexdump, for a password whose bytes are not printable.
    pub fn password_hex(mut self, hex: &str) -> Self {
        self.0 = self.0.set("pwd_hex", hex);
        self
    }

    /// A pairwise key already agreed, as a hexdump, instead of a password.
    pub fn pmk(mut self, hex: &str) -> Self {
        self.0 = self.0.set("pmk", hex);
        self
    }

    /// The IPv6 link-local interface identifier to advertise, as a hexdump.
    pub fn interface_id(mut self, hex: &str) -> Self {
        self.0 = self.0.set("interface_id", hex);
        self
    }

    /// The group cipher suite id, for a path carrying multicast. The daemon
    /// accepts only its two GTK suites and refuses anything else.
    pub fn gtk_csid(mut self, csid: u8) -> Self {
        self.0 = self.0.set("gtk_csid", csid);
        self
    }

    /// The peer's service instance id - the request side only.
    pub fn peer_id(mut self, id: u32) -> Self {
        self.0 = self.0.set("peer_id", id);
        self
    }

    /// The data path being answered - the response side only.
    pub fn ndp_id(mut self, id: NdpId) -> Self {
        self.0 = self.0.set("ndp_id", id);
        self
    }

    /// The initiator's data interface - the response side only.
    pub fn init_ndi(mut self, ifname: &str) -> Self {
        self.0 = self.0.set("init_ndi", ifname);
        self
    }

    /// Why the request is being rejected - the response side only.
    pub fn reason_code(mut self, reason: u16) -> Self {
        self.0 = self.0.set("reason_code", reason);
        self
    }

    /// The parameters as the command will send them.
    pub fn build(self) -> Params {
        self.0
    }
}

/// Build a `NAN_PAIR`.
#[derive(Debug, Clone, Default)]
pub struct Pair(Params);

impl Pair {
    /// Nothing set.
    pub fn new() -> Self {
        Pair::default()
    }

    /// The pairing method, as the specification numbers it. Not a boolean,
    /// and not the bare `auth` token [`bootstrap`] takes.
    pub fn auth(mut self, method: u8) -> Self {
        self.0 = self.0.set("auth", method);
        self
    }

    /// The local service instance the pairing is for.
    pub fn handle(mut self, handle: u32) -> Self {
        self.0 = self.0.set("handle", handle);
        self
    }

    /// The peer's service instance id.
    pub fn peer_instance_id(mut self, id: u32) -> Self {
        self.0 = self.0.set("peer_instance_id", id);
        self
    }

    /// The cipher to pair with.
    pub fn cipher(mut self, cipher: PairingCipher) -> Self {
        self.0 = self.0.set("cipher", cipher.as_str());
        self
    }

    /// The pairing password.
    pub fn password(mut self, password: &str) -> Self {
        self.0 = self.0.set("password", password);
        self
    }

    /// The same, as a hexdump.
    pub fn password_hex(mut self, hex: &str) -> Self {
        self.0 = self.0.set("pwd_hex", hex);
        self
    }

    /// Answer a peer's pairing rather than starting one. A bare token.
    pub fn responder(mut self) -> Self {
        self.0 = self.0.flag("responder");
        self
    }

    /// The parameters as the command will send them.
    pub fn build(self) -> Params {
        self.0
    }
}

/// What [`peer_info`] should report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerInfo {
    /// The peer's committed availability schedule.
    Schedule,
    /// The availability it says it could offer.
    Potential,
    /// What it says it supports.
    Capabilities,
    /// Its bootstrapping state.
    Bootstrap,
    /// Its pairing state.
    Pairing,
    /// The data paths running with it.
    Ndps,
}

impl PeerInfo {
    /// The name as the daemon spells it.
    pub fn as_str(&self) -> &'static str {
        match self {
            PeerInfo::Schedule => "schedule",
            PeerInfo::Potential => "potential",
            PeerInfo::Capabilities => "capa",
            PeerInfo::Bootstrap => "bootstrap",
            PeerInfo::Pairing => "pairing",
            PeerInfo::Ndps => "ndps",
        }
    }
}

/// `NAN_PEER_INFO <addr> <what> [map_id]` - what this daemon knows about a
/// peer.
///
/// Both arguments are positional, and the shape of the reply follows `what`,
/// so it is answered as variables rather than as a type per kind.
pub fn peer_info(address: &str, what: PeerInfo, map_id: Option<u32>) -> GetPeerInfo {
    GetPeerInfo(match map_id {
        Some(map) => format!("NAN_PEER_INFO {address} {} {map}", what.as_str()),
        None => format!("NAN_PEER_INFO {address} {}", what.as_str()),
    })
}

/// The command [`peer_info`] builds.
#[derive(Debug, Clone)]
pub struct GetPeerInfo(String);

impl Command for GetPeerInfo {
    type Output<'a> = Vars<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.0)
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Vars<'a>> {
        Ok(Vars::new(reply))
    }
}

/// `NAN_STATUS` - the cluster, its peers and this device's services.
pub fn status() -> GetStatus {
    GetStatus
}

/// The command [`status`] builds.
#[derive(Debug, Clone, Copy)]
pub struct GetStatus;

impl Command for GetStatus {
    type Output<'a> = Status<'a>;

    fn to_command(&self) -> Cow<'_, str> {
        Cow::Borrowed("NAN_STATUS")
    }

    fn parse<'a>(&self, reply: &'a str) -> Result<Status<'a>> {
        // The daemon answers FAIL until NAN is running, which is a state
        // rather than a failure - nan_started() reads it back as false
        Ok(Status(match reply.trim_start().starts_with(REPLY_FAIL) {
            true => "",
            false => reply,
        }))
    }
}

/// The `NAN_STATUS` reply.
///
/// Three shapes in one datagram: the cluster's own fields one per line, then
/// a line per peer and a line per service, each carrying several pairs. The
/// per-line records are read as [`Pairs`] rather than through [`Vars`], which
/// would take `peer=02:00:.. paired=1` as one field whose value happens to
/// contain spaces.
#[derive(Debug, Clone, Copy)]
pub struct Status<'a>(&'a str);

impl<'a> Status<'a> {
    /// The cluster's own fields: `nan_started`, `nmi`, `cluster_id`,
    /// `num_services`.
    pub fn vars(&self) -> Vars<'a> {
        Vars::new(self.0)
    }

    /// Whether the daemon has joined a cluster.
    pub fn started(&self) -> bool {
        self.vars().get("nan_started") == Some("1")
    }

    /// This device's NAN management address.
    pub fn nmi(&self) -> Option<&'a str> {
        self.vars().get("nmi")
    }

    /// The cluster's identifier.
    pub fn cluster_id(&self) -> Option<&'a str> {
        self.vars().get("cluster_id")
    }

    /// One record per peer: `peer`, `paired`, `ndp_count`.
    pub fn peers(&self) -> impl Iterator<Item = Pairs<'a>> {
        records(self.0, "peer=")
    }

    /// One record per local service: `service`, `type`, `name`, `sync`.
    pub fn services(&self) -> impl Iterator<Item = Pairs<'a>> {
        records(self.0, "service=")
    }

    /// The reply text, exactly as it arrived.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}
