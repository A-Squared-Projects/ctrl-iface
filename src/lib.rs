//! A Rust client for the wpa_supplicant / hostapd control interface.
//!
//! The control interface is a UNIX datagram socket carrying one command or
//! event per datagram, so a client is a socket rather than a subprocess or a C
//! extension - no `wpa_cli`, and no `libwpa_client`.
//!
//! One protocol serves both daemons: upstream implements it once, in
//! `src/common/wpa_ctrl.c`, which is what `wpa_cli` and `hostapd_cli` both
//! link. Only the socket directory differs.
//!
//! ```no_run
//! use ctrl_iface::{Buf, Client};
//!
//! let mut buf = Buf::new();
//! let mut wpa = Client::open("wlan0")?;
//! println!("{:?}", wpa.status(&mut buf)?.wpa_state());
//! # Ok::<(), ctrl_iface::Error>(())
//! ```
//!
//! Replies borrow from the [`Buf`] the caller passes in rather than from the
//! connection, so nothing is copied and a walk can hold one reply while
//! issuing the next command.
//!
//! # Events
//!
//! A connection receives unsolicited events only after `ATTACH`. The
//! recommended pattern is one connection for commands and a second, attached,
//! for events, so a command's reply is never interleaved with an event.
//!
//! ```no_run
//! use std::time::Duration;
//! use ctrl_iface::{Buf, Client};
//!
//! let mut buf = Buf::new();
//! let mut monitor = Client::open("wlan0")?.attach(&mut buf).map_err(|e| e.source)?;
//! while let Some(event) = monitor.next_event(Duration::from_secs(10), &mut buf)? {
//!     println!("{} {}", event.name, event.params);
//! }
//! # Ok::<(), ctrl_iface::Error>(())
//! ```
//!
//! # Async
//!
//! The `async` feature adds [`AsyncClient`], a tokio driver over the same
//! commands, parsers and walk rules - this crate holds a socket and a loop,
//! and the protocol handling is shared rather than written twice.
//!
//! ```no_run
//! # #[cfg(feature = "async")]
//! # async fn example() -> Result<(), ctrl_iface::Error> {
//! use ctrl_iface::{AsyncClient, Buf};
//!
//! let mut buf = Buf::new();
//! let mut wpa = AsyncClient::open("wlan0")?;
//! println!("{:?}", wpa.status(&mut buf).await?.wpa_state());
//! # Ok(())
//! # }
//! ```
//!
//! It is off by default: tokio is by far the largest thing in the dependency
//! tree, and a blocking caller should not pay for it.
//!
//! # Design
//!
//! The library never retries and never decides policy - what to do when the
//! daemon is unreachable is the caller's call, because only the caller knows
//! whether a repeat is safe. Values passed to the daemon are used verbatim:
//! the case and encoding of a credential are meaningful.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[macro_use]
mod macros;

pub mod ap;
#[cfg(feature = "async")]
pub mod asynchronous;
pub mod client;
pub mod command;
pub mod dpp;
pub mod eap;
pub mod error;
pub mod event;
pub mod fst;
pub mod hostapd;
pub mod id;
pub mod interworking;
pub mod mesh;
pub mod nan;
pub mod p2p;
pub mod params;
pub mod pasn;
pub mod pr;
pub mod qos;
pub mod reply;
pub mod security;
pub mod ssid;
pub mod tdls;
pub mod transport;
pub mod vendor;
pub mod wnm;
pub mod wps;

pub use ap::{Acl, AclAction, AclEntry, AclList, Eviction, ALL_STATIONS};
pub use client::{
    AttachError, Attached, BssWalk, Builder, Client, NetworkWalk, P2pPeerWalk, StationWalk,
};
pub use command::{
    AddInterface, Command, FreqRange, Frequencies, InterfaceKind, MacRandScan, Reply, Role,
    ScanResults, Scans, SignalMonitor,
};
pub use dpp::{Credential, DppConf, DppTx, DppTxStatus, OperatingChannel, Psk};
pub use hostapd::Hostapd;
pub use interworking::{Element, HomeRealm, Range};
pub use params::Params;

#[cfg(feature = "async")]
pub use asynchronous::{
    AsyncAttachError, AsyncAttached, AsyncBssWalk, AsyncClient, AsyncNetworkWalk, AsyncP2pPeerWalk,
    AsyncStationWalk,
};
pub use eap::{Field, Request, Verdict};
pub use error::{Error, ParseError, Result};
pub use event::{Disconnected, Event, EventKind, Priority, SsidTempDisabled, View};
pub use id::{
    BootstrapId, BssId, ConfiguratorId, CredId, DeviceIdentityId, NdpId, NetworkId, PkexId,
    PublishId, SubscribeId,
};
pub use p2p::{
    Apsd, Asp, AspProvision, AutoAccept, ConcurrencyPreference, ConnectionCapability, Dira,
    PeerAddress, Presence, PresenceRequest, Service, ServiceKey, Setting,
};
pub use pasn::{Akm, Cache, CacheEntry, Cipher};
pub use qos::{
    Classifier, Descriptor, Direction, DscpResponse, Ip, IpVersion, Mscs, MscsRequest,
    PolicyStatus, ProtocolFilter, QosCharacteristics, Stream, StreamDirection, TclasProcessing,
    Traffic, Tsid, UserPriority, WmmStatus,
};
pub use reply::{
    Bss, BssMask, Cred, DriverFlags, Links, LogLevel, LogSettings, Network, P2pPeer, Pairs,
    PmksaEntry, ScanResult, SignalPoll, Station, Status, Vars,
};
pub use security::{KeyMgmt, Pmf, Security};
pub use ssid::{
    is_passphrase, is_raw_psk, printf_decode, psk_value, quote, Ssid, PASSPHRASE_MAX_LEN,
    PASSPHRASE_MIN_LEN,
};
pub use tdls::LinkStatus;
pub use transport::{interface_path, Buf, DEFAULT_CTRL_DIR, DEFAULT_TIMEOUT, HOSTAPD_CTRL_DIR};
pub use wnm::{Candidates, Mbo, Neighbor, Sleep, TransitionRequest};
pub use wps::{ApPin, ApSettings, PinCheck, PushButtonTarget, Refusal};
