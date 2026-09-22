//! 802.11s mesh: joining a mesh, peering, and the SAE cache.
//!
//! A mesh is neither infrastructure nor P2P - every node forwards for the
//! others, and peering is largely autonomous. So these eight commands are
//! setup and exceptions, and a caller spends most of its time reading
//! events: `MESH-GROUP-STARTED`, `MESH-PEER-CONNECTED`,
//! `MESH-PEER-DISCONNECTED`, `MESH-SAE-AUTH-FAILURE` and the rest report
//! what the daemon does by itself.
//!
//! All eight need `CONFIG_MESH`; [`pmksa_get`] and [`pmksa_add`] also need
//! `CONFIG_PMKSA_CACHE_EXTERNAL`, so a daemon can answer the other six and
//! `UNKNOWN COMMAND` to those two.
//!
//! ```no_run
//! use ctrl_iface::{mesh, Buf, Client, NetworkId};
//!
//! let mut buf = Buf::new();
//! let mut wpa = Client::open("wlan0")?;
//! // The daemon names the interface when the caller does not, and the name
//! // is what leaving it needs back
//! let ifname = wpa.send(mesh::interface_add(None), &mut buf)?.to_owned();
//! wpa.send(mesh::group_add(NetworkId(0)), &mut buf)?;
//! wpa.send(mesh::group_remove(&ifname), &mut buf)?;
//! # Ok::<(), ctrl_iface::Error>(())
//! ```

use crate::command::{Ok_, ReturnsText};
use crate::id::NetworkId;

/// `MESH_INTERFACE_ADD [ifname=<name>]` - create a virtual interface for a
/// mesh, answering its name.
///
/// Worth doing even where the device has nothing else to do: the mesh gets
/// its own interface, so a station connection on the original keeps running,
/// and [`group_remove`] refuses to remove the interface it was sent on when
/// that interface is one this command created.
///
/// Without a name the daemon picks one - `mesh0`, `mesh1` - and answers with
/// it. That reply is not decoration: it is what [`group_remove`] needs.
pub fn interface_add(ifname: Option<&str>) -> ReturnsText {
    ReturnsText::new(match ifname {
        Some(name) => format!("MESH_INTERFACE_ADD ifname={name}"),
        None => String::from("MESH_INTERFACE_ADD"),
    })
}

/// `MESH_GROUP_ADD <network id>` - join a mesh, using a configured network.
///
/// Not a fresh set of parameters: the daemon looks the id up and refuses it
/// unless the network's `mode` is mesh *and* its `key_mgmt` is `NONE`, `SAE`
/// or `SAE-EXT-KEY`. So the mesh is described with
/// [`set_network`](crate::Client::set_network) first, and this starts it.
pub fn group_add(id: NetworkId) -> Ok_ {
    Ok_::new(format!("MESH_GROUP_ADD {id}"))
}

/// `MESH_GROUP_REMOVE <ifname>` - leave a mesh.
///
/// By interface name, where [`group_add`] takes a network id - the one
/// asymmetry in the pair, and why the name [`interface_add`] answered is
/// worth keeping.
///
/// Refused where the interface named is the one this command arrived on and
/// was itself created by [`interface_add`]: a connection cannot remove the
/// interface it is speaking over, so leaving that way needs a second one.
pub fn group_remove(ifname: &str) -> Ok_ {
    Ok_::new(format!("MESH_GROUP_REMOVE {ifname}"))
}

/// `MESH_PEER_ADD <peer> [duration=<seconds>]` - open a link to a peer the
/// daemon has found but not peered with.
///
/// The daemon finds `" duration="` with its leading space and cuts the
/// command there, so the address comes first and exactly one space follows
/// it. Without a duration the link has none.
pub fn peer_add(peer: &str, duration: Option<u32>) -> Ok_ {
    Ok_::new(match duration {
        Some(seconds) => format!("MESH_PEER_ADD {peer} duration={seconds}"),
        None => format!("MESH_PEER_ADD {peer}"),
    })
}

/// `MESH_PEER_REMOVE <peer>` - close a link.
pub fn peer_remove(peer: &str) -> Ok_ {
    Ok_::new(format!("MESH_PEER_REMOVE {peer}"))
}

/// `MESH_LINK_PROBE <peer> [payload=<hexdump>]` - send a frame to measure a
/// link.
///
/// An odd number of payload digits is refused outright rather than rounded
/// down - unlike the frame classifier in
/// [`mscs`](crate::qos::mscs), which drops the last one silently. The frame
/// goes out through the driver, so one without the capability fails here
/// rather than at association.
pub fn link_probe(peer: &str, payload: Option<&str>) -> Ok_ {
    Ok_::new(match payload {
        Some(hex) => format!("MESH_LINK_PROBE {peer} payload={hex}"),
        None => format!("MESH_LINK_PROBE {peer}"),
    })
}

/// Whose cached SAE keys [`pmksa_get`] should report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peer<'a> {
    /// One peer, by address.
    Address(&'a str),
    /// Every peer.
    Any,
}

/// `MESH_PMKSA_GET <peer|any>` - the cached SAE keys, for a caller keeping
/// the cache itself.
///
/// One entry per line, as `<peer> <pmkid> <pmk> <expiry in seconds>`, in the
/// form [`pmksa_add`] reads back: the text is meant to be round-tripped
/// rather than taken apart, and doing so carries a key across a restart
/// without this crate reading it.
pub fn pmksa_get(peer: Peer<'_>) -> ReturnsText {
    ReturnsText::new(match peer {
        Peer::Address(address) => format!("MESH_PMKSA_GET {address}"),
        Peer::Any => String::from("MESH_PMKSA_GET any"),
    })
}

/// `MESH_PMKSA_ADD <entry>` - put an entry back, as [`pmksa_get`] reported
/// it.
///
/// Accepted before the mesh interface exists, and meant to be: an entry
/// restored first stops the daemon sending a commit message the peer would
/// have to answer.
pub fn pmksa_add(entry: &str) -> Ok_ {
    Ok_::new(format!("MESH_PMKSA_ADD {entry}"))
}
