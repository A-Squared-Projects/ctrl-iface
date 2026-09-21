//! The daemon's identifiers, each its own type.
//!
//! The control interface spells all of these as bare decimal numbers, so
//! nothing on the wire stops a configurator id reaching a command that wanted
//! a bootstrap id. Giving each one a type does: the mix-up that the daemon
//! answers with a bare `FAIL`, hours later, stops compiling instead.

use core::fmt;
use core::str::FromStr;

macro_rules! ids {
    ($($(#[$meta:meta])* $name:ident,)*) => {
        $(
            $(#[$meta])*
            #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
            pub struct $name(pub u32);

            impl fmt::Display for $name {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    self.0.fmt(f)
                }
            }

            impl FromStr for $name {
                type Err = core::num::ParseIntError;

                fn from_str(text: &str) -> Result<Self, Self::Err> {
                    text.trim().parse().map($name)
                }
            }

            impl From<$name> for u32 {
                fn from(id: $name) -> u32 {
                    id.0
                }
            }
        )*
    };
}

ids! {
    /// A configured network, as `LIST_NETWORKS` and `SET_NETWORK` number them.
    NetworkId,
    /// An entry in the daemon's BSS table, stable while the entry lives.
    ///
    /// Not a BSSID: this is the table index the `BSS` command walks on.
    BssId,
    /// A configured credential, as `LIST_CREDS` and `SET_CRED` number them.
    ///
    /// Distinct from a [`NetworkId`]: credentials are the Interworking and
    /// Hotspot 2.0 side, matched against what an AP advertises rather than
    /// against a name, and the two are numbered separately.
    CredId,
    /// A DPP Configurator.
    ConfiguratorId,
    /// A DPP bootstrapping key.
    BootstrapId,
    /// A DPP PKEX exchange.
    PkexId,
    /// A NAN USD publish instance, as `NAN_PUBLISH` answers it.
    PublishId,
    /// A NAN USD subscribe instance, as `NAN_SUBSCRIBE` answers it.
    SubscribeId,
    /// A stored P2P2 device identity, as `P2P_VALIDATE_DIRA` answers it.
    ///
    /// How a peer behind a randomised address is recognised as one already
    /// paired with.
    DeviceIdentityId,
    /// A NAN data path, as the daemon's `NAN-NDP-*` events report it.
    ///
    /// Assigned by the initiator, not by this daemon: it arrives in an event
    /// and goes back out in `NAN_NDP_RESPONSE` and `NAN_NDP_TERMINATE`.
    NdpId,
}
