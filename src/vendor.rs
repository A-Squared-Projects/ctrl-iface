//! Vendor elements: extra information elements this device puts in the
//! frames it sends.
//!
//! A vendor element carries whatever a vendor wants, in frames a standard
//! client would ignore - a beacon that says which fleet a device belongs to,
//! a probe request that carries a serial number. The daemon adds them to the
//! frames named and otherwise leaves them alone.
//!
//! Which frame a set belongs to is a number rather than a name, because the
//! list is the daemon's own `enum wpa_vendor_elem_frame` and grows between
//! releases: naming a subset here would go stale in one direction and be
//! wrong in the other.

use crate::command::{Ok_, ReturnsText};

/// `VENDOR_ELEM_ADD <frame> <hexdump>` - add elements to a frame.
///
/// An empty hexdump is accepted and does nothing, rather than clearing what
/// is there - [`remove_all`] does that.
pub fn add(frame: u8, elements: &str) -> Ok_ {
    Ok_::new(format!("VENDOR_ELEM_ADD {frame} {elements}"))
}

/// `VENDOR_ELEM_GET <frame>` - what a frame carries now, as a hexdump.
///
/// An empty reply for a frame with none, which is nothing set rather than a
/// refusal.
pub fn get(frame: u8) -> ReturnsText {
    ReturnsText::new(format!("VENDOR_ELEM_GET {frame}"))
}

/// `VENDOR_ELEM_REMOVE <frame> <hexdump>` - take particular elements out.
///
/// The hexdump has to match what was added, element for element: the daemon
/// parses it and removes each one it finds, rather than matching the string.
pub fn remove(frame: u8, elements: &str) -> Ok_ {
    Ok_::new(format!("VENDOR_ELEM_REMOVE {frame} {elements}"))
}

/// `VENDOR_ELEM_REMOVE <frame> *` - take them all out.
pub fn remove_all(frame: u8) -> Ok_ {
    Ok_::new(format!("VENDOR_ELEM_REMOVE {frame} *"))
}
