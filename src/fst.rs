//! Fast Session Transfer: moving a session between bands.
//!
//! FST lets a device with radios on more than one band - 2.4 GHz and 60 GHz,
//! say - carry a session across from one to the other without the session
//! noticing. Both daemons speak it, and all three commands go to the
//! *global* control socket, the one the daemon was given with `-g`, rather
//! than to a per-interface one: a group spans interfaces, so there is no one
//! interface to address it to.
//!
//! Needs `CONFIG_FST`.

use crate::command::{Ok_, ReturnsText};
use core::fmt;

/// Attach an interface to an FST group.
#[derive(Debug, Clone, Copy)]
pub struct Attach<'a> {
    /// The interface to attach.
    pub ifname: &'a str,
    /// The group to attach it to. Interfaces in one group are the ones a
    /// session can move between.
    pub group: &'a str,
    /// The Link Loss Timeout, in units of 32 microseconds.
    pub llt: Option<u32>,
    /// This interface's priority within the group. Higher wins, and an
    /// interface left at zero is never chosen as a destination.
    pub priority: Option<u8>,
}

impl fmt::Display for Attach<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.ifname, self.group)?;
        if let Some(llt) = self.llt {
            write!(f, " llt={llt}")?;
        }
        if let Some(priority) = self.priority {
            write!(f, " priority={priority}")?;
        }
        Ok(())
    }
}

/// `FST-ATTACH <ifname> <group> [llt=<n>] [priority=<n>]`.
pub fn attach(request: Attach<'_>) -> Ok_ {
    Ok_::new(format!("FST-ATTACH {request}"))
}

/// `FST-DETACH <ifname>` - take an interface out of its group.
pub fn detach(ifname: &str) -> Ok_ {
    Ok_::new(format!("FST-DETACH {ifname}"))
}

/// `FST-MANAGER <request>` - the FST manager's own command language.
///
/// Passed through rather than typed. Its vocabulary - `LIST_GROUPS`,
/// `LIST_IFACES`, `SESSION_ADD`, `SESSION_SET`, `SESSION_INITIATE`,
/// `SESSION_TRANSFER`, `SESSION_TEARDOWN` and the rest - is a second
/// protocol nested inside this one, with its own replies, and a type here
/// would stand in front of it rather than help.
pub fn manager(request: &str) -> ReturnsText {
    ReturnsText::new(format!("FST-MANAGER {request}"))
}
