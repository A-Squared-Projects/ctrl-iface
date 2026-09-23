//! Proximity Ranging: secure distance measurement with a peer.
//!
//! Newer than the rest of this crate's subjects - it postdates 2.11, so a
//! released daemon answers `UNKNOWN COMMAND` to all four - and built on
//! PASN, so it needs `CONFIG_PR` *and* `CONFIG_PASN`.
//!
//! [`pasn_start`] takes twenty-nine parameters, which is the largest set in
//! the interface. They are a [`Params`] string rather than twenty-nine
//! typed setters: the feature has not settled, and a builder frozen against
//! an unstable upstream would be wrong more often than it was helpful. The
//! names are listed below so a caller does not have to read the daemon.

use crate::command::Ok_;
use crate::params::Params;

/// `PR_PASN_START <params>` - start a ranging exchange.
///
/// The parameters, as the daemon reads them:
///
/// - `addr=` the peer, `src_addr=` the address to range from
/// - `role=ISTA|RSTA`, `pasn_role=INITIATOR|RESPONDER`
/// - `ranging_type=EDCA|NTB-OPEN-PHY|NTB-SEC-PHY`
/// - `freq=`, `forced_pr_freq=`, `auth=`
/// - `num_bursts_exp=`, `ftmr_retries=`, `burst_duration=`,
///   `ftms_per_burst=`, `interval_time=`
/// - `min_time_between_meas=`, `max_time_between_meas=`,
///   `availability_window=`, `continuous_session_time=`
/// - `ingress_threshold=`, `egress_threshold=`
/// - `request_lci=1`, `request_civicloc=1`, `lmr_feedback=1`,
///   `pd_suppress_results=` — whole-token flags
/// - `password=`, `pmk=` — only read for the authenticated modes
pub fn pasn_start(params: &Params) -> Ok_ {
    Ok_::new(params.command("PR_PASN_START"))
}

/// `PR_SET_DIK_CONTEXT <params>` - set the device identity key context.
///
/// Takes the bare token `self` for this device's own, and `dik=`,
/// `password=` and `pmk=` for a peer's.
pub fn set_dik_context(params: &Params) -> Ok_ {
    Ok_::new(params.command("PR_SET_DIK_CONTEXT"))
}

/// `PR_CLEAR_DIK_CONTEXT` - forget every stored identity key.
pub fn clear_dik_context() -> Ok_ {
    Ok_::new(String::from("PR_CLEAR_DIK_CONTEXT"))
}

/// `PR_RANGING_ABORT` - give up on a ranging exchange in progress.
pub fn ranging_abort() -> Ok_ {
    Ok_::new(String::from("PR_RANGING_ABORT"))
}
