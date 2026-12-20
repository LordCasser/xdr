//! Pure passive read-only network intrusion detection sensor (`xdr-ndr-sensor`)
//! for the XDR network defense plane (`planes/network`).
//!
//! Strictly passive: never injects, modifies, or drops network traffic.
//! Zero runtime or code coupling to `planes/host` or `planes/app`; cross-plane
//! correlation uses Corelight `Community ID v1` from `xdr-proto`.

pub mod capture;
pub mod config;
pub mod control;
pub mod delivery;
pub mod forensics;
pub mod health;
pub mod ocsf;
pub mod pipeline;
