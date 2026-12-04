//! The five emulated validators plus an optional builder peer.
//!
//! One `jamnp-s` endpoint each; reactive handlers (serve CE 128/129/...,
//! accept UP 0, CE 133/...); every inbound and outbound message goes to the
//! observation log. Behaviour is data-driven by the scenario: `m2-emu`
//! executes no core protocol logic.
#![deny(unsafe_code)]

pub mod audit_io;
pub mod avail_io;
pub mod emu;
pub mod judgment_io;
pub mod nut_block;
pub mod preimage_io;
pub mod report_io;
pub mod robustness;
pub mod sync_probe;
pub mod ticket_io;
