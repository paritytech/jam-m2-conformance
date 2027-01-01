//! The checked-in dev genesis is still the answer a live oracle gives.
//!
//! `crates/m2-runner/dev-genesis.bin` holds the encoded `DevSpecIs` that
//! `spec::tiny_spec` builds every run's genesis from, so that a run does not
//! have to ask polkajam for it (`findings.md` §80). A file is a copy, and a
//! copy goes stale: polkajam's bootstrap-service blob lives in its node
//! crate, and a pin bump that changed it would leave the harness building
//! its spec from the old one while the oracle authored blocks against the
//! new one. That disagreement would show up as a genesis-hash mismatch in
//! every run, which is a loud failure but a long way from its cause.
//!
//! This is the short way: ask the oracle the question the file answers, and
//! compare the bytes. It needs an oracle, like every other `_it` test here,
//! and it is the one test that must be run after a re-pin.

use jam_m2_oracle_proto::{Message, DEV_BASE_PORT};
use m2_reference::oracle::Oracle;

/// Where the fixture lives, relative to this crate.
const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/dev-genesis.bin");

#[test]
fn the_checked_in_dev_genesis_matches_the_oracle() {
    let oracle = Oracle::for_tests();
    let fresh = oracle
        .expect(Message::DevSpec {
            base_port: DEV_BASE_PORT,
            // Empty: the fixture is the oracle's default shape, and this
            // test is what pins the two together.
            protocol_parameters: Vec::new(),
        })
        .expect("the oracle builds the dev genesis");
    let Message::DevSpecIs { .. } = &fresh else {
        panic!("DevSpec answered {fresh:?}");
    };

    let held = std::fs::read(FIXTURE).expect("dev-genesis.bin is readable");
    // Encoded rather than compared field by field: the file is written as
    // the encoding of this message, so the encoding is what has to match,
    // and a difference anywhere in it is a difference that matters.
    let fresh = jam_m2_oracle_proto::codec::Encode::encode(&fresh);

    if held != fresh {
        panic!(
            "dev-genesis.bin is {} bytes and the oracle's answer is {}; they differ.\n\
             The pinned polkajam revision has moved the dev genesis. Regenerate with:\n\
             \n    cargo run --release --manifest-path oracle/Cargo.toml --bin m2-oracle \\\n\
             \x20       -- --dev-genesis crates/m2-runner/dev-genesis.bin\n",
            held.len(),
            fresh.len(),
        );
    }
}
