//! The suite must not be able to ask polkajam what the answer is.
//!
//! This is the one test that is about the crate rather than about an
//! oracle. A conformance suite that links the reference engine stops being
//! a statement about the protocol the moment somebody reaches for it to
//! settle a hard case -- and that reach is reasonable, invisible in review,
//! and fatal, because the suite then grades every other implementation on
//! whether it agrees with polkajam.
//!
//! Keeping the dependency list to the protocol crate makes the mistake
//! impossible rather than discouraged.

#[test]
fn the_suite_depends_on_the_protocol_crate_and_nothing_else() {
    let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .expect("the manifest is readable");
    let deps = manifest
        .split("[dependencies]")
        .nth(1)
        .expect("there is a dependencies section");
    let named: Vec<&str> = deps
        .lines()
        .take_while(|line| !line.starts_with('['))
        .filter(|line| line.contains('='))
        .map(|line| line.split('=').next().unwrap().trim())
        .collect();
    assert_eq!(
        named,
        vec!["jam-m2-oracle-proto"],
        "the conformance suite grew a dependency. If it is an engine, or \
         anything that pulls one in, the suite can no longer claim to be \
         checking the protocol rather than that engine."
    );
}
