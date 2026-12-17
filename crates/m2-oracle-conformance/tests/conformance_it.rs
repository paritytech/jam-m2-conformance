//! Run the suite against whichever oracle this checkout builds.
//!
//! The suite's reason for existing is to grade an oracle that is not ours,
//! but it has to be run against one that is or it rots: a check nobody
//! executes is prose. So the binary stays the entry point for a third
//! party, and this keeps the checks honest in the meantime.

/// Same contract as the rest of the harness: `M2_ORACLE_BIN` overrides,
/// `third_party/bin/m2-oracle` is where `scripts/prepare-nut.sh` puts it.
fn oracle_binary() -> std::path::PathBuf {
    match std::env::var("M2_ORACLE_BIN") {
        Ok(path) => std::path::PathBuf::from(path),
        Err(_) => std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../third_party/bin/m2-oracle"
        )),
    }
}

#[test]
fn the_oracle_in_this_checkout_conforms() {
    let binary = oracle_binary();
    assert!(
        binary.exists(),
        "no oracle at {}. Build one with `bash scripts/prepare-nut.sh`, or point \
         M2_ORACLE_BIN at one. Skipping quietly would make this test pass by \
         doing nothing, which is worse than failing.",
        binary.display()
    );

    let outcomes = m2_oracle_conformance::run(&binary);
    assert!(!outcomes.is_empty(), "the suite ran no checks");

    let failures: Vec<String> = outcomes
        .iter()
        .filter_map(|o| {
            o.failure.as_ref().map(|why| {
                format!(
                    "  {} / {}: {why}\n    requires: {}",
                    o.group, o.name, o.requires
                )
            })
        })
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} conformance checks failed:\n{}",
        failures.len(),
        outcomes.len(),
        failures.join("\n")
    );
}
