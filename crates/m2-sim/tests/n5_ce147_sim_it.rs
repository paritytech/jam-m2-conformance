//! Can the N5 bundle-request checks fail?
//!
//! CE 147 is the auditor asking a guarantor for the whole work-package
//! bundle (`simple.md:585-598`), with CE 138 reconstruction as the fallback
//! *"in case the guarantor fails to provide the valid bundle"*. The lane
//! grades the guarantor's side, because that is the side reachable against
//! a node today: the NUT guarantees reports in every run, so an auditor can
//! ask it for a bundle it holds.
//!
//! The simulated node is that guarantor. It holds a bundle coded by the
//! engine through the oracle, serves CE 147 from it, and four faults pose
//! the four ways of getting the answer wrong. Each must cost exactly one of
//! the lane's three rows and leave the other two passing, which is what this
//! test asserts -- a row that fails for two reasons cannot say which.
//!
//! **No exported segments, deliberately.** An erasure root pairs each
//! validator's bundle-shard hash with the root of its segment slices, so a
//! bundle can only be checked against its root where the package exported
//! nothing and the harness holds the whole of what was coded. A package
//! that exports segments leaves the root unrecomputable, which the lane
//! reports as a gap in the evidence rather than as a defect -- and this
//! test pins the other side of that, the case where it *can* be computed.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ed25519_consensus::{SigningKey, VerificationKey};
use jam_std_common::SecretKeyset;
use jamnp_s::cert::san_for_key;
use jamnp_s::clock::{self, VirtualClock};
use jamnp_s::transport::mock::MockNetwork;
use jamnp_s::transport::Transport;
use m2_reference::chain::RefChain;
use m2_scenario::dsl::{Outcome, Severity};
use m2_scenario::scenarios::n5::{self, N5Ctx};
use m2_sim::{SimFault, SimNode};

const NUT_INDEX: usize = 2;
const EMU_INDICES: [usize; 5] = [0, 1, 3, 4, 5];
/// Validators the bundle is coded for, which is the whole set.
const SHARD_COUNT: u16 = 6;

fn san_of(index: usize) -> String {
    let secret = SecretKeyset::trivial(index as u32).ed25519;
    san_for_key(&VerificationKey::from(&SigningKey::from(secret.to_bytes())))
}

/// Ask a simulated guarantor for its bundle and return the rows it earned.
async fn grade(fault: SimFault) -> Vec<(&'static str, Outcome)> {
    let transport = Arc::new(MockNetwork::new()) as Arc<dyn Transport>;
    let oracle = m2_reference::oracle::Oracle::for_tests();
    let harness_chain = Arc::new(RefChain::tiny(&oracle, NUT_INDEX).expect("the harness chain"));
    let node_chain = Arc::new(RefChain::tiny_for(&oracle, NUT_INDEX).expect("the node's chain"));
    let genesis = harness_chain.genesis_hash();

    let node = Arc::new(SimNode::at_index(Arc::clone(&node_chain), fault, NUT_INDEX));
    let bundle: Vec<u8> = (0..6_000u32).map(|i| (i % 251) as u8).collect();
    let (erasure_root, segments_root) = node
        .hold_available(bundle, Vec::new(), SHARD_COUNT)
        .expect("the bundle codes into servable shards");

    let (_nut_addr, serving) = Arc::clone(&node)
        .listen(
            Arc::clone(&transport),
            SigningKey::from([0x90u8; 32]),
            "127.0.0.1:9600".parse::<SocketAddr>().expect("an address"),
        )
        .await
        .expect("the simulated node binds");

    let emu = m2_emu::emu::Emulator::n0_on(
        Arc::clone(&transport),
        EMU_INDICES.to_vec(),
        genesis,
        41_200,
    )
    .await
    .expect("the emulated validators bind");
    let accepting = emu.accept_loop(Arc::clone(&harness_chain));

    let peers: Vec<(u16, SocketAddr, String)> = EMU_INDICES
        .iter()
        .zip(emu.local_addrs())
        .map(|(&index, addr)| (index as u16, addr, san_of(index)))
        .collect();
    node.connect_to(&transport, SigningKey::from([0x91u8; 32]), &peers)
        .await;

    let now = m2_reference::chain::wall_clock_slot();
    emu.avail_planner().set(m2_emu::avail_io::AvailPlan {
        erasure_root,
        segments_root,
        shard_count: SHARD_COUNT,
        // Nothing exported, so CE 139/140/148 are not exercised and the
        // erasure root is recomputable from the bundle alone.
        segment_indices: Vec::new(),
        segment_count: 0,
        honest_slot: now + 1,
        assurance_slots: 2,
        spoiled_from: now + 2,
        nut_index: NUT_INDEX as u16,
    });

    let slot_ms = jam_types::slot_period_sec() * 1000;
    clock::current()
        .sleep(Duration::from_millis(slot_ms * 4))
        .await;

    // The recoding a run does, through the same function a run calls: a
    // test with its own copy of the rule would be grading itself.
    let requests = emu
        .bundles_requested()
        .lock()
        .expect("the bundle requests")
        .clone();
    let bundles =
        m2_runner::real::recoded_bundle_roots(&harness_chain, Some(SHARD_COUNT), requests);

    let ctx = N5Ctx {
        bundles,
        ..Default::default()
    };
    let obs = emu.obs();
    let obs = obs.lock().expect("the observation log");
    let rows = [
        n5::serves_bundles_to_auditors(&ctx),
        n5::serves_the_bundle_the_root_names(&ctx),
        n5::refuses_a_bundle_it_does_not_hold(&ctx),
    ]
    .into_iter()
    .flat_map(|check| (check.run)(&obs))
    .map(|row| (row.name, row.outcome))
    .collect();

    accepting.abort();
    serving.abort();
    rows
}

/// Every outcome reported under `row`, because a check reports one per
/// request and reading only the first is how a fault that broke one of five
/// looks like a pass.
fn outcomes_of<'a>(rows: &'a [(&'static str, Outcome)], row: &str) -> Vec<&'a Outcome> {
    rows.iter()
        .filter(|(name, _)| *name == row)
        .map(|(_, o)| o)
        .collect()
}

fn passed(rows: &[(&'static str, Outcome)], row: &str) -> bool {
    let seen = outcomes_of(rows, row);
    !seen.is_empty() && seen.iter().all(|o| matches!(o, Outcome::Pass))
}

/// Present **and** failing: a row the grading never produced caught nothing.
fn failed(rows: &[(&'static str, Outcome)], row: &str) -> bool {
    outcomes_of(rows, row)
        .iter()
        .any(|o| matches!(o, Outcome::Fail(_)))
}

/// The lane's three rows, so every assertion can say what the other two did.
const ROWS: [&str; 3] = [
    "n5_served_the_bundle_to_an_auditor",
    "n5_bundle_codes_to_the_root_asked_for",
    "n5_refused_a_bundle_it_does_not_hold",
];

#[tokio::test(start_paused = true)]
async fn the_n5_bundle_checks_catch_a_guarantor_that_serves_wrongly() {
    clock::install(Arc::new(VirtualClock::starting_at(1_800_000_000_000)))
        .expect("nothing has read the clock yet");

    let honest = grade(SimFault::None).await;
    for row in ROWS {
        assert!(
            passed(&honest, row),
            "an honest guarantor must pass `{row}`; it reported {:?}",
            outcomes_of(&honest, row)
        );
    }

    // Five auditors ask for the bundle and one of them also asks for a root
    // nobody guaranteed. A lane that asked once would not catch a node that
    // serves one peer and not another.
    assert_eq!(
        outcomes_of(&honest, "n5_served_the_bundle_to_an_auditor").len(),
        EMU_INDICES.len(),
        "every connected auditor should have asked for the bundle"
    );
    assert_eq!(
        outcomes_of(&honest, "n5_refused_a_bundle_it_does_not_hold").len(),
        1,
        "the unknown root should be asked for once, not once per auditor"
    );

    for (fault, broken) in [
        (SimFault::BundleRefused, ROWS[0]),
        (SimFault::BundleWrongBytes, ROWS[1]),
        (SimFault::BundleTruncated, ROWS[1]),
        (SimFault::BundleServedForAnyRoot, ROWS[2]),
    ] {
        let rows = grade(fault).await;
        assert!(
            failed(&rows, broken),
            "`{fault:?}` must make `{broken}` fail; it reported {:?}",
            outcomes_of(&rows, broken)
        );
        for other in ROWS.into_iter().filter(|r| *r != broken) {
            // A refusal leaves nothing to erasure-code, so the root row has
            // no subject rather than a failing one. That is the control
            // doing its job, and it reports a soft "not recomputed" row in
            // its place -- asserted below.
            if fault == SimFault::BundleRefused && other == ROWS[1] {
                continue;
            }
            assert!(
                passed(&rows, other),
                "`{fault:?}` must not disturb `{other}`; it reported {:?}",
                outcomes_of(&rows, other)
            );
        }
    }

    // What a refusal costs beyond its own row: the bundle never arrives, so
    // the root cannot be recomputed and the lane says so rather than
    // reporting a node that served the wrong bytes.
    let refused = grade(SimFault::BundleRefused).await;
    assert!(
        outcomes_of(&refused, ROWS[1]).is_empty(),
        "a refused bundle leaves the root row without a subject; it reported {:?}",
        outcomes_of(&refused, ROWS[1])
    );
    let control = outcomes_of(&refused, "n5_bundle_root_not_recomputed");
    assert!(
        control.iter().all(|o| **o == Outcome::Fail(Severity::Soft)),
        "the control should report a soft row in the row's place; it reported {control:?}"
    );
}
