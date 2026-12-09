//! Can the N5 auditor checks fail?
//!
//! N5 landed with unit coverage over hand-built byte strings and nothing
//! else: every row had been shown to read a `SeenAnnouncement` correctly, and
//! no row had ever been shown to fire at a *node*. That is the gap this file
//! closes, and it is the same gap `n4_sim_it` closed for availability --
//! until a stand-in makes the mistake a row describes, nobody knows the row
//! is a row.
//!
//! The stand-in is an **auditor** here. One work-package is guaranteed and
//! assured to availability on the reference chain, which is what obliges an
//! audit at all (`auditing.tex`, eq. `auditselection`); the block that made
//! it available is handed to the node, and the node broadcasts an intent to
//! audit it over CE 144. What it owes is computed from its own Bandersnatch
//! key by the harness, through the same `auditable_blocks` a real run uses,
//! so the grading is not against the node's own claims.
//!
//! **Two rows are reachable only through the superseded shape**, and that is
//! a fact about the wire rather than about this test: a current-revision
//! initial-tranche announcement declares no cores at all
//! (`simple.md:762-764`), so "announced the required reports" and "announced
//! a report twice" have nothing to read on it. The faults that reach them
//! therefore cost the format row too, and the assertions below record that
//! instead of hiding it. When `feat/tranche-redesign` lands and the current
//! shape declares its cores again (`findings.md` §32, §48), those two rows
//! become reachable without a format defect.
//!
//! **The judgments are graded from the same run**, because the same node
//! owes both halves: `simple.md:792-794` makes a judgment the conclusion of
//! an announcement, and a stand-in that announced in one test and judged in
//! another could never be caught announcing an audit it never finished. It
//! also costs nothing -- [`drive_to_availability`] is the expensive part of
//! this file and neither protocol changes it.
//!
//! **Two CE 145 faults cost two rows each**, and the assertions say so. A
//! frame that does not decode leaves no judgment behind it, so the report
//! the node owed is unjudged as well as unreadable; that is the shape of the
//! defect and not an imprecision in the faults.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ed25519_consensus::{SigningKey, VerificationKey};
use jam_std_common::{Entropy, SecretKeyset};
use jamnp_s::cert::san_for_key;
use jamnp_s::clock::{self, VirtualClock};
use jamnp_s::transport::mock::MockNetwork;
use jamnp_s::transport::Transport;
use m2_reference::chain::RefChain;
use m2_scenario::dsl::{Outcome, Severity};
use m2_scenario::scenarios::n5::{self, N5Ctx};
use m2_sim::{SimFault, SimNode};

/// The simulated node's validator index, and so the key whose audit duty the
/// harness computes.
const NUT_INDEX: usize = 2;
const EMU_INDICES: [usize; 5] = [0, 1, 3, 4, 5];
/// The core the package is guaranteed on.
const CORE: u16 = 0;
/// How many slots the assurance loop is given to carry one report over the
/// availability threshold. Generous; it takes a handful.
const AVAILABILITY_SLOTS: u32 = 24;
/// How long the forwarding probe waits for the stand-in to judge something.
///
/// Generous against the virtual clock, which costs nothing: the probe polls
/// once a second and the judgments are already in by the time it first
/// looks.
const PROBE_BUDGET_SECS: u64 = 60;

/// Slots authored before anything is guaranteed.
///
/// A fresh chain starts at genesis whatever the clock says, and the engine
/// refuses to compose a guarantee for an epoch its state has never reached.
/// A run of slots rather than one: a refine also needs a lookup anchor that
/// is not too old, and after a single jump from genesis the only earlier
/// block is genesis itself.
const WALK_SLOTS: u32 = 12;

/// How many slots are tried when looking for one the NUT holds a core at.
///
/// The core assignment rotates, and a report to withhold has to be
/// guaranteed on a core the NUT does *not* hold -- so the composer needs a
/// slot where the NUT holds one at all. A rotation's worth is more than
/// enough.
const WITHHELD_SLOT_SCAN: u32 = 16;

fn san_of(index: usize) -> String {
    san_for_key(&verification_key(index))
}

/// One validator's Ed25519 public key.
fn public_of(index: usize) -> [u8; 32] {
    verification_key(index).to_bytes()
}

fn verification_key(index: usize) -> VerificationKey {
    let secret = SecretKeyset::trivial(index as u32).ed25519;
    VerificationKey::from(&SigningKey::from(secret.to_bytes()))
}

/// A block that made a work-report available, and what it obliges.
struct Obliging {
    chain: Arc<RefChain>,
    header_hash: [u8; 32],
    /// `banderout(H_vrfsig)` of that block's header: what the announcement's
    /// signature is taken over.
    entropy: Entropy,
    /// `(core, report)` pairs the NUT's own key requires it to announce.
    required: Vec<(u16, [u8; 32])>,
    /// A report the reference guaranteed for real and the harness never
    /// distributes: the fetch probe's subject (`findings.md` §55).
    ///
    /// Composed once for the whole file, like the chain above and for a
    /// sharper reason: composing it per fault walks the reference's epoch
    /// view forward with the virtual clock, and by the twelfth fault the
    /// view can no longer answer for the slot being asked about.
    withheld: m2_reference::reports::ScheduledReport,
}

/// Guarantee one package and assure it to availability, and return the block
/// that made it so.
///
/// Driven once for the whole file rather than per fault: the loop is the
/// expensive part and none of the faults change it. The chain it builds is
/// shared by the harness and the stand-in, which is sound here because this
/// node authors nothing -- the divergence other lanes keep two chains for
/// does not arise.
fn drive_to_availability() -> Obliging {
    let oracle = m2_reference::oracle::Oracle::for_tests();
    let chain = RefChain::tiny(&oracle, NUT_INDEX).expect("the reference chain");
    let from = m2_reference::chain::wall_clock_slot();
    let authored = (from..from + WALK_SLOTS)
        .filter(|&slot| matches!(chain.author_block(slot), Ok(Some(_))))
        .count();
    assert!(
        authored > 1,
        "the chain must reach the current epoch and leave a recent anchor behind it \
         before it can refine; it authored {authored} block(s)"
    );
    let item = m2_reference::reports::trivial_work_item();
    let work = chain
        .guarantee_work(vec![item], CORE)
        .expect("the package is guaranteed");
    chain
        .submit_guarantee(&work.guarantee)
        .expect("the guarantee is pooled");

    let secret = SecretKeyset::trivial(NUT_INDEX as u32).bandersnatch;
    let mut slot = chain.best_slot().expect("a best slot") + 1;
    for _ in 0..AVAILABILITY_SLOTS {
        let (anchor, _) = chain.best_block().expect("a best block");
        let engaged = chain.engaged_cores().expect("the engaged cores");
        if !engaged.is_empty() {
            // Every validator assures. Availability needs a clear ⅔
            // super-majority (`reporting_assurance.tex`, eq.
            // `availableworkreports`), which at |κ| = 6 is five, and this
            // test is not the place to probe that boundary.
            let assurances: Vec<_> = (0..jam_types::max_val_count())
                .map(|v| {
                    m2_reference::assurance::as_received(
                        &m2_reference::assurance::sign_assurance(v, anchor, &engaged),
                        v,
                    )
                })
                .collect();
            chain
                .submit_assurances(&assurances)
                .expect("the assurances are pooled");
        }
        let Ok(Some(block)) = chain.author_block(slot) else {
            slot += 1;
            continue;
        };
        slot += 1;
        let required = chain
            .required_announcement_at(&block, &secret)
            .expect("the parent state is available")
            .expect("the parent of an authored block is on the chain");
        if !required.is_empty() {
            // Scanned for a slot the NUT holds a core at rather than taking
            // the next one: the assignment rotates, and
            // `report_to_distribute` guarantees on a core the NUT does
            // *not* hold, which it can only pick once it knows which one
            // the NUT has.
            let from = chain.next_slot();
            let withheld = (from..from + WITHHELD_SLOT_SCAN)
                .find_map(|s| {
                    chain
                        .report_to_distribute(
                            vec![m2_emu::report_io::withheld_item()],
                            NUT_INDEX as u16,
                            s,
                        )
                        .ok()
                        .flatten()
                })
                .expect("some slot in the scan assigns the NUT a core to guarantee beside");
            return Obliging {
                header_hash: block.header.hash().0,
                entropy: m2_reference::audit::header_entropy(&block.header.entropy_source),
                required: required.into_iter().map(|(c, r)| (c, r.0)).collect(),
                chain: Arc::new(chain),
                withheld,
            };
        }
    }
    panic!("no block made a work-report available within {AVAILABILITY_SLOTS} slots");
}

/// Run one announcement against a simulated node and return the rows it
/// earned.
async fn grade(
    fault: SimFault,
    obliging: &Obliging,
    base_port: u16,
) -> Vec<(&'static str, Outcome)> {
    let transport = Arc::new(MockNetwork::new()) as Arc<dyn Transport>;
    let genesis = obliging.chain.genesis_hash();

    let node = Arc::new(SimNode::at_index(
        Arc::clone(&obliging.chain),
        fault,
        NUT_INDEX,
    ));
    let (_nut_addr, serving) = Arc::clone(&node)
        .listen(
            Arc::clone(&transport),
            SigningKey::from([0x90u8; 32]),
            format!("127.0.0.1:{base_port}")
                .parse::<SocketAddr>()
                .expect("an address"),
        )
        .await
        .expect("the simulated node binds");

    let emu = m2_emu::emu::Emulator::n0_on(
        Arc::clone(&transport),
        EMU_INDICES.to_vec(),
        genesis,
        base_port + 10,
    )
    .await
    .expect("the emulated validators bind");
    // Set before any connection comes up: the probe task reads it once, at
    // the start of the connection it rides on, so a run that turned this on
    // afterwards would publish nothing and the receive-side rows would
    // report themselves unexercised against a node that would have passed.
    // The fetch probe's subject: a report the reference guaranteed for real
    // and the harness never distributes. Without it the probe has nothing
    // credible to name, and `n5_ce136_request`, `n5_ce147_request` and
    // `n5_ce145_audit` all report themselves unexercised (`findings.md`
    // §55).
    let withheld = obliging.withheld.clone();
    emu.add_harness_report(withheld.clone());
    emu.set_withheld_report(withheld.clone());
    emu.publish_negative_judgments(PROBE_BUDGET_SECS);
    let accepting = emu.accept_loop(Arc::clone(&obliging.chain));

    // An announcement is a broadcast to the other auditors, so the node
    // needs a connection to each of them before it has anything to grade.
    let peers: Vec<(u16, SocketAddr, String)> = EMU_INDICES
        .iter()
        .zip(emu.local_addrs())
        .map(|(&index, addr)| (index as u16, addr, san_of(index)))
        .collect();
    node.connect_to(&transport, SigningKey::from([0x91u8; 32]), &peers)
        .await;

    node.send_announcement(obliging.header_hash, &obliging.entropy, &obliging.required)
        .await;
    // The conclusion of the audit the announcement just promised
    // (`simple.md:792-794`), on the same connections.
    node.send_judgment(&obliging.required).await;
    // Long enough for every stream to be accepted and read, for the
    // forwarding probe to notice the judgments and publish, and for what the
    // node does about it to come back.
    clock::current().sleep(Duration::from_millis(8_000)).await;

    let heard = emu.nut_announcements();
    let judged = emu.nut_judgments();
    let published = emu.published_judgments();
    let asked = emu.nut_reports_asked();
    let bundles_asked = emu.nut_bundles_asked();
    let ctx = N5Ctx {
        heard: heard.lock().expect("the announcements").clone(),
        // The same mapping a real run makes, through the same function.
        blocks: m2_runner::real::auditable_blocks(&obliging.chain, NUT_INDEX),
        auditor_peers: EMU_INDICES.iter().map(|&i| i as u16).collect(),
        nut_index: NUT_INDEX as u16,
        // This stand-in announces and judges; it is not asked for a
        // bundle. The CE 147 rows therefore report themselves unexercised
        // here, and `n5_ce147_sim_it.rs` is the test that poses them.
        bundles: Vec::new(),
        judgments: judged.lock().expect("the judgments").clone(),
        published: published.lock().expect("the published").clone(),
        reports_asked: asked.lock().expect("the requests").clone(),
        bundles_asked: bundles_asked.lock().expect("the bundle requests").clone(),
        withheld: Some(n5::WithheldReport {
            report_hash: withheld.report_hash,
            erasure_root: withheld.erasure_root,
            cohort: withheld.cohort.clone(),
        }),
        // The public half of the key the stand-in signs its judgments with,
        // derived the same way `san_of` derives a certificate name, so the
        // signature row is checking a real agreement between two
        // derivations rather than a value handed to both sides.
        nut_ed25519: Some(public_of(NUT_INDEX)),
    };

    let obs = emu.obs();
    let obs = obs.lock().expect("the observation log");
    let rows = n5::all(&ctx)
        .into_iter()
        .flat_map(|check| (check.run)(&obs))
        .map(|row| (row.name, row.outcome))
        .collect();

    accepting.abort();
    serving.abort();
    rows
}

/// Every outcome reported under `row`, because a check reports one per
/// subject and reading only the first is how a fault that broke one of five
/// looked like a pass.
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

/// The duty rows against a shape that declares no cores, which is the
/// current revision's initial-tranche announcement.
const DUTY_ROWS: [&str; 4] = [
    "n5_announced_when_required",
    "n5_announced_only_when_obliged",
    "n5_one_initial_announcement_per_block",
    "n5_announced_to_every_auditor",
];

/// The same duties against a shape that declares its cores.
///
/// Three of the four rows are the same row. The fourth differs because the
/// "never twice" rule is read through what the wire carries: per report
/// where the reports are on it, and per message where they are not
/// (`simple.md:755-756`, `:762-764`). A list that named only one of the two
/// would call the other shape's grading a gap.
const DECLARED_DUTY_ROWS: [&str; 4] = [
    "n5_announced_when_required",
    "n5_announced_only_when_obliged",
    "n5_report_announced_once",
    "n5_announced_to_every_auditor",
];

/// Every CE 145 row, which an honest auditor owes in full.
///
/// Listed rather than checked one at a time because the interesting property
/// is the whole set: a node that announces correctly and judges correctly
/// should earn all six, and each fault below should cost exactly one of
/// them.
/// The receive side: what `simple.md:800-806` asks of a node *told* that a
/// report is invalid.
const RECEIVE_ROWS: [&str; 5] = [
    "n5_accepted_the_negative_judgment",
    "n5_forwarded_the_negative_judgment",
    "n5_asked_for_the_judged_report",
    "n5_asked_a_guarantor_for_the_bundle",
    "n5_published_its_own_judgment",
];

const JUDGMENT_ROWS: [&str; 6] = [
    "n5_judged_a_required_report",
    "n5_judged_a_report_it_owed",
    "n5_judgment_reached_every_auditor",
    "n5_judgment_signature_verifies",
    "n5_judgment_declares_the_signer",
    "n5_judgment_decodes",
];

#[tokio::test(start_paused = true)]
async fn the_n5_announce_checks_catch_an_auditor_that_announces_wrongly() {
    clock::install(Arc::new(VirtualClock::starting_at(1_800_000_000_000)))
        .expect("nothing has read the clock yet");
    let obliging = drive_to_availability();
    assert!(
        !obliging.required.is_empty(),
        "the run must oblige an audit, or every row below is vacuous"
    );

    let honest = grade(SimFault::None, &obliging, 9700).await;
    for row in DUTY_ROWS {
        assert!(
            passed(&honest, row),
            "the honest auditor must pass {row}; it reported {:?}",
            outcomes_of(&honest, row)
        );
    }
    assert!(
        passed(&honest, "n5_announcement_is_current_format"),
        "and it announces in the current format: {:?}",
        outcomes_of(&honest, "n5_announcement_is_current_format")
    );
    // The selection row has nothing to read on the current shape, and says
    // so rather than passing: the control reports a soft "not exercised" row
    // in its place. That it is reported at all is the property worth
    // pinning -- a gate that quietly passed would make the lane look greener
    // than the run was.
    assert!(
        outcomes_of(&honest, "n5_no_declared_cores_to_compare")
            .iter()
            .any(|o| **o == Outcome::Fail(Severity::Soft)),
        "the cores row is unexercised against a shape that declares none: {:?}",
        outcomes_of(&honest, "n5_no_declared_cores_to_compare")
    );
    // The same auditor's other half. An announcement without a judgment is
    // an audit that did not happen (`simple.md:792-794`), so an honest
    // stand-in owes every one of these in the same run.
    for row in JUDGMENT_ROWS {
        assert!(
            passed(&honest, row),
            "the honest auditor must pass {row}; it reported {:?}",
            outcomes_of(&honest, row)
        );
    }
    assert!(
        passed(&honest, "n5_judged_honest_work_valid"),
        "and it judges the reference's own work valid: {:?}",
        outcomes_of(&honest, "n5_judged_honest_work_valid")
    );
    // The receive side. Both rows must be *present* here, which is the part
    // worth asserting separately: they depend on the harness having
    // published a negative judgment at all, and a probe that never fired
    // would leave them reporting themselves unexercised -- which reads like
    // a pass in a list of greens and is not one.
    for row in RECEIVE_ROWS {
        assert!(
            !outcomes_of(&honest, row).is_empty(),
            "{row} must be exercised: the harness publishes a negative judgment for it"
        );
        assert!(
            passed(&honest, row),
            "the honest auditor must pass {row}; it reported {:?}",
            outcomes_of(&honest, row)
        );
    }

    for (fault, broken, port) in [
        (
            SimFault::AuditNeverAnnounces,
            "n5_announced_when_required",
            9800,
        ),
        (
            SimFault::AuditAnnouncesQuietBlock,
            "n5_announced_only_when_obliged",
            9900,
        ),
        (
            SimFault::AuditAnnouncesTwice,
            "n5_one_initial_announcement_per_block",
            10_000,
        ),
        (
            SimFault::AuditAnnouncesToOnePeer,
            "n5_announced_to_every_auditor",
            10_100,
        ),
        (
            SimFault::AuditAnnouncesSupersededFormat,
            "n5_announcement_is_current_format",
            10_200,
        ),
        (
            SimFault::AuditAnnouncesAnEmptyCore,
            "n5_announced_the_required_reports",
            10_300,
        ),
        (
            SimFault::AuditRepeatsAReport,
            "n5_report_announced_once",
            10_400,
        ),
        (
            SimFault::AuditAnnouncesUnreadableBytes,
            "n5_announcement_decodes",
            10_500,
        ),
        (
            SimFault::AuditNeverJudges,
            "n5_judged_a_required_report",
            10_700,
        ),
        (
            SimFault::AuditJudgesAReportItDoesNotOwe,
            "n5_judged_a_report_it_owed",
            10_800,
        ),
        (
            SimFault::AuditJudgesToOnePeer,
            "n5_judgment_reached_every_auditor",
            10_900,
        ),
        (
            SimFault::AuditSignsJudgmentBadly,
            "n5_judgment_signature_verifies",
            11_000,
        ),
        (
            SimFault::AuditJudgmentDeclaresAnotherValidator,
            "n5_judgment_declares_the_signer",
            11_100,
        ),
        (
            SimFault::AuditJudgesHonestWorkInvalid,
            "n5_judged_honest_work_valid",
            11_200,
        ),
        (
            SimFault::AuditJudgmentUnreadableBytes,
            "n5_judgment_decodes",
            11_300,
        ),
        (
            SimFault::AuditJudgmentLengthPrefixed,
            "n5_judgment_decodes",
            11_400,
        ),
        (
            SimFault::AuditRefusesANegativeJudgment,
            "n5_accepted_the_negative_judgment",
            11_650,
        ),
        (
            SimFault::AuditDoesNotForwardANegativeJudgment,
            "n5_forwarded_the_negative_judgment",
            11_700,
        ),
        (
            SimFault::AuditEchoesANegativeJudgmentBack,
            "n5_forwarded_the_negative_judgment",
            11_800,
        ),
        (
            SimFault::AuditDoesNotAskForAJudgedReport,
            "n5_asked_for_the_judged_report",
            11_900,
        ),
        (
            SimFault::AuditAsksTheWrongPeerForAJudgedReport,
            "n5_asked_for_the_judged_report",
            12_000,
        ),
        (
            SimFault::AuditDoesNotAskForTheBundle,
            "n5_asked_a_guarantor_for_the_bundle",
            12_100,
        ),
        (
            SimFault::AuditDoesNotPublishItsOwnJudgment,
            "n5_published_its_own_judgment",
            12_200,
        ),
    ] {
        let rows = grade(fault, &obliging, port).await;
        assert!(
            failed(&rows, broken),
            "{fault:?} must make {broken} fail; it reported {:?}",
            outcomes_of(&rows, broken)
        );
    }

    // The signer and the signature are two rows because the validator
    // index is outside the signature, and this is the claim that proves it:
    // a node that signs correctly and labels itself as its neighbour must
    // fail exactly one of them. If verification ran against the key the
    // judgment *declares*, both would fail and a reader could not tell a
    // mislabelled judgment from a badly signed one.
    let mislabelled = grade(
        SimFault::AuditJudgmentDeclaresAnotherValidator,
        &obliging,
        11_500,
    )
    .await;
    assert!(
        failed(&mislabelled, "n5_judgment_declares_the_signer"),
        "a judgment declaring another validator must fail the signer row: {:?}",
        outcomes_of(&mislabelled, "n5_judgment_declares_the_signer")
    );
    assert!(
        passed(&mislabelled, "n5_judgment_signature_verifies"),
        "and must not disturb the signature row: {:?}",
        outcomes_of(&mislabelled, "n5_judgment_signature_verifies")
    );

    // The converse separation. A judgment signed over the wrong verdict is
    // correctly labelled, so only the signature row may move.
    let misigned = grade(SimFault::AuditSignsJudgmentBadly, &obliging, 11_600).await;
    assert!(
        passed(&misigned, "n5_judgment_declares_the_signer"),
        "a badly signed judgment still declares its signer: {:?}",
        outcomes_of(&misigned, "n5_judgment_declares_the_signer")
    );

    // The lane's whole argument, against a node rather than a byte string.
    //
    // The pinned node announces in the shape `aa0e2b8` replaced
    // (`findings.md` §32). If that cost the duty rows as well, every N5 row
    // would fail for one cause on every run against it, and a lane whose
    // every row fails stops being read. It costs exactly one.
    let superseded = grade(SimFault::AuditAnnouncesSupersededFormat, &obliging, 10_600).await;
    for row in DECLARED_DUTY_ROWS {
        assert!(
            passed(&superseded, row),
            "the superseded shape must not disturb {row}; it reported {:?}",
            outcomes_of(&superseded, row)
        );
    }
    // And the shape that declares its cores makes the selection row readable,
    // which is how the row is known to pass rather than merely to be absent.
    assert!(
        passed(&superseded, "n5_announced_the_required_reports"),
        "an auditor announcing the right reports passes the cores row: {:?}",
        outcomes_of(&superseded, "n5_announced_the_required_reports")
    );

    // Which faults cannot be isolated is part of the result, not a footnote.
    //
    // Both rows below are only reachable on a shape that declares its cores,
    // and the only such shape today is the superseded one -- so each of these
    // faults necessarily fails the format row too. Neither is a defect in the
    // lane: they are what the current wire format leaves ungradeable.
    for (fault, port) in [
        (SimFault::AuditAnnouncesAnEmptyCore, 10_700),
        (SimFault::AuditRepeatsAReport, 10_800),
    ] {
        let rows = grade(fault, &obliging, port).await;
        assert!(
            failed(&rows, "n5_announcement_is_current_format"),
            "{fault:?} can only be posed in the superseded shape: {:?}",
            outcomes_of(&rows, "n5_announcement_is_current_format")
        );
    }

    // An unreadable frame produces no announcement, so the rows that read
    // one report themselves unexercised rather than passing. A row that
    // passed on silence would make a node sending garbage look conformant.
    let unreadable = grade(SimFault::AuditAnnouncesUnreadableBytes, &obliging, 10_900).await;
    assert!(
        failed(&unreadable, "n5_announced_when_required"),
        "garbage on the wire is not an announcement: {:?}",
        outcomes_of(&unreadable, "n5_announced_when_required")
    );
    assert!(
        outcomes_of(&unreadable, "n5_nothing_announced")
            .iter()
            .any(|o| **o == Outcome::Fail(Severity::Soft)),
        "and the rows that need one to read say so: {:?}",
        outcomes_of(&unreadable, "n5_nothing_announced")
    );

    // Announcing about a block the run does not hold is soft, and announcing
    // about one it holds that obliged nothing is hard. The quiet-block fault
    // names a real parent for exactly this reason -- if it tripped the soft
    // row instead, the hard one would still be unproven.
    let quiet = grade(SimFault::AuditAnnouncesQuietBlock, &obliging, 11_000).await;
    assert!(
        outcomes_of(&quiet, "n5_announced_about_an_unknown_block").is_empty(),
        "the parent is a block the run holds: {:?}",
        outcomes_of(&quiet, "n5_announced_about_an_unknown_block")
    );
    assert!(
        outcomes_of(&quiet, "n5_announced_only_when_obliged")
            .iter()
            .any(|o| **o == Outcome::Fail(Severity::Hard)),
        "and announcing about it is a hard defect: {:?}",
        outcomes_of(&quiet, "n5_announced_only_when_obliged")
    );
}
