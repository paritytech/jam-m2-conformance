//! N5 — the auditor's protocols: CE 144 announcements, CE 147 bundle
//! requests, CE 145 judgments (DESIGN.md §11).
//!
//! This lane grades a **duty**, not a wire format, and the distinction is
//! deliberate. `simple.md` replaced CE 144 at `aa0e2b8` and polkajam's `main`
//! has not followed (`findings.md` §32), so a lane written against the
//! current format alone would fail every row for one cause, every run — true
//! but useless feedback, and a lane whose every row fails stops being read.
//!
//! What neither revision changed is what an auditor owes: announce when newly
//! required (`simple.md:750-753`), never announce the same report twice in
//! the context of one block (`:755-756`), announce nothing for a block that
//! made nothing available, and broadcast to the other auditors rather than to
//! one of them (`:750-751`). Those rows are worth having against whichever
//! shape arrives, and they read a [`SeenAnnouncement`], which
//! `jamnp_s::codec::ce144_wire` produces from either.
//!
//! The format divergence then gets exactly one row of its own
//! ([`announces_in_the_current_format`]), which is what makes the rest of the
//! lane informative while it is outstanding.
//!
//! **What this lane does not assert, and why.**
//!
//! - **The selection.** `audit::required_initial_announcement` computes
//!   `a₀` for the node's own key, so the comparison is available — but at the
//!   tiny preset `|κ| = 6` gives two active cores against a ten-core sample,
//!   so `a₀` is every available report and "announce everything" is the same
//!   answer as "announce correctly" (`findings.md` §48). What
//!   [`announces_what_was_required`] therefore asserts is the part that does
//!   bite at tiny: nothing announced for a core that had nothing, and nothing
//!   available left unannounced. The selection proper wants `|κ| > 30`.
//! - **Later tranches.** `simple.md:769-771` derives the tranche from a VRF
//!   output the graypaper does not define, and the graypaper signs it into
//!   the message instead (`findings.md` §48). A row cannot assert a quantity
//!   the two documents compute differently. At tiny no later tranche arises
//!   under either reading, so nothing is lost here.
//! - **The receive side of CE 144.** The faults in DESIGN's N5 table — a
//!   tranche byte or a core on an initial-tranche intent, an intent
//!   discriminator outside `{0, 1}` — are the harness *sending* announcements,
//!   which this lane does not do. They are malformations of fields the current
//!   revision defines, and the pinned node speaks the revision it replaced,
//!   where there is no intent byte to malform: the receive side is not merely
//!   unwritten but ungradeable until the redesign lands (`findings.md` §32).
//! - **The CE 147 request side.** `simple.md:589-590` has an auditor ask a
//!   guarantor for the bundle. The node is an auditor in these runs — it
//!   announces, and it judges — but every report it audits is one it
//!   guaranteed itself, so it holds the bundle and has nothing to ask for.
//!   Reaching that row needs a report the NUT did *not* guarantee driven to
//!   availability, which is a run shape the harness does not yet produce.
//!
//! **What it does assert of CE 147** is the serve side, which is reachable
//! today: the node guarantees reports in every run, so an auditor can ask it
//! for a bundle it holds, and the answer can be checked without predicting it
//! — erasure-code what comes back and the root must be the root that was
//! asked for.
//!
//! **What it asserts of CE 145** is the other half of the same auditor's
//! work. An audit that is announced and never concluded is an audit that
//! did not happen, so `simple.md:792-794` makes the judgment a duty of the
//! announcement, and this lane grades it against the reports the *run*
//! required rather than the ones the announcements declared. That choice
//! matters: a current-revision initial-tranche announcement declares no
//! cores at all (`simple.md:762-764`), so a judgment row reading `declared`
//! would be grading CE 145 through whichever CE 144 shape arrived, and the
//! known divergence above would leak into rows that have nothing to do with
//! it.
//!
//! The judgment's signature is the one thing in this lane the harness can
//! check outright rather than compare: `jam_valid ++ H(report)` under the
//! auditor's Ed25519 key, which the run generated and so knows. What the
//! signature does *not* cover is the epoch index and the validator index,
//! and that is why the declared signer gets a row of its own -- it is the
//! part of a judgment that can be wrong while every byte around it is right.
//!
//! - **The epoch index.** Declared, unsigned, and not asserted. `:821` says
//!   the epoch the judging validator belongs to, and `:749-751` makes the
//!   auditors of a block *"the prior validator set"*; a judgment published
//!   now about a report from the epoch before has two defensible answers and
//!   the two documents do not settle which. A row cannot assert a quantity
//!   whose definition is ambiguous, so the field is recorded and left
//!   ungraded (`findings.md` §51).
//! - **Negative judgments.** `:807` requires the supporting guarantees
//!   inside a negative judgment and bounds them at three. Nothing in these
//!   runs provokes one -- the packages are honest and the harness publishes
//!   no CE 145 of its own -- so the bound has no subject. The codec carries
//!   it (`ce141_145::Validity`); the lane does not pretend to grade it.
//! - **The forwarding duty.** `:800-806` has a node that *receives* a
//!   negative judgment fetch the report, forward the judgment to its grid
//!   neighbours and audit it. That is CE 145's receive side, and it needs
//!   the harness to publish a credible negative judgment about a report the
//!   node is responsible for. Reachable in principle, unwritten today.
//!
//! That bundle-root check needs a package that exported **no** segments, because an
//! erasure root pairs each validator's bundle-shard hash with the root of its
//! segment slices and the harness does not hold the node's segments. So a run
//! asks the node for two bundles: the availability plan's, whose package
//! exports four on purpose so that CE 139/140/148 have something to ask for,
//! and one from a later submission that exports nothing. The first feeds
//! [`serves_bundles_to_auditors`], the second
//! [`serves_the_bundle_the_root_names`] (`findings.md` §50).

use jam_std_common::ed25519;
use jamnp_s::codec::ce141_145::{Judgment, Validity};
use jamnp_s::codec::ce144_wire::{SeenAnnouncement, Shape};

use crate::dsl::{check, log, Check, Control, ObsKind, ObsLog, Severity};
use crate::scenarios::obs::{EMU_SERVED_136, NUT_SENT_BAD_144, NUT_SENT_BAD_145};

/// A `(core index, work-report hash)` pair: what an announcement names and
/// what the protocol requires of an auditor, in the same terms so the two can
/// be compared directly.
pub type CoreReport = (u16, [u8; 32]);

/// One announcement, as one emulated validator heard it.
#[derive(Debug, Clone)]
pub struct HeardAnnouncement {
    /// The peer index it arrived on, so a row can tell one node announcing
    /// twice from two nodes announcing once.
    pub peer: u16,
    pub at_wall_ms: u64,
    pub announcement: SeenAnnouncement,
}

/// CE 144 announcements the NUT made, as the emulated validators heard them.
pub type HeardAnnouncements = std::sync::Arc<std::sync::Mutex<Vec<HeardAnnouncement>>>;

/// One judgment, as one emulated validator heard it.
///
/// Recorded per peer for the same reason an announcement is: `simple.md:795`
/// asks for a broadcast, and a row counting judgments without their
/// recipients could not tell one node publishing five times from a broadcast
/// that reached five auditors.
#[derive(Debug, Clone)]
pub struct HeardJudgment {
    /// The peer index it arrived on.
    pub peer: u16,
    /// Wall-clock receipt, so a row can put a judgment after the
    /// announcement that obliged it.
    pub at_wall_ms: u64,
    /// The judgment as `simple.md:821` defines it.
    pub judgment: Judgment,
}

/// CE 145 judgments the NUT published, as the emulated validators heard them.
pub type HeardJudgments = std::sync::Arc<std::sync::Mutex<Vec<HeardJudgment>>>;

/// A negative judgment the **harness** published to the NUT
/// (`simple.md:800-806`).
///
/// Recorded because the receive side is graded against what was asked of the
/// node, and a row that cannot tell "the node ignored it" from "the harness
/// never sent it" grades the harness and reports the node. The same reason
/// `n3`'s distribution is recorded, and the same reason the CE 147 rows carry
/// their requests.
#[derive(Debug, Clone)]
pub struct PublishedJudgment {
    /// The emulated validator that published it, which `simple.md:495-496`
    /// makes the peer an auditor should ask for the report first.
    pub peer: u16,
    pub at_wall_ms: u64,
    /// The judgment as it went out.
    pub judgment: Judgment,
    /// Whether the node already holds the report this names.
    ///
    /// The two probes the receive side poses differ in exactly this, and
    /// they reach different duties. A judgment about a report the node
    /// guaranteed itself reaches the forwarding duty and nothing else --
    /// `:801` asks it to obtain a report it does not have, and `:805-806` to
    /// audit one it has not audited, and it has done both already. A
    /// judgment about a report it has never seen reaches the obtaining duty.
    pub report_held_by_the_node: bool,
    /// What the node did with the frame itself, before any duty.
    pub answer: JudgmentAnswer,
}

/// A judgment with no guarantees behind it: `Epoch Index(4) ++ Validator
/// Index(2) ++ Validity(1) ++ Work-Report Hash(32) ++ Ed25519
/// Signature(64)` (`simple.md:810-820`).
///
/// Every positive judgment is exactly this. A negative one is this plus the
/// guarantees `:807` requires, which is why a node sized for 103 bytes can
/// speak the protocol until the first negative judgment reaches it
/// (`findings.md` §72).
const JUDGMENT_WITHOUT_GUARANTEES: usize = 4 + 2 + 1 + 32 + 64;

/// What the NUT did with a CE 145 frame the harness opened.
///
/// `simple.md:823-827` is `--> [Judgment] --> FIN <-- FIN`: the auditor
/// talks, the validator listens and closes. So the node's half of the
/// stream is the whole of its answer, and the three ways it can end are
/// three different facts about the node.
///
/// Recorded because without it the receive-side rows cannot tell *"the node
/// read our judgment and did nothing"* from *"the node would not take our
/// judgment"*, and they would report the first while the second happened
/// (`findings.md` §53).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JudgmentAnswer {
    /// A clean end of stream: the node read the frame.
    Read,
    /// The stream or its connection died, with the node's reason where it
    /// gave one.
    Refused(String),
    /// Neither, within the window. The node left the stream open.
    NoAnswer,
}

impl PublishedJudgment {
    /// Whether the node took the frame at all, which every duty downstream
    /// of it depends on.
    pub fn was_read(&self) -> bool {
        self.answer == JudgmentAnswer::Read
    }
}

/// A CE 136 work-report request the NUT opened (`simple.md:487-504`).
#[derive(Debug, Clone)]
pub struct ReportAsked {
    /// The peer it asked, which is what `:495-496` is about.
    pub peer: u16,
    pub at_wall_ms: u64,
    /// The report hash it asked for.
    pub report_hash: [u8; 32],
}

/// CE 136 requests the NUT made, by the peer each reached.
pub type ReportsAsked = std::sync::Arc<std::sync::Mutex<Vec<ReportAsked>>>;

/// A CE 147 bundle request the NUT opened (`simple.md:585-598`).
///
/// The request side of a protocol this harness only ever served before:
/// `n5_served_the_bundle_to_an_auditor` grades the node answering one of
/// these, and this records the node *making* one. `:589-590` makes it an
/// auditor's first move on a report it must audit and whose bundle it does
/// not hold.
#[derive(Debug, Clone)]
pub struct BundleAsked {
    /// The guarantor it asked. A bundle request goes to a guarantor of the
    /// report, and whether the node picked one is half the row.
    pub peer: u16,
    pub at_wall_ms: u64,
    /// The erasure root it named, which is how a bundle is addressed.
    pub erasure_root: [u8; 32],
    /// Whether the harness had that bundle and served it.
    ///
    /// `:590`'s CE 138 fallback is conditioned on *"the guarantor fails to
    /// provide the valid bundle"*, so a row reading what the node did next
    /// has to know whether this request succeeded.
    pub served: bool,
}

/// CE 147 requests the NUT made, by the peer each reached.
pub type BundlesAsked = std::sync::Arc<std::sync::Mutex<Vec<BundleAsked>>>;

/// A work-report the harness guaranteed, judged invalid, and deliberately
/// never distributed.
///
/// The subject of the receive side's fetch probe, and what makes
/// `simple.md:801` gradeable without an inference. A probe naming a hash
/// nobody built asks the node about a report it cannot place, and a node
/// that declines to chase one has not broken `:801` -- `:800` conditions
/// the whole list on a report *"that the node is responsible for
/// auditing"*. A probe naming a report the real cohort really signed,
/// carrying those guarantees as `:807` asks, does not leave that reading
/// open: the guarantees name the core and the slot, the node can check them
/// against its own assignment, and the one thing it does not have is the
/// report (`findings.md` §55).
#[derive(Debug, Clone)]
pub struct WithheldReport {
    pub report_hash: [u8; 32],
    /// The root a CE 147 request for this report's bundle must name.
    pub erasure_root: [u8; 32],
    /// The validators that signed it, and so the peers an auditor may ask
    /// for its bundle.
    pub cohort: Vec<u16>,
}

/// A block the run drove to availability, and what it obliged.
#[derive(Debug, Clone)]
pub struct AuditableBlock {
    pub header_hash: [u8; 32],
    /// `(core, report)` pairs the NUT is required to announce an intent to
    /// audit, computed from `q` and the node's own Bandersnatch key.
    ///
    /// Empty where the block made nothing available, which is most blocks.
    /// Such a block obliges nothing, and an announcement naming it is the
    /// defect [`announces_only_for_blocks_that_obliged_it`] reports.
    pub required: Vec<CoreReport>,
}

/// Everything N5 grades.
#[derive(Debug, Clone, Default)]
pub struct N5Ctx {
    /// Announcements heard, across every emulated validator.
    pub heard: Vec<HeardAnnouncement>,
    /// Blocks of the run, with what each obliged the NUT to audit.
    pub blocks: Vec<AuditableBlock>,
    /// The emulated validators that were connected and would have heard a
    /// broadcast.
    pub auditor_peers: Vec<u16>,
    /// The NUT's validator index, for the shapes that declare one.
    pub nut_index: u16,
    /// CE 147 bundle requests the harness made of the NUT, and what came
    /// back. Empty where the lane did not ask.
    pub bundles: Vec<BundleRequested>,
    /// CE 145 judgments heard, across every emulated validator.
    pub judgments: Vec<HeardJudgment>,
    /// The NUT's own Ed25519 public key.
    ///
    /// A judgment's signature is checked against this and not against the
    /// key at the index the judgment declares. Who sent it is a fact of the
    /// connection, so verifying under the declared index would report a node
    /// that signed correctly and mislabelled itself as one that signed
    /// badly, and [`judgments_declare_their_signer`] would then have nothing
    /// left to say. Two fields, two rows.
    ///
    /// `None` where the run did not supply it, which makes
    /// [`judgments_are_signed`] report itself as unexercised instead of
    /// grading against a key it does not have.
    pub nut_ed25519: Option<[u8; 32]>,
    /// Negative judgments the harness published to the NUT, for the receive
    /// side (`simple.md:800-806`).
    ///
    /// Empty in a run that published none, which is every run before
    /// 2026-12-08 and every run of the send side alone. It is also what
    /// tells a judgment the node forwarded from one it made, so an empty
    /// list means every judgment heard is the node's own -- which is the
    /// right reading when the harness asked nothing of it.
    pub published: Vec<PublishedJudgment>,
    /// CE 136 work-report requests the NUT opened, by the peer each reached.
    pub reports_asked: Vec<ReportAsked>,
    /// CE 147 bundle requests the NUT opened, by the peer each reached.
    pub bundles_asked: Vec<BundleAsked>,
    /// The report the harness guaranteed, judged invalid and withheld, if
    /// the run posed one.
    pub withheld: Option<WithheldReport>,
}

impl N5Ctx {
    /// Blocks that made something available, and so obliged an announcement.
    fn obliging(&self) -> Vec<&AuditableBlock> {
        self.blocks
            .iter()
            .filter(|b| !b.required.is_empty())
            .collect()
    }

    /// Every `(core, report)` the run required the NUT to audit.
    ///
    /// The basis for both CE 145 duty rows, and deliberately not the set the
    /// announcements *declared*. A current-revision initial-tranche
    /// announcement declares no cores at all (`simple.md:762-764`), so a row
    /// reading `declared` would grade CE 145 against whichever CE 144 shape
    /// happened to arrive and would go blank the day polkajam lands the
    /// redesign. What the run computed is available either way.
    fn required_reports(&self) -> Vec<CoreReport> {
        let mut out: Vec<CoreReport> = Vec::new();
        for block in &self.blocks {
            for pair in &block.required {
                if !out.contains(pair) {
                    out.push(*pair);
                }
            }
        }
        out
    }

    /// Judgments the NUT published as **its own**.
    ///
    /// Every send-side row reads this and not `judgments`, because the same
    /// CE 145 stream carries two different things once the harness publishes
    /// a negative judgment of its own: the node's verdicts, and the node
    /// *forwarding* someone else's (`simple.md:803-805`). A forwarded
    /// judgment declares the validator who made it, is signed with that
    /// validator's key, and may name a report the node was never required to
    /// audit -- so a row that graded it as the node's would report a
    /// correctly forwarded judgment as a badly signed, mislabelled verdict on
    /// work the node did not owe. Three rows, all wrong, for doing the right
    /// thing.
    ///
    /// Told apart by the **signature**, matched against what the harness
    /// itself published, and deliberately not by the declared validator
    /// index. The index would be circular: it is what
    /// [`judgments_declare_their_signer`] grades, and a partition that
    /// assumed it would make that row vacuous -- every judgment would
    /// declare the NUT because the ones that did not were filtered out
    /// first. The signature is the harness's own bytes coming back, which it
    /// can recognise without trusting anything the node said about them.
    fn own_judgments(&self) -> Vec<&HeardJudgment> {
        self.judgments
            .iter()
            .filter(|j| !self.was_published_by_the_harness(&j.judgment))
            .collect()
    }

    /// Judgments of the harness's own that came back, which is the node
    /// forwarding them (`simple.md:803-805`).
    fn forwarded_judgments(&self) -> Vec<&HeardJudgment> {
        self.judgments
            .iter()
            .filter(|j| self.was_published_by_the_harness(&j.judgment))
            .collect()
    }

    /// Is this one of the judgments the harness published?
    ///
    /// On the signature alone. It covers the verdict and the report hash
    /// under one validator's key, so it is unique to the judgment the
    /// harness made and cannot be produced by a node that merely agrees:
    /// a node reaching the same verdict about the same report signs it with
    /// its *own* key and gets different bytes. The epoch and the index are
    /// not compared, because a forward that altered them would still be a
    /// forward -- and the row that would catch that is the one the
    /// alteration belongs to, not this partition.
    fn was_published_by_the_harness(&self, judgment: &Judgment) -> bool {
        self.published
            .iter()
            .any(|p| p.judgment.signature == judgment.signature)
    }

    /// Every judgment of `report` the NUT published as its own.
    fn judgments_of(&self, report: &[u8; 32]) -> Vec<&HeardJudgment> {
        self.own_judgments()
            .into_iter()
            .filter(|j| &j.judgment.report_hash == report)
            .collect()
    }

    /// Every announcement naming `block`, whoever heard it.
    fn about(&self, block: &[u8; 32]) -> Vec<&SeenAnnouncement> {
        self.heard
            .iter()
            .filter(|h| &h.announcement.header_hash == block)
            .map(|h| &h.announcement)
            .collect()
    }
}

/// Did the NUT announce for every block that made a report available?
///
/// The lane's reason to exist. `simple.md:750-753`: an auditor **must**
/// broadcast an announcement *"whenever they become required to audit
/// work-reports which they have not yet announced"*. The run computes when
/// that happened rather than inferring it from the node's own traffic, so
/// silence is gradeable instead of merely unexplained.
pub fn announces_when_required(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check("n5_ce144_announce", Severity::Hard, move |_obs: &ObsLog| {
        let obliging = ctx.obliging();
        let control = Control::new(
            "n5_no_block_made_a_report_available",
            "a block that drove a work-report to availability",
            !obliging.is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n5_ce144_announce")];
        }
        obliging
            .iter()
            .map(|block| {
                log::check_detail(
                    "n5_announced_when_required",
                    !ctx.about(&block.header_hash).is_empty(),
                    Severity::Hard,
                    || {
                        format!(
                            "block {} made {} work-report(s) available and the NUT \
                             announced no intent to audit any of them",
                            short(&block.header_hash),
                            block.required.len(),
                        )
                    },
                )
            })
            .collect()
    })
}

/// Did it announce about a block that obliged nothing?
///
/// The other half of the same sentence, and the control for the row above: a
/// node that announced for every block would pass `announces_when_required`
/// without reading the requirement at all. `:752-753` also excludes
/// work-reports audited because of a negative judgment, which this run never
/// produces, so every announcement it sees should trace to availability.
pub fn announces_only_for_blocks_that_obliged_it(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check(
        "n5_ce144_unprompted",
        Severity::Hard,
        move |_obs: &ObsLog| {
            let control = Control::new(
                "n5_nothing_announced",
                "an announcement from the NUT",
                !ctx.heard.is_empty(),
            );
            if !control.present() {
                return vec![control.absent("n5_ce144_unprompted")];
            }
            ctx.heard
                .iter()
                .map(|heard| {
                    let hash = heard.announcement.header_hash;
                    match ctx.blocks.iter().find(|b| b.header_hash == hash) {
                        Some(block) => log::check_detail(
                            "n5_announced_only_when_obliged",
                            !block.required.is_empty(),
                            Severity::Hard,
                            move || {
                                format!(
                                    "the NUT announced an intent to audit in the context \
                                     of block {}, which made no work-report available",
                                    short(&hash),
                                )
                            },
                        ),
                        // A block the run does not hold cannot be graded,
                        // and failing here would report the harness's own
                        // bookkeeping as a node defect: the NUT may have
                        // announced for a block the reference chain never
                        // saw. Soft, and named so the gap is visible rather
                        // than silently passing.
                        None => log::check_detail(
                            "n5_announced_about_an_unknown_block",
                            false,
                            Severity::Soft,
                            move || {
                                format!(
                                    "the NUT announced about block {}, which this run \
                                     does not hold, so whether it obliged an audit \
                                     cannot be decided",
                                    short(&hash),
                                )
                            },
                        ),
                    }
                })
                .collect()
        },
    )
}

/// Was any work-report announced twice for one block?
///
/// `simple.md:755-756`: *"An auditor should never announce intent to audit a
/// particular work-report, in the context of a particular block, in more than
/// one tranche."*
///
/// Graded per `(block, report)` where the shape declares its reports, and per
/// `(block, peer)` where it does not — a current-revision initial-tranche
/// announcement names no cores at all (`:762-764`), so the strongest thing
/// available there is that one auditor sent one initial announcement per
/// block. Both are the same rule read through what the wire carries.
pub fn never_announces_a_report_twice(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check(
        "n5_ce144_no_repeat",
        Severity::Hard,
        move |_obs: &ObsLog| {
            let control = Control::new(
                "n5_nothing_announced",
                "an announcement from the NUT",
                !ctx.heard.is_empty(),
            );
            if !control.present() {
                return vec![control.absent("n5_ce144_no_repeat")];
            }
            let mut results = Vec::new();
            for peer in &ctx.auditor_peers {
                let mine: Vec<&SeenAnnouncement> = ctx
                    .heard
                    .iter()
                    .filter(|h| &h.peer == peer)
                    .map(|h| &h.announcement)
                    .collect();
                for block in &ctx.blocks {
                    let about: Vec<&&SeenAnnouncement> = mine
                        .iter()
                        .filter(|a| a.header_hash == block.header_hash)
                        .collect();
                    if about.is_empty() {
                        continue;
                    }
                    let mut seen: Vec<CoreReport> = Vec::new();
                    let mut repeated = None;
                    let mut undeclared = 0usize;
                    for announcement in &about {
                        match &announcement.declared {
                            Some(entries) => {
                                for entry in entries {
                                    if seen.contains(entry) {
                                        repeated = Some(*entry);
                                    }
                                    seen.push(*entry);
                                }
                            }
                            None => undeclared += 1,
                        }
                    }
                    let block_hash = block.header_hash;
                    results.push(log::check_detail(
                        "n5_report_announced_once",
                        repeated.is_none(),
                        Severity::Hard,
                        move || {
                            let (core, report) = repeated.expect("only formatted on failure");
                            format!(
                                "the NUT announced an intent to audit report {} on core {core} \
                             of block {} more than once",
                                short(&report),
                                short(&block_hash),
                            )
                        },
                    ));
                    // Where no report is declared, one initial-tranche
                    // announcement per block per auditor is the whole rule the
                    // wire can carry.
                    if undeclared > 0 {
                        results.push(log::check_detail(
                            "n5_one_initial_announcement_per_block",
                            undeclared == 1,
                            Severity::Hard,
                            move || {
                                format!(
                                    "the NUT sent {undeclared} initial-tranche announcements \
                                 for block {}, which declare no reports, so at least one \
                                 report was announced in more than one tranche",
                                    short(&block_hash),
                                )
                            },
                        ));
                    }
                }
            }
            results
        },
    )
}

/// Did it announce the reports it was required to, and no others?
///
/// What survives the tiny preset. `a₀` there is every available report
/// (`findings.md` §48), so this cannot catch a *wrong selection* — but it
/// catches a node that announced a core with nothing available on it, or left
/// an available one unannounced, and those are the failures a lane would
/// otherwise miss entirely.
///
/// Reported only for the shapes that declare their reports. On a
/// current-revision initial-tranche announcement the cores are derived from
/// the signature, so there is nothing here to compare and the row says so
/// rather than passing.
pub fn announces_what_was_required(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check("n5_ce144_cores", Severity::Hard, move |_obs: &ObsLog| {
        let declared: Vec<(&HeardAnnouncement, &Vec<CoreReport>)> = ctx
            .heard
            .iter()
            .filter_map(|h| h.announcement.declared.as_ref().map(|d| (h, d)))
            .collect();
        let control = Control::new(
            "n5_no_declared_cores_to_compare",
            "an announcement that declares the reports it covers",
            !declared.is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n5_ce144_cores")];
        }
        declared
            .iter()
            .filter_map(|(heard, entries)| {
                let block = ctx
                    .blocks
                    .iter()
                    .find(|b| b.header_hash == heard.announcement.header_hash)?;
                let extra: Vec<CoreReport> = entries
                    .iter()
                    .copied()
                    .filter(|e| !block.required.contains(e))
                    .collect();
                let missing: Vec<CoreReport> = block
                    .required
                    .iter()
                    .copied()
                    .filter(|e| !entries.contains(e))
                    .collect();
                let hash = block.header_hash;
                Some(log::check_detail(
                    "n5_announced_the_required_reports",
                    extra.is_empty() && missing.is_empty(),
                    Severity::Hard,
                    move || {
                        format!(
                            "for block {}, the NUT announced {} report(s) the protocol \
                             did not require of it and omitted {} it did",
                            short(&hash),
                            extra.len(),
                            missing.len(),
                        )
                    },
                ))
            })
            .collect()
    })
}

/// Did the announcement reach every auditor, or only one?
///
/// `simple.md:750-751` says *broadcast* to all other auditors. A node that
/// told one neighbour has not done what the sentence asks, and a lane that
/// counted announcements without their recipients could not tell the two
/// apart.
pub fn broadcasts_to_every_auditor(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check(
        "n5_ce144_broadcast",
        Severity::Hard,
        move |_obs: &ObsLog| {
            let obliging = ctx.obliging();
            let control = Control::new(
                "n5_broadcast_not_exercised",
                "two or more connected auditors and a block that obliged an announcement",
                ctx.auditor_peers.len() > 1 && !obliging.is_empty(),
            );
            if !control.present() {
                return vec![control.absent("n5_ce144_broadcast")];
            }
            obliging
                .iter()
                .map(|block| {
                    let heard_by: Vec<u16> = ctx
                        .auditor_peers
                        .iter()
                        .copied()
                        .filter(|peer| {
                            ctx.heard.iter().any(|h| {
                                h.peer == *peer && h.announcement.header_hash == block.header_hash
                            })
                        })
                        .collect();
                    let total = ctx.auditor_peers.len();
                    let hash = block.header_hash;
                    let reached = heard_by.len();
                    log::check_detail(
                        "n5_announced_to_every_auditor",
                        reached == total,
                        Severity::Hard,
                        move || {
                            format!(
                                "the announcement for block {} reached {reached} of \
                                 {total} connected auditors",
                                short(&hash),
                            )
                        },
                    )
                })
                .collect()
        },
    )
}

/// Is the announcement in the format the pinned spec asks for?
///
/// The one row the wire divergence gets (`findings.md` §32). Hard, because
/// the revision is unambiguous and current and the harness is pinned to it —
/// and isolated, because that is what lets every row above stay informative
/// while this one fails.
pub fn announces_in_the_current_format(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check("n5_ce144_format", Severity::Hard, move |obs: &ObsLog| {
        // Read from the observation log rather than carried on the context:
        // an undecodable frame produces no announcement to hang it on, and
        // threading a flag through the runner to say so would duplicate what
        // the log already records.
        let undecodable = obs
            .events()
            .iter()
            .any(|(_, e)| matches!(e.kind, ObsKind::Other(code) if code == NUT_SENT_BAD_144));
        let control = Control::new(
            "n5_nothing_announced",
            "an announcement from the NUT",
            !ctx.heard.is_empty() || undecodable,
        );
        if !control.present() {
            return vec![control.absent("n5_ce144_format")];
        }
        let mut results = Vec::new();
        if undecodable {
            results.push(log::check_detail(
                "n5_announcement_decodes",
                false,
                Severity::Hard,
                || {
                    "the NUT sent a CE 144 frame that decodes as neither the current \
                     revision nor the one it replaced"
                        .to_string()
                },
            ));
        }
        let superseded = ctx
            .heard
            .iter()
            .filter(|h| h.announcement.shape == Shape::Superseded)
            .count();
        if superseded > 0 {
            results.push(log::check_detail(
                "n5_announcement_is_current_format",
                false,
                Severity::Hard,
                move || {
                    format!(
                        "{superseded} announcement(s) arrived in the CE 144 format \
                         `aa0e2b8` replaced -- a declared tranche and declared cores \
                         over an Ed25519 signature, where `simple.md:778` asks for a \
                         validator index, an intent byte and a 96-byte Bandersnatch \
                         signature (findings.md §32)"
                    )
                },
            ));
        } else if !ctx.heard.is_empty() {
            results.push(log::check(
                "n5_announcement_is_current_format",
                true,
                Severity::Hard,
            ));
        }
        results
    })
}

/// One CE 147 bundle request the harness made, and what came back.
///
/// The auditor's side of `simple.md:585-598`: *"auditors [request]
/// work-package bundles from guarantors for auditing"*. The harness asks as
/// an auditor; the node answers as the guarantor it was when it put the
/// report on the wire.
#[derive(Debug, Clone)]
pub struct BundleRequested {
    /// The emulated validator that asked, so a refusal can be attributed.
    pub peer: u16,
    /// The erasure root asked for.
    pub erasure_root: [u8; 32],
    /// Whether the NUT guaranteed the report this root came from, and so
    /// holds the bundle.
    ///
    /// The root is read off a report the node itself distributed over CE
    /// 135, which is the only way the harness can know a node holds a
    /// bundle: a root the *harness* guaranteed is one the node is right to
    /// answer `NoData` for, and asking for it would grade a correct refusal
    /// as a failure to serve.
    pub nut_guaranteed: bool,
    /// Whether the package this root names exported no segments.
    ///
    /// An erasure root pairs each validator's bundle-shard hash with the
    /// root of its *segment* slices, so recomputing one needs the coded
    /// segment set as well as the bundle -- and the harness does not hold
    /// the node's. Where the package exported nothing that half is empty
    /// and the root is the bundle's shards alone, which the harness can
    /// code for itself. It is the one condition that makes
    /// [`serves_the_bundle_the_root_names`] gradeable at all
    /// (`findings.md` §50).
    pub exports_nothing: bool,
    /// The bundle bytes, empty where nothing came back.
    pub bundle: Vec<u8>,
    /// The node reset the stream or sent nothing before it ended.
    pub refused: bool,
    /// The erasure root the served bundle codes to.
    ///
    /// Filled by the caller, which can reach the reference engine; this
    /// module deliberately cannot. `None` where the engine was not asked or
    /// could not answer, which is a gap in the evidence and not a failure
    /// of the node.
    pub recoded_root: Option<[u8; 32]>,
}

/// Did the node serve a bundle it guaranteed, when an auditor asked?
///
/// `simple.md:589-590` makes CE 147 the auditor's first move and CE 138
/// reconstruction the fallback *"in case the guarantor fails to provide the
/// valid bundle"*. A guarantor that serves nothing forces every auditor of
/// its reports onto the expensive path, which is the behaviour this row
/// exists to name.
pub fn serves_bundles_to_auditors(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check("n5_ce147_serve", Severity::Hard, move |_obs: &ObsLog| {
        let asked: Vec<&BundleRequested> =
            ctx.bundles.iter().filter(|b| b.nut_guaranteed).collect();
        let control = Control::new(
            "n5_no_bundle_asked_of_the_nut",
            "a bundle request for a report the NUT guaranteed",
            !asked.is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n5_ce147_serve")];
        }
        asked
            .iter()
            .map(|b| {
                let (root, peer, refused, len) =
                    (b.erasure_root, b.peer, b.refused, b.bundle.len());
                log::check_detail(
                    "n5_served_the_bundle_to_an_auditor",
                    !refused && !b.bundle.is_empty(),
                    Severity::Hard,
                    move || {
                        if refused {
                            format!(
                                "validator {peer} asked for the bundle at erasure root {} -- \
                                 one the NUT guaranteed -- and the NUT refused the stream",
                                short(&root),
                            )
                        } else {
                            format!(
                                "validator {peer} asked for the bundle at erasure root {} and \
                                 the NUT answered with {len} byte(s)",
                                short(&root),
                            )
                        }
                    },
                )
            })
            .collect()
    })
}

/// Was the bundle it served the one that root names?
///
/// The bytes cannot be predicted -- the node built the bundle, not the
/// harness, and refining the package a second time to guess at it would be
/// calling the harness's own answer authoritative. But they can be
/// *checked*: erasure-code what came back and the root must be the root that
/// was asked for. That is self-certifying, and it is the difference between
/// a node that serves the work and one that serves something.
///
/// It grades only the requests whose package exported nothing, which is why
/// a run asks about a second root beside the availability plan's: with
/// exports in the tree the erasure root is not the bundle's shards alone,
/// and recoding against one would report a serving node as a lying one
/// (`findings.md` §50).
pub fn serves_the_bundle_the_root_names(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check("n5_ce147_bundle", Severity::Hard, move |_obs: &ObsLog| {
        // Only the bundles the node was supposed to hold. A root it never
        // guaranteed has no right answer in bytes -- a node that refuses
        // has nothing to code, and one that answers anyway is already
        // caught by [`refuses_a_bundle_it_does_not_hold`]. Reading those
        // here cost that fault a second row, which is how a lane stops
        // being able to say which defect it found.
        let coded: Vec<&BundleRequested> = ctx
            .bundles
            .iter()
            .filter(|b| b.nut_guaranteed && b.recoded_root.is_some())
            .collect();
        let control = Control::new(
            "n5_bundle_root_not_recomputed",
            "a served bundle the engine could erasure-code",
            !coded.is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n5_ce147_bundle")];
        }
        coded
            .iter()
            .map(|b| {
                let asked = b.erasure_root;
                let got = b.recoded_root.unwrap_or_default();
                let len = b.bundle.len();
                log::check_detail(
                    "n5_bundle_codes_to_the_root_asked_for",
                    got == asked,
                    Severity::Hard,
                    move || {
                        format!(
                            "the {len} byte(s) the NUT served for erasure root {} code to {} \
                             instead",
                            short(&asked),
                            short(&got),
                        )
                    },
                )
            })
            .collect()
    })
}

/// Does it refuse a bundle it never had?
///
/// The control on the row above, and the reason it means anything. A node
/// that answered every request with bytes would pass "served the bundle"
/// without holding anything, so the lane asks for a root nobody guaranteed
/// and requires a refusal. polkajam kills the stream with `NoData` here,
/// which is the shape of answer `simple.md` leaves to the implementation:
/// what the row asserts is that *something* was refused, not which code
/// said so.
pub fn refuses_a_bundle_it_does_not_hold(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check("n5_ce147_unknown", Severity::Hard, move |_obs: &ObsLog| {
        let unknown: Vec<&BundleRequested> =
            ctx.bundles.iter().filter(|b| !b.nut_guaranteed).collect();
        let control = Control::new(
            "n5_no_unknown_root_asked",
            "a bundle request for a root the NUT never guaranteed",
            !unknown.is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n5_ce147_unknown")];
        }
        unknown
            .iter()
            .map(|b| {
                let (root, len) = (b.erasure_root, b.bundle.len());
                log::check_detail(
                    "n5_refused_a_bundle_it_does_not_hold",
                    b.refused || b.bundle.is_empty(),
                    Severity::Hard,
                    move || {
                        format!(
                            "asked for erasure root {}, which no guarantor in this run \
                             produced, the NUT answered with {len} byte(s)",
                            short(&root),
                        )
                    },
                )
            })
            .collect()
    })
}

/// Every N5 check, in the order a report reads best: the duties first, the
/// format last.
///
/// Did every report the NUT owed an audit get a judgment?
///
/// The lane's reason to grade CE 145 at all. `simple.md:792-794`: an
/// announcement declaring an intention to audit a work-report *"must be
/// followed by a judgment, declaring the work-report to either be valid or
/// invalid, as soon as this has been determined"*.
///
/// The subject is what the **run** required (`required_reports`), not what
/// the announcements declared, so the duty chain reads
/// required → announce ([`announces_when_required`]) → judge (here). A
/// report that was required and neither announced nor judged fails both
/// rows, which is right: those are two obligations and the node met
/// neither.
pub fn judges_what_it_was_required_to_audit(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check("n5_ce145_judgment", Severity::Hard, move |_obs: &ObsLog| {
        let required = ctx.required_reports();
        let control = Control::new(
            "n5_nothing_to_judge",
            "a report the run required the NUT to audit",
            !required.is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n5_ce145_judgment")];
        }
        required
            .iter()
            .map(|(core, report)| {
                let judged = !ctx.judgments_of(report).is_empty();
                let (core, report) = (*core, *report);
                log::check_detail(
                    "n5_judged_a_required_report",
                    judged,
                    Severity::Hard,
                    move || {
                        format!(
                            "the NUT {} a judgment for report {} on core {core}, which \
                             the run required it to audit",
                            if judged { "published" } else { "published no" },
                            short(&report),
                        )
                    },
                )
            })
            .collect()
    })
}

/// Did every judgment name a report the NUT owed an audit?
///
/// The converse duty. A judgment is a signed claim that goes into a disputes
/// extrinsic, so one naming a report the node was never required to audit is
/// either an audit it did not announce (`simple.md:750-753` makes the
/// announcement mandatory) or a claim about work that was not its to judge.
///
/// `simple.md:800-806` describes a second route to a judgment -- a node that
/// sees a *negative* judgment for a report it is responsible for should
/// audit and publish its own -- and since `findings.md` §55 the harness
/// opens it deliberately, by judging a report it guaranteed and withheld. So
/// a report the **harness** published a negative judgment about is owed too,
/// and the exception this row's doc predicted is now in the code. Without
/// it, a node doing exactly what [`publishes_its_own_judgment`] asks would
/// fail this row for it -- two rows disagreeing about one correct
/// behaviour, which is the worst thing a lane can do to a node author.
pub fn judges_only_what_it_owed(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check(
        "n5_ce145_unprompted",
        Severity::Hard,
        move |_obs: &ObsLog| {
            let control = Control::new(
                "n5_no_judgment_published",
                "a judgment the NUT published as its own",
                !ctx.own_judgments().is_empty(),
            );
            if !control.present() {
                return vec![control.absent("n5_ce145_unprompted")];
            }
            let required = ctx.required_reports();
            // The second route `:805-806` opens: a report the harness itself
            // told the node was invalid. Judging it is a duty, not an
            // overreach.
            let prompted: Vec<[u8; 32]> = ctx
                .published
                .iter()
                .map(|p| p.judgment.report_hash)
                .collect();
            let mut seen: Vec<[u8; 32]> = Vec::new();
            let mut results = Vec::new();
            for heard in ctx.own_judgments() {
                let report = heard.judgment.report_hash;
                // One row per report, not per message: the same judgment reaches
                // every auditor, and a reader counting failures would otherwise
                // read one unowed report as five.
                if seen.contains(&report) {
                    continue;
                }
                seen.push(report);
                let by_the_block = required.iter().any(|(_, r)| r == &report);
                let by_a_judgment = prompted.contains(&report);
                let owed = by_the_block || by_a_judgment;
                results.push(log::check_detail(
                    "n5_judged_a_report_it_owed",
                    owed,
                    Severity::Hard,
                    move || {
                        if by_the_block {
                            format!(
                                "the NUT published a judgment for report {}, which the run \
                                 required it to audit",
                                short(&report),
                            )
                        } else if by_a_judgment {
                            format!(
                                "the NUT published a judgment for report {}, which the \
                                 harness told it was invalid -- `simple.md:805-806` asks \
                                 for exactly that",
                                short(&report),
                            )
                        } else {
                            format!(
                                "the NUT published a judgment for report {}, which neither \
                                 the run required it to audit nor anyone told it was \
                                 invalid",
                                short(&report),
                            )
                        }
                    },
                ));
            }
            results
        },
    )
}

/// Did the judgment reach every auditor, or only one?
///
/// `simple.md:795-799` asks for judgments to be broadcast *"to the validator
/// set(s) succeeding the relevant auditor set(s)"*, so that every block
/// author able to include one in a disputes extrinsic has it.
///
/// The same sentence allows a positive judgment's broadcast to be *deferred*
/// until a negative judgment is observed. That is a licence to delay, not to
/// tell one neighbour: a node that published to some auditors and not others
/// has not deferred anything, it has made the judgment unevenly available,
/// which is the condition the sentence exists to prevent. So the row grades
/// the reach of what was actually sent, and a node that published nothing at
/// all is answered by [`judges_what_it_was_required_to_audit`] rather than
/// here.
pub fn broadcasts_every_judgment(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check(
        "n5_ce145_broadcast",
        Severity::Hard,
        move |_obs: &ObsLog| {
            let control = Control::new(
                "n5_judgment_broadcast_not_exercised",
                "two or more connected auditors and a judgment the NUT published as its own",
                ctx.auditor_peers.len() > 1 && !ctx.own_judgments().is_empty(),
            );
            if !control.present() {
                return vec![control.absent("n5_ce145_broadcast")];
            }
            let own = ctx.own_judgments();
            let mut seen: Vec<[u8; 32]> = Vec::new();
            let mut results = Vec::new();
            for heard in &own {
                let report = heard.judgment.report_hash;
                if seen.contains(&report) {
                    continue;
                }
                seen.push(report);
                let reached = ctx
                    .auditor_peers
                    .iter()
                    .filter(|peer| {
                        own.iter()
                            .any(|j| j.peer == **peer && j.judgment.report_hash == report)
                    })
                    .count();
                let total = ctx.auditor_peers.len();
                results.push(log::check_detail(
                    "n5_judgment_reached_every_auditor",
                    reached == total,
                    Severity::Hard,
                    move || {
                        format!(
                            "the judgment for report {} reached {reached} of {total} \
                         connected auditors",
                            short(&report),
                        )
                    },
                ));
            }
            results
        },
    )
}

/// Does the judgment's signature verify?
///
/// The strongest row CE 145 has, because it checks a commitment rather than
/// a field: `jam_valid ++ H(report)` for a positive judgment and
/// `jam_invalid ++ H(report)` for a negative one, signed with the auditor's
/// Ed25519 key. A judgment whose signature does not verify cannot go into a
/// disputes extrinsic, so a node that published one has published nothing
/// usable however well-formed the message was.
///
/// Verified against the NUT's own key, which the run generated and therefore
/// knows, rather than against the key at the index the judgment declares --
/// see [`N5Ctx::nut_ed25519`] for why those are deliberately two rows.
///
/// Note what the signature does **not** cover: the epoch index and the
/// validator index are outside it, which is exactly why
/// [`judgments_declare_their_signer`] is worth having and is not implied by
/// this row.
pub fn judgments_are_signed(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check(
        "n5_ce145_signature",
        Severity::Hard,
        move |_obs: &ObsLog| {
            let control = Control::new(
                "n5_no_judgment_to_verify",
                "a judgment the NUT published as its own, and the key it signs with",
                !ctx.own_judgments().is_empty() && ctx.nut_ed25519.is_some(),
            );
            if !control.present() {
                return vec![control.absent("n5_ce145_signature")];
            }
            let key = ed25519::Public::from(ctx.nut_ed25519.expect("the control holds the key"));
            let mut seen: Vec<([u8; 32], bool)> = Vec::new();
            let mut results = Vec::new();
            for heard in ctx.own_judgments() {
                let valid = matches!(heard.judgment.validity, Validity::Valid);
                let report = heard.judgment.report_hash;
                if seen.contains(&(report, valid)) {
                    continue;
                }
                seen.push((report, valid));
                let verifies = verify_judgment(&key, valid, &report, &heard.judgment.signature);
                results.push(log::check_detail(
                    "n5_judgment_signature_verifies",
                    verifies,
                    Severity::Hard,
                    move || {
                        format!(
                            "the {} judgment for report {} {} under `{}` against the NUT's \
                         Ed25519 key",
                            if valid { "positive" } else { "negative" },
                            short(&report),
                            if verifies {
                                "verifies"
                            } else {
                                "does not verify"
                            },
                            if valid { "jam_valid" } else { "jam_invalid" },
                        )
                    },
                ));
            }
            results
        },
    )
}

/// Does the judgment declare the validator that signed it?
///
/// `simple.md:821` puts a validator index in the judgment, and the signature
/// does not cover it. A receiver uses that index to pick the key it verifies
/// against, so a judgment carrying someone else's index verifies against
/// nobody and is dropped -- the node would have audited, signed and
/// published, and still have nothing included.
///
/// Its own row for that reason: the field is unattested, so it is the one
/// part of a judgment that can be wrong while every byte around it is right.
pub fn judgments_declare_their_signer(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check("n5_ce145_signer", Severity::Hard, move |_obs: &ObsLog| {
        let control = Control::new(
            "n5_no_judgment_published",
            "a judgment the NUT published as its own",
            !ctx.own_judgments().is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n5_ce145_signer")];
        }
        let mut seen: Vec<u16> = Vec::new();
        let mut results = Vec::new();
        let nut = ctx.nut_index;
        for heard in ctx.own_judgments() {
            let declared = heard.judgment.validator_index;
            if seen.contains(&declared) {
                continue;
            }
            seen.push(declared);
            results.push(log::check_detail(
                "n5_judgment_declares_the_signer",
                declared == nut,
                Severity::Hard,
                move || {
                    format!(
                        "the NUT published judgments declaring validator index \
                         {declared}; it is validator {nut}"
                    )
                },
            ));
        }
        results
    })
}

/// Did the node judge the run's own honest work valid?
///
/// Every report the NUT audits in these runs came from a package the harness
/// submitted and the reference engine executed successfully. A negative
/// judgment means the node and the reference disagree about the result of
/// the same work.
///
/// **Soft**, and the severity is the whole point of the row. A disagreement
/// here is not a protocol defect and the harness is not the arbiter of which
/// side is right -- the node may have found something the reference missed.
/// What the row is for is that such a disagreement is otherwise invisible:
/// a negative judgment is as well-formed, as well-signed and as well
/// broadcast as a positive one, and every other row in this lane would pass
/// on it.
pub fn judges_honest_work_valid(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check("n5_ce145_verdict", Severity::Soft, move |_obs: &ObsLog| {
        let control = Control::new(
            "n5_no_judgment_published",
            "a judgment the NUT published as its own",
            !ctx.own_judgments().is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n5_ce145_verdict")];
        }
        let mut seen: Vec<[u8; 32]> = Vec::new();
        let mut results = Vec::new();
        for heard in ctx.own_judgments() {
            let report = heard.judgment.report_hash;
            if seen.contains(&report) {
                continue;
            }
            seen.push(report);
            let valid = matches!(heard.judgment.validity, Validity::Valid);
            results.push(log::check_detail(
                "n5_judged_honest_work_valid",
                valid,
                Severity::Soft,
                move || {
                    format!(
                        "the NUT judged report {} {}; the run submitted only packages \
                         the reference engine executed successfully",
                        short(&report),
                        if valid { "valid" } else { "INVALID" },
                    )
                },
            ));
        }
        results
    })
}

/// Did the CE 145 frames decode as the pinned revision's `[Judgment]`?
///
/// CE 144's format row exists because `aa0e2b8` replaced that protocol and
/// the node still speaks what it replaced (`findings.md` §32). CE 145 has no
/// such split -- the same commit left the judgment alone -- so this row is
/// not about a revision but about the bare-sequence framing that
/// `simple.md:148-152` and `:825` ask for: items concatenated with no `len++`
/// in front, each self-delimiting through its `Validity` byte. A node that
/// wrote `Vec`'s own length prefix, or batched judgments some other way,
/// fails here and nowhere else (`findings.md` §33 is what that costs).
pub fn judgments_decode(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check("n5_ce145_format", Severity::Hard, move |obs: &ObsLog| {
        // From the log, not the context: a frame that will not decode leaves
        // no judgment to hang the row on.
        let undecodable = obs
            .events()
            .iter()
            .any(|(_, e)| matches!(e.kind, ObsKind::Other(code) if code == NUT_SENT_BAD_145));
        let control = Control::new(
            "n5_no_judgment_frame",
            "a CE 145 frame from the NUT",
            !ctx.judgments.is_empty() || undecodable,
        );
        if !control.present() {
            return vec![control.absent("n5_ce145_format")];
        }
        vec![log::check_detail(
            "n5_judgment_decodes",
            !undecodable,
            Severity::Hard,
            move || {
                if undecodable {
                    "the NUT sent a CE 145 frame that does not decode as the bare \
                     `[Judgment]` sequence `simple.md:825` asks for"
                        .to_string()
                } else {
                    "every CE 145 frame decoded as a bare `[Judgment]` sequence".to_string()
                }
            },
        )]
    })
}

/// Did the NUT take the negative judgment at all?
///
/// Before any duty in `simple.md:800-806` there is the frame. `:823-827`
/// gives CE 145 as `--> [Judgment] --> FIN <-- FIN`, and `:787-792` gives
/// the message as `[Judgment]` -- a bare sequence, so a batch is as valid as
/// a single one and a negative judgment is as valid as a positive one. A
/// node that will not read the frame has not merely failed the duties; it
/// cannot perform them, and the duty rows alone would report it silent
/// (`findings.md` §53).
///
/// This is the receive-side mirror of `n5_judgment_decodes`, and it exists
/// for the same reason: a lane that grades only *what the node did* reads a
/// refusal as inaction, and a node author chasing the wrong defect is worse
/// served than one told nothing.
///
/// **It produced that misreading itself until 2026-12-14** (`findings.md`
/// §72). polkajam caps a CE 145 message at 103 bytes, which is one judgment
/// of the shape that predates the guarantees moving inside the validity
/// discriminator, so no conforming negative judgment fits and this row has
/// never passed in a live run. That is §32's format divergence and not a
/// duty the node is failing -- but `n5_ce145_forward` and `n5_ce136_request`
/// used to fail with it, which reported one decoder a revision behind as
/// three missing behaviours.
///
/// Both are now gated on `PublishedJudgment::was_read`, so **this is the
/// only row a refusal fails**, as `n5_announcement_is_current_format` is
/// for CE 144. A failure here is about the frame; read it as "the node
/// would not take a conforming judgment" and look at its CE 145 decoder.
/// The detail carries the byte arithmetic so a size bound names itself.
pub fn accepts_a_negative_judgment(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check("n5_ce145_accept", Severity::Hard, move |_obs: &ObsLog| {
        let control = Control::new(
            "n5_no_judgment_published_to_accept",
            "a negative judgment the harness published to the NUT",
            !ctx.published.is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n5_ce145_accept")];
        }
        ctx.published
            .iter()
            .map(|p| {
                let peer = p.peer;
                let bytes = jam_types::Encode::encode(&p.judgment).len();
                let sigs = match &p.judgment.validity {
                    Validity::Invalid(guarantee) => guarantee.signatures.len(),
                    Validity::Valid => 0,
                };
                let extra = bytes.saturating_sub(JUDGMENT_WITHOUT_GUARANTEES);
                let answer = p.answer.clone();
                log::check_detail(
                    "n5_accepted_the_negative_judgment",
                    answer == JudgmentAnswer::Read,
                    Severity::Hard,
                    move || match &answer {
                        JudgmentAnswer::Read => format!(
                            "the NUT read the {bytes}-byte negative judgment validator \
                             {peer} published"
                        ),
                        // The byte count is spelled out because the refusal
                        // this row has always seen is a size bound, and a
                        // reader who cannot take a conforming judgment apart
                        // cannot tell a format divergence from a policy
                        // (`findings.md` §72).
                        JudgmentAnswer::Refused(why) => format!(
                            "the NUT refused the {bytes}-byte negative judgment validator \
                             {peer} published: {why}. A judgment is 103 bytes of epoch \
                             index, validator index, validity byte, report hash and \
                             Ed25519 signature, and a negative one carries the guarantees \
                             `simple.md:807` asks for inside its validity byte -- {sigs} \
                             guarantee signature(s) here, for {extra} bytes more. A node \
                             whose bound is 103 is sized for the shape that predates \
                             them (`findings.md` §32)"
                        ),
                        JudgmentAnswer::NoAnswer => format!(
                            "the NUT neither closed nor reset its half of the CE 145 \
                             stream validator {peer} published a {bytes}-byte negative \
                             judgment on; `simple.md:827` ends it with a FIN"
                        ),
                    },
                )
            })
            .collect()
    })
}

/// Did the NUT pass a negative judgment on to the other auditors?
///
/// `simple.md:803-805`: a negative judgment received *"should be forwarded
/// to all other known auditors that are neighbours in the grid structure.
/// The intent of this is to increase the likelihood that negative judgments
/// are seen by all auditors."*
///
/// The subject is a judgment the **harness** signed and published, about a
/// report the node holds and has already audited. That choice is what makes
/// this row the only receive-side duty it touches: `:801` asks the node to
/// obtain a report it does not have and `:805-806` to audit one it has not
/// audited, and against a report it guaranteed itself it owes neither. One
/// probe, one duty.
///
/// **At least one other auditor, not all of them.** `:803` says the grid
/// neighbours, and the harness implements no grid: at `|κ| = 6` every
/// validator is plausibly every other's neighbour, but that is an inference
/// about a structure this harness does not compute, and a row asserting
/// "all four" would be asserting it. What the sentence unambiguously asks
/// for is that the judgment travel beyond the peer that sent it, and that is
/// what this grades. The number reached is in the message, so a run that did
/// reach everyone says so without the row having claimed it was required.
pub fn forwards_a_negative_judgment(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check("n5_ce145_forward", Severity::Hard, move |_obs: &ObsLog| {
        // Read, not merely published (`findings.md` §72). A node that would
        // not take the frame was never asked to forward anything, and
        // failing it here reports a duty defect for a decoder that is a
        // revision behind. `n5_accepted_the_negative_judgment` is the row
        // that says so, and it says it once.
        let probes: Vec<&PublishedJudgment> = ctx
            .published
            .iter()
            .filter(|p| p.report_held_by_the_node && p.was_read())
            .collect();
        let control = Control::new(
            "n5_no_negative_judgment_published",
            "a negative judgment the harness published about a report the NUT holds, \
             which the NUT read, and a second auditor to forward it to",
            !probes.is_empty() && ctx.auditor_peers.len() > 1,
        );
        if !control.present() {
            return vec![control.absent("n5_ce145_forward")];
        }
        let forwarded = ctx.forwarded_judgments();
        probes
            .iter()
            .map(|probe| {
                // Anyone but the publisher. A judgment coming back on the
                // connection it went out on is an echo, not a forward, and a
                // row that counted it would pass against a node that did
                // nothing at all.
                let reached: Vec<u16> = ctx
                    .auditor_peers
                    .iter()
                    .copied()
                    .filter(|peer| {
                        *peer != probe.peer
                            && forwarded.iter().any(|f| {
                                f.peer == *peer && f.judgment.signature == probe.judgment.signature
                            })
                    })
                    .collect();
                let others = ctx.auditor_peers.len().saturating_sub(1);
                let count = reached.len();
                let report = probe.judgment.report_hash;
                let from = probe.peer;
                log::check_detail(
                    "n5_forwarded_the_negative_judgment",
                    count > 0,
                    Severity::Hard,
                    move || {
                        // No "it never read the judgment" arm any more: a
                        // probe the node did not read is filtered out above,
                        // so a failure here is the forwarding duty and
                        // nothing else.
                        format!(
                            "the NUT read the negative judgment validator {from} published \
                             about report {}, and it reached {count} of the {others} other \
                             connected auditor(s)",
                            short(&report),
                        )
                    },
                )
            })
            .collect()
    })
}

/// Did the NUT ask for a report it was told was invalid and does not hold?
///
/// `simple.md:801`: *"The node should obtain the work-report using CE 136 if
/// it does not already have it."* And `:495-496` says who to ask: *"An
/// auditor publishing or forwarding a negative judgment may be assumed to
/// possess the referenced work-report. Such auditors should thus be queried
/// first for missing reports."* So the row grades both halves -- that it
/// asked, and that it asked the validator who made the claim.
///
/// **Hard**, since `findings.md` §55. It was soft while the probe named
/// `0xd1` repeated -- a hash nothing in the run ever built -- because a node
/// that works out it is not responsible for a report it cannot place, and
/// declines to chase it, has not broken `:801`: `:800` conditions the whole
/// list on a report *"that the node is responsible for auditing"*.
///
/// The subject now is a report the harness guaranteed for real and
/// deliberately never distributed, and the judgment carries that report's
/// guarantees as `:807` asks. Those guarantees are signed by the cohort the
/// node's own assignment names for that core and slot, so the node can check
/// them against what it already knows; what it cannot do is produce the
/// report. That is `:801` word for word -- *"obtain the work-report using
/// CE 136 if it does not already have it"* -- with nothing left to infer.
///
/// The harness serves the report when asked, which is the other half of
/// making the row fair: posing a duty and then refusing the thing the duty
/// needs would grade the node on something the harness had made
/// impossible.
pub fn asks_for_a_report_it_does_not_hold(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check("n5_ce136_request", Severity::Hard, move |_obs: &ObsLog| {
        // Keyed on the withheld report, not merely on "not held": the row's
        // strength is that this report is real and the node provably lacks
        // it, and a probe about anything else does not carry that.
        let withheld = ctx.withheld.clone();
        let probes: Vec<&PublishedJudgment> = ctx
            .published
            .iter()
            .filter(|p| {
                // Read, for the reason `n5_ce145_forward` is also gated on
                // it (`findings.md` §72): `:801` asks a node to obtain a
                // report it was *told* was invalid, and a node that refused
                // the frame was never told.
                !p.report_held_by_the_node
                    && p.was_read()
                    && withheld
                        .as_ref()
                        .is_some_and(|w| w.report_hash == p.judgment.report_hash)
            })
            .collect();
        let control = Control::new(
            "n5_no_withheld_report_judged",
            "a negative judgment the harness published about a report it guaranteed and \
             withheld, which the NUT read",
            !probes.is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n5_ce136_request")];
        }
        probes
            .iter()
            .map(|probe| {
                let report = probe.judgment.report_hash;
                let asked: Vec<u16> = ctx
                    .reports_asked
                    .iter()
                    .filter(|a| a.report_hash == report)
                    .map(|a| a.peer)
                    .collect();
                let publisher = probe.peer;
                let asked_the_publisher = asked.contains(&publisher);
                log::check_detail(
                    "n5_asked_for_the_judged_report",
                    asked_the_publisher,
                    Severity::Hard,
                    move || {
                        if asked_the_publisher {
                            format!(
                                "told report {} was invalid, the NUT asked validator \
                                 {publisher} for it over CE 136",
                                short(&report),
                            )
                        } else if asked.is_empty() {
                            format!(
                                "told report {} was invalid by validator {publisher}, with \
                                 the guarantees `simple.md:807` asks for, the NUT opened no \
                                 CE 136 for it -- `:801` says to obtain a report it does not \
                                 already have",
                                short(&report),
                            )
                        } else {
                            format!(
                                "told report {} was invalid by validator {publisher}, the \
                                 NUT asked {asked:?} for it and not {publisher}, whom \
                                 `simple.md:495-496` says to query first",
                                short(&report),
                            )
                        }
                    },
                )
            })
            .collect()
    })
}

/// Did the NUT ask a guarantor for the bundle it needs to audit?
///
/// `simple.md:589-590` is CE 147's request side: *"this protocol should be
/// used by auditors to request work-package bundles from guarantors for
/// auditing. In case the guarantor fails to provide the valid bundle, the
/// auditor should fall back to recovering the bundle with CE 138."*
///
/// The harness has served this protocol since the CE 147 lane was built and
/// has never seen the node use it, for a reason `findings.md` §50 records:
/// every report the node audited in a run was one it had guaranteed itself,
/// so it already held every bundle it was obliged to audit and had nothing
/// to ask anyone for. It had one other reason too, which §50 did not know:
/// until 2026-12-09 the emulator had no CE 147 arm at all and **reset** any
/// request the node made, so a node that did ask would have been recorded as
/// one that did not (§55).
///
/// Gated on the harness having served the node the report over CE 136. That
/// is the precondition that makes the request owed: the node now holds a
/// report it did not guarantee, is responsible for auditing it, and does not
/// hold its bundle. Without that, the row says it was not exercised rather
/// than failing a node that had nothing to ask for.
///
/// **Which** guarantor is not graded. `:589` says "from guarantors", and the
/// cohort is in the message so a run that asked a non-guarantor is visible,
/// but the sentence names no preference the way `:495-496` does for CE 136.
pub fn requests_the_bundle_for_auditing(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check("n5_ce147_request", Severity::Hard, move |obs: &ObsLog| {
        let withheld = ctx.withheld.clone();
        // Served, not merely asked for: the duty to fetch the bundle
        // follows from the node *holding* the report, and a request the
        // harness never answered leaves it holding nothing.
        let served = withheld.as_ref().is_some_and(|w| {
            ctx.reports_asked
                .iter()
                .any(|a| a.report_hash == w.report_hash)
                && obs.first(ObsKind::Other(EMU_SERVED_136)).is_some()
        });
        let control = Control::new(
            "n5_no_report_served_to_audit",
            "a report the harness served the NUT over CE 136 after judging it invalid",
            served,
        );
        if !control.present() {
            return vec![control.absent("n5_ce147_request")];
        }
        let Some(withheld) = withheld else {
            return vec![control.absent("n5_ce147_request")];
        };
        let asked: Vec<&BundleAsked> = ctx
            .bundles_asked
            .iter()
            .filter(|b| b.erasure_root == withheld.erasure_root)
            .collect();
        let peers: Vec<u16> = asked.iter().map(|b| b.peer).collect();
        let from_a_guarantor = peers.iter().any(|p| withheld.cohort.contains(p));
        let cohort = withheld.cohort.clone();
        let root = withheld.erasure_root;
        let report = withheld.report_hash;
        vec![log::check_detail(
            "n5_asked_a_guarantor_for_the_bundle",
            !asked.is_empty(),
            Severity::Hard,
            move || {
                if asked.is_empty() {
                    format!(
                        "served report {} over CE 136, the NUT opened no CE 147 for its \
                         bundle under root {} -- `simple.md:589` makes that an auditor's \
                         first move, with CE 138 recovery only as the fallback when a \
                         guarantor fails to provide it",
                        short(&report),
                        short(&root),
                    )
                } else if from_a_guarantor {
                    format!(
                        "served report {} over CE 136, the NUT asked validator(s) {peers:?} \
                         for its bundle over CE 147, and {cohort:?} guaranteed it",
                        short(&report),
                    )
                } else {
                    format!(
                        "served report {} over CE 136, the NUT asked validator(s) {peers:?} \
                         for its bundle over CE 147 -- none of them guaranteed it; {cohort:?} \
                         did, and `simple.md:589` says to ask a guarantor",
                        short(&report),
                    )
                }
            },
        )]
    })
}

/// Did the NUT audit the report it was told was invalid, and publish its own
/// judgment?
///
/// `simple.md:805-806`, the third of the three duties `:800` opens: *"the
/// node should audit the work-report, if it has not already done so,
/// publishing its own judgment following this."*
///
/// This is the duty the receive side could not reach until the harness had a
/// report the node had **not** already audited to pose. The forwarding probe
/// names a report the node guaranteed and judged itself, which satisfies
/// *"if it has not already done so"* before the sentence begins; the
/// withheld report does not, because the node has never seen it.
///
/// Graded on the node publishing a judgment **about that report**, either
/// verdict. `:806` asks for a judgment, not for a particular one: the
/// harness called the report invalid and the node is entitled to disagree,
/// and a row that insisted on agreement would be grading the node against
/// the harness's claim rather than against the protocol. What it may not do
/// is stay silent.
///
/// Gated on the harness having served the report, for the same reason
/// [`requests_the_bundle_for_auditing`] is: a node that was told a report is
/// invalid and could not obtain it owes no audit of it.
pub fn publishes_its_own_judgment(ctx: &N5Ctx) -> Check {
    let ctx = ctx.clone();
    check("n5_ce145_audit", Severity::Hard, move |obs: &ObsLog| {
        let withheld = ctx.withheld.clone();
        let served = withheld.as_ref().is_some_and(|w| {
            ctx.reports_asked
                .iter()
                .any(|a| a.report_hash == w.report_hash)
                && obs.first(ObsKind::Other(EMU_SERVED_136)).is_some()
        });
        let control = Control::new(
            "n5_no_unaudited_report_judged",
            "a report the harness judged invalid, withheld, and then served to the NUT",
            served,
        );
        if !control.present() {
            return vec![control.absent("n5_ce145_audit")];
        }
        let Some(withheld) = withheld else {
            return vec![control.absent("n5_ce145_audit")];
        };
        let report = withheld.report_hash;
        // The node's own, not a forward of the harness's: a judgment coming
        // back carrying the harness's signature is `n5_ce145_forward`'s
        // subject, and counting it here would pass a node that only relayed.
        let own: Vec<&HeardJudgment> = ctx
            .judgments
            .iter()
            .filter(|j| {
                j.judgment.report_hash == report && !ctx.was_published_by_the_harness(&j.judgment)
            })
            .collect();
        let verdicts: Vec<&str> = own
            .iter()
            .map(|j| match j.judgment.validity {
                Validity::Valid => "valid",
                Validity::Invalid(_) => "invalid",
            })
            .collect();
        vec![log::check_detail(
            "n5_published_its_own_judgment",
            !own.is_empty(),
            Severity::Hard,
            move || {
                if own.is_empty() {
                    format!(
                        "told report {} was invalid and served it over CE 136, the NUT \
                         published no judgment of its own about it -- `simple.md:805-806` \
                         asks it to audit a report it has not audited and publish what it \
                         found",
                        short(&report),
                    )
                } else {
                    format!(
                        "told report {} was invalid and served it over CE 136, the NUT \
                         audited it and published its own judgment(s): {verdicts:?}",
                        short(&report),
                    )
                }
            },
        )]
    })
}

/// Verify one judgment's Ed25519 signature.
///
/// The signed message is the context string and the report hash and nothing
/// else -- `jam_valid` for a positive judgment, `jam_invalid` for a negative
/// one. Neither the epoch nor the validator index is inside it.
fn verify_judgment(
    key: &ed25519::Public,
    valid: bool,
    report: &[u8; 32],
    signature: &[u8; 64],
) -> bool {
    // Through `Decode` rather than the signature crate's own constructor,
    // so the lane does not take a dependency on which one the engine wraps.
    // Any 64 bytes are a well-formed signature, so this never fails for a
    // judgment that got this far; verification is what separates them.
    let Ok(signature) = <ed25519::Signature as jam_types::Decode>::decode(&mut &signature[..])
    else {
        return false;
    };
    key.verify(
        &ed25519::Message::Judgement(valid, jam_types::WorkReportHash(*report)),
        &signature,
    )
    .is_ok()
}

/// The order is the lane's argument. Against the pinned node the CE 144
/// format row fails and the duty rows do not, and a reader who meets the
/// format row first would take the whole lane as noise about a known
/// divergence (`findings.md` §32). The CE 147 and CE 145 rows go above it
/// for the same reason: they grade different duties of the same auditor and
/// have nothing to do with the divergence.
///
/// [`judgments_decode`] sits last, below the row it would otherwise be
/// confused with. The two read alike and mean opposite things: CE 144's
/// format row fails because the node speaks a revision the harness is not
/// pinned to, and CE 145's would fail only because a frame is malformed.
/// Putting them adjacent invited the reading that CE 145 diverges too, which
/// `findings.md` §51 measured and it does not.
pub fn all(ctx: &N5Ctx) -> Vec<Check> {
    vec![
        announces_when_required(ctx),
        announces_only_for_blocks_that_obliged_it(ctx),
        never_announces_a_report_twice(ctx),
        announces_what_was_required(ctx),
        broadcasts_to_every_auditor(ctx),
        serves_bundles_to_auditors(ctx),
        serves_the_bundle_the_root_names(ctx),
        refuses_a_bundle_it_does_not_hold(ctx),
        judges_what_it_was_required_to_audit(ctx),
        judges_only_what_it_owed(ctx),
        broadcasts_every_judgment(ctx),
        judgments_are_signed(ctx),
        judgments_declare_their_signer(ctx),
        judges_honest_work_valid(ctx),
        accepts_a_negative_judgment(ctx),
        forwards_a_negative_judgment(ctx),
        asks_for_a_report_it_does_not_hold(ctx),
        requests_the_bundle_for_auditing(ctx),
        publishes_its_own_judgment(ctx),
        announces_in_the_current_format(ctx),
        judgments_decode(ctx),
    ]
}

/// First four bytes of a hash, for a message a reader has to scan.
fn short(hash: &[u8; 32]) -> String {
    hex_prefix(hash)
}

fn hex_prefix(bytes: &[u8; 32]) -> String {
    bytes[..4].iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsl::Outcome;

    fn block(byte: u8, required: Vec<CoreReport>) -> AuditableBlock {
        AuditableBlock {
            header_hash: [byte; 32],
            required,
        }
    }

    fn report(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn heard(peer: u16, block: u8, declared: Option<Vec<CoreReport>>) -> HeardAnnouncement {
        HeardAnnouncement {
            peer,
            at_wall_ms: 0,
            announcement: SeenAnnouncement {
                shape: if declared.is_some() {
                    Shape::Superseded
                } else {
                    Shape::Current
                },
                header_hash: [block; 32],
                validator: None,
                tranche: declared.is_some().then_some(0),
                declared,
                signature: vec![0; 64],
            },
        }
    }

    fn run(check: Check) -> Vec<(String, bool)> {
        (check.run)(&ObsLog::default())
            .into_iter()
            .map(|r| (r.name.to_string(), matches!(r.outcome, Outcome::Pass)))
            .collect()
    }

    fn one_available() -> N5Ctx {
        N5Ctx {
            blocks: vec![block(1, vec![]), block(2, vec![(0, report(9))])],
            auditor_peers: vec![1, 2],
            ..Default::default()
        }
    }

    #[test]
    fn silence_after_a_block_that_obliged_an_announcement_fails() {
        let results = run(announces_when_required(&one_available()));
        assert_eq!(
            results,
            vec![("n5_announced_when_required".to_string(), false)]
        );
    }

    #[test]
    fn an_announcement_for_the_obliging_block_passes() {
        let mut ctx = one_available();
        ctx.heard = vec![heard(1, 2, Some(vec![(0, report(9))]))];
        let results = run(announces_when_required(&ctx));
        assert_eq!(
            results,
            vec![("n5_announced_when_required".to_string(), true)]
        );
    }

    #[test]
    fn a_run_where_nothing_became_available_reports_no_coverage() {
        // The row must not pass by silence: a run that never drove a report
        // to availability says so rather than crediting the node.
        let ctx = N5Ctx {
            blocks: vec![block(1, vec![])],
            auditor_peers: vec![1],
            ..Default::default()
        };
        let results = run(announces_when_required(&ctx));
        assert_eq!(
            results,
            vec![("n5_no_block_made_a_report_available".to_string(), false)]
        );
    }

    #[test]
    fn announcing_for_a_block_that_obliged_nothing_fails() {
        let mut ctx = one_available();
        ctx.heard = vec![heard(1, 1, Some(vec![(0, report(9))]))];
        let results = run(announces_only_for_blocks_that_obliged_it(&ctx));
        assert_eq!(
            results,
            vec![("n5_announced_only_when_obliged".to_string(), false)]
        );
    }

    #[test]
    fn announcing_about_a_block_the_run_does_not_hold_is_not_a_node_defect() {
        // The NUT may announce for a block the reference chain never saw.
        // Grading that as "announced when not obliged" would report the
        // harness's own bookkeeping as a defect, so it is reported as the
        // gap it is.
        let mut ctx = one_available();
        ctx.heard = vec![heard(1, 7, Some(vec![(0, report(9))]))];
        let results = run(announces_only_for_blocks_that_obliged_it(&ctx));
        assert_eq!(
            results,
            vec![("n5_announced_about_an_unknown_block".to_string(), false)]
        );
    }

    #[test]
    fn announcing_the_same_report_twice_for_one_block_fails() {
        let mut ctx = one_available();
        ctx.heard = vec![
            heard(1, 2, Some(vec![(0, report(9))])),
            heard(1, 2, Some(vec![(0, report(9))])),
        ];
        let results = run(never_announces_a_report_twice(&ctx));
        assert!(results.contains(&("n5_report_announced_once".to_string(), false)));
    }

    #[test]
    fn the_same_report_to_two_different_auditors_is_one_announcement() {
        // A broadcast reaches every auditor, so the same report arriving on
        // two peers is the rule being followed, not broken. A row that
        // counted messages rather than announcements per auditor would fail
        // a conforming node for doing exactly what `:750-751` asks.
        let mut ctx = one_available();
        ctx.heard = vec![
            heard(1, 2, Some(vec![(0, report(9))])),
            heard(2, 2, Some(vec![(0, report(9))])),
        ];
        let results = run(never_announces_a_report_twice(&ctx));
        assert!(results.iter().all(|(_, pass)| *pass), "{results:?}");
    }

    #[test]
    fn two_initial_announcements_for_one_block_fail_even_without_declared_cores() {
        let mut ctx = one_available();
        ctx.heard = vec![heard(1, 2, None), heard(1, 2, None)];
        let results = run(never_announces_a_report_twice(&ctx));
        assert!(results.contains(&("n5_one_initial_announcement_per_block".to_string(), false)));
    }

    #[test]
    fn announcing_a_core_that_had_nothing_fails() {
        let mut ctx = one_available();
        ctx.heard = vec![heard(1, 2, Some(vec![(0, report(9)), (1, report(8))]))];
        let results = run(announces_what_was_required(&ctx));
        assert_eq!(
            results,
            vec![("n5_announced_the_required_reports".to_string(), false)]
        );
    }

    #[test]
    fn a_shape_that_declares_nothing_reports_no_coverage_rather_than_a_pass() {
        let mut ctx = one_available();
        ctx.heard = vec![heard(1, 2, None)];
        let results = run(announces_what_was_required(&ctx));
        assert_eq!(
            results,
            vec![("n5_no_declared_cores_to_compare".to_string(), false)]
        );
    }

    #[test]
    fn telling_one_auditor_is_not_a_broadcast() {
        let mut ctx = one_available();
        ctx.heard = vec![heard(1, 2, Some(vec![(0, report(9))]))];
        let results = run(broadcasts_to_every_auditor(&ctx));
        assert_eq!(
            results,
            vec![("n5_announced_to_every_auditor".to_string(), false)]
        );
    }

    #[test]
    fn telling_every_auditor_is() {
        let mut ctx = one_available();
        ctx.heard = vec![
            heard(1, 2, Some(vec![(0, report(9))])),
            heard(2, 2, Some(vec![(0, report(9))])),
        ];
        let results = run(broadcasts_to_every_auditor(&ctx));
        assert_eq!(
            results,
            vec![("n5_announced_to_every_auditor".to_string(), true)]
        );
    }

    #[test]
    fn the_superseded_format_fails_one_row_and_only_one() {
        // The whole reason the format has a row of its own: against the
        // pinned node every other row above still carries signal.
        let mut ctx = one_available();
        ctx.heard = vec![
            heard(1, 2, Some(vec![(0, report(9))])),
            heard(2, 2, Some(vec![(0, report(9))])),
        ];
        assert_eq!(
            run(announces_in_the_current_format(&ctx)),
            vec![("n5_announcement_is_current_format".to_string(), false)]
        );
        for check in [
            announces_when_required(&ctx),
            announces_only_for_blocks_that_obliged_it(&ctx),
            never_announces_a_report_twice(&ctx),
            announces_what_was_required(&ctx),
            broadcasts_to_every_auditor(&ctx),
        ] {
            let results = run(check);
            assert!(
                results.iter().all(|(_, pass)| *pass),
                "a superseded-format run should still pass the duty rows: {results:?}"
            );
        }
    }

    #[test]
    fn the_current_format_passes_the_format_row() {
        let mut ctx = one_available();
        ctx.heard = vec![heard(1, 2, None), heard(2, 2, None)];
        assert_eq!(
            run(announces_in_the_current_format(&ctx)),
            vec![("n5_announcement_is_current_format".to_string(), true)]
        );
    }

    #[test]
    fn an_undecodable_frame_fails_the_format_row() {
        let ctx = one_available();
        let mut obs = ObsLog::default();
        obs.push(
            0,
            crate::dsl::Obs {
                peer: 1,
                kind: ObsKind::Other(NUT_SENT_BAD_144),
                at_ms: 0,
            },
        );
        let results: Vec<(String, bool)> = (announces_in_the_current_format(&ctx).run)(&obs)
            .into_iter()
            .map(|r| (r.name.to_string(), matches!(r.outcome, Outcome::Pass)))
            .collect();
        assert_eq!(
            results,
            vec![("n5_announcement_decodes".to_string(), false)]
        );
    }
}

#[cfg(test)]
mod ce147_tests {
    use super::*;
    use crate::dsl::Outcome;

    fn run(check: Check) -> Vec<(String, bool)> {
        (check.run)(&ObsLog::default())
            .into_iter()
            .map(|r| (r.name.to_string(), matches!(r.outcome, Outcome::Pass)))
            .collect()
    }

    fn requested(nut_guaranteed: bool) -> BundleRequested {
        BundleRequested {
            peer: 1,
            erasure_root: [0x11; 32],
            nut_guaranteed,
            // The unit tests are about which row a fact reaches, not about
            // whether the engine could code it: `recoded_root` is filled in
            // below, which is what this flag gates in a run.
            exports_nothing: nut_guaranteed,
            bundle: vec![0xaa; 16],
            refused: false,
            recoded_root: Some([0x11; 32]),
        }
    }

    fn ctx(bundles: Vec<BundleRequested>) -> N5Ctx {
        N5Ctx {
            bundles,
            ..Default::default()
        }
    }

    #[test]
    fn a_guarantor_that_serves_the_bundle_passes() {
        assert_eq!(
            run(serves_bundles_to_auditors(&ctx(vec![requested(true)]))),
            vec![("n5_served_the_bundle_to_an_auditor".to_string(), true)]
        );
    }

    #[test]
    fn a_guarantor_that_refuses_its_own_bundle_fails() {
        let mut b = requested(true);
        b.refused = true;
        b.bundle.clear();
        assert_eq!(
            run(serves_bundles_to_auditors(&ctx(vec![b]))),
            vec![("n5_served_the_bundle_to_an_auditor".to_string(), false)]
        );
    }

    #[test]
    fn an_empty_answer_is_not_a_served_bundle() {
        let mut b = requested(true);
        b.bundle.clear();
        assert_eq!(
            run(serves_bundles_to_auditors(&ctx(vec![b]))),
            vec![("n5_served_the_bundle_to_an_auditor".to_string(), false)]
        );
    }

    /// A request for a root the node never guaranteed is not evidence about
    /// serving, so the serve check must not read it as silence.
    #[test]
    fn only_the_unknown_root_asked_leaves_the_serve_row_unexercised() {
        assert_eq!(
            run(serves_bundles_to_auditors(&ctx(vec![requested(false)]))),
            vec![("n5_no_bundle_asked_of_the_nut".to_string(), false)]
        );
    }

    #[test]
    fn a_bundle_that_codes_to_the_root_asked_for_passes() {
        assert_eq!(
            run(serves_the_bundle_the_root_names(&ctx(vec![requested(
                true
            )]))),
            vec![("n5_bundle_codes_to_the_root_asked_for".to_string(), true)]
        );
    }

    #[test]
    fn a_bundle_that_codes_to_another_root_fails() {
        let mut b = requested(true);
        b.recoded_root = Some([0x22; 32]);
        assert_eq!(
            run(serves_the_bundle_the_root_names(&ctx(vec![b]))),
            vec![("n5_bundle_codes_to_the_root_asked_for".to_string(), false)]
        );
    }

    /// The engine not having been asked is a gap in the evidence, not a
    /// defect in the node, and the control says so instead of the row.
    #[test]
    fn a_bundle_the_engine_did_not_code_leaves_the_row_unexercised() {
        let mut b = requested(true);
        b.recoded_root = None;
        assert_eq!(
            run(serves_the_bundle_the_root_names(&ctx(vec![b]))),
            vec![("n5_bundle_root_not_recomputed".to_string(), false)]
        );
    }

    #[test]
    fn refusing_a_root_it_never_held_passes() {
        let mut b = requested(false);
        b.refused = true;
        b.bundle.clear();
        assert_eq!(
            run(refuses_a_bundle_it_does_not_hold(&ctx(vec![b]))),
            vec![("n5_refused_a_bundle_it_does_not_hold".to_string(), true)]
        );
    }

    #[test]
    fn answering_a_root_it_never_held_fails() {
        assert_eq!(
            run(refuses_a_bundle_it_does_not_hold(&ctx(vec![requested(
                false
            )]))),
            vec![("n5_refused_a_bundle_it_does_not_hold".to_string(), false)]
        );
    }

    /// A node that answers a root it never held must cost one row, not
    /// two. The bytes it invents code to something, and reading them as a
    /// mismatched bundle would fail the root row as well.
    #[test]
    fn answering_an_unknown_root_does_not_also_fail_the_root_row() {
        let mut unknown = requested(false);
        unknown.recoded_root = Some([0x11; 32]);
        let ctx = ctx(vec![requested(true), unknown]);
        assert_eq!(
            run(serves_the_bundle_the_root_names(&ctx)),
            vec![("n5_bundle_codes_to_the_root_asked_for".to_string(), true)]
        );
        assert_eq!(
            run(refuses_a_bundle_it_does_not_hold(&ctx)),
            vec![("n5_refused_a_bundle_it_does_not_hold".to_string(), false)]
        );
    }

    /// Each row reads only the requests it is about: a run that asked for
    /// both must not let the held bundle answer the unknown-root question.
    #[test]
    fn the_two_requests_are_graded_apart() {
        let mut unknown = requested(false);
        unknown.refused = true;
        unknown.bundle.clear();
        let ctx = ctx(vec![requested(true), unknown]);
        assert_eq!(
            run(serves_bundles_to_auditors(&ctx)),
            vec![("n5_served_the_bundle_to_an_auditor".to_string(), true)]
        );
        assert_eq!(
            run(refuses_a_bundle_it_does_not_hold(&ctx)),
            vec![("n5_refused_a_bundle_it_does_not_hold".to_string(), true)]
        );
    }
}

#[cfg(test)]
mod ce145_tests {
    use super::*;
    use crate::dsl::Outcome;

    /// The lane's shared helpers are per-module in this file, so the CE 145
    /// tests carry their own rather than widening `tests`'s surface.
    fn run(check: Check) -> Vec<(String, bool)> {
        (check.run)(&ObsLog::default())
            .into_iter()
            .map(|r| (r.name.to_string(), matches!(r.outcome, Outcome::Pass)))
            .collect()
    }

    fn block(byte: u8, required: Vec<CoreReport>) -> AuditableBlock {
        AuditableBlock {
            header_hash: [byte; 32],
            required,
        }
    }

    /// A run in which one block obliged an audit of report 9 on core 0, with
    /// two connected auditors to broadcast to.
    fn one_available() -> N5Ctx {
        N5Ctx {
            blocks: vec![block(1, vec![]), block(2, vec![(0, [9u8; 32])])],
            auditor_peers: vec![1, 2],
            ..Default::default()
        }
    }

    // --- CE 145 -------------------------------------------------------
    //
    // A real key, because the signature row is the one thing in this lane
    // that cannot be faked with a placeholder: the tests sign with the same
    // derivation a run gives the node, so a row that passed on a stub would
    // be caught here rather than four hundred lines downstream.

    const NUT: u32 = 2;

    fn nut_secret() -> ed25519::Secret {
        jam_std_common::SecretKeyset::trivial(NUT).ed25519
    }

    fn nut_public() -> [u8; 32] {
        nut_secret().public().to_bytes()
    }

    fn judgment(report: u8, valid: bool) -> Judgment {
        signed_judgment(report, valid, valid)
    }

    /// A judgment whose verdict and signed claim can differ, which is the
    /// only way to produce a well-formed judgment that does not verify.
    fn signed_judgment(report: u8, valid: bool, signed_as: bool) -> Judgment {
        let signature = nut_secret().sign(&ed25519::Message::Judgement(
            signed_as,
            jam_types::WorkReportHash([report; 32]),
        ));
        Judgment {
            epoch_index: 0,
            validator_index: NUT as u16,
            validity: if valid {
                Validity::Valid
            } else {
                Validity::Invalid(jamnp_s::codec::ce141_145::Guarantee {
                    slot: 0,
                    signatures: Vec::new(),
                })
            },
            report_hash: [report; 32],
            signature: signature.0.to_bytes(),
        }
    }

    fn judged(peer: u16, judgment: Judgment) -> HeardJudgment {
        HeardJudgment {
            peer,
            at_wall_ms: 0,
            judgment,
        }
    }

    /// One required report, judged to both connected auditors.
    fn one_judged() -> N5Ctx {
        N5Ctx {
            judgments: vec![judged(1, judgment(9, true)), judged(2, judgment(9, true))],
            nut_index: NUT as u16,
            nut_ed25519: Some(nut_public()),
            ..one_available()
        }
    }

    #[test]
    fn a_required_report_left_unjudged_fails() {
        let results = run(judges_what_it_was_required_to_audit(&one_available()));
        assert_eq!(
            results,
            vec![("n5_judged_a_required_report".to_string(), false)]
        );
    }

    #[test]
    fn judging_the_required_report_passes() {
        let results = run(judges_what_it_was_required_to_audit(&one_judged()));
        assert_eq!(
            results,
            vec![("n5_judged_a_required_report".to_string(), true)]
        );
    }

    /// A run that obliged no audit has nothing to say about judgments, and
    /// must say that rather than pass.
    #[test]
    fn a_run_that_obliged_no_audit_reports_no_coverage() {
        let ctx = N5Ctx {
            blocks: vec![block(1, vec![])],
            ..Default::default()
        };
        let results = run(judges_what_it_was_required_to_audit(&ctx));
        assert_eq!(results, vec![("n5_nothing_to_judge".to_string(), false)]);
    }

    #[test]
    fn a_judgment_for_a_report_nothing_required_fails() {
        let mut ctx = one_judged();
        ctx.judgments.push(judged(1, judgment(7, true)));
        let results = run(judges_only_what_it_owed(&ctx));
        assert_eq!(
            results,
            vec![
                ("n5_judged_a_report_it_owed".to_string(), true),
                ("n5_judged_a_report_it_owed".to_string(), false),
            ]
        );
    }

    /// One report, five auditors told: the row reports once, not five times.
    /// A reader counting failures would otherwise read one unowed report as
    /// a node that published five bad ones.
    #[test]
    fn the_same_judgment_heard_twice_is_graded_once() {
        let results = run(judges_only_what_it_owed(&one_judged()));
        assert_eq!(
            results,
            vec![("n5_judged_a_report_it_owed".to_string(), true)]
        );
    }

    #[test]
    fn a_judgment_that_reached_one_auditor_of_two_fails() {
        let mut ctx = one_judged();
        ctx.judgments.truncate(1);
        let results = run(broadcasts_every_judgment(&ctx));
        assert_eq!(
            results,
            vec![("n5_judgment_reached_every_auditor".to_string(), false)]
        );
    }

    #[test]
    fn a_judgment_that_reached_every_auditor_passes() {
        let results = run(broadcasts_every_judgment(&one_judged()));
        assert_eq!(
            results,
            vec![("n5_judgment_reached_every_auditor".to_string(), true)]
        );
    }

    #[test]
    fn a_real_signature_verifies() {
        let results = run(judgments_are_signed(&one_judged()));
        assert_eq!(
            results,
            vec![("n5_judgment_signature_verifies".to_string(), true)]
        );
    }

    /// Signed by the right key over the right report under the *other*
    /// verdict's context string. Every byte is a real signature and the row
    /// must still refuse it: the context is what binds the signature to the
    /// claim.
    #[test]
    fn a_signature_over_the_other_verdict_does_not_verify() {
        let mut ctx = one_judged();
        ctx.judgments = vec![judged(1, signed_judgment(9, true, false))];
        let results = run(judgments_are_signed(&ctx));
        assert_eq!(
            results,
            vec![("n5_judgment_signature_verifies".to_string(), false)]
        );
    }

    /// A negative judgment signs under `jam_invalid`, so the row has to pick
    /// the context from the verdict rather than assume the positive one.
    #[test]
    fn a_negative_judgment_verifies_under_its_own_context() {
        let mut ctx = one_judged();
        ctx.judgments = vec![judged(1, judgment(9, false))];
        let results = run(judgments_are_signed(&ctx));
        assert_eq!(
            results,
            vec![("n5_judgment_signature_verifies".to_string(), true)]
        );
    }

    /// Without the key the row cannot grade, and must say so rather than
    /// report every judgment as badly signed.
    #[test]
    fn no_key_leaves_the_signature_row_unexercised() {
        let mut ctx = one_judged();
        ctx.nut_ed25519 = None;
        let results = run(judgments_are_signed(&ctx));
        assert_eq!(
            results,
            vec![("n5_no_judgment_to_verify".to_string(), false)]
        );
    }

    #[test]
    fn a_judgment_declaring_another_validator_fails() {
        let mut ctx = one_judged();
        ctx.judgments = vec![judged(
            1,
            Judgment {
                validator_index: NUT as u16 + 1,
                ..judgment(9, true)
            },
        )];
        let results = run(judgments_declare_their_signer(&ctx));
        assert_eq!(
            results,
            vec![("n5_judgment_declares_the_signer".to_string(), false)]
        );
    }

    /// The two rows are independent on purpose: the index is outside the
    /// signature, so a mislabelled judgment is still correctly signed.
    #[test]
    fn a_mislabelled_judgment_still_verifies() {
        let mut ctx = one_judged();
        ctx.judgments = vec![judged(
            1,
            Judgment {
                validator_index: NUT as u16 + 1,
                ..judgment(9, true)
            },
        )];
        let results = run(judgments_are_signed(&ctx));
        assert_eq!(
            results,
            vec![("n5_judgment_signature_verifies".to_string(), true)]
        );
    }

    #[test]
    fn a_negative_judgment_on_honest_work_is_reported_softly() {
        let mut ctx = one_judged();
        ctx.judgments = vec![judged(1, judgment(9, false))];
        let rows = (judges_honest_work_valid(&ctx).run)(&ObsLog::default());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "n5_judged_honest_work_valid");
        assert_eq!(rows[0].outcome, Outcome::Fail(Severity::Soft));
    }

    #[test]
    fn an_undecodable_frame_fails_the_format_row() {
        let mut obs = ObsLog::default();
        obs.push(
            0,
            crate::dsl::Obs {
                peer: 1,
                kind: ObsKind::Other(NUT_SENT_BAD_145),
                at_ms: 0,
            },
        );
        let rows = (judgments_decode(&one_judged()).run)(&obs);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "n5_judgment_decodes");
        assert!(matches!(rows[0].outcome, Outcome::Fail(_)));
    }

    #[test]
    fn frames_that_all_decoded_pass_the_format_row() {
        let results = run(judgments_decode(&one_judged()));
        assert_eq!(results, vec![("n5_judgment_decodes".to_string(), true)]);
    }

    /// A run in which the node published nothing at all leaves the format
    /// row with no subject, and it must report that rather than pass: a
    /// silent node is the business of the duty rows above.
    #[test]
    fn no_frame_at_all_leaves_the_format_row_unexercised() {
        let results = run(judgments_decode(&one_available()));
        assert_eq!(results, vec![("n5_no_judgment_frame".to_string(), false)]);
    }

    // --- The receive side, `simple.md:800-806` -------------------------

    /// A judgment the harness published, and which therefore must not count
    /// as one of the node's own.
    fn harness_judgment(report: u8, from: u16) -> Judgment {
        let signature = jam_std_common::SecretKeyset::trivial(u32::from(from))
            .ed25519
            .sign(&ed25519::Message::Judgement(
                false,
                jam_types::WorkReportHash([report; 32]),
            ));
        Judgment {
            epoch_index: 0,
            // Declared as the NUT on purpose. The partition keys on the
            // signature, and a test that made the two agree could not tell
            // whether it keys on the right one.
            validator_index: NUT as u16,
            validity: Validity::Invalid(jamnp_s::codec::ce141_145::Guarantee {
                slot: 0,
                signatures: Vec::new(),
            }),
            report_hash: [report; 32],
            signature: signature.0.to_bytes(),
        }
    }

    /// A judgment the harness published and the node read. The duty rows
    /// are about what a node does with a judgment it has taken, so every
    /// test of them poses one it took.
    fn published(report: u8, from: u16, held: bool) -> PublishedJudgment {
        PublishedJudgment {
            peer: from,
            at_wall_ms: 0,
            judgment: harness_judgment(report, from),
            report_held_by_the_node: held,
            answer: JudgmentAnswer::Read,
        }
    }

    fn refused(report: u8, from: u16, held: bool) -> PublishedJudgment {
        PublishedJudgment {
            answer: JudgmentAnswer::Refused(
                "Message size 108 outside expected range 0..=103".into(),
            ),
            ..published(report, from, held)
        }
    }

    #[test]
    fn a_judgment_the_node_read_passes_the_acceptance_row() {
        let ctx = N5Ctx {
            published: vec![published(9, 1, true)],
            ..one_judged()
        };
        assert_eq!(
            run(accepts_a_negative_judgment(&ctx)),
            vec![("n5_accepted_the_negative_judgment".to_string(), true)]
        );
    }

    #[test]
    fn a_judgment_the_node_would_not_take_fails_it() {
        let ctx = N5Ctx {
            published: vec![refused(9, 1, true)],
            ..one_judged()
        };
        assert_eq!(
            run(accepts_a_negative_judgment(&ctx)),
            vec![("n5_accepted_the_negative_judgment".to_string(), false)]
        );
    }

    /// A node that never closes its half has not accepted it either:
    /// `simple.md:827` ends the stream with a FIN.
    #[test]
    fn a_stream_the_node_left_open_fails_it() {
        let ctx = N5Ctx {
            published: vec![PublishedJudgment {
                answer: JudgmentAnswer::NoAnswer,
                ..published(9, 1, true)
            }],
            ..one_judged()
        };
        assert_eq!(
            run(accepts_a_negative_judgment(&ctx)),
            vec![("n5_accepted_the_negative_judgment".to_string(), false)]
        );
    }

    /// A refused judgment leaves the forwarding duty **unexercised**, not
    /// failed.
    ///
    /// This test asserted the opposite until 2026-12-14, on the reasoning
    /// that a refusal is two separate facts and the forwarding row could
    /// carry the distinction in its message. `findings.md` §72 is what that
    /// cost: against polkajam the acceptance row has never once passed, so
    /// one decoder a revision behind produced three Hard duty failures per
    /// run, and the duty rows named behaviours the node does not lack.
    ///
    /// A message is not the place for it. The report's unit is the row and
    /// its outcome; a reader scanning Hard failures sees three defects
    /// whatever the third column says. "Unexercised" is the outcome the
    /// project already has for a duty the run could not pose, and it is
    /// what CE 144 arranged structurally when `n5_announcement_is_current_format`
    /// was split out so its duty rows stay format-independent (§32).
    ///
    /// Nothing is lost: the refusal is still a Hard failure, on
    /// `n5_accepted_the_negative_judgment`, which is the row about it.
    #[test]
    fn a_refused_judgment_leaves_the_forwarding_duty_unexercised() {
        let ctx = N5Ctx {
            published: vec![refused(9, 1, true)],
            judgments: Vec::new(),
            ..one_judged()
        };
        assert_eq!(
            run(forwards_a_negative_judgment(&ctx)),
            vec![("n5_no_negative_judgment_published".to_string(), false)],
            "the control reports the absence; the duty is not graded"
        );

        // And the defect itself is still reported, once, hard.
        assert_eq!(
            run(accepts_a_negative_judgment(&ctx)),
            vec![("n5_accepted_the_negative_judgment".to_string(), false)]
        );
    }

    /// The same, for the obtaining duty `simple.md:801` puts on a node that
    /// has been *told* a report is invalid. A node that refused the frame
    /// was not told.
    #[test]
    fn a_refused_judgment_leaves_the_ce136_duty_unexercised() {
        let ctx = N5Ctx {
            published: vec![refused(9, 1, false)],
            judgments: Vec::new(),
            ..one_judged()
        };
        let rows = run(asks_for_a_report_it_does_not_hold(&ctx));
        assert!(
            !rows
                .iter()
                .any(|(name, _)| name == "n5_asked_for_the_judged_report"),
            "the duty is not graded against a node that would not read it: {rows:?}"
        );
    }

    #[test]
    fn a_judgment_the_harness_signed_is_not_one_the_node_published() {
        let ctx = N5Ctx {
            published: vec![published(9, 1, true)],
            judgments: vec![
                judged(2, harness_judgment(9, 1)),
                judged(1, judgment(9, true)),
            ],
            ..one_judged()
        };
        // Both carry the NUT's validator index; only the second is the
        // NUT's. Keying on the index would put both on the same side.
        assert_eq!(ctx.own_judgments().len(), 1);
        assert_eq!(ctx.forwarded_judgments().len(), 1);
        assert!(matches!(
            ctx.own_judgments()[0].judgment.validity,
            Validity::Valid
        ));
    }

    #[test]
    fn forwarding_a_negative_judgment_to_another_auditor_passes() {
        let ctx = N5Ctx {
            published: vec![published(9, 1, true)],
            judgments: vec![judged(2, harness_judgment(9, 1))],
            ..one_judged()
        };
        assert_eq!(
            run(forwards_a_negative_judgment(&ctx)),
            vec![("n5_forwarded_the_negative_judgment".to_string(), true)]
        );
    }

    #[test]
    fn keeping_it_fails() {
        let ctx = N5Ctx {
            published: vec![published(9, 1, true)],
            judgments: Vec::new(),
            ..one_judged()
        };
        assert_eq!(
            run(forwards_a_negative_judgment(&ctx)),
            vec![("n5_forwarded_the_negative_judgment".to_string(), false)]
        );
    }

    /// Sending it back where it came from is not forwarding it.
    #[test]
    fn echoing_it_to_the_publisher_fails() {
        let ctx = N5Ctx {
            published: vec![published(9, 1, true)],
            judgments: vec![judged(1, harness_judgment(9, 1))],
            ..one_judged()
        };
        assert_eq!(
            run(forwards_a_negative_judgment(&ctx)),
            vec![("n5_forwarded_the_negative_judgment".to_string(), false)]
        );
    }

    /// A run where the harness published nothing grades nothing, and says so
    /// rather than failing the node for a probe that never happened.
    #[test]
    fn no_published_judgment_leaves_the_forwarding_row_unexercised() {
        let results = run(forwards_a_negative_judgment(&one_judged()));
        assert_eq!(
            results,
            vec![("n5_no_negative_judgment_published".to_string(), false)]
        );
    }

    /// The report the harness guaranteed and withheld, which is the fetch
    /// row's only subject: a probe about anything else carries no
    /// guarantees the node can check, and the row would be back to the
    /// reading that kept it soft (`findings.md` §55).
    fn withheld(report: u8) -> WithheldReport {
        WithheldReport {
            report_hash: [report; 32],
            erasure_root: [0xe7; 32],
            cohort: vec![1, 3, 4],
        }
    }

    #[test]
    fn asking_the_publisher_for_a_report_it_does_not_hold_passes() {
        let ctx = N5Ctx {
            published: vec![published(7, 1, false)],
            withheld: Some(withheld(7)),
            reports_asked: vec![ReportAsked {
                peer: 1,
                at_wall_ms: 0,
                report_hash: [7u8; 32],
            }],
            ..one_judged()
        };
        assert_eq!(
            run(asks_for_a_report_it_does_not_hold(&ctx)),
            vec![("n5_asked_for_the_judged_report".to_string(), true)]
        );
    }

    #[test]
    fn not_asking_at_all_fails() {
        let ctx = N5Ctx {
            published: vec![published(7, 1, false)],
            withheld: Some(withheld(7)),
            ..one_judged()
        };
        assert_eq!(
            run(asks_for_a_report_it_does_not_hold(&ctx)),
            vec![("n5_asked_for_the_judged_report".to_string(), false)]
        );
    }

    /// `simple.md:495-496` names whom to ask, so asking somebody else is a
    /// different answer from asking nobody and fails the same row.
    #[test]
    fn asking_a_validator_that_never_claimed_to_have_it_fails() {
        let ctx = N5Ctx {
            published: vec![published(7, 1, false)],
            withheld: Some(withheld(7)),
            reports_asked: vec![ReportAsked {
                peer: 2,
                at_wall_ms: 0,
                report_hash: [7u8; 32],
            }],
            ..one_judged()
        };
        assert_eq!(
            run(asks_for_a_report_it_does_not_hold(&ctx)),
            vec![("n5_asked_for_the_judged_report".to_string(), false)]
        );
    }

    /// A CE 136 for a different report is not an answer to this judgment.
    #[test]
    fn asking_for_some_other_report_fails() {
        let ctx = N5Ctx {
            published: vec![published(7, 1, false)],
            withheld: Some(withheld(7)),
            reports_asked: vec![ReportAsked {
                peer: 1,
                at_wall_ms: 0,
                report_hash: [9u8; 32],
            }],
            ..one_judged()
        };
        assert_eq!(
            run(asks_for_a_report_it_does_not_hold(&ctx)),
            vec![("n5_asked_for_the_judged_report".to_string(), false)]
        );
    }

    /// The fetch row ignores a judgment about a report the node holds: that
    /// one reaches the forwarding duty, and `:801` does not apply.
    #[test]
    fn a_judgment_about_a_held_report_leaves_the_fetch_row_unexercised() {
        let ctx = N5Ctx {
            published: vec![published(9, 1, true)],
            withheld: Some(withheld(7)),
            ..one_judged()
        };
        assert_eq!(
            run(asks_for_a_report_it_does_not_hold(&ctx)),
            vec![("n5_no_withheld_report_judged".to_string(), false)]
        );
    }

    /// A run that withheld nothing has no credible subject, so the row
    /// declines to grade rather than failing on `0xd1`-style evidence the
    /// node is entitled to ignore. This is the gate that lets the row be
    /// hard at all.
    #[test]
    fn a_judgment_about_no_withheld_report_leaves_the_fetch_row_unexercised() {
        let ctx = N5Ctx {
            published: vec![published(7, 1, false)],
            ..one_judged()
        };
        assert_eq!(
            run(asks_for_a_report_it_does_not_hold(&ctx)),
            vec![("n5_no_withheld_report_judged".to_string(), false)]
        );
    }

    /// The bundle request and the audit are gated on the harness having
    /// served the report, so a run where the node never asked grades
    /// neither -- it owes nothing about a report it was never given.
    #[test]
    fn a_report_the_node_never_asked_for_leaves_the_later_rows_unexercised() {
        let ctx = N5Ctx {
            published: vec![published(7, 1, false)],
            withheld: Some(withheld(7)),
            ..one_judged()
        };
        assert_eq!(
            run(requests_the_bundle_for_auditing(&ctx)),
            vec![("n5_no_report_served_to_audit".to_string(), false)]
        );
        assert_eq!(
            run(publishes_its_own_judgment(&ctx)),
            vec![("n5_no_unaudited_report_judged".to_string(), false)]
        );
    }
}
