//! N5 — audit announcements and bundle requests, CE 144 and CE 147
//! (DESIGN.md §11).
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
//! That last check needs a package that exported **no** segments, because an
//! erasure root pairs each validator's bundle-shard hash with the root of its
//! segment slices and the harness does not hold the node's segments. So a run
//! asks the node for two bundles: the availability plan's, whose package
//! exports four on purpose so that CE 139/140/148 have something to ask for,
//! and one from a later submission that exports nothing. The first feeds
//! [`serves_bundles_to_auditors`], the second
//! [`serves_the_bundle_the_root_names`] (`findings.md` §50).

use jamnp_s::codec::ce144_wire::{SeenAnnouncement, Shape};

use crate::dsl::{check, log, Check, Control, ObsKind, ObsLog, Severity};
use crate::scenarios::obs::NUT_SENT_BAD_144;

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
}

impl N5Ctx {
    /// Blocks that made something available, and so obliged an announcement.
    fn obliging(&self) -> Vec<&AuditableBlock> {
        self.blocks
            .iter()
            .filter(|b| !b.required.is_empty())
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
/// The order is the lane's argument. Against the pinned node the format row
/// fails and the duty rows do not, and a reader who meets the format row
/// first would take the whole lane as noise about a known divergence
/// (`findings.md` §32). The CE 147 rows go above it for the same reason:
/// they grade a different duty of the same auditor and have nothing to do
/// with the divergence.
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
        announces_in_the_current_format(ctx),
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
