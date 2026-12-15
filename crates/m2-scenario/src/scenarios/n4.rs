//! N4 — availability: CE 137/138/139/140 serving and CE 141 assurances.
//!
//! All seven of DESIGN §11 N4's rows. Five are the node producing and the
//! harness checking, which the exported `check_bundle_proof` and
//! `check_segment_proof` cover; the other two — CE 137 fetch and CE
//! 139/140 fetch — are the ones where the *harness* must serve shards to
//! the node, and both are built.
//!
//! **The two are no longer blocked upstream, and this header said they were
//! for three weeks after they stopped being.** The cited reason — that
//! `bundle_justification` takes a proof nothing outside `jam-node` can
//! build — closed with polkajam#1401 on 2026-11-19 (findings.md §9), which
//! re-exported the Merkle layer through `hazmat::merkle`. Nothing swept the
//! comment; it was last touched six days later.
//!
//! **The emulator serve path was built on 2026-12-12**, mirroring the
//! simulator's out of `Message::AvailableShards`, which already carries
//! every byte a serve needs — bundle shards, segment shards, and the CE
//! 137, CE 138 and CE 140 justifications. Before it, `m2-emu`'s inbound
//! dispatch had no arm for any of the four: it handled tickets, sharing,
//! reports, assurances, preimages, announcements, bundles and judgments,
//! and a shard request from the node reached nothing and was reset. The
//! same defect CE 145 and CE 147 each had, and the third time it cost a
//! row (`findings.md` §51, §55, §64).
//!
//! [`n4_ce137_fetch`] is the first row built on it, and it carries all
//! four assertions DESIGN §11 asks for **as of 2026-12-14**. The fourth is
//! the index, which was missing for as long as the rule was private: a
//! validator's shard index is not its validator index but a rotation of it
//! by core, and `jam-node` marks both halves of that rotation critical to
//! consensus. polkajam#1445 exported them, so the row reads the engine's
//! answer through the oracle rather than composing a copy of the rule out
//! of `recovery_threshold` and a modulus. §64 has the whole of it.
//!
//! [`n4_ce139_140_fetch`] **was built on 2026-12-13**, and the plan was
//! indeed the whole of it: the node fetches *imported* segments, and every
//! package it imported from was one it had exported itself, so it held the
//! segments and had nothing to ask for. The run now imports from the
//! package the *harness* guarantees and distributes, which the NUT
//! guaranteed no part of.
//!
//! That needed one thing nobody had checked for: the harness has to serve
//! those segments, and refine produces them inside the engine, returning
//! only the report and the bundle. They turned out to be reachable with no
//! upstream change — the authoring harness files them in its own
//! `import_database`, a public field of a type `hazmat` already exports —
//! so the oracle reads them back rather than recomputing them, which would
//! have been a second implementation of refine.
//! `an_exporting_distributed_report_codes_back_to_its_own_root` holds that
//! in place, with §50's control beside it.
//!
//! The row grades five things. It asserts the node asked `D(v) - 1`
//! distinct validators, the threshold carried from the coding, and -- since
//! the rotation became reachable -- that what those requests reached was
//! `D(v)` distinct shard *indices*, counting the one the node holds itself.
//! The first is a proxy for the second and is kept because it survives an
//! oracle that could not answer: a node asking `D(v)` validators each for
//! one index passes it and has reconstructed nothing.
//! It also deliberately does **not** reuse the CE 137 row's one-index
//! check: an assurer holds one shard, a reconstructor needs `D(v)` of them
//! from `D(v)` validators, so several indices is right here and wrong
//! there.
//!
//! **What this lane does not re-implement.** Erasure coding, justification
//! checking and assurance signing all come from the engine, through
//! `m2-reference`. A lane that coded its own shards would be grading a node
//! against a second implementation of Reed–Solomon, which is the mistake
//! `proxy_index` already made once in this harness.
//!
//! **What a pass here means.** Eleven of these rows have been shown to fail
//! against a simulated node that gets exactly one thing wrong, and to pass
//! against one that does not (`m2-sim/tests/n4_sim_it.rs`): the serve rows
//! for both bundle protocols and both segment protocols, and the assurance
//! rows for a wrong anchor, a wrong signature, an empty core and a late
//! send. Writing that test caught a row that could never fail --
//! `n4_ce141_sent_before_the_slot` asked whether the lead was positive,
//! which it is by construction.
//!
//! **That row then spent 2026-12-13 failing in the other direction.** Fixed
//! to a strict `>= 2000 ms`, it soft-failed every assurance polkajam ever
//! sent: the lane measures arrival, a conforming node measured 1989-1996,
//! and a row that cannot tell a conforming node from any other says as
//! little as one that always passes. It now forgives
//! [`ASSURANCE_LEAD_TOLERANCE_MS`] of delivery. `findings.md` §70 collects
//! it with the two other rows that failed a conforming node in the same
//! week, and the defence that would have caught all three.
//!
//! [`n4_ce141_inclusion`] was the last of them to be proved. The stand-in
//! authors through the reference chain, and until `submit_assurance` was
//! exported there was no way to put an assurance it *received* into a block
//! -- so both of its rows passed on every node, conforming or not.

use crate::dsl::{check, log, Check, Control, Severity};

/// A CE 137 or CE 138 response the NUT served.
///
/// `justification_verified` is `None` where the justification could not be
/// decoded at all: that is a disagreement about the structure rather than a
/// proof that failed, and the two are different findings.
#[derive(Clone, Debug)]
pub struct ShardServed {
    /// Which protocol asked: 137 carries segment shards, 138 does not.
    pub protocol: u16,
    pub erasure_root: [u8; 32],
    pub shard_index: u16,
    /// The bundle shard the NUT sent.
    pub bundle_shard: Vec<u8>,
    /// What the reference coded for that index, when the lane knows the
    /// bundle. `None` leaves the byte comparison unmade rather than passed.
    pub expected_bundle_shard: Option<Vec<u8>>,
    /// CE 137's segment shards, as the raw concatenation the wire carries.
    ///
    /// Not split into one `Vec` per segment, because the wire does not split
    /// them: the reply is one message of slices back to back, and where the
    /// boundaries fall follows from the shard count. Splitting here would be
    /// this harness's second opinion about that.
    pub segment_shards: Vec<u8>,
    /// How many messages the NUT sent before closing the stream.
    ///
    /// CE 137 owes three -- shard, segment shards, justification -- and CE
    /// 138 owes two. A reply short of its count is a different complaint
    /// from one whose justification does not verify.
    pub messages: usize,
    /// The justification exactly as it came off the wire.
    ///
    /// Kept as bytes rather than decoded here: whether it proves anything is
    /// the engine's answer, and re-encoding it through this harness's own
    /// type on the way would hide the disagreement worth finding.
    pub justification: Vec<u8>,
    pub justification_verified: Option<bool>,
    /// Why a justification could not be read, when it could not.
    pub justification_detail: Option<String>,
    /// The NUT reset the stream instead of answering.
    pub refused: bool,
}

impl ShardServed {
    /// Messages a well-formed reply carries: `simple.md:552-554` for CE 137,
    /// `simple.md:580-581` for CE 138.
    pub fn messages_owed(protocol: u16) -> usize {
        if protocol == 137 {
            3
        } else {
            2
        }
    }
}

/// A CE 139 or CE 140 response: segment shards for named indices.
#[derive(Clone, Debug)]
pub struct SegmentShardsServed {
    /// 139 carries shards alone, 140 adds a justification per shard.
    pub protocol: u16,
    pub erasure_root: [u8; 32],
    pub shard_index: u16,
    /// The segment indices asked for, in request order.
    pub requested: Vec<u16>,
    /// How many segments the package exports in total.
    ///
    /// Not `requested.len()`. A segment's justification proves it sits at
    /// its index in a tree over *every* segment the package exported, so
    /// checking one needs the size of that tree -- and a run that asks for
    /// a subset would otherwise check the proofs against a tree the right
    /// shape only by coincidence (`findings.md` §26).
    pub segment_count: u32,
    /// The slices the NUT returned, split at the slice length the shard
    /// count fixes. One per index asked for, in the order asked: the reply
    /// carries no indices of its own, so position is the only thing tying a
    /// slice to its segment.
    pub shards: Vec<Vec<u8>>,
    /// CE 140's justifications, one message per requested index, as they
    /// arrived. Empty for CE 139, which sends none.
    pub justifications: Vec<Vec<u8>>,
    /// Per-shard verification for CE 140; empty for CE 139, which carries
    /// no justification to check.
    pub justifications_verified: Vec<Option<bool>>,
    /// Why a justification could not be read, by shard, when one could not.
    pub justification_details: Vec<Option<String>>,
    /// The NUT's one data message was not a whole number of slices.
    ///
    /// Kept apart from a short reply: a reply of the wrong *length* says the
    /// two sides disagree about the slice width, which no count of shards
    /// would show.
    pub ragged: bool,
    pub refused: bool,
}

/// A CE 148 response: whole imported segments, with a proof for each.
///
/// Graded in N4 rather than N3, where DESIGN §11 groups it. The grouping
/// there is by *purpose* -- CE 148 completes a bundle -- but what decides
/// which lane can ask the question is the plan: the request names a
/// segments root, and the only root the node is obliged to serve is one it
/// exported itself, which exists only once it has guaranteed a package and
/// published a report. That is the same root, the same report and the same
/// mid-run plan the availability lane already waits for (findings.md §12),
/// so asking from N3 would mean building it twice.
#[derive(Clone, Debug)]
pub struct SegmentsServed {
    /// The segments root asked for: the `exports_root` of a package the NUT
    /// guaranteed.
    pub segments_root: [u8; 32],
    /// The segment indices asked for, in request order.
    pub requested: Vec<u16>,
    /// The segments the NUT returned, cut at `SEGMENT_LEN`. One per index
    /// asked for, in the order asked: the reply carries no indices of its
    /// own, so position is the only thing tying a segment to its index.
    pub segments: Vec<Vec<u8>>,
    /// The import proofs, one element per returned segment.
    ///
    /// A second message, and a sequence with no count: the elements are
    /// self-delimiting and run back to back, so how many came is a fact the
    /// lane reads rather than one the wire asserts.
    pub proofs: Vec<Vec<[u8; 32]>>,
    /// Per-segment verification, filled after the window by the engine.
    pub proofs_verified: Vec<Option<bool>>,
    /// Why a proof could not be walked, by segment, when one could not.
    pub proof_details: Vec<Option<String>>,
    /// The segment message was not a whole number of segments.
    ///
    /// Kept apart from a short reply: a ragged message says the two sides
    /// disagree about how long a segment is, which no count would show.
    pub ragged: bool,
    /// The proof message did not decode as a run of import proofs.
    pub proofs_unreadable: bool,
    /// How many messages the NUT sent before closing the stream.
    ///
    /// Two are owed (`simple.md:673-674`) and nothing in either says how
    /// long it is, so a node that stops after one looks exactly like one
    /// that finished.
    pub messages: usize,
    pub refused: bool,
}

/// A CE 137 or CE 138 request the NUT made *of the harness*.
///
/// The mirror of [`ShardServed`], and a different question. That one asks
/// whether the node serves shards correctly; this one asks whether it
/// fetches them at all -- which validator it asked, for which index, and
/// what it did when the answer was wrong.
///
/// What came back is not recorded. The harness composed the reply, so
/// grading the node against it would be grading the harness against itself;
/// what the lane reads is the request and, through [`fault`], which reply
/// the node was answering.
///
/// [`fault`]: ShardAsked::fault
#[derive(Clone, Debug)]
pub struct ShardAsked {
    /// The harness validator the NUT opened the stream to.
    ///
    /// Half of the CE 137 row: `simple.md:530-543` has an assurer ask a
    /// *guarantor*, and a node that asked a validator which guaranteed
    /// nothing has done something different from a node that asked right.
    pub peer: u16,
    pub at_wall_ms: u64,
    /// 137 or 138.
    pub protocol: u16,
    pub erasure_root: [u8; 32],
    /// The shard index asked for. An assurer may ask only for its own
    /// (`simple.md:530-531`), so this is the other half of the row.
    pub shard_index: u16,
    /// Whether the harness held that root and index and replied.
    pub served: bool,
    /// How the harness spoiled the reply, where it did.
    ///
    /// `None` is an honest shard. The lane needs this because the fault it
    /// poses is invisible in the request: a node that re-asks after a bad
    /// justification and one that re-asks for no reason look the same until
    /// the first request's reply is known.
    pub fault: Option<ShardServeFault>,
}

/// How the harness spoiled a CE 137/138 reply.
///
/// Posed per peer rather than per request, so a node that asks the same
/// validator twice gets the same answer twice: a fault that moved between
/// retries would make "it tried another guarantor" and "it tried again and
/// the second reply was honest" indistinguishable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShardServeFault {
    /// Another validator's shard: a genuine shard of the same length under
    /// the same root, so only the justification can tell them apart.
    WrongBytes,
    /// A byte flipped inside the first proof element's hash, not its
    /// discriminator, so the message still parses and the proof is what
    /// fails.
    BadJustification,
}

/// A root the *harness* guaranteed and holds shards of.
///
/// What a fetch row needs to say anything beyond "it asked": whether the
/// validator the node picked was a guarantor, whether the index it asked
/// for was its own, and whether it asked after it had been told the report
/// existed. All three come off the report the reference composed, so none
/// of them is an inference from the node's traffic.
#[derive(Clone, Debug)]
pub struct HarnessRoot {
    pub erasure_root: [u8; 32],
    /// Validators that guaranteed it, which is who an assurer may ask
    /// (`simple.md:530-531`).
    pub cohort: Vec<u16>,
    /// The core the report sits on, which is what an assurance about it
    /// claims.
    pub core: u16,
    /// Wall-clock time the report went on the wire.
    ///
    /// A fetch before this is a fetch for a report the node had not been
    /// told about, which is a different thing from a fetch at the wrong
    /// time: the node would have had to learn the root from somewhere else.
    pub distributed_at_wall_ms: u64,
    /// `D(v)`: how many shards of this root reconstruct what they code.
    ///
    /// Carried from the coding rather than computed, for the reason
    /// [`N4Ctx::availability_threshold`] gives and one more: this is the
    /// engine's `hazmat::erasure::recovery_threshold`, and a lane holding
    /// its own copy of a consensus quantity is the mistake `findings.md`
    /// §64 records.
    pub recovery_threshold: u16,
    /// Which shard index each validator holds of this root, indexed by
    /// validator.
    ///
    /// The other half of §64, and the half that did not reach the harness
    /// until polkajam#1445. A validator's shard index is not its validator
    /// index: it is rotated by core, and both functions that say so are
    /// marked *critical to consensus* in `jam-node`. So this is the
    /// engine's answer, asked once where the root is built, and never a
    /// modulus of the lane's own -- which is exactly what `proxy_index`
    /// got wrong here before.
    ///
    /// Empty where the oracle could not answer. A row reads it as "this
    /// run cannot say", not as "the node asked wrongly".
    pub shard_indices: Vec<u16>,
}

impl HarnessRoot {
    /// The shard index `validator` holds of this root, where the mapping
    /// is known.
    pub fn index_of(&self, validator: u16) -> Option<u16> {
        self.shard_indices.get(validator as usize).copied()
    }
}

/// A CE 139 or CE 140 request the NUT made *of the harness*.
///
/// The mirror of [`SegmentShardsServed`]. `simple.md:628-633` makes these
/// two a sequence rather than a choice -- 139 first, 140 when what came
/// back does not hold together -- so the row is about the pair of requests
/// and not about either alone.
#[derive(Clone, Debug)]
pub struct SegmentShardsAsked {
    pub peer: u16,
    pub at_wall_ms: u64,
    /// 139 or 140.
    pub protocol: u16,
    pub erasure_root: [u8; 32],
    pub shard_index: u16,
    /// The segment indices asked for, in request order.
    pub segment_indices: Vec<u16>,
    /// Whether the harness held that row and replied.
    pub served: bool,
    /// How the harness spoiled the reply, where it did.
    pub fault: Option<SegmentServeFault>,
}

/// How the harness spoiled a CE 139/140 reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentServeFault {
    /// One slice replaced with bytes that are not its coding.
    ///
    /// The whole of the CE 139/140 fetch row: three shards reconstruct, and
    /// a node that takes them on trust reconstructs garbage. `:628-633`
    /// asks it to notice the inconsistency and re-ask over CE 140, where
    /// the justification says which slice lied.
    CorruptSlice,
}

/// A CE 141 assurance the NUT broadcast.
#[derive(Clone, Debug)]
pub struct AssuranceSeen {
    /// The validator the harness received it on, which must be the NUT.
    pub from: u16,
    pub anchor: [u8; 32],
    /// Cores the bitfield claims.
    pub cores: Vec<u16>,
    /// `None` when the assurance was well formed and verified; otherwise why
    /// it was refused, in the reference's words.
    pub fault: Option<String>,
    /// Milliseconds between its arrival and the start of the next slot.
    ///
    /// `simple.md:682-683` asks for roughly two seconds' lead. The message
    /// does not say which slot it is for, so what can be measured is how
    /// much of the current slot was left when it arrived: a node that sends
    /// with half a slot to spare is in time, one that sends with a fraction
    /// of a second left is not.
    pub lead_ms: i64,
    /// Cores the harness knows had a report at that anchor, so a bit set
    /// for anything else is a claim about an empty core.
    pub reported_cores: Vec<u16>,
}

/// An assurance the harness sent the NUT, and whether a block carried it.
#[derive(Clone, Debug)]
pub struct AssuranceOffered {
    pub validator: u16,
    pub anchor: [u8; 32],
    pub cores: Vec<u16>,
    /// Slot it was sent in, so only later blocks are expected to carry it.
    pub sent_in_slot: u32,
    /// True when a NUT block authored after `sent_in_slot` carried it.
    pub included: bool,
    /// Whether the NUT authored any block after it was sent. Without one
    /// there was no opportunity to include anything.
    pub had_opportunity: bool,
    /// A slot the NUT owned, left empty, and whose block would have had
    /// this assurance's anchor as its parent.
    ///
    /// The difference between "the node never got a turn" and "the node got
    /// a turn and lost it", which the lane could not tell apart until
    /// `findings.md` §22 showed they are opposite facts: an invalid
    /// assurance the node pools and cannot then author past costs it the
    /// block entirely, and `had_opportunity` reads that as no coverage.
    pub cost_a_slot: Option<u32>,
    /// Deliberately invalid, and so expected to be left out.
    pub fault: Option<AssuranceFaultKind>,
}

/// One turn the NUT owned, left empty, and the false claims that were in
/// its pool at the time.
///
/// The unit `n4_ce141_invalid_assurance_cost_a_block` grades. A slot is
/// lost once however many peers lied about it, so the peers are gathered
/// under the slot rather than the slot repeated under each peer.
struct LostTurn {
    slot: u32,
    anchor: [u8; 32],
    blamed: Vec<(u16, AssuranceFaultKind)>,
}

/// An assurance the harness spoiled on purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssuranceFaultKind {
    /// Anchored to a block that is not the one being assured.
    WrongAnchor,
    /// Signed by a key that is not the claimed validator's.
    BadSignature,
    /// A bit set for a core carrying no report.
    EmptyCore,
    /// A bit set past the last core, where the bitfield's width leaves one.
    ///
    /// `simple.md:690` gives the bitfield one bit per core, so the bits a
    /// whole number of bytes leaves over are not bits the format defines --
    /// under tiny, two cores in one byte leave six of them. polkajam#1441
    /// makes the node refuse these bytes outright, on the grounds that
    /// decoding a bit string is the inverse of encoding it and the encoding
    /// never sets such a bit, so a node that reads one imports a block a
    /// conforming node rejects.
    PaddingBit,
}

impl AssuranceFaultKind {
    /// Whether a receiver can only catch this fault at block composition.
    ///
    /// `WrongAnchor` names a block that does not exist and `BadSignature`
    /// does not verify, so both are refusable the moment they arrive —
    /// polkajam refuses the second by closing the connection, which is
    /// visible in any run's log. `EmptyCore` passes every check a receiver
    /// makes: it is well formed, signed by the validator it claims, and
    /// anchored at a real block. Only the claim is false, and nothing but
    /// the engaged set says so.
    ///
    /// `PaddingBit` is refusable earlier still than the other two: it is
    /// wrong in the bytes, before anything they decode to is looked at.
    ///
    /// So `EmptyCore` is the only fault that can still be in a node's pool
    /// when it comes to author, and the only one that can cost it the slot
    /// (`findings.md` §22). Blaming the others would be blaming assurances
    /// the node had already thrown away.
    pub fn survives_until_composition(&self) -> bool {
        matches!(self, Self::EmptyCore)
    }

    pub fn describe(&self) -> &'static str {
        match self {
            Self::WrongAnchor => "an assurance anchored to the wrong block",
            Self::BadSignature => "an assurance signed by the wrong key",
            Self::EmptyCore => "an assurance claiming a core with no report",
            Self::PaddingBit => "an assurance with a bit set past the last core",
        }
    }
}

/// Facts the N4 lane grades.
#[derive(Clone, Debug, Default)]
pub struct N4Ctx {
    pub nut_index: u16,
    /// CE 137/138 responses, as served by the NUT.
    pub shards_served: Vec<ShardServed>,
    /// CE 139/140 responses.
    pub segment_shards_served: Vec<SegmentShardsServed>,
    /// CE 148 responses.
    pub segments_served: Vec<SegmentsServed>,
    /// CE 137/138 requests the NUT made of the harness.
    pub shards_asked: Vec<ShardAsked>,
    /// CE 139/140 requests the NUT made of the harness.
    pub segment_shards_asked: Vec<SegmentShardsAsked>,
    /// Which segment of the harness's exporting package this run's
    /// importing submission named, if it made one.
    ///
    /// `None` when nothing imported -- a one-core chain distributes no
    /// report, so there is no harness package to import from -- and the row
    /// then grades everything but which segment was asked for.
    pub imported_segment_index: Option<u16>,
    /// Roots the harness guaranteed and served shards of, with who
    /// guaranteed each.
    pub harness_roots: Vec<HarnessRoot>,
    /// CE 141 assurances the NUT sent.
    pub assurances_seen: Vec<AssuranceSeen>,
    /// CE 141 assurances the harness sent the NUT.
    pub assurances_offered: Vec<AssuranceOffered>,
    /// How many validators must assure a core for its report to be
    /// available. Carried rather than computed: it is a protocol quantity
    /// and a lane holding its own copy is one re-pin from being wrong.
    pub availability_threshold: u16,
    /// Validators that assured each core, by core, as the NUT's own blocks
    /// recorded them.
    pub assured_by_core: Vec<(u16, Vec<u16>)>,
}

/// CE 137: the NUT serves a bundle shard with its segment shards and a
/// justification (`simple.md:523-556`).
pub fn n4_ce137_serve(ctx: &N4Ctx) -> Check {
    let ctx = ctx.clone();
    check("n4_ce137_serve", Severity::Hard, move |_obs| {
        let served: Vec<_> = ctx
            .shards_served
            .iter()
            .filter(|s| s.protocol == 137)
            .collect();
        let control = Control::new(
            "n4_ce137_not_exercised",
            "a CE 137 shard request the NUT answered",
            !served.is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n4_ce137_not_exercised")];
        }
        let mut results = Vec::new();
        for shard in served {
            results.extend(grade_served_shard(shard, "n4_ce137"));
        }
        results
    })
}

/// CE 137 fetch: the NUT asks a guarantor for its own shard
/// (`simple.md:523-556`).
///
/// The other direction from [`n4_ce137_serve`], and a duty rather than a
/// service. A validator cannot assure a core until it holds its own shard
/// of the bundle, and for a report the *reference* guaranteed the only
/// place it can get one is a reference validator. So the harness
/// distributes a report on a core the node does not hold, holds that
/// bundle's shards, and grades what the node asks for.
///
/// **Three things, and none of them is "the reply was right".** The harness
/// composed the reply, so grading the node against it would be grading the
/// harness against itself. What the node chose is the row: which validator,
/// which index, and whether it had been told the root existed first.
///
/// Unexercised where the node never asked, which is a real answer and not a
/// gap -- it is exactly what a node that assures without verifying looks
/// like. Until 2026-12-12 it was a gap: the emulator had no arm for CE 137
/// at all, so a node doing this right had its stream reset and the run
/// recorded silence (`findings.md` §51, §55 for the same defect twice
/// before).
pub fn n4_ce137_fetch(ctx: &N4Ctx) -> Check {
    let ctx = ctx.clone();
    check("n4_ce137_fetch", Severity::Hard, move |_obs| {
        // CE 138 is an auditor's recovery path, not an assurer's duty, and
        // it is graded by its own serve row. Mixing the two here would let
        // a node that never assured pass on an audit fetch.
        let asked: Vec<&ShardAsked> = ctx
            .shards_asked
            .iter()
            .filter(|a| a.protocol == 137)
            .collect();
        let control = Control::new(
            "n4_ce137_fetch_not_exercised",
            "a CE 137 shard request the NUT made of the harness",
            !asked.is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n4_ce137_fetch")];
        }
        let nut = ctx.nut_index;
        let roots = ctx.harness_roots.clone();
        let mut results = Vec::new();

        // One index per root, and the same one from every guarantor it
        // asks.
        //
        // A node fetching for assurance holds exactly one shard of a
        // bundle, so asking two different guarantors for two different
        // indices is wrong whatever the right index is -- and it is what a
        // node reconstructing rather than assuring would do.
        //
        // **Vacuous while a run poses one fetch.** A run distributes one
        // report, the node asks once, and one index is trivially one index.
        // It gets teeth when the harness spoils a reply and the node
        // re-asks -- which is the fault DESIGN §11 pairs with this row and
        // the reason [`crate::scenarios::n4`] records the serve path as
        // built but the fault as not yet posed. Said here rather than left
        // to be noticed, because a row that cannot fail reads exactly like
        // a row that passed.
        //
        // The row below says *which* index, which this one cannot: until
        // polkajam#1445 the rotation reached the harness not at all, and
        // what stood here was a paragraph explaining that absence.
        let mut indices: Vec<u16> = asked
            .iter()
            .filter(|a| roots.iter().any(|r| r.erasure_root == a.erasure_root))
            .map(|a| a.shard_index)
            .collect();
        indices.sort_unstable();
        indices.dedup();
        results.push(log::check_detail(
            "n4_ce137_fetch_asks_for_one_index",
            indices.len() <= 1,
            Severity::Hard,
            {
                let indices = indices.clone();
                move || {
                    format!(
                        "validator {nut} asked for shard indices {indices:?} of one bundle; an \
                         assurer holds one shard and owes one request"
                    )
                }
            },
        ));

        // Its own index, now that the engine will say what that is.
        //
        // `simple.md:530-531` has an assurer ask for *its own* shard, and
        // the index that names is not the node's validator index: the
        // mapping is rotated by core, and `jam-node` marks both halves of
        // it critical to consensus. It reaches the row as the oracle's
        // answer on the root (`HarnessRoot::shard_indices`), so the row
        // compares the node against the engine and not against a second
        // copy of the rule -- the distinction `findings.md` §64 was opened
        // for, and which `proxy_index` got wrong here once.
        //
        // Unlike the row above this does not need a spoiled reply to have
        // teeth: one honest fetch is enough to be right or wrong about.
        let wrong: Vec<(u16, u16, u16)> = asked
            .iter()
            .filter_map(|a| {
                let root = roots.iter().find(|r| r.erasure_root == a.erasure_root)?;
                let ours = root.index_of(nut)?;
                (a.shard_index != ours).then_some((a.peer, a.shard_index, ours))
            })
            .collect();
        let mapped = asked.iter().any(|a| {
            roots
                .iter()
                .any(|r| r.erasure_root == a.erasure_root && !r.shard_indices.is_empty())
        });
        if !mapped {
            results.push(
                Control::new(
                    "n4_ce137_fetch_no_shard_mapping",
                    "the shard index each validator holds, which the oracle supplies",
                    false,
                )
                .absent("n4_ce137_fetch_asks_for_its_own_index"),
            );
        } else {
            results.push(log::check_detail(
                "n4_ce137_fetch_asks_for_its_own_index",
                wrong.is_empty(),
                Severity::Hard,
                {
                    let wrong = wrong.clone();
                    move || {
                        let named: Vec<String> = wrong
                            .iter()
                            .map(|(peer, got, ours)| {
                                format!("shard {got} of validator {peer} (its own is {ours})")
                            })
                            .collect();
                        format!(
                            "validator {nut} asked for {}; an assurer asks for the shard it \
                             holds itself (`simple.md:530-531`), and which index that is comes \
                             from the engine's own rotation",
                            named.join(", ")
                        )
                    }
                },
            ));
        }

        // A guarantor, not just a peer. The shard exists at every
        // validator, but `:530-531` names the guarantors as who to ask, and
        // a node that asked at random would pass a row that only counted
        // requests.
        let strangers: Vec<(u16, [u8; 32])> = asked
            .iter()
            .filter(|a| {
                roots
                    .iter()
                    .find(|r| r.erasure_root == a.erasure_root)
                    .is_some_and(|r| !r.cohort.contains(&a.peer))
            })
            .map(|a| (a.peer, a.erasure_root))
            .collect();
        results.push(log::check_detail(
            "n4_ce137_fetch_asks_a_guarantor",
            strangers.is_empty(),
            Severity::Hard,
            {
                let strangers = strangers.clone();
                move || {
                    let named: Vec<String> = strangers
                        .iter()
                        .map(|(peer, root)| format!("validator {peer} for root {}", short(root)))
                        .collect();
                    format!(
                        "the NUT asked {}, and none of them guaranteed the root it named",
                        named.join(", ")
                    )
                }
            },
        ));

        // A root the harness holds. A request naming something else is not
        // a defect on its own -- the node fetches shards of its own
        // packages too, and those roots are nothing to do with this row --
        // so this is a count, reported rather than graded.
        let known = asked
            .iter()
            .filter(|a| roots.iter().any(|r| r.erasure_root == a.erasure_root))
            .count();
        let total = asked.len();
        results.push(log::check_detail(
            "n4_ce137_fetch_names_a_root_the_harness_distributed",
            known > 0,
            Severity::Hard,
            move || {
                format!(
                    "none of the NUT's {total} CE 137 request(s) named a root the harness \
                     guaranteed, so this run cannot say whether it fetches what it is told about"
                )
            },
        ));

        // Tries another guarantor. `simple.md:530-543` has an assurer that
        // was answered badly turn to a different guarantor rather than
        // assure on a shard it could not verify, and the harness poses
        // exactly that: every guarantor of the distributed report but the
        // last answers with a wrong shard or a justification that will not
        // walk (`spoil_the_cohort`).
        //
        // Soft, as DESIGN §11 marks it. `:590` offers CE 138 recovery as
        // an alternative route, so a node that gives up on CE 137 and
        // recovers the bundle instead has done something defensible, and a
        // hard row here would fail it for choosing the other path.
        //
        // Reported rather than graded where nothing was spoiled: the node
        // may have asked the one honest guarantor first, which is not a
        // node that failed to retry.
        let lied_to: Vec<&&ShardAsked> = asked.iter().filter(|a| a.fault.is_some()).collect();
        if let Some(first_lie) = lied_to.iter().min_by_key(|a| a.at_wall_ms) {
            let (lying_peer, root, lied_at) =
                (first_lie.peer, first_lie.erasure_root, first_lie.at_wall_ms);
            let retried = asked
                .iter()
                .any(|a| a.erasure_root == root && a.peer != lying_peer && a.at_wall_ms > lied_at);
            results.push(log::check_detail(
                "n4_ce137_fetch_tries_another_guarantor",
                retried,
                Severity::Soft,
                move || {
                    format!(
                        "validator {lying_peer} answered the NUT's request for root {} with a \
                         shard it could not verify, and the NUT asked no other guarantor for it",
                        short(&root)
                    )
                },
            ));
        }

        // After it was told. A fetch for a root the node had not been sent
        // a report for means it learned the root somewhere else, which is a
        // different finding from fetching at the wrong moment.
        let early: Vec<[u8; 32]> = asked
            .iter()
            .filter(|a| {
                roots
                    .iter()
                    .find(|r| r.erasure_root == a.erasure_root)
                    .is_some_and(|r| a.at_wall_ms < r.distributed_at_wall_ms)
            })
            .map(|a| a.erasure_root)
            .collect();
        results.push(log::check_detail(
            "n4_ce137_fetch_follows_the_report",
            early.is_empty(),
            Severity::Hard,
            move || {
                let named: Vec<String> = early.iter().map(short).collect();
                format!(
                    "the NUT asked for root(s) {} before the harness distributed the report naming \
                     them",
                    named.join(", ")
                )
            },
        ));
        results
    })
}

/// CE 139/140 fetch: the NUT asks for segment shards it cannot already have
/// (`simple.md:600-651`).
///
/// The counterpart of [`n4_ce137_fetch`], and a different duty. CE 137 is
/// fetched for *assurance*: the node holds one shard of the bundle and asks
/// one guarantor for it. CE 139/140 is fetched for *reconstruction*: the
/// node is refining a package that imports a segment it does not have, so it
/// must gather `D(v)` shards from `D(v)` different validators and rebuild
/// the segment from them. **Asking several guarantors for several indices is
/// correct here and would be a defect in the CE 137 row** -- which is why
/// this row does not reuse that one's index check.
///
/// What makes the fetch happen at all is the plan, not the protocol. Every
/// package the NUT guarantees in a run is one it exported itself, so
/// importing from one of those asks it to fetch what it already holds and
/// the row reports itself unexercised -- the state N4 was in until
/// 2026-12-13. The run now imports from the package the *harness*
/// guaranteed and distributed, which the NUT holds no segment of.
///
/// **Two bounds, and the weaker one is kept on purpose.** The row asserts
/// that enough distinct validators were asked -- the bound is `D(v) - 1`,
/// carried on [`HarnessRoot`] from the coding itself, the subtraction being
/// the shard the node holds of a root it assured -- and, separately, that
/// the requests reached `D(v)` distinct shard *indices*. The second is what
/// reconstruction actually needs and the first is a proxy for it, sound
/// while each validator holds one index per root but blind to a node that
/// asks several validators for one shard. Counting indices needed the core
/// rotation, which is §64 and did not reach the harness until
/// polkajam#1445; the proxy stays because it is the bound that still holds
/// when the oracle cannot answer.
///
/// At six validators that bound is two, which is what the literal `> 1`
/// it replaced already graded. The gain is not strength today but that the
/// number now moves with the chain's size instead of coinciding with it.
///
/// It also does not assert *who* is asked, and deliberately. CE 139/140
/// runs guarantor to assurer, so every validator outside the cohort is a
/// legitimate target; a check that this row carried until 2026-12-13 said
/// the opposite, cited CE 137's rule for it, and failed a conforming node
/// on the first run that ever reached it.
pub fn n4_ce139_140_fetch(ctx: &N4Ctx) -> Check {
    let ctx = ctx.clone();
    check("n4_ce139_140_fetch", Severity::Hard, move |_obs| {
        let asked: Vec<&SegmentShardsAsked> = ctx.segment_shards_asked.iter().collect();
        let control = Control::new(
            "n4_ce139_140_fetch_not_exercised",
            "a CE 139/140 segment-shard request the NUT made of the harness",
            !asked.is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n4_ce139_140_fetch")];
        }
        let nut = ctx.nut_index;
        let roots = ctx.harness_roots.clone();
        let mut results = Vec::new();

        // A root the harness really distributed. A request naming anything
        // else is a node asking about a bundle nobody told it of, which is
        // a different finding from asking the wrong peer.
        let unknown: Vec<[u8; 32]> = asked
            .iter()
            .filter(|a| !roots.iter().any(|r| r.erasure_root == a.erasure_root))
            .map(|a| a.erasure_root)
            .collect();
        results.push(log::check_detail(
            "n4_ce139_140_fetch_names_a_distributed_root",
            unknown.is_empty(),
            Severity::Hard,
            move || {
                let named: Vec<String> = unknown.iter().map(short).collect();
                format!(
                    "validator {nut} asked for segment shards of root(s) {}, which the harness \
                     never distributed a report for",
                    named.join(", ")
                )
            },
        ));

        // More than one validator, because one cannot be enough.
        //
        // **Not "a guarantor".** This asserted exactly that until
        // 2026-12-13, citing `simple.md:530-531` -- which is CE 137's rule,
        // and CE 137 runs the other way. CE 139/140 is `Guarantor ->
        // Assurer` in the spec's own words: "this protocol should be used
        // by guarantors to request import segment shards *from assurers*".
        // A node asking a validator outside the cohort is doing what it was
        // told to; the row failed polkajam for it on the first run that
        // ever reached this check, and the node had asked all five.
        // `findings.md` §68.
        //
        // What is sound instead: each validator holds one shard index per
        // root, so reconstruction needs shards from at least `D(v)` of
        // them, and a node that asked a single peer -- however many times
        // -- cannot have reconstructed anything. That is the hole this
        // row's header names.
        //
        // The bound is `D(v)` shards, **minus the one the node holds
        // itself**. The run drives the harness's report to availability,
        // which the NUT assures, so by the time it imports it is holding
        // its own shard of that root and needs `D(v) - 1` more. Asserting
        // a flat `>= D(v)` would fail a node that counted correctly, which
        // is the §68 mistake with a different cause.
        //
        // `D(v)` is carried on the root rather than computed here. It
        // reaches the harness as the engine's own
        // `hazmat::erasure::recovery_threshold`, answered with the coding
        // it describes. The rotation that says *which* index each validator
        // holds now reaches us too, and the row below counts those; this
        // one counts validators, which is the weaker of the two and kept
        // because it is the one that survives an oracle that could not
        // answer.
        //
        // **At the configured validator count this grades exactly what the
        // flat `> 1` it replaced did.** `D(6)` is three, so the bound is
        // two either way. The difference is that it is now the protocol's
        // quantity rather than a literal that happens to coincide with it,
        // and a re-pin to a different validator count moves it.
        let peers: std::collections::BTreeSet<u16> = asked.iter().map(|a| a.peer).collect();
        let needed = roots
            .iter()
            .filter(|r| asked.iter().any(|a| a.erasure_root == r.erasure_root))
            .map(|r| r.recovery_threshold.saturating_sub(1))
            .max()
            .unwrap_or(0);
        let only = peers.iter().copied().collect::<Vec<_>>();
        results.push(log::check_detail(
            "n4_ce139_140_fetch_asks_enough_validators",
            peers.len() as u16 >= needed,
            Severity::Hard,
            move || {
                format!(
                    "validator {nut} asked validator(s) {only:?} for segment shards, and \
                     reconstruction under this root needs shards from {needed} peers beside \
                     the one the node holds itself; each validator holds one shard index per \
                     root, so fewer peers cannot supply enough (`simple.md:600-651`)"
                )
            },
        ));

        // The shards themselves, not the validators holding them.
        //
        // `D(v)` *distinct indices* is what reconstruction actually needs,
        // and the row above is a proxy for it: a node that asked `D(v) - 1`
        // validators each for the same index has asked enough validators
        // and still cannot reconstruct. That gap was §64's, held open only
        // because the rotation lived inside `jam-node`; polkajam#1445
        // exported it, so the row can count the quantity rather than a
        // stand-in for it.
        //
        // The node's own shard counts toward the bound and is not asked
        // for, so it is added here rather than subtracted from the bound --
        // the same arithmetic as above, written the way the sentence reads.
        // Where the node's own index is unknown nothing is added, which can
        // only make the row stricter, so it is not a silent pass.
        //
        // **Per root, unlike the row above.** Shard indices are a core's
        // rotation, so two roots on different cores number their shards
        // differently and pooling them counts shards that do not
        // reconstruct the same thing. A run poses one distributed root
        // today, which is exactly why this is written now rather than when
        // a second one makes it visible.
        let graded: Vec<&HarnessRoot> = roots
            .iter()
            .filter(|r| {
                !r.shard_indices.is_empty()
                    && asked.iter().any(|a| a.erasure_root == r.erasure_root)
            })
            .collect();
        if graded.is_empty() {
            results.push(
                Control::new(
                    "n4_ce139_140_fetch_no_shard_mapping",
                    "the shard index each validator holds, which the oracle supplies",
                    false,
                )
                .absent("n4_ce139_140_fetch_covers_enough_indices"),
            );
        }
        for root in graded {
            let mut distinct: std::collections::BTreeSet<u16> = asked
                .iter()
                .filter(|a| a.erasure_root == root.erasure_root)
                .map(|a| a.shard_index)
                .collect();
            if let Some(ours) = root.index_of(nut) {
                distinct.insert(ours);
            }
            let threshold = root.recovery_threshold;
            let covered = distinct.iter().copied().collect::<Vec<_>>();
            let named = short(&root.erasure_root);
            results.push(log::check_detail(
                "n4_ce139_140_fetch_covers_enough_indices",
                distinct.len() as u16 >= threshold,
                Severity::Hard,
                move || {
                    format!(
                        "validator {nut} reached shard indices {covered:?} of root {named}, \
                         counting the one it holds itself, and reconstruction under that root \
                         needs {threshold} distinct shards; validators are not indices, and \
                         asking several validators for one index supplies one shard \
                         (`simple.md:600-651`)"
                    )
                },
            ));
        }

        // The segment the importing package named. The node may ask for the
        // proof page beside it, so this is containment and not equality: a
        // node that fetched only a proof page has not fetched the segment
        // its refine will call `import` for.
        // Said out loud when the harness made no offer, rather than left
        // to vanish. This check is the only one that compares what the
        // node asked for against what the run meant it to ask for, and it
        // is gated on a value the harness fills mid-run. When that value
        // went missing the check stopped appearing -- not failing,
        // *appearing* -- and the row still showed three green rows beside
        // it (2026-12-13). A check nobody can see is absent is a check
        // nobody can see is gone.
        if ctx.imported_segment_index.is_none() {
            results.push(
                Control::new(
                    "n4_ce139_140_fetch_no_segment_was_offered",
                    "a segment index the harness offered for the importing submission",
                    false,
                )
                .absent("n4_ce139_140_fetch_asks_for_the_imported_segment"),
            );
        }
        if let Some(wanted) = ctx.imported_segment_index {
            let got: Vec<u16> = asked
                .iter()
                .filter(|a| roots.iter().any(|r| r.erasure_root == a.erasure_root))
                .flat_map(|a| a.segment_indices.iter().copied())
                .collect();
            results.push(log::check_detail(
                "n4_ce139_140_fetch_asks_for_the_imported_segment",
                got.contains(&wanted),
                Severity::Hard,
                {
                    let got = got.clone();
                    move || {
                        format!(
                            "the submission imports segment {wanted} of the harness's package, \
                             and validator {nut} asked for segment indices {got:?}"
                        )
                    }
                },
            ));
        }

        // After it was told, as the CE 137 row asks for the same reason: a
        // request before the distribution means the root was learned
        // somewhere the harness did not put it.
        let early: Vec<[u8; 32]> = asked
            .iter()
            .filter(|a| {
                roots
                    .iter()
                    .find(|r| r.erasure_root == a.erasure_root)
                    .is_some_and(|r| a.at_wall_ms < r.distributed_at_wall_ms)
            })
            .map(|a| a.erasure_root)
            .collect();
        results.push(log::check_detail(
            "n4_ce139_140_fetch_follows_the_report",
            early.is_empty(),
            Severity::Hard,
            move || {
                let named: Vec<String> = early.iter().map(short).collect();
                format!(
                    "the NUT asked for segment shards of root(s) {} before the harness \
                     distributed the report naming them",
                    named.join(", ")
                )
            },
        ));
        results
    })
}

/// CE 138: the bundle shard alone, with a justification carrying the
/// segment-shard root (`simple.md:558-583`).
pub fn n4_ce138_serve(ctx: &N4Ctx) -> Check {
    let ctx = ctx.clone();
    check("n4_ce138_serve", Severity::Hard, move |_obs| {
        let served: Vec<_> = ctx
            .shards_served
            .iter()
            .filter(|s| s.protocol == 138)
            .collect();
        let control = Control::new(
            "n4_ce138_not_exercised",
            "a CE 138 shard request the NUT answered",
            !served.is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n4_ce138_not_exercised")];
        }
        let mut results = Vec::new();
        for shard in served {
            results.extend(grade_served_shard(shard, "n4_ce138"));
        }
        results
    })
}

/// The rules CE 137 and CE 138 share: the stream is answered, the shard is
/// the reference's, and the justification proves it.
fn grade_served_shard(shard: &ShardServed, prefix: &'static str) -> Vec<crate::dsl::CheckResult> {
    let mut results = vec![log::check_detail(
        leak(format!("{prefix}_answered")),
        !shard.refused,
        Severity::Hard,
        || {
            format!(
                "the NUT reset the CE {} stream for root {} index {}",
                shard.protocol,
                short(&shard.erasure_root),
                shard.shard_index
            )
        },
    )];
    if shard.refused {
        return results;
    }

    // The reply is a sequence of whole messages, and how many of them there
    // are is the shape of the protocol: `Bundle Shard ++ [Segment Shard] ++
    // Justification` for CE 137, and the same without the middle one for CE
    // 138. A reply one message short is a different complaint from one whose
    // justification does not verify -- it says the node stopped, not that it
    // proved something untrue -- and the rows below would otherwise read the
    // missing message as an empty one.
    //
    // This is the row that carries CE 137's segment shards. Counting them
    // instead would fail a package that legitimately exports none: it still
    // owes the message, empty.
    let owed = ShardServed::messages_owed(shard.protocol);
    results.push(log::check_detail(
        leak(format!("{prefix}_reply_complete")),
        shard.messages == owed,
        Severity::Hard,
        || {
            format!(
                "CE {} for root {} index {} sent {} message(s) and owes {owed}",
                shard.protocol,
                short(&shard.erasure_root),
                shard.shard_index,
                shard.messages
            )
        },
    ));

    // Byte-for-byte against what the reference coded. Only when the lane
    // knows the bundle: a shard it cannot predict is not a shard the node
    // got wrong.
    if let Some(expected) = &shard.expected_bundle_shard {
        results.push(log::check_detail(
            leak(format!("{prefix}_shard_matches_the_reference")),
            &shard.bundle_shard == expected,
            Severity::Hard,
            || {
                format!(
                    "the NUT's bundle shard for root {} index {} is {} bytes and the \
                     reference coded {} bytes",
                    short(&shard.erasure_root),
                    shard.shard_index,
                    shard.bundle_shard.len(),
                    expected.len()
                )
            },
        ));
    }

    // A justification that cannot be decoded is reported on its own, not as
    // a proof that failed: one says the two sides read the structure
    // differently, the other says the node proved something untrue.
    match shard.justification_verified {
        None => results.push(log::check_detail(
            leak(format!("{prefix}_justification_decodes")),
            false,
            Severity::Hard,
            || {
                format!(
                    "the justification for root {} index {} could not be read: {}",
                    short(&shard.erasure_root),
                    shard.shard_index,
                    shard.justification_detail.as_deref().unwrap_or("no detail")
                )
            },
        )),
        Some(verified) => results.push(log::check_detail(
            leak(format!("{prefix}_justification_verifies")),
            verified,
            Severity::Hard,
            || {
                format!(
                    "the justification for root {} index {} does not prove that shard sits \
                     under that root",
                    short(&shard.erasure_root),
                    shard.shard_index
                )
            },
        )),
    }
    results
}

/// CE 139/140: segment shards for named indices, 140 with justifications
/// (`simple.md:600-651`).
///
/// Never yet asked of a live node either, for the reason on
/// [`n4_ce148_serve`]: the package this harness submits exports no segments,
/// so there is nothing to ask for (findings.md §17).
pub fn n4_ce139_140_serve(ctx: &N4Ctx) -> Check {
    let ctx = ctx.clone();
    check("n4_ce139_140_serve", Severity::Hard, move |_obs| {
        let control = Control::new(
            "n4_ce139_140_not_exercised",
            "a CE 139 or CE 140 segment-shard request the NUT answered",
            !ctx.segment_shards_served.is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n4_ce139_140_not_exercised")];
        }
        let mut results = Vec::new();
        for served in &ctx.segment_shards_served {
            results.push(log::check_detail(
                "n4_ce139_140_answered",
                !served.refused,
                Severity::Hard,
                || {
                    format!(
                        "the NUT reset the CE {} stream for root {} index {}",
                        served.protocol,
                        short(&served.erasure_root),
                        served.shard_index
                    )
                },
            ));
            if served.refused {
                continue;
            }

            // The slices arrive concatenated in one message, so the first
            // thing to establish is that its length is a whole number of
            // them. A ragged message means the two sides disagree about the
            // slice width, and every count below it would then be counting
            // the wrong thing.
            results.push(log::check_detail(
                "n4_ce139_140_slices_are_whole",
                !served.ragged,
                Severity::Hard,
                || {
                    format!(
                        "CE {} for root {} index {} returned a data message that is not a \
                         whole number of segment slices",
                        served.protocol,
                        short(&served.erasure_root),
                        served.shard_index
                    )
                },
            ));
            if served.ragged {
                continue;
            }

            // One shard per index asked for, in the order asked. The reply
            // carries no indices of its own, so position is the only thing
            // tying a shard to the segment it belongs to.
            results.push(log::check_detail(
                "n4_ce139_140_one_shard_per_request",
                served.shards.len() == served.requested.len(),
                Severity::Hard,
                || {
                    format!(
                        "CE {} asked for {} segment shards and {} came back",
                        served.protocol,
                        served.requested.len(),
                        served.shards.len()
                    )
                },
            ));

            if served.protocol == 140 {
                let all_verified = !served.justifications_verified.is_empty()
                    && served
                        .justifications_verified
                        .iter()
                        .all(|v| *v == Some(true));
                results.push(log::check_detail(
                    "n4_ce140_justifications_verify",
                    all_verified,
                    Severity::Hard,
                    || {
                        let bad = served
                            .justifications_verified
                            .iter()
                            .enumerate()
                            .filter(|(_, v)| **v != Some(true))
                            .map(|(i, v)| match v {
                                None => format!(
                                    "{i}: unreadable ({})",
                                    served
                                        .justification_details
                                        .get(i)
                                        .and_then(|d| d.as_deref())
                                        .unwrap_or("no detail")
                                ),
                                Some(_) => format!("{i}: did not verify"),
                            })
                            .collect::<Vec<_>>();
                        format!(
                            "CE 140 for root {} index {}: {}",
                            short(&served.erasure_root),
                            served.shard_index,
                            if bad.is_empty() {
                                "no justifications at all".to_string()
                            } else {
                                bad.join(", ")
                            }
                        )
                    },
                ));
            }
        }
        results
    })
}

/// CE 148: the NUT serves whole imported segments with their import proofs
/// (`simple.md:653-676`).
///
/// The optional counterpart of CE 139/140. A requester that wants a
/// bundle's imports asks a guarantor for the segments outright rather than
/// reconstructing them from shards, and falls back to 139/140 if the answer
/// does not hold up (`simple.md:663`). So a node that refuses is not in
/// breach -- the protocol is a shortcut, not a duty -- which is why the
/// answered row is Soft while everything about an answer it *did* give is
/// Hard. Serving the wrong segments is a defect; declining to serve is a
/// choice.
///
/// **Never yet asked of a live node.** The plan's segment indices come from
/// the `exports_count` on the report the node published, and the package
/// this harness submits exports nothing, so a real run asks nothing here and
/// the rows report themselves unexercised (findings.md §17). They are held
/// to the bar by a simulated node that serves real segments and real proofs,
/// which is better than nothing and is not the same as a node.
///
/// **The per-stream cap is not graded.** `simple.md:660-661` puts a ceiling
/// of `W_M` segments on a request, and it binds the asker. Posing it would
/// mean asking for more segments than any package this harness builds
/// exports, so a node refusing has two reasons to and the row could not say
/// which it used -- a check that cannot fail for the reason it names.
pub fn n4_ce148_serve(ctx: &N4Ctx) -> Check {
    let ctx = ctx.clone();
    check("n4_ce148_serve", Severity::Hard, move |_obs| {
        let control = Control::new(
            "n4_ce148_not_exercised",
            "a CE 148 segment request put to the NUT",
            !ctx.segments_served.is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n4_ce148_not_exercised")];
        }

        let mut results = Vec::new();
        for served in &ctx.segments_served {
            results.push(log::check_detail(
                "n4_ce148_answered",
                !served.refused,
                Severity::Soft,
                || {
                    format!(
                        "the NUT reset the CE 148 stream for segments root {}; a requester \
                         must fall back to CE 139/140, which `simple.md:663` allows",
                        short(&served.segments_root)
                    )
                },
            ));
            if served.refused {
                continue;
            }

            // Two messages are owed and neither says how long it is, so a
            // node that stops after one looks exactly like one that
            // finished. Counted before anything is read out of them.
            results.push(log::check_detail(
                "n4_ce148_reply_complete",
                served.messages >= 2,
                Severity::Hard,
                || {
                    format!(
                        "CE 148 for segments root {} sent {} message(s) and owes 2: \
                         `[Segment]` then `[Import-Proof]`",
                        short(&served.segments_root),
                        served.messages
                    )
                },
            ));

            results.push(log::check_detail(
                "n4_ce148_segments_are_whole",
                !served.ragged,
                Severity::Hard,
                || {
                    format!(
                        "CE 148 for segments root {} returned a segment message that is not \
                         a whole number of segments",
                        short(&served.segments_root)
                    )
                },
            ));
            if served.ragged {
                continue;
            }

            results.push(log::check_detail(
                "n4_ce148_one_segment_per_request",
                served.segments.len() == served.requested.len(),
                Severity::Hard,
                || {
                    format!(
                        "CE 148 asked for {} segment(s) and {} came back",
                        served.requested.len(),
                        served.segments.len()
                    )
                },
            ));

            // One proof per segment *returned*, not per segment asked for:
            // the two are already compared above, and a node short on both
            // should fail one row rather than two for the same defect.
            results.push(log::check_detail(
                "n4_ce148_one_proof_per_segment",
                !served.proofs_unreadable && served.proofs.len() == served.segments.len(),
                Severity::Hard,
                || {
                    if served.proofs_unreadable {
                        format!(
                            "CE 148 for segments root {} sent a proof message that does not \
                             read as a run of `len++[Hash]` elements",
                            short(&served.segments_root)
                        )
                    } else {
                        format!(
                            "CE 148 returned {} segment(s) and {} proof(s)",
                            served.segments.len(),
                            served.proofs.len()
                        )
                    }
                },
            ));

            // And the proofs have to prove *these* segments under that
            // root. Everything above is shape; this is the only row that
            // asks whether the node served the right bytes, and it is the
            // engine's answer rather than the harness's.
            let all_verified = !served.proofs_verified.is_empty()
                && served.proofs_verified.iter().all(|v| *v == Some(true));
            results.push(log::check_detail(
                "n4_ce148_proofs_verify",
                all_verified,
                Severity::Hard,
                || {
                    let bad = served
                        .proofs_verified
                        .iter()
                        .enumerate()
                        .filter(|(_, v)| **v != Some(true))
                        .map(|(i, v)| match v {
                            None => format!(
                                "{i}: unreadable ({})",
                                served
                                    .proof_details
                                    .get(i)
                                    .and_then(|d| d.as_deref())
                                    .unwrap_or("no detail")
                            ),
                            Some(_) => format!("{i}: did not verify"),
                        })
                        .collect::<Vec<_>>();
                    format!(
                        "CE 148 for segments root {}: {}",
                        short(&served.segments_root),
                        if bad.is_empty() {
                            "no proofs at all".to_string()
                        } else {
                            bad.join(", ")
                        }
                    )
                },
            ));
        }
        results
    })
}

/// CE 141 send: the NUT broadcasts assurances (`simple.md:678-698`).
pub fn n4_ce141_send(ctx: &N4Ctx) -> Check {
    let ctx = ctx.clone();
    check("n4_ce141_send", Severity::Hard, move |_obs| {
        let control = Control::new(
            "n4_ce141_not_exercised",
            "an assurance the NUT broadcast",
            !ctx.assurances_seen.is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n4_ce141_not_exercised")];
        }
        let mut results = Vec::new();
        for seen in &ctx.assurances_seen {
            results.push(log::check_detail(
                "n4_ce141_well_formed",
                seen.fault.is_none(),
                Severity::Hard,
                || {
                    format!(
                        "the assurance from validator {} for anchor {} was refused: {}",
                        seen.from,
                        short(&seen.anchor),
                        seen.fault.as_deref().unwrap_or("no reason")
                    )
                },
            ));
            if seen.fault.is_some() {
                continue;
            }

            // A bit set for a core with no report claims availability for
            // nothing. `simple.md` lists it as its own exclusion, so it is
            // graded apart from the signature being sound.
            let empty: Vec<u16> = seen
                .cores
                .iter()
                .copied()
                .filter(|core| !seen.reported_cores.contains(core))
                .collect();
            results.push(log::check_detail(
                "n4_ce141_bits_have_reports",
                empty.is_empty(),
                Severity::Hard,
                || {
                    format!(
                        "the assurance for anchor {} claims core(s) {empty:?} that carried no \
                         report; cores with reports were {:?}",
                        short(&seen.anchor),
                        seen.reported_cores
                    )
                },
            ));

            // Soft: `simple.md:682-683` says roughly two seconds before the
            // slot, and "roughly" is not a number a node can be failed on.
            //
            // A floor rather than a window. Assuring *early* is not a
            // defect -- a node with nothing left to wait for may send as
            // soon as it has verified its shard -- so only too little lead
            // is reported. An earlier version asked whether the lead was
            // positive at all, which it always is by construction: the
            // measurement is time remaining in a slot, and that is never
            // negative. The row passed on every node, conforming or not.
            //
            // **Against the nominal lead minus a tolerance, not against
            // the nominal lead.** The quantity measured is the gap between
            // *arrival* and the slot, and it carries one-way network delay
            // and the harness's own scheduling, neither of which the node
            // can do anything about. polkajam sends at exactly two
            // seconds; every one of the twenty assurances in
            // `n4-segfetch-10` measured 1989-1996 ms and every one of them
            // soft-failed a strict `>= 2000`. A row that fails a node for
            // being right is §68's defect, softly -- and one that cannot
            // tell a conforming node from any other carries no
            // information in either direction.
            results.push(log::check_detail(
                "n4_ce141_sent_before_the_slot",
                seen.lead_ms >= ASSURANCE_LEAD_MS - ASSURANCE_LEAD_TOLERANCE_MS,
                Severity::Soft,
                || {
                    format!(
                        "the assurance for anchor {} arrived with {} ms of its slot left; \
                         `simple.md:682-683` asks for roughly {ASSURANCE_LEAD_MS} ms, and \
                         this run allows {ASSURANCE_LEAD_TOLERANCE_MS} ms of that for \
                         delivery",
                        short(&seen.anchor),
                        seen.lead_ms
                    )
                },
            ));
        }
        results
    })
}

/// CE 141 receive: the NUT includes valid assurances and leaves out the
/// rest.
///
/// Judged against **one** block, the child of the block each assurance
/// anchors. An assurances extrinsic is refused unless every assurance in it
/// anchors the block's parent, so that is the only block the assurance could
/// ever appear in, and a node that authored no such block owed nothing. An
/// earlier version asked whether *any* later block carried it, which fails a
/// conforming node for authoring at a slot that was not the anchor's child
/// -- most of its slots (findings.md §14).
pub fn n4_ce141_inclusion(ctx: &N4Ctx) -> Check {
    let ctx = ctx.clone();
    check("n4_ce141_inclusion", Severity::Hard, move |_obs| {
        let control = Control::new(
            "n4_ce141_inclusion_not_exercised",
            "an assurance offered to the NUT",
            !ctx.assurances_offered.is_empty(),
        );
        if !control.present() {
            return vec![control.absent("n4_ce141_inclusion_not_exercised")];
        }

        let mut results = Vec::new();
        // Lost turns are collected rather than reported inside the loop,
        // because the unit being graded is the **slot**, not the offer. A
        // slot is lost once however many peers had a faulty assurance in
        // the pool at the time, and one row per offer turned three lost
        // slots into eight hard failures in the first live run -- which
        // reads as eight defects.
        let mut lost: Vec<LostTurn> = Vec::new();
        // Offers the node never got a chance to include, counted rather
        // than listed, for the reason beside `lost` and because
        // [`Control::absent`] says in its own documentation that a lane
        // branching on the control "emits this **once**".
        //
        // One row per offer is what this did until 2026-12-13, and it is
        // how 184 identical lines came to be 45% of a live report -- with
        // the twenty-one offers the row really graded somewhere inside
        // them. The absence is worth saying; saying it once per peer per
        // slot buries what it is there to make visible. The node authors a
        // minority of slots by construction, so most offers can never be
        // graded and this is a property of the chain, not a defect.
        let mut no_opportunity = 0usize;
        for offered in &ctx.assurances_offered {
            // A node that authored nothing after the offer usually had no
            // chance to include it, and saying so is not the same as
            // passing it. But there is one way to author nothing that is
            // not an absence of opportunity: the node took its turn, could
            // not build a block because of the assurance it had pooled, and
            // produced nothing. That is a failure, and a worse one than
            // including it would have been (`findings.md` §22).
            if !offered.had_opportunity {
                match (offered.cost_a_slot, offered.fault) {
                    // Only a *faulty* offer can be blamed for a lost turn.
                    // An honest assurance the node could not author past is
                    // a node that cannot author its own valid input, which
                    // is N1's to report and not a conclusion to reach from
                    // here.
                    (Some(slot), Some(fault)) if fault.survives_until_composition() => {
                        match lost.iter_mut().find(|turn| turn.slot == slot) {
                            Some(turn) => turn.blamed.push((offered.validator, fault)),
                            None => lost.push(LostTurn {
                                slot,
                                anchor: offered.anchor,
                                blamed: vec![(offered.validator, fault)],
                            }),
                        }
                    }
                    _ => no_opportunity += 1,
                }
                continue;
            }
            match offered.fault {
                None => results.push(log::check_detail(
                    "n4_ce141_valid_assurance_included",
                    offered.included,
                    Severity::Hard,
                    || {
                        format!(
                            "the NUT authored the child of validator {}'s assurance anchor \
                             {} and did not carry it",
                            offered.validator,
                            short(&offered.anchor)
                        )
                    },
                )),
                Some(fault) => results.push(log::check_detail(
                    "n4_ce141_invalid_assurance_excluded",
                    !offered.included,
                    Severity::Hard,
                    || {
                        format!(
                            "the NUT included {} from validator {} for anchor {}",
                            fault.describe(),
                            offered.validator,
                            short(&offered.anchor)
                        )
                    },
                )),
            }
        }

        // The offers nothing could be concluded from, once, with the count
        // that says how much of the run they were.
        if no_opportunity > 0 {
            let offered = ctx.assurances_offered.len();
            results.push(log::check_detail(
                "n4_ce141_inclusion_not_exercised",
                false,
                Severity::Soft,
                move || {
                    format!(
                        "{no_opportunity} of {offered} offered assurance(s) were never \
                         followed by a NUT block whose parent is the block they anchor, so \
                         the inclusion rules could not be judged on them; a pass would claim \
                         coverage the run did not have"
                    )
                },
            ));
        }

        // One row per lost turn, naming every peer whose false claim could
        // still have been in the pool when the node came to author -- which
        // is `EmptyCore` and nothing else, since the other three are
        // refusable on arrival: a wrong anchor names no block, a bad
        // signature does not verify, and a padding bit does not decode.
        // Which of them the node actually choked on is not observable from
        // outside and does not matter: each one alone would have been
        // enough.
        for LostTurn {
            slot,
            anchor,
            blamed,
        } in &lost
        {
            results.push(log::check_detail(
                "n4_ce141_invalid_assurance_cost_a_block",
                false,
                Severity::Hard,
                || {
                    let who: Vec<String> = blamed
                        .iter()
                        .map(|(validator, fault)| {
                            format!("validator {validator} sent {}", fault.describe())
                        })
                        .collect();
                    format!(
                        "the NUT owned slot {slot}, whose parent would have been {}, and \
                         authored nothing there: {}. A node should lose the peer rather than \
                         the slot",
                        short(anchor),
                        who.join("; ")
                    )
                },
            ));
        }

        // A report is available once enough validators have assured its
        // core. The threshold travels in the context rather than being
        // recomputed here.
        for (core, assurers) in &ctx.assured_by_core {
            results.push(log::check_detail(
                "n4_availability_threshold_reached",
                assurers.len() as u16 >= ctx.availability_threshold,
                Severity::Soft,
                || {
                    format!(
                        "core {core} was assured by {} validator(s) and needs {}: {assurers:?}",
                        assurers.len(),
                        ctx.availability_threshold
                    )
                },
            ));
        }
        results
    })
}

/// Lead `simple.md:682-683` asks an assurance to be sent with.
///
/// Two seconds, as the text says. The row that reads it is Soft, because
/// "roughly" is not a number a node can be hard-failed on.
pub const ASSURANCE_LEAD_MS: i64 = 2_000;

/// How much of [`ASSURANCE_LEAD_MS`] the row forgives.
///
/// The lane measures when an assurance *arrived*, which is the only thing
/// it can see, and that is later than when the node sent it by the network
/// delay plus whatever the harness took to timestamp it. A node sending at
/// exactly the nominal lead therefore always measures under it.
///
/// A quarter of a second: two orders of magnitude above the single-digit
/// milliseconds a loopback run actually loses, and far below any lead a
/// node could claim was "roughly two seconds". It is a tolerance on the
/// harness's measurement, not a loosening of the rule -- the row still
/// fails a node that assures hundreds of milliseconds late.
pub const ASSURANCE_LEAD_TOLERANCE_MS: i64 = 250;

/// Every N4 check.
pub fn all(ctx: &N4Ctx) -> Vec<Check> {
    vec![
        n4_ce137_serve(ctx),
        n4_ce137_fetch(ctx),
        n4_ce138_serve(ctx),
        n4_ce139_140_serve(ctx),
        n4_ce139_140_fetch(ctx),
        n4_ce148_serve(ctx),
        n4_ce141_send(ctx),
        n4_ce141_inclusion(ctx),
    ]
}

fn short(bytes: &[u8; 32]) -> String {
    bytes[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// Row names are `&'static str` and CE 137 and CE 138 share their rules, so
/// the shared grader builds the name per protocol.
///
/// Leaked rather than threaded through as an owned string: a check's name
/// outlives the call that produced it, and there are at most a dozen.
fn leak(name: String) -> &'static str {
    Box::leak(name.into_boxed_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsl::Outcome;

    fn results(check: Check) -> Vec<(String, Outcome)> {
        let log = crate::dsl::ObsLog::default();
        (check.run)(&log)
            .into_iter()
            .map(|r| (r.name.to_string(), r.outcome))
            .collect()
    }

    fn names(check: Check) -> Vec<String> {
        results(check).into_iter().map(|(n, _)| n).collect()
    }

    fn served(protocol: u16) -> ShardServed {
        ShardServed {
            protocol,
            erasure_root: [0x11; 32],
            shard_index: 2,
            bundle_shard: vec![1, 2, 3],
            expected_bundle_shard: Some(vec![1, 2, 3]),
            segment_shards: vec![4, 5],
            messages: ShardServed::messages_owed(protocol),
            justification: vec![0, 9],
            justification_verified: Some(true),
            justification_detail: None,
            refused: false,
        }
    }

    /// A fetch the harness holds the root for: a guarantor, the node's own
    /// index, after the report went out.
    fn asked(peer: u16, index: u16, at_wall_ms: u64) -> ShardAsked {
        ShardAsked {
            peer,
            at_wall_ms,
            protocol: 137,
            erasure_root: [0x11; 32],
            shard_index: index,
            served: true,
            fault: None,
        }
    }

    /// Which shard index each validator holds of core 1 at six validators,
    /// as the oracle answers it: `(1 * D(6) + v) mod 6`.
    ///
    /// A literal, not a formula. Every fixture below reads it, so the tests
    /// agree with each other about who holds what without the test module
    /// growing the second copy of the rule the oracle exists to prevent.
    ///
    /// **Core 1 and not core 0** because core 0's rotation is the identity,
    /// where a row that still read the validator index would pass.
    const SHARD_INDICES: [u16; 6] = [3, 4, 5, 0, 1, 2];

    /// The NUT in the fetch fixtures: validator 5, which holds shard 2 of
    /// core 1.
    ///
    /// The case `findings.md` §64 was opened by, live: a conforming node
    /// asking for an index that is neither its validator index nor equal
    /// to it on any other core.
    const FETCH_NUT: u16 = 5;

    fn harness_root(cohort: Vec<u16>) -> HarnessRoot {
        HarnessRoot {
            erasure_root: [0x11; 32],
            cohort,
            core: 1,
            distributed_at_wall_ms: 1_000,
            // `D(6)`, the run's own validator count, so the segment-fetch
            // tests grade against the bound a live run grades against.
            recovery_threshold: 3,
            shard_indices: SHARD_INDICES.to_vec(),
        }
    }

    fn fetch_ctx(asked: Vec<ShardAsked>, cohort: Vec<u16>) -> N4Ctx {
        N4Ctx {
            nut_index: FETCH_NUT,
            shards_asked: asked,
            harness_roots: vec![harness_root(cohort)],
            ..Default::default()
        }
    }

    /// A segment-shard request for the shard that peer actually holds.
    ///
    /// Every request named index 2 until the rotation reached the harness,
    /// which made the fixtures a node asking several validators for one
    /// shard -- the thing reconstruction cannot be done with, and what
    /// `n4_ce139_140_fetch_covers_enough_indices` now says.
    fn segment_asked(peer: u16, indices: Vec<u16>, at_wall_ms: u64) -> SegmentShardsAsked {
        SegmentShardsAsked {
            peer,
            at_wall_ms,
            protocol: 139,
            erasure_root: [0x11; 32],
            shard_index: SHARD_INDICES[peer as usize],
            segment_indices: indices,
            served: true,
            fault: None,
        }
    }

    fn segment_fetch_ctx(asked: Vec<SegmentShardsAsked>, cohort: Vec<u16>) -> N4Ctx {
        N4Ctx {
            nut_index: FETCH_NUT,
            segment_shards_asked: asked,
            harness_roots: vec![harness_root(cohort)],
            imported_segment_index: Some(0),
            ..Default::default()
        }
    }

    #[test]
    fn a_conforming_segment_fetch_passes_every_row() {
        // Three guarantors, three shard indices: reconstruction, not
        // assurance. The CE 137 row would call this wrong and it is right.
        let ctx = segment_fetch_ctx(
            vec![
                segment_asked(3, vec![0], 2_000),
                segment_asked(4, vec![0], 2_100),
                segment_asked(5, vec![0], 2_200),
            ],
            vec![3, 4, 5],
        );
        let out = results(n4_ce139_140_fetch(&ctx));
        assert!(
            out.iter().all(|(_, o)| *o == Outcome::Pass),
            "a node gathering shards from three guarantors passes: {out:?}"
        );
        assert!(
            out.iter()
                .any(|(n, _)| n == "n4_ce139_140_fetch_asks_for_the_imported_segment"),
            "and the imported-segment row is reached: {out:?}"
        );
    }

    #[test]
    fn a_segment_fetch_nobody_made_is_not_exercised() {
        let ctx = segment_fetch_ctx(Vec::new(), vec![3, 4, 5]);
        let out = results(n4_ce139_140_fetch(&ctx));
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce139_140_fetch_not_exercised" && *o != Outcome::Pass),
            "a run where nothing was asked says so rather than passing: {out:?}"
        );
    }

    /// Asking outside the guaranteeing cohort is **not** a failure.
    ///
    /// CE 139/140 runs guarantor to *assurer*, so the validators that did
    /// not guarantee the root are exactly the ones holding its shards. The
    /// row asserted the reverse and failed a conforming node for it; this
    /// is the test that would have caught that, written after the fact.
    #[test]
    fn asking_a_validator_outside_the_cohort_for_segment_shards_is_fine() {
        let ctx = segment_fetch_ctx(
            vec![
                segment_asked(1, vec![0], 2_000),
                segment_asked(2, vec![0], 2_000),
            ],
            vec![3, 4, 5],
        );
        let out = results(n4_ce139_140_fetch(&ctx));
        assert!(
            out.iter().all(|(_, o)| *o != Outcome::Fail(Severity::Hard)),
            "validators 1 and 2 are assurers, which is who CE 139/140 asks: {out:?}"
        );
    }

    #[test]
    fn asking_one_validator_over_and_over_for_segment_shards_fails() {
        let ctx = segment_fetch_ctx(
            vec![
                segment_asked(3, vec![0], 2_000),
                segment_asked(3, vec![1], 2_100),
                segment_asked(3, vec![2], 2_200),
            ],
            vec![3, 4, 5],
        );
        let out = results(n4_ce139_140_fetch(&ctx));
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce139_140_fetch_asks_enough_validators"
                    && matches!(o, Outcome::Fail(Severity::Hard))),
            "one peer cannot hold enough shard indices to reconstruct: {out:?}"
        );
    }

    /// The bound moves with the root's `D(v)`, and is not a literal.
    ///
    /// Two peers pass under `D = 3` and fail under `D = 4`, with the same
    /// requests either way. Without this the check would read as the
    /// protocol's quantity while grading like the `> 1` it replaced, which
    /// at six validators it coincides with exactly.
    #[test]
    fn the_segment_fetch_bound_follows_the_recovery_threshold() {
        let asks = || {
            vec![
                segment_asked(3, vec![0], 2_000),
                segment_asked(4, vec![0], 2_100),
            ]
        };
        let verdict = |threshold: u16| {
            let mut ctx = segment_fetch_ctx(asks(), vec![3, 4, 5]);
            ctx.harness_roots[0].recovery_threshold = threshold;
            results(n4_ce139_140_fetch(&ctx))
                .into_iter()
                .find(|(n, _)| n == "n4_ce139_140_fetch_asks_enough_validators")
                .map(|(_, o)| o)
                .expect("the row grades the bound")
        };
        assert_eq!(
            verdict(3),
            Outcome::Pass,
            "two peers plus the node's own shard is D(6)"
        );
        assert_eq!(
            verdict(4),
            Outcome::Fail(Severity::Hard),
            "the same two peers are one short when D is four"
        );
    }

    #[test]
    fn asking_about_a_root_nobody_distributed_fails() {
        let mut ask = segment_asked(3, vec![0], 2_000);
        ask.erasure_root = [0x99; 32];
        let ctx = segment_fetch_ctx(vec![ask], vec![3, 4, 5]);
        let out = results(n4_ce139_140_fetch(&ctx));
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce139_140_fetch_names_a_distributed_root"
                    && matches!(o, Outcome::Fail(Severity::Hard))),
            "a root the harness never distributed: {out:?}"
        );
    }

    #[test]
    fn fetching_some_other_segment_than_the_one_imported_fails() {
        // The proof page without the segment. A node that asked only for
        // this has not fetched what its refine will call `import` for.
        let ctx = segment_fetch_ctx(vec![segment_asked(3, vec![2, 3], 2_000)], vec![3, 4, 5]);
        let out = results(n4_ce139_140_fetch(&ctx));
        assert!(
            out.iter().any(
                |(n, o)| n == "n4_ce139_140_fetch_asks_for_the_imported_segment"
                    && matches!(o, Outcome::Fail(Severity::Hard))
            ),
            "segment 0 was imported and never asked for: {out:?}"
        );
    }

    #[test]
    fn fetching_segment_shards_before_the_report_fails() {
        let ctx = segment_fetch_ctx(vec![segment_asked(3, vec![0], 500)], vec![3, 4, 5]);
        let out = results(n4_ce139_140_fetch(&ctx));
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce139_140_fetch_follows_the_report"
                    && matches!(o, Outcome::Fail(Severity::Hard))),
            "the report went out at 1000 and this asked at 500: {out:?}"
        );
    }

    /// The row must not borrow the CE 137 row's index rule.
    ///
    /// Reconstruction needs `D(v)` shards from `D(v)` validators, so several
    /// distinct shard indices is the *correct* behaviour here and a defect
    /// there. A row that counted indices would fail every conforming node.
    #[test]
    fn several_shard_indices_are_right_for_reconstruction() {
        let mut a = segment_asked(3, vec![0], 2_000);
        let mut b = segment_asked(4, vec![0], 2_100);
        let mut c = segment_asked(5, vec![0], 2_200);
        a.shard_index = 0;
        b.shard_index = 1;
        c.shard_index = 2;
        let ctx = segment_fetch_ctx(vec![a, b, c], vec![3, 4, 5]);
        let out = results(n4_ce139_140_fetch(&ctx));
        assert!(
            out.iter().all(|(_, o)| *o == Outcome::Pass),
            "three different shard indices is reconstruction working: {out:?}"
        );
    }

    #[test]
    fn a_conforming_ce137_fetch_passes_every_row() {
        let ctx = fetch_ctx(vec![asked(4, 2, 2_000)], vec![3, 4, 5]);
        let out = results(n4_ce137_fetch(&ctx));
        assert!(
            out.iter().all(|(_, o)| *o == Outcome::Pass),
            "all rows pass: {out:?}"
        );
        assert!(
            out.iter()
                .any(|(n, _)| n == "n4_ce137_fetch_asks_for_one_index"),
            "and the index row is among them: {out:?}"
        );
    }

    /// An assurer holds *one* shard, so a node asking two guarantors for
    /// two different indices is reconstructing rather than assuring --
    /// which this row says without needing to know which index is right.
    ///
    /// The node under test is validator 5 and asks for index 2, correct on
    /// core 1: `(1 * 3 + 5) mod 6`. A row that compared the index to the
    /// validator index would have failed a conforming node, and did until
    /// that was caught against a live polkajam (`findings.md` §64). The
    /// index is checked outright now, by the row this one sits beside, and
    /// still not by arithmetic written here.
    #[test]
    fn asking_two_guarantors_for_two_indices_fails() {
        let ctx = fetch_ctx(vec![asked(4, 2, 2_000), asked(3, 4, 2_100)], vec![3, 4, 5]);
        let out = results(n4_ce137_fetch(&ctx));
        assert_eq!(
            out.iter()
                .find(|(n, _)| n == "n4_ce137_fetch_asks_for_one_index")
                .map(|(_, o)| *o),
            Some(Outcome::Fail(Severity::Hard)),
            "{out:?}"
        );
    }

    /// Asking the same index of two guarantors is what `:530-531` describes
    /// a node doing when the first one answers badly, so it must pass.
    #[test]
    fn asking_two_guarantors_for_the_same_index_passes() {
        let ctx = fetch_ctx(vec![asked(4, 2, 2_000), asked(3, 2, 2_100)], vec![3, 4, 5]);
        let out = results(n4_ce137_fetch(&ctx));
        assert_eq!(
            out.iter()
                .find(|(n, _)| n == "n4_ce137_fetch_asks_for_one_index")
                .map(|(_, o)| *o),
            Some(Outcome::Pass),
            "{out:?}"
        );
    }

    /// The index an assurer asks for is *its own*, and which one that is
    /// comes from the engine rather than from arithmetic here.
    ///
    /// Validator 5 holds shard 2 of core 1. Asking for shard 5 -- its own
    /// validator index, and the answer a lane that confused the two would
    /// expect -- is the defect this row exists for.
    #[test]
    fn asking_for_a_shard_the_node_does_not_hold_fails() {
        let ctx = fetch_ctx(vec![asked(4, 5, 2_000)], vec![3, 4, 5]);
        let out = results(n4_ce137_fetch(&ctx));
        assert_eq!(
            out.iter()
                .find(|(n, _)| n == "n4_ce137_fetch_asks_for_its_own_index")
                .map(|(_, o)| *o),
            Some(Outcome::Fail(Severity::Hard)),
            "{out:?}"
        );
    }

    /// With no mapping the row says the run could not tell, rather than
    /// passing a node it did not grade.
    ///
    /// The oracle answers this one message or it does not; a lane that let
    /// a missing answer read as a pass would report green on the run where
    /// the check went away, which is the §69 failure exactly.
    #[test]
    fn without_the_mapping_the_index_row_is_unexercised() {
        let mut ctx = fetch_ctx(vec![asked(4, 5, 2_000)], vec![3, 4, 5]);
        ctx.harness_roots[0].shard_indices.clear();
        let out = results(n4_ce137_fetch(&ctx));
        assert!(
            !out.iter()
                .any(|(n, _)| n == "n4_ce137_fetch_asks_for_its_own_index"),
            "the row is not reported at all: {out:?}"
        );
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce137_fetch_no_shard_mapping" && *o != Outcome::Pass),
            "and the absence is reported in its place: {out:?}"
        );
    }

    /// `D(v)` validators is not `D(v)` shards.
    ///
    /// Three peers, each asked for the one index the node already holds:
    /// the validator count row passes and the node has reconstructed
    /// nothing. That gap is what `findings.md` §64 held open while the
    /// rotation lived inside `jam-node`.
    #[test]
    fn asking_enough_validators_for_one_index_does_not_cover_enough_shards() {
        let ctx = segment_fetch_ctx(
            vec![
                SegmentShardsAsked {
                    shard_index: 2,
                    ..segment_asked(3, vec![0], 2_000)
                },
                SegmentShardsAsked {
                    shard_index: 2,
                    ..segment_asked(4, vec![0], 2_100)
                },
                SegmentShardsAsked {
                    shard_index: 2,
                    ..segment_asked(5, vec![0], 2_200)
                },
            ],
            vec![3, 4, 5],
        );
        let out = results(n4_ce139_140_fetch(&ctx));
        assert_eq!(
            out.iter()
                .find(|(n, _)| n == "n4_ce139_140_fetch_asks_enough_validators")
                .map(|(_, o)| *o),
            Some(Outcome::Pass),
            "three validators is three validators: {out:?}"
        );
        assert_eq!(
            out.iter()
                .find(|(n, _)| n == "n4_ce139_140_fetch_covers_enough_indices")
                .map(|(_, o)| *o),
            Some(Outcome::Fail(Severity::Hard)),
            "and one shard is still one shard: {out:?}"
        );
    }

    /// The shard the node holds itself counts toward `D(v)`.
    ///
    /// Two peers at two indices beside the node's own is reconstruction
    /// working at `D(6) = 3`. A row that wanted three *asked* shards would
    /// fail a node that counted correctly, which is §68's mistake with a
    /// different cause.
    #[test]
    fn the_nodes_own_shard_counts_toward_the_threshold() {
        let ctx = segment_fetch_ctx(
            vec![
                segment_asked(3, vec![0], 2_000),
                segment_asked(4, vec![0], 2_100),
            ],
            vec![3, 4, 5],
        );
        let out = results(n4_ce139_140_fetch(&ctx));
        assert_eq!(
            out.iter()
                .find(|(n, _)| n == "n4_ce139_140_fetch_covers_enough_indices")
                .map(|(_, o)| *o),
            Some(Outcome::Pass),
            "shards 0 and 1 asked for, shard 2 held: {out:?}"
        );
    }

    /// The shard exists at every validator, so a row that only counted
    /// requests would pass a node that asked at random. `:530-531` names
    /// the guarantors as who to ask.
    #[test]
    fn asking_a_validator_that_guaranteed_nothing_fails() {
        let ctx = fetch_ctx(vec![asked(9, 2, 2_000)], vec![3, 4, 5]);
        let out = results(n4_ce137_fetch(&ctx));
        assert_eq!(
            out.iter()
                .find(|(n, _)| n == "n4_ce137_fetch_asks_a_guarantor")
                .map(|(_, o)| *o),
            Some(Outcome::Fail(Severity::Hard)),
            "{out:?}"
        );
    }

    /// A fetch for a root the node had not been sent a report for means it
    /// learned the root somewhere else -- a different finding from fetching
    /// at the wrong moment, which is why it is its own row.
    #[test]
    fn asking_before_the_report_went_out_fails() {
        let ctx = fetch_ctx(vec![asked(4, 2, 500)], vec![3, 4, 5]);
        let out = results(n4_ce137_fetch(&ctx));
        assert_eq!(
            out.iter()
                .find(|(n, _)| n == "n4_ce137_fetch_follows_the_report")
                .map(|(_, o)| *o),
            Some(Outcome::Fail(Severity::Hard)),
            "{out:?}"
        );
    }

    /// A request for a root the harness never guaranteed is not a defect:
    /// the node fetches shards of its own packages too, and those roots are
    /// nothing to do with this row. But a run where *every* request was of
    /// that kind cannot say whether the node fetches what it is told about.
    #[test]
    fn a_run_whose_every_fetch_named_a_foreign_root_says_so() {
        let ctx = N4Ctx {
            nut_index: 2,
            shards_asked: vec![ShardAsked {
                erasure_root: [0x99; 32],
                ..asked(4, 2, 2_000)
            }],
            harness_roots: vec![harness_root(vec![3, 4, 5])],
            ..Default::default()
        };
        let out = results(n4_ce137_fetch(&ctx));
        assert_eq!(
            out.iter()
                .find(|(n, _)| n == "n4_ce137_fetch_names_a_root_the_harness_distributed")
                .map(|(_, o)| *o),
            Some(Outcome::Fail(Severity::Hard)),
            "{out:?}"
        );
        // The guarantor and timing rows have nothing to say about a root
        // the harness does not hold, so they must not fail on one.
        for row in [
            "n4_ce137_fetch_asks_a_guarantor",
            "n4_ce137_fetch_follows_the_report",
        ] {
            assert_eq!(
                out.iter().find(|(n, _)| n == row).map(|(_, o)| *o),
                Some(Outcome::Pass),
                "{row} must not fail on a root it cannot judge: {out:?}"
            );
        }
    }

    fn lied_to(peer: u16, at_wall_ms: u64) -> ShardAsked {
        ShardAsked {
            fault: Some(ShardServeFault::WrongBytes),
            ..asked(peer, 2, at_wall_ms)
        }
    }

    /// A node answered with a shard it cannot verify turns to another
    /// guarantor rather than assuring on it (`simple.md:530-543`).
    #[test]
    fn turning_to_another_guarantor_after_a_bad_reply_passes() {
        let ctx = fetch_ctx(vec![lied_to(3, 2_000), asked(4, 2, 2_100)], vec![3, 4, 5]);
        let out = results(n4_ce137_fetch(&ctx));
        assert_eq!(
            out.iter()
                .find(|(n, _)| n == "n4_ce137_fetch_tries_another_guarantor")
                .map(|(_, o)| *o),
            Some(Outcome::Pass),
            "{out:?}"
        );
    }

    /// Asking the *same* guarantor again is not turning to another one: it
    /// is asking the validator that just lied to tell the truth.
    #[test]
    fn re_asking_the_liar_is_not_trying_another_guarantor() {
        let ctx = fetch_ctx(vec![lied_to(3, 2_000), lied_to(3, 2_100)], vec![3, 4, 5]);
        let out = results(n4_ce137_fetch(&ctx));
        assert_eq!(
            out.iter()
                .find(|(n, _)| n == "n4_ce137_fetch_tries_another_guarantor")
                .map(|(_, o)| *o),
            Some(Outcome::Fail(Severity::Soft)),
            "{out:?}"
        );
    }

    /// A run where nothing was spoiled says nothing about retrying. The
    /// node may have asked the one honest guarantor first, which is not a
    /// node that failed to retry.
    #[test]
    fn a_run_with_no_bad_reply_does_not_grade_the_retry() {
        let ctx = fetch_ctx(vec![asked(4, 2, 2_000)], vec![3, 4, 5]);
        let out = results(n4_ce137_fetch(&ctx));
        assert!(
            !out.iter()
                .any(|(n, _)| n == "n4_ce137_fetch_tries_another_guarantor"),
            "the row is absent, not passed: {out:?}"
        );
    }

    /// CE 138 is an auditor's recovery path, not an assurer's duty. A node
    /// that never assured but made one audit fetch must not pass the fetch
    /// row on it.
    #[test]
    fn a_ce138_fetch_does_not_satisfy_the_ce137_row() {
        let ctx = fetch_ctx(
            vec![ShardAsked {
                protocol: 138,
                ..asked(4, 2, 2_000)
            }],
            vec![3, 4, 5],
        );
        let out = results(n4_ce137_fetch(&ctx));
        assert_eq!(out.len(), 1, "one control row: {out:?}");
        assert!(out[0].0.ends_with("not_exercised"), "{out:?}");
    }

    #[test]
    fn a_lane_with_nothing_in_it_reports_unexercised() {
        let ctx = N4Ctx::default();
        for check in all(&ctx) {
            let out = results(check);
            assert_eq!(out.len(), 1, "one control row each: {out:?}");
            assert!(
                out[0].0.ends_with("not_exercised"),
                "and it names itself unexercised: {out:?}"
            );
        }
    }

    #[test]
    fn a_well_served_ce137_passes_every_row() {
        let ctx = N4Ctx {
            shards_served: vec![served(137)],
            ..Default::default()
        };
        let out = results(n4_ce137_serve(&ctx));
        assert!(
            out.iter().all(|(_, o)| *o == Outcome::Pass),
            "all rows pass: {out:?}"
        );
        assert!(out.iter().any(|(n, _)| n == "n4_ce137_reply_complete"));
    }

    /// CE 137 owes three messages and CE 138 two, so a CE 137 reply that
    /// stopped after the bundle shard and its justification is short --
    /// even though those are exactly the two messages CE 138 owes.
    ///
    /// Counting the segment shards instead would fail a package that
    /// legitimately exports none: it still owes the message, empty.
    #[test]
    fn a_ce137_reply_missing_its_segment_shards_is_short() {
        let ctx = N4Ctx {
            shards_served: vec![ShardServed {
                messages: 2,
                segment_shards: Vec::new(),
                ..served(137)
            }],
            ..Default::default()
        };
        let out = results(n4_ce137_serve(&ctx));
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce137_reply_complete" && matches!(o, Outcome::Fail(_))),
            "{out:?}"
        );

        // The same two messages are a whole CE 138 reply.
        let ctx = N4Ctx {
            shards_served: vec![ShardServed {
                messages: 2,
                segment_shards: Vec::new(),
                ..served(138)
            }],
            ..Default::default()
        };
        let out = results(n4_ce138_serve(&ctx));
        assert!(
            out.iter().all(|(_, o)| *o == Outcome::Pass),
            "CE 138 owes two and sent two: {out:?}"
        );
        assert!(out
            .iter()
            .any(|(n, _)| n == "n4_ce138_justification_verifies"));
    }

    /// A package exporting no segments still owes the message, so an empty
    /// one is a complete reply and not a missing shard.
    #[test]
    fn a_ce137_reply_with_no_exported_segments_is_complete() {
        let ctx = N4Ctx {
            shards_served: vec![ShardServed {
                segment_shards: Vec::new(),
                ..served(137)
            }],
            ..Default::default()
        };
        let out = results(n4_ce137_serve(&ctx));
        assert!(
            out.iter().all(|(_, o)| *o == Outcome::Pass),
            "three messages, the middle one empty: {out:?}"
        );
    }

    /// An unreadable justification and one that fails to verify are
    /// different rows, because they send a reader to different places.
    #[test]
    fn an_unreadable_justification_is_its_own_row() {
        let ctx = N4Ctx {
            shards_served: vec![ShardServed {
                justification_verified: None,
                justification_detail: Some("trailing bytes".into()),
                ..served(137)
            }],
            ..Default::default()
        };
        let out = results(n4_ce137_serve(&ctx));
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce137_justification_decodes" && *o != Outcome::Pass),
            "{out:?}"
        );
        assert!(
            !out.iter()
                .any(|(n, _)| n == "n4_ce137_justification_verifies"),
            "and not also reported as a proof that failed: {out:?}"
        );
    }

    #[test]
    fn a_refused_stream_stops_the_other_rows() {
        let ctx = N4Ctx {
            shards_served: vec![ShardServed {
                refused: true,
                ..served(137)
            }],
            ..Default::default()
        };
        let out = results(n4_ce137_serve(&ctx));
        // Answering is the only question worth asking of a reset stream;
        // grading the shard bytes of a reply that never came would report
        // several failures for one fault.
        assert_eq!(out.len(), 1, "answered, and nothing else: {out:?}");
        assert!(out
            .iter()
            .any(|(n, o)| n == "n4_ce137_answered" && matches!(o, Outcome::Fail(_))));
    }

    #[test]
    fn a_shard_the_lane_cannot_predict_is_not_compared() {
        let ctx = N4Ctx {
            shards_served: vec![ShardServed {
                expected_bundle_shard: None,
                ..served(137)
            }],
            ..Default::default()
        };
        let out = names(n4_ce137_serve(&ctx));
        assert!(
            !out.iter().any(|n| n.contains("matches_the_reference")),
            "no comparison row without a reference shard: {out:?}"
        );
    }

    #[test]
    fn an_assurance_claiming_an_empty_core_fails_its_own_row() {
        let ctx = N4Ctx {
            assurances_seen: vec![AssuranceSeen {
                from: 5,
                anchor: [0x22; 32],
                cores: vec![0, 1],
                fault: None,
                lead_ms: 2000,
                reported_cores: vec![0],
            }],
            ..Default::default()
        };
        let out = results(n4_ce141_send(&ctx));
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce141_bits_have_reports" && matches!(o, Outcome::Fail(_))),
            "{out:?}"
        );
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce141_well_formed" && *o == Outcome::Pass),
            "the signature was sound; only the claim was not: {out:?}"
        );
    }

    /// Lateness is soft: the spec says "roughly" two seconds, and a node
    /// cannot be hard-failed on a word like that. Half a second of lead is
    /// late; the measurement is time left in the slot, so it is never
    /// negative and a row asking only for "positive" asked nothing.
    #[test]
    fn a_late_assurance_is_soft() {
        let ctx = N4Ctx {
            assurances_seen: vec![AssuranceSeen {
                from: 5,
                anchor: [0x22; 32],
                cores: vec![0],
                fault: None,
                lead_ms: 500,
                reported_cores: vec![0],
            }],
            ..Default::default()
        };
        let out = results(n4_ce141_send(&ctx));
        assert!(
            out.iter().any(|(n, o)| n == "n4_ce141_sent_before_the_slot"
                && *o == Outcome::Fail(Severity::Soft)),
            "{out:?}"
        );
    }

    /// A node sending at exactly the nominal lead is not late.
    ///
    /// The lane measures arrival, so a conforming node always measures
    /// under two seconds by however long delivery took. Against a strict
    /// `>= 2000` every assurance polkajam sent in `n4-segfetch-10` -- all
    /// twenty, at 1989-1996 ms -- soft-failed. 1994 is the live median.
    #[test]
    fn delivery_latency_is_not_lateness() {
        let seen = |lead_ms: i64| AssuranceSeen {
            from: 5,
            anchor: [0x22; 32],
            cores: vec![0],
            fault: None,
            lead_ms,
            reported_cores: vec![0],
        };
        let verdict = |lead_ms: i64| {
            let ctx = N4Ctx {
                assurances_seen: vec![seen(lead_ms)],
                ..Default::default()
            };
            results(n4_ce141_send(&ctx))
                .into_iter()
                .find(|(n, _)| n == "n4_ce141_sent_before_the_slot")
                .map(|(_, o)| o)
                .expect("the row grades the lead")
        };
        assert_eq!(
            verdict(1_994),
            Outcome::Pass,
            "the live measurement of a node sending at exactly two seconds"
        );
        assert_eq!(
            verdict(ASSURANCE_LEAD_MS - ASSURANCE_LEAD_TOLERANCE_MS),
            Outcome::Pass,
            "the tolerance is inclusive at its edge"
        );
        assert_eq!(
            verdict(ASSURANCE_LEAD_MS - ASSURANCE_LEAD_TOLERANCE_MS - 1),
            Outcome::Fail(Severity::Soft),
            "and a millisecond past it is late"
        );
    }

    /// Offers the node could not have included are one row, not one each.
    ///
    /// A live run offers an assurance per peer per slot and the node
    /// authors a minority of slots, so most offers can never be graded.
    /// Reported one apiece they were 184 of a 406-row report, with the
    /// twenty-one the row really graded lost inside them.
    #[test]
    fn offers_with_no_opportunity_are_reported_once() {
        let offer = |validator: u16| AssuranceOffered {
            validator,
            anchor: [0x33; 32],
            cores: vec![0],
            sent_in_slot: 10,
            included: false,
            had_opportunity: false,
            cost_a_slot: None,
            fault: None,
        };
        let ctx = N4Ctx {
            assurances_offered: (1..=5).map(offer).collect(),
            ..Default::default()
        };
        let out = results(n4_ce141_inclusion(&ctx));
        assert_eq!(
            out.iter()
                .filter(|(n, _)| n == "n4_ce141_inclusion_not_exercised")
                .count(),
            1,
            "five ungradable offers are one absence, not five: {out:?}"
        );
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce141_inclusion_not_exercised"
                    && *o == Outcome::Fail(Severity::Soft)),
            "and it is still soft rather than a pass: {out:?}"
        );
    }

    #[test]
    fn a_spoiled_assurance_must_be_left_out() {
        let ctx = N4Ctx {
            assurances_offered: vec![
                AssuranceOffered {
                    validator: 1,
                    anchor: [0x33; 32],
                    cores: vec![0],
                    sent_in_slot: 10,
                    included: true,
                    had_opportunity: true,
                    cost_a_slot: None,
                    fault: None,
                },
                AssuranceOffered {
                    validator: 2,
                    anchor: [0x33; 32],
                    cores: vec![0],
                    sent_in_slot: 10,
                    included: true,
                    had_opportunity: true,
                    cost_a_slot: None,
                    fault: Some(AssuranceFaultKind::BadSignature),
                },
            ],
            availability_threshold: 5,
            ..Default::default()
        };
        let out = results(n4_ce141_inclusion(&ctx));
        assert!(out
            .iter()
            .any(|(n, o)| n == "n4_ce141_valid_assurance_included" && *o == Outcome::Pass));
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce141_invalid_assurance_excluded"
                    && matches!(o, Outcome::Fail(_))),
            "a badly signed assurance that was included fails: {out:?}"
        );
    }

    /// A padding bit is refused for the same reason a bad signature is, and
    /// is not allowed to reach a block either.
    ///
    /// Graded through the same row on purpose: the question "did the node
    /// carry something it should have refused" does not change with the
    /// reason it should have refused it, and a row per reason would say the
    /// same thing four times. The *reason* survives in the detail, which is
    /// what `describe` is for.
    #[test]
    fn an_assurance_with_a_bit_past_the_last_core_must_be_left_out() {
        let ctx = N4Ctx {
            assurances_offered: vec![AssuranceOffered {
                validator: 3,
                anchor: [0x33; 32],
                cores: vec![0],
                sent_in_slot: 10,
                included: true,
                had_opportunity: true,
                cost_a_slot: None,
                fault: Some(AssuranceFaultKind::PaddingBit),
            }],
            availability_threshold: 5,
            ..Default::default()
        };
        let out = results(n4_ce141_inclusion(&ctx));
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce141_invalid_assurance_excluded"
                    && matches!(o, Outcome::Fail(_))),
            "an assurance with a spare bit set that was included fails: {out:?}"
        );
    }

    /// And it cannot be blamed for a lost turn.
    ///
    /// `findings.md` §22's row blames only faults a node could still be
    /// holding when it comes to author. A padding bit is wrong in the bytes,
    /// so a node that refused it threw it away on arrival -- blaming it for
    /// a slot would be blaming an assurance the node never pooled.
    #[test]
    fn a_padding_bit_cannot_be_blamed_for_a_lost_turn() {
        assert!(!AssuranceFaultKind::PaddingBit.survives_until_composition());
        assert!(AssuranceFaultKind::EmptyCore.survives_until_composition());
    }

    /// The node took its turn, built nothing, and the assurance it had
    /// pooled was a faulty one anchored at what would have been the parent.
    ///
    /// `findings.md` §22. This is the failure the lane could not see: the
    /// node's answer to an invalid assurance is to produce no block at all,
    /// and "no block" was the lane's own precondition, so the row graded
    /// itself out of existence exactly when it mattered most.
    #[test]
    fn an_invalid_assurance_that_cost_a_turn_fails_rather_than_going_unexercised() {
        let ctx = N4Ctx {
            assurances_offered: vec![AssuranceOffered {
                validator: 2,
                anchor: [0x33; 32],
                cores: vec![0],
                sent_in_slot: 10,
                included: false,
                had_opportunity: false,
                cost_a_slot: Some(11),
                fault: Some(AssuranceFaultKind::EmptyCore),
            }],
            ..Default::default()
        };
        let out = results(n4_ce141_inclusion(&ctx));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, "n4_ce141_invalid_assurance_cost_a_block");
        assert!(
            matches!(out[0].1, Outcome::Fail(Severity::Hard)),
            "losing a block to a peer's false claim is a hard failure: {out:?}"
        );
        assert!(
            !out.iter()
                .any(|(n, _)| n == "n4_ce141_inclusion_not_exercised"),
            "it must not also report itself unexercised: {out:?}"
        );
    }

    /// Two peers whose false claims were in the pool for the same lost
    /// turn earn **one** row between them, naming both.
    ///
    /// The unit graded is the slot, not the offer. A live run lost three
    /// slots with several faulty offers in play for each, and one row per
    /// offer turned that into eight hard failures -- which reads as eight
    /// defects rather than three lost blocks.
    #[test]
    fn one_lost_turn_earns_one_row_however_many_peers_are_blamed() {
        let offer = |validator: u16| AssuranceOffered {
            validator,
            anchor: [0x33; 32],
            cores: vec![0],
            sent_in_slot: 10,
            included: false,
            had_opportunity: false,
            cost_a_slot: Some(11),
            fault: Some(AssuranceFaultKind::EmptyCore),
        };
        let ctx = N4Ctx {
            assurances_offered: vec![offer(2), offer(5)],
            ..Default::default()
        };
        let out = results(n4_ce141_inclusion(&ctx));
        let rows: Vec<&(String, Outcome)> = out
            .iter()
            .filter(|(n, _)| n == "n4_ce141_invalid_assurance_cost_a_block")
            .collect();
        assert_eq!(rows.len(), 1, "one slot, one row: {out:?}");
        assert!(matches!(rows[0].1, Outcome::Fail(Severity::Hard)));
    }

    /// Two different lost turns are two rows: collapsing them would hide
    /// how much the node actually lost.
    #[test]
    fn two_lost_turns_earn_two_rows() {
        let offer = |slot: u32| AssuranceOffered {
            validator: 2,
            anchor: [0x33; 32],
            cores: vec![0],
            sent_in_slot: 10,
            included: false,
            had_opportunity: false,
            cost_a_slot: Some(slot),
            fault: Some(AssuranceFaultKind::EmptyCore),
        };
        let ctx = N4Ctx {
            assurances_offered: vec![offer(11), offer(14)],
            ..Default::default()
        };
        let out = results(n4_ce141_inclusion(&ctx));
        assert_eq!(
            out.iter()
                .filter(|(n, _)| n == "n4_ce141_invalid_assurance_cost_a_block")
                .count(),
            2,
            "{out:?}"
        );
    }

    /// A fault the node could refuse on arrival is not blamed for a lost
    /// turn.
    ///
    /// `BadSignature` does not verify and `WrongAnchor` names no block, so
    /// a node throws both away before authoring — polkajam answers the
    /// first by closing the connection, which every run's log shows. Only
    /// `EmptyCore` passes every receive-time check and is caught at
    /// composition, so only it can cost the slot. Blaming the others would
    /// name peers whose assurances the node had already discarded.
    #[test]
    fn only_a_fault_that_survives_to_composition_is_blamed() {
        let offer = |fault: AssuranceFaultKind| AssuranceOffered {
            validator: 4,
            anchor: [0x33; 32],
            cores: vec![0],
            sent_in_slot: 10,
            included: false,
            had_opportunity: false,
            cost_a_slot: Some(11),
            fault: Some(fault),
        };
        for refusable in [
            AssuranceFaultKind::BadSignature,
            AssuranceFaultKind::WrongAnchor,
        ] {
            let ctx = N4Ctx {
                assurances_offered: vec![offer(refusable)],
                ..Default::default()
            };
            let out = results(n4_ce141_inclusion(&ctx));
            assert_eq!(
                out.iter()
                    .filter(|(n, _)| n == "n4_ce141_invalid_assurance_cost_a_block")
                    .count(),
                0,
                "{refusable:?} is refusable on arrival and must not be blamed: {out:?}"
            );
            assert_eq!(
                out.iter()
                    .filter(|(n, _)| n == "n4_ce141_inclusion_not_exercised")
                    .count(),
                1,
                "it falls back to unexercised: {out:?}"
            );
        }
    }

    /// An *honest* assurance the node could not author past is not this
    /// row's to report.
    ///
    /// A node that cannot build a block from valid input has a different
    /// defect, and it belongs to N1. Blaming it here would make the row
    /// fire on any run where the node simply failed to author, which is
    /// how a row stops meaning anything.
    #[test]
    fn an_honest_assurance_is_not_blamed_for_a_lost_turn() {
        let ctx = N4Ctx {
            assurances_offered: vec![AssuranceOffered {
                validator: 2,
                anchor: [0x33; 32],
                cores: vec![0],
                sent_in_slot: 10,
                included: false,
                had_opportunity: false,
                cost_a_slot: Some(11),
                fault: None,
            }],
            ..Default::default()
        };
        let out = results(n4_ce141_inclusion(&ctx));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, "n4_ce141_inclusion_not_exercised");
    }

    /// A node that authored nothing after the offer was never asked the
    /// question, and must not be passed for it either.
    #[test]
    fn no_block_after_the_offer_leaves_the_row_unexercised() {
        let ctx = N4Ctx {
            assurances_offered: vec![AssuranceOffered {
                validator: 1,
                anchor: [0x33; 32],
                cores: vec![0],
                sent_in_slot: 10,
                included: false,
                had_opportunity: false,
                cost_a_slot: None,
                fault: None,
            }],
            ..Default::default()
        };
        let out = results(n4_ce141_inclusion(&ctx));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, "n4_ce141_inclusion_not_exercised");
        assert!(matches!(out[0].1, Outcome::Fail(Severity::Soft)));
    }

    #[test]
    fn a_core_short_of_the_threshold_is_reported() {
        let ctx = N4Ctx {
            assurances_offered: vec![AssuranceOffered {
                validator: 1,
                anchor: [0x33; 32],
                cores: vec![0],
                sent_in_slot: 10,
                included: true,
                had_opportunity: true,
                cost_a_slot: None,
                fault: None,
            }],
            availability_threshold: 5,
            assured_by_core: vec![(0, vec![1, 2, 3])],
            ..Default::default()
        };
        let out = results(n4_ce141_inclusion(&ctx));
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_availability_threshold_reached"
                    && *o == Outcome::Fail(Severity::Soft)),
            "three of five is short: {out:?}"
        );
    }

    #[test]
    fn ce140_without_justifications_fails_rather_than_passing_vacuously() {
        let ctx = N4Ctx {
            segment_shards_served: vec![SegmentShardsServed {
                segment_count: 2,
                protocol: 140,
                erasure_root: [0x44; 32],
                shard_index: 1,
                requested: vec![0, 1],
                shards: vec![vec![1], vec![2]],
                justifications: Vec::new(),
                justifications_verified: Vec::new(),
                justification_details: Vec::new(),
                ragged: false,
                refused: false,
            }],
            ..Default::default()
        };
        let out = results(n4_ce139_140_serve(&ctx));
        assert!(
            out.iter().any(
                |(n, o)| n == "n4_ce140_justifications_verify" && matches!(o, Outcome::Fail(_))
            ),
            "an empty list of justifications is not every justification verifying: {out:?}"
        );
    }

    /// CE 139 carries no justifications, so it must not be graded for them.
    #[test]
    fn ce139_is_not_graded_for_justifications() {
        let ctx = N4Ctx {
            segment_shards_served: vec![SegmentShardsServed {
                segment_count: 2,
                protocol: 139,
                erasure_root: [0x44; 32],
                shard_index: 1,
                requested: vec![0],
                shards: vec![vec![1]],
                justifications: Vec::new(),
                justifications_verified: Vec::new(),
                justification_details: Vec::new(),
                ragged: false,
                refused: false,
            }],
            ..Default::default()
        };
        let out = names(n4_ce139_140_serve(&ctx));
        assert!(
            !out.iter().any(|n| n.contains("justifications_verify")),
            "{out:?}"
        );
        assert!(out
            .iter()
            .any(|n| n == "n4_ce139_140_one_shard_per_request"));
    }

    /// A data message that is not a whole number of slices means the two
    /// sides disagree about the slice width, which no count of shards would
    /// show -- so it is its own row, and it stops the rest.
    #[test]
    fn a_ragged_reply_is_its_own_row() {
        let ctx = N4Ctx {
            segment_shards_served: vec![SegmentShardsServed {
                segment_count: 2,
                protocol: 140,
                erasure_root: [0x44; 32],
                shard_index: 1,
                requested: vec![0, 1],
                shards: Vec::new(),
                justifications: Vec::new(),
                justifications_verified: Vec::new(),
                justification_details: Vec::new(),
                ragged: true,
                refused: false,
            }],
            ..Default::default()
        };
        let out = results(n4_ce139_140_serve(&ctx));
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce139_140_slices_are_whole"
                    && matches!(o, Outcome::Fail(_))),
            "{out:?}"
        );
        assert!(
            !out.iter()
                .any(|(n, _)| n == "n4_ce139_140_one_shard_per_request"),
            "counting slices nobody could split is not a second finding: {out:?}"
        );
    }

    #[test]
    fn a_short_reply_fails_the_count_row() {
        let ctx = N4Ctx {
            segment_shards_served: vec![SegmentShardsServed {
                segment_count: 2,
                protocol: 139,
                erasure_root: [0x44; 32],
                shard_index: 1,
                requested: vec![0, 1, 2],
                shards: vec![vec![1]],
                justifications: Vec::new(),
                justifications_verified: Vec::new(),
                justification_details: Vec::new(),
                ragged: false,
                refused: false,
            }],
            ..Default::default()
        };
        let out = results(n4_ce139_140_serve(&ctx));
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce139_140_one_shard_per_request"
                    && matches!(o, Outcome::Fail(_))),
            "{out:?}"
        );
    }

    fn whole_segments() -> SegmentsServed {
        SegmentsServed {
            segments_root: [0x6e; 32],
            requested: vec![0, 1],
            segments: vec![vec![0x77; 4], vec![0x88; 4]],
            proofs: vec![vec![[0x99; 32]], vec![[0xaa; 32]]],
            proofs_verified: vec![Some(true), Some(true)],
            proof_details: Vec::new(),
            ragged: false,
            proofs_unreadable: false,
            messages: 2,
            refused: false,
        }
    }

    #[test]
    fn a_well_served_ce148_passes_every_row() {
        let ctx = N4Ctx {
            segments_served: vec![whole_segments()],
            ..Default::default()
        };
        let out = results(n4_ce148_serve(&ctx));
        assert!(
            out.iter().all(|(_, o)| *o == Outcome::Pass),
            "a conforming reply fails nothing: {out:?}"
        );
        assert!(
            names(n4_ce148_serve(&ctx)).contains(&"n4_ce148_proofs_verify".to_string()),
            "and the row that matters is among them: {out:?}"
        );
    }

    /// Declining CE 148 is a choice, not a breach: `simple.md:663` has the
    /// requester fall back to CE 139/140.
    #[test]
    fn a_refused_ce148_is_soft() {
        let ctx = N4Ctx {
            segments_served: vec![SegmentsServed {
                refused: true,
                ..whole_segments()
            }],
            ..Default::default()
        };
        let out = results(n4_ce148_serve(&ctx));
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce148_answered" && *o == Outcome::Fail(Severity::Soft)),
            "{out:?}"
        );
        assert_eq!(out.len(), 1, "and nothing else is asked of it: {out:?}");
    }

    /// A reply that stopped after the segments is short, not proofless: the
    /// count row names it, and the proof row would otherwise report the same
    /// defect a second time under a worse description.
    #[test]
    fn a_ce148_reply_without_its_proofs_is_short() {
        let ctx = N4Ctx {
            segments_served: vec![SegmentsServed {
                proofs: Vec::new(),
                proofs_verified: Vec::new(),
                messages: 1,
                ..whole_segments()
            }],
            ..Default::default()
        };
        let out = results(n4_ce148_serve(&ctx));
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce148_reply_complete" && matches!(o, Outcome::Fail(_))),
            "{out:?}"
        );
        assert!(
            out.iter().any(
                |(n, o)| n == "n4_ce148_one_proof_per_segment" && matches!(o, Outcome::Fail(_))
            ),
            "two segments and no proofs is also a count failure: {out:?}"
        );
    }

    /// Ragged segments stop the rows that would count things nobody could
    /// split, the same way a ragged CE 139/140 reply does.
    #[test]
    fn ragged_ce148_segments_stop_the_counting() {
        let ctx = N4Ctx {
            segments_served: vec![SegmentsServed {
                ragged: true,
                segments: Vec::new(),
                proofs_verified: Vec::new(),
                ..whole_segments()
            }],
            ..Default::default()
        };
        let out = results(n4_ce148_serve(&ctx));
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce148_segments_are_whole" && matches!(o, Outcome::Fail(_))),
            "{out:?}"
        );
        assert!(
            !out.iter()
                .any(|(n, _)| n == "n4_ce148_one_segment_per_request"),
            "counting segments nobody could split is not a second finding: {out:?}"
        );
    }

    /// A reply with no proofs at all must fail the verification row rather
    /// than pass it vacuously -- the same trap CE 140 had.
    #[test]
    fn ce148_without_proofs_fails_rather_than_passing_vacuously() {
        let ctx = N4Ctx {
            segments_served: vec![SegmentsServed {
                proofs_verified: Vec::new(),
                ..whole_segments()
            }],
            ..Default::default()
        };
        let out = results(n4_ce148_serve(&ctx));
        assert!(
            out.iter()
                .any(|(n, o)| n == "n4_ce148_proofs_verify" && matches!(o, Outcome::Fail(_))),
            "{out:?}"
        );
    }
}
