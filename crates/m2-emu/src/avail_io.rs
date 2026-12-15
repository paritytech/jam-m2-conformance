//! CE 137/138/139/140/141: asking the node for shards, and the assurances
//! that travel both ways.
//!
//! Every judgement here belongs to the lane, not to this module. What it
//! does is put a request on the wire, record what came back, and hand the
//! bytes on; whether a shard is the right shard and whether a justification
//! proves anything is decided in `m2-scenario::scenarios::n4` from facts the
//! *engine* produced. A module that answered those questions itself would be
//! a second implementation of the rules it is grading against.
//!
//! What it does own is the *shape* of the wire, and that shape is not
//! self-describing. Each reply is a sequence of whole framed messages whose
//! lengths the stream already carries: a bundle shard, CE 137's segment
//! shards concatenated with no boundary marked, a justification whose
//! elements run back to back with no count in front of them. Nothing in the
//! reply says how long any of it is, so what this module reads is messages,
//! and it hands each one on whole.

use std::sync::{Arc, Mutex};

use jam_types::{Decode, Encode};
use jamnp_s::{
    codec::{
        ce137_148::{
            BundleRequest, SegmentRequest, SegmentResponse, SegmentShardRequest, ShardRequest,
        },
        ce141_145::Assurance,
    },
    framing::{frame, frame_message, CE137, CE138, CE139, CE140, CE141, CE147, CE148},
    trace::{wall_ts, Direction as TraceDir, Trace},
    transport::Conn,
};
use m2_scenario::dsl::{ObsKind, ObsLog};
use m2_scenario::scenarios::n4::{
    AssuranceFaultKind, AssuranceOffered, AssuranceSeen, HarnessRoot, SegmentServeFault,
    SegmentShardsAsked, SegmentShardsServed, SegmentsServed, ShardAsked, ShardServeFault,
    ShardServed,
};
use m2_scenario::scenarios::n5::BundleRequested;
use m2_scenario::scenarios::obs::{
    EMU_REFUSED_SEGMENT_SHARDS, EMU_REFUSED_SHARD, EMU_SERVED_SEGMENT_SHARDS, EMU_SERVED_SHARD,
    NUT_SENT_BAD_ASSURANCE, NUT_SENT_BAD_SEGMENT_SHARD_REQUEST, NUT_SENT_BAD_SHARD_REQUEST,
    NUT_SENT_SEGMENT_SHARD_REQUEST, NUT_SENT_SHARD_REQUEST, SENT_ASSURANCE, SERVED_BUNDLE,
    SERVED_BUNDLE_SHARD, SERVED_SEGMENTS, SERVED_SEGMENT_SHARDS,
};

use crate::emu::{lock, record, trace_record, StreamReader};

/// Record a CE 141 assurance the node broadcast.
///
/// The assurance is decoded and kept; it is *not* verified here. Verifying
/// needs the anchor the lane expects and the cores it knows carried reports,
/// neither of which this module has — and splitting the decision across two
/// places is how two implementations of one rule begin.
pub fn handle_inbound_assurance(
    content: &[u8],
    peer: u16,
    obs: &Mutex<ObsLog>,
    seen: &Mutex<Vec<RawAssurance>>,
) {
    let at_wall_ms = wall_ts();
    let mut input: &[u8] = content;
    let Ok(assurance) = Assurance::decode(&mut input) else {
        record(obs, peer, ObsKind::Other(NUT_SENT_BAD_ASSURANCE));
        return;
    };
    // `Anchor ++ Bitfield ++ Signature` and nothing after it.
    if !input.is_empty() {
        record(obs, peer, ObsKind::Other(NUT_SENT_BAD_ASSURANCE));
        return;
    }
    record(obs, peer, ObsKind::Ce141Assurance);
    lock(seen).push(RawAssurance {
        peer,
        assurance,
        at_wall_ms,
    });
}

/// An assurance as received, before the lane has anything to judge it
/// against.
#[derive(Clone, Debug)]
pub struct RawAssurance {
    pub peer: u16,
    pub assurance: Assurance,
    pub at_wall_ms: u64,
}

/// Send one assurance to the NUT over CE 141.
///
/// CE 141 is one message and no reply (`simple.md:691`), so there is nothing
/// to read back; whether the node accepted it shows up later, in whether a
/// block carries it.
pub async fn send_assurance(
    connection: &Conn,
    assurance: &Assurance,
    peer: u16,
    trace: &Arc<Mutex<Trace>>,
    obs: &Arc<Mutex<ObsLog>>,
) -> bool {
    let Ok((mut send, _recv)) = connection.open_bi().await else {
        return false;
    };
    let wire = frame(CE141, &assurance.encode());
    trace_record(peer, CE141, send.id(), &wire, trace, TraceDir::Rx);
    if send.write_all(&wire).await.is_err() {
        return false;
    }
    send.finish();
    record(obs, peer, ObsKind::Other(SENT_ASSURANCE));
    true
}

/// Ask the NUT for a bundle shard over CE 137 or CE 138.
///
/// The reply is not one self-describing structure: it is a sequence of whole
/// messages, `Bundle Shard`, then CE 137's segment shards, then the
/// justification (`simple.md:552-554`, `simple.md:580-581`). Each carries its
/// own length, so nothing here needs to know a shard length in advance -- and
/// a reply short of its messages is recorded as short rather than read as an
/// empty one.
///
/// `expected_bundle_shard` is what the reference coded for that index, when
/// the caller knows the bundle. It is carried through rather than compared
/// here so that the comparison, and the decision about what a mismatch means,
/// stay in one place.
#[allow(clippy::too_many_arguments)]
pub async fn request_shard(
    connection: &Conn,
    protocol: u8,
    erasure_root: [u8; 32],
    shard_index: u16,
    expected_bundle_shard: Option<Vec<u8>>,
    peer: u16,
    trace: &Arc<Mutex<Trace>>,
    obs: &Arc<Mutex<ObsLog>>,
) -> Option<ShardServed> {
    let request = ShardRequest {
        erasure_root,
        shard_index,
    };
    let reply = exchange(connection, protocol, &request.encode(), peer, trace).await?;

    let mut served = ShardServed {
        protocol: protocol as u16,
        erasure_root,
        shard_index,
        bundle_shard: Vec::new(),
        expected_bundle_shard,
        segment_shards: Vec::new(),
        messages: 0,
        justification: Vec::new(),
        // Filled by the caller, which can reach the oracle; this module
        // deliberately cannot.
        justification_verified: None,
        justification_detail: None,
        refused: false,
    };
    let Exchange::Answered(messages) = reply else {
        served.refused = true;
        return Some(served);
    };
    // Recorded only once something came back. "Serves CE 137" logged for a
    // stream the node reset would say the opposite of what happened, and the
    // refusal already rides on the fact.
    record(
        obs,
        peer,
        if protocol == CE137 {
            ObsKind::ServesCe137
        } else {
            ObsKind::Other(SERVED_BUNDLE_SHARD)
        },
    );
    served.messages = messages.len();

    // Taken by position, and only where the position exists. CE 137 puts the
    // segment shards in the middle, so the justification is the second
    // message for CE 138 and the third for CE 137; reading it from the end
    // instead would quietly mistake a two-message CE 137 reply for a
    // complete one.
    let mut messages = messages.into_iter();
    served.bundle_shard = messages.next().unwrap_or_default();
    let justification = if protocol == CE137 {
        served.segment_shards = messages.next().unwrap_or_default();
        messages.next()
    } else {
        messages.next()
    };
    served.justification = justification.unwrap_or_default();
    Some(served)
}

/// Ask the NUT for segment shards over CE 139 or CE 140.
///
/// The slices come back concatenated in one message, with no boundary marked
/// and no index attached: `segment_slice_len` of the shard count says where
/// one ends, and position says which segment it is. CE 140 then sends one
/// further message per requested index, each a justification.
#[allow(clippy::too_many_arguments)]
pub async fn request_segment_shards(
    connection: &Conn,
    protocol: u8,
    erasure_root: [u8; 32],
    shard_index: u16,
    shard_count: u16,
    segment_indices: Vec<u16>,
    // Segments the package exports in total, which is the size of the tree
    // a justification proves against -- not the number asked for here.
    segment_count: u32,
    peer: u16,
    trace: &Arc<Mutex<Trace>>,
    obs: &Arc<Mutex<ObsLog>>,
) -> Option<SegmentShardsServed> {
    let request = SegmentShardRequest {
        erasure_root,
        shard_index,
        segment_indices: segment_indices.clone(),
    };
    let reply = exchange(connection, protocol, &request.encode(), peer, trace).await?;

    let mut served = SegmentShardsServed {
        protocol: protocol as u16,
        erasure_root,
        shard_index,
        requested: segment_indices,
        segment_count,
        shards: Vec::new(),
        justifications: Vec::new(),
        justifications_verified: Vec::new(),
        justification_details: Vec::new(),
        ragged: false,
        refused: false,
    };
    let Exchange::Answered(messages) = reply else {
        served.refused = true;
        return Some(served);
    };
    record(obs, peer, ObsKind::Other(SERVED_SEGMENT_SHARDS));

    let slice_len = jam_types::segment_slice_len(shard_count as usize);
    let mut messages = messages.into_iter();
    let data = messages.next().unwrap_or_default();
    if slice_len == 0 || !data.len().is_multiple_of(slice_len) {
        served.ragged = true;
        return Some(served);
    }
    served.shards = data.chunks(slice_len).map(<[u8]>::to_vec).collect();
    // CE 140's justifications follow, one message each. Kept as they
    // arrived: checking one needs the engine, and this module does not have
    // it.
    if protocol == CE140 {
        served.justifications = messages.collect();
    }
    Some(served)
}

/// Ask the NUT for whole imported segments over CE 148
/// (`simple.md:653-676`).
///
/// One request message, then two reply messages: the segments concatenated,
/// then one import proof per segment. Nothing in either says how long it
/// is, so what arrived is counted rather than trusted -- and the proofs are
/// kept as they came, because whether one proves anything is the engine's
/// answer and this module does not have it.
pub async fn request_segments(
    connection: &Conn,
    segments_root: [u8; 32],
    segment_indices: Vec<u16>,
    peer: u16,
    trace: &Arc<Mutex<Trace>>,
    obs: &Arc<Mutex<ObsLog>>,
) -> Option<SegmentsServed> {
    let request = SegmentRequest {
        segments_root,
        segment_indices: segment_indices.clone(),
    };
    let reply = exchange(connection, CE148, &request.encode(), peer, trace).await?;

    let mut served = SegmentsServed {
        segments_root,
        requested: segment_indices,
        segments: Vec::new(),
        proofs: Vec::new(),
        proofs_verified: Vec::new(),
        proof_details: Vec::new(),
        ragged: false,
        proofs_unreadable: false,
        messages: 0,
        refused: false,
    };
    let Exchange::Answered(messages) = reply else {
        served.refused = true;
        return Some(served);
    };
    record(obs, peer, ObsKind::Other(SERVED_SEGMENTS));
    served.messages = messages.len();

    let mut messages = messages.into_iter();
    let data = messages.next().unwrap_or_default();
    match SegmentResponse::decode_segments(&data, jam_types::SEGMENT_LEN) {
        Ok(segments) => served.segments = segments,
        Err(_) => {
            served.ragged = true;
            return Some(served);
        }
    }
    // The proof message, if it came at all. A reply that stopped after the
    // segments is short rather than unreadable, and the row that counts
    // messages is the one that says so.
    if let Some(proofs) = messages.next() {
        match SegmentResponse::decode_import_proofs(&proofs) {
            Ok(proofs) => served.proofs = proofs,
            Err(_) => served.proofs_unreadable = true,
        }
    }
    Some(served)
}

/// Take a once-per-run claim, if no validator has taken it yet.
///
/// Claimed before the request rather than after it, so two peers in the same
/// slot cannot both ask. The caller gives it back -- by writing `false` --
/// if the request never reached the node, because a claim spent on a dying
/// connection would otherwise cost the run the whole row.
fn claim_once(asked: &Arc<Mutex<bool>>) -> bool {
    let mut asked = lock(asked);
    if *asked {
        return false;
    }
    *asked = true;
    true
}

/// Take the exportless root, if the run has one and no validator has asked
/// for it yet.
fn claim_exportless(
    root: &Arc<Mutex<Option<[u8; 32]>>>,
    asked: &Arc<Mutex<bool>>,
) -> Option<[u8; 32]> {
    let root = (*lock(root))?;
    claim_once(asked).then_some(root)
}

/// An erasure root no guarantor produces, for the refusal control.
///
/// Not random: a run that asked for a different root each time would make a
/// refusal impossible to tell from a root that collided with a real bundle,
/// and this one is fixed so the request is the same question every run.
pub const UNHELD_ERASURE_ROOT: [u8; 32] = [0xd5; 32];

/// Ask the NUT for a whole work-package bundle over CE 147.
///
/// The auditor's request of a guarantor (`simple.md:585-598`). It lives
/// beside CE 137/138 because it shares their erasure root, their plan and
/// their exchange; what it is *for* is N5's, and `m2-scenario::scenarios::n5`
/// grades it.
///
/// The reply is one message and its whole payload is the bundle. Nothing
/// inside it says how long it is -- the frame already did -- so it is taken
/// by position rather than decoded through
/// [`jamnp_s::codec::ce137_148::BundleResponse`], whose SCALE encoding would
/// put a second length prefix in front of bytes that have one.
///
/// `nut_guaranteed` travels with the request because the answer cannot be
/// judged without it: a refusal is a defect for a bundle the node holds and
/// the correct answer for one it never had, and the two requests are
/// otherwise identical on the wire. `exports_nothing` travels with it for
/// the same reason -- whether the served bytes can be checked against the
/// root is a property of the package the root names, not of the reply.
#[allow(clippy::too_many_arguments)]
pub async fn request_bundle(
    connection: &Conn,
    erasure_root: [u8; 32],
    nut_guaranteed: bool,
    exports_nothing: bool,
    peer: u16,
    trace: &Arc<Mutex<Trace>>,
    obs: &Arc<Mutex<ObsLog>>,
) -> Option<BundleRequested> {
    let request = BundleRequest { erasure_root };
    let reply = exchange(connection, CE147, &request.encode(), peer, trace).await?;

    let mut requested = BundleRequested {
        peer,
        erasure_root,
        nut_guaranteed,
        exports_nothing,
        bundle: Vec::new(),
        refused: false,
        // Filled by the caller, which can reach the reference engine; this
        // module deliberately cannot.
        recoded_root: None,
    };
    let Exchange::Answered(messages) = reply else {
        requested.refused = true;
        return Some(requested);
    };
    record(obs, peer, ObsKind::Other(SERVED_BUNDLE));
    // The first message, and only the first: a guarantor sends the bundle
    // and finishes. Concatenating whatever followed would turn a node that
    // sent one message too many into a node that served a longer bundle,
    // and the erasure root would then fail for the wrong reason.
    requested.bundle = messages.into_iter().next().unwrap_or_default();
    Some(requested)
}

/// What came of a request: the messages that came back, or a refusal.
enum Exchange {
    /// Every message the node sent before the stream ended, in order.
    Answered(Vec<Vec<u8>>),
    Refused,
}

/// Open a stream, send one message, read the reply until the stream ends.
///
/// `None` only when the stream could not be opened at all, which is a
/// harness-side failure rather than anything the node did. A reset before any
/// reply is `Refused`, which is an answer and belongs in the facts; a reset
/// *after* some of it keeps what arrived, so the caller can say the reply was
/// short rather than that there was none.
async fn exchange(
    connection: &Conn,
    protocol: u8,
    message: &[u8],
    peer: u16,
    trace: &Arc<Mutex<Trace>>,
) -> Option<Exchange> {
    let (mut send, recv) = connection.open_bi().await.ok()?;
    let stream_id = send.id();
    let wire = frame(protocol, message);
    trace_record(peer, protocol, stream_id, &wire, trace, TraceDir::Rx);
    if send.write_all(&wire).await.is_err() {
        return Some(Exchange::Refused);
    }
    send.finish();

    // `with_kind`, not `new`: we opened the stream and wrote the kind byte
    // ourselves, so the node's replies are bare `[len][content]` messages. A
    // reader built for an accepted stream would take the first byte of the
    // length prefix for a kind and misread every reply that followed.
    let mut reader = StreamReader::with_kind(recv, protocol);
    let mut messages = Vec::new();
    // A clean end, or a reset: either way there is no more. Whether what
    // arrived is enough is the lane's question, not this one's.
    while let Ok(Some((_, content))) = reader.next().await {
        trace_record(peer, protocol, stream_id, &content, trace, TraceDir::Tx);
        messages.push(content);
    }
    if messages.is_empty() {
        return Some(Exchange::Refused);
    }
    Some(Exchange::Answered(messages))
}

/// What one emulated validator does about availability in a run.
///
/// The erasure root is not known when the run is planned: it is the one the
/// NUT published in a report it guaranteed, so it exists only once the node
/// has guaranteed something. The plan is therefore set mid-run, which is why
/// it travels on its own watch rather than with the rest.
#[derive(Clone, Debug)]
pub struct AvailPlan {
    /// The erasure root the NUT guaranteed. Its own: a root the harness
    /// guaranteed would be one the node is right to answer `NoData` for.
    pub erasure_root: [u8; 32],
    /// The segments root the NUT exported (`exports_root`), which is what a
    /// CE 148 request names.
    ///
    /// A different root from `erasure_root` and a different question: one
    /// asks for a coded shard of the bundle, the other for the whole
    /// segments the package exported. Both come off the same report.
    pub segments_root: [u8; 32],
    /// Shards the report declared it was coded into (`erasure_shards`).
    pub shard_count: u16,
    /// Segments the package exports in total.
    ///
    /// The size of the tree a segment justification proves against, which
    /// is not the number of segments a run asks for: those coincide only
    /// when a run asks for all of them (`findings.md` §26).
    pub segment_count: u32,
    /// Segment indices to ask for over CE 139 and CE 140.
    ///
    /// Empty where the package exported nothing, in which case those two
    /// protocols are not exercised rather than asked for segments that do
    /// not exist.
    pub segment_indices: Vec<u16>,
    /// First slot an assurance goes out for.
    pub honest_slot: u32,
    /// How many slots in a row to assure for, starting at `honest_slot`.
    ///
    /// A validator assures the head every slot, and an assurance can be
    /// carried in exactly one block -- the child of the block it anchors.
    /// Offering in a single slot would leave the inclusion rows exercised
    /// only if the node happened to author that one slot's child, which is
    /// about one slot in three.
    pub assurance_slots: u32,
    /// First slot whose offer is spoiled instead of honest.
    ///
    /// A boundary rather than one named slot. An assurance is carried in
    /// exactly one block -- the child of the block it anchors -- so a single
    /// spoiled offer is graded only if the node happens to author that one
    /// block, and the row asking whether invalid assurances are excluded
    /// would spend most runs unexercised.
    ///
    /// The two halves are kept apart because they must land on different
    /// blocks. A validator that sent an honest assurance and a spoiled one
    /// for the *same* anchor would have its second dropped as a duplicate,
    /// and the exclusion row would pass for a reason that has nothing to do
    /// with the assurance being invalid.
    pub spoiled_from: u32,
    /// Which validator index the NUT holds.
    ///
    /// Only the fault assignment uses it, and it needs it because the
    /// assurers are every validator *but* this one -- see [`spoil_for`].
    pub nut_index: u16,
}

/// Run one emulated validator's availability exchange against the NUT.
///
/// Four fetches for its own shard index, then an honest assurance, then a
/// spoiled one. Everything it learns goes into the shared records; nothing
/// here decides whether any of it was right.
#[allow(clippy::too_many_arguments)]
pub async fn drive_availability(
    connection: &Conn,
    peer: u16,
    plan: &AvailPlan,
    // Whether to fetch shards and segments, or go straight to assuring.
    // False on a reconnection: the fetches are a one-off per validator and
    // the node is right to refuse a repeat once the report has left the
    // core (`findings.md` §24).
    fetch_shards: bool,
    trace: &Arc<Mutex<Trace>>,
    obs: &Arc<Mutex<ObsLog>>,
    shards_served: &Arc<Mutex<Vec<ShardServed>>>,
    // CE 147: the bundle an auditor asks a guarantor for. N5's, not N4's,
    // and here because it shares the plan, the erasure root and the
    // exchange with the shard fetches above it.
    bundles_requested: &Arc<Mutex<Vec<BundleRequested>>>,
    // Whether this validator is the one asking for a root nobody
    // guaranteed. One per run: the refusal says the same thing whoever asks.
    // Claimed by the first validator to reach its one-off fetch, for the
    // same reason as `asked_exportless` below. An `Arc` rather than a
    // `bool` so the claim can be given back: a run on 2026-12-04 spent it
    // on a peer whose stream would not open, asked no one else, and the
    // refusal control reported itself unexercised for the whole run.
    asked_unknown: &Arc<Mutex<bool>>,
    // The erasure root of a package the NUT guaranteed that exported
    // nothing, once the run has one. Read every slot rather than taken from
    // the plan: the packages of that shape are submitted *after* the one
    // the plan is built from, so at planning time it does not exist yet and
    // a value captured then would always be absent (`findings.md` §50).
    exportless_root: &Arc<Mutex<Option<[u8; 32]>>>,
    // Claimed by the first validator to find a root there. One per run, for
    // the same reason as `asked_unknown`: the bytes code to the same root
    // whoever asked, so five identical rows would say no more than one.
    // The moment to claim it is not known until the root exists, which is
    // several slots into the run.
    asked_exportless: &Arc<Mutex<bool>>,
    segment_shards_served: &Arc<Mutex<Vec<SegmentShardsServed>>>,
    segments_served: &Arc<Mutex<Vec<SegmentsServed>>>,
    assurances_offered: &Arc<Mutex<Vec<AssuranceOffered>>>,
    // The last anchor each validator assured, shared across this peer's
    // connections. A peer can have two live ones -- dialled and accepted --
    // and both drive this loop; a `previous` local to each would put two
    // assurances from one validator under one anchor.
    last_assured: &Arc<Mutex<std::collections::HashMap<u16, [u8; 32]>>>,
    anchor_of: impl Fn() -> Option<[u8; 32]>,
    // The cores carrying a report right now, read every slot for the same
    // reason the anchor is: both are chain state. A core is engaged when a
    // block carries its guarantee and freed once the report is available,
    // so a set chosen when the plan was written is wrong for most of a run
    // -- and assuring a freed core cost a live node every authoring slot it
    // owned (`findings.md` §21).
    engaged_cores: impl Fn() -> Vec<u16>,
    // Hand an honest assurance to the reference chain as well as to the
    // node, so the blocks the harness authors carry it.
    //
    // Without this they carry none at all. A validator that assures and
    // then authors a block leaving its own assurance out is not a
    // validator, and five of the six here did exactly that: the only block
    // that could ever carry one of these was the NUT's own, which is one
    // slot in six. A report then becomes available only if the node's
    // authoring turn happens to land inside the five slots before it times
    // out on the core -- which is why one package per run accumulated and
    // a later one did not (`findings.md` §12, §31).
    //
    // Honest ones only. The spoiled half exists to be refused, and the
    // reference engine would refuse it too.
    pool: impl Fn(&jamnp_s::codec::ce141_145::Assurance, u16),
    // What this run has already made each validator do to the node, so the
    // serve rows are not asked to grade the consequences of it.
    serve_faults: &Arc<Mutex<ServeFaults>>,
) -> bool {
    // Its own index, because that is the shard a validator is entitled to:
    // `simple.md:523-556` is a validator fetching the piece it must assure.
    let shard_index = peer;

    // **Not from the peer this run told to lie.** `spoil_the_first_asker`
    // makes one validator serve the node a justification that will not
    // walk, and polkajam answers by closing that validator's connection --
    // which is the behaviour the CE 137 fetch row exists to reward. Asking
    // the same validator to be served *by* the node afterwards grades the
    // node on a relationship the harness deliberately broke.
    //
    // It did exactly that in `n4-ce141-1`: validator 1 lied at six seconds
    // in, the node closed the connection, and the harness got its own
    // request through only at 392 seconds of a 420-second run, over CE
    // 138, 139 and 140, and was answered by silence on all three. Four
    // Hard rows failed a node that had done the right thing twice
    // (`findings.md` §70).
    //
    // The other four validators ask, so the rows are still graded; a run
    // where every peer were spoiled would report them unexercised through
    // the controls they already have, which is the honest answer.
    let lied_to_the_node = fetch_shards && this_peer_lied_to_the_node(serve_faults, peer);
    if lied_to_the_node {
        eprintln!(
            "[availability] validator {peer} does not ask the NUT for shards: this run had \
             it serve a justification that will not walk, and a node that closed the \
             connection for it is not refusing to serve"
        );
    }
    let fetch_shards = fetch_shards && !lied_to_the_node;

    // Whether the fetches actually reached the node. A refusal counts --
    // that is an answer, and the serve rows grade it. What does not count
    // is a stream that never opened, which is a connection dying rather
    // than a node saying no, and the caller retries that on the next one.
    let mut reached = false;
    if fetch_shards {
        for protocol in [CE137, CE138] {
            if let Some(served) = request_shard(
                connection,
                protocol,
                plan.erasure_root,
                shard_index,
                // The lane leaves the byte comparison unmade: the harness did
                // not build this bundle, the node did, so it has nothing to
                // compare against. Predicting it would mean refining the
                // package a second time and calling the result authoritative.
                None,
                peer,
                trace,
                obs,
            )
            .await
            {
                reached = true;
                lock(shards_served).push(served);
            }
        }

        // CE 147 before the segments, and after the shards that prove the
        // node is serving at all. The bundle is the whole of what an
        // auditor needs; a node that serves shards but not bundles sends
        // every auditor of its reports down the reconstruction path
        // (`simple.md:589-590`).
        // Read off the plan rather than assumed. A run's plan is built from
        // a package that exports four segments on purpose, so in practice
        // this is false and the request feeds the serve row alone -- but
        // that is the runner's submission schedule talking, and the
        // condition that actually matters is whether anything was coded
        // beside the bundle.
        if let Some(requested) = request_bundle(
            connection,
            plan.erasure_root,
            true,
            plan.segment_count == 0,
            peer,
            trace,
            obs,
        )
        .await
        {
            reached = true;
            lock(bundles_requested).push(requested);
        }
        if claim_once(asked_unknown) {
            // A root no guarantor in this run produced. The node must refuse
            // it, and without that row "served the bundle" would pass for a
            // node that answers every request with bytes.
            // Not recodable whatever comes back: there is no package
            // behind this root, so there is no right answer in bytes to
            // check against. A node that answers anyway is caught by
            // `n5_refused_a_bundle_it_does_not_hold`, and letting it reach
            // the root row as well would cost that fault a second row.
            match request_bundle(
                connection,
                UNHELD_ERASURE_ROOT,
                false,
                false,
                peer,
                trace,
                obs,
            )
            .await
            {
                Some(requested) => lock(bundles_requested).push(requested),
                // Give the claim back. The stream never opened, which is
                // this connection dying rather than the node answering, and
                // a spent claim costs the run the whole control.
                None => *lock(asked_unknown) = false,
            }
        }

        if !plan.segment_indices.is_empty() {
            // The whole-segment shortcut first. A requester is meant to try CE
            // 148 and fall back to CE 139/140 (`simple.md:663`), and asking in
            // that order is also what lets the lane see a node that serves one
            // and not the other.
            if let Some(served) = request_segments(
                connection,
                plan.segments_root,
                plan.segment_indices.clone(),
                peer,
                trace,
                obs,
            )
            .await
            {
                lock(segments_served).push(served);
            }
            for protocol in [CE139, CE140] {
                if let Some(served) = request_segment_shards(
                    connection,
                    protocol,
                    plan.erasure_root,
                    shard_index,
                    plan.shard_count,
                    plan.segment_indices.clone(),
                    plan.segment_count,
                    peer,
                    trace,
                    obs,
                )
                .await
                {
                    lock(segment_shards_served).push(served);
                }
            }
        }
    }

    // One assurance per slot, which is what a validator does: it assures the
    // head, and the head moves every slot. The anchor is read at send time
    // rather than planned, because an assurance names the block it is about
    // and a hash chosen when the plan was written names a block several
    // slots old by then.
    let kind = spoil_for(peer, plan.nut_index);
    let mut last_engaged: Option<Vec<u16>> = None;
    for slot in plan.honest_slot..plan.honest_slot.saturating_add(plan.assurance_slots) {
        // A reconnection restarts this loop at the plan's first slot, which
        // is by then in the past: `sleep_until_lead` returns at once and the
        // offer would be recorded against a slot its anchor has nothing to
        // do with. The inclusion rows read `sent_in_slot`, so a stale one
        // makes them look at the wrong blocks.
        if slot < m2_reference::chain::wall_clock_slot() {
            continue;
        }
        sleep_until_lead(slot).await;
        // CE 147 again, for the one root whose answer can be checked rather
        // than only counted. The package the availability plan is built
        // from exports segments, so its erasure root cannot be recomputed
        // from the bundle alone; a package that exported nothing can be,
        // and the run submits two of those after it (`findings.md` §50).
        if let Some(root) = claim_exportless(exportless_root, asked_exportless) {
            match request_bundle(connection, root, true, true, peer, trace, obs).await {
                Some(requested) => lock(bundles_requested).push(requested),
                // The stream never opened, which is this connection dying
                // rather than the node answering. Give the claim back, or a
                // peer that lost its connection at the wrong moment costs
                // the run its only checkable bundle.
                None => *lock(asked_exportless) = false,
            }
        }
        // The anchor and the bitfield have to come from one view of the
        // chain, and two oracle calls are two views (`findings.md` §22).
        let Some((anchor, engaged)) = stable_anchor_and_cores(&anchor_of, &engaged_cores) else {
            continue;
        };
        // The head has not moved, so there is nothing new to assure. Sending
        // anyway would put two assurances from this validator under one
        // anchor -- and if one of them were the spoiled one, the two rows
        // would be judging the same block against opposite expectations.
        //
        // Checked and claimed under one lock, because this peer's other
        // connection may be in the same place at the same moment.
        {
            let mut held = lock(last_assured);
            if held.get(&peer) == Some(&anchor) {
                continue;
            }
            held.insert(peer, anchor);
        }

        // Said when it moves, because when it moves is the whole question.
        // The harness reads this a couple of seconds before the slot and
        // the node checks it when it authors; anything that frees a core in
        // between leaves a valid assurance looking invalid by the time it
        // is used, which is how a node loses a slot it owned to a peer
        // doing nothing wrong (`findings.md` §21, §22).
        if last_engaged.as_deref() != Some(&engaged[..]) {
            eprintln!(
                "[availability] validator {peer} sees cores {engaged:?} engaged at slot {slot}, \
                 was {last_engaged:?}"
            );
            last_engaged = Some(engaged.clone());
        }
        let (assurance, cores, fault) = if slot >= plan.spoiled_from {
            // `None` where this validator cannot pose its fault -- there is
            // no empty core to claim when every core carried a report.
            // Sending some other fault instead would mean the run graded a
            // different rule from the one it recorded.
            match spoil(peer, anchor, &engaged, kind) {
                Some((assurance, claimed)) => {
                    // Said, because a run that is deliberately misbehaving
                    // should say so in its own log. Without this a reader
                    // correlating the node's errors against the harness's
                    // output cannot tell an injected fault from an accident
                    // of the harness's own -- which is exactly the
                    // confusion `findings.md` §22 spent three sessions in.
                    eprintln!(
                        "[availability] validator {peer} sends a deliberately faulty assurance \
                         ({kind:?}) claiming cores {claimed:?} at slot {slot}"
                    );
                    (assurance, claimed, Some(kind))
                }
                None => continue,
            }
        } else {
            (
                m2_reference::assurance::sign_assurance(peer, anchor, &engaged),
                engaged,
                None,
            )
        };
        // After the send and off this task, because the wire has the
        // deadline. The node checks an assurance when it authors, a couple
        // of seconds from here, and the assurance rows grade what reached
        // it; the reference chain only needs this before it authors its
        // own next block, which is later still.
        //
        // Not conditional on the send. The assurance exists once this
        // validator has signed it, and whether the node's connection
        // happened to carry it is the node's side of the story.
        let sent = send_assurance(connection, &assurance, peer, trace, obs).await;
        if fault.is_none() {
            pool(&assurance, peer);
        }
        if sent {
            lock(assurances_offered).push(AssuranceOffered {
                validator: peer,
                anchor: assurance.anchor.0,
                cores,
                sent_in_slot: slot,
                included: false,
                had_opportunity: false,
                // Both resolved after the window, from the blocks the node
                // authored and the turns it did not take.
                cost_a_slot: None,
                fault,
            });
        }
    }
    reached
}

/// Read the chain head and the cores engaged *under that head*, as one
/// value.
///
/// An assurance is a claim about one block: its anchor names the block and
/// its bitfield claims cores that block has engaged. The node enforces
/// exactly that — it takes only assurances anchored at its parent
/// (`chain/authoring/mod.rs:327`) and refuses the whole block if any
/// claimed core is not engaged in that parent's state
/// (`chain/exec/assurances.rs:63`, `CoreNotEngaged`). An assurance whose
/// two halves came from different blocks is therefore not merely imprecise,
/// it is **invalid**, and it costs the node the slot.
///
/// The harness read them with two oracle calls, which is two views: the
/// reference chain can import a block in between. A run showed the cost
/// plainly — at one slot validators 0 and 4 claimed core 1 while 2, 3 and 5
/// still claimed core 0, for the same slot, because their reads landed
/// either side of the same transition (`findings.md` §22).
///
/// Read-check-reread rather than a new oracle message: if the head is the
/// same before and after, it did not move across the cores read, so the two
/// belong together. That is provable from what the oracle already offers
/// and needs no rebuild of it.
///
/// `None` when the head keeps moving, which is the honest answer — this
/// validator skips the slot rather than sending a pair it cannot vouch for.
/// A skipped assurance costs coverage; an inconsistent one costs the node a
/// block and then gets recorded as the node's fault.
fn stable_anchor_and_cores(
    anchor_of: &impl Fn() -> Option<[u8; 32]>,
    engaged_cores: &impl Fn() -> Vec<u16>,
) -> Option<([u8; 32], Vec<u16>)> {
    for _ in 0..STABLE_READ_ATTEMPTS {
        let before = anchor_of()?;
        let engaged = engaged_cores();
        if anchor_of()? == before {
            return Some((before, engaged));
        }
    }
    None
}

/// How many times to retry the read above before giving the slot up.
///
/// Three, because the head moves once a slot and the three reads take
/// microseconds: landing on a boundary twice running is already unlikely
/// and three times is not worth waiting out.
const STABLE_READ_ATTEMPTS: usize = 3;

/// Which fault this validator poses.
///
/// By the validator's place among the *assurers* -- every validator but the
/// NUT -- rather than by its own index. Assigned rather than drawn at
/// random, so the same validator poses the same fault on every run against
/// the same node and a failing row is reproducible.
///
/// Ranking rather than `peer % 4` is not a flourish. With six validators and
/// four faults there is no assignment by index alone that poses all four
/// whichever index the node holds: a fault given to one validator is lost on
/// the run where that validator *is* the node, so each fault needs two
/// validators, and four faults need eight places in a set of six. With three
/// faults it fit exactly, six places for six, which is why this was
/// `peer % 3` and correct until a fourth fault arrived. Ranking skips the
/// node instead, and the arithmetic stops depending on where it sits -- live
/// runs put it at index 5, the N4 simulations at index 2, and before this
/// the simulations quietly stopped posing `EmptyCore`.
fn spoil_for(peer: u16, nut: u16) -> AssuranceFaultKind {
    let rank = if peer > nut { peer - 1 } else { peer };
    match rank % 4 {
        0 => AssuranceFaultKind::WrongAnchor,
        1 => AssuranceFaultKind::BadSignature,
        2 => AssuranceFaultKind::EmptyCore,
        _ => AssuranceFaultKind::PaddingBit,
    }
}

/// Build an assurance that is wrong in exactly one way.
///
/// Each fault is posed at the level it belongs to: a wrong anchor is signed
/// genuinely over a block that does not exist, a bad signature is a genuine
/// statement signed by someone else, an empty core is a genuine signature
/// over a claim about a core carrying nothing, and a padding bit is wrong in
/// the bytes before anything they decode to is looked at. A node that
/// catches one and not another is a node with a specific hole, which is what
/// the lane grades them separately for.
fn spoil(
    peer: u16,
    anchor: [u8; 32],
    cores: &[u16],
    kind: AssuranceFaultKind,
) -> Option<(Assurance, Vec<u16>)> {
    match kind {
        AssuranceFaultKind::WrongAnchor => {
            // A hash nothing hashes to: the block it names was never
            // authored, so there is nothing to assure. The signature over it
            // is genuine, so a node that lets this through is not checking
            // anchors at all.
            let mut absent = anchor;
            absent[0] ^= 0xff;
            Some((
                m2_reference::assurance::sign_assurance(peer, absent, cores),
                cores.to_vec(),
            ))
        }
        AssuranceFaultKind::BadSignature => {
            // Signed by the next validator along and sent as this one. CE
            // 141 carries no validator index -- the node reads it off the
            // connection -- so the statement is sound and only the hand that
            // signed it is wrong.
            Some((
                m2_reference::assurance::sign_assurance(peer.wrapping_add(1), anchor, cores),
                cores.to_vec(),
            ))
        }
        AssuranceFaultKind::EmptyCore => {
            // A core the harness knows carried no report, signed properly,
            // so only the claim is false. Where every core carried one there
            // is no such claim to make, and posing some other fault instead
            // would grade a different rule from the one recorded.
            let empty = (0..jam_types::core_count()).find(|core| !cores.contains(core))?;
            let claimed = vec![empty];
            Some((
                m2_reference::assurance::sign_assurance(peer, anchor, &claimed),
                claimed,
            ))
        }
        AssuranceFaultKind::PaddingBit => {
            // Set in the wire bytes after signing, because it cannot be set
            // before: the engine's bitfield type has no bit past the last
            // core to set, and the statement the signature covers is formed
            // from that type. So the signature is genuine over the claim
            // without the bit -- which is the whole discrimination. A node
            // that masks the spare bits off rebuilds exactly that statement,
            // verifies the signature and accepts; only a node that refuses
            // the bytes refuses this at all. Posing it as a bad signature
            // instead would grade a rule the lane already grades.
            let active = jam_types::core_count();
            let width = m2_reference::assurance::bitfield_len() as u16 * 8;
            // None where the cores fill the bytes exactly: there is no spare
            // bit to set, and spoiling some other way would quietly grade a
            // different rule from the one recorded.
            if active >= width {
                return None;
            }
            let mut assurance = m2_reference::assurance::sign_assurance(peer, anchor, cores);
            assurance.bitfield[active as usize / 8] |= 1 << (active % 8);
            Some((assurance, cores.to_vec()))
        }
    }
}

/// Wait until an assurance for `slot` is due: the lead `simple.md:682-683`
/// asks for, before the slot begins.
///
/// Sent then rather than at the slot's start because that is when the anchor
/// is right. The block to assure is the head at that instant, which is the
/// parent of the block about to be authored -- and an assurance anchored at
/// anything but that block's parent cannot be carried in it at all.
async fn sleep_until_lead(slot: u32) {
    let target_ms = crate::emu::slot_start_ms(slot)
        .saturating_sub(m2_scenario::scenarios::n4::ASSURANCE_LEAD_MS as u64);
    loop {
        let now = wall_ts();
        if now >= target_ms {
            return;
        }
        jamnp_s::clock::current()
            .sleep(std::time::Duration::from_millis(target_ms - now))
            .await;
    }
}

/// Turn the assurances the node sent into the lane's facts.
///
/// The blocks the node could have been assuring and the cores that carried
/// reports come from the run; this only pairs them with what arrived.
pub fn assurances_for_lane(
    raw: &[RawAssurance],
    nut_index: u16,
    known_anchors: &[[u8; 32]],
    reported_cores: &[u16],
    slot_start_ms: impl Fn(u64) -> i64,
) -> Vec<AssuranceSeen> {
    raw.iter()
        .map(|entry| {
            let fault = m2_reference::assurance::check_assurance(
                &entry.assurance,
                nut_index,
                known_anchors,
            )
            .err()
            .map(|fault| format!("{fault:?}"));
            AssuranceSeen {
                from: entry.peer,
                anchor: entry.assurance.anchor.0,
                cores: m2_reference::assurance::assured_cores(&entry.assurance),
                fault,
                lead_ms: slot_start_ms(entry.at_wall_ms),
                reported_cores: reported_cores.to_vec(),
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Serving shards: the other direction.
//
// Everything above asks the NUT for shards and records what came back. What
// follows answers the NUT when *it* asks, which until 2026-12-12 nothing in
// this emulator did: `handle_stream` had no arm for CE 137, 138, 139 or 140,
// so a node doing exactly what `simple.md:523-556` asks of an assurer had its
// stream reset and the run recorded a node that never asked. The same defect
// CE 145 and CE 147 each had, and the same fix (`findings.md` §51, §55).
//
// The shards are the engine's, through `make_available`. A harness that coded
// its own would be serving a node a second implementation of Reed-Solomon and
// then grading it for disagreeing.
// ---------------------------------------------------------------------------

/// Shards the harness holds under one erasure root, ready to serve.
///
/// Built from a bundle the *reference* guaranteed, not one the NUT did: the
/// root has to be one the node will ask about, and the only roots the
/// harness can produce shards for are its own. The distributed report's
/// package exports nothing, so `make_available` over an empty segment set
/// reproduces the root that report declares -- the same property N5's CE 147
/// bundle row rests on (`findings.md` §50).
#[derive(Clone, Debug)]
pub struct ServableShards {
    pub erasure_root: [u8; 32],
    pub shards: m2_reference::availability::AvailableShards,
    /// How many segments were coded, which is what fixes the slice
    /// boundaries inside each row.
    ///
    /// Zero where the package exported nothing, and then CE 139/140 have
    /// nothing to serve under this root -- correctly, since there are no
    /// slices to ask for.
    pub segment_count: usize,
}

/// Answer a CE 137 or CE 138 request from the NUT (`simple.md:523-583`).
///
/// CE 137 owes three messages -- bundle shard, segment shards, justification
/// -- and CE 138 owes two, the segment shards left out and the justification
/// carrying the segment-shard root instead (`:566-568`). Nothing in the
/// reply says how long any of it is, so the lengths the stream already
/// carries are the whole framing.
///
/// `fault` spoils the reply, and is chosen by the caller per peer so that a
/// node asking the same validator twice gets the same answer twice. A fault
/// that moved between retries would make "it tried another guarantor" and
/// "it tried again and got lucky" indistinguishable.
#[allow(clippy::too_many_arguments)]
pub async fn handle_inbound_shard_request(
    kind: u8,
    content: &[u8],
    send: &mut jamnp_s::transport::SendHalf,
    peer: u16,
    at_wall_ms: u64,
    obs: &Mutex<ObsLog>,
    asked: &Mutex<Vec<ShardAsked>>,
    servable: &Mutex<Vec<ServableShards>>,
    fault: Option<ShardServeFault>,
    trace: &Mutex<Trace>,
) {
    let protocol = if kind == CE137 { 137 } else { 138 };
    let mut input = content;
    let Ok(request) = ShardRequest::decode(&mut input) else {
        record(obs, peer, ObsKind::Other(NUT_SENT_BAD_SHARD_REQUEST));
        return;
    };
    if !input.is_empty() {
        record(obs, peer, ObsKind::Other(NUT_SENT_BAD_SHARD_REQUEST));
        return;
    }
    record(obs, peer, ObsKind::Other(NUT_SENT_SHARD_REQUEST));

    // Out of the lock before the first await. A guard held across one makes
    // the whole task unsendable, and a shard is a few kilobytes.
    let reply = shard_reply(servable, &request, kind, fault);
    lock(asked).push(ShardAsked {
        peer,
        at_wall_ms,
        protocol,
        erasure_root: request.erasure_root,
        shard_index: request.shard_index,
        served: reply.is_some(),
        fault: reply.as_ref().and(fault),
    });
    let Some(messages) = reply else {
        // A reset, not a clean close: that is how a node with no such root
        // says so, and a clean empty reply would say it had one and served
        // nothing.
        record(obs, peer, ObsKind::Other(EMU_REFUSED_SHARD));
        send.reset(NO_SUCH_SHARD);
        return;
    };
    record(obs, peer, ObsKind::Other(EMU_SERVED_SHARD));
    eprintln!(
        "[availability] validator {peer} served the NUT shard {} of root {} over CE {protocol}{}",
        request.shard_index,
        hex8(&request.erasure_root),
        match fault {
            Some(ShardServeFault::WrongBytes) => ", with another validator's shard",
            Some(ShardServeFault::BadJustification) => ", with a justification that will not walk",
            None => "",
        }
    );
    for message in &messages {
        // Traced per message, because the shape of the reply *is* the
        // protocol: nothing in a CE 137 reply says how long any of it is,
        // and a reader working out why a node refused one needs the
        // boundaries the stream carried, not the bytes run together. The
        // run that caught §64 was read out of exactly this.
        trace_record(peer, kind, send.id(), message, trace, TraceDir::Rx);
        if send.write_all(&frame_message(message)).await.is_err() {
            return;
        }
    }
    send.finish();
}

/// The messages a CE 137/138 reply owes, or `None` where the harness holds
/// nothing under that root and index.
///
/// Split out so the lock is taken and dropped in one place, and so the reply
/// shape is testable without a socket.
fn shard_reply(
    servable: &Mutex<Vec<ServableShards>>,
    request: &ShardRequest,
    kind: u8,
    fault: Option<ShardServeFault>,
) -> Option<Vec<Vec<u8>>> {
    let held = lock(servable);
    let held = held
        .iter()
        .find(|s| s.erasure_root == request.erasure_root)?;
    let index = request.shard_index as usize;
    let bundle_shards = &held.shards.bundle_shards;
    if index >= bundle_shards.len() {
        return None;
    }
    let bundle_shard = match fault {
        // The next validator's shard: a genuine shard of the same length
        // under the same root, so only the justification can tell them
        // apart. A random blob would be caught by a node that checks
        // nothing but the length.
        Some(ShardServeFault::WrongBytes) => {
            bundle_shards[(index + 1) % bundle_shards.len()].clone()
        }
        _ => bundle_shards[index].clone(),
    };
    let mut justification = if kind == CE137 {
        held.shards.shard_justifications.get(index)?.clone()
    } else {
        held.shards.audit_justifications.get(index)?.clone()
    };
    if fault == Some(ShardServeFault::BadJustification) && justification.len() > 1 {
        // A byte inside the first element's hash, not its discriminator, so
        // the message still parses as a run of elements and the *proof* is
        // what fails. Corrupting the discriminator would be a codec fault,
        // which is a different row.
        justification[1] ^= 0xff;
    }
    let mut messages = vec![bundle_shard];
    if kind == CE137 {
        // `[Segment Shard]` with the same index: this validator's slice of
        // every exported segment, concatenated. Empty where the package
        // exported nothing, which is a message of no bytes and not a
        // message left out -- CE 137 owes three either way.
        messages.push(
            held.shards
                .segment_shards
                .get(index)
                .cloned()
                .unwrap_or_default(),
        );
    }
    messages.push(justification);
    Some(messages)
}

/// Answer a CE 139 or CE 140 request from the NUT (`simple.md:600-651`).
///
/// One message of slices either way, and CE 140 adds a justification per
/// index asked for. The two are a sequence rather than a choice: `:628-633`
/// has a node try 139 and fall back to 140 when what came back does not hold
/// together, which is the fault [`SegmentServeFault::CorruptSlice`] poses.
#[allow(clippy::too_many_arguments)]
pub async fn handle_inbound_segment_shard_request(
    kind: u8,
    content: &[u8],
    send: &mut jamnp_s::transport::SendHalf,
    peer: u16,
    at_wall_ms: u64,
    obs: &Mutex<ObsLog>,
    asked: &Mutex<Vec<SegmentShardsAsked>>,
    servable: &Mutex<Vec<ServableShards>>,
    fault: Option<SegmentServeFault>,
    trace: &Mutex<Trace>,
) {
    let protocol = if kind == CE139 { 139 } else { 140 };
    let mut input = content;
    let Ok(request) = SegmentShardRequest::decode(&mut input) else {
        record(
            obs,
            peer,
            ObsKind::Other(NUT_SENT_BAD_SEGMENT_SHARD_REQUEST),
        );
        return;
    };
    if !input.is_empty() {
        record(
            obs,
            peer,
            ObsKind::Other(NUT_SENT_BAD_SEGMENT_SHARD_REQUEST),
        );
        return;
    }
    record(obs, peer, ObsKind::Other(NUT_SENT_SEGMENT_SHARD_REQUEST));

    // Over the limit is a refusal, not a short reply: `:645-647` caps a
    // request at `MAX_SEGMENT_SHARDS_PER_REQUEST` indices, and serving a
    // prefix of an oversized ask would answer a question nobody is allowed
    // to put.
    let reply = request
        .validate_shard_count()
        .then(|| segment_shard_reply(servable, &request, kind, fault))
        .flatten();
    lock(asked).push(SegmentShardsAsked {
        peer,
        at_wall_ms,
        protocol,
        erasure_root: request.erasure_root,
        shard_index: request.shard_index,
        segment_indices: request.segment_indices.clone(),
        served: reply.is_some(),
        fault: reply.as_ref().and(fault),
    });
    let Some(messages) = reply else {
        record(obs, peer, ObsKind::Other(EMU_REFUSED_SEGMENT_SHARDS));
        send.reset(NO_SUCH_SHARD);
        return;
    };
    record(obs, peer, ObsKind::Other(EMU_SERVED_SEGMENT_SHARDS));
    eprintln!(
        "[availability] validator {peer} served the NUT segment shard(s) {:?} of root {} over \
         CE {protocol}{}",
        request.segment_indices,
        hex8(&request.erasure_root),
        match fault {
            Some(SegmentServeFault::CorruptSlice) => ", with one slice that is not its coding",
            None => "",
        }
    );
    for message in &messages {
        trace_record(peer, kind, send.id(), message, trace, TraceDir::Rx);
        if send.write_all(&frame_message(message)).await.is_err() {
            return;
        }
    }
    send.finish();
}

/// The messages a CE 139/140 reply owes, or `None` where the harness holds
/// no such row or was asked for a slice outside it.
fn segment_shard_reply(
    servable: &Mutex<Vec<ServableShards>>,
    request: &SegmentShardRequest,
    kind: u8,
    fault: Option<SegmentServeFault>,
) -> Option<Vec<Vec<u8>>> {
    let held = lock(servable);
    let held = held
        .iter()
        .find(|s| s.erasure_root == request.erasure_root)?;
    let index = request.shard_index as usize;
    let row = held.shards.segment_shards.get(index)?;
    // A row is every segment's slice concatenated, and nothing in it marks
    // the boundaries: the count that was coded is what cuts it. A package
    // that exported nothing has no slices, and asking for one is asking for
    // bytes that do not exist.
    if held.segment_count == 0 {
        return None;
    }
    let slice_len = row.len() / held.segment_count;
    if slice_len == 0 {
        return None;
    }
    let mut slices = Vec::with_capacity(slice_len * request.segment_indices.len());
    for segment in &request.segment_indices {
        let at = *segment as usize * slice_len;
        slices.extend_from_slice(row.get(at..at + slice_len)?);
    }
    if fault == Some(SegmentServeFault::CorruptSlice) && !slices.is_empty() {
        // One byte of the first slice, leaving the reply the right length
        // and a whole number of slices. A short or ragged reply is a
        // disagreement about the shape; this is a slice that is the right
        // shape and not its coding, which is the only thing three shards
        // reconstructing can disagree about.
        slices[0] ^= 0xff;
    }
    let mut messages = vec![slices];
    if kind == CE140 {
        // One justification per index asked for, in the order asked. The
        // reply carries no indices of its own, so position is the only thing
        // tying a proof to its segment.
        for segment in &request.segment_indices {
            messages.push(
                held.shards
                    .segment_justifications
                    .get(index)?
                    .get(*segment as usize)?
                    .clone(),
            );
        }
    }
    Some(messages)
}

/// The code an availability request naming a root the harness does not hold
/// is reset with.
///
/// Distinct from the emulator's refusal code for a stream kind it does not
/// serve: this one says "that root, not that protocol", and a node reading
/// the two as one would learn nothing from either.
const NO_SUCH_SHARD: u32 = 2;

/// First four bytes of a hash, for a message a reader has to scan.
fn hex8(bytes: &[u8; 32]) -> String {
    bytes.iter().take(4).map(|b| format!("{b:02x}")).collect()
}

/// Hold the shards of a report the harness distributed, so the NUT can fetch
/// them over CE 137/138.
///
/// An assurer cannot assure a core until it holds its own shard of the
/// bundle, and the only place it can get one for a report the *reference*
/// guaranteed is a reference validator. Without this the node asks, the
/// harness holds nothing, and the fetch is refused -- which grades as a
/// node that never asked.
///
/// **The root is checked, not assumed.** `make_available` reproduces the
/// root the report declares only because the distributed package exports
/// nothing, which makes the erasure root the bundle's shards alone
/// (`findings.md` §50). That is a property of today's `distributed_item`,
/// not a law: an item that grew an export would quietly start serving
/// shards under a root no report names, and every fetch would be refused
/// for a reason nothing in the run said out loud. So the roots are compared
/// and a mismatch holds nothing and says why.
pub fn hold_report_shards(
    ref_chain: &m2_reference::chain::RefChain,
    servable: &Mutex<Vec<ServableShards>>,
    roots: &Mutex<Vec<HarnessRoot>>,
    faults: &Mutex<ServeFaults>,
    plan: &m2_reference::reports::ScheduledReport,
) {
    if lock(servable)
        .iter()
        .any(|s| s.erasure_root == plan.erasure_root)
    {
        return;
    }
    // The count the package was really coded into, read off the report the
    // harness composed rather than taken from the validator count. The two
    // agree today; a run that assumed so would be coding against its own
    // arithmetic, which is the mistake `proxy_index` already made here once.
    let mut input: &[u8] = &plan.report_wire;
    let Ok(report) = <jam_std_common::WorkReport as Decode>::decode(&mut input) else {
        eprintln!(
            "[availability] the distributed report would not decode, so the harness holds no \
             shards of it: the NUT's CE 137 fetches will be refused"
        );
        return;
    };
    let shard_count = report.package_spec.erasure_shards;
    let shards = match m2_reference::availability::make_available(
        ref_chain.oracle(),
        plan.bundle.clone(),
        plan.segments.clone(),
        shard_count,
    ) {
        Ok(shards) => shards,
        Err(e) => {
            eprintln!(
                "[availability] the harness could not code the report it distributed, so it holds \
                 no shards of it: {e}"
            );
            return;
        }
    };
    if shards.erasure_root != plan.erasure_root {
        eprintln!(
            "[availability] the harness coded the distributed bundle to root {} but the report \
             declares {}, so it holds nothing: serving shards under a root no report names \
             would fail every fetch for a reason the run never stated. The two agree only \
             when the harness codes with the segments the engine really exported, which is \
             `findings.md` §50",
            hex8(&shards.erasure_root),
            hex8(&plan.erasure_root),
        );
        return;
    }
    eprintln!(
        "[availability] the harness holds {} shard(s) of root {}: the NUT can fetch its own and \
         assure core {}",
        shards.bundle_shards.len(),
        hex8(&plan.erasure_root),
        plan.core,
    );
    // Before `shards` is moved into the servable set: `D(v)` for this
    // coding, which the row that grades the node's fetch needs and nothing
    // on the serve side reads.
    let recovery_threshold = shards.recovery_threshold;
    // Which validator holds which shard index of this core, from the engine.
    //
    // `shard_count` stands in for the validator count, and the two are the
    // same number by construction rather than by luck: one shard per
    // validator is what makes availability work, and `our_shard_index`
    // divides the shard space by `recovery_threshold(num_vals)` -- so a
    // report coded into a different number of shards than there are
    // validators would already be unservable before any row read this. If
    // that ever stops holding, this is the line that silently maps the
    // wrong rotation, and nothing downstream would say so.
    //
    // An empty answer leaves the rows that read it saying the run could not
    // tell rather than failing the node (`findings.md` §64).
    let shard_indices =
        match m2_reference::availability::shard_indices(ref_chain.oracle(), shard_count, plan.core)
        {
            Ok(indices) => indices,
            Err(e) => {
                eprintln!(
                "[availability] the oracle would not say which shard index each validator holds \
                 of core {}, so the fetch rows cannot grade the index the NUT asks for: {e}",
                plan.core,
            );
                Vec::new()
            }
        };
    lock(servable).push(ServableShards {
        erasure_root: plan.erasure_root,
        shards,
        // Every segment coded under this root, proof pages included, which
        // is what cuts a shard row into slices: a row is each segment's
        // slice concatenated and nothing in it marks the boundaries.
        //
        // Hard-coded `0` until 2026-12-13, with a comment saying the
        // distributed package exported nothing. That stopped being true
        // the moment `distributed_item` began exporting, earlier the same
        // day, and the zero was left behind -- so `segment_shard_reply`
        // took its "no exports, no slices" exit and reset every CE 139/140
        // request. The node asked all five validators for segment 0 and
        // its proof page and was refused five times, and the fetch row
        // graded what it saw of a node the harness had just broken.
        //
        // `plan.segments.len()`, not `exports_count`: the proof pages
        // travel under the same root and the node asks for them by index
        // -- the live request was `[0, 4]` for a package exporting four.
        // `findings.md` §69.
        segment_count: plan.segments.len(),
    });
    // Recorded here because this is where the facts are: the cohort, the
    // core and the moment the report went out all come off the plan that
    // was just sent. A lane that reconstructed them from the node's traffic
    // would be grading the node against an inference drawn from the node.
    lock(roots).push(HarnessRoot {
        erasure_root: plan.erasure_root,
        cohort: plan.cohort.clone(),
        core: plan.core,
        distributed_at_wall_ms: wall_ts(),
        recovery_threshold,
        shard_indices,
    });
    *lock(faults) = spoil_the_cohort(&plan.cohort);
}

/// Which of a report's guarantors answer a shard request badly.
///
/// DESIGN §11 pairs the CE 137 fetch row with two faults -- a wrong shard
/// and a justification that will not walk -- and what they grade is
/// `simple.md:530-543`'s *"tries another guarantor"*. Posing them is what
/// makes the row's index check mean anything: a run distributes one report,
/// a node that is answered honestly asks once, and one index is trivially
/// one index.
///
/// **The last guarantor is always honest.** The point is to make the node
/// work for its shard, not to make availability impossible: with every
/// guarantor lying the node cannot verify a shard from anyone, does not
/// assure the core, and the row would be grading a run the harness broke
/// rather than a node that gave up. One honest guarantor leaves a node that
/// behaves correctly able to finish, and leaves a node that asks once and
/// stops visibly short.
///
/// A cohort of one is left alone for the same reason: spoiling it would
/// leave nowhere to turn.
/// Whether this run has already had `peer` serve the node a bad reply.
///
/// Split out so it can be tested without driving a connection: the
/// question is about the fault table alone, and the table is written by
/// whichever guarantor the node asked first.
fn this_peer_lied_to_the_node(faults: &Mutex<ServeFaults>, peer: u16) -> bool {
    lock(faults)
        .shard
        .iter()
        .any(|(validator, _)| *validator == peer)
}

fn spoil_the_cohort(cohort: &[u16]) -> ServeFaults {
    ServeFaults {
        shard: Vec::new(),
        // CE 139/140 are untouched. The distributed package exports
        // nothing, so there are no slices to serve under this root and no
        // reply to spoil.
        segment: Vec::new(),
        // A cohort of one is left alone: spoiling it would leave the node
        // nowhere to turn, and the row would be grading the harness's own
        // sabotage rather than a node that gave up.
        spoil_the_first_asker: cohort.len() > 1,
    }
}

/// Which emulated validators spoil the shards they serve.
///
/// Empty serves every request honestly, and that is the default: a run
/// spoils a reply only where a lane row grades what the node does about it.
/// A serve path that started posing faults before the rows existed would
/// cost the node its availability -- an assurer that cannot verify its shard
/// does not assure the core -- and the inclusion rows that already pass
/// would start failing with nothing to show for it.
///
/// By validator rather than by request, so a node asking the same guarantor
/// twice gets the same answer twice. A fault that moved between retries
/// would make "it tried another guarantor" and "it tried again and got
/// lucky" indistinguishable, which is the one thing the CE 137 fetch row is
/// for.
#[derive(Clone, Debug, Default)]
pub struct ServeFaults {
    /// How each named validator spoils a CE 137/138 reply.
    pub shard: Vec<(u16, ShardServeFault)>,
    /// How each named validator spoils a CE 139/140 reply.
    pub segment: Vec<(u16, SegmentServeFault)>,
    /// Spoil whichever guarantor the node asks **first**, and only that
    /// one, for the rest of the run.
    ///
    /// Naming the liars up front and letting the node choose made the row a
    /// coin flip: a cohort of three with two liars leaves the node asking an
    /// honest guarantor first about one run in three, and in `n4-fault-2` it
    /// did exactly that -- the fault never fired and the retry row reported
    /// itself absent. Which is honest, and useless.
    ///
    /// Resolving the liar from who asks first poses the fault every run
    /// while keeping the property the row depends on: once chosen, that
    /// validator lies for the rest of the run, so a node that re-asks *it*
    /// is told the same thing again and cannot be confused with a node that
    /// turned to someone else. Every other guarantor stays honest, so a node
    /// that does turn can still finish.
    pub spoil_the_first_asker: bool,
}

/// How `peer` spoils a CE 137/138 reply, if it does.
///
/// Takes the lock to *write* under [`ServeFaults::spoil_the_first_asker`]:
/// the first guarantor to ask becomes the liar and is recorded, so every
/// later request -- from it or from anyone else -- reads the same answer.
pub fn shard_fault_for(faults: &Mutex<ServeFaults>, peer: u16) -> Option<ShardServeFault> {
    let mut faults = lock(faults);
    if let Some((_, kind)) = faults.shard.iter().find(|(v, _)| *v == peer) {
        return Some(*kind);
    }
    if !faults.spoil_the_first_asker || !faults.shard.is_empty() {
        return None;
    }
    // Both faults get posed across a rotation, and which one this validator
    // poses is fixed by its index rather than chosen at random: a run that
    // cannot be repeated cannot be bisected.
    let kind = if peer % 2 == 0 {
        ShardServeFault::WrongBytes
    } else {
        ShardServeFault::BadJustification
    };
    faults.shard.push((peer, kind));
    Some(kind)
}

/// How `peer` spoils a CE 139/140 reply, if it does.
pub fn segment_fault_for(faults: &Mutex<ServeFaults>, peer: u16) -> Option<SegmentServeFault> {
    lock(faults)
        .segment
        .iter()
        .find(|(v, _)| *v == peer)
        .map(|(_, f)| *f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use m2_scenario::dsl::ObsLog;

    fn tiny() {
        jam_types::ProtocolParameters::tiny()
            .apply()
            .expect("the tiny parameters are valid");
    }

    /// The padding-bit fault sets a bit the format does not define, and
    /// changes nothing else.
    ///
    /// Posed against `check_assurance`, which is the harness's own reader
    /// and refuses the bit separately from everything else. If this ever
    /// came back `BadSignature` the fault would be grading the wrong rule.
    #[test]
    fn the_padding_bit_fault_sets_a_bit_past_the_last_core() {
        tiny();
        let anchor = [0x11; 32];
        let (spoiled, claimed) =
            spoil(2, anchor, &[0], AssuranceFaultKind::PaddingBit).expect("tiny leaves spare bits");

        assert_eq!(claimed, vec![0], "the claim itself must be untouched");

        let active = jam_types::core_count();
        let bit = spoiled.bitfield[active as usize / 8] & (1 << (active % 8));
        assert_ne!(bit, 0, "the first spare bit must be set");
        assert_eq!(
            spoiled.bitfield.len(),
            m2_reference::assurance::bitfield_len(),
            "the width must not change; a short bitfield is a different fault"
        );

        assert_eq!(
            m2_reference::assurance::check_assurance(&spoiled, 2, &[anchor]),
            Err(m2_reference::assurance::AssuranceFault::BitBeyondCores {
                bit: active,
                cores: active,
            }),
            "the fault must be refused as a bit past the cores, not as anything else"
        );
    }

    /// Masking the spare bit off leaves an assurance that verifies.
    ///
    /// This is what makes the row discriminating rather than decorative: a
    /// node lenient enough to ignore the bit finds a genuine signature over
    /// a true claim underneath and has every reason to accept. Only a node
    /// that refuses the bytes refuses this.
    #[test]
    fn masking_the_padding_bit_leaves_a_valid_assurance() {
        tiny();
        let anchor = [0x11; 32];
        let (mut spoiled, _) =
            spoil(3, anchor, &[0], AssuranceFaultKind::PaddingBit).expect("tiny leaves spare bits");

        let honest = m2_reference::assurance::sign_assurance(3, anchor, &[0]);
        assert_ne!(
            spoiled.bitfield, honest.bitfield,
            "the spoiled bytes must differ from the honest ones"
        );

        let active = jam_types::core_count();
        spoiled.bitfield[active as usize / 8] &= !(1 << (active % 8));
        assert_eq!(
            spoiled.bitfield, honest.bitfield,
            "masking the spare bit must give back exactly the honest bytes"
        );
        assert_eq!(
            m2_reference::assurance::check_assurance(&spoiled, 3, &[anchor]),
            Ok(()),
            "with the bit masked the assurance must be entirely valid"
        );
    }

    /// Every fault is posed wherever the node sits.
    ///
    /// The property that matters, and the one `peer % 4` did not have. A
    /// live run puts the NUT at index 5 and the N4 simulations put it at 2;
    /// under the old arithmetic the simulations posed no `EmptyCore` at all,
    /// which is the only fault that survives to block composition and so the
    /// only one §22's lost-turn row can blame. A fault nobody poses is a row
    /// that cannot fail (`findings.md` §58).
    #[test]
    fn every_fault_is_posed_whichever_index_the_node_holds() {
        let all = [
            AssuranceFaultKind::WrongAnchor,
            AssuranceFaultKind::BadSignature,
            AssuranceFaultKind::EmptyCore,
            AssuranceFaultKind::PaddingBit,
        ];
        let validators = jam_types::max_val_count();
        for nut in 0..validators {
            let posed: Vec<AssuranceFaultKind> = (0..validators)
                .filter(|peer| *peer != nut)
                .map(|peer| spoil_for(peer, nut))
                .collect();
            for kind in all {
                assert!(
                    posed.contains(&kind),
                    "a node at index {nut} leaves {kind:?} unposed: {posed:?}"
                );
            }
        }
    }

    /// And the same validator poses the same fault every run.
    ///
    /// Which is why the assignment is ranked rather than random: a row that
    /// names a different validator each time cannot be chased
    /// (`findings.md` §65).
    #[test]
    fn a_validator_poses_the_same_fault_against_the_same_node() {
        assert_eq!(spoil_for(3, 5), spoil_for(3, 5));
        assert_eq!(spoil_for(0, 5), AssuranceFaultKind::WrongAnchor);
        assert_eq!(spoil_for(1, 5), AssuranceFaultKind::BadSignature);
        assert_eq!(spoil_for(2, 5), AssuranceFaultKind::EmptyCore);
        assert_eq!(spoil_for(3, 5), AssuranceFaultKind::PaddingBit);
        // Index 2 is the node here, so validator 3 ranks second and poses
        // what validator 2 poses against a node at 5.
        assert_eq!(spoil_for(3, 2), AssuranceFaultKind::EmptyCore);
    }

    fn obs_codes(obs: &Mutex<ObsLog>) -> Vec<u8> {
        lock(obs)
            .events()
            .iter()
            .map(|(_, o)| o.kind.code())
            .collect()
    }

    /// Shards the harness could hold: four validators, three segments.
    ///
    /// The bytes are not a real coding -- nothing here walks a proof -- but
    /// the *shapes* are the ones the serve path cuts and indexes by, which
    /// is what these tests are about. A fixture that coded for real would
    /// need an oracle and would still exercise the same four lines.
    fn servable() -> Mutex<Vec<ServableShards>> {
        let per_validator = |seed: u8| vec![seed; 8];
        Mutex::new(vec![ServableShards {
            erasure_root: [0xaa; 32],
            shards: m2_reference::availability::AvailableShards {
                erasure_root: [0xaa; 32],
                bundle_shards: (0..4).map(per_validator).collect(),
                // Three segments of four bytes each, so a row is twelve
                // bytes and the slice length is four.
                segment_shards: (0..4)
                    .map(|v| (0..3).flat_map(|seg| vec![v * 16 + seg; 4]).collect())
                    .collect(),
                shard_justifications: (0..4).map(|v| vec![0x37, v, v, v]).collect(),
                audit_justifications: (0..4).map(|v| vec![0x38, v, v, v]).collect(),
                segment_justifications: (0..4)
                    .map(|v| (0..3).map(|seg| vec![0x40, v, seg]).collect())
                    .collect(),
                // `D(4)`, which nothing in the serve path reads; it is
                // carried for the fetch row to grade with.
                recovery_threshold: 2,
            },
            segment_count: 3,
        }])
    }

    fn shard_request(root: [u8; 32], index: u16) -> ShardRequest {
        ShardRequest {
            erasure_root: root,
            shard_index: index,
        }
    }

    fn segment_request(root: [u8; 32], index: u16, segments: Vec<u16>) -> SegmentShardRequest {
        SegmentShardRequest {
            erasure_root: root,
            shard_index: index,
            segment_indices: segments,
        }
    }

    /// CE 137 owes three messages and CE 138 owes two
    /// (`simple.md:552-554`, `:566-568`). Nothing in either reply says how
    /// long it is, so a reply with the wrong number of messages is a reply
    /// the other side cannot parse at all.
    #[test]
    fn ce137_owes_three_messages_and_ce138_owes_two() {
        let held = servable();
        let request = shard_request([0xaa; 32], 2);
        let ce137 = shard_reply(&held, &request, CE137, None).expect("the root is held");
        assert_eq!(
            ce137.len(),
            3,
            "bundle shard, segment shards, justification"
        );
        assert_eq!(ce137[0], vec![2u8; 8], "validator 2's bundle shard");
        assert_eq!(ce137[1].len(), 12, "its slice of all three segments");
        assert_eq!(ce137[2], vec![0x37, 2, 2, 2], "CE 137's justification");

        let ce138 = shard_reply(&held, &request, CE138, None).expect("the root is held");
        assert_eq!(ce138.len(), 2, "bundle shard and justification, no slices");
        assert_eq!(ce138[0], ce137[0], "the same shard either way");
        assert_eq!(
            ce138[1],
            vec![0x38, 2, 2, 2],
            "CE 138's justification, which carries the segment-shard root"
        );
    }

    /// A root nobody holds and an index past the end are both refusals, and
    /// the stream is reset rather than closed: a clean empty reply would say
    /// the harness held the root and served nothing.
    #[test]
    fn a_root_or_an_index_the_harness_does_not_hold_is_refused() {
        let held = servable();
        assert!(
            shard_reply(&held, &shard_request([0xbb; 32], 0), CE137, None).is_none(),
            "a root no guarantor produced"
        );
        assert!(
            shard_reply(&held, &shard_request([0xaa; 32], 4), CE137, None).is_none(),
            "there are four validators, so index 4 is past the end"
        );
    }

    /// The wrong-bytes fault serves another validator's shard: the same
    /// length under the same root, so a node that checks only the length
    /// cannot tell. Anything random would be caught without walking a
    /// proof, which is not the hole the row is looking for.
    #[test]
    fn the_wrong_shard_is_another_validators_and_not_noise() {
        let held = servable();
        let honest = shard_reply(&held, &shard_request([0xaa; 32], 1), CE137, None)
            .expect("the root is held");
        let wrong = shard_reply(
            &held,
            &shard_request([0xaa; 32], 1),
            CE137,
            Some(ShardServeFault::WrongBytes),
        )
        .expect("the root is held");
        assert_ne!(wrong[0], honest[0], "a different shard");
        assert_eq!(wrong[0].len(), honest[0].len(), "of the same length");
        assert_eq!(
            wrong[0],
            vec![2u8; 8],
            "the next validator along, so the fault is reproducible"
        );
        assert_eq!(
            wrong[2], honest[2],
            "the justification is untouched: one fault per reply, or the row cannot say which one \
             the node caught"
        );
    }

    /// The bad-justification fault leaves the first byte alone. That byte is
    /// the element's discriminator, and corrupting it makes the message
    /// unparseable -- a codec disagreement, which is a different finding
    /// from a proof that does not walk.
    #[test]
    fn the_bad_justification_spares_the_discriminator() {
        let held = servable();
        let honest = shard_reply(&held, &shard_request([0xaa; 32], 0), CE137, None)
            .expect("the root is held");
        let bad = shard_reply(
            &held,
            &shard_request([0xaa; 32], 0),
            CE137,
            Some(ShardServeFault::BadJustification),
        )
        .expect("the root is held");
        assert_eq!(bad[2][0], honest[2][0], "the discriminator is untouched");
        assert_ne!(bad[2][1], honest[2][1], "a byte inside the hash is not");
        assert_eq!(bad[2].len(), honest[2].len(), "and the length is the same");
        assert_eq!(bad[0], honest[0], "the shard itself is honest");
    }

    /// CE 139 sends slices alone; CE 140 adds one justification per index
    /// asked for, in the order asked (`simple.md:600-651`). The reply
    /// carries no indices of its own, so position is the only thing tying a
    /// proof to its segment.
    #[test]
    fn ce140_adds_one_justification_per_index_in_the_order_asked() {
        let held = servable();
        let request = segment_request([0xaa; 32], 1, vec![2, 0]);
        let ce139 = segment_shard_reply(&held, &request, CE139, None).expect("the row is held");
        assert_eq!(ce139.len(), 1, "slices and nothing else");
        assert_eq!(ce139[0].len(), 8, "two slices of four bytes");
        assert_eq!(
            ce139[0],
            vec![18, 18, 18, 18, 16, 16, 16, 16],
            "segment 2's slice first, because that is the order asked"
        );

        let ce140 = segment_shard_reply(&held, &request, CE140, None).expect("the row is held");
        assert_eq!(ce140.len(), 3, "slices, then a justification per index");
        assert_eq!(ce140[0], ce139[0], "the same slices either way");
        assert_eq!(ce140[1], vec![0x40, 1, 2], "segment 2's, asked for first");
        assert_eq!(ce140[2], vec![0x40, 1, 0], "then segment 0's");
    }

    /// A request over `MAX_SEGMENT_SHARDS_PER_REQUEST` is refused rather
    /// than answered with a prefix: `:645-647` caps the ask, and serving
    /// part of an oversized one answers a question nobody may put.
    #[test]
    fn an_oversized_segment_request_is_not_answered_in_part() {
        let request = segment_request(
            [0xaa; 32],
            0,
            (0..=jamnp_s::codec::ce137_148::MAX_SEGMENT_SHARDS_PER_REQUEST as u16).collect(),
        );
        assert!(
            !request.validate_shard_count(),
            "one index past the cap is over it"
        );
    }

    /// The corrupt-slice fault leaves the reply the right length and a whole
    /// number of slices. A short or ragged reply is a disagreement about the
    /// shape, which a node spots without reconstructing anything; this is a
    /// slice of the right shape that is not its coding, which is the only
    /// thing three shards reconstructing can disagree about
    /// (`simple.md:628-633`).
    #[test]
    fn the_corrupt_slice_keeps_the_reply_the_right_shape() {
        let held = servable();
        let request = segment_request([0xaa; 32], 1, vec![0, 1]);
        let honest = segment_shard_reply(&held, &request, CE139, None).expect("the row is held");
        let corrupt = segment_shard_reply(
            &held,
            &request,
            CE139,
            Some(SegmentServeFault::CorruptSlice),
        )
        .expect("the row is held");
        assert_eq!(
            corrupt[0].len(),
            honest[0].len(),
            "the same length, so the node has to reconstruct to notice"
        );
        assert_ne!(corrupt[0], honest[0], "and different bytes");
        assert_eq!(
            corrupt[0][1..],
            honest[0][1..],
            "one byte of one slice, not a different reply"
        );
    }

    /// A segment index outside the row is a refusal, not a short reply. The
    /// row is every segment's slice concatenated and nothing in it marks the
    /// boundaries, so an index past the end names bytes that are not there.
    #[test]
    fn a_segment_index_outside_the_row_is_refused() {
        let held = servable();
        assert!(
            segment_shard_reply(&held, &segment_request([0xaa; 32], 0, vec![3]), CE139, None)
                .is_none(),
            "three segments were coded, so index 3 is past the end"
        );
        assert!(
            segment_shard_reply(&held, &segment_request([0xaa; 32], 9, vec![0]), CE139, None)
                .is_none(),
            "and there is no ninth validator's row"
        );
    }

    /// A package that exported nothing has no slices to serve, and asking
    /// for one is asking for bytes that do not exist. The distributed
    /// report's package is exactly that shape, so this is the ordinary case
    /// and not an edge: a node that asks is told no rather than divided by
    /// zero.
    #[test]
    fn a_root_with_no_segments_serves_no_slices() {
        let mut held = servable();
        held.get_mut().expect("the fixture")[0].segment_count = 0;
        assert!(
            segment_shard_reply(&held, &segment_request([0xaa; 32], 0, vec![0]), CE139, None)
                .is_none(),
            "nothing was exported, so there is no slice 0"
        );
    }

    /// The faults are read by validator, so a node asking the same guarantor
    /// twice gets the same answer twice -- which is what lets the row tell
    /// "tried another guarantor" from "tried again and got lucky".
    #[test]
    fn a_validators_fault_does_not_move_between_requests() {
        let faults = Mutex::new(ServeFaults {
            shard: vec![(3, ShardServeFault::WrongBytes)],
            segment: vec![(4, SegmentServeFault::CorruptSlice)],
            spoil_the_first_asker: false,
        });
        assert_eq!(
            shard_fault_for(&faults, 3),
            Some(ShardServeFault::WrongBytes)
        );
        assert_eq!(
            shard_fault_for(&faults, 3),
            Some(ShardServeFault::WrongBytes)
        );
        assert_eq!(
            shard_fault_for(&faults, 4),
            None,
            "its fault is the other kind"
        );
        assert_eq!(
            segment_fault_for(&faults, 4),
            Some(SegmentServeFault::CorruptSlice)
        );
        assert_eq!(segment_fault_for(&faults, 0), None);
    }

    /// Nobody is named up front. Naming the liars and letting the node
    /// choose made the fault fire only when the node happened to ask one of
    /// them first, which in `n4-fault-2` it did not.
    #[test]
    fn spoiling_a_cohort_names_nobody_and_waits_for_the_first_asker() {
        let faults = spoil_the_cohort(&[1, 2, 3]);
        assert!(faults.shard.is_empty(), "the liar is whoever asks first");
        assert!(faults.spoil_the_first_asker);
        assert!(
            faults.segment.is_empty(),
            "the distributed package exports nothing, so CE 139/140 have no reply to spoil"
        );
    }

    /// The liar does not then ask the node to serve *it*.
    ///
    /// polkajam closes the connection of a validator that served it a
    /// justification which will not walk -- correctly, and the CE 137
    /// fetch row is about a node doing exactly that. A harness that then
    /// asked the same validator for shards graded the node on a
    /// relationship the harness had broken, and `n4-ce141-1` failed four
    /// Hard rows that way (`findings.md` §70).
    #[test]
    fn the_validator_this_run_told_to_lie_does_not_ask_to_be_served() {
        let faults = Mutex::new(spoil_the_cohort(&[1, 2, 3]));
        for peer in [1, 2, 3] {
            assert!(
                !this_peer_lied_to_the_node(&faults, peer),
                "before anyone asks, nobody has lied: {peer}"
            );
        }
        // The node asks validator 2 first, so validator 2 becomes the liar.
        assert!(shard_fault_for(&faults, 2).is_some());
        assert!(
            this_peer_lied_to_the_node(&faults, 2),
            "and is left out of the fetches that grade the node's serving"
        );
        for honest in [1, 3] {
            assert!(
                !this_peer_lied_to_the_node(&faults, honest),
                "validator {honest} served nothing wrong and still asks"
            );
        }
    }

    /// A cohort of one is left alone: spoiling it would leave the node
    /// nowhere to turn, which grades the harness and not the node.
    #[test]
    fn a_lone_guarantor_is_not_spoiled() {
        for cohort in [vec![4], Vec::new()] {
            let faults = spoil_the_cohort(&cohort);
            assert!(!faults.spoil_the_first_asker, "cohort {cohort:?}");
            assert_eq!(shard_fault_for(&Mutex::new(faults), 4), None);
        }
    }

    /// The first guarantor to ask becomes the liar, and stays the liar. A
    /// node that re-asks *it* is told the same thing again, so it cannot be
    /// mistaken for a node that turned to someone else -- which is the one
    /// thing the retry row has to be able to tell apart.
    #[test]
    fn the_first_asker_lies_and_keeps_lying() {
        let faults = Mutex::new(spoil_the_cohort(&[1, 2, 3]));
        let first = shard_fault_for(&faults, 1);
        assert_eq!(first, Some(ShardServeFault::BadJustification));
        assert_eq!(shard_fault_for(&faults, 1), first, "and again, the same");
        assert_eq!(
            shard_fault_for(&faults, 2),
            None,
            "every other guarantor stays honest, so a node that turns can finish"
        );
        assert_eq!(shard_fault_for(&faults, 3), None);
    }

    /// Which fault a validator poses is fixed by its index, so both are
    /// posed across a rotation and a failing run can be bisected.
    #[test]
    fn the_fault_a_validator_poses_is_fixed_by_its_index() {
        assert_eq!(
            shard_fault_for(&Mutex::new(spoil_the_cohort(&[2, 3])), 2),
            Some(ShardServeFault::WrongBytes)
        );
        assert_eq!(
            shard_fault_for(&Mutex::new(spoil_the_cohort(&[3, 4])), 3),
            Some(ShardServeFault::BadJustification)
        );
    }

    /// The default serves every request honestly. A serve path that posed
    /// faults before the fetch rows existed would cost the node its
    /// availability and fail the inclusion rows that already pass, with
    /// nothing to show for it.
    #[test]
    fn the_default_spoils_nothing() {
        let faults = Mutex::new(ServeFaults::default());
        for peer in 0..6 {
            assert_eq!(shard_fault_for(&faults, peer), None);
            assert_eq!(segment_fault_for(&faults, peer), None);
        }
    }

    /// A head that stays put gives the anchor and the cores read under it.
    #[test]
    fn a_still_head_yields_its_own_cores() {
        let pair = stable_anchor_and_cores(&|| Some([0x11; 32]), &|| vec![0, 1]);
        assert_eq!(pair, Some(([0x11; 32], vec![0, 1])));
    }

    /// A head that moves *across* the cores read is refused, because the
    /// pair would name one block and claim another's cores — which the node
    /// answers by refusing to author at all.
    #[test]
    fn a_head_that_moves_across_the_read_is_refused() {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let anchor_of = || {
            let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some([n as u8; 32])
        };
        assert_eq!(stable_anchor_and_cores(&anchor_of, &|| vec![0]), None);
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            STABLE_READ_ATTEMPTS * 2,
            "every attempt reads the anchor twice, and none of them settles"
        );
    }

    /// It settles rather than giving up on the first stumble: a head that
    /// moves once and then stops yields the pair on a later attempt.
    #[test]
    fn a_head_that_settles_yields_a_pair() {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let anchor_of = || {
            // Reads 0 and 1 straddle a move; everything after is settled.
            let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some([if n == 0 { 0 } else { 9 }; 32])
        };
        assert_eq!(
            stable_anchor_and_cores(&anchor_of, &|| vec![1]),
            Some(([9; 32], vec![1]))
        );
    }

    #[test]
    fn an_assurance_is_recorded_as_it_arrived() {
        tiny();
        let anchor = [0x7c; 32];
        let assurance = m2_reference::assurance::sign_assurance(5, anchor, &[0]);

        let obs = Mutex::new(ObsLog::default());
        let seen = Mutex::new(Vec::new());
        handle_inbound_assurance(&assurance.encode(), 5, &obs, &seen);

        assert_eq!(obs_codes(&obs), vec![ObsKind::Ce141Assurance.code()]);
        let recorded = lock(&seen);
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].peer, 5);
        assert_eq!(recorded[0].assurance.anchor.0, anchor);
    }

    /// Trailing bytes after the assurance are not an assurance with a
    /// suffix: the message is `Anchor ++ Bitfield ++ Signature` and nothing
    /// else, so this is recorded as malformed rather than accepted.
    #[test]
    fn trailing_bytes_are_refused() {
        tiny();
        let assurance = m2_reference::assurance::sign_assurance(5, [0x7c; 32], &[0]);
        let mut wire = assurance.encode();
        wire.push(0);

        let obs = Mutex::new(ObsLog::default());
        let seen = Mutex::new(Vec::new());
        handle_inbound_assurance(&wire, 5, &obs, &seen);

        assert_eq!(obs_codes(&obs), vec![NUT_SENT_BAD_ASSURANCE]);
        assert!(
            lock(&seen).is_empty(),
            "nothing is recorded as an assurance"
        );
    }

    #[test]
    fn a_truncated_assurance_is_refused() {
        tiny();
        let obs = Mutex::new(ObsLog::default());
        let seen = Mutex::new(Vec::new());
        handle_inbound_assurance(&[0x01, 0x02], 5, &obs, &seen);

        assert_eq!(obs_codes(&obs), vec![NUT_SENT_BAD_ASSURANCE]);
        assert!(lock(&seen).is_empty());
    }

    /// The module records; the lane judges. A received assurance is paired
    /// with the anchor the run expected only here, at the boundary, so a
    /// node that assured the wrong block is a *fault on a fact* rather than
    /// a message this module silently dropped.
    #[test]
    fn judging_happens_at_the_boundary_not_on_arrival() {
        tiny();
        let anchor = [0x7c; 32];
        let assurance = m2_reference::assurance::sign_assurance(5, anchor, &[0]);

        let obs = Mutex::new(ObsLog::default());
        let seen = Mutex::new(Vec::new());
        // Arrives and is recorded even though it names the wrong block.
        handle_inbound_assurance(&assurance.encode(), 5, &obs, &seen);
        assert_eq!(lock(&seen).len(), 1);

        let facts = assurances_for_lane(&lock(&seen), 5, &[[0x7d; 32]], &[0], |_| 2000);
        assert_eq!(facts.len(), 1);
        assert!(
            facts[0]
                .fault
                .as_deref()
                .is_some_and(|f| f.contains("WrongAnchor")),
            "the fault is named on the fact: {:?}",
            facts[0].fault
        );
        assert_eq!(facts[0].cores, vec![0]);
    }

    #[test]
    fn a_sound_assurance_reaches_the_lane_without_a_fault() {
        tiny();
        let anchor = [0x7c; 32];
        let assurance = m2_reference::assurance::sign_assurance(5, anchor, &[0]);
        let obs = Mutex::new(ObsLog::default());
        let seen = Mutex::new(Vec::new());
        handle_inbound_assurance(&assurance.encode(), 5, &obs, &seen);

        let facts = assurances_for_lane(&lock(&seen), 5, &[anchor], &[0], |_| 1500);
        assert_eq!(facts[0].fault, None);
        assert_eq!(facts[0].lead_ms, 1500);
        assert_eq!(facts[0].reported_cores, vec![0]);
    }

    /// The exportless root is handed out once and only once.
    ///
    /// Five validators run the slot loop and each reaches this every slot,
    /// so without the claim the run would ask five times and N5 would
    /// report five rows that all say the same thing about the same bytes.
    #[test]
    fn the_exportless_root_is_claimed_once() {
        let root = Arc::new(Mutex::new(None));
        let asked = Arc::new(Mutex::new(false));

        // Nothing to ask for until the runner finds a package of the right
        // shape, which is several slots into a run.
        assert_eq!(claim_exportless(&root, &asked), None);
        assert!(!*lock(&asked));

        *lock(&root) = Some([0x77; 32]);
        assert_eq!(claim_exportless(&root, &asked), Some([0x77; 32]));
        // Every later slot, on every validator.
        assert_eq!(claim_exportless(&root, &asked), None);
        assert_eq!(claim_exportless(&root, &asked), None);
    }

    /// Both CE 147 extras share one claim, and it is taken once.
    ///
    /// The unknown-root request takes it this way too, as of 2026-12-04.
    /// It used to be a `bool` the caller computed, which could not be given
    /// back: a live run spent it on a peer whose stream would not open,
    /// asked no other validator, and `n5_refused_a_bundle_it_does_not_hold`
    /// reported itself unexercised for the whole run.
    #[test]
    fn a_claim_is_taken_once() {
        let asked = Arc::new(Mutex::new(false));
        assert!(claim_once(&asked));
        assert!(!claim_once(&asked));
        assert!(!claim_once(&asked));
    }

    /// A claim given back is a claim another validator can take.
    ///
    /// The driver gives it back when the stream never opened, which is a
    /// connection dying rather than the node answering. Without this, a peer
    /// that lost its connection in the one slot it claimed would cost the
    /// run its only checkable bundle -- and the row would report itself not
    /// recomputed, which reads exactly like a package that exported.
    #[test]
    fn a_returned_claim_can_be_taken_again() {
        let root = Arc::new(Mutex::new(Some([0x31; 32])));
        let asked = Arc::new(Mutex::new(false));

        assert_eq!(claim_exportless(&root, &asked), Some([0x31; 32]));
        *lock(&asked) = false;
        assert_eq!(claim_exportless(&root, &asked), Some([0x31; 32]));
        assert_eq!(claim_exportless(&root, &asked), None);
    }
}
