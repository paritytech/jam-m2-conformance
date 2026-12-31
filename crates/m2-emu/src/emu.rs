//! The five emulated validators (P0 N0 subset): JAMNP-S reactive skeletons.
//!
//! `m2-emu` executes no core protocol logic: every block is served byte-for-byte
//! from `m2-reference`'s [`RefChain`] and every decision is made by the
//! runner/scenario. This module only frames, signs and records.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc, Mutex, MutexGuard,
    },
};

use ed25519_consensus::SigningKey;
use jam_std_common::{Block, SecretKeyset};
use jam_types::{Decode, Encode, HeaderHash};
use jamnp_s::{
    codec::ce128_129::{BlockRequest, BlockResponse, Direction, StateRequest, StateResponse},
    codec::up0::{Announcement, Final, Handshake},
    endpoint::{EndpointConfig, EndpointError},
    framing::{
        frame, frame_message, FrameReader, CE128, CE129, CE131, CE132, CE134, CE135, CE136, CE137,
        CE138, CE139, CE140, CE141, CE142, CE144, CE145, CE147, UP,
    },
    trace::{mono_ts, wall_ts, Direction as TraceDir, Trace, TraceRecord},
    transport::{
        quic::QuicTransport, Conn, ConnectionEnd, Listener, RecvHalf, SendHalf, Transport,
    },
};
use m2_reference::chain::RefChain;
use m2_reference::reports::{ScheduledReport, ScheduledShare, SharingAnswer, SubmissionSchedule};
use m2_reference::tickets::ScheduledTicket;
use m2_scenario::ctx::{DeliveredTicket, NutBlock};
use m2_scenario::dsl::{Obs, ObsKind, ObsLog};
use m2_scenario::scenarios::n0;
use m2_scenario::scenarios::n0::{Ce128Probe, Ce129Probe, ConnectionEnded};
use m2_scenario::scenarios::n3::{
    DistributedReport, ReportSeen, SharedToNut, SharingSeen, SubmittedPackage,
};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;

use crate::nut_block::{fetch_block, should_fetch};
use crate::sync_probe::start_sync_probe;
use crate::ticket_io::spawn_ticket_sender;

/// Errors raised while building or running the emulated validators.
#[derive(Debug, thiserror::Error)]
pub enum EmuError {
    /// Endpoint construction or dialing failed.
    #[error("endpoint error: {0}")]
    Endpoint(#[from] EndpointError),
    /// Binding or runtime setup failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// An emulator task failed to join.
    #[error("task join error: {0}")]
    Join(#[from] tokio::task::JoinError),
    /// A requested block hash is not in the reference chain (reset the stream).
    #[error("block {0:02x?} is not in the reference chain")]
    UnknownHash([u8; 32]),
    /// A frame or codec-level protocol error.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// A response failed to decode into the expected type.
    #[error("decode error: {0}")]
    Decode(String),
}

/// The emulated validators: every validator index except the NUT's.
///
/// Each validator is one listener bound to `127.0.0.1:(base_port + i)` with
/// the Ed25519 identity `SecretKeyset::trivial(i)`. The endpoints stay alive
/// in the caller's runtime; [`Emulator::accept_loop`] spawns one reactive
/// accept task per endpoint.
///
/// Which carrier those listeners are on is the caller's choice and travels
/// with the emulator: [`Emulator::n0`] binds them over QUIC, and whatever
/// dials out later -- [`dial_nut`] included -- uses the same transport, so a
/// run cannot end up with one side on each.
pub struct Emulator {
    transport: Arc<dyn Transport>,
    endpoints: Vec<Arc<dyn Listener>>,
    /// Validator index of each endpoint, positionally. Not a range: the NUT can
    /// sit anywhere in the keyset, so the emulated indices straddle it.
    emu_indices: Vec<usize>,
    genesis_hash: [u8; 32],
    trace: Arc<Mutex<Trace>>,
    obs: Arc<Mutex<ObsLog>>,
    nut_blocks: Arc<Mutex<Vec<NutBlock>>>,
    ticket_plans: Arc<Mutex<HashMap<u16, Vec<ScheduledTicket>>>>,
    /// Resumption counter behind [`EmuShared::return_ticket_plan`].
    ticket_resumptions: Arc<Mutex<HashMap<u16, u8>>>,
    /// Published to [`EmuShared::plans_set`] by `set_ticket_plans` and
    /// `set_submission_plan`.
    ///
    /// Behind an `Arc` so [`EmuShared`] can carry the sending half too: a
    /// plan handed back mid-run has to wake the tasks already parked on the
    /// receiving half, and a plan that only new connections could see would
    /// go nowhere on a peer the node does not re-dial.
    plans_set: Arc<watch::Sender<bool>>,
    /// The CE 133 submission for this run, claimed by the first connection
    /// to the NUT. One per run, not one per peer: a work package is submitted
    /// by a builder, and one builder is enough to pose the row.
    submission_plan: Arc<Mutex<Vec<SubmissionSchedule>>>,
    /// CE 133 submissions the emulator made, with what the node did with them.
    submissions: Arc<Mutex<Vec<SubmittedPackage>>>,
    /// What an emulated co-guarantor answers a CE 134 share with, once the
    /// submission it belongs to has been planned.
    sharing_answer: Arc<Mutex<Option<SharingAnswer>>>,
    /// The reference-guaranteed report this run distributes to the NUT.
    report_plan: Arc<Mutex<Option<ScheduledReport>>>,
    /// Resumption counter behind [`EmuShared::return_report_plan`].
    report_resumptions: Arc<Mutex<u8>>,
    /// Every report the reference composed for this run, servable over
    /// CE 136 and CE 147.
    harness_reports: Arc<Mutex<Vec<ScheduledReport>>>,
    /// The report this run guarantees, judges invalid and never distributes.
    withheld_report: Arc<Mutex<Option<ScheduledReport>>>,
    /// CE 147 bundle requests the NUT opened.
    nut_bundles_asked: Arc<Mutex<Vec<m2_scenario::scenarios::n5::BundleAsked>>>,
    /// Reports the emulator distributed, for the inclusion rows.
    distributed: Arc<Mutex<Vec<DistributedReport>>>,
    /// CE 134 shares the emulator opened to the NUT.
    share_plan: Arc<Mutex<Vec<ScheduledShare>>>,
    /// This run's availability plan; see [`EmuShared::avail_plan`].
    avail_plan: Arc<Mutex<Option<crate::avail_io::AvailPlan>>>,
    /// Flips once an availability plan has been set.
    avail_set: Arc<watch::Sender<bool>>,
    /// Validators whose one-off availability fetch has already run; see
    /// [`EmuShared::fetched_shards`].
    fetched_shards: Arc<Mutex<std::collections::HashSet<u16>>>,
    /// Last anchor each validator assured; see [`EmuShared::last_assured`].
    last_assured: Arc<Mutex<std::collections::HashMap<u16, [u8; 32]>>>,
    shards_served: Arc<Mutex<Vec<m2_scenario::scenarios::n4::ShardServed>>>,
    /// CE 147 bundle requests made of the NUT, graded by N5.
    bundles_requested: Arc<Mutex<Vec<m2_scenario::scenarios::n5::BundleRequested>>>,
    /// Claimed once a validator has asked for a root the NUT never
    /// guaranteed, so the negative control costs one request and not five
    /// identical ones.
    asked_unknown_bundle: Arc<Mutex<bool>>,
    /// The erasure root of a package the NUT guaranteed that exported no
    /// segments, published by the runner once the run has one.
    ///
    /// The only root whose bundle the harness can check rather than count:
    /// with no segments in the tree the erasure root is the bundle's shards
    /// alone (`findings.md` §50). Absent until a package of that shape has
    /// been submitted, refined and distributed, which is several slots
    /// after the availability plan is laid.
    exportless_root: Arc<Mutex<Option<[u8; 32]>>>,
    /// Claimed once a validator has asked for [`Self::exportless_root`],
    /// for the same reason as [`Self::asked_unknown_bundle`]: the bytes
    /// code to the same root whoever asked.
    asked_exportless_bundle: Arc<Mutex<bool>>,
    segment_shards_served: Arc<Mutex<Vec<m2_scenario::scenarios::n4::SegmentShardsServed>>>,
    segments_served: Arc<Mutex<Vec<m2_scenario::scenarios::n4::SegmentsServed>>>,
    /// Shards the harness holds and will serve; see
    /// [`Emulator::hold_available`].
    servable: Arc<Mutex<Vec<crate::avail_io::ServableShards>>>,
    /// Which validators spoil the shards they serve; see
    /// [`Emulator::set_serve_faults`].
    serve_faults: Arc<Mutex<crate::avail_io::ServeFaults>>,
    /// Roots the harness guaranteed and holds shards of, with who
    /// guaranteed each.
    harness_roots: Arc<Mutex<Vec<m2_scenario::scenarios::n4::HarnessRoot>>>,
    /// CE 137/138 requests the NUT made of the harness.
    shards_asked: Arc<Mutex<Vec<m2_scenario::scenarios::n4::ShardAsked>>>,
    /// CE 139/140 requests the NUT made of the harness.
    segment_shards_asked: Arc<Mutex<Vec<m2_scenario::scenarios::n4::SegmentShardsAsked>>>,
    assurances_offered: Arc<Mutex<Vec<m2_scenario::scenarios::n4::AssuranceOffered>>>,
    shared_to_nut: Arc<Mutex<Vec<SharedToNut>>>,
    deliveries: Arc<Mutex<Vec<DeliveredTicket>>>,
    ce128_probes: Arc<Mutex<Vec<Ce128Probe>>>,
    ce129_probes: Arc<Mutex<Vec<Ce129Probe>>>,
    /// CE 134 sharing streams the NUT opened to an emulated co-guarantor.
    sharing_seen: Arc<Mutex<Vec<SharingSeen>>>,
    /// CE 135 report distributions the NUT sent.
    reports_seen: Arc<Mutex<Vec<ReportSeen>>>,
    /// CE 141 assurances the NUT broadcast, as received. Judged by the N4
    /// lane, which has the anchor and the reported cores to judge against.
    assurances_seen: Arc<Mutex<Vec<crate::avail_io::RawAssurance>>>,
    connection_ends: Arc<Mutex<Vec<ConnectionEnded>>>,
    harness_import_source: Arc<Mutex<Option<m2_reference::reports::ImportSource>>>,
    solicit_package: Arc<Mutex<Option<[u8; 32]>>>,
    preimage_solicited: Arc<Mutex<bool>>,
    preimages_announced: Arc<Mutex<Vec<m2_scenario::scenarios::n6::AnnouncedPreimage>>>,
    preimage_requests: Arc<Mutex<Vec<m2_scenario::scenarios::n6::PreimageRequested>>>,
    provocations: Arc<Mutex<Vec<m2_scenario::scenarios::n7::Provocation>>>,
    nut_alive_after: Arc<Mutex<Option<bool>>>,
    restart: Arc<Mutex<Option<m2_scenario::scenarios::n7::RestartFacts>>>,
    flood: Arc<Mutex<Option<m2_scenario::scenarios::n7::FloodFacts>>>,
    nut_announced_preimages: m2_scenario::scenarios::n6::HeardAnnouncements,
    nut_announcements: m2_scenario::scenarios::n5::HeardAnnouncements,
    nut_judgments: m2_scenario::scenarios::n5::HeardJudgments,
    nut_reports_asked: m2_scenario::scenarios::n5::ReportsAsked,
    published_judgments: Arc<Mutex<Vec<m2_scenario::scenarios::n5::PublishedJudgment>>>,
    claimed_held_judgment: Arc<Mutex<bool>>,
    claimed_unknown_judgment: Arc<Mutex<bool>>,
    /// Seconds the forwarding probe waits for the node to judge something,
    /// or `None` in a run that publishes no negative judgment at all.
    judgment_probe_secs: Arc<Mutex<Option<u64>>>,
    sync_probe_pending: Arc<AtomicBool>,
    /// Highest finalized slot the NUT has advertised over UP 0; see
    /// [`EmuShared::nut_final_slot`].
    nut_final_slot: Arc<AtomicU32>,
    /// Fan-out for blocks authored after the connections are up (A10).
    ///
    /// Every live UP 0 stream subscribes, so a block announced here reaches
    /// each one without the emulator holding their send halves: a
    /// a send half is not clonable, and sharing one behind a lock would
    /// mean holding that lock across a write. A subscriber also disappears on
    /// its own when its stream task ends.
    announce: broadcast::Sender<Vec<u8>>,
}

/// Sets this run's availability plan and wakes every connection's driver.
///
/// A root the harness guaranteed would be one the node is right to answer
/// `NoData` for, so the plan waits for one the *node* published.
#[derive(Clone)]
pub struct AvailPlanner {
    plan: Arc<Mutex<Option<crate::avail_io::AvailPlan>>>,
    set: Arc<watch::Sender<bool>>,
}

impl AvailPlanner {
    /// Publish the plan. After the plan, never before: a driver woken by the
    /// flag reads the plan straight away.
    pub fn set(&self, plan: crate::avail_io::AvailPlan) {
        *lock(&self.plan) = Some(plan);
        self.set.send_replace(true);
    }
}

/// Everything a connection handler shares with the rest of the emulator.
///
/// Bundled rather than passed one argument at a time: the handlers already
/// carried eight to ten parameters each, and the ticket plans and the delivery
/// log would have made every one of them longer again.
#[derive(Clone)]
pub struct EmuShared {
    /// The carrier this run is on; see [`Emulator`].
    pub transport: Arc<dyn Transport>,
    pub ref_chain: Arc<RefChain>,
    pub trace: Arc<Mutex<Trace>>,
    pub obs: Arc<Mutex<ObsLog>>,
    pub nut_blocks: Arc<Mutex<Vec<NutBlock>>>,
    /// Blocks authored after the connections are up; see [`Emulator::announce`].
    pub announce: broadcast::Sender<Vec<u8>>,
    /// Each emulated validator's undelivered tickets, keyed by peer.
    ///
    /// A plan is *taken* by the first connection to that peer, whichever side
    /// opened it. Ticket delivery used to live in [`dial_nut`] alone, so a peer
    /// the NUT connected to first never delivered its tickets at all — and
    /// after the harness stopped dialling peers that had already connected,
    /// that was most of them.
    pub ticket_plans: Arc<Mutex<HashMap<u16, Vec<ScheduledTicket>>>>,
    /// How many times each peer's plan has been handed back and resumed.
    ///
    /// Bounded by [`MAX_TICKET_RESUMPTIONS`]: a node that closes every
    /// connection the instant a ticket lands would otherwise have the plan
    /// bouncing between re-dials for the whole window.
    pub ticket_resumptions: Arc<Mutex<HashMap<u16, u8>>>,
    /// The sending half of the same watch, for handing a claimed plan back.
    ///
    /// A connection task parked in `claim_when_planned` wakes only on a
    /// change, so a plan returned without a nudge here would wait for the
    /// next connection -- and for a peer the node is the preferred initiator
    /// for, nothing on this side dials one.
    pub plans_bump: Arc<watch::Sender<bool>>,
    /// Flips once [`Emulator::set_ticket_plans`] has run.
    ///
    /// The plans are laid out after the connections are up, because a
    /// schedule written while the node is still importing the seeded chain
    /// names slots the tickets will not arrive in. So a sender cannot read
    /// its plan at connect time -- it has to wait for one to exist, and an
    /// empty map at connect time means "not yet", not "nothing to send".
    pub plans_set: watch::Receiver<bool>,
    /// The CE 133 submission for this run; see [`Emulator::set_submission_plan`].
    pub submission_plan: Arc<Mutex<Vec<SubmissionSchedule>>>,
    /// CE 133 submissions the emulator made.
    pub submissions: Arc<Mutex<Vec<SubmittedPackage>>>,
    /// The CE 134 answer for this run's submission, if one was planned.
    pub sharing_answer: Arc<Mutex<Option<SharingAnswer>>>,
    /// The reference-guaranteed report this run distributes to the NUT.
    pub report_plan: Arc<Mutex<Option<ScheduledReport>>>,
    /// Every report the reference composed for this run.
    ///
    /// What the harness can answer a CE 136 or a CE 147 with. A node told a
    /// report is invalid asks the publisher for it (`simple.md:495-496`),
    /// and then asks a guarantor for its bundle (`:589-590`) -- and a
    /// harness that published the judgment and could serve neither would be
    /// grading the node on duties it had made impossible.
    pub harness_reports: Arc<Mutex<Vec<ScheduledReport>>>,
    /// The report this run guarantees, judges invalid and never distributes.
    ///
    /// The fetch probe's subject; see
    /// [`m2_scenario::scenarios::n5::WithheldReport`].
    pub withheld_report: Arc<Mutex<Option<ScheduledReport>>>,
    /// CE 147 bundle requests the NUT opened, by the peer each reached.
    pub nut_bundles_asked: Arc<Mutex<Vec<m2_scenario::scenarios::n5::BundleAsked>>>,
    /// How many times the report plan has been handed back and resumed.
    ///
    /// Bounded by [`MAX_REPORT_RESUMPTIONS`], the same way the ticket plans
    /// are: a node that closes every connection the instant a report lands
    /// would otherwise have the distribution bouncing between re-dials for
    /// the whole window.
    pub report_resumptions: Arc<Mutex<u8>>,
    /// Reports the emulator distributed.
    pub distributed: Arc<Mutex<Vec<DistributedReport>>>,
    /// CE 134 shares the emulator opened to the NUT.
    pub share_plan: Arc<Mutex<Vec<ScheduledShare>>>,
    pub shared_to_nut: Arc<Mutex<Vec<SharedToNut>>>,
    /// This run's availability plan, or `None` until one exists.
    ///
    /// Unlike every other plan, this one cannot be written before the run:
    /// it is built around an erasure root the NUT published, which exists
    /// only once the node has guaranteed something. Hence a watch of its
    /// own -- `plans_set` has already flipped by then, so a driver waiting
    /// on that would read an empty plan and do nothing.
    pub avail_plan: Arc<Mutex<Option<crate::avail_io::AvailPlan>>>,
    /// Flips once an availability plan exists.
    pub avail_set: watch::Receiver<bool>,
    /// Validators whose CE 137/138/139/140/148 fetches have already run.
    ///
    /// The availability exchange is spawned per *connection*, and a run
    /// re-dials: without this, every re-dial fetched the same shards again.
    /// A node is right to refuse the later ones -- it no longer holds a
    /// bundle whose report has left the core -- so the repeats failed the
    /// serve rows against a conforming node (`findings.md` §24). Assuring
    /// is not in here, because a validator assures every slot and a
    /// reconnection should pick that back up.
    pub fetched_shards: Arc<Mutex<std::collections::HashSet<u16>>>,
    /// The last anchor each validator assured.
    ///
    /// Shared rather than held by the assurance loop, because a peer can
    /// have two live connections -- one it dialled and one it accepted --
    /// and both drive the exchange. Two loops each remembering their own
    /// last anchor would put two assurances from one validator under one
    /// anchor, which is the thing the loop skips for.
    pub last_assured: Arc<Mutex<std::collections::HashMap<u16, [u8; 32]>>>,
    /// CE 137/138 replies the NUT served.
    pub shards_served: Arc<Mutex<Vec<m2_scenario::scenarios::n4::ShardServed>>>,
    pub bundles_requested: Arc<Mutex<Vec<m2_scenario::scenarios::n5::BundleRequested>>>,
    pub asked_unknown_bundle: Arc<Mutex<bool>>,
    pub exportless_root: Arc<Mutex<Option<[u8; 32]>>>,
    pub asked_exportless_bundle: Arc<Mutex<bool>>,
    /// Shards the harness holds and will serve over CE 137/138/139/140.
    ///
    /// Written once, before the run opens a connection, and read from every
    /// stream after -- so a `Vec` behind one lock rather than a map: the run
    /// holds two roots at most and a linear scan of two is not worth a
    /// second structure to keep in step.
    pub servable: Arc<Mutex<Vec<crate::avail_io::ServableShards>>>,
    /// Which validators spoil the shards they serve. Empty serves honestly.
    pub serve_faults: Arc<Mutex<crate::avail_io::ServeFaults>>,
    /// Roots the harness guaranteed and holds shards of.
    pub harness_roots: Arc<Mutex<Vec<m2_scenario::scenarios::n4::HarnessRoot>>>,
    /// CE 137/138 requests the NUT made of the harness.
    pub shards_asked: Arc<Mutex<Vec<m2_scenario::scenarios::n4::ShardAsked>>>,
    /// CE 139/140 requests the NUT made of the harness.
    pub segment_shards_asked: Arc<Mutex<Vec<m2_scenario::scenarios::n4::SegmentShardsAsked>>>,
    /// CE 139/140 replies the NUT served.
    pub segment_shards_served: Arc<Mutex<Vec<m2_scenario::scenarios::n4::SegmentShardsServed>>>,
    /// CE 148 replies the NUT served.
    pub segments_served: Arc<Mutex<Vec<m2_scenario::scenarios::n4::SegmentsServed>>>,
    /// CE 141 assurances the emulator offered the NUT.
    pub assurances_offered: Arc<Mutex<Vec<m2_scenario::scenarios::n4::AssuranceOffered>>>,
    /// Tickets actually put on the wire, with the wall-clock time they were
    /// sent. The sender knows each ticket's id, so the N1 lane reads this
    /// rather than re-deriving ids from the observation log.
    pub deliveries: Arc<Mutex<Vec<DeliveredTicket>>>,
    /// CE 128 replies the node under test gave the emulator.
    pub ce128_probes: Arc<Mutex<Vec<Ce128Probe>>>,
    /// CE 129 replies the node under test gave the emulator.
    pub ce129_probes: Arc<Mutex<Vec<Ce129Probe>>>,
    /// CE 134 sharing streams the NUT opened to an emulated co-guarantor
    /// (`simple.md:406-458`).
    pub sharing_seen: Arc<Mutex<Vec<SharingSeen>>>,
    /// CE 135 report distributions the NUT sent (`simple.md:460-485`).
    pub reports_seen: Arc<Mutex<Vec<ReportSeen>>>,
    pub assurances_seen: Arc<Mutex<Vec<crate::avail_io::RawAssurance>>>,
    /// Connections to the NUT that ended, and why, dialled and accepted
    /// alike.
    ///
    /// A connection that goes mid-run costs every protocol on it at once, so
    /// the rows it fails are scattered across lanes and read as unrelated
    /// node defects. This is the one record that puts them back together
    /// (`findings.md` §29, §30).
    pub connection_ends: Arc<Mutex<Vec<ConnectionEnded>>>,
    /// The exporting package the *harness* guaranteed and distributed, for
    /// a later submission to import from.
    ///
    /// The one package in a run whose segments the NUT cannot already have:
    /// it guaranteed none of it. Importing from a package the NUT exported
    /// itself leaves it holding the segments, with nothing to fetch and the
    /// CE 139/140 row unexercised, which is the state the lane was in until
    /// 2026-12-13.
    ///
    /// `None` until the distribution is planned, and whenever that package
    /// exports nothing.
    pub harness_import_source: Arc<Mutex<Option<m2_reference::reports::ImportSource>>>,
    /// The package carrying N6's `Solicit`, once the builder has composed it.
    pub solicit_package: Arc<Mutex<Option<[u8; 32]>>>,
    /// Whether a block was seen to carry that package.
    pub preimage_solicited: Arc<Mutex<bool>>,
    pub preimages_announced: Arc<Mutex<Vec<m2_scenario::scenarios::n6::AnnouncedPreimage>>>,
    pub preimage_requests: Arc<Mutex<Vec<m2_scenario::scenarios::n6::PreimageRequested>>>,
    /// N7's provocations: streams no conforming peer would open, and what
    /// the node did with each.
    pub provocations: Arc<Mutex<Vec<m2_scenario::scenarios::n7::Provocation>>>,
    /// Whether the node answered on a fresh connection afterwards.
    /// `None` until the run checks, which is not the same as `false`.
    pub nut_alive_after: Arc<Mutex<Option<bool>>>,
    /// What N7's kill-and-restart produced, where the run did one.
    pub restart: Arc<Mutex<Option<m2_scenario::scenarios::n7::RestartFacts>>>,
    /// What N7's stream flood produced, where the run ran one.
    pub flood: Arc<Mutex<Option<m2_scenario::scenarios::n7::FloodFacts>>>,
    /// CE 142 announcements the NUT made, by the peer that heard each one.
    pub nut_announced_preimages: m2_scenario::scenarios::n6::HeardAnnouncements,
    /// CE 144 audit announcements the NUT broadcast, by the peer that heard
    /// each one. N5 grades *which* auditors heard a broadcast, not merely
    /// that one was sent.
    pub nut_announcements: m2_scenario::scenarios::n5::HeardAnnouncements,
    /// CE 145 judgments the NUT published, by the peer that heard each one.
    /// Recorded per peer for the same reason announcements are:
    /// `simple.md:795-799` asks for a broadcast.
    pub nut_judgments: m2_scenario::scenarios::n5::HeardJudgments,
    /// CE 136 work-report requests the NUT opened, by the peer each
    /// reached. `simple.md:495-496` makes *which* peer the point.
    pub nut_reports_asked: m2_scenario::scenarios::n5::ReportsAsked,
    /// Negative judgments the harness published, for N5's receive side.
    pub published_judgments: Arc<Mutex<Vec<m2_scenario::scenarios::n5::PublishedJudgment>>>,
    /// Claims for the run's two negative-judgment probes, each given back
    /// if its stream never opened.
    pub claimed_held_judgment: Arc<Mutex<bool>>,
    pub claimed_unknown_judgment: Arc<Mutex<bool>>,
    /// Seconds the forwarding probe waits, or `None` to publish nothing.
    pub judgment_probe_secs: Arc<Mutex<Option<u64>>>,
    /// Cleared by whichever connection runs the sync probes, so they run once
    /// per run rather than once per peer.
    pub sync_probe_pending: Arc<AtomicBool>,
    /// Highest finalized slot the NUT has advertised over UP 0, or
    /// [`NO_ADVERTISED_FINAL`] before it has advertised any.
    ///
    /// Every UP 0 message the node sends carries its finalized block
    /// (`simple.md:192-236`), handshake and announcement alike, so this is the
    /// one thing the harness knows about the node's internal progress without
    /// asking it anything. The ticket sender gates on it.
    pub nut_final_slot: Arc<AtomicU32>,
    /// Which validator index the node under test holds.
    ///
    /// Derived from `emu_indices`: this harness emulates every validator
    /// but one, so the NUT is the index missing from that list. Needed
    /// because whether a peer may ask the node for blocks depends on
    /// whether it is the node's grid neighbour (`findings.md` §39).
    pub nut_index: u16,
}

/// `nut_final_slot` before the NUT has advertised a finalized block.
///
/// Zero rather than a sentinel: the run's genesis is anchored at the current
/// epoch's start, millions of slots in, so no real advertisement can collide
/// with it — and a node that has told us nothing and a node finalized at slot
/// zero are equally unready.
pub const NO_ADVERTISED_FINAL: u32 = 0;

/// How many times one peer's ticket plan may be handed back and resumed on a
/// fresh connection; see [`EmuShared::return_ticket_plan`].
pub const MAX_TICKET_RESUMPTIONS: u8 = 3;

/// How many times this run's report distribution may be handed back and
/// resumed; see [`EmuShared::return_report_plan`].
///
/// Three, the same as the tickets. One would not be enough: the connections
/// that die are the ones the node closed over a deliberate fault, and a run
/// poses several of those -- `ce145-recv-3` closed four connections on bad
/// tickets before the distribution slot arrived.
pub const MAX_REPORT_RESUMPTIONS: u8 = 3;

impl EmuShared {
    /// Take `peer`'s ticket plan, leaving nothing behind.
    ///
    /// Returns `None` once taken, so a second connection to the same peer does
    /// not deliver the same tickets twice.
    pub fn take_ticket_plan(&self, peer: u16) -> Option<Vec<ScheduledTicket>> {
        lock(&self.ticket_plans)
            .remove(&peer)
            .filter(|p| !p.is_empty())
    }

    /// Give `peer`'s undelivered tickets back, for its next connection to
    /// resume.
    ///
    /// A plan is taken whole by one connection, and the sender holds that
    /// connection for the plan's whole life — so a node that answers a bad
    /// ticket by closing the connection (`findings.md` §45) used to cost that
    /// peer every delivery still to come, silently. The emulator re-dials; the
    /// remainder goes back here so the new connection picks it up where the
    /// old one died (§47).
    ///
    /// Bounded, and `false` once the bound is reached: the close is the node's
    /// behaviour, not a transport error, so a node that closes on every ticket
    /// must not be able to keep the harness re-sending for the whole window.
    pub fn return_ticket_plan(&self, peer: u16, rest: Vec<ScheduledTicket>) -> bool {
        if rest.is_empty() {
            return false;
        }
        let mut resumptions = lock(&self.ticket_resumptions);
        let taken = resumptions.entry(peer).or_insert(0);
        if *taken >= MAX_TICKET_RESUMPTIONS {
            return false;
        }
        *taken += 1;
        drop(resumptions);
        lock(&self.ticket_plans).insert(peer, rest);
        true
    }

    /// Take this run's CE 134 shares, leaving nothing behind.
    ///
    /// Claimed whole by one connection, so two cannot share the same bundle
    /// to the node and have it refuse the second as a duplicate.
    pub fn take_share_plan(&self) -> Vec<ScheduledShare> {
        std::mem::take(&mut *lock(&self.share_plan))
    }

    /// Take this run's CE 135 distribution, leaving nothing behind.
    ///
    /// Claimed once, like the submission: the same report sent twice is a
    /// duplicate the node is right to drop, which would read as a failure to
    /// include it.
    pub fn take_report_plan(&self) -> Option<ScheduledReport> {
        lock(&self.report_plan).take()
    }

    /// Read this run's CE 135 distribution without taking it, if `peer` is
    /// one of the validators that may send it.
    ///
    /// The slot and the NUT index are all a distributor needs to compose,
    /// and composing is pure -- so it happens off a peek, and the claim is
    /// taken in the distribution slot, at the moment the frame can go out.
    /// Taken at plan time instead, it bound the run's one distribution to
    /// one connection for the seven to eleven slots the distributor spent
    /// asleep (`findings.md` §54).
    pub fn peek_report_plan(&self, peer: u16) -> Option<(u32, u16)> {
        lock(&self.report_plan)
            .as_ref()
            .filter(|p| p.cohort.contains(&peer))
            .map(|p| (p.slot, p.nut))
    }

    /// Take this run's CE 135 distribution, but only on a connection to a
    /// validator that may send it.
    ///
    /// Checked before taking, not after: a peer that took a plan it may not
    /// send would have to put it back, and another connection could claim it
    /// in between.
    ///
    /// Any member of the core's cohort, not one named validator. Every
    /// signer of a guarantee may distribute it, and insisting on one made
    /// the whole exercise depend on that validator having a live connection
    /// in the distribution slot.
    pub fn claim_report_plan(&self, peer: u16) -> Option<ScheduledReport> {
        let mut plan = lock(&self.report_plan);
        if plan.as_ref().is_some_and(|p| p.cohort.contains(&peer)) {
            plan.take()
        } else {
            None
        }
    }

    /// Give this run's report distribution back, for another connection to
    /// send.
    ///
    /// The claim is taken before the attempt -- it has to be, or two
    /// connections to the same cohort member would distribute the same
    /// report and the node would be right to drop the second as a
    /// duplicate. Taken and not returned, it cost the run its whole CE 135
    /// exercise: `claim_report_plan` binds the plan to one connection, the
    /// distributor then sleeps until the distribution slot, and a node that
    /// closed the connection over a bad ticket in between (`findings.md`
    /// §45) left `open_bi` failing on a dead connection with the plan gone.
    /// `(135, 'rx')` was zero in every run on record and
    /// `n3_ce135_inclusion` reported *not exercised* every time
    /// (`findings.md` §54).
    ///
    /// `plan` is recomposed by the caller for a slot still ahead, not the
    /// one that has just passed: the core assignment and the cohort are
    /// properties of the slot, so a plan moved forward names a different
    /// sender when the rotation says so, and the next claimer may be a
    /// different peer than the one that just failed.
    ///
    /// Bounded, and `false` once the bound is reached, for the reason
    /// [`EmuShared::return_ticket_plan`] is bounded: the close is the node's
    /// behaviour, not a transport error.
    pub fn return_report_plan(&self, plan: ScheduledReport) -> bool {
        let mut taken = lock(&self.report_resumptions);
        if *taken >= MAX_REPORT_RESUMPTIONS {
            return false;
        }
        *taken += 1;
        drop(taken);
        *lock(&self.report_plan) = Some(plan);
        // Always notifies, even though the value does not change: the
        // waiters are waiting on the change, not on the value.
        self.plans_bump.send_replace(true);
        true
    }

    /// Take this run's CE 133 submission, leaving nothing behind.
    ///
    /// `None` once taken, so a second connection does not submit the same
    /// package twice -- which a node would be right to treat as a duplicate.
    /// Take the whole submission plan, leaving nothing behind.
    ///
    /// A list, not one entry: a run poses the honest submission and each
    /// injected fault in turn, and they are claimed together so a second
    /// connection cannot interleave with the first.
    pub fn take_submission_plan(&self) -> Vec<SubmissionSchedule> {
        std::mem::take(&mut *lock(&self.submission_plan))
    }

    /// True for the first caller only: the sync probes are assertions about
    /// the node, so one answer is the whole evidence.
    pub fn claim_sync_probe(&self) -> bool {
        self.sync_probe_pending.swap(false, Ordering::SeqCst)
    }

    /// Record a finalized slot the NUT advertised, keeping the highest.
    ///
    /// Monotonic because the advertisements are not: they arrive on five
    /// connections at once, and a message that was in flight while another
    /// overtook it would otherwise walk the watermark backwards.
    pub fn note_nut_final(&self, slot: u32) {
        self.nut_final_slot.fetch_max(slot, Ordering::SeqCst);
    }

    /// The highest finalized slot the NUT has advertised, or
    /// [`NO_ADVERTISED_FINAL`].
    pub fn nut_final_slot(&self) -> u32 {
        self.nut_final_slot.load(Ordering::SeqCst)
    }
}

impl Emulator {
    /// Bind one endpoint per emulated validator in `emu_indices`.
    ///
    /// The endpoint for validator `i` listens on `127.0.0.1:(base_port + i)`
    /// with the Ed25519 secret `SecretKeyset::trivial(i)` and identifies as a
    /// non-builder peer for `genesis_hash`.
    pub async fn n0(
        emu_indices: Vec<usize>,
        genesis_hash: [u8; 32],
        base_port: u16,
    ) -> Result<Self, EmuError> {
        Self::n0_on(
            Arc::new(QuicTransport),
            emu_indices,
            genesis_hash,
            base_port,
        )
        .await
    }

    /// [`Emulator::n0`] on a chosen carrier.
    ///
    /// The QUIC one is what grades a real node. An in-process transport is
    /// what a simulated node is graded on, where a run costs no sockets and no
    /// handshakes.
    pub async fn n0_on(
        transport: Arc<dyn Transport>,
        emu_indices: Vec<usize>,
        genesis_hash: [u8; 32],
        base_port: u16,
    ) -> Result<Self, EmuError> {
        let config = EndpointConfig {
            genesis_hash,
            builder: false,
        };
        let endpoints = async {
            let mut endpoints = Vec::with_capacity(emu_indices.len());
            for &i in &emu_indices {
                let secret = SecretKeyset::trivial(i as u32).ed25519;
                let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, base_port + i as u16));
                let endpoint = transport
                    .listen(config.clone(), SigningKey::from(secret.to_bytes()), addr)
                    .await?;
                endpoints.push(Arc::from(endpoint));
            }
            Ok::<_, EmuError>(endpoints)
        }
        .await?;
        Ok(Self {
            transport,
            endpoints,
            emu_indices,
            genesis_hash,
            trace: Arc::new(Mutex::new(Trace::default())),
            obs: Arc::new(Mutex::new(ObsLog::new())),
            nut_blocks: Arc::new(Mutex::new(Vec::new())),
            ticket_plans: Arc::new(Mutex::new(HashMap::new())),
            ticket_resumptions: Arc::new(Mutex::new(HashMap::new())),
            plans_set: Arc::new(watch::channel(false).0),
            submission_plan: Arc::new(Mutex::new(Vec::new())),
            submissions: Arc::new(Mutex::new(Vec::new())),
            sharing_answer: Arc::new(Mutex::new(None)),
            report_plan: Arc::new(Mutex::new(None)),
            report_resumptions: Arc::new(Mutex::new(0)),
            harness_reports: Arc::new(Mutex::new(Vec::new())),
            withheld_report: Arc::new(Mutex::new(None)),
            nut_bundles_asked: Arc::new(Mutex::new(Vec::new())),
            distributed: Arc::new(Mutex::new(Vec::new())),
            share_plan: Arc::new(Mutex::new(Vec::new())),
            shared_to_nut: Arc::new(Mutex::new(Vec::new())),
            avail_plan: Arc::new(Mutex::new(None)),
            avail_set: Arc::new(watch::channel(false).0),
            fetched_shards: Arc::new(Mutex::new(std::collections::HashSet::new())),
            last_assured: Arc::new(Mutex::new(std::collections::HashMap::new())),
            shards_served: Arc::new(Mutex::new(Vec::new())),
            servable: Arc::new(Mutex::new(Vec::new())),
            serve_faults: Arc::new(Mutex::new(crate::avail_io::ServeFaults::default())),
            harness_roots: Arc::new(Mutex::new(Vec::new())),
            shards_asked: Arc::new(Mutex::new(Vec::new())),
            segment_shards_asked: Arc::new(Mutex::new(Vec::new())),
            bundles_requested: Arc::new(Mutex::new(Vec::new())),
            asked_unknown_bundle: Arc::new(Mutex::new(false)),
            exportless_root: Arc::new(Mutex::new(None)),
            asked_exportless_bundle: Arc::new(Mutex::new(false)),
            segment_shards_served: Arc::new(Mutex::new(Vec::new())),
            segments_served: Arc::new(Mutex::new(Vec::new())),
            assurances_offered: Arc::new(Mutex::new(Vec::new())),
            deliveries: Arc::new(Mutex::new(Vec::new())),
            ce128_probes: Arc::new(Mutex::new(Vec::new())),
            ce129_probes: Arc::new(Mutex::new(Vec::new())),
            sharing_seen: Arc::new(Mutex::new(Vec::new())),
            reports_seen: Arc::new(Mutex::new(Vec::new())),
            assurances_seen: Arc::new(Mutex::new(Vec::new())),
            connection_ends: Arc::new(Mutex::new(Vec::new())),
            harness_import_source: Arc::new(Mutex::new(None)),
            solicit_package: Arc::new(Mutex::new(None)),
            preimage_solicited: Arc::new(Mutex::new(false)),
            preimages_announced: Arc::new(Mutex::new(Vec::new())),
            preimage_requests: Arc::new(Mutex::new(Vec::new())),
            provocations: Arc::new(Mutex::new(Vec::new())),
            nut_alive_after: Arc::new(Mutex::new(None)),
            restart: Arc::new(Mutex::new(None)),
            flood: Arc::new(Mutex::new(None)),
            nut_announced_preimages: Arc::new(Mutex::new(Vec::new())),
            nut_announcements: Arc::new(Mutex::new(Vec::new())),
            nut_judgments: Arc::new(Mutex::new(Vec::new())),
            nut_reports_asked: Arc::new(Mutex::new(Vec::new())),
            published_judgments: Arc::new(Mutex::new(Vec::new())),
            claimed_held_judgment: Arc::new(Mutex::new(false)),
            claimed_unknown_judgment: Arc::new(Mutex::new(false)),
            judgment_probe_secs: Arc::new(Mutex::new(None)),
            sync_probe_pending: Arc::new(AtomicBool::new(true)),
            nut_final_slot: Arc::new(AtomicU32::new(NO_ADVERTISED_FINAL)),
            announce: broadcast::Sender::new(ANNOUNCE_BUFFER),
        })
    }

    /// Hand each emulated validator the tickets it is to deliver to the NUT.
    ///
    /// Whichever side opens the first connection to a peer delivers that
    /// peer's plan; see [`EmuShared::ticket_plans`].
    pub fn set_ticket_plans(&self, plans: HashMap<u16, Vec<ScheduledTicket>>) {
        *lock(&self.ticket_plans) = plans;
        // After the map, never before: a sender woken by this goes straight
        // to `take_ticket_plan`. `send_replace` rather than `send` so the flag
        // sticks even when no sender is listening yet.
        self.plans_set.send_replace(true);
    }

    /// Set the CE 133 submission for this run.
    ///
    /// Gated behind the same flag as the ticket plans and for the same
    /// reason: a plan written while the node is still importing the seeded
    /// chain names a slot the submission will not arrive in.
    pub fn set_submission_plan(&self, plan: Vec<SubmissionSchedule>) {
        // No answer yet: it is signed over the report the package refines
        // to, and the package is not built until shortly before its slot.
        *lock(&self.submission_plan) = plan;
        self.plans_set.send_replace(true);
    }

    /// CE 133 submissions the emulator made, with what the node did with them.
    pub fn submissions(&self) -> Arc<Mutex<Vec<SubmittedPackage>>> {
        Arc::clone(&self.submissions)
    }

    /// The CE 134 answer planned for this run, if any. The lane reads the
    /// report hash out of it to compare the node's own against.
    pub fn sharing_answer(&self) -> Arc<Mutex<Option<SharingAnswer>>> {
        Arc::clone(&self.sharing_answer)
    }

    /// Set the reference-guaranteed report this run distributes to the NUT.
    ///
    /// Behind the same gate as the other plans: a report distributed while
    /// the node is still importing names a slot it will not act in.
    ///
    /// This plan is a rehearsal. The distributor recomposes the report in
    /// its own slot, against a newer anchor, and that is the package that
    /// goes on the wire -- so nothing here may be treated as naming what
    /// the node will be sent. What a later submission imports from is
    /// therefore recorded by the distributor after the send, not here; see
    /// [`start_report_distribution`].
    pub fn set_report_plan(&self, plan: ScheduledReport) {
        *lock(&self.report_plan) = Some(plan);
        self.plans_set.send_replace(true);
    }

    /// Record a report the reference composed, so the harness can serve it.
    ///
    /// Both of this run's reports go here: the one distributed over CE 135
    /// and the one deliberately withheld. A node that is told either is
    /// invalid may ask for it over CE 136 and for its bundle over CE 147,
    /// and `simple.md:801` and `:589-590` are duties the harness has to
    /// make answerable before it can grade them.
    pub fn add_harness_report(&self, plan: ScheduledReport) {
        lock(&self.harness_reports).push(plan);
    }

    /// Set the report this run guarantees, judges invalid and withholds.
    ///
    /// Also added to [`Emulator::add_harness_report`] by the caller: the
    /// point of withholding it is that the node has not *received* it, not
    /// that the harness cannot answer for it. Withholding it and then
    /// refusing to serve it would pose `:801` and make passing impossible.
    pub fn set_withheld_report(&self, plan: ScheduledReport) {
        *lock(&self.withheld_report) = Some(plan);
    }

    /// The report this run withheld, for the lane's `withheld` field.
    pub fn withheld_report(&self) -> Option<ScheduledReport> {
        lock(&self.withheld_report).clone()
    }

    /// CE 147 bundle requests the NUT opened.
    pub fn nut_bundles_asked(&self) -> Arc<Mutex<Vec<m2_scenario::scenarios::n5::BundleAsked>>> {
        Arc::clone(&self.nut_bundles_asked)
    }

    /// Take back a report plan no connection claimed.
    ///
    /// `Some` means it was never distributed: exactly one validator in the
    /// cohort may send it, and a run with no connection to that validator
    /// leaves the plan here. The run asks after the window, so the reason
    /// the CE 135 inclusion rows went ungraded is on the record.
    pub fn unclaimed_report_plan(&self) -> Option<ScheduledReport> {
        lock(&self.report_plan).take()
    }

    /// Reports the emulator distributed, for the inclusion rows.
    pub fn distributed(&self) -> Arc<Mutex<Vec<DistributedReport>>> {
        Arc::clone(&self.distributed)
    }

    /// Set the CE 134 shares this run opens to the NUT.
    pub fn set_share_plan(&self, plan: Vec<ScheduledShare>) {
        *lock(&self.share_plan) = plan;
        self.plans_set.send_replace(true);
    }

    /// CE 134 shares the emulator opened, with the node's answers.
    pub fn shared_to_nut(&self) -> Arc<Mutex<Vec<SharedToNut>>> {
        Arc::clone(&self.shared_to_nut)
    }

    /// A handle that can set this run's availability plan.
    ///
    /// Handed out rather than setting through the `Emulator` itself,
    /// because the plan is written by a task that outlives this borrow: it
    /// is built mid-run, once the NUT has published a report of its own, and
    /// by then the emulator has been moved into the run's observation
    /// source.
    pub fn avail_planner(&self) -> AvailPlanner {
        AvailPlanner {
            plan: Arc::clone(&self.avail_plan),
            set: Arc::clone(&self.avail_set),
        }
    }

    /// CE 147 bundle requests the harness made of the NUT, and what came
    /// back.
    pub fn bundles_requested(
        &self,
    ) -> Arc<Mutex<Vec<m2_scenario::scenarios::n5::BundleRequested>>> {
        Arc::clone(&self.bundles_requested)
    }

    /// Where to publish the erasure root of a package the NUT guaranteed
    /// that exported nothing, for CE 147 to ask about.
    ///
    /// A slot the runner fills rather than a field of the plan, and filled
    /// late: the packages of that shape go out after the one the
    /// availability plan is built from, so the root does not exist when the
    /// plan does (`findings.md` §50). Writing it twice is harmless -- the
    /// second root is simply the one asked for if no validator has got
    /// there yet.
    pub fn exportless_root(&self) -> Arc<Mutex<Option<[u8; 32]>>> {
        Arc::clone(&self.exportless_root)
    }

    pub fn shards_served(&self) -> Arc<Mutex<Vec<m2_scenario::scenarios::n4::ShardServed>>> {
        Arc::clone(&self.shards_served)
    }

    /// Hold a bundle's shards, so the NUT can fetch them over CE
    /// 137/138/139/140.
    ///
    /// The coding and the justifications are the engine's, through the
    /// oracle, for the reason the rest of this harness takes them from
    /// there: a harness that built its own would be serving the node a
    /// second implementation of Reed-Solomon and then grading it for
    /// disagreeing.
    ///
    /// The root is not chosen here -- it falls out of the bytes. It matches
    /// a root the node will ask about only because the bundle is one the
    /// reference guaranteed and the package exported nothing, which is what
    /// makes `make_available` over an empty segment set reproduce the root
    /// the report declares (`findings.md` §50).
    pub fn hold_available(
        &self,
        chain: &m2_reference::chain::RefChain,
        bundle: Vec<u8>,
        segments: Vec<Vec<u8>>,
        shard_count: u16,
    ) -> Result<[u8; 32], m2_reference::chain::ChainError> {
        let segment_count = segments.len();
        let shards = m2_reference::availability::make_available(
            chain.oracle(),
            bundle,
            segments,
            shard_count,
        )?;
        let erasure_root = shards.erasure_root;
        lock(&self.servable).push(crate::avail_io::ServableShards {
            erasure_root,
            shards,
            segment_count,
        });
        Ok(erasure_root)
    }

    /// Choose which validators spoil the shards they serve.
    ///
    /// Left empty by default, so the serve path is honest until a run asks
    /// for a fault. See [`crate::avail_io::ServeFaults`] for why that is the
    /// default and not a convenience.
    pub fn set_serve_faults(&self, faults: crate::avail_io::ServeFaults) {
        *lock(&self.serve_faults) = faults;
    }

    /// CE 137/138 requests the NUT made of the harness.
    pub fn shards_asked(&self) -> Arc<Mutex<Vec<m2_scenario::scenarios::n4::ShardAsked>>> {
        Arc::clone(&self.shards_asked)
    }

    /// Roots the harness guaranteed and holds shards of, with the cohort
    /// that signed each: what a fetch row grades the node's choice against.
    pub fn harness_roots(&self) -> Arc<Mutex<Vec<m2_scenario::scenarios::n4::HarnessRoot>>> {
        Arc::clone(&self.harness_roots)
    }

    /// CE 139/140 requests the NUT made of the harness.
    pub fn segment_shards_asked(
        &self,
    ) -> Arc<Mutex<Vec<m2_scenario::scenarios::n4::SegmentShardsAsked>>> {
        Arc::clone(&self.segment_shards_asked)
    }

    /// CE 139/140 replies the NUT served.
    pub fn segment_shards_served(
        &self,
    ) -> Arc<Mutex<Vec<m2_scenario::scenarios::n4::SegmentShardsServed>>> {
        Arc::clone(&self.segment_shards_served)
    }

    /// CE 148 replies the NUT served.
    pub fn segments_served(&self) -> Arc<Mutex<Vec<m2_scenario::scenarios::n4::SegmentsServed>>> {
        Arc::clone(&self.segments_served)
    }

    /// CE 141 assurances the emulator offered the NUT.
    pub fn assurances_offered(
        &self,
    ) -> Arc<Mutex<Vec<m2_scenario::scenarios::n4::AssuranceOffered>>> {
        Arc::clone(&self.assurances_offered)
    }

    /// The tickets the emulator put on the wire, with their send times.
    pub fn deliveries(&self) -> Arc<Mutex<Vec<DeliveredTicket>>> {
        Arc::clone(&self.deliveries)
    }

    /// CE 128 replies the node under test gave the emulator.
    pub fn ce128_probes(&self) -> Arc<Mutex<Vec<Ce128Probe>>> {
        Arc::clone(&self.ce128_probes)
    }

    /// CE 129 replies the node under test gave the emulator.
    pub fn ce129_probes(&self) -> Arc<Mutex<Vec<Ce129Probe>>> {
        Arc::clone(&self.ce129_probes)
    }

    /// CE 134 sharing streams the NUT opened to an emulated co-guarantor.
    pub fn sharing_seen(&self) -> Arc<Mutex<Vec<SharingSeen>>> {
        Arc::clone(&self.sharing_seen)
    }

    /// CE 135 report distributions the NUT sent.
    pub fn assurances_seen(&self) -> Arc<Mutex<Vec<crate::avail_io::RawAssurance>>> {
        Arc::clone(&self.assurances_seen)
    }

    /// CE 144 audit announcements the NUT broadcast, with the peer each
    /// reached.
    pub fn nut_announcements(&self) -> m2_scenario::scenarios::n5::HeardAnnouncements {
        Arc::clone(&self.nut_announcements)
    }

    /// CE 145 judgments the NUT published, with the peer each reached.
    pub fn nut_judgments(&self) -> m2_scenario::scenarios::n5::HeardJudgments {
        Arc::clone(&self.nut_judgments)
    }

    /// CE 136 work-report requests the NUT opened.
    pub fn nut_reports_asked(&self) -> m2_scenario::scenarios::n5::ReportsAsked {
        Arc::clone(&self.nut_reports_asked)
    }

    /// Negative judgments the harness published to the NUT.
    pub fn published_judgments(
        &self,
    ) -> Arc<Mutex<Vec<m2_scenario::scenarios::n5::PublishedJudgment>>> {
        Arc::clone(&self.published_judgments)
    }

    /// Let the run publish a negative judgment, waiting at most `secs` for
    /// the node to give the forwarding probe a subject.
    ///
    /// Off unless called: telling a node its own honest work is invalid is
    /// not something a run that did not ask for N5 has consented to.
    pub fn publish_negative_judgments(&self, secs: u64) {
        *lock(&self.judgment_probe_secs) = Some(secs);
    }

    /// Connections that ended during the run, with the reason each gave.
    ///
    /// Read as a snapshot when the observation window closes, not at report
    /// time: the teardown that follows ends every remaining connection, and
    /// an end recorded then says nothing about the node (`findings.md` §29).
    pub fn connection_ends(&self) -> Vec<ConnectionEnded> {
        lock(&self.connection_ends).clone()
    }

    pub fn reports_seen(&self) -> Arc<Mutex<Vec<ReportSeen>>> {
        Arc::clone(&self.reports_seen)
    }

    /// The state every connection handler shares, over `ref_chain`.
    pub fn shared(&self, ref_chain: Arc<RefChain>) -> EmuShared {
        EmuShared {
            transport: Arc::clone(&self.transport),
            ref_chain,
            trace: Arc::clone(&self.trace),
            obs: Arc::clone(&self.obs),
            nut_blocks: Arc::clone(&self.nut_blocks),
            announce: self.announce.clone(),
            ticket_plans: Arc::clone(&self.ticket_plans),
            ticket_resumptions: Arc::clone(&self.ticket_resumptions),
            plans_set: self.plans_set.subscribe(),
            plans_bump: Arc::clone(&self.plans_set),
            submission_plan: Arc::clone(&self.submission_plan),
            submissions: Arc::clone(&self.submissions),
            sharing_answer: Arc::clone(&self.sharing_answer),
            report_plan: Arc::clone(&self.report_plan),
            report_resumptions: Arc::clone(&self.report_resumptions),
            harness_reports: Arc::clone(&self.harness_reports),
            withheld_report: Arc::clone(&self.withheld_report),
            nut_bundles_asked: Arc::clone(&self.nut_bundles_asked),
            distributed: Arc::clone(&self.distributed),
            share_plan: Arc::clone(&self.share_plan),
            avail_plan: Arc::clone(&self.avail_plan),
            fetched_shards: Arc::clone(&self.fetched_shards),
            last_assured: Arc::clone(&self.last_assured),
            avail_set: self.avail_set.subscribe(),
            shards_served: Arc::clone(&self.shards_served),
            servable: Arc::clone(&self.servable),
            serve_faults: Arc::clone(&self.serve_faults),
            harness_roots: Arc::clone(&self.harness_roots),
            shards_asked: Arc::clone(&self.shards_asked),
            segment_shards_asked: Arc::clone(&self.segment_shards_asked),
            bundles_requested: Arc::clone(&self.bundles_requested),
            asked_unknown_bundle: Arc::clone(&self.asked_unknown_bundle),
            exportless_root: Arc::clone(&self.exportless_root),
            asked_exportless_bundle: Arc::clone(&self.asked_exportless_bundle),
            segment_shards_served: Arc::clone(&self.segment_shards_served),
            segments_served: Arc::clone(&self.segments_served),
            assurances_offered: Arc::clone(&self.assurances_offered),
            shared_to_nut: Arc::clone(&self.shared_to_nut),
            deliveries: Arc::clone(&self.deliveries),
            ce128_probes: Arc::clone(&self.ce128_probes),
            ce129_probes: Arc::clone(&self.ce129_probes),
            sharing_seen: Arc::clone(&self.sharing_seen),
            reports_seen: Arc::clone(&self.reports_seen),
            assurances_seen: Arc::clone(&self.assurances_seen),
            connection_ends: Arc::clone(&self.connection_ends),
            harness_import_source: Arc::clone(&self.harness_import_source),
            solicit_package: Arc::clone(&self.solicit_package),
            preimage_solicited: Arc::clone(&self.preimage_solicited),
            preimages_announced: Arc::clone(&self.preimages_announced),
            preimage_requests: Arc::clone(&self.preimage_requests),
            provocations: Arc::clone(&self.provocations),
            nut_alive_after: Arc::clone(&self.nut_alive_after),
            restart: Arc::clone(&self.restart),
            flood: Arc::clone(&self.flood),
            nut_announced_preimages: Arc::clone(&self.nut_announced_preimages),
            nut_announcements: Arc::clone(&self.nut_announcements),
            nut_judgments: Arc::clone(&self.nut_judgments),
            nut_reports_asked: Arc::clone(&self.nut_reports_asked),
            published_judgments: Arc::clone(&self.published_judgments),
            claimed_held_judgment: Arc::clone(&self.claimed_held_judgment),
            claimed_unknown_judgment: Arc::clone(&self.claimed_unknown_judgment),
            judgment_probe_secs: Arc::clone(&self.judgment_probe_secs),
            sync_probe_pending: Arc::clone(&self.sync_probe_pending),
            nut_final_slot: Arc::clone(&self.nut_final_slot),
            // Every validator but one is emulated, so the node under test
            // is the index this list does not hold.
            nut_index: nut_index_of(&self.emu_indices),
        }
    }

    /// Sender for live block announcements; see [`Emulator::announce`].
    pub fn announce_tx(&self) -> broadcast::Sender<Vec<u8>> {
        self.announce.clone()
    }

    /// Validator index of each endpoint, positionally.
    pub fn emu_indices(&self) -> &[usize] {
        &self.emu_indices
    }

    /// The bound addresses of the five endpoints.
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.endpoints
            .iter()
            .map(|endpoint| endpoint.local_addr())
            .collect()
    }

    /// The shared message trace recorder.
    pub fn trace(&self) -> Arc<Mutex<Trace>> {
        Arc::clone(&self.trace)
    }

    /// The shared observation log.
    pub fn obs(&self) -> Arc<Mutex<ObsLog>> {
        Arc::clone(&self.obs)
    }

    /// The shared store of blocks fetched from the NUT (announce, then CE 128).
    pub fn nut_blocks(&self) -> Arc<Mutex<Vec<NutBlock>>> {
        Arc::clone(&self.nut_blocks)
    }

    /// Spawn one reactive accept task per endpoint, serving the N0 subset from
    /// `ref_chain`. The returned handle completes when every accept task ends
    /// (i.e. once the endpoints are closed).
    pub fn accept_loop(&self, ref_chain: Arc<RefChain>) -> JoinHandle<()> {
        let handle = tokio::runtime::Handle::current();
        let shared = self.shared(ref_chain);
        let tasks: Vec<JoinHandle<()>> = self
            .endpoints
            .iter()
            .enumerate()
            .map(|(i, endpoint)| {
                let endpoint = Arc::clone(endpoint);
                let shared = shared.clone();
                let peer_index = self.emu_indices[i] as u16;
                let genesis_hash = self.genesis_hash;
                handle.spawn(async move {
                    endpoint_task(endpoint, peer_index, genesis_hash, shared).await;
                })
            })
            .collect();
        handle.spawn(async move {
            futures::future::join_all(tasks).await;
        })
    }
}

/// The framed UP 0 announcement for `block`, advertising the chain's current
/// head as final.
///
/// Shared by the announcements a connection sends when it opens and by the ones
/// the slot driver broadcasts later, so both describe the chain the same way.
pub fn announcement_wire(block: &Block, ref_chain: &RefChain) -> Result<Vec<u8>, EmuError> {
    let ann = Announcement {
        header: (**block.header).clone(),
        final_block: reference_head(ref_chain)?,
    };
    Ok(frame_message(&ann.encode()))
}

/// What the reference chain advertises as final: its own head.
///
/// The head, asked for directly, rather than the last entry of the whole
/// chain. The two are the same block, but one of them is a round trip
/// carrying every block the run has ever authored, once per announcement
/// and once per handshake, and the chain only grows.
fn reference_head(ref_chain: &RefChain) -> Result<Final, EmuError> {
    let (hash, slot) = ref_chain
        .best_block()
        .map_err(|e| EmuError::Protocol(e.to_string()))?;
    Ok(Final {
        header_hash: HeaderHash::from(hash),
        slot,
    })
}

/// The reference chain's blocks, or none and a line saying why.
///
/// The UP 0 and CE 128 paths below return nothing: there is nowhere to hand
/// an error, and an emulated validator that does not answer is also what a
/// dead stream looks like. An oracle failure is not that, so it says so
/// where a run's log will show it rather than passing for a quiet peer --
/// grading a node against a harness that could not reach its own engine is
/// the one outcome worth refusing.
fn chain_blocks_or_report(ref_chain: &RefChain, during: &str) -> Option<Vec<Block>> {
    match ref_chain.chain_blocks() {
        Ok(blocks) => Some(blocks),
        Err(e) => {
            eprintln!("[emu] {during}: could not read the reference chain: {e}");
            None
        }
    }
}

/// Announcements buffered per UP 0 subscriber.
///
/// A slot is 6 s and a stream only falls behind if its write stalls, so a few
/// slots of slack is plenty; a lagging subscriber drops the oldest and keeps
/// going rather than stalling the driver.
const ANNOUNCE_BUFFER: usize = 16;

/// Dial the NUT as emulated validator `index` and run the N0 reactive handler
/// on the connection: verify the NUT's cert/ALPN (the handshake proves it),
/// open UP 0 as the connection initiator, then serve the NUT's CE 128 / CE 129
/// requests. Used where the emulated validator is the preferred initiator
/// (DESIGN.md §4.3).
///
/// `Ok` carries why the connection ended -- the node closing it, an idle
/// timeout, a local drop -- because a caller that re-dials has to be able to
/// say which of those it is answering.
pub async fn dial_nut(
    index: usize,
    genesis_hash: [u8; 32],
    nut_addr: SocketAddr,
    nut_san: String,
    shared: EmuShared,
) -> Result<ConnectionEnd, EmuError> {
    let (ref_chain, trace, obs) = (
        Arc::clone(&shared.ref_chain),
        Arc::clone(&shared.trace),
        Arc::clone(&shared.obs),
    );
    let secret = SecretKeyset::trivial(index as u32).ed25519;
    let config = EndpointConfig {
        genesis_hash,
        builder: false,
    };
    let connection = shared
        .transport
        .connect(
            config,
            SigningKey::from(secret.to_bytes()),
            nut_san,
            nut_addr,
        )
        .await?;
    let peer = index as u16;
    // A completed handshake proves the N0 cert + ALPN contract.
    record(&obs, peer, ObsKind::Other(n0::CERT_ED25519));
    record(&obs, peer, ObsKind::Other(n0::CERT_KEY_MATCH));
    record(&obs, peer, ObsKind::Other(n0::CERT_SAN_OK));
    record(&obs, peer, ObsKind::Other(n0::ALPN_ACCEPTED));
    record(&obs, peer, ObsKind::Other(n0::ALPN_OFFERED));
    record(&obs, peer, ObsKind::Other(n0::ENDPOINT_DIALED));

    // Open UP 0 as the connection initiator and send the genesis handshake.
    let (mut send, recv) = connection
        .open_bi()
        .await
        .map_err(|e| EmuError::Protocol(e.to_string()))?;
    record(&obs, peer, ObsKind::OpenUp0);
    let up0_stream_id = send.id();
    let handshake = Handshake {
        final_block: reference_head(&ref_chain)?,
        leaves: vec![],
    };
    let wire = frame(UP, &handshake.encode());
    trace_record(peer, UP, send.id(), &wire, &trace, TraceDir::Rx);
    let _ = send.write_all(&wire).await;

    // Announce the reference blocks (skip genesis) so the NUT has something to
    // sync and re-announce (N1 authoring is announced like a real author).
    let blocks = ref_chain
        .chain_blocks()
        .map_err(|e| EmuError::Protocol(e.to_string()))?;
    for block in blocks.iter().skip(1) {
        record(&obs, peer, ObsKind::Up0Announce);
        let wire = announcement_wire(block, &ref_chain)?;
        trace_record(peer, UP, send.id(), &wire, &trace, TraceDir::Rx);
        let _ = send.write_all(&wire).await;
    }
    // UP 0 is a persistent stream: keep the send half open for future
    // announcements rather than finishing it (simple.md:108-111). Nothing else
    // writes to it from here, so hand it to a pump task that forwards every
    // block the slot driver authors from now on (A10).
    tokio::spawn(pump_announcements(
        send,
        shared.announce.subscribe(),
        peer,
        up0_stream_id,
        Arc::clone(&trace),
        Arc::clone(&obs),
    ));

    // Read the receive half of the UP 0 stream we opened. The NUT's handshake
    // and its announcements come back on it, and nothing else observes them on
    // an emulator-initiated connection: the accept loop only sees streams the
    // NUT opens. Left unread, the node's whole UP 0 output on these three
    // connections is invisible to the harness (A3).
    tokio::spawn(read_dialed_up0(
        connection.clone(),
        recv,
        peer,
        genesis_hash,
        up0_stream_id,
        shared.clone(),
    ));

    // Deliver the peer's N2 tickets on their own streams, concurrently with
    // the handler — unless the accept side already took the plan.
    start_ticket_delivery(&connection, peer, &shared);
    // And the N3 report, for the same reason the tickets are here: a plan is
    // claimed on the first connection to its peer, whichever side opened it.
    // This was missing, so a run whose designated sender was a peer the
    // emulator dialled had no distributor at all and sent nothing -- the
    // node never saw a CE 135 and the inclusion row failed with no trace of
    // why, in half the runs.
    start_report_distribution(&connection, peer, &shared);
    start_judgment_probes(&connection, peer, &shared);
    start_share_to_nut(&connection, peer, &shared);
    // And availability, which was missing here for the same reason and with
    // the same effect: the N0 preferred-initiator rule means the NUT dials
    // some peers and waits for the rest, so only the peers it dialled ever
    // had an availability exchange. A live run fetched shards for three of
    // five validators and nobody noticed, because three passing rows and
    // five passing rows read alike (`findings.md` §25).
    start_availability(&connection, peer, &shared);
    start_sync_probe(&connection, peer, &shared);

    // Serve the NUT's CE 128 / CE 129 requests on the dialed connection.
    Ok(handle_connection(connection, peer, genesis_hash, shared).await)
}

/// Serve a CE 128 block request against `chain` (genesis-first).
///
/// Ascending-exclusive starts at the child of `header_hash`;
/// descending-inclusive starts at `header_hash` and walks parents. Both are
/// capped at `max_blocks`; an unknown hash is an error (reset the stream).
pub fn serve_ce128(request: &BlockRequest, chain: &[Block]) -> Result<BlockResponse, EmuError> {
    let Some(index) = chain
        .iter()
        .position(|block| block.header.hash().0 == request.header_hash.0)
    else {
        return Err(EmuError::UnknownHash(request.header_hash.0));
    };
    let blocks = match request.direction {
        Direction::AscendingExclusive => chain[index + 1..]
            .iter()
            .take(request.max_blocks as usize)
            .cloned()
            .collect(),
        Direction::DescendingInclusive => chain[..=index]
            .iter()
            .rev()
            .take(request.max_blocks as usize)
            .cloned()
            .collect(),
    };
    Ok(BlockResponse { blocks })
}

/// Serve a CE 129 state request: P0 returns an empty state range.
pub fn serve_ce129(_request: &StateRequest) -> StateResponse {
    StateResponse {
        boundary_nodes: vec![],
        entries: vec![],
    }
}

/// Accept-loop for one emulated validator: record accepts and run the N0
/// reactive handler on each connection.
async fn endpoint_task(
    endpoint: Arc<dyn Listener>,
    peer_index: u16,
    genesis_hash: [u8; 32],
    shared: EmuShared,
) {
    let obs = Arc::clone(&shared.obs);
    while let Some(incoming) = endpoint.accept().await {
        record(&obs, peer_index, ObsKind::Accept);
        let Ok(connection) = incoming.established().await else {
            continue;
        };
        // A completed NUT-initiated handshake proves the N0 cert + ALPN
        // contract (simple.md:7-23,48-59): Ed25519 sig alg, key == on-chain,
        // single SAN, and `jamnp-s/1/..` accepted/offered.
        record(&obs, peer_index, ObsKind::Other(n0::CERT_ED25519));
        record(&obs, peer_index, ObsKind::Other(n0::CERT_KEY_MATCH));
        record(&obs, peer_index, ObsKind::Other(n0::CERT_SAN_OK));
        record(&obs, peer_index, ObsKind::Other(n0::ALPN_ACCEPTED));
        record(&obs, peer_index, ObsKind::Other(n0::ALPN_OFFERED));
        record(&obs, peer_index, ObsKind::Other(n0::NUT_INITIATED));
        // Deliver this peer's tickets on the first connection to it, whichever
        // side opened it: the NUT reaching us first must not cost the peer its
        // whole ticket plan.
        start_ticket_delivery(&connection, peer_index, &shared);
        start_report_distribution(&connection, peer_index, &shared);
        start_judgment_probes(&connection, peer_index, &shared);
        start_share_to_nut(&connection, peer_index, &shared);
        start_availability(&connection, peer_index, &shared);
        start_sync_probe(&connection, peer_index, &shared);
        // One task per connection: with UP 0 persistent the handler runs for
        // the lifetime of the connection, so awaiting it here would stall the
        // accept loop and the peer's redials would never be answered.
        let shared = shared.clone();
        tokio::spawn(async move {
            let reason = handle_connection(connection, peer_index, genesis_hash, shared).await;
            // Nothing re-dials here -- the node is the preferred initiator for
            // this peer, so recovery is its move. Saying so anyway is what
            // makes a node that drops a connection and comes straight back
            // distinguishable from one that never left (`findings.md` §29).
            eprintln!(
                "[connectivity] validator {peer_index}: the NUT-initiated connection ended: {reason}"
            );
        });
    }
}

/// Spawn this peer's availability exchange, once a plan exists.
///
/// Not claimed, unlike the report and the shares: every validator fetches
/// *its own* shard and sends *its own* assurance, so there is nothing here
/// for one connection to take on behalf of the others. Five emulated
/// validators mean five shard indices asked for and five assurances offered,
/// which is what the protocol describes happening.
fn start_availability(connection: &Conn, peer: u16, shared: &EmuShared) {
    let connection = connection.clone();
    let mut avail_set = shared.avail_set.clone();
    let shared = shared.clone();
    tokio::spawn(async move {
        while !*avail_set.borrow_and_update() {
            // Err only once the `Emulator` is dropped, which ends the run.
            if avail_set.changed().await.is_err() {
                return;
            }
        }
        let Some(plan) = lock(&shared.avail_plan).clone() else {
            return;
        };
        // The fetches happen once per validator per run; the assuring that
        // follows them happens on whatever connection is up. A re-dial that
        // fetched again asked for a bundle whose report had left the core,
        // and the node's refusal failed the serve rows (`findings.md` §24).
        //
        // Claimed before the attempt, so two connections for one validator
        // cannot both fetch, and given back below if the attempt never
        // reached the node -- otherwise a connection that died on its way
        // to the first request would cost that validator its fetch for the
        // whole run.
        let fetch_shards = lock(&shared.fetched_shards).insert(peer);
        let ref_chain = Arc::clone(&shared.ref_chain);
        let reached = crate::avail_io::drive_availability(
            &connection,
            peer,
            &plan,
            fetch_shards,
            &shared.trace,
            &shared.obs,
            &shared.shards_served,
            &shared.bundles_requested,
            // One validator asks for a root nobody guaranteed, not all
            // five: the refusal is the same answer whoever asks, and five
            // identical rows would say no more than one while making the
            // report longer. Claimed in the driver, which is where it can
            // also be given back.
            &shared.asked_unknown_bundle,
            &shared.exportless_root,
            &shared.asked_exportless_bundle,
            &shared.segment_shards_served,
            &shared.segments_served,
            &shared.assurances_offered,
            &shared.last_assured,
            // The chain's head, read at send time: the block to assure is
            // whichever one the chain is on, and a hash chosen when the plan
            // was written names a block several slots old by then.
            //
            // The *chain's* head, not the last block the NUT authored. The
            // node authors two slots in six and the harness fills the rest,
            // so the last NUT block is usually several blocks behind the
            // head -- and an assurance anchored there can never be carried,
            // because the on-chain rule refuses an assurances extrinsic
            // whose anchor is not the block's parent (findings.md §14).
            {
                let ref_chain = Arc::clone(&ref_chain);
                move || ref_chain.best_block().ok().map(|(hash, _)| hash)
            },
            // The engine's own answer, asked every slot. A core is engaged
            // when a block carries its guarantee and freed once the report
            // is available, so this is the same kind of value as the anchor
            // above and is read the same way (`findings.md` §21).
            //
            // An unreachable oracle answers "nothing is engaged", which is
            // the safe reading: an assurance claiming no core is vacuous,
            // where one claiming a core that is not engaged is invalid and
            // costs the node the block it would have authored.
            {
                let ref_chain = Arc::clone(&ref_chain);
                move || ref_chain.engaged_cores().unwrap_or_default()
            },
            // Pooled on the reference chain, so the next block it authors
            // carries it. Errors are dropped on purpose: the engine keeps
            // one anchor's pool at a time, so an assurance that arrives
            // after the head has moved is refused, and that is a slot's
            // coverage lost rather than a run that should stop.
            {
                let ref_chain = Arc::clone(&ref_chain);
                move |assurance: &jamnp_s::codec::ce141_145::Assurance, peer: u16| {
                    // Spawned, because `submit_assurances` is a blocking
                    // oracle round-trip and this is called once a slot by
                    // every validator on every connection it holds. Run
                    // inline it competes with the one thing in that loop
                    // with a deadline, which is the assurance send itself.
                    let ref_chain = Arc::clone(&ref_chain);
                    let received = m2_reference::assurance::as_received(assurance, peer);
                    tokio::task::spawn_blocking(move || {
                        let _ = ref_chain.submit_assurances(&[received]);
                    });
                }
            },
            // Read at fetch time rather than at planning: which validator
            // lies is decided by whoever asks the node first, so before that
            // happens there is nobody to leave out.
            &shared.serve_faults,
        )
        .await;
        if fetch_shards && !reached {
            lock(&shared.fetched_shards).remove(&peer);
        }
    });
}

/// Spawn the CE 134 sharer on this connection, if it claims this run's
/// shares.
///
/// Claimed whole by the first connection to reach this point, whichever side
/// opened it, the way the ticket plans are.
fn start_share_to_nut(connection: &Conn, peer: u16, shared: &EmuShared) {
    let connection = connection.clone();
    let mut plans_set = shared.plans_set.clone();
    let shared = shared.clone();
    tokio::spawn(async move {
        let Some(plans) = claim_when_planned(&mut plans_set, || {
            let plans = shared.take_share_plan();
            // Empty means not written yet *or* a run that planned no
            // shares, and the two are not told apart here. A task that
            // waits out a run which never had shares costs an idle await;
            // a task that gave up on a plan not yet written is §19.
            (!plans.is_empty()).then_some(plans)
        })
        .await
        else {
            return;
        };
        for plan in plans {
            crate::report_io::spawn_share_sender(
                connection.clone(),
                plan,
                Arc::clone(&shared.ref_chain),
                Arc::clone(&shared.trace),
                Arc::clone(&shared.obs),
                Arc::clone(&shared.shared_to_nut),
                peer,
            )
            .await;
        }
    });
}

/// Wait for the run's plans, retrying the claim on every change.
///
/// `plans_set` is one gate in front of several plans, and they are written
/// at different times: the ticket plans first, then the report, the shares
/// and the submission. A task that checked the gate once woke on the ticket
/// plans, found the plan it wanted still absent and returned.
///
/// For the shares that was survivable, because any connection may claim
/// them and connections keep arriving. For the report it was not: only one
/// validator in the cohort may distribute it, and a live run found no
/// connection to that validator arriving late enough to claim --
/// `the report for slot 9880680 was never distributed: no connection to
/// validator 2`. The CE 135 inclusion rows went ungraded for the whole run.
///
/// Claiming is the only thing that ends the wait, so a task that is not the
/// one meant to claim simply waits until the run does.
async fn claim_when_planned<T>(
    plans_set: &mut watch::Receiver<bool>,
    mut claim: impl FnMut() -> Option<T>,
) -> Option<T> {
    loop {
        if *plans_set.borrow_and_update() {
            if let Some(claimed) = claim() {
                return Some(claimed);
            }
        }
        // Err only once the `Emulator` is dropped, which ends the run.
        if plans_set.changed().await.is_err() {
            return None;
        }
    }
}

/// Spawn the CE 135 distributor on this connection, if it claims this run's
/// report.
fn start_report_distribution(connection: &Conn, peer: u16, shared: &EmuShared) {
    let connection = connection.clone();
    let mut plans_set = shared.plans_set.clone();
    let shared = shared.clone();
    tokio::spawn(async move {
        loop {
            // Peeked, not claimed: not this connection's to send unless this
            // peer is in the core's cohort, so every other connection waits
            // here for the whole run. Whether *anyone* sent it is a question
            // for after the window, where the run asks it.
            let Some((slot, nut)) =
                claim_when_planned(&mut plans_set, || shared.peek_report_plan(peer)).await
            else {
                return;
            };
            // Composing is pure and costs the run nothing, so every
            // connection in the cohort does it. Returns once the
            // distribution slot has begun.
            let Some(plan) =
                crate::report_io::compose_report_for(&shared.ref_chain, nut, slot).await
            else {
                // Nothing another connection could do better: it would
                // compose from the same reference view and reach the same
                // answer. Looping here would spin.
                return;
            };
            // Claimed in the distribution slot, microseconds before the
            // frame goes out, so a connection that died while this task
            // slept cannot be holding the run's one distribution.
            if shared.claim_report_plan(peer).is_none() {
                // Another cohort member sent it while this task composed.
                // Back to waiting rather than returning: if that send fails
                // and the plan comes back, this connection is a candidate.
                continue;
            }
            if crate::report_io::send_report(
                &connection,
                &plan,
                &shared.trace,
                &shared.obs,
                &shared.distributed,
                peer,
            )
            .await
            {
                // Servable under the hash that actually went out. The plan
                // run.rs recorded was composed against an older anchor, so
                // its report hash is not this one, and a node asking CE 136
                // for what it was sent would be told the harness does not
                // have it.
                //
                // Its shards go with it, and for the same reason: the node
                // is an assurer for the core this report is on, and
                // `simple.md:530-531` has it fetch its own shard from a
                // guarantor before it assures. After the send, not before --
                // the frame is already out, the node needs a moment to read
                // it, and an oracle round trip on the distribution path
                // would spend that moment.
                crate::avail_io::hold_report_shards(
                    &shared.ref_chain,
                    &shared.servable,
                    &shared.harness_roots,
                    &shared.serve_faults,
                    &plan,
                );
                // And the package the import names, for the same reason
                // again. `run.rs` seeds this at planning time so the
                // builder has something before the window opens, but that
                // rehearsal names a package composed against an older
                // anchor -- a package that is never sent, never guaranteed
                // and never included. A builder waiting for *that* to reach
                // a block waits for something that cannot happen: three
                // live runs expired on it while the CE 135 inclusion row
                // beside them passed on the report that really went out.
                //
                // Only when it exports. A distribution carrying nothing
                // leaves the import with no segment to ask for, and the
                // planning-time seed is the better of the two.
                if plan.exports_count > 0 {
                    *lock(&shared.harness_import_source) =
                        Some(m2_reference::reports::ImportSource {
                            package_hash: plan.package_hash,
                            exports_root: plan.exports_root,
                            index: 0,
                        });
                }
                lock(&shared.harness_reports).push(plan);
                return;
            }
            // It never reached the wire, so the claim goes back, aimed at a
            // slot still ahead, and this task stops. It does not try again
            // itself: the connection it holds is the one that just died, and
            // re-claiming on it would spend the whole resumption budget in a
            // few milliseconds without a frame leaving the harness
            // (`findings.md` §54).
            let Some(fresh) = crate::report_io::retarget(&shared.ref_chain, nut, plan.slot) else {
                return;
            };
            let (slot, cohort) = (fresh.slot, fresh.cohort.clone());
            if shared.return_report_plan(fresh) {
                eprintln!(
                    "[distributor] waiting for a connection to one of validator(s) {cohort:?} to \
                     distribute the report in slot {slot}"
                );
            } else {
                eprintln!(
                    "[distributor] the report aimed at slot {slot} is not being handed back \
                     again: {MAX_REPORT_RESUMPTIONS} resumptions is the bound, and a node that \
                     closes every connection must not keep the harness re-sending"
                );
            }
            return;
        }
    });
}

/// Spawn N5's negative-judgment probes on this connection.
///
/// Spawned per connection and claimed once per run, so a re-dial after the
/// node closed one takes over rather than publishing a second copy -- and so
/// a connection that dies before its stream opens gives the claim back
/// instead of spending the run's one probe (`findings.md` §52).
fn start_judgment_probes(connection: &Conn, peer: u16, shared: &EmuShared) {
    let connection = connection.clone();
    let shared = shared.clone();
    tokio::spawn(async move {
        let Some(secs) = *lock(&shared.judgment_probe_secs) else {
            return;
        };
        crate::judgment_io::drive_judgment_probes(
            &connection,
            peer,
            &shared.nut_judgments,
            &shared.reports_seen,
            &shared.withheld_report,
            &shared.claimed_held_judgment,
            &shared.claimed_unknown_judgment,
            &shared.published_judgments,
            secs,
            &shared.trace,
            &shared.obs,
        )
        .await;
    });
}

/// Spawn the ticket sender for `peer` once a plan exists and if its plan has
/// not been taken yet.
///
/// The wait is what makes the connection order and the planning order
/// independent. Connections come up while the node is still importing the
/// seeded chain; the plan is written once it can accept tickets. Reading the
/// map at connect time found it empty and delivered nothing.
fn start_ticket_delivery(connection: &Conn, peer: u16, shared: &EmuShared) {
    let connection = connection.clone();
    let mut plans_set = shared.plans_set.clone();
    let shared = shared.clone();
    tokio::spawn(async move {
        while !*plans_set.borrow_and_update() {
            // Err only once the `Emulator` is dropped, which ends the run.
            if plans_set.changed().await.is_err() {
                return;
            }
        }
        let Some(plan) = shared.take_ticket_plan(peer) else {
            return;
        };
        let rest = spawn_ticket_sender(
            connection,
            plan,
            Arc::clone(&shared.trace),
            Arc::clone(&shared.obs),
            Arc::clone(&shared.deliveries),
            Arc::clone(&shared.nut_final_slot),
            peer,
        )
        .await;
        // Whatever the closed connection took with it goes back for this
        // peer's next one, which `start_ticket_delivery` runs again on
        // (`findings.md` §47).
        shared.return_ticket_plan(peer, rest);
    });
}

/// Application error code used when the emulator refuses a stream: an unknown
/// or refused stream kind, a malformed frame, or a kind outside this subset.
/// The stream is reset; the connection stays up (DESIGN.md `:477`).
const STREAM_REFUSED: u32 = 1;

/// Run the N0 reactive handler on one connection, one task per accepted stream.
///
/// Streams on a JAMNP-S connection are concurrent and independent, and UP 0 is
/// *static*: it stays open for the lifetime of the connection, and closing a
/// peer's incoming static stream is misbehaviour (`simple.md:108-111`). So the
/// accept loop must neither serve streams one at a time — a persistent stream
/// would block every later one — nor drop a stream's halves once its first
/// message is handled. Each accepted stream gets its own task instead, living
/// exactly as long as the peer keeps the stream open.
///
/// Returns why the connection ended, and records it. Discarded, as it was,
/// the harness could not tell a node that closed on purpose from an idle
/// timeout or a local drop -- which was the whole question in `findings.md`
/// §29, and the answer turned out to be a node defect (§30).
async fn handle_connection(
    connection: Conn,
    peer_index: u16,
    genesis_hash: [u8; 32],
    shared: EmuShared,
) -> ConnectionEnd {
    loop {
        let (send, recv) = match connection.accept_bi().await {
            Ok(halves) => halves,
            Err(e) => {
                // The accept says only that there is no stream; the
                // connection under it says what happened.
                let end = connection.end_reason().unwrap_or(ConnectionEnd::Other(e.0));
                lock(&shared.connection_ends).push(ConnectionEnded {
                    peer: peer_index,
                    at_wall_ms: wall_ts(),
                    end: end.clone(),
                });
                return end;
            }
        };
        let connection = connection.clone();
        let announce = shared.announce.subscribe();
        let shared = shared.clone();
        tokio::spawn(async move {
            handle_stream(
                connection,
                send,
                recv,
                peer_index,
                genesis_hash,
                &shared,
                announce,
            )
            .await;
        });
    }
}

/// Serve one accepted stream for its whole lifetime.
///
/// The stream-kind byte arrives once, on the opening frame
/// (`simple.md:122-124`), and selects the handler. CE streams are ephemeral:
/// one request, one response, FIN. UP 0 is persistent: keep reading messages
/// until the peer closes it, and never drop the halves first.
async fn handle_stream(
    connection: Conn,
    mut send: SendHalf,
    recv: RecvHalf,
    peer_index: u16,
    genesis_hash: [u8; 32],
    shared: &EmuShared,
    mut announce: broadcast::Receiver<Vec<u8>>,
) {
    let (ref_chain, trace, obs) = (&*shared.ref_chain, &*shared.trace, &*shared.obs);
    let stream_id = send.id();
    let mut reader = StreamReader::new(recv);
    let (kind, content) = match reader.next().await {
        Ok(Some(frame)) => frame,
        // A clean close before any message: nothing to serve, nothing to refuse.
        Ok(None) => return,
        // An unknown or refused kind byte, or a malformed length prefix.
        Err(_) => return refuse(&mut send, &mut reader),
    };
    trace_record(peer_index, kind, stream_id, &content, trace, TraceDir::Tx);
    match kind {
        UP => {
            handle_up0(
                &connection,
                Some(&mut send),
                peer_index,
                genesis_hash,
                stream_id,
                &content,
                shared,
            )
            .await;
            // UP 0 is static for the lifetime of the connection: serve every
            // further message until the peer closes the stream. Returning here
            // would drop both halves, which the peer reads as its incoming
            // static stream being closed — misbehaviour, and it disconnects.
            // Both halves are live from here: the NUT keeps sending on this
            // stream, and the slot driver keeps authoring blocks to announce
            // back on it (A10).
            loop {
                tokio::select! {
                    incoming = reader.next() => match incoming {
                        Ok(Some((_, content))) => {
                            trace_record(peer_index, UP, stream_id, &content, trace, TraceDir::Tx);
                            handle_up0(
                                &connection,
                                Some(&mut send),
                                peer_index,
                                genesis_hash,
                                stream_id,
                                &content,
                                shared,
                            )
                            .await;
                        }
                        // The peer closed its half: the stream is done, not refused.
                        Ok(None) => break,
                        Err(_) => {
                            refuse(&mut send, &mut reader);
                            break;
                        }
                    },
                    announced = announce.recv() => match announced {
                        Ok(wire) => {
                            record(obs, peer_index, ObsKind::Up0Announce);
                            trace_record(peer_index, UP, stream_id, &wire, trace, TraceDir::Rx);
                            if send.write_all(&wire).await.is_err() {
                                break;
                            }
                        }
                        // Fell behind: skip what was missed rather than stall
                        // the driver. The NUT can still fetch over CE 128.
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        // The sender lives as long as the `Emulator`, so this
                        // only happens at teardown, when the run is over.
                        Err(broadcast::error::RecvError::Closed) => break,
                    },
                }
            }
        }
        CE128 => {
            serve_block_request(
                &mut send, peer_index, &content, stream_id, ref_chain, trace, obs,
            )
            .await
        }
        CE129 => serve_state_request(&mut send, peer_index, &content, stream_id, trace, obs).await,
        CE131 | CE132 => {
            crate::ticket_io::handle_inbound_ticket(kind, &content, peer_index, obs).await;
        }
        // CE 134 is the NUT sharing a package it was given with its
        // co-guarantors; CE 135 is it distributing the resulting report. Both
        // are the node talking, so neither is refused -- the harness records
        // what it said and the N3 lane grades it.
        CE134 => {
            crate::report_io::handle_inbound_sharing(
                &content,
                &mut reader,
                &mut send,
                peer_index,
                obs,
                &shared.sharing_seen,
                &shared.sharing_answer,
            )
            .await;
        }
        CE135 => {
            if let Some(distribution) = crate::report_io::handle_inbound_report(
                &content,
                peer_index,
                obs,
                &shared.reports_seen,
            ) {
                crate::report_io::pool_distributed_report(distribution, ref_chain);
            }
        }
        // The NUT fetching shards of a bundle the *harness* guaranteed
        // (`simple.md:523-583`). An assurer must hold its own shard before
        // it can assure a core, and the only way it gets one for a report
        // the reference distributed is to ask a reference validator for it.
        //
        // Served, not refused: this arm did not exist until 2026-12-12, so
        // a node doing exactly what `:530-531` asks had the stream reset and
        // the run read it as a node that never fetched -- the same defect CE
        // 145 and CE 147 each had before them (`findings.md` §51, §55).
        CE137 | CE138 => {
            crate::avail_io::handle_inbound_shard_request(
                kind,
                &content,
                &mut send,
                peer_index,
                wall_ts(),
                obs,
                &shared.shards_asked,
                &shared.servable,
                crate::avail_io::shard_fault_for(&shared.serve_faults, peer_index),
                trace,
            )
            .await;
        }
        // The NUT fetching segment shards to reconstruct imports
        // (`simple.md:600-651`). Three reconstruct, and `:628-633` has a
        // node that finds them inconsistent re-ask over CE 140, where the
        // justification says which of them lied.
        CE139 | CE140 => {
            crate::avail_io::handle_inbound_segment_shard_request(
                kind,
                &content,
                &mut send,
                peer_index,
                wall_ts(),
                obs,
                &shared.segment_shards_asked,
                &shared.servable,
                crate::avail_io::segment_fault_for(&shared.serve_faults, peer_index),
                trace,
            )
            .await;
        }
        CE141 => {
            crate::avail_io::handle_inbound_assurance(
                &content,
                peer_index,
                obs,
                &shared.assurances_seen,
            );
        }
        // The NUT gossiping a preimage it obtained to its grid neighbours
        // (`simple.md:712-713`). Recorded per peer, because the row grades
        // *which* neighbours heard it and not merely that something was
        // announced.
        CE142 => {
            crate::preimage_io::handle_inbound_announcement(
                &content,
                peer_index,
                obs,
                &shared.nut_announced_preimages,
            );
        }
        // The NUT broadcasting an intent to audit (`simple.md:746-785`).
        // Recorded per peer, because `:750-751` asks for a broadcast to all
        // other auditors and a row grading "was an announcement sent" could
        // not tell that from a node telling one neighbour.
        //
        // Read through `ce144_wire`, which accepts either revision's shape:
        // the pinned node still sends the one `aa0e2b8` replaced
        // (`findings.md` §32), and a lane that refused it would report
        // silence where the node was announcing.
        CE144 => {
            crate::audit_io::handle_inbound_announcement(
                &content,
                peer_index,
                wall_ts(),
                obs,
                &shared.nut_announcements,
            );
        }
        // The NUT publishing the judgment its announcement promised
        // (`simple.md:787-828`). Read, not refused: this arm did not exist
        // until 2026-12-04 and CE 145 fell through to the stream refusal
        // below, so a node auditing correctly had every judgment reset and
        // N5 graded none of it (`findings.md` §51).
        //
        // Recorded per peer, because `:795-799` asks for a broadcast and a
        // row counting judgments without their recipients could not tell a
        // broadcast from one neighbour told five times.
        // An auditor asking for a work-report it was told was invalid
        // (`simple.md:487-504`). Recorded, not refused, and recorded with
        // the peer: `:495-496` says to ask the validator that published the
        // negative judgment first, so which connection it arrived on is the
        // half of the row that is not merely "it asked".
        CE136 => {
            crate::judgment_io::handle_inbound_report_request(
                &content,
                &mut send,
                peer_index,
                wall_ts(),
                obs,
                &shared.nut_reports_asked,
                &shared.harness_reports,
            )
            .await;
        }
        // An auditor asking a guarantor for the bundle it needs to audit
        // (`simple.md:585-598`). Recorded and served, not refused: this arm
        // did not exist until 2026-12-09 and CE 147 fell through to the
        // stream refusal below, so a node asking for a bundle the way
        // `:589-590` describes had the stream reset and the row would have
        // read it as a node that never asked -- the same defect CE 145 had,
        // and the same fix (`findings.md` §51, §55).
        CE147 => {
            crate::audit_io::handle_inbound_bundle_request(
                &content,
                &mut send,
                peer_index,
                wall_ts(),
                obs,
                &shared.nut_bundles_asked,
                &shared.harness_reports,
            )
            .await;
        }
        CE145 => {
            crate::judgment_io::handle_inbound_judgment(
                &content,
                peer_index,
                wall_ts(),
                obs,
                &shared.nut_judgments,
            );
        }
        // Spec-known kinds outside this subset: reset rather than drop, so the
        // refusal is observable to the NUT (DESIGN.md `:477`).
        _ => refuse(&mut send, &mut reader),
    }
}

/// Reset both halves of a stream the emulator will not serve, leaving the
/// connection up.
fn refuse(send: &mut SendHalf, reader: &mut StreamReader) {
    send.reset(STREAM_REFUSED);
    reader.stop(STREAM_REFUSED);
}

/// Forward every announcement the slot driver broadcasts onto one UP 0 send
/// half, for as long as the stream lives.
///
/// A subscriber that falls behind by more than [`ANNOUNCE_BUFFER`] skips what
/// it missed and carries on: dropping announcements on a stalled stream is
/// better than stalling the driver, and the node can still fetch any block it
/// hears about later over CE 128.
async fn pump_announcements(
    mut send: SendHalf,
    mut rx: broadcast::Receiver<Vec<u8>>,
    peer_index: u16,
    stream_id: u64,
    trace: Arc<Mutex<Trace>>,
    obs: Arc<Mutex<ObsLog>>,
) {
    loop {
        match rx.recv().await {
            Ok(wire) => {
                record(&obs, peer_index, ObsKind::Up0Announce);
                trace_record(peer_index, UP, stream_id, &wire, &trace, TraceDir::Rx);
                if send.write_all(&wire).await.is_err() {
                    break;
                }
            }
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

/// Read the receive half of a UP 0 stream the emulator opened, for as long as
/// the NUT keeps it open.
///
/// The mirror of the UP 0 arm of [`handle_stream`], with two differences: the
/// half carries no opening kind byte, since we wrote it when we opened the
/// stream, and nothing is answered — our handshake went out with the open.
async fn read_dialed_up0(
    connection: Conn,
    recv: RecvHalf,
    peer_index: u16,
    genesis_hash: [u8; 32],
    stream_id: u64,
    shared: EmuShared,
) {
    let mut reader = StreamReader::with_kind(recv, UP);
    loop {
        match reader.next().await {
            Ok(Some((_, content))) => {
                trace_record(
                    peer_index,
                    UP,
                    stream_id,
                    &content,
                    &shared.trace,
                    TraceDir::Tx,
                );
                handle_up0(
                    &connection,
                    None,
                    peer_index,
                    genesis_hash,
                    stream_id,
                    &content,
                    &shared,
                )
                .await;
            }
            // The NUT closed its half: the stream is done, not refused.
            Ok(None) => break,
            // Do not reset the stream on a malformed frame: the send half is
            // still carrying our announcements, and resetting would take the
            // whole UP 0 stream down with it.
            Err(_) => break,
        }
    }
}

/// Handle a NUT UP 0 message: an `Announcement` is recorded (`Up0Announce`
/// plus the N0 re-announce observation — the P0 emulator cannot distinguish
/// announce from re-announce) and left unanswered; anything else is a
/// handshake, answered with our own (recording `OpenUp0`).
///
/// `send` is `None` on a stream the emulator opened itself: our handshake went
/// out when the stream was opened, so the NUT's is an answer to it, and
/// answering back would put a second handshake on the stream.
async fn handle_up0(
    connection: &Conn,
    send: Option<&mut SendHalf>,
    peer_index: u16,
    genesis_hash: [u8; 32],
    stream_id: u64,
    content: &[u8],
    shared: &EmuShared,
) {
    let (ref_chain, trace, obs) = (&*shared.ref_chain, &*shared.trace, &*shared.obs);
    if let Ok(announcement) = Announcement::decode(&mut &content[..]) {
        shared.note_nut_final(announcement.final_block.slot);
        record(obs, peer_index, ObsKind::Up0Announce);
        record(obs, peer_index, ObsKind::Other(n0::REANNOUNCED));
        // An announced block outside the reference chain is a NUT-authored
        // block: fetch it over CE 128 and record it (fetch errors leave the
        // announcement recorded and the stream open).
        let hash = announcement.header.hash().0;
        if should_fetch(&hash, ref_chain, &shared.nut_blocks) {
            let _ = fetch_block(connection, hash, peer_index, shared).await;
        }
        return;
    }
    record(obs, peer_index, ObsKind::Other(n0::UP0_KIND0));
    if let Ok(handshake) = Handshake::decode(&mut &content[..]) {
        shared.note_nut_final(handshake.final_block.slot);
        if handshake.final_block.header_hash == HeaderHash::from(genesis_hash) {
            record(obs, peer_index, ObsKind::Other(n0::UP0_FINAL_GENESIS));
        }
        if let Some(send) = send {
            respond_up0(send, peer_index, stream_id, ref_chain, trace, obs).await;
        }
        return;
    }
    if let Some(send) = send {
        respond_up0(send, peer_index, stream_id, ref_chain, trace, obs).await;
    }
}

/// The `Final` block the emulator advertises on UP 0.
///
/// polkajam only requests blocks from a peer whose advertised final slot is
/// *strictly* greater than its own queued slot (`sync/mod.rs`
/// `maybe_request_from_peer`), so advertising genesis means it never syncs.
pub fn advertised_final(chain: &[Block], genesis_hash: [u8; 32]) -> Final {
    match chain.last() {
        Some(head) => Final {
            header_hash: head.header.hash(),
            slot: head.header.slot,
        },
        None => Final {
            header_hash: HeaderHash::from(genesis_hash),
            slot: 0,
        },
    }
}

/// Respond to the NUT's UP 0 handshake with our own, recording `OpenUp0`.
async fn respond_up0(
    send: &mut SendHalf,
    peer_index: u16,
    stream_id: u64,
    ref_chain: &RefChain,
    trace: &Mutex<Trace>,
    obs: &Mutex<ObsLog>,
) {
    record(obs, peer_index, ObsKind::OpenUp0);
    let final_block = match reference_head(ref_chain) {
        Ok(head) => head,
        Err(e) => {
            eprintln!("[emu] answering UP 0: {e}");
            return;
        }
    };
    let handshake = Handshake {
        final_block,
        leaves: vec![],
    };
    let wire = frame_message(&handshake.encode());
    trace_record(peer_index, UP, stream_id, &wire, trace, TraceDir::Rx);
    let _ = send.write_all(&wire).await;
    // UP 0 is persistent: keep the send half open (simple.md:108-111).
}

/// Serve a NUT CE 128 block request from the reference chain.
async fn serve_block_request(
    send: &mut SendHalf,
    peer_index: u16,
    content: &[u8],
    stream_id: u64,
    ref_chain: &RefChain,
    trace: &Mutex<Trace>,
    obs: &Mutex<ObsLog>,
) {
    let Ok(request) = BlockRequest::decode(&mut &content[..]) else {
        return;
    };
    let at = mono_ts();
    lock(obs).push(
        at,
        Obs {
            peer: peer_index,
            kind: ObsKind::ServesCe128,
            at_ms: at,
        },
    );
    let Some(chain) = chain_blocks_or_report(ref_chain, "serving CE 128") else {
        return;
    };
    let Ok(response) = serve_ce128(&request, &chain) else {
        return;
    };
    record(obs, peer_index, ObsKind::Other(n0::CE128_FIN_BOTH));
    record(obs, peer_index, ObsKind::Other(n0::CE128_MAX_RESPECTED));
    let wire = frame_message(&response.encode());
    trace_record(peer_index, CE128, stream_id, &wire, trace, TraceDir::Rx);
    let _ = send.write_all(&wire).await;
    send.finish();
}

/// Serve a NUT CE 129 state request: empty response for P0.
async fn serve_state_request(
    send: &mut SendHalf,
    peer_index: u16,
    content: &[u8],
    stream_id: u64,
    trace: &Mutex<Trace>,
    obs: &Mutex<ObsLog>,
) {
    let Ok(request) = StateRequest::decode(&mut &content[..]) else {
        return;
    };
    let at = mono_ts();
    lock(obs).push(
        at,
        Obs {
            peer: peer_index,
            kind: ObsKind::ServesCe129,
            at_ms: at,
        },
    );
    let response = serve_ce129(&request);
    // The P0 CE 129 response is an empty well-formed reply: an empty key range
    // trivially satisfies the sorted/boundary/size/len-prefix rules.
    record(obs, peer_index, ObsKind::Other(n0::CE129_SORTED));
    record(obs, peer_index, ObsKind::Other(n0::CE129_BOUNDARY_ORDER));
    record(obs, peer_index, ObsKind::Other(n0::CE129_SIZE_CAP));
    record(obs, peer_index, ObsKind::Other(n0::CE129_LEN_PREFIXED));
    // Two messages, then FIN (`simple.md:300-302`): the boundary nodes first,
    // the key/value pairs second. Both are size-implied sequences, so an empty
    // reply is two *empty* messages — packing them into one, or prefixing
    // either with its length, makes a conforming requester read the prefix as
    // the first item and reject the responder.
    let (nodes, entries) = response.messages();
    for payload in [nodes, entries] {
        let wire = frame_message(&payload);
        trace_record(peer_index, CE129, stream_id, &wire, trace, TraceDir::Rx);
        if send.write_all(&wire).await.is_err() {
            return;
        }
    }
    send.finish();
}

/// Incremental frame reader over one QUIC receive stream.
///
/// The [`FrameReader`] is kept across reads rather than rebuilt per message: a
/// single `read` routinely delivers the opening frame together with the bytes
/// of the frames behind it, so a reader recreated per message silently drops
/// everything that arrived alongside the first one. On a persistent stream that
/// loses messages; on an ephemeral one it is invisible.
pub(crate) struct StreamReader {
    recv: RecvHalf,
    reader: FrameReader,
    buf: [u8; 4096],
}

impl StreamReader {
    /// Wrap a freshly accepted receive stream, whose first frame carries the
    /// stream-kind byte.
    pub(crate) fn new(recv: RecvHalf) -> Self {
        Self {
            recv,
            reader: FrameReader::new(),
            buf: [0u8; 4096],
        }
    }

    /// Wrap the receive half of a stream *we* opened, which carries no kind
    /// byte: we wrote it, so the peer's replies are bare messages under `kind`.
    pub(crate) fn with_kind(recv: RecvHalf, kind: u8) -> Self {
        Self {
            recv,
            reader: FrameReader::with_kind(kind),
            buf: [0u8; 4096],
        }
    }

    /// The next complete message as `(kind, content)`, or `None` at a clean end
    /// of stream. The kind byte is carried by the first frame only
    /// (`simple.md:122-124`); later frames report the same kind.
    pub(crate) async fn next(&mut self) -> Result<Option<(u8, Vec<u8>)>, EmuError> {
        loop {
            // Drain what is already buffered before waiting on the wire.
            match self.reader.next_frame() {
                Ok(Some(item)) => return Ok(Some(item)),
                Ok(None) => {}
                Err(e) => return Err(EmuError::Protocol(format!("{e:?}"))),
            }
            match self.recv.read(&mut self.buf).await {
                Ok(Some(n)) => {
                    let (buf, reader) = (&self.buf, &mut self.reader);
                    reader.push(&buf[..n]);
                }
                Ok(None) => {
                    self.reader
                        .finish()
                        .map_err(|e| EmuError::Protocol(format!("{e:?}")))?;
                    return Ok(None);
                }
                Err(e) => return Err(EmuError::Protocol(format!("{e:?}"))),
            }
        }
    }

    /// Ask the peer to stop sending on this stream.
    pub(crate) fn stop(&mut self, code: u32) {
        self.recv.stop(code);
    }
}

/// Record a frame in the shared trace (direction is from the NUT's perspective:
/// `Tx` = the NUT sent it, `Rx` = the emulator sent it).
pub(crate) fn trace_record(
    peer: u16,
    kind: u8,
    stream_id: u64,
    bytes: &[u8],
    trace: &Mutex<Trace>,
    direction: TraceDir,
) {
    lock(trace).push(TraceRecord {
        direction,
        peer_index: peer,
        stream_kind: kind,
        stream_id,
        mono_ts: mono_ts(),
        wall_ts: wall_ts(),
        bytes: bytes.to_vec(),
    });
}

/// Lock a shared mutex, recovering from poisoning (emulator code never panics).
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Record an observation from `peer` at the current monotonic time.
///
/// Public so the runner can record decisions it makes about a connection
/// before any emulator code runs on it, such as the post-grace fallback dial.
/// Seconds per slot (JAM common slot period).
pub const SLOT_PERIOD_SEC: u64 = 6;

/// Wall-clock milliseconds at which `slot` begins.
///
/// Wall clock, not run-relative: everything that schedules against a slot --
/// ticket delivery, package submission -- is compared by the lanes against
/// absolute slot starts, and a run-relative stamp would put every event
/// before the run began.
pub fn slot_start_ms(slot: u32) -> u64 {
    (jam_types::JAM_COMMON_ERA + u64::from(slot) * SLOT_PERIOD_SEC) * 1000
}

pub fn record(obs: &Mutex<ObsLog>, peer: u16, kind: ObsKind) {
    let at = mono_ts();
    lock(obs).push(
        at,
        Obs {
            peer,
            kind,
            at_ms: at,
        },
    );
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use jam_types::{Encode, HeaderHash};
    use jamnp_s::codec::ce128_129::{BlockRequest, Direction, StateRequest};
    use m2_reference::chain::RefChain;

    fn chain_err(e: m2_reference::chain::ChainError) -> EmuError {
        EmuError::Protocol(e.to_string())
    }

    /// A plan handed back is taken again by the peer's next connection, and
    /// only so many times: the close that lost it is the node's behaviour,
    /// not a flaky link, so a node that closes on every ticket must not keep
    /// the harness re-sending for the whole window (`findings.md` §47).
    #[tokio::test]
    async fn a_returned_ticket_plan_resumes_a_bounded_number_of_times() -> Result<(), EmuError> {
        let emu = Emulator::n0(vec![1], [0xac; 32], 40600).await?;
        let ref_chain = Arc::new(
            RefChain::tiny(&m2_reference::oracle::Oracle::for_tests(), 0).map_err(chain_err)?,
        );
        let shared = emu.shared(ref_chain);
        let rest = || {
            vec![ScheduledTicket {
                ticket: m2_reference::tickets::EmulatedTicket {
                    id: [1u8; 32],
                    author: 1,
                    attempt: 0,
                    proof: [0u8; 784],
                    proxy: 2,
                },
                delivery: m2_reference::tickets::TicketDelivery::Ce132,
                slot: 1,
                target_epoch: 1,
                fault: None,
                plan_index: 0,
            }]
        };

        assert!(
            !shared.return_ticket_plan(1, Vec::new()),
            "a plan that ran to the end is not a resumption"
        );
        for attempt in 1..=MAX_TICKET_RESUMPTIONS {
            assert!(
                shared.return_ticket_plan(1, rest()),
                "resumption {attempt} is within the bound"
            );
            assert!(
                shared.take_ticket_plan(1).is_some(),
                "and the next connection picks the remainder up"
            );
        }
        assert!(
            !shared.return_ticket_plan(1, rest()),
            "past the bound the remainder is dropped"
        );
        assert!(
            shared.take_ticket_plan(1).is_none(),
            "and nothing is left for another connection to take"
        );
        Ok(())
    }

    /// A report plan handed back is claimable again, by whichever cohort
    /// member the returned plan names -- and only so many times.
    ///
    /// The claim is keyed on the sender, so the test checks the thing that
    /// actually went wrong: the plan was gone, and `claim_report_plan`
    /// answered `None` to every later connection for the rest of the run
    /// (`findings.md` §54).
    #[tokio::test]
    async fn a_returned_report_plan_is_claimable_a_bounded_number_of_times() -> Result<(), EmuError>
    {
        let emu = Emulator::n0(vec![1], [0xad; 32], 40700).await?;
        let ref_chain = Arc::new(
            RefChain::tiny(&m2_reference::oracle::Oracle::for_tests(), 0).map_err(chain_err)?,
        );
        let shared = emu.shared(ref_chain);
        let plan = || ScheduledReport {
            slot: 9,
            core: 1,
            nut: 5,
            cohort: vec![0, 2, 3],
            report_hash: [0xbe; 32],
            wire: vec![0u8; 4],
            report_wire: vec![0u8; 2],
            bundle: vec![0u8; 3],
            erasure_root: [0xe1; 32],
            guarantees: Vec::new(),
            segments: Vec::new(),
            package_hash: [0xaa; 32],
            exports_root: [0u8; 32],
            exports_count: 0,
        };

        shared.plans_bump.send_replace(true);
        *lock(&shared.report_plan) = Some(plan());
        assert!(
            shared.claim_report_plan(1).is_none(),
            "a peer the plan does not name may not take it"
        );
        assert!(
            shared.claim_report_plan(2).is_some(),
            "the cohort member it names may"
        );
        assert!(
            shared.claim_report_plan(2).is_none(),
            "and only once: the same report sent twice is a duplicate"
        );

        for attempt in 1..=MAX_REPORT_RESUMPTIONS {
            assert!(
                shared.return_report_plan(plan()),
                "resumption {attempt} is within the bound"
            );
            assert!(
                shared.claim_report_plan(2).is_some(),
                "and the next connection to the sender picks it up"
            );
        }
        assert!(
            !shared.return_report_plan(plan()),
            "past the bound the distribution is dropped"
        );
        assert!(
            shared.claim_report_plan(2).is_none(),
            "and nothing is left for another connection to take"
        );
        Ok(())
    }

    #[tokio::test]
    async fn boots_five_endpoints() -> Result<(), EmuError> {
        let emu = Emulator::n0(vec![1, 2, 3, 4, 5], [0xaa; 32], 40000).await?;
        let addrs = emu.local_addrs();
        assert_eq!(addrs.len(), 5);
        let ports: HashSet<u16> = addrs.iter().map(|a| a.port()).collect();
        assert_eq!(ports.len(), 5, "the five ports must be distinct");
        assert!(
            ports.iter().all(|&p| p >= 40001),
            "ports must be >= base + 1"
        );
        Ok(())
    }

    /// A share is answered with the reference's report hash and this
    /// validator's signature over it (`simple.md:456`).
    ///
    /// The reply carries no kind byte: the node opened the stream, so what
    /// comes back on it is a bare message. Getting that wrong would put a
    /// stray 134 in front of the hash and the node would read the first 32
    /// bytes of a 33-byte value.
    #[tokio::test]
    async fn a_ce134_share_is_answered_with_the_reference_hash_and_signature(
    ) -> Result<(), EmuError> {
        use jamnp_s::codec::ce131_136::{SharingContext, SharingReply};
        use jamnp_s::framing::CE134;
        use jamnp_s::transport::mock::MockNetwork;
        use jamnp_s::transport::Transport;
        use m2_reference::reports::SharingAnswer;
        use std::time::Duration;

        const GENESIS: [u8; 32] = [0xdd; 32];
        const PEER: u16 = 1;
        let net = MockNetwork::new();
        let emu =
            Emulator::n0_on(Arc::new(net.clone()), vec![PEER as usize], GENESIS, 40300).await?;
        let addr = emu.local_addrs()[0];
        let ref_chain = Arc::new(
            RefChain::tiny(&m2_reference::oracle::Oracle::for_tests(), 0).map_err(chain_err)?,
        );

        let report_hash = [0x3c; 32];
        let signature = [0x9e; 64];
        *lock(&emu.sharing_answer) = Some(SharingAnswer {
            report_hash,
            // Validator 4 holds the core too; only this peer's own signature
            // may come back on this stream.
            signatures: vec![(PEER, signature), (4, [0x11; 64])],
        });
        let _accepting = emu.accept_loop(ref_chain);

        let conn = net
            .connect(
                EndpointConfig {
                    genesis_hash: GENESIS,
                    builder: false,
                },
                SigningKey::from([9u8; 32]),
                "peer".to_string(),
                addr,
            )
            .await
            .expect("the stand-in node reaches the emulated validator");

        let (mut send, mut recv) = conn.open_bi().await.expect("CE 134 opens");
        let context = SharingContext {
            core_index: 0,
            shard_count: 6,
            mappings: Vec::new(),
        };
        send.write_all(&frame(CE134, &context.encode()))
            .await
            .expect("message 1 goes out");
        send.write_all(&frame_message(&[0xab; 16]))
            .await
            .expect("message 2 goes out");
        send.finish();

        // We opened the stream, so the answer is a bare message under CE 134.
        let mut reader = FrameReader::with_kind(CE134);
        let mut buf = [0u8; 4096];
        let answer = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(Some((_, content))) = reader.next_frame() {
                    return content;
                }
                match recv.read(&mut buf).await {
                    Ok(Some(n)) => reader.push(&buf[..n]),
                    _ => return Vec::new(),
                }
            }
        })
        .await
        .expect("the answer arrives in time");

        let decoded = SharingReply::decode(&mut &answer[..]).expect("the answer is a CE 134 reply");
        assert_eq!(decoded.report_hash.0, report_hash);
        assert_eq!(
            decoded.signature, signature,
            "the peer signs as itself, not as another holder of the core"
        );
        Ok(())
    }

    /// The CE 133 submitter puts both messages on one stream and records the
    /// node's answer.
    ///
    /// Driven directly rather than through the emulator's accept loop: the
    /// submission is builder-to-guarantor and no longer rides a validator
    /// connection, so the emulator does not spawn it. What is still worth
    /// proving over the carrier is the sender itself -- two messages on one
    /// stream, under the CE 133 kind byte, with the package unprefixed and
    /// the extrinsic bodies concatenated.
    #[tokio::test]
    async fn a_ce133_submission_reaches_the_node_as_two_messages() -> Result<(), EmuError> {
        use jamnp_s::framing::CE133;
        use jamnp_s::transport::mock::MockNetwork;
        use jamnp_s::transport::Transport;
        use m2_reference::reports::ScheduledSubmission;
        use std::time::Duration;

        const GENESIS: [u8; 32] = [0xcc; 32];
        let net = MockNetwork::new();
        let config = EndpointConfig {
            genesis_hash: GENESIS,
            builder: false,
        };
        // A stand-in node, listening.
        let node = net
            .listen(
                config.clone(),
                SigningKey::from([7u8; 32]),
                "127.0.0.1:40200".parse().expect("addr parses"),
            )
            .await
            .expect("the stand-in node binds");
        let addr = node.local_addr();

        // Slot 0 is long past, so the sender does not wait for a slot start.
        let package = vec![0xa1; 48];
        let extrinsics = vec![vec![0x01, 0x02], vec![0x03]];
        let plan = ScheduledSubmission {
            prior_rotation: m2_reference::reports::PriorRotation::Unresolved,
            slot: 0,
            core: 1,
            protocol: u16::from(jamnp_s::framing::CE133),
            package: package.clone(),
            package_hash: [0x5a; 32],
            extrinsics: extrinsics.clone(),
            mappings: Vec::new(),
            segments: Vec::new(),
            import_proofs: Vec::new(),
            co_guarantors: vec![2, 3],
            fault: None,
            exports_root: [0u8; 32],
            exports_count: 0,
            imports_from: None,
        };

        let builder = net
            .connect(
                EndpointConfig {
                    genesis_hash: GENESIS,
                    builder: true,
                },
                SigningKey::from([9u8; 32]),
                "peer".to_string(),
                addr,
            )
            .await
            .expect("the builder reaches the node");

        let submissions = Arc::new(Mutex::new(Vec::new()));
        let sender = tokio::spawn(crate::report_io::spawn_package_sender(
            builder.clone(),
            plan,
            Arc::new(Mutex::new(Trace::default())),
            Arc::new(Mutex::new(ObsLog::new())),
            Arc::clone(&submissions),
            Arc::new(Mutex::new(Vec::new())),
            0xB0,
        ));

        let incoming = tokio::time::timeout(Duration::from_secs(5), node.accept())
            .await
            .expect("the builder connects in time")
            .expect("a connection arrives");
        let connection = incoming
            .established()
            .await
            .expect("the connection establishes");
        let (_send, mut recv) =
            tokio::time::timeout(Duration::from_secs(5), connection.accept_bi())
                .await
                .expect("the submission arrives in time")
                .expect("a stream is opened");

        let mut reader = FrameReader::new();
        let mut buf = [0u8; 4096];
        let mut messages: Vec<(u8, Vec<u8>)> = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while messages.len() < 2 {
                if let Ok(Some(item)) = reader.next_frame() {
                    messages.push(item);
                    continue;
                }
                match recv.read(&mut buf).await {
                    Ok(Some(n)) => reader.push(&buf[..n]),
                    _ => break,
                }
            }
        })
        .await
        .expect("both messages arrive in time");

        assert_eq!(messages.len(), 2, "two messages on one stream");
        assert_eq!(messages[0].0, CE133, "under the CE 133 kind byte");
        let mut expected_first = 1u16.encode();
        expected_first.extend_from_slice(&package);
        assert_eq!(
            messages[0].1, expected_first,
            "message 1 is the core index then the package, unprefixed"
        );
        assert_eq!(
            messages[1].1,
            vec![0x01, 0x02, 0x03],
            "message 2 is the extrinsic bodies concatenated"
        );

        sender.abort();
        assert_eq!(
            lock(&submissions).first().map(|s| s.core),
            Some(1),
            "the submission is recorded against the core it named"
        );
        Ok(())
    }

    /// A CE 134 share the node opens is recorded whole: the context from
    /// message 1 and the bundle from message 2.
    ///
    /// End to end over the carrier rather than by calling the handler, because
    /// the thing most likely to be wrong is the dispatch -- a kind byte that
    /// reaches the catch-all is refused, and the share would be lost with no
    /// record that anything arrived.
    #[tokio::test]
    async fn a_ce134_share_from_the_node_is_recorded() -> Result<(), EmuError> {
        use jamnp_s::codec::ce131_136::{SharingBundle, SharingContext};
        use jamnp_s::framing::CE134;
        use jamnp_s::transport::mock::MockNetwork;
        use jamnp_s::transport::Transport;
        use std::time::Duration;

        const GENESIS: [u8; 32] = [0xbb; 32];
        let net = MockNetwork::new();
        let emu = Emulator::n0_on(Arc::new(net.clone()), vec![1], GENESIS, 40100).await?;
        let addr = emu.local_addrs()[0];
        let ref_chain = Arc::new(
            RefChain::tiny(&m2_reference::oracle::Oracle::for_tests(), 0).map_err(chain_err)?,
        );
        let records = emu.sharing_seen();
        let _accepting = emu.accept_loop(ref_chain);

        let conn = net
            .connect(
                EndpointConfig {
                    genesis_hash: GENESIS,
                    builder: false,
                },
                SigningKey::from([9u8; 32]),
                "peer".to_string(),
                addr,
            )
            .await
            .expect("the stand-in node reaches the emulated validator");

        let context = SharingContext {
            core_index: 1,
            shard_count: 6,
            mappings: vec![(jam_types::WorkPackageHash::from([0x11; 32]), [0x22; 32])],
        };
        let bundle = SharingBundle {
            bundle: vec![0xab; 64],
        };
        let (mut send, _recv) = conn.open_bi().await.expect("CE 134 opens");
        send.write_all(&frame(CE134, &context.encode()))
            .await
            .expect("message 1 goes out");
        send.write_all(&frame_message(&bundle.encode()))
            .await
            .expect("message 2 goes out");
        send.finish();

        let seen = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(first) = lock(&records).first() {
                    return first.clone();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the share is recorded in time");

        assert_eq!(seen.core_index, 1);
        assert_eq!(seen.shard_count, 6);
        assert_eq!(seen.mappings, context.mappings);
        assert_eq!(
            seen.bundle.as_deref(),
            Some(&bundle.bundle[..]),
            "the bundle is the message, with no length of its own"
        );
        Ok(())
    }

    /// The emulator on the in-process carrier: a stand-in node dials it,
    /// opens UP 0, and is answered.
    ///
    /// `n0_on` is the injection point M2-B's self-test runs through, so it is
    /// worth one test that the whole emulator -- accept loop, stream handler,
    /// UP 0 responder -- works over a transport with no sockets under it, and
    /// not just that the mock carries bytes.
    #[tokio::test]
    async fn runs_over_an_in_process_transport() -> Result<(), EmuError> {
        use jamnp_s::transport::mock::MockNetwork;
        use jamnp_s::transport::Transport;
        use std::time::Duration;

        const GENESIS: [u8; 32] = [0xaa; 32];
        let net = MockNetwork::new();
        let emu = Emulator::n0_on(Arc::new(net.clone()), vec![1], GENESIS, 40000).await?;
        let addr = emu.local_addrs()[0];
        let ref_chain = Arc::new(
            RefChain::tiny(&m2_reference::oracle::Oracle::for_tests(), 0).map_err(chain_err)?,
        );
        let _accepting = emu.accept_loop(ref_chain);

        let config = EndpointConfig {
            genesis_hash: GENESIS,
            builder: false,
        };
        let conn = net
            .connect(
                config,
                SigningKey::from([9u8; 32]),
                "peer".to_string(),
                addr,
            )
            .await
            .expect("the stand-in node reaches the emulated validator");
        let (mut send, mut recv) = conn.open_bi().await.expect("UP 0 opens");
        let handshake = Handshake {
            final_block: Final {
                header_hash: HeaderHash::from(GENESIS),
                slot: 0,
            },
            leaves: vec![],
        };
        send.write_all(&frame(UP, &handshake.encode()))
            .await
            .expect("the handshake goes out");

        // We opened the stream, so the reply is a bare message under UP.
        let mut reader = FrameReader::with_kind(UP);
        let mut buf = [0u8; 4096];
        let answer = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(Some((_, content))) = reader.next_frame() {
                    return content;
                }
                match recv.read(&mut buf).await {
                    Ok(Some(n)) => reader.push(&buf[..n]),
                    _ => return Vec::new(),
                }
            }
        })
        .await
        .expect("the emulator answers in time");
        assert!(
            Handshake::decode(&mut &answer[..]).is_ok(),
            "the emulator answers UP 0 with its own handshake"
        );
        Ok(())
    }

    #[test]
    fn serves_ce128_ascending_from_genesis() -> Result<(), EmuError> {
        let ref_chain =
            RefChain::tiny(&m2_reference::oracle::Oracle::for_tests(), 0).map_err(chain_err)?;
        let start = ref_chain.next_slot();
        for slot in start..start + 12 {
            let _ = ref_chain.author_block(slot).map_err(chain_err)?;
        }
        let chain = ref_chain
            .chain_blocks()
            .expect("the reference chain reads back");
        let genesis = ref_chain.genesis_hash();

        // Ascending-exclusive from genesis equals the reference chain (minus genesis).
        let ascending = BlockRequest {
            header_hash: HeaderHash::from(genesis),
            direction: Direction::AscendingExclusive,
            max_blocks: u32::MAX,
        };
        let got: Vec<Vec<u8>> = serve_ce128(&ascending, &chain)?
            .blocks
            .iter()
            .map(|b| b.encode())
            .collect();
        let want: Vec<Vec<u8>> = chain[1..].iter().map(|b| b.encode()).collect();
        assert_eq!(got, want);

        // max_blocks is respected.
        let capped = BlockRequest {
            header_hash: HeaderHash::from(genesis),
            direction: Direction::AscendingExclusive,
            max_blocks: 2,
        };
        assert_eq!(serve_ce128(&capped, &chain)?.blocks.len(), 2);

        // Unknown header hash -> Err (the stream is reset).
        let unknown = BlockRequest {
            header_hash: HeaderHash::from([0xee; 32]),
            direction: Direction::AscendingExclusive,
            max_blocks: 5,
        };
        assert!(serve_ce128(&unknown, &chain).is_err());

        // Descending-inclusive from the head walks parents.
        let head = chain
            .last()
            .expect("reference chain is non-empty")
            .header
            .hash()
            .0;
        let descending = BlockRequest {
            header_hash: HeaderHash::from(head),
            direction: Direction::DescendingInclusive,
            max_blocks: 3,
        };
        let got: Vec<Vec<u8>> = serve_ce128(&descending, &chain)?
            .blocks
            .iter()
            .map(|b| b.encode())
            .collect();
        let want: Vec<Vec<u8>> = chain.iter().rev().take(3).map(|b| b.encode()).collect();
        assert_eq!(got, want);
        Ok(())
    }

    #[test]
    fn serves_ce129_shapes() {
        let request = StateRequest {
            header_hash: HeaderHash::from([0xaa; 32]),
            start: [0; 31],
            end: [0xff; 31],
            max_size: 4096,
        };
        let response = serve_ce129(&request);
        assert!(
            response.boundary_nodes.is_empty(),
            "P0 serves no boundary nodes"
        );
        assert!(response.entries.is_empty(), "P0 serves no entries");
    }

    #[test]
    fn preferred_initiator_connects_first() {
        let nut_key = SecretKeyset::trivial(0)
            .public(Default::default())
            .ed25519
            .to_bytes();
        for i in 1..=5u32 {
            let emu_key = SecretKeyset::trivial(i)
                .public(Default::default())
                .ed25519
                .to_bytes();
            let emu_preferred = jamnp_s::preferred::preferred_initiator(&emu_key, &nut_key);
            let winner = jamnp_s::preferred::initiator(&emu_key, &nut_key);
            // `emu_key` is the preferred initiator exactly when it wins the tie-break.
            assert_eq!(emu_preferred, winner == emu_key);
            // The rule is a strict total order: the winner is one of the two keys.
            assert!(winner == emu_key || winner == nut_key);
        }
    }

    fn chain_with_blocks() -> Result<RefChain, m2_reference::chain::ChainError> {
        let chain = RefChain::tiny(&m2_reference::oracle::Oracle::for_tests(), 0)?;
        let start = chain.next_slot();
        let mut authored = 0;
        for slot in start..start + 12 {
            if chain.author_block(slot)?.is_some() {
                authored += 1;
                if authored >= 2 {
                    break;
                }
            }
        }
        assert!(authored > 0, "an emulated slot appears within 12 slots");
        Ok(chain)
    }

    #[test]
    fn advertised_final_is_reference_head() -> Result<(), m2_reference::chain::ChainError> {
        let chain = chain_with_blocks()?;
        let genesis = chain.genesis_hash();
        let blocks = chain
            .chain_blocks()
            .expect("the reference chain reads back");
        let head = blocks.last().expect("chain has a head beyond genesis");

        let advertised = advertised_final(&blocks, genesis);

        assert_eq!(
            advertised.slot, head.header.slot,
            "advertised final slot must be the reference head, else polkajam \
             never requests blocks (it needs peer.final_slot > its queued slot)"
        );
        assert_eq!(advertised.header_hash.0, head.header.hash().0);
        assert!(advertised.slot > 0, "head slot is past genesis");
        Ok(())
    }

    #[test]
    fn advertised_final_falls_back_to_genesis_when_empty() {
        let genesis = [7u8; 32];
        let advertised = advertised_final(&[], genesis);
        assert_eq!(advertised.header_hash.0, genesis);
        assert_eq!(advertised.slot, 0);
    }
}

/// Which index the node under test holds, given the emulated ones.
///
/// The harness emulates every validator but the node, so the node is the
/// one index in `0..=emu_indices.len()` that is missing. Derived rather
/// than passed because every caller already has the list and a second
/// parameter is a second thing to get wrong.
fn nut_index_of(emu_indices: &[usize]) -> u16 {
    let count = emu_indices.len() + 1;
    (0..count).find(|i| !emu_indices.contains(i)).unwrap_or(0) as u16
}

#[cfg(test)]
mod nut_index_tests {
    use super::nut_index_of;

    #[test]
    fn the_missing_index_is_the_node() {
        assert_eq!(nut_index_of(&[0, 1, 2, 3, 4]), 5);
        assert_eq!(nut_index_of(&[0, 1, 2, 4, 5]), 3);
        assert_eq!(nut_index_of(&[1, 2, 3, 4, 5]), 0);
    }
}
