//! N1/N2/N3 detail observations the emulator emits (DESIGN.md §11).
//!
//! Like the N0 codes (`scenarios/n0.rs`), these ride the
//! [`dsl::ObsKind::Other`] extension slot. The runner wires the emulator to
//! emit them; the lane checks match on the numeric code.
//!
//! | code | meaning |
//! |------|---------|
//! | 41 | NUT received a CE 131 ticket distribution |
//! | 42 | NUT received a CE 132 ticket distribution |
//! | 43 | NUT refused a ticket the emulator sent: it reset the stream |
//! | 45 | emulator sent a ticket via CE 131 (to the NUT as proxy) |
//! | 46 | emulator sent a ticket via CE 132 (broadcast incl. the NUT) |
//! | 47 | emulator withheld a planned ticket: the NUT could not accept it |
//! | 48 | NUT sent a CE 131/132 frame that would not decode |
//! | 50 | NUT sent a CE 134 sharing stream that would not decode |
//! | 51 | NUT sent a CE 135 frame that would not decode |
//! | 52 | emulator submitted a work package over CE 133 |
//! | 53 | NUT refused a CE 133 submission: it reset the stream |
//! | 54 | emulator answered a CE 134 share with a hash and signature |
//! | 55 | emulator distributed a guaranteed work-report over CE 135 |
//! | 56 | emulator opened a CE 134 share to the NUT |
//! | 57 | NUT answered a CE 134 share with a hash and signature |
//!
//! Code 44 is retired. It meant two unrelated things -- the NUT refusing a
//! ticket, and the NUT sending a frame the harness could not decode -- and
//! because the lanes read it with an unscoped `obs.first`, any undecodable
//! frame anywhere in a run satisfied a check about a refusal. The refusal is
//! now recorded per delivery on `ctx::DeliveredTicket`, where it names which
//! ticket was refused; 48 is the encoding fault, which is the NUT's defect
//! and nothing to do with refusals. The number is not reused, so an old trace
//! cannot be read as if it meant either of them.

/// NUT received a CE 131 ticket distribution.
pub const RECV_CE131: u8 = 41;
/// NUT received a CE 132 ticket distribution.
pub const RECV_CE132: u8 = 42;
/// The NUT refused a ticket the emulator sent, by resetting its stream.
///
/// Why it refused is not inferred here: the reset carries no reason, and the
/// cause is whatever the harness deliberately put in that ticket. The lanes
/// read the refusal off the delivery record, which names the ticket; this
/// code exists so the observation log and the report show that a refusal
/// happened at all.
pub const TICKET_REFUSED: u8 = 43;
/// The NUT answered a ticket the emulator sent by closing the whole
/// connection it arrived on, rather than by resetting that ticket's stream.
///
/// A refusal that costs every other protocol with that peer, where
/// `simple.md:115-120` makes an acceptor's reset of a CE stream the rejection
/// itself (`findings.md` §45). Recorded against the ticket that was
/// outstanding, so the lane can say which one.
pub const TICKET_CLOSED_CONN: u8 = 44;
/// Emulator delivered a ticket via CE 131 (NUT as proxy).
pub const EMU_SENT_131: u8 = 45;
/// Emulator delivered a ticket via CE 132 (broadcast incl. the NUT).
pub const EMU_SENT_132: u8 = 46;
/// Emulator withheld a planned ticket because the NUT was not in a state to
/// accept it; see `ticket_io::node_can_accept_tickets`.
pub const TICKET_WITHHELD: u8 = 47;
/// The NUT sent a CE 131/132 frame the harness could not decode.
///
/// An encoding defect on the node's side. It used to share a code with the
/// refusal above, which let any such frame satisfy a check about a refused
/// ticket -- and the CE 131 decoder defect closed on 2026-10-30 was a
/// generator of exactly these.
pub const NUT_SENT_UNDECODABLE: u8 = 48;

/// A planned ticket never reached the wire, because the connection it was to
/// go out on had already ended.
///
/// Distinct from [`TICKET_WITHHELD`], which is the harness choosing not to
/// send: this is the harness unable to. The sender holds one connection for
/// its whole plan, so a node that answers one ticket by closing the
/// connection (`findings.md` §45) silently costs that peer every delivery
/// still to come. Recorded so a run says that happened rather than leaving a
/// lane to report the rule unexercised with no reason given (§47).
pub const TICKET_SEND_LOST: u8 = 49;

/// The NUT sent a CE 134 sharing stream the harness could not read.
///
/// Separate from the CE 135 code below, and from N2's
/// [`NUT_SENT_UNDECODABLE`], for the reason code 44 was retired: one code
/// standing for two different defects lets a check about either be satisfied
/// by the other.
pub const NUT_SENT_BAD_SHARING: u8 = 50;
/// The NUT sent a CE 135 frame the harness could not read.
pub const NUT_SENT_BAD_REPORT: u8 = 51;

/// The emulator submitted a work package to the NUT over CE 133.
pub const EMU_SENT_133: u8 = 52;
/// The NUT refused a CE 133 submission, by resetting its stream.
///
/// As with N2's ticket refusals, why it refused is not inferred here: a reset
/// carries no reason, and the cause is whatever the harness deliberately put
/// in that submission. Which package was refused is recorded on
/// `scenarios::n3::SubmittedPackage`; this code only says one happened.
pub const PACKAGE_REFUSED: u8 = 53;

/// An emulated co-guarantor answered a CE 134 share (`simple.md:456`).
///
/// Its absence where a share was seen means the harness had no answer to
/// give -- no package of ours was in flight -- not that the node went
/// unanswered through any fault of its own.
pub const EMU_ANSWERED_134: u8 = 54;

/// The emulator distributed a reference-guaranteed work-report over CE 135.
pub const EMU_SENT_135: u8 = 55;

/// The emulator opened a CE 134 share to the NUT, as a sharing guarantor.
pub const EMU_SENT_134: u8 = 56;
/// The NUT answered a CE 134 share (`simple.md:456`).
///
/// Its absence, where the stream was not reset either, is a node that took
/// the bundle and said nothing -- neither refusing nor refining.
pub const NUT_ANSWERED_134: u8 = 57;

// --- N4: availability ---------------------------------------------------
//
// Here rather than beside the code that records them, which is where they
// started. One file holds every code precisely so that two lanes cannot pick
// the same number, and a registry kept in two places is not a registry.

/// The NUT sent something on CE 141 that is not an assurance.
pub const NUT_SENT_BAD_ASSURANCE: u8 = 58;
/// The harness offered the NUT an assurance over CE 141.
pub const SENT_ASSURANCE: u8 = 59;
/// The NUT answered a CE 139/140 segment-shard request.
pub const SERVED_SEGMENT_SHARDS: u8 = 60;
/// The NUT answered a CE 138 audit-shard request.
///
/// CE 137 has [`crate::dsl::ObsKind::ServesCe137`] of its own; CE 138 is the
/// same question asked without the segment shards, and a lane that could not
/// tell the two apart would read either as both.
pub const SERVED_BUNDLE_SHARD: u8 = 61;

/// The emulator submitted a work-package bundle to the NUT over CE 146.
///
/// A code of its own rather than sharing [`EMU_SENT_133`]. The two protocols
/// carry the same package and are graded by the same rules, so a single code
/// would let a run that exercised only one report both as exercised -- which
/// is the mistake code 44 was retired for.
pub const EMU_SENT_146: u8 = 62;

/// The NUT answered a CE 148 segment request.
///
/// Its own code rather than [`SERVED_SEGMENT_SHARDS`]: CE 139/140 serve
/// erasure-coded slices and CE 148 serves whole segments, and a lane that
/// could not tell them apart would read a node that serves only one as
/// serving both.
pub const SERVED_SEGMENTS: u8 = 63;

/// The harness announced a preimage over CE 142, as a non-validator peer.
///
/// N6's codes start here. The announcement is the only thing in this
/// harness that speaks as an ordinary peer, so it is worth being able to
/// find it in the log by code alone.
pub const EMU_SENT_142: u8 = 64;

/// The NUT opened CE 143 back on the announcing connection.
pub const NUT_SENT_143: u8 = 65;

/// The harness served the preimage it had announced.
pub const EMU_SERVED_143: u8 = 66;

/// The NUT announced a preimage it obtained, gossiping to a neighbour.
pub const NUT_SENT_142: u8 = 67;

/// The NUT sent a CE 142 frame that would not decode.
pub const NUT_SENT_BAD_142: u8 = 68;

/// The NUT opened CE 144 and announced an intent to audit.
///
/// N5's codes start here. Recorded whichever revision's shape arrived: the
/// code says an announcement was made, and [`NUT_SENT_SUPERSEDED_144`] says
/// in which format, because those are different facts and `findings.md` §32
/// is about the second.
pub const NUT_SENT_144: u8 = 69;

/// The announcement the NUT sent was in the CE 144 format `aa0e2b8`
/// replaced.
///
/// Not a fault code. The node is self-consistent and the divergence belongs
/// to one row of its own, not to every row that reads an announcement.
pub const NUT_SENT_SUPERSEDED_144: u8 = 70;

/// The NUT sent a CE 144 frame that would not decode as either revision.
pub const NUT_SENT_BAD_144: u8 = 71;

/// The NUT answered a CE 147 bundle request.
///
/// Its own code rather than [`SERVED_BUNDLE_SHARD`]: CE 138 serves one
/// erasure-coded shard of a bundle and CE 147 serves the whole bundle, and
/// they are asked by different peers for different reasons -- an assurer
/// checking its piece, an auditor reconstructing the work. A lane that
/// could not tell them apart would read a node that serves only shards as
/// serving auditors too.
pub const SERVED_BUNDLE: u8 = 72;

/// The NUT sent a CE 145 frame that would not decode as `[Judgment]`.
///
/// CE 145's counterpart to [`NUT_SENT_BAD_144`], and deliberately without a
/// counterpart to [`NUT_SENT_SUPERSEDED_144`]: there is one CE 145 shape.
/// `aa0e2b8` rewrote the audit announcement and left the judgment alone
/// (`findings.md` §51), so a frame that will not decode here is malformed
/// rather than merely of another revision.
pub const NUT_SENT_BAD_145: u8 = 73;

/// The harness published a negative judgment to the NUT over CE 145.
///
/// The harness's own act, not the node's, and recorded for the same reason
/// [`EMU_SENT_135`] is: a receive-side row that cannot tell "the node
/// ignored what we sent" from "we never sent it" grades the harness and
/// reports the node (`findings.md` §52).
pub const EMU_SENT_145: u8 = 74;

/// The NUT opened CE 136 asking for a work-report.
///
/// `simple.md:491-496` makes this the first thing an auditor does with a
/// negative judgment naming a report it does not hold, and makes the
/// publisher of that judgment the peer to ask -- so the code carries the
/// peer, and the row reads which connection it arrived on.
pub const NUT_SENT_136: u8 = 75;

/// The NUT sent a CE 136 frame that would not decode as a report request.
pub const NUT_SENT_BAD_136: u8 = 76;

/// The NUT would not take a CE 145 frame the harness published.
///
/// The receive side's mirror of [`NUT_SENT_BAD_145`], and the code that
/// keeps `simple.md:800-806`'s duty rows honest: without it they report a
/// node that refused the judgment exactly as they report one that read it
/// and did nothing (`findings.md` §53).
pub const NUT_REFUSED_145: u8 = 77;

/// The harness answered a CE 136 report request with the report
/// (`simple.md:487-504`).
///
/// Recorded because the duties after `:801` depend on it. A node that asked
/// for a report and got nothing back cannot audit it, and a run that could
/// not tell "the node never audited" from "the harness never answered"
/// would grade the harness and report the node -- the same reason
/// [`EMU_SENT_135`] exists.
pub const EMU_SERVED_136: u8 = 78;

/// The NUT opened CE 147 asking a guarantor for a work-package bundle.
///
/// `simple.md:589-590` makes this an auditor's first move on a report it
/// must audit and whose bundle it does not hold, with CE 138 recovery as
/// the fallback *"in case the guarantor fails to provide the valid
/// bundle"*. The code carries the peer because the request goes to a
/// guarantor, and whether the node picked one is half the row.
pub const NUT_SENT_147: u8 = 79;

/// The NUT sent a CE 147 frame that would not decode as a bundle request.
pub const NUT_SENT_BAD_147: u8 = 80;

/// The harness answered a CE 147 bundle request with the bundle.
///
/// The counterpart of [`EMU_SERVED_136`], and recorded for the same reason:
/// the audit that `:805-806` asks for cannot happen without it.
pub const EMU_SERVED_147: u8 = 81;

/// The harness refused a CE 147 bundle request, holding no bundle under the
/// root it named.
///
/// Not a defect on either side by itself: an auditor may ask a guarantor
/// that does not hold what it wants, and `:590` is what it does next. The
/// code separates that from the harness simply not answering.
pub const EMU_REFUSED_147: u8 = 82;

/// The NUT opened CE 137 or CE 138 asking the harness for a bundle shard.
///
/// The other half of the two shard protocols. Until 2026-12-12 the harness
/// only ever *asked* for shards: the emulator had no arm for either kind, so
/// a node doing what `simple.md:523-556` asks of an assurer had its stream
/// reset and the run recorded a node that never asked. Which protocol it
/// used is on the record rather than in the code, because the two differ in
/// what comes back and not in whether the request was made.
pub const NUT_SENT_SHARD_REQUEST: u8 = 83;

/// The NUT sent a CE 137/138 frame that would not decode as a shard request.
pub const NUT_SENT_BAD_SHARD_REQUEST: u8 = 84;

/// The harness answered a CE 137/138 request with a shard.
///
/// Says the reply went out, not that it was honest: a run spoils some of
/// them on purpose, and which is on the record the lane reads.
pub const EMU_SERVED_SHARD: u8 = 85;

/// The harness refused a CE 137/138 request, holding nothing under the root
/// and index it named.
///
/// A reset, which is how a node with no such shard says so
/// (`simple.md:530-543`). Not a defect on either side by itself.
pub const EMU_REFUSED_SHARD: u8 = 86;

/// The NUT opened CE 139 or CE 140 asking the harness for segment shards.
///
/// `simple.md:628-633` has a node try 139 first and fall back to 140 when
/// what came back is inconsistent, so the two kinds are a sequence and not
/// alternatives. Which one this was is on the record.
pub const NUT_SENT_SEGMENT_SHARD_REQUEST: u8 = 87;

/// The NUT sent a CE 139/140 frame that would not decode as a segment-shard
/// request.
pub const NUT_SENT_BAD_SEGMENT_SHARD_REQUEST: u8 = 88;

/// The harness answered a CE 139/140 request with slices.
pub const EMU_SERVED_SEGMENT_SHARDS: u8 = 89;

/// The harness refused a CE 139/140 request, holding no row under the root
/// and index it named, or being asked for a slice outside the row.
pub const EMU_REFUSED_SEGMENT_SHARDS: u8 = 90;
