//! Wire protocol between the conformance harness and its reference oracle.
//!
//! The harness grades a JAM node against the graypaper and JAMNP-S by
//! comparing it with a reference engine. That engine is polkajam, reached
//! through the `hazmat` feature whose own documentation says its interfaces
//! "may change at any time", and it runs in a separate process: this crate
//! is the message set that process answers, so the harness itself depends
//! on polkajam's published crates alone.
//!
//! It is meant to be published, so that the oracle need not live in this
//! repository. An oracle written by somebody else, or polkajam carrying the
//! binary in its own tree, takes this one crate from the registry -- which
//! is the single arrangement where neither repository owns the copy. Its
//! dependencies are `jam-codec` and `thiserror` and nothing else,
//! deliberately, and a test fails if that stops being true.
//!
//! # Framing
//!
//! Taken from polkajam's fuzz protocol unchanged: a 4-byte little-endian
//! length prefix, then a JAM-codec `#[repr(u8)]` message. Tags 0 to 5 and
//! 255 keep the meaning they have there, so a reader of one is a reader of
//! the other; M2's own messages start at 16 and the two sets cannot collide.
//!
//! # One deviation
//!
//! The fuzz protocol's `Error(255)` is the node's verdict on a block --
//! "this block is invalid" -- and its own documentation says internal
//! failures must not be signalled with it. An oracle that panics is an
//! internal failure, so M2 adds [`Message::OracleFault`] for those. Without
//! the split a report could not tell an oracle crash from a node under test
//! that was correctly rejected.
#![deny(unsafe_code)]

/// The codec this protocol is defined in terms of, re-exported.
///
/// A consumer cannot use [`Message`] without it, and having to name
/// `jam-codec` separately is how a consumer ends up on a different version
/// of it from the protocol they are speaking -- which is `findings.md` §7,
/// one repository further out. Depend on this crate and you have the codec
/// it was compiled against; `CodecProbe` is then checking a mistake that is
/// harder to make.
pub use codec;

use codec::{Decode, Encode};

/// Version of this protocol, carried in the handshake.
///
/// Bumped whenever a message changes shape. The client refuses a mismatch
/// rather than guessing, because a silently misread response is a wrong
/// conformance verdict rather than an error.
///
/// It is hand-bumped, which is why [`ShapeProbe`] exists beside it: this
/// catches a change somebody declared, and once the oracle builds against
/// its own copy of this crate the change that matters is the one nobody
/// did.
///
/// **13 as of 2026-12-16**: three changes from the audit's list of what
/// stops a non-polkajam oracle being written (`findings.md` 79, done in
/// 80). `Open` carries the spec's bytes instead of a path to them, which
/// changes its shape: a stale oracle would read the spec's leading bytes as
/// a path and fail on a filename nobody wrote. `PeerInfo.polkajam_revision`
/// became `engine_revision`, which changes no encoding at all -- a `String`
/// is a `String` -- and that is exactly why it needs the version, since the
/// two sides would otherwise agree on every byte and disagree about what
/// the bytes are for. And [`ShapeProbe`] gained `DEV_BASE_PORT`, a constant
/// the dev genesis is now stored against rather than asked for.
///
/// **12 as of 2026-12-16**: [`ShapeProbe`] gained exemplars for
/// [`PROBE_VALUES`] and [`PROBE_CANARIES`]. No message changed shape, so on
/// the letter of the rule above this did not need a bump -- but a stale
/// oracle now sends a handshake whose shape probe is short, and without the
/// bump that is reported as a protocol drift when what it is is an old
/// binary. The version check says "rebuild both"; the shape check sends
/// somebody looking for a divergence between two copies that do not exist
/// yet.
///
/// **11 as of 2026-12-13**: `GuaranteedWork` gained the exported segments
/// and `AvailableShards` gained `recovery_threshold`. Both are additions a
/// stale oracle would answer without, and the client would read the next
/// field in their place rather than fail -- which is the silent misread
/// this constant exists to turn into an error.
pub const PROTOCOL_VERSION: u16 = 14;

/// Largest frame either side will read, matching the fuzz protocol's.
pub const MAX_MESSAGE_SIZE: u32 = 256 * 1024 * 1024;

/// The dev chain spec's bootstrap service, which is what every work item
/// this harness builds is addressed to.
///
/// A copy of `jam_node::DEV_BOOTSTRAP_SERVICE_ID`, kept here so that a crate
/// with no node dependency can name the service. The oracle holds both and
/// asserts they are equal, which is where a re-pin that moved it would be
/// caught -- the same arrangement as the revision pin, and for the same
/// reason: one source, one guard, no second copy to forget.
pub const DEV_BOOTSTRAP_SERVICE_ID: u32 = 0;

/// The base port [`Message::DevSpec`] is asked for.
///
/// Only the genesis *keys* reach the header hash, and a runner overwrites
/// every address in the state it gets back, so this port never reaches a
/// spec file. It is named here rather than passed because the two sides
/// that ask -- a runner building a spec, and the oracle dumping the same
/// answer to a file for a runner that would rather not ask -- have to ask
/// identically or the file is not the answer.
pub const DEV_BASE_PORT: u16 = 40_000;

/// Index of the validator designated as proxy for a ticket.
///
/// **JAMNP-S's rule, not polkajam's**, and this comment said the opposite
/// until the protocol was audited against the spec (`findings.md` §79).
/// CE 131/132: "The index of the proxy validator for a ticket is determined
/// by interpreting the last 4 bytes of the ticket's VRF output as a
/// big-endian unsigned integer, modulo the number of validators." The
/// provenance matters to whoever reads this deciding what to implement:
/// told it is polkajam's rule, a second implementation copies polkajam;
/// told it is the spec's, it reads the spec and gets the same answer for a
/// better reason.
///
/// `val_count` is the caller's. The spec adds that the proxy is selected
/// from the *next* epoch's validator list, and no arithmetic here can check
/// that the caller counted the right set.
///
/// Here rather than in either crate that needs it, because both do: the
/// oracle stamps each proved ticket with its proxy, and the lanes read that
/// stamp. A second implementation of this on the oracle side folded the
/// *first* sixteen bytes instead, which is a well-formed-looking rule that
/// produces a different answer for almost every ticket -- every delivery in
/// a simulated run went to the wrong peer, and the lane reported a node that
/// had forwarded nothing.
pub fn proxy_index(ticket_id: &[u8; 32], val_count: usize) -> usize {
    let last4 = &ticket_id[28..32];
    u32::from_be_bytes([last4[0], last4[1], last4[2], last4[3]]) as usize % val_count
}

/// A chain's storage at one block: the trie root, and every key it holds.
///
/// The root travels with the pairs rather than being fetched separately.
/// They are read from one storage view in the oracle, and two round trips
/// could land either side of an import and describe different states -- a
/// root that does not belong to the keys beside it is the one failure the
/// N1 state diff cannot detect, because disagreeing is exactly what it
/// expects to find.
#[derive(Clone, Debug, Encode, Decode, PartialEq, Eq)]
pub struct WireState {
    pub root: [u8; 32],
    /// 31-byte key, value.
    pub keyvals: Vec<(Vec<u8>, Vec<u8>)>,
}

/// A work item, mirrored.
///
/// `jam_node::hazmat::BuildItem` is a hazmat type and cannot cross the wire
/// or appear in a crate that does not depend on the node. Every field is one
/// the harness already sets.
#[derive(Clone, Debug, Encode, Decode, PartialEq, Eq)]
pub struct WireItem {
    pub service: u32,
    pub payload: Vec<u8>,
    pub ref_gas: u64,
    pub acc_gas: u64,
    /// Extrinsic bodies, in the order the package will declare them.
    pub xts: Vec<Vec<u8>>,
    /// Imported segment specs, encoded as the engine encodes them.
    pub imports: Vec<Vec<u8>>,
    pub export_count: u16,
}

/// A ticket an emulated validator proved.
///
/// Mirrors `m2_reference::tickets::EmulatedTicket`, which cannot cross the
/// wire: it is built from a hazmat keystore.
#[derive(Clone, Debug, Encode, Decode, PartialEq, Eq)]
pub struct WireTicket {
    /// Ring-VRF output, which is the ticket id and its score.
    pub id: [u8; 32],
    pub author: u16,
    pub attempt: u8,
    /// Ring signature, 32 + 752 bytes.
    pub proof: Vec<u8>,
    /// Proxy index over the validator set.
    pub proxy: u16,
}

/// Which route to the core assignment a request wants.
///
/// Not two rules. Both views end in the same shuffle over the same slot,
/// and the entropy they shuffle with is chosen by matched rules -- a slot
/// in the head's epoch takes entropy entry 2 either way, the next epoch's
/// takes entry 1 either way. [`AssignmentView::Storage`] reads it from the
/// state; [`AssignmentView::Epoch`] reads the engine's cached epoch info,
/// which is what a node consults off the block-production path.
///
/// §79 recorded this as the most polkajam-shaped thing in the file, on the
/// reading that polkajam computed the assignment two different ways. It
/// does not, and measuring it is what established that (`findings.md`
/// §83). The two answers differ on exactly one range of slots: the genesis
/// epoch, where the cached epoch info is seeded a position early and holds
/// entry 1 where the state holds entry 2. Everywhere after epoch 0 they
/// agree, including where the cache trails the head by a whole epoch.
///
/// **Kept deliberately, for as long as that is true of the engine.** The
/// harness grades the node that exists rather than the one the spec
/// describes, and in epoch 0 the node really does act on the cached value.
/// A row that aims a submission with [`AssignmentView::Epoch`] is matching
/// the node there, which is the point. The cost is one enum and a request
/// field; the alternative is rows that disagree with the node for the
/// first epoch of every run and are right about it.
///
/// This is therefore a dated decision rather than a permanent shape. When
/// the genesis seeding is fixed upstream the two views agree everywhere,
/// this enum has nothing left to distinguish, and the request can lose it.
/// `oracle/tests/socket_it.rs` asserts that epoch 0 still disagrees, so
/// that day announces itself rather than passing unnoticed.
#[derive(Clone, Copy, Debug, Encode, Decode, PartialEq, Eq)]
pub enum AssignmentView {
    /// `storage.core_assignments_for(slot)`, which the on-chain rule uses.
    Storage = 0,
    /// `EpochInfo::core_assignments(slot)`, which a sharing guarantor uses.
    Epoch = 1,
}

/// A session on the oracle: one `AuthoringHarness` over one spec file.
///
/// Sessions exist because a run holds two chains at once -- the harness's own
/// and the view it hands the node -- and a single connection has to serve
/// both without their slots interleaving.
pub type SessionId = u16;

/// One request or response on the wire.
///
/// Tags 0 to 5 and 255 are the fuzz protocol's; 16 upward are M2's.
#[derive(Clone, Debug, Encode, Decode, PartialEq, Eq)]
#[repr(u8)]
#[allow(clippy::large_enum_variant)]
pub enum Message {
    /// Handshake, both directions. The response carries the oracle's
    /// protocol version and the engine revision it was built from.
    PeerInfo(PeerInfo) = 0,
    /// A block to import, answered with `StateRoot` or `Error`.
    ImportBlock(Vec<u8>) = 3,
    /// State at a header hash, answered with `State`.
    GetState([u8; 32]) = 4,

    /// Open a session over a genesis spec.
    Open {
        /// The spec's bytes: polkajam's own spec JSON, as the runner writes
        /// it. Empty opens the oracle's default dev spec.
        ///
        /// The bytes rather than a path to them (`findings.md` 80). A path
        /// said that the oracle and the harness share a filesystem, which
        /// they do today and which nothing in the protocol should require;
        /// it also meant the harness could not tell the oracle apart from
        /// something that read a *different* file at that path. The cost is
        /// one copy of ~300 KB per run, once, and it buys the two sides
        /// starting from bytes the harness has in its hand.
        spec: Vec<u8>,
        /// Validator indices whose secrets this session holds.
        holds: Vec<u16>,
        /// The slot to seed the session's virtual clock to.
        ///
        /// Sent rather than read, because the oracle's own wall clock is the
        /// wrong one. The harness is virtual-time and a simulation runs on
        /// an installed clock that can start anywhere; an oracle reading
        /// `SystemTime::now()` seeded a session months away from the run
        /// around it, and the ticket pool -- which files by the epoch of the
        /// session's next slot -- then filed every ticket under an epoch no
        /// block would ever ask for. The blocks still came out at the right
        /// slots and carried nothing, which is a hard thing to see.
        now_slot: u32,
    } = 16,
    /// A session was opened.
    Opened {
        session: SessionId,
        genesis_hash: [u8; 32],
        genesis_slot: u32,
    } = 17,
    /// Close a session and drop its harness.
    Close(SessionId) = 18,
    /// Author a block at a slot. `None` means the session held no key for it.
    AuthorBlock {
        session: SessionId,
        slot: u32,
    } = 19,
    /// The authored block, encoded, or nothing.
    Authored(Option<Vec<u8>>) = 20,
    /// The session's best block.
    Head(SessionId) = 21,
    /// Hash and slot of the best block.
    HeadIs {
        hash: [u8; 32],
        slot: u32,
    } = 22,
    /// Every block on the session's chain, encoded.
    ChainBlocks(SessionId) = 23,
    Blocks(Vec<Vec<u8>>) = 24,
    /// Posterior state root of a block, if the session has it.
    StateRootOf {
        session: SessionId,
        hash: [u8; 32],
    } = 25,
    /// The ring context a target epoch's tickets are proved against.
    TicketCtx(SessionId) = 34,
    /// Bandersnatch keys of the designated validators, and the entropy.
    ///
    /// Entry 2 of the buffer, which is what the reference reads. The
    /// entries differ by an epoch and the confusion between them has cost
    /// this project a session before: every emulated ticket comes back
    /// "invalid ticket signature", and it goes unnoticed because the two
    /// agree whenever an epoch boundary falls between proving and
    /// delivery.
    TicketContext {
        pks: Vec<[u8; 32]>,
        entropy: [u8; 32],
        /// The epoch whose tickets this entropy seals, read from the same
        /// storage view as the entropy itself.
        ///
        /// Sent rather than computed by the caller. A caller has only its own
        /// clock to compute it from, and the chain head is not the clock: the
        /// head lags whenever the driver has not authored the current slot,
        /// which is most of the time and all of the time once the observation
        /// window has closed. When the two sit on opposite sides of an epoch
        /// boundary, a context sealing epoch E gets filed under E+1, and
        /// every ticket checked against it fails with "did not verify against
        /// that epoch's ring" -- every attempt, of every author, for that one
        /// epoch, which is what it looked like.
        epoch: u32,
    } = 35,
    /// Prove tickets for one author, or for every author the session holds.
    ///
    /// Ring-VRF proving is the harness's single most expensive operation --
    /// five authors times four attempts runs to tens of seconds -- so the
    /// request names an author where the caller wants one, rather than
    /// paying for the whole set and discarding most of it.
    SignTickets {
        session: SessionId,
        /// `None` proves for every author the session's keystore backs.
        author: Option<u16>,
        /// Which attempts to prove; `None` is every attempt up to the
        /// per-validator cap.
        ///
        /// Named rather than implied because a fault row wants a ticket for
        /// an attempt *past* the cap, proved over that attempt. Rewriting an
        /// honest ticket's attempt afterwards will not do: the attempt is
        /// part of the signed message, so the edit breaks the proof too and
        /// the node then has two reasons to refuse it instead of the one
        /// the row is testing.
        attempts: Option<Vec<u8>>,
        pks: Vec<[u8; 32]>,
        entropy: [u8; 32],
    } = 36,
    /// The proved tickets.
    Tickets(Vec<WireTicket>) = 37,
    /// Put tickets into the session's pool, as a validator would.
    SubmitTickets {
        session: SessionId,
        /// Encoded `TicketEnvelope`s.
        envelopes: Vec<Vec<u8>>,
    } = 38,
    /// A request that needed no answer succeeded.
    ///
    /// Distinct from an empty `Error`: a caller has to be able to tell
    /// "done" from "the oracle said nothing".
    Done = 39,

    /// Import a block into `session`, answered with `Imported`.
    ///
    /// Distinct from the fuzz protocol's `ImportBlock`, which names no
    /// session and answers with a bare state root. The N1 lane compares
    /// three different roots and needs a refusal's wording, none of which
    /// fits in that answer, and it has to say which chain to import into
    /// rather than take whichever session happened to open first.
    ImportInto {
        session: SessionId,
        block: Vec<u8>,
    } = 40,
    /// What came of an import.
    ///
    /// The caller already holds the block, so the quantities it can read
    /// off the header -- the block's hash, its parent, the prior root the
    /// header declares -- are not repeated here. What it cannot compute is
    /// everything below: all of it comes from the engine.
    Imported {
        /// True when the block was accepted, which includes a block the
        /// chain already had.
        ok: bool,
        /// The block's posterior state root, when it was accepted.
        root: Option<[u8; 32]>,
        /// The reference's *own* posterior root for the block's parent,
        /// when it knows the parent at all.
        ///
        /// Not the root the header declares. The lane compares the two, and
        /// a header may declare a root for a parent this chain never had.
        parent_root: Option<[u8; 32]>,
        /// Why the block was refused, in the engine's words.
        error: Option<String>,
    } = 41,
    /// A state root the chain may or may not have, answering `StateRootOf`.
    ///
    /// `None` means the chain does not know that block. Answering `Error`
    /// for it -- as an earlier handler did -- makes "I have never seen this
    /// block" indistinguishable from "the engine failed", and a caller that
    /// cannot tell them apart treats a real failure as an absent block.
    StateRootIs(Option<[u8; 32]>) = 42,
    /// A session's full storage state at a block, answering `StateOf`.
    StateOf {
        session: SessionId,
        hash: [u8; 32],
    } = 43,
    /// The state, or `None` where the session does not have that block.
    StateIs(Option<WireState>) = 44,

    /// The dev chain spec's genesis, for a runner to patch into its own.
    ///
    /// The bootstrap-service blob that genesis state is built around lives
    /// inside the node crate, so this is the one thing a workspace without a
    /// node dependency cannot produce for itself.
    ///
    /// **Not on the run path any more** (`findings.md` 80). It was, once per
    /// run, and that made it the single message a non-polkajam oracle could
    /// not answer without which no run could start. The harness now carries
    /// the answer -- `crates/m2-runner/dev-genesis.bin` -- and asks only to
    /// check that copy against a live oracle. An oracle with no dev genesis
    /// to offer should answer `Error`; nothing but that test will ask.
    ///
    /// The answer is sorted by key, so two oracles built from one revision
    /// produce the same bytes and a stored copy can be compared to a fresh
    /// one.
    ///
    /// The parameters come with the request, because the validator set is
    /// sized from the process-wide globals: under the `full` default the
    /// oracle would try to fit 1023 validators into the bound the spec
    /// being built allows.
    ///
    /// Empty means the oracle's own default, which is `tiny`, the same rule
    /// `Open` uses for an empty spec. Sending them is what lets a harness
    /// ask for a genesis it did not have to be built for: until this field
    /// existed the oracle applied `tiny` itself, so `--dev-genesis` could
    /// only ever emit one shape of chain, and a `fuzz` run had no genesis
    /// to start from.
    DevSpec {
        base_port: u16,
        /// Encoded `ProtocolParameters` to build under, or empty for the
        /// oracle's default.
        protocol_parameters: Vec<u8>,
    } = 45,
    /// The dev genesis, in the pieces a spec file is written from.
    DevSpecIs {
        /// Encoded `Header`.
        genesis_header: Vec<u8>,
        /// 31-byte key, value, sorted by key. See [`Message::DevSpec`] for
        /// why the order is part of the answer.
        keyvals: Vec<(Vec<u8>, Vec<u8>)>,
        /// Encoded `ProtocolParameters`, which a spec file carries so that
        /// whoever loads it is configured the way it was built.
        protocol_parameters: Vec<u8>,
    } = 46,

    /// Erasure-code a work-package bundle, as a guarantor does before
    /// serving CE 137/138.
    ///
    /// Session-free: coding is a pure function of the bytes and the shard
    /// count. What makes it the oracle's job is that the harness must get
    /// the *engine's* answer, not a second implementation of Reed-Solomon.
    CodeBundle {
        bundle: Vec<u8>,
        shard_count: u16,
    } = 47,
    /// The coded shards, with the two numbers a lane needs beside them.
    CodedBundle {
        shards: Vec<Vec<u8>>,
        /// How many shards reconstruct the bundle (`D(v)`), which for six
        /// validators is three and not two. DESIGN said two in both its
        /// parameter table and its N4 row.
        recovery_threshold: u16,
        /// The length every shard has, for a row that checks sizes without
        /// holding the shards.
        shard_len: u32,
    } = 48,

    /// Check a CE 137 or CE 138 reply the way a node checks one it was
    /// served.
    ///
    /// The whole reply travels, as the bytes that came off the wire, and the
    /// oracle does every step. Re-encoding the justification through this
    /// harness's own type would hide exactly the disagreement worth finding:
    /// if `jamnp-s` and the engine read that structure differently, the round
    /// trip would paper over it and the check would pass on bytes the node
    /// never sent.
    ///
    /// `protocol` rides along because the two differ in *where the segment
    /// root comes from*: CE 138 carries it as the last justification element,
    /// while CE 137 omits it and the reader must take the Merkle root of the
    /// segment shards instead. That is a rule both sides must apply
    /// identically, so it is applied in one place rather than by whoever
    /// happens to be calling.
    CheckServedShard {
        /// 137 or 138. Anything else is an error rather than a default.
        protocol: u16,
        erasure_root: [u8; 32],
        shard_index: u16,
        shard_count: u16,
        /// Hashed here, so the hash is the engine's own.
        bundle_shard: Vec<u8>,
        /// CE 137's segment shards, as the raw concatenation the wire
        /// carries. Empty for CE 138, which sends none.
        ///
        /// No slice length travels with them: the wire marks no boundary,
        /// but `jam_types::segment_slice_len` derives one from the shard
        /// count and both sides link it, so sending it would only create a
        /// way for the caller to disagree with the engine.
        segment_shards: Vec<u8>,
        justification: Vec<u8>,
    } = 49,
    /// Whether the justification proves that shard sits under that root.
    ///
    /// `None` where it could not be decoded at all, which is a different
    /// answer from "decoded and did not verify" and belongs in a different
    /// finding.
    ShardChecked {
        verified: Option<bool>,
        detail: Option<String>,
    } = 50,

    /// Erasure-code a work package's exported segments into per-validator
    /// segment shards, for CE 139/140.
    ///
    /// Each segment is `SEGMENT_LEN` (4104) bytes; anything else is an
    /// error rather than a truncation, because a segment of the wrong
    /// length codes into shards that are wrong in a way no later check
    /// would attribute to this.
    CodeSegments {
        segments: Vec<Vec<u8>>,
        shard_count: u16,
    } = 51,
    /// One shard per validator, each the concatenation of that validator's
    /// slice of every segment, in segment order.
    CodedSegments {
        shards: Vec<Vec<u8>>,
        /// The slice boundary within each shard: `SEGMENT_LEN / D(v)`, a
        /// property of the coding rather than a protocol constant, so it
        /// travels with the shards instead of being recomputed.
        slice_len: u32,
    } = 52,

    /// Check a CE 139/140 segment-shard justification, answered with
    /// `ShardChecked`.
    ///
    /// The justification is decoded by the engine's own
    /// `decode_segment_justification`, which needs the slice length to know
    /// where its elements end.
    CheckSegmentShard {
        erasure_root: [u8; 32],
        shard_index: u16,
        shard_count: u16,
        segment_index: u16,
        segment_count: u32,
        segment_slice: Vec<u8>,
        justification: Vec<u8>,
    } = 53,

    /// Build everything needed to *serve* a bundle's shards, the way a
    /// guarantor does once it has refined a package.
    ///
    /// The counterpart of [`Message::CheckServedShard`], and the half that
    /// was unreachable until `hazmat::merkle` was exported: `merkle_proofs`
    /// and `pack_erasure_tree_entry` are what turn coded shards into a root
    /// and per-shard proofs, and nothing outside `jam-node` could call them
    /// (findings.md §9). Without this a simulated node cannot serve CE
    /// 137/138/139/140 at all, and the rows that grade those protocols have
    /// never been shown to fail.
    MakeAvailable {
        bundle: Vec<u8>,
        /// Exported segments, `SEGMENT_LEN` bytes each.
        segments: Vec<Vec<u8>>,
        shard_count: u16,
    } = 54,
    /// One servable shard per validator, with the justifications each
    /// protocol carries.
    ///
    /// The justifications travel as the bytes the wire carries, not as a
    /// structure: their elements run back to back with no count, and a
    /// caller handed a decoded form would have to re-derive that layout to
    /// put them on a stream. Producing them here keeps the layout in the
    /// one place that already reads it.
    AvailableShards {
        erasure_root: [u8; 32],
        /// Per validator, in validator order.
        bundle_shards: Vec<Vec<u8>>,
        /// Per validator: that validator's slice of every segment,
        /// concatenated in segment order.
        segment_shards: Vec<Vec<u8>>,
        /// CE 137's justification per validator: the co-path alone, because
        /// the segment shards travel beside it and their root is theirs.
        shard_justifications: Vec<Vec<u8>>,
        /// CE 138's per validator: the same co-path with the segment root
        /// appended, which is where that protocol's reader takes it from.
        audit_justifications: Vec<Vec<u8>>,
        /// CE 140's, per validator and then per segment index.
        segment_justifications: Vec<Vec<Vec<u8>>>,
        /// `D(v)`: how many of these shards reconstruct what they code.
        ///
        /// Carried rather than derived. It is the engine's
        /// `hazmat::erasure::recovery_threshold` of the shard count, and a
        /// lane that recomputed it would be holding a second copy of a
        /// consensus quantity -- the mistake `findings.md` §64 is about.
        /// The N4 fetch rows need it to say how many distinct validators a
        /// node reconstructing a segment must have asked.
        recovery_threshold: u16,
    } = 55,

    /// Put assurances into the session's pool, as a validator does with
    /// the ones its peers send it over CE 141.
    ///
    /// The counterpart of [`Message::SubmitTickets`], and the half of the
    /// assurance story that was unreachable until `submit_assurance` was
    /// exported: the engine could always sign its own assurance, and a
    /// harness could never hand it one. A node's assurances extrinsic
    /// carries what its *peers* sent it, so without this no simulated node
    /// can be shown to include a valid assurance or leave an invalid one
    /// out (findings.md §14).
    ///
    /// Taken as already verified, which is what the engine's entry point
    /// expects: the validator index is read off the connection and the
    /// signature checked before this point. Sending an assurance the caller
    /// has not checked is how a simulated node poses the fault of including
    /// one it should have refused.
    SubmitAssurances {
        session: SessionId,
        /// Encoded `AvailabilityAssurance`s.
        assurances: Vec<Vec<u8>>,
    } = 56,

    /// Build the segments root and per-segment import proofs a guarantor
    /// serves over CE 148.
    ///
    /// Session-free, like the coding messages: a root is a function of the
    /// bytes. Here rather than in the harness because the tree is the
    /// engine's -- the leaves are hashed one way, the nodes another, and a
    /// harness carrying its own copy of that would be grading a node against
    /// a second Merkle implementation. The builders happen to be public in
    /// `jam-std-common`; the checker is not, which is the asymmetry that
    /// made CE 148 ungradeable until `cd_proof_root_ph` was exported.
    MakeSegments {
        /// Exported segments, `SEGMENT_LEN` bytes each.
        segments: Vec<Vec<u8>>,
    } = 57,
    /// The root those segments sit under, and one proof per segment.
    SegmentProofs {
        segments_root: [u8; 32],
        /// Per segment, in segment order: the co-path from its leaf to the
        /// root, which is what `Import-Proof = len++[Hash]` carries.
        proofs: Vec<Vec<[u8; 32]>>,
    } = 58,

    /// Check a CE 148 import proof the way a requester checks one it was
    /// served, answered with `ShardChecked`.
    ///
    /// The segment travels whole rather than hashed: the leaf hashing is
    /// part of the rule, and a caller that did it here could get it wrong in
    /// a way nothing downstream would catch.
    CheckImportProof {
        segments_root: [u8; 32],
        segment_index: u16,
        segment: Vec<u8>,
        proof: Vec<[u8; 32]>,
    } = 59,

    /// Which shard index each validator holds of a core's availability
    /// artefacts, answered with `ShardIndices`.
    ///
    /// Session-free: the mapping is a function of the validator count and
    /// the core, and of nothing on either chain.
    ///
    /// A validator's shard index is not its validator index -- it is
    /// rotated by core. JAMNP-S gives the rotation under "Shard assignment"
    /// as `i = (cR + v) mod V`, and `jam-node`'s `our_shard_index` is that
    /// expression, marked *critical to consensus* in those words.
    ///
    /// So this is asked rather than computed for a reason that is not
    /// provenance. The rule is in the spec and the harness could read it
    /// there; what the harness must not do is hold a second *copy* of a
    /// consensus quantity, because then a run grades a node against our
    /// arithmetic rather than against the engine's -- the mistake
    /// `proxy_index` made once already (`findings.md` §64). Until
    /// polkajam#1445 exported the mapping there was no honest way to ask,
    /// and the two fetch rows said so in a comment instead of checking.
    ShardIndicesFor {
        validator_count: u16,
        core: u16,
    } = 63,
    /// The shard index each validator holds, indexed by validator.
    ///
    /// Built from `our_shard_index` per validator and cross-checked against
    /// `availability_shard_indices`, whose own documentation says the two
    /// must agree. They are separate functions in `jam-node` and the oracle
    /// is the only place that can hold them against each other, so it does:
    /// a disagreement comes back as `Error` rather than as a row failing the
    /// node.
    ShardIndices(Vec<u16>) = 64,

    /// Build a package, optionally against an authorizer no core accepts.
    BuildPackage {
        session: SessionId,
        items: Vec<WireItem>,
        /// False builds against `Authorizer::any()`, whose code hash is
        /// zero, which is how the lane poses an unauthorized package.
        authorized: bool,
    } = 26,
    /// The package and the extrinsic bodies that go with it.
    Package {
        package: Vec<u8>,
        extrinsics: Vec<Vec<u8>>,
    } = 27,
    /// Build, refine and sign in one pass.
    GuaranteeWork {
        session: SessionId,
        items: Vec<WireItem>,
        core: u16,
    } = 28,
    /// Everything that one pass produces.
    GuaranteedWork {
        package: Vec<u8>,
        extrinsics: Vec<Vec<u8>>,
        report: Vec<u8>,
        bundle: Vec<u8>,
        guarantee: Vec<u8>,
        /// The segments this package exported, `SEGMENT_LEN` bytes each,
        /// in export order. Empty when it exported nothing.
        ///
        /// Needed because the harness has to *serve* these: a package the
        /// reference guaranteed on a core the NUT does not hold is one
        /// whose segments only the reference has, and an importing package
        /// submitted to the NUT then has to be fetched for over CE
        /// 139/140. Refine produces them inside the engine and keeps no
        /// other copy.
        segments: Vec<Vec<u8>>,
    } = 29,
    /// Pool a guaranteed work-report, so the next block this session
    /// authors can carry it.
    ///
    /// The counterpart of [`Message::SubmitAssurances`], and it exists for
    /// the same reason: a node's guarantees extrinsic carries what its peers
    /// distributed to it over CE 135, not only what it refined itself, and
    /// nothing could put a *received* guarantee into a block.
    ///
    /// Taken as already verified: the engine's entry point notes it into
    /// the guarantee table without checking it. Unlike
    /// [`Message::SubmitAssurances`] that is survivable, because block
    /// composition re-checks every guarantee it holds and skips the ones
    /// that do not hold up -- so pooling rubbish costs a block its
    /// guarantee, not its validity.
    SubmitGuarantee {
        session: SessionId,
        /// An encoded `ReportGuarantee`.
        guarantee: Vec<u8>,
    } = 60,

    /// Which cores carry a report awaiting availability, right now.
    ///
    /// Chain state, and it has to be read like chain state rather than
    /// fixed when a plan is written: a core is engaged when a block carries
    /// its guarantee and freed once the report is available, so a value
    /// read once is wrong for most of a run. Assuring a core that has been
    /// freed is what cost a live node every authoring slot it owned, with
    /// `assurances error: core not engaged` in its log (`findings.md` §21).
    ///
    /// The engine's own answer rather than something derived from blocks
    /// the harness happened to see. `yolo_availability` is what the
    /// assurances extrinsic is checked against, so this is the same
    /// question the node will ask when it authors.
    EngagedCores(SessionId) = 61,
    /// The cores [`Message::EngagedCores`] found, ascending.
    Cores(Vec<u16>) = 62,

    /// The whole core-to-validators table at a slot, in one answer.
    ///
    /// One message rather than four. `guarantors_for`, `core_for` and their
    /// epoch-view counterparts are all derivable from the table, and a
    /// round trip each would put four on the slot-critical path.
    CoreAssignment {
        session: SessionId,
        slot: u32,
        view: AssignmentView,
    } = 30,
    /// Validators per core, indexed by core.
    ///
    /// `None` for a core the view cannot resolve -- which for the epoch
    /// view means the slot is outside the two epochs the chain holds, and
    /// so is every core's answer at that slot. Kept apart from `Some(vec![])`
    /// on purpose: "nobody holds this core" and "this slot is out of reach"
    /// read the same if they both arrive empty, and the caller that cannot
    /// tell them apart aims its submissions at a slot nothing will resolve
    /// and then reports the node's silence as a failure.
    Assignment(Vec<Option<Vec<u16>>>) = 31,
    /// The two epoch views and the entropy each shuffles with.
    ///
    /// Diagnostic, and the one message expected to be deleted: it exists
    /// for an open question about which assignment is authoritative.
    EpochProbe(SessionId) = 32,
    EpochProbed {
        cached_index: u32,
        head_epoch: u32,
        /// The entropy the *cached* epoch would shuffle with, which is the
        /// quantity the two views disagree about. Equal to `entropy_1` means
        /// the cache is an epoch behind; equal to neither entry means it was
        /// built from a state the chain has since moved past.
        cached_entropy: [u8; 32],
        /// Entries 1 and 2 of the best block's entropy buffer.
        entropy_1: [u8; 32],
        entropy_2: [u8; 32],
    } = 33,

    /// Posterior state root, the fuzz protocol's response to `ImportBlock`.
    StateRoot([u8; 32]) = 2,
    /// Key-value state, the response to `GetState`.
    State(Vec<(Vec<u8>, Vec<u8>)>) = 5,
    /// The engine's verdict on something the node under test produced: a
    /// block it refused, a signature that did not verify, a report it would
    /// not accept.
    ///
    /// **This is evidence about the node**, and that is the whole of the
    /// distinction from [`Message::OracleFault`]. A caller turns an `Error`
    /// into a row's verdict, so anything that is *not* the node's doing must
    /// not arrive as one. "Invalid input" is too wide a reading: a session
    /// identifier that was never opened and bytes that are not a spec are
    /// both invalid, and both are the caller's bug, and a lane that read
    /// either as an `Error` would publish a finding against a node that did
    /// nothing. Those are faults (`findings.md` 84).
    Error(String) = 255,
    /// Everything else that went wrong: the oracle fell over, or the caller
    /// asked for something incoherent.
    ///
    /// A panic, an engine error, an unopened session, a spec that will not
    /// parse, a response sent where a request belongs. These have nothing
    /// in common except the thing that matters -- **none of them is the
    /// node's doing** -- and a caller is expected to stop rather than grade
    /// anything on them.
    OracleFault(String) = 254,
}

/// Handshake payload.
#[derive(Clone, Debug, Encode, Decode, PartialEq, Eq)]
pub struct PeerInfo {
    pub protocol_version: u16,
    /// Which build of the reference engine this oracle speaks for.
    ///
    /// Named for the engine rather than for polkajam (`findings.md` 80): an
    /// oracle built on something else has no polkajam revision to report,
    /// and a field it can only leave empty is a field that stops meaning
    /// anything. What the harness does with it is compare it against the
    /// revision it pinned, which is a question about *this* oracle's
    /// provenance, not about the protocol.
    ///
    /// Free-form, and deliberately so. A git revision is what the polkajam
    /// oracle puts here because that is what identifies a polkajam build;
    /// another implementation should put whatever identifies one of its own.
    /// Only the harness's own pin check reads it, and it compares for
    /// equality with a string it was configured with.
    pub engine_revision: String,
    pub name: String,
    /// What the sender's own codec does with [`PROBE_VALUES`] and
    /// [`PROBE_CANARIES`], so the two sides can refuse to run on codecs that
    /// disagree. See [`CodecProbe`].
    pub codec: CodecProbe,
    /// What the sender's own build makes of the wire shapes and the shared
    /// rules, so the two sides can refuse to run on protocols that disagree.
    /// See [`ShapeProbe`].
    pub shape: ShapeProbe,
}

/// Values each side encodes, to be compared byte for byte.
///
/// Compact integers, because that is where the two sides can differ without
/// differing anywhere else: every length prefix in every message on this
/// socket is one. The boundaries of each encoding width, and one either
/// side.
pub const PROBE_VALUES: [u64; 10] = [
    0,
    1,
    63,
    64,
    16_383,
    16_384,
    1 << 30,
    1 << 40,
    u32::MAX as u64,
    u64::MAX,
];

/// Inputs each side decodes, to be compared outcome for outcome.
///
/// The first is canonical and every codec takes it. The next three are the
/// inputs that actually split `jam-codec` 0.1.1 from 0.1.2 (`findings.md`
/// §7): a compact integer written in more bytes than it needs. 0.1.1 takes
/// them, 0.1.2 refuses them, and the harness that takes them is laxer than
/// the node it grades. The last is truncated -- its prefix promises two
/// more bytes than it carries -- and is here so the probe has a case both
/// versions refuse: a probe whose every canary discriminates cannot tell a
/// codec that disagrees from one that refuses everything.
pub const PROBE_CANARIES: [&[u8]; 5] = [
    &[0x00],
    &[0x80, 0x00],
    &[0xc0, 0x00, 0x00, 0x00],
    &[0x80, 0x01],
    &[0xfc],
];

/// What one build's codec does with [`PROBE_VALUES`] and [`PROBE_CANARIES`].
///
/// The harness and the oracle are separate cargo trees with separate
/// lockfiles, and both ask for `jam-codec` by a caret requirement. They have
/// already resolved differently once, silently, and the symptom was that
/// this side accepted a non-canonical length the node under test rejects
/// (`findings.md` §7).
///
/// A version string would be the obvious guard and is the weaker one: it
/// compares the label rather than the behaviour, and two builds can carry
/// one number and act differently -- a patched copy, a different feature
/// set. This crate is compiled once in each tree, against each tree's own
/// codec, so running the same probe in both asks the question that matters.
///
/// The probe cannot be defeated by the divergence it looks for. Encoding is
/// what puts this message on the wire, and a side that encoded lengths
/// differently would produce a frame the other could not decode at all --
/// which the handshake already reports, as a malformed reply.
#[derive(Clone, Debug, Encode, Decode, PartialEq, Eq, Default)]
pub struct CodecProbe {
    /// `Compact` encodings of [`PROBE_VALUES`], in order.
    pub encodings: Vec<Vec<u8>>,
    /// Whether each of [`PROBE_CANARIES`] decoded, in order.
    pub decodes: Vec<bool>,
}

/// Run the probe against *this* build's codec.
pub fn codec_probe() -> CodecProbe {
    CodecProbe {
        encodings: PROBE_VALUES
            .iter()
            .map(|value| codec::Compact(*value).encode())
            .collect(),
        decodes: PROBE_CANARIES
            .iter()
            .map(|input| codec::Compact::<u64>::decode(&mut &input[..]).is_ok())
            .collect(),
    }
}

impl CodecProbe {
    /// How this probe differs from `other`, or `None` if they agree.
    ///
    /// Names the input rather than reporting a bare mismatch: the two sides
    /// are different builds in different trees, and "they disagree" sends
    /// whoever reads it looking for which disagreement.
    pub fn disagreement(&self, other: &Self) -> Option<String> {
        for (index, value) in PROBE_VALUES.iter().enumerate() {
            let (ours, theirs) = (self.encodings.get(index), other.encodings.get(index));
            if ours != theirs {
                return Some(format!(
                    "encoding {value}: this build writes {}, the other writes {}",
                    opt_hex(ours),
                    opt_hex(theirs)
                ));
            }
        }
        for (index, input) in PROBE_CANARIES.iter().enumerate() {
            let (ours, theirs) = (self.decodes.get(index), other.decodes.get(index));
            if ours != theirs {
                return Some(format!(
                    "decoding {}: this build {}, the other {}",
                    hex(input),
                    took(ours),
                    took(theirs)
                ));
            }
        }
        // Lengths beyond what the constants cover: one side was built with a
        // longer probe, which means the two are not the same source.
        (self.encodings.len() != other.encodings.len() || self.decodes.len() != other.decodes.len())
            .then(|| {
                format!(
                    "probe size: this build ran {}/{}, the other {}/{}",
                    self.encodings.len(),
                    self.decodes.len(),
                    other.encodings.len(),
                    other.decodes.len()
                )
            })
    }
}

/// Deterministic byte pattern, so no exemplar field is all-zero.
///
/// A zero-filled exemplar hides the change it is here to catch: two fields
/// that swapped places, or one that changed width, encode the same bytes
/// when both are zero.
const fn ramp(seed: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = seed.wrapping_add(i as u8).wrapping_mul(7);
        i += 1;
    }
    out
}

/// Ticket ids and validator counts [`proxy_index`] is asked about.
///
/// Two counts, because a rule that folded the wrong bytes can still agree
/// by accident at one modulus.
pub const PROBE_PROXY_INPUTS: [([u8; 32], usize); 4] = [
    (ramp(0), 6),
    (ramp(91), 6),
    (ramp(91), 7),
    (ramp(214), 1023),
];

/// What one build makes of the shapes and the shared rules on this wire.
///
/// [`CodecProbe`] asks whether the two sides' *codecs* agree. This asks
/// whether they are the same *protocol*: that a `WireItem` has the fields it
/// had, that the constants read the same, and that a rule both sides
/// implement gives both the same answer.
///
/// It exists because the protocol is about to stop being one build. While
/// the harness and the oracle compile against a single copy, the compiler
/// is the guard: a field added on one side is added on both or it does not
/// build. Once the oracle lives in polkajam and takes this crate from a
/// registry, nothing checks that -- the source is still one source, but
/// the two sides can be on different releases of it. [`PROTOCOL_VERSION`]
/// is the declared guard and is
/// hand-bumped, so it catches a change someone remembered to declare -- and
/// the change that matters is the one nobody remembered.
///
/// # What it covers, and what it does not
///
/// Encoded exemplars of the structs that travel *inside* many [`Message`]
/// variants, the declared constants, and the output of [`proxy_index`].
/// Those are the drifts that are silent: a `Message` variant that gained a
/// trailing field fails `decode_full` outright, which is already loud, but a
/// field reordered inside `WireItem` decodes to plausible nonsense.
///
/// It does *not* exemplify all 54 `Message` variants. That would be 200
/// lines of construction that drifts on its own, to guard the case the
/// decoder already reports.
///
/// `proxy_index` is here because it is shared *behaviour* rather than
/// shape, and the only rule on this wire that a second implementation has
/// already got wrong: one that folded the first sixteen bytes instead of the
/// last four sent every delivery in a simulated run to the wrong peer. Once
/// another tree builds an oracle there are two implementations again.
///
/// # It also covers the other probe's inputs
///
/// [`PROBE_VALUES`] and [`PROBE_CANARIES`] are exemplified here, and they
/// are the reason [`probe_input_disagreement`] exists apart from
/// [`disagreement`]. [`CodecProbe`] compares the two sides' answers
/// position by position, which only means anything if both sides were asked
/// the same question. Let the constants drift between two copies of this
/// file and the codec check fires first, reporting that one build encodes
/// `16383` as one thing and the other as another -- naming `jam-codec`,
/// which is innocent, and sending whoever reads it to diff a dependency
/// across two trees for a bug that is not there.
///
/// So these two exemplars are built from fixed-width little-endian bytes
/// rather than through `Encode`. Everything else here is encoded with the
/// codec, which is right -- the shapes are what the codec puts on the wire
/// -- but it makes those exemplars differ when the *codec* differs, which
/// is the same misattribution pointing the other way. The probe inputs are
/// the one thing that has to be comparable before either probe is
/// trustworthy, so they are built so that only a source change can move
/// them.
///
/// [`disagreement`]: ShapeProbe::disagreement
/// [`probe_input_disagreement`]: ShapeProbe::probe_input_disagreement
#[derive(Clone, Debug, Encode, Decode, PartialEq, Eq, Default)]
pub struct ShapeProbe {
    /// `(what was encoded, the bytes)`, in a fixed order.
    pub exemplars: Vec<(String, Vec<u8>)>,
}

/// Run the shape probe against *this* build's definitions.
pub fn shape_probe() -> ShapeProbe {
    fn put<T: Encode>(into: &mut Vec<(String, Vec<u8>)>, name: &str, value: &T) {
        into.push((name.to_string(), value.encode()));
    }

    let mut exemplars = Vec::new();

    // Fixed-width, and not through `put`: these two are what makes
    // `CodecProbe`'s comparison mean anything, so they must not be encoded
    // by the codec that comparison is about. See the type's docs.
    exemplars.push((
        "PROBE_VALUES".to_string(),
        PROBE_VALUES
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect(),
    ));
    let mut canaries = Vec::new();
    for input in PROBE_CANARIES {
        canaries.extend_from_slice(&(input.len() as u16).to_le_bytes());
        canaries.extend_from_slice(input);
    }
    exemplars.push(("PROBE_CANARIES".to_string(), canaries));

    put(&mut exemplars, "PROTOCOL_VERSION", &PROTOCOL_VERSION);
    put(&mut exemplars, "MAX_MESSAGE_SIZE", &MAX_MESSAGE_SIZE);
    put(
        &mut exemplars,
        "DEV_BOOTSTRAP_SERVICE_ID",
        &DEV_BOOTSTRAP_SERVICE_ID,
    );
    put(&mut exemplars, "DEV_BASE_PORT", &DEV_BASE_PORT);

    put(
        &mut exemplars,
        "WireState",
        &WireState {
            root: ramp(1),
            keyvals: vec![(ramp(2)[..31].to_vec(), vec![0xa5, 0x5a, 0x00, 0xff])],
        },
    );
    put(
        &mut exemplars,
        "WireItem",
        &WireItem {
            service: 0x0123_4567,
            payload: vec![0xde, 0xad, 0xbe, 0xef],
            ref_gas: 0x0011_2233_4455_6677,
            acc_gas: u64::MAX,
            xts: vec![vec![0x01], vec![0x02, 0x03]],
            imports: vec![ramp(3).to_vec()],
            export_count: 0xbeef,
        },
    );
    put(
        &mut exemplars,
        "WireTicket",
        &WireTicket {
            id: ramp(4),
            author: 0x1234,
            attempt: 0xfe,
            proof: ramp(5).to_vec(),
            proxy: 0x4321,
        },
    );
    put(
        &mut exemplars,
        "AssignmentView::Storage",
        &AssignmentView::Storage,
    );
    put(
        &mut exemplars,
        "AssignmentView::Epoch",
        &AssignmentView::Epoch,
    );

    let proxies: Vec<u32> = PROBE_PROXY_INPUTS
        .iter()
        .map(|(id, count)| proxy_index(id, *count) as u32)
        .collect();
    put(&mut exemplars, "proxy_index", &proxies);

    ShapeProbe { exemplars }
}

/// The exemplars that have to agree before any other comparison is worth
/// reading. See [`ShapeProbe`].
pub const PROBE_INPUT_EXEMPLARS: [&str; 2] = ["PROBE_VALUES", "PROBE_CANARIES"];

impl ShapeProbe {
    /// How the two builds' *probe inputs* differ, or `None` if they agree.
    ///
    /// Ask this before [`CodecProbe::disagreement`]. It answers "are we
    /// asking each other the same question", and until it answers yes the
    /// codec comparison is comparing two builds' answers to two different
    /// questions, which it cannot tell from a codec that misbehaves.
    pub fn probe_input_disagreement(&self, other: &Self) -> Option<String> {
        self.first_difference(other, |name| PROBE_INPUT_EXEMPLARS.contains(&name))
    }

    /// How this probe differs from `other`, or `None` if they agree.
    ///
    /// Names what differed, for the same reason [`CodecProbe::disagreement`]
    /// does: the two sides are different checkouts, and whoever reads this
    /// cannot diff them.
    ///
    /// Covers the probe inputs too, so a caller that asks only this one
    /// still cannot miss a drift -- it may just name it second.
    pub fn disagreement(&self, other: &Self) -> Option<String> {
        self.first_difference(other, |_| true)
    }

    fn first_difference(&self, other: &Self, want: impl Fn(&str) -> bool) -> Option<String> {
        for (name, ours) in self.exemplars.iter().filter(|(name, _)| want(name)) {
            match other
                .exemplars
                .iter()
                .find(|(their_name, _)| their_name == name)
            {
                None => {
                    return Some(format!(
                        "{name}: this build encodes it, the other does not define it"
                    ))
                }
                Some((_, theirs)) if theirs != ours => {
                    return Some(format!(
                        "{name}: this build encodes {}, the other {}",
                        hex(ours),
                        hex(theirs)
                    ))
                }
                Some(_) => {}
            }
        }
        for (name, _) in other.exemplars.iter().filter(|(name, _)| want(name)) {
            if !self.exemplars.iter().any(|(ours, _)| ours == name) {
                return Some(format!(
                    "{name}: the other build encodes it, this one does not define it"
                ));
            }
        }
        None
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn opt_hex(bytes: Option<&Vec<u8>>) -> String {
    bytes.map_or_else(|| "nothing".to_string(), |b| hex(b))
}

fn took(decoded: Option<&bool>) -> &'static str {
    match decoded {
        Some(true) => "accepts it",
        Some(false) => "refuses it",
        None => "did not probe it",
    }
}

/// Frame a message: `[len: u32 LE] ++ [body]`.
pub fn frame(message: &Message) -> Vec<u8> {
    let body = message.encode();
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("frame of {0} bytes is over the {MAX_MESSAGE_SIZE} byte limit")]
    TooLarge(u32),
    #[error("the frame is shorter than its length prefix claims")]
    Short,
    #[error("the frame body did not decode: {0}")]
    Malformed(String),
}

/// Read one framed message from the front of `input`, returning it and the
/// bytes that follow.
///
/// Strict about trailing bytes inside the frame: a body that decodes and
/// leaves bytes over is malformed, not merely longer than expected. The
/// same hole the CE 133 work-package codec had, and worth closing before
/// anything depends on it.
pub fn read_frame(input: &[u8]) -> Result<(Message, &[u8]), FrameError> {
    if input.len() < 4 {
        return Err(FrameError::Short);
    }
    let (prefix, rest) = input.split_at(4);
    let len = u32::from_le_bytes(prefix.try_into().expect("four bytes"));
    if len > MAX_MESSAGE_SIZE {
        return Err(FrameError::TooLarge(len));
    }
    let len = len as usize;
    if rest.len() < len {
        return Err(FrameError::Short);
    }
    let (body, tail) = rest.split_at(len);
    let mut cursor = body;
    let message = Message::decode(&mut cursor).map_err(|e| FrameError::Malformed(e.to_string()))?;
    if !cursor.is_empty() {
        return Err(FrameError::Malformed(
            "trailing bytes after the message".into(),
        ));
    }
    Ok((message, tail))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_message() -> Vec<Message> {
        let item = WireItem {
            service: 42,
            payload: vec![1, 2, 3],
            ref_gas: 1_000,
            acc_gas: 2_000,
            xts: vec![vec![0xaa], vec![]],
            imports: vec![vec![0xbb; 4]],
            export_count: 2,
        };
        vec![
            Message::PeerInfo(PeerInfo {
                protocol_version: PROTOCOL_VERSION,
                engine_revision: "e3d216c2".into(),
                name: "m2-oracle".into(),
                codec: codec_probe(),
                shape: shape_probe(),
            }),
            Message::ImportBlock(vec![0x01; 16]),
            Message::GetState([0x22; 32]),
            Message::Open {
                spec: b"{}".to_vec(),
                now_slot: 10_711_224,
                holds: vec![0, 4, 5],
            },
            Message::Opened {
                session: 1,
                genesis_hash: [0x33; 32],
                genesis_slot: 9_780_000,
            },
            Message::Close(1),
            Message::AuthorBlock {
                session: 1,
                slot: 9_780_001,
            },
            Message::Authored(Some(vec![0x44; 8])),
            Message::Authored(None),
            Message::Head(1),
            Message::HeadIs {
                hash: [0x55; 32],
                slot: 9_780_002,
            },
            Message::ChainBlocks(1),
            Message::Blocks(vec![vec![0x66], vec![0x77, 0x88]]),
            Message::StateRootOf {
                session: 1,
                hash: [0x99; 32],
            },
            Message::BuildPackage {
                session: 1,
                items: vec![item.clone()],
                authorized: false,
            },
            Message::Package {
                package: vec![0xab; 48],
                extrinsics: vec![vec![1, 2], vec![3]],
            },
            Message::GuaranteeWork {
                session: 1,
                items: vec![item],
                core: 1,
            },
            Message::GuaranteedWork {
                package: vec![0xcd; 32],
                extrinsics: vec![vec![4]],
                report: vec![0xef; 16],
                bundle: vec![0x11; 64],
                guarantee: vec![0x22; 24],
                segments: vec![vec![0x33; 8], vec![0x44; 8]],
            },
            Message::TicketCtx(1),
            Message::TicketContext {
                pks: vec![[0x01; 32], [0x02; 32]],
                entropy: [0x03; 32],
                epoch: 821_955,
            },
            Message::SignTickets {
                session: 1,
                author: Some(3),
                attempts: Some(vec![9]),
                pks: vec![[0x04; 32]],
                entropy: [0x05; 32],
            },
            Message::SignTickets {
                session: 1,
                author: None,
                attempts: None,
                pks: vec![[0x04; 32]],
                entropy: [0x05; 32],
            },
            Message::Tickets(vec![WireTicket {
                id: [0x06; 32],
                author: 3,
                attempt: 2,
                proof: vec![0x07; 784],
                proxy: 4,
            }]),
            Message::SubmitTickets {
                session: 1,
                envelopes: vec![vec![0x08; 16]],
            },
            Message::SubmitAssurances {
                session: 1,
                assurances: vec![vec![0x5b; 100], vec![0x5c; 100]],
            },
            Message::SubmitGuarantee {
                session: 1,
                guarantee: vec![0x5d; 100],
            },
            Message::EngagedCores(1),
            Message::Cores(vec![0, 1]),
            Message::MakeSegments {
                segments: vec![vec![0x60; 8], vec![0x61; 8]],
            },
            Message::SegmentProofs {
                segments_root: [0x62; 32],
                proofs: vec![vec![[0x63; 32]], vec![[0x64; 32], [0x65; 32]]],
            },
            Message::CheckImportProof {
                segments_root: [0x66; 32],
                segment_index: 1,
                segment: vec![0x67; 16],
                proof: vec![[0x68; 32]],
            },
            Message::Done,
            Message::ImportInto {
                session: 2,
                block: vec![0x09; 32],
            },
            Message::Imported {
                ok: true,
                root: Some([0x0a; 32]),
                parent_root: Some([0x0b; 32]),
                error: None,
            },
            Message::StateRootIs(Some([0x0c; 32])),
            Message::StateOf {
                session: 3,
                hash: [0x0d; 32],
            },
            Message::StateIs(Some(WireState {
                root: [0x0e; 32],
                keyvals: vec![(vec![0x0f; 31], vec![0x10, 0x11])],
            })),
            Message::StateIs(None),
            Message::DevSpec {
                base_port: 40_000,
                protocol_parameters: vec![0x1f; 6],
            },
            Message::CodeBundle {
                bundle: vec![0x17; 64],
                shard_count: 6,
            },
            Message::CodedBundle {
                shards: vec![vec![0x18; 8], vec![0x19; 8]],
                recovery_threshold: 3,
                shard_len: 8,
            },
            Message::CheckServedShard {
                protocol: 137,
                erasure_root: [0x1b; 32],
                shard_index: 2,
                shard_count: 6,
                bundle_shard: vec![0x1c; 8],
                segment_shards: vec![0x1d; 16],
                justification: vec![0x1e; 33],
            },
            Message::CheckServedShard {
                protocol: 138,
                erasure_root: [0x1b; 32],
                shard_index: 2,
                shard_count: 6,
                bundle_shard: vec![0x1c; 8],
                segment_shards: Vec::new(),
                justification: vec![0x1e; 66],
            },
            Message::ShardChecked {
                verified: Some(true),
                detail: None,
            },
            Message::CodeSegments {
                segments: vec![vec![0x1f; 4104]],
                shard_count: 6,
            },
            Message::CodedSegments {
                shards: vec![vec![0x20; 1368], vec![0x21; 1368]],
                slice_len: 1368,
            },
            Message::MakeAvailable {
                bundle: vec![0x26; 128],
                segments: vec![vec![0x27; 4104]],
                shard_count: 6,
            },
            Message::AvailableShards {
                erasure_root: [0x28; 32],
                bundle_shards: vec![vec![0x29; 8], vec![0x2a; 8]],
                segment_shards: vec![vec![0x2b; 16], vec![0x2c; 16]],
                shard_justifications: vec![vec![0x2d; 33], vec![0x2e; 33]],
                audit_justifications: vec![vec![0x2f; 66], vec![0x30; 66]],
                segment_justifications: vec![vec![vec![0x31; 34]], vec![vec![0x32; 34]]],
                recovery_threshold: 3,
            },
            Message::CheckSegmentShard {
                erasure_root: [0x23; 32],
                shard_index: 1,
                shard_count: 6,
                segment_index: 0,
                segment_count: 1,
                segment_slice: vec![0x24; 1368],
                justification: vec![0x25; 34],
            },
            Message::ShardChecked {
                verified: None,
                detail: Some("the justification did not decode".into()),
            },
            Message::DevSpecIs {
                genesis_header: vec![0x12; 8],
                keyvals: vec![(vec![0x13; 31], vec![0x14, 0x15])],
                protocol_parameters: vec![0x16; 4],
            },
            Message::StateRootIs(None),
            Message::Imported {
                ok: false,
                root: None,
                parent_root: None,
                error: Some("obsolete".into()),
            },
            Message::CoreAssignment {
                session: 1,
                slot: 9_780_003,
                view: AssignmentView::Epoch,
            },
            Message::Assignment(vec![Some(vec![0, 4, 5]), Some(vec![1, 2, 3])]),
            Message::EpochProbe(1),
            Message::EpochProbed {
                cached_index: 815_083,
                head_epoch: 815_083,
                cached_entropy: [0xee; 32],
                entropy_1: [0xee; 32],
                entropy_2: [0xbb; 32],
            },
            Message::StateRoot([0x77; 32]),
            Message::State(vec![(vec![0x01; 31], vec![0xff; 4])]),
            Message::Error("block rejected".into()),
            Message::OracleFault("harness panicked".into()),
        ]
    }

    #[test]
    fn every_message_round_trips_through_a_frame() {
        for message in every_message() {
            let wire = frame(&message);
            let (decoded, rest) = read_frame(&wire).expect("the frame reads");
            assert_eq!(decoded, message, "round trip changed the message");
            assert!(rest.is_empty(), "one frame leaves nothing over");
        }
    }

    /// Frames are self-delimiting, so a reader can take them back to back.
    #[test]
    fn frames_can_be_read_back_to_back() {
        let messages = every_message();
        let mut wire = Vec::new();
        for message in &messages {
            wire.extend_from_slice(&frame(message));
        }
        let mut rest: &[u8] = &wire;
        for expected in &messages {
            let (decoded, tail) = read_frame(rest).expect("each frame reads");
            assert_eq!(&decoded, expected);
            rest = tail;
        }
        assert!(rest.is_empty());
    }

    /// The tags the fuzz protocol already defines keep their meaning, so a
    /// reader of one does not mistake a message of the other.
    /// The probe run against one build agrees with itself, so a matching
    /// pair starts.
    #[test]
    fn a_build_agrees_with_itself() {
        let probe = codec_probe();
        assert_eq!(probe.disagreement(&codec_probe()), None);
    }

    /// What this build's codec actually does, written down.
    ///
    /// `jam-codec` 0.1.1 took all three non-canonical canaries and 0.1.2
    /// refuses them (`findings.md` §7). Pinning the answer here means a
    /// re-pin that moves it fails this test rather than silently changing
    /// what the guard compares -- and if the harness is ever the lax one
    /// again, this is where it shows.
    #[test]
    fn the_canaries_are_refused_by_this_builds_codec() {
        let probe = codec_probe();
        assert_eq!(
            probe.decodes,
            vec![true, false, false, false, false],
            "canonical taken, the three non-canonical ones refused, the truncated one refused"
        );
    }

    /// The case the guard exists for: the other side takes a compact integer
    /// written in more bytes than it needs, and this one does not.
    #[test]
    fn a_laxer_codec_is_named_by_the_input_it_took() {
        let ours = codec_probe();
        let mut lax = ours.clone();
        lax.decodes[1] = true;
        let how = ours.disagreement(&lax).expect("the probes disagree");
        assert!(
            how.contains("8000") && how.contains("refuses it") && how.contains("accepts it"),
            "the message names the input and both answers: {how}"
        );
    }

    /// Encoding was identical across both versions §7 compared, so a
    /// divergence there is the one nobody has seen. It is still graded,
    /// because a guard that only looks where the last bug was is a guard
    /// for the last bug.
    #[test]
    fn a_differently_encoding_codec_is_named_by_the_value() {
        let ours = codec_probe();
        let mut odd = ours.clone();
        odd.encodings[4] = vec![0xff];
        let how = ours.disagreement(&odd).expect("the probes disagree");
        assert!(
            how.contains("encoding 16383"),
            "the message names the value: {how}"
        );
    }

    /// A probe from a build with a different canary set is not a probe this
    /// one can compare, and saying so beats comparing what overlaps.
    #[test]
    fn a_shorter_probe_is_reported_rather_than_passed() {
        let ours = codec_probe();
        let truncated = CodecProbe {
            encodings: ours.encodings[..3].to_vec(),
            decodes: ours.decodes.clone(),
        };
        let how = ours
            .disagreement(&truncated)
            .expect("a shorter probe disagrees");
        assert!(how.contains("encoding"), "{how}");
    }

    #[test]
    fn the_fuzz_protocol_tags_are_unchanged() {
        for (message, tag) in [
            (
                Message::PeerInfo(PeerInfo {
                    protocol_version: 1,
                    engine_revision: String::new(),
                    name: String::new(),
                    codec: CodecProbe::default(),
                    shape: ShapeProbe::default(),
                }),
                0u8,
            ),
            (Message::StateRoot([0; 32]), 2),
            (Message::ImportBlock(Vec::new()), 3),
            (Message::GetState([0; 32]), 4),
            (Message::State(Vec::new()), 5),
            (Message::Error(String::new()), 255),
        ] {
            assert_eq!(
                message.encode()[0],
                tag,
                "{message:?} must keep the fuzz protocol's tag"
            );
        }
    }

    /// M2's own messages start at 16, so they cannot collide with the fuzz
    /// protocol's 0 to 5 however either set grows.
    #[test]
    fn the_m2_messages_start_above_the_fuzz_ones() {
        for message in every_message() {
            let tag = message.encode()[0];
            assert!(
                tag <= 5 || tag >= 16,
                "{message:?} has tag {tag}, in the gap reserved for the fuzz protocol"
            );
        }
    }

    /// An internal failure is not the same message as a rejected block. A
    /// report that could not tell them apart would blame the node under
    /// test for the oracle falling over.
    #[test]
    fn an_oracle_fault_is_not_an_error() {
        let fault = Message::OracleFault("panicked".into());
        let error = Message::Error("panicked".into());
        assert_ne!(fault.encode()[0], error.encode()[0]);
        assert_ne!(fault, error);
    }

    #[test]
    fn a_truncated_frame_is_short_not_malformed() {
        let wire = frame(&Message::GetState([0x11; 32]));
        assert_eq!(read_frame(&wire[..3]), Err(FrameError::Short));
        assert_eq!(
            read_frame(&wire[..wire.len() - 1]),
            Err(FrameError::Short),
            "a body shorter than its prefix claims is short, not malformed"
        );
    }

    /// Trailing bytes inside a frame are malformed. `Decode` stops at the
    /// end of the value it understands, so without the check a sender could
    /// append anything and the frame would still be accepted -- the same
    /// hole the CE 133 work-package codec had.
    #[test]
    fn trailing_bytes_inside_a_frame_are_rejected() {
        let message = Message::GetState([0x11; 32]);
        let body = message.encode();
        let mut wire = ((body.len() + 1) as u32).to_le_bytes().to_vec();
        wire.extend_from_slice(&body);
        wire.push(0xff);
        assert!(matches!(read_frame(&wire), Err(FrameError::Malformed(_))));
    }

    #[test]
    fn a_frame_over_the_limit_is_refused_before_it_is_read() {
        let mut wire = (MAX_MESSAGE_SIZE + 1).to_le_bytes().to_vec();
        wire.extend_from_slice(&[0u8; 8]);
        assert_eq!(
            read_frame(&wire),
            Err(FrameError::TooLarge(MAX_MESSAGE_SIZE + 1)),
            "the length prefix alone decides, before anything is allocated"
        );
    }

    /// The probe must name every type whose fields can move silently. A
    /// type added to the wire and not added here is a gap the guard does
    /// not cover, and this is the only place that would notice.
    #[test]
    fn the_shape_probe_covers_every_silent_type() {
        let probe = shape_probe();
        let names: Vec<&str> = probe.exemplars.iter().map(|(n, _)| n.as_str()).collect();
        for expected in [
            "PROTOCOL_VERSION",
            "MAX_MESSAGE_SIZE",
            "DEV_BOOTSTRAP_SERVICE_ID",
            "DEV_BASE_PORT",
            "WireState",
            "WireItem",
            "WireTicket",
            "AssignmentView::Storage",
            "AssignmentView::Epoch",
            "proxy_index",
        ] {
            assert!(
                names.contains(&expected),
                "{expected} is not exemplified; {names:?}"
            );
        }
    }

    /// A probe that disagreed with itself would refuse every oracle, which
    /// is a failure the drift tests alone could not tell from success.
    #[test]
    fn the_shape_probe_agrees_with_itself() {
        assert_eq!(shape_probe().disagreement(&shape_probe()), None);
    }

    /// Mutation test: the guard is only worth having if it fails when the
    /// shapes really move. One byte, in each exemplar in turn.
    #[test]
    fn every_exemplar_is_load_bearing() {
        let ours = shape_probe();
        for index in 0..ours.exemplars.len() {
            let mut theirs = ours.clone();
            theirs.exemplars[index].1.push(0xff);
            let how = ours
                .disagreement(&theirs)
                .unwrap_or_else(|| panic!("changing {} went unreported", ours.exemplars[index].0));
            assert!(
                how.contains(&ours.exemplars[index].0),
                "the refusal must name what moved, got {how}"
            );
        }
    }

    /// The narrowed check sees the probe inputs and nothing else.
    ///
    /// Both halves matter. It has to fire on a drifted constant, because
    /// that is the misreport it exists to prevent; and it has to stay
    /// silent on a drifted `WireItem`, because it runs before the codec
    /// check and a shape error raised there would pre-empt the codec error
    /// that is the better explanation.
    #[test]
    fn the_probe_input_check_covers_the_inputs_and_only_the_inputs() {
        let ours = shape_probe();

        for name in PROBE_INPUT_EXEMPLARS {
            let mut theirs = ours.clone();
            for (exemplar, bytes) in theirs.exemplars.iter_mut() {
                if exemplar == name {
                    bytes.push(0xff);
                }
            }
            let how = ours
                .probe_input_disagreement(&theirs)
                .unwrap_or_else(|| panic!("a drifted {name} went unreported"));
            assert!(
                how.contains(name),
                "the refusal must name {name}, got {how}"
            );
        }

        let mut shapes_moved = ours.clone();
        for (name, bytes) in shapes_moved.exemplars.iter_mut() {
            if name == "WireItem" {
                bytes.push(0xff);
            }
        }
        assert_eq!(
            ours.probe_input_disagreement(&shapes_moved),
            None,
            "a wire shape is not a probe input, and reporting it here would \
             take the explanation away from whichever check explains it best"
        );
        assert!(
            ours.disagreement(&shapes_moved).is_some(),
            "the wide check still has to see it"
        );
    }

    /// The probe inputs are built without the codec, which is the property
    /// that makes them a tiebreak rather than one more thing that moves
    /// when everything else does.
    ///
    /// Written out longhand rather than compared to a helper: a test that
    /// called the same code as the thing it checks would agree with a
    /// `shape_probe` that had quietly started encoding these through
    /// `Compact`, which is exactly the regression worth catching.
    #[test]
    fn the_probe_inputs_are_encoded_without_the_codec() {
        let probe = shape_probe();
        let exemplar = |want: &str| {
            probe
                .exemplars
                .iter()
                .find(|(name, _)| name == want)
                .map(|(_, bytes)| bytes.clone())
                .unwrap_or_else(|| panic!("{want} is exemplified"))
        };

        let values = exemplar("PROBE_VALUES");
        assert_eq!(
            values.len(),
            PROBE_VALUES.len() * 8,
            "fixed width, no prefix"
        );
        assert_eq!(
            &values[..8],
            &0u64.to_le_bytes(),
            "little-endian, not compact"
        );
        assert_eq!(&values[8..16], &1u64.to_le_bytes());
        assert_ne!(
            values,
            PROBE_VALUES
                .iter()
                .flat_map(|v| codec::Compact(*v).encode())
                .collect::<Vec<u8>>(),
            "if these ever match, the exemplar has gone through the codec and \
             can no longer tell a drifted constant from a drifted codec"
        );

        let canaries = exemplar("PROBE_CANARIES");
        let expected: usize = PROBE_CANARIES.iter().map(|c| c.len() + 2).sum();
        assert_eq!(canaries.len(), expected, "two length bytes, then the input");
        assert_eq!(
            &canaries[..2],
            &1u16.to_le_bytes(),
            "the first canary is one byte"
        );
        assert_eq!(canaries[2], 0x00, "and that byte is it");
    }

    /// A type dropped on one side is as much a divergence as one that
    /// changed, and it is reported from whichever side still has it.
    #[test]
    fn a_type_only_one_side_defines_is_reported_either_way() {
        let ours = shape_probe();
        let mut theirs = ours.clone();
        theirs.exemplars.retain(|(name, _)| name != "WireTicket");
        assert!(ours
            .disagreement(&theirs)
            .expect("a dropped type is a divergence")
            .contains("WireTicket"));
        assert!(theirs
            .disagreement(&ours)
            .expect("and from the other direction too")
            .contains("WireTicket"));
    }

    /// An all-zero exemplar of a *composite* hides the drift it exists to
    /// catch: two fields that swapped places encode alike when both are
    /// zero. `ramp` exists for this reason, so assert it did its job.
    ///
    /// Scalars are exempt, and `DEV_BOOTSTRAP_SERVICE_ID` is one: it is 0
    /// and has to be. A lone zero still reports a width change, because
    /// `0u32` is four zero bytes and `0u16` is two, and it reports a value
    /// change because the value is all there is.
    #[test]
    fn no_composite_exemplar_is_all_zero() {
        for (name, bytes) in shape_probe().exemplars {
            if !matches!(
                name.as_str(),
                "WireState" | "WireItem" | "WireTicket" | "proxy_index"
            ) {
                continue;
            }
            assert!(
                bytes.iter().any(|b| *b != 0),
                "{name} encodes to all zeroes, so two of its fields could swap unseen"
            );
        }
    }

    /// `proxy_index` is the one shared *rule* on this wire rather than a
    /// shape, and the probe is worthless if every input lands on the same
    /// answer -- a wrong implementation would agree by accident.
    #[test]
    fn the_proxy_probe_inputs_do_not_all_agree() {
        let answers: Vec<usize> = PROBE_PROXY_INPUTS
            .iter()
            .map(|(id, count)| proxy_index(id, *count))
            .collect();
        assert!(
            answers
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                > 1,
            "every probe input gives {answers:?}; a wrong rule could match by luck"
        );
    }
}
