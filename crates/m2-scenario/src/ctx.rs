//! N1/N2 scenario context: runner-injected facts the lane checks read.
//!
//! N1 (block authoring) and N2 (Safrole tickets) checks are richer than the
//! N0 event-subsequence checks: they need *facts* the runner precomputes and
//! injects — the reference chain head, NUT blocks it announced, import
//! outcomes, delivered/verified tickets, epoch boundaries. Those facts live
//! here, decoupled from `m2-reference` (a dev-dependency only): the runner
//! fills the contexts from the reference trace at run time.

use jam_types::JAM_COMMON_ERA;

/// NUT validator index (matches `m2-runner/src/cli.rs`, default 5).
pub const NUT_INDEX: u16 = 5;

/// Default slot period in milliseconds (JAM common: 6 s slots).
pub const SLOT_PERIOD_MS: u64 = 6000;

/// Tickets must arrive this long before a slot's start to be expected in it.
///
/// **Measured, not assumed** (`findings.md` §56). Across 89 sessions, every
/// delivery that lands near a NUT block lands either **under 2.5 s** before
/// it or **over 7 s**; nothing has ever arrived in between. The two clusters
/// are the delivery partway through the preceding slot and the delivery a
/// whole slot or more earlier.
///
/// The old value, 2 000 ms, cut straight through the middle of the near
/// cluster -- 146 deliveries sit between 2 000 and 2 500 ms -- so whether a
/// ticket was owed turned on a few hundred milliseconds of jitter. That is
/// what failed `n1_extrinsic_includes_delivered` for the first time in 89
/// sessions: three ring-signed tickets arrived 2 284 ms before the node's
/// first block of the run and the lane demanded all three in a block it
/// began 2.28 s later.
///
/// 4 000 ms sits in the empty band. No observed delivery is near it, so the
/// question "had the node had time?" stops depending on jitter, and the
/// far cluster -- the deliveries the row was written to grade -- is owed
/// exactly as before.
pub const TICKET_ARRIVAL_LEAD_MS: u64 = 4000;

/// Default epoch length in slots (tiny protocol parameters).
pub const EPOCH_PERIOD: u32 = 12;

/// Default first slot of the epoch tail, past which a block's ticket extrinsic
/// must be empty (tiny protocol parameters).
pub const EPOCH_TAIL_START: u32 = 10;

/// Default per-block ticket-extrinsic cap (tiny protocol parameters).
pub const MAX_TICKETS_PER_BLOCK: usize = 3;

/// A block the NUT announced (the block itself, and when it announced it).
#[derive(Clone, Debug)]
pub struct NutBlock {
    pub block: jam_std_common::Block,
    pub announced_wall_ms: u64,
}

/// Outcome of the runner importing a NUT block into the reference chain.
///
/// Three distinct 32-byte values, easy to confuse and checked against each
/// other by the N1 state-root lane: `header_root` identifies the block,
/// `declared_parent_root` is the prior state root its header claims, and
/// `root` is the reference engine's posterior state root for the block itself.
#[derive(Clone, Debug)]
pub struct ImportFact {
    /// Hash of the block's header.
    pub header_root: [u8; 32],
    /// Hash of the block's parent.
    pub parent: [u8; 32],
    /// Prior state root the block's header declares.
    pub declared_parent_root: [u8; 32],
    /// The reference's own posterior state root for the parent.
    pub reference_parent_root: Option<[u8; 32]>,
    pub ok: bool,
    /// Reference posterior state root of this block after a successful import.
    pub root: Option<[u8; 32]>,
    /// Why the import failed, when `ok` is false.
    pub error: Option<String>,
}

/// A peer's own close of a whole connection, as it reported it.
///
/// Kept because the difference between refusing a message and ending the
/// connection it arrived on is one the harness has to be able to state:
/// `simple.md:115-120` gives the stream reset as the way to reject, and
/// `:335-337` says so again for CE 131/132 by name. A close carries the
/// node's own code and reason, which is the only account of *why* it went
/// past the stream -- and the only thing that tells a close answering this
/// ticket from one that happened to land while the ticket was outstanding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerClose {
    pub code: u64,
    pub reason: String,
}

/// A ticket the runner delivered to the NUT over the wire.
///
/// `delivered_at_ms` is wall-clock milliseconds since the Unix epoch, the same
/// base as [`N1Ctx::slot_start_ms`]. It has to be: the two are compared, and
/// filling this from the observation log's run-relative timestamps made every
/// ticket look as if it had been delivered before the run began.
#[derive(Clone, Debug)]
pub struct DeliveredTicket {
    /// Position of this delivery in the plan it came from.
    ///
    /// The identity. A ticket id does not serve: three faults reuse an honest
    /// ticket's proof and so share its id, and the duplicate fault shares its
    /// target epoch as well, so `(id, epoch)` stopped picking out one entry.
    pub plan_index: usize,
    pub id: [u8; 32],
    pub delivered_at_ms: u64,
    /// Epoch the ticket is *for*; it may only be included in a block of the
    /// epoch before this one.
    pub target_epoch: u32,
    /// Whether this was the unknown-epoch probe (`simple.md:335-337`) rather
    /// than a ticket the node could act on.
    ///
    /// The probe names an epoch past the node's horizon on purpose, and the
    /// node is required to refuse it. It still has to be recorded as
    /// delivered — N2 judges the refusal — but nothing may be owed on it. It
    /// is the next epoch along from the plan's, so a block one epoch further
    /// into the run has exactly that epoch as its submittable one, and N1
    /// charged the node for leaving out the ticket it was obliged to reject.
    pub probe: bool,
    /// Whether the NUT reset the stream this ticket went out on, which is how
    /// it refuses one (`simple.md:329-337`).
    ///
    /// Per delivery, because a reset carries no reason and the lanes need to
    /// know *which* ticket was refused. The emulator used to record refusals
    /// into the observation log alone, and guess the cause by comparing the
    /// ticket's epoch to the plan's -- an inference that holds only while the
    /// unknown-epoch probe is the single ticket the node is meant to reject.
    pub refused: bool,
    /// The NUT's close of the whole connection, read on this ticket's own
    /// stream, or `None` if the connection outlived the delivery.
    ///
    /// A third answer, beside the reset that refuses the ticket and the clean
    /// finish that does not: the node ends the connection, which costs every
    /// other protocol riding it (`findings.md` §45). Recorded here rather
    /// than inferred from the run's connection ends, because only the sender
    /// knows which ticket was outstanding when the close arrived.
    pub closed: Option<PeerClose>,
}

/// Facts the N1 (block authoring) lane reads.
///
/// `Clone` lets a `dsl::Check` closure (which must be `'static`) capture an
/// owned snapshot of the facts it reads.
#[derive(Clone)]
pub struct N1Ctx {
    pub reference_best: [u8; 32],
    pub reference_block_hashes: Vec<[u8; 32]>,
    /// The reference best chain as `(slot, header hash)`, ascending by slot.
    ///
    /// What a NUT block's parent must be judged against is the reference head
    /// *at that block's slot*, not the head after the window closed; see
    /// [`N1Ctx::reference_best_at`].
    pub reference_chain: Vec<(u32, [u8; 32])>,
    pub nut_blocks: Vec<NutBlock>,
    pub imports: Vec<ImportFact>,
    pub delivered_tickets: Vec<DeliveredTicket>,
    /// Ids of tickets the NUT itself announced over CE 131/132.
    ///
    /// The node under test is a validator: it runs the lottery too, and its
    /// own tickets belong in its own blocks. Without this the harness sees
    /// them as tickets nobody delivered and fails a node for doing exactly
    /// what the protocol asks of it.
    pub own_ticket_ids: Vec<[u8; 32]>,
    pub slot_period_ms: u64,
    pub epoch_period: u32,
    pub epoch_tail_start: u32,
    pub max_tickets_per_block: usize,
}

impl N1Ctx {
    /// Wall-clock start of `slot`: `JAM_COMMON_ERA + slot * slot_period_ms`.
    pub fn slot_start_ms(&self, slot: u32) -> u64 {
        JAM_COMMON_ERA * 1000 + slot as u64 * self.slot_period_ms
    }

    /// The reference best block as of the start of `slot`: the last block on
    /// the reference chain with a strictly earlier slot.
    ///
    /// The reference chain only ever extends during a run (it adopts the NUT's
    /// blocks rather than forking away from them), so every block on the final
    /// best chain was also the best block at its own slot.
    pub fn reference_best_at(&self, slot: u32) -> Option<[u8; 32]> {
        self.reference_chain
            .iter()
            .rev()
            .find(|(s, _)| *s < slot)
            .map(|(_, hash)| *hash)
    }

    /// Whether a block at `slot` may carry tickets at all: inside the epoch,
    /// before the tail (`slot % epoch_period < epoch_tail_start`).
    pub fn slot_accepts_tickets(&self, slot: u32) -> bool {
        slot % self.epoch_period < self.epoch_tail_start
    }

    /// Tickets the NUT owes a block at `slot`: delivered at least
    /// [`TICKET_ARRIVAL_LEAD_MS`] before the slot started, targeting the epoch
    /// after this block's, and in a slot that still accepts tickets. The
    /// unknown-epoch probe is never owed — see [`DeliveredTicket::probe`].
    ///
    /// All three conditions matter. A ticket for epoch `e` may only be
    /// submitted during epoch `e - 1`, and nothing at all may be submitted in
    /// the tail — so a check that only applied the 2 s arrival rule demanded
    /// inclusions the node is required to refuse.
    pub fn expected_tickets_for_slot(&self, slot: u32) -> Vec<[u8; 32]> {
        if !self.slot_accepts_tickets(slot) {
            return Vec::new();
        }
        let cutoff = self
            .slot_start_ms(slot)
            .saturating_sub(TICKET_ARRIVAL_LEAD_MS);
        let submittable_epoch = slot / self.epoch_period + 1;
        self.delivered_tickets
            .iter()
            .filter(|t| !t.probe)
            .filter(|t| t.delivered_at_ms <= cutoff)
            .filter(|t| t.target_epoch == submittable_epoch)
            .map(|t| t.id)
            .collect()
    }
}

/// A defect the harness injected into a planned delivery on purpose.
///
/// Mirrors `m2_reference::tickets::TicketFault`, which the lane cannot name:
/// `m2-scenario` holds `m2-reference` only as a dev-dependency. The runner,
/// which depends on both, maps one to the other — the same arrangement
/// [`TicketDelivery`] already has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketFault {
    BadProof,
    WrongProxy,
    StaleEpoch,
    BadAttempt,
    Duplicate,
    Late,
    UnknownEpoch,
}

impl TicketFault {
    /// Whether the node may still carry this ticket in a block — only
    /// [`TicketFault::Duplicate`], and then exactly once.
    pub fn still_owed_inclusion(&self) -> bool {
        matches!(self, TicketFault::Duplicate)
    }

    /// What the harness did to this ticket, for a finding's detail line.
    pub fn describe(&self) -> &'static str {
        match self {
            TicketFault::BadProof => "its ring signature was corrupted",
            TicketFault::WrongProxy => "the NUT is not its designated proxy",
            TicketFault::StaleEpoch => "it names an epoch that has already closed",
            TicketFault::BadAttempt => "its attempt is at the per-validator cap",
            TicketFault::Duplicate => "it was delivered a second time",
            TicketFault::Late => "it arrived after the submission window shut",
            TicketFault::UnknownEpoch => "it names an epoch past the node's horizon",
        }
    }
}

/// Which distribution step carried a ticket (`simple.md:314-316`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketDelivery {
    /// CE 131: the ticket goes to the validator it proxies for (the NUT).
    Ce131,
    /// CE 132: the ticket is broadcast to every validator, incl. the NUT.
    Ce132,
}

/// An emulator-sent ticket the N2 lane expects the NUT to handle.
///
/// Not `Copy`: a close carries the node's own reason for it, and a fixture
/// that wants two tickets from one now says so.
#[derive(Clone, Debug)]
pub struct EmuTicket {
    pub id: [u8; 32],
    pub author: u16,
    pub attempt: u8,
    pub proof: [u8; 784],
    pub proxy: u16,
    pub valid: bool,
    pub delivery: TicketDelivery,
    pub slot: u32,
    /// Epoch the ticket is labelled for. Equal to the plan's target epoch for
    /// every real ticket; the unknown-epoch probe (`simple.md:335-337`) is
    /// the one entry that names an epoch the NUT cannot know yet.
    pub target_epoch: u32,
    /// When the emulator actually put this ticket on the wire, or `None` if it
    /// never did.
    ///
    /// A plan is not a delivery, and `slot` above is only ever an intention.
    /// The sender withholds a ticket the node is in no state to accept, a
    /// connection can die between the two, and a sender whose connection came
    /// up late delivers several slots after the slot it planned for. Every
    /// rule that demands the node *do* something with a ticket is conditioned
    /// on this: grading the plan instead charged the node both for tickets it
    /// was never sent and for ones that arrived too late to act on.
    pub delivered_at_ms: Option<u64>,
    /// Whether the NUT refused this ticket by resetting its stream. See
    /// [`DeliveredTicket::refused`]; `false` for a ticket never delivered.
    pub refused: bool,
    /// The defect the harness injected into this delivery, if any.
    ///
    /// `valid` does not cover this and must not be confused with it: `valid`
    /// is the ring-signature verdict alone, and a wrong-proxy, stale-epoch or
    /// late ticket verifies perfectly well. Every fault but
    /// [`TicketFault::Duplicate`] is one the node must leave no trace of.
    pub fault: Option<TicketFault>,
    /// The NUT's close of the whole connection under this delivery. See
    /// [`DeliveredTicket::closed`]; `None` for a ticket never delivered.
    pub closed: Option<PeerClose>,
}

impl EmuTicket {
    /// Whether the emulator put this ticket on the wire at all.
    pub fn delivered(&self) -> bool {
        self.delivered_at_ms.is_some()
    }

    /// Whether the NUT refused this ticket **by any means it has**.
    ///
    /// [`EmuTicket::refused`] is a stream reset and nothing else, and for
    /// three years of this lane that was the only refusal a row could see.
    /// A node that refuses by closing the whole connection leaves the read
    /// awaiting the reset failing with no reset in it, and a row asking
    /// `refused` reads a refusal the node made as inaction it never took.
    ///
    /// That is `findings.md` §8, which N3 answered with its own
    /// `refused_either_way()` and N2 did not, and §72 is the audit that
    /// caught N2 still carrying it. Against polkajam it is not hypothetical:
    /// a ticket whose ring signature does not verify reaches
    /// `sender_fault()`, which calls `Stream::peer_misbehaved`, which closes
    /// the QUIC connection (`net/connection.rs`'s `handle_misbehaviour`).
    /// Two rows reported that node as accepting tickets it had just
    /// disconnected a peer for.
    ///
    /// **What a refusal costs is still graded, once**, by
    /// `n2_refusal_keeps_the_connection`: closing is a refusal, and it is
    /// also a wider-scoped one than `simple.md:115-120` describes. This
    /// method is for the duty rows, which ask only whether the node refused.
    pub fn refused_either_way(&self) -> bool {
        self.refused || self.closed.is_some()
    }
}

/// Facts about a ticket the NUT distributed to the emulator.
///
/// One fact per frame, so a CE 132 broadcast of a single ticket yields one
/// fact per emulated validator it reached. `peer` is the emulated validator
/// the frame arrived at — the same index space the NUT itself lives in — so
/// a CE 131 distribution's `peer` is the proxy the NUT chose for it.
#[derive(Clone, Debug)]
pub struct NutTicketFacts {
    pub epoch: u32,
    pub ticket: jamnp_s::codec::ce131_136::Ticket,
    /// The ticket id, which is the proof's VRF output.
    ///
    /// The wire never carries it — CE 131/132 send an attempt and a proof —
    /// but the proxy a ticket is destined for is a function of it, so the lane
    /// cannot judge the proxy choice without it. Derived by the runner, which
    /// already does so for `own_ticket_ids`.
    pub id: [u8; 32],
    pub peer: u16,
    /// Which common entry carried it: CE 131 (to the proxy) or CE 132
    /// (broadcast). Read off the stream kind, never inferred from `peer`.
    pub delivery: TicketDelivery,
    /// Whether the ring-VRF proof verified, or `None` when the harness held
    /// no ticket context for the ticket's epoch and so could not judge it.
    pub verified: Option<bool>,
    pub received_at_ms: u64,
}

impl NutTicketFacts {
    /// Identity of the ticket this frame carried, for grouping the copies of
    /// one broadcast together. The wire never names a ticket id, and the
    /// `(attempt, proof)` pair determines it.
    pub fn identity(&self) -> (u8, [u8; 784]) {
        (self.ticket.attempt, self.ticket.proof)
    }
}

/// One block the NUT authored in the epoch N2 judges, and the ticket ids its
/// extrinsic carried.
#[derive(Clone, Debug)]
pub struct NutBlockTickets {
    pub slot: u32,
    pub ticket_ids: Vec<[u8; 32]>,
}

/// One `Final` the NUT advertised over UP 0, and when it advertised it.
///
/// The node names its own finalized head in every UP 0 handshake and
/// announcement -- both carry a `Final` (DESIGN §11) -- so what the *node*
/// treats as final is on the wire and does not have to be inferred. DESIGN
/// §10 defines finality for the harness's own rules; the rule these facts
/// feed -- stop forwarding a ticket once it is finalized -- is about what
/// the node knew, so it reads the node's claim instead.
#[derive(Clone, Debug)]
pub struct NutFinal {
    pub at_ms: u64,
    pub slot: u32,
}

/// Facts the N2 (Safrole tickets) lane reads.
///
/// `Clone` lets a `dsl::Check` closure (which must be `'static`) capture an
/// owned snapshot of the facts it reads.
#[derive(Clone)]
pub struct N2Ctx {
    pub target_epoch: u32,
    pub epoch_start_slot: u32,
    pub emu_plan: Vec<EmuTicket>,
    pub nut_tickets: Vec<NutTicketFacts>,
    /// Every block the NUT authored in the epoch the lane's tickets were
    /// submittable in, ascending by slot. Empty when it authored none.
    ///
    /// All of them, not the newest alone. The prohibitions this lane carries
    /// -- a faulted ticket appears in no block, a block carries nothing the
    /// harness never sent -- are statements about the epoch, and grading one
    /// block let a node bury a ticket it had to refuse in any of the others.
    /// The run that prompted this authored eight blocks and N2 read one.
    ///
    /// There is no sentinel slot meaning "no block": judging a block that
    /// does not exist credits or blames the node for something it never did,
    /// which is why this is a list and not a slot.
    pub nut_blocks: Vec<NutBlockTickets>,
    /// Every `Final` the NUT advertised over UP 0, in the order it sent them.
    ///
    /// Empty when the node advertised none, which is the same answer as "the
    /// harness cannot say what this node considers final": the rules that
    /// read it report themselves unexercised rather than assuming a slot.
    pub nut_finals: Vec<NutFinal>,
    /// Ids of tickets the NUT itself announced -- see [`N1Ctx::own_ticket_ids`].
    pub own_ticket_ids: Vec<[u8; 32]>,
    /// Validator index of the node under test.
    pub nut_index: u16,
    /// Validator indices the harness emulates — every validator but the NUT.
    pub emulated_peers: Vec<u16>,
    pub slot_period_ms: u64,
    pub epoch_period: u32,
    pub epoch_tail_start: u32,
    /// Ticket attempts one validator may make per epoch, and so the most
    /// tickets it may generate for one epoch.
    pub tickets_per_validator: u8,
    /// Most tickets one block's extrinsic may carry.
    pub max_tickets_per_block: usize,
}

impl N2Ctx {
    /// Whether `ticket` reached the node in time for a block at `slot`:
    /// [`TICKET_ARRIVAL_LEAD_MS`] before that slot started, the same margin
    /// N1 grades extrinsic completeness on
    /// ([`N1Ctx::expected_tickets_for_slot`]).
    ///
    /// Inclusion cannot be judged against the epoch's whole delivery set. A
    /// run whose only block falls at phase 2 held almost nothing when it
    /// authored, and charging it for the tickets that arrived over the rest
    /// of the lottery blames the node for the run's timing.
    pub fn in_hand_for_slot(&self, ticket: &EmuTicket, slot: u32) -> bool {
        let cutoff = (JAM_COMMON_ERA * 1000 + u64::from(slot) * self.slot_period_ms)
            .saturating_sub(TICKET_ARRIVAL_LEAD_MS);
        ticket.delivered_at_ms.is_some_and(|ms| ms <= cutoff)
    }

    /// Whether any block the NUT authored in the epoch carried `id`.
    ///
    /// The form every prohibition in this lane takes: a ticket the node had
    /// to refuse must be absent from the epoch, not merely from its last
    /// block.
    pub fn any_block_carried(&self, id: &[u8; 32]) -> bool {
        self.nut_blocks.iter().any(|b| b.ticket_ids.contains(id))
    }

    /// The last block of the epoch that could still carry a ticket: the
    /// node's final chance to include one. `None` when it authored no block
    /// outside the tail, where the extrinsic must be empty anyway.
    pub fn last_chance_to_include(&self) -> Option<&NutBlockTickets> {
        self.nut_blocks
            .iter()
            .rev()
            .find(|b| !self.slot_in_tail(b.slot))
    }

    /// When the NUT first advertised a finalized head at or past `slot`:
    /// the moment a block of its own at that slot became, by its own
    /// account, final.
    ///
    /// Slot order stands in for ancestry. The node could in principle
    /// advertise a final on a branch that does not contain the block in
    /// question, but a node that walked away from a block it authored is
    /// already a finding in N1, which grades every NUT block's parent
    /// against the reference best chain.
    pub fn declared_final_at_or_past(&self, slot: u32) -> Option<u64> {
        self.nut_finals
            .iter()
            .find(|f| f.slot >= slot)
            .map(|f| f.at_ms)
    }

    /// Whether the NUT was still advertising a slot after `ms`.
    ///
    /// "It did not do X again" claims nothing if the run ended at `ms`. UP 0
    /// advertisements are the evidence that the node was still talking and
    /// the harness still listening, and they travel on a stream the act being
    /// forbidden would not have used.
    pub fn still_advertising_after(&self, ms: u64) -> bool {
        self.nut_finals
            .iter()
            .any(|f| f.at_ms >= ms.saturating_add(self.slot_period_ms))
    }

    /// Whether `ticket` was proxied to the NUT itself (proxy == NUT index).
    pub fn proxy_is_nut(&self, ticket: &EmuTicket) -> bool {
        ticket.proxy == self.nut_index
    }

    /// The slot the wall clock was in at `ms`.
    pub fn slot_at_ms(&self, ms: u64) -> u32 {
        let since_era = ms.saturating_sub(JAM_COMMON_ERA * 1000);
        (since_era / self.slot_period_ms) as u32
    }

    /// The epoch a ticket sent at `ms` must be for.
    ///
    /// A validator generates tickets during epoch `e` for epoch `e + 1`
    /// (`simple.md:305-349`), so the expectation moves with the clock. A run
    /// that crosses an epoch boundary — and one spanning a full epoch always
    /// does — sees the NUT switch targets mid-run, which is correct of it.
    pub fn expected_target_epoch(&self, ms: u64) -> u32 {
        self.slot_at_ms(ms) / self.epoch_period + 1
    }

    /// Whether `slot` is in the epoch tail, where a block's ticket extrinsic
    /// must be empty.
    pub fn slot_in_tail(&self, slot: u32) -> bool {
        slot % self.epoch_period >= self.epoch_tail_start
    }

    /// Whether this ticket is one of the emulator's rather than one the NUT
    /// generated.
    ///
    /// A ticket the NUT sends that the harness built is a forward, not one the
    /// NUT generated — the two are told apart by the ticket, not by the entry
    /// that carried it, since CE 132 carries both. The whole plan counts here,
    /// delivered or not: provenance is a property of the ticket, and a ticket
    /// the harness never sent is one the NUT cannot be holding either way.
    pub fn is_an_emulator_ticket(&self, attempt: u8, proof: &[u8; 784]) -> bool {
        self.emu_plan
            .iter()
            .any(|t| t.attempt == attempt && t.proof == *proof)
    }

    /// Whether a ticket reaching the NUT in `slot` leaves it room to forward
    /// as proxy before the lottery closes.
    pub fn leaves_room_to_forward(&self, slot: u32) -> bool {
        leaves_room_to_forward(slot, self.epoch_period, self.epoch_tail_start)
    }

    /// Size of the validator set: the emulated validators plus the NUT.
    ///
    /// Derived rather than carried, because the two could then disagree and
    /// `emulated_peers` is defined as every validator but the NUT.
    pub fn validator_count(&self) -> usize {
        self.emulated_peers.len() + 1
    }

    /// The validator index designated to proxy the ticket with this id.
    pub fn designated_proxy(&self, id: &[u8; 32]) -> u16 {
        proxy_index(id, self.validator_count())
    }

    /// The epoch phase of `slot`.
    pub fn phase_of(&self, slot: u32) -> u32 {
        slot % self.epoch_period
    }
}

/// The validator index designated to proxy the ticket with `id`, over a set of
/// `val_count` validators: the big-endian last four bytes of the id, modulo
/// the set size (DESIGN.md §11 N2, "Proxy selection").
///
/// Free-standing and duplicated from `m2_reference::tickets::proxy_index`
/// because `m2-scenario` holds `m2-reference` only as a dev-dependency, and
/// the lane has to judge the choice the node made. `m2-runner`'s
/// `proxy_rule_matches_the_reference` holds the two copies in step, the same
/// way `forwardable_phases_match_the_judged_rule` does for the forward window.
///
/// Whether this rule is normative is DESIGN §12 question 9; the lane grades it
/// soft until that is settled.
pub fn proxy_index(id: &[u8; 32], val_count: usize) -> u16 {
    let last4 = [id[28], id[29], id[30], id[31]];
    (u32::from_be_bytes(last4) as usize % val_count) as u16
}

/// Whether a ticket reaching a proxy in `slot` leaves it room to forward
/// before the lottery closes.
///
/// A proxy forwards within a window inside the lottery period, not at the
/// instant it receives: it delays to avoid revealing when the generator sent,
/// and stops well before the tail. How long that window is belongs to the
/// node, so the harness only asserts the duty for a ticket that arrived in the
/// lottery's first half — early enough that any window must still be open. A
/// ticket the harness delivered later than that is reported as not exercised,
/// because a node that does not forward it is not thereby wrong.
///
/// Free-standing because the planner has to lay deliveries out against the
/// same rule the lane judges by, and it lives in another crate
/// (`m2_reference::tickets::last_forwardable_phase`). `m2-runner`'s
/// `forwardable_phases_match_the_judged_rule` holds the two in step.
pub fn leaves_room_to_forward(slot: u32, epoch_period: u32, epoch_tail_start: u32) -> bool {
    slot % epoch_period < epoch_tail_start / 2
}

#[cfg(test)]
mod tests {
    use super::*;
    use jam_std_common::{Block, Extrinsic, Header};
    use std::sync::Arc;

    fn base_l1() -> N1Ctx {
        N1Ctx {
            reference_best: [0u8; 32],
            reference_block_hashes: Vec::new(),
            reference_chain: Vec::new(),
            nut_blocks: Vec::new(),
            imports: Vec::new(),
            delivered_tickets: Vec::new(),
            own_ticket_ids: Vec::new(),
            slot_period_ms: SLOT_PERIOD_MS,
            epoch_period: EPOCH_PERIOD,
            epoch_tail_start: EPOCH_TAIL_START,
            max_tickets_per_block: MAX_TICKETS_PER_BLOCK,
        }
    }

    /// Expressed in terms of the constant, not in literal milliseconds: the
    /// rule is "arrived a full lead before the slot", and a test that
    /// hard-codes the lead fails the moment the lead is measured again
    /// rather than guessed (§56).
    #[test]
    fn ctx_expected_tickets_arrival_lead_rule() {
        let mut ctx = base_l1();
        ctx.delivered_tickets = vec![
            DeliveredTicket {
                plan_index: 0,
                id: [1u8; 32],
                delivered_at_ms: jam_types::JAM_COMMON_ERA * 1000 - TICKET_ARRIVAL_LEAD_MS,
                target_epoch: 1,
                probe: false,
                refused: false,
                closed: None,
            },
            DeliveredTicket {
                plan_index: 0,
                id: [2u8; 32],
                delivered_at_ms: jam_types::JAM_COMMON_ERA * 1000 - TICKET_ARRIVAL_LEAD_MS / 4,
                target_epoch: 1,
                probe: false,
                refused: false,
                closed: None,
            },
        ];

        let expected = ctx.expected_tickets_for_slot(0);

        assert!(
            expected.contains(&[1u8; 32]),
            "a ticket a full arrival lead early is expected"
        );
        assert!(
            !expected.contains(&[2u8; 32]),
            "a ticket well inside the lead is excluded"
        );
    }

    /// The unknown-epoch probe is a ticket the node is required to refuse, so
    /// no block ever owes it. It names the epoch after the plan's, which is
    /// exactly the submittable epoch of a block one epoch further into the
    /// run: counting it charged the node for obeying the rule the probe
    /// exists to test, and did so only in runs long enough to reach that
    /// block — which is why it read as an unexplained intermittent failure.
    #[test]
    fn ctx_the_unknown_epoch_probe_is_never_owed() {
        let mut ctx = base_l1();
        ctx.delivered_tickets = vec![
            DeliveredTicket {
                plan_index: 0,
                id: [1u8; 32],
                delivered_at_ms: 0,
                target_epoch: 1,
                probe: false,
                refused: false,
                closed: None,
            },
            DeliveredTicket {
                plan_index: 0,
                id: [2u8; 32],
                delivered_at_ms: 0,
                target_epoch: 1,
                probe: true,
                refused: false,
                closed: None,
            },
        ];

        assert_eq!(
            ctx.expected_tickets_for_slot(1),
            vec![[1u8; 32]],
            "the real ticket is owed and the probe is not"
        );
    }

    /// The arrival rule is not the only one: a slot in the epoch tail owes
    /// nothing, and a ticket whose target epoch has already begun is stale.
    #[test]
    fn ctx_expected_tickets_respect_tail_and_target_epoch() {
        let mut ctx = base_l1();
        let long_ago = 0;
        ctx.delivered_tickets = vec![DeliveredTicket {
            plan_index: 0,
            id: [1u8; 32],
            delivered_at_ms: long_ago,
            target_epoch: 1,
            probe: false,
            refused: false,
            closed: None,
        }];

        assert_eq!(
            ctx.expected_tickets_for_slot(EPOCH_TAIL_START - 1),
            vec![[1u8; 32]],
            "the last slot before the tail still owes it"
        );
        assert!(
            ctx.expected_tickets_for_slot(EPOCH_TAIL_START).is_empty(),
            "nothing is owed once the epoch tail starts"
        );
        assert!(
            ctx.expected_tickets_for_slot(EPOCH_PERIOD).is_empty(),
            "a ticket for epoch 1 is stale in epoch 1"
        );
    }

    /// The reference head is resolved as of the block's own slot, so a block
    /// is never judged against a head that did not exist when it was authored.
    #[test]
    fn ctx_reference_best_at_slot() {
        let mut ctx = base_l1();
        ctx.reference_chain = vec![(3, [1u8; 32]), (7, [2u8; 32])];

        assert_eq!(ctx.reference_best_at(0), None);
        assert_eq!(
            ctx.reference_best_at(3),
            None,
            "strictly earlier slots only"
        );
        assert_eq!(ctx.reference_best_at(4), Some([1u8; 32]));
        assert_eq!(ctx.reference_best_at(7), Some([1u8; 32]));
        assert_eq!(ctx.reference_best_at(8), Some([2u8; 32]));
        assert_eq!(ctx.reference_best_at(99), Some([2u8; 32]));
    }

    #[test]
    fn ctx_slot_start_matches_common_era() {
        let ctx = base_l1();

        assert_eq!(ctx.slot_start_ms(0), jam_types::JAM_COMMON_ERA * 1000);
        assert_eq!(
            ctx.slot_start_ms(1),
            jam_types::JAM_COMMON_ERA * 1000 + 6000
        );
    }

    #[test]
    fn ctx_carries_plan_and_facts() {
        let n1 = N1Ctx {
            reference_best: [7u8; 32],
            reference_block_hashes: vec![[1u8; 32], [2u8; 32]],
            reference_chain: vec![(1, [1u8; 32]), (2, [2u8; 32])],
            nut_blocks: vec![NutBlock {
                block: Block {
                    header: Arc::new(Header::genesis().into()),
                    extrinsic: Arc::new(Extrinsic::default()),
                },
                announced_wall_ms: 1000,
            }],
            imports: vec![ImportFact {
                header_root: [3u8; 32],
                parent: [8u8; 32],
                declared_parent_root: [9u8; 32],
                reference_parent_root: Some([9u8; 32]),
                ok: true,
                root: Some([4u8; 32]),
                error: None,
            }],
            delivered_tickets: vec![DeliveredTicket {
                plan_index: 0,
                id: [5u8; 32],
                delivered_at_ms: 500,
                target_epoch: 1,
                probe: false,
                refused: false,
                closed: None,
            }],
            own_ticket_ids: Vec::new(),
            slot_period_ms: SLOT_PERIOD_MS,
            epoch_period: EPOCH_PERIOD,
            epoch_tail_start: EPOCH_TAIL_START,
            max_tickets_per_block: MAX_TICKETS_PER_BLOCK,
        };
        assert_eq!(n1.reference_best, [7u8; 32]);
        assert_eq!(n1.reference_block_hashes, vec![[1u8; 32], [2u8; 32]]);
        assert_eq!(n1.nut_blocks.len(), 1);
        assert_eq!(n1.nut_blocks[0].block.header.slot, 0);
        assert_eq!(n1.nut_blocks[0].announced_wall_ms, 1000);
        assert_eq!(n1.imports[0].header_root, [3u8; 32]);
        assert!(n1.imports[0].ok);
        assert_eq!(n1.imports[0].root, Some([4u8; 32]));
        assert_eq!(n1.imports[0].error, None);
        assert_eq!(n1.delivered_tickets[0].id, [5u8; 32]);
        assert_eq!(n1.slot_period_ms, SLOT_PERIOD_MS);

        let emu = EmuTicket {
            id: [6u8; 32],
            author: 2,
            attempt: 0,
            proof: [9u8; 784],
            proxy: NUT_INDEX,
            valid: true,
            delivery: TicketDelivery::Ce132,
            slot: 10,
            target_epoch: 3,
            delivered_at_ms: Some(JAM_COMMON_ERA * 1000 + 10 * SLOT_PERIOD_MS),
            // The node accepted it; the refusing cases are built where
            // they are tested.
            refused: false,
            closed: None,
            fault: None,
        };
        let n2 = N2Ctx {
            target_epoch: 3,
            epoch_start_slot: 10,
            emu_plan: vec![emu.clone()],
            nut_tickets: vec![NutTicketFacts {
                epoch: 3,
                ticket: jamnp_s::codec::ce131_136::Ticket {
                    attempt: 0,
                    proof: [0u8; 784],
                },
                id: [0u8; 32],
                peer: 1,
                delivery: TicketDelivery::Ce131,
                verified: Some(true),
                received_at_ms: 2000,
            }],
            nut_blocks: vec![NutBlockTickets {
                slot: 12,
                ticket_ids: vec![[6u8; 32]],
            }],
            nut_finals: Vec::new(),
            own_ticket_ids: Vec::new(),
            nut_index: NUT_INDEX,
            emulated_peers: (0..NUT_INDEX).collect(),
            slot_period_ms: SLOT_PERIOD_MS,
            epoch_period: EPOCH_PERIOD,
            epoch_tail_start: EPOCH_TAIL_START,
            tickets_per_validator: 4,
            max_tickets_per_block: MAX_TICKETS_PER_BLOCK,
        };
        assert_eq!(n2.target_epoch, 3);
        assert_eq!(n2.epoch_start_slot, 10);
        assert_eq!(n2.emu_plan[0].id, [6u8; 32]);
        assert_eq!(n2.emu_plan[0].author, 2);
        assert_eq!(n2.emu_plan[0].attempt, 0);
        assert_eq!(n2.emu_plan[0].proof, [9u8; 784]);
        assert_eq!(n2.emu_plan[0].proxy, NUT_INDEX);
        assert!(n2.emu_plan[0].valid);
        assert_eq!(n2.emu_plan[0].delivery, TicketDelivery::Ce132);
        assert_eq!(n2.emu_plan[0].slot, 10);
        assert_eq!(n2.nut_tickets[0].epoch, 3);
        assert_eq!(n2.nut_tickets[0].ticket.attempt, 0);
        assert_eq!(n2.nut_tickets[0].ticket.proof, [0u8; 784]);
        assert_eq!(n2.nut_tickets[0].peer, 1);
        assert_eq!(n2.nut_tickets[0].verified, Some(true));
        assert_eq!(n2.nut_tickets[0].delivery, TicketDelivery::Ce131);
        assert_eq!(n2.nut_tickets[0].received_at_ms, 2000);
        assert_eq!(n2.nut_blocks[0].ticket_ids, vec![[6u8; 32]]);
        assert_eq!(n2.nut_blocks[0].slot, 12);
        assert!(n2.any_block_carried(&[6u8; 32]));
        assert!(!n2.any_block_carried(&[7u8; 32]));

        assert!(n2.proxy_is_nut(&emu), "proxy == NUT index is the NUT");
        assert!(
            !n2.proxy_is_nut(&EmuTicket { proxy: 1, ..emu }),
            "proxy != NUT index is not the NUT"
        );
    }
}
