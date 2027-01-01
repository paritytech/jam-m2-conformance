# JAM M2 Conformance Harness — Design

Status: draft for review, 2026-09-03. Implementation now exists for P0 + N0/N1/N2 (see README.md); this document remains the design contract.

**Lane naming.** The M2 lanes are **N0–N7** (`N` for network). They were called L0–L7 in the first draft of this document and in the code, which collides with M1's L0–L3 — a different axis that already appears in the published conformance matrix. The reports this harness emits go to the same teams that read that matrix, so the names had to differ. The one L0–L3 left in this document, under §1, is M1's and stays as it is.

## 1. Goals and non-goals

The JAM prize defines Milestone 2 ("AUTHORER") as *"Fully conformant and can produce blocks (incl
networking, off-chain)"*. M1 conformance is covered by `polkajam-fuzz` and
[davxy/jam-conformance](https://github.com/davxy/jam-conformance) (fuzz-proto v1 over a unix socket:
`Initialize` / `ImportBlock` / `GetState`, state-root comparison, lanes L0–L3). Nothing covers M2:
no networking conformance, no authoring conformance, no off-chain duties (ticket generation,
guaranteeing, assuring, auditing, preimage handling).

**Goal.** A black-box harness that runs a node under test (NUT) as **one of six tiny-spec
validators**, **emulates the other five validators over JAMNP-S**, and uses the **fuzzer's reference
STF/authoring engine** to validate every block the NUT authors and every off-chain artefact it emits.

**Principles.**
- The harness has its **own JAMNP-S implementation**. It is a spec oracle and must not inherit the
  quirks of any node's networking stack (polkajam included, see §10).
- Emulated validators are **scenario-driven, not full nodes**. The scenario decides which messages are
  exchanged and when; emulated peers still *react* to NUT-initiated streams (serve blocks/state/shards,
  accept reports/assurances/judgments, take work-package submissions).
- Emulated validators are **skeletons, not nodes**: `m2-reference` computes ground truth exactly once
  and emits decisions; `m2-emu` never executes core logic (no PVM refinement, no erasure coding, no
  verification). Honest signals are derived from reference truth so emulation is indistinguishable from
  real validators; fault lanes override those signals deliberately.
- The NUT is launched from a **command template**; a **Docker preset** provides the M1-style
  `JAM_*` environment contract for submissions.
- Everything the harness does is **seed-deterministic**; everything the NUT does is **recorded** so a
  failure can be replayed at the message level.

**Non-goals (v1).** Full-spec (V=1023) emulation; GRANDPA/BEEFY (not part of JAMNP-S); performance
measurement (M3/M4); testing more than one NUT per run.

## 2. Inputs and normative references

| Input | Location | Notes |
|---|---|---|
| JAMNP-S spec | `jam-np/simple.md` at **0657635 (2026-11-16)**, untagged | Only file in the repo. ALPN protocol version `1`. Every `simple.md:NNN` in this repository refers to that revision. Re-pinned from a96dc6b (2026-09-02) to aa0e2b8 (2026-10-26) on 2026-11-20 (findings.md §28: what the four hunks changed and what each cost), and from aa0e2b8 to 0657635 on 2026-12-02 (findings.md §49: an errata pass, nine lines, no line moved, no citation renumbered). **Diff, do not re-read, when moving to a newer one** — and renumber the citations mechanically against the old text rather than by eye, because most of them move by a constant that is not the one you would guess. |
| Graypaper | **v0.8.1** (`gavofyork/graypaper`, tag `v0.8.1` = `b7044ad`, 2026-11-16), matching the node's GP version. The local `graypaper/` checkout is `ab320d0`, two release commits behind that tag and still reading `VERSION = 0.8.0`, but identical in text. Between v0.8.0 and v0.8.1 `auditing.tex` changed one line — the later-tranche threshold reads two entropy bytes against `65536·F` where 0.8.0 read one against `256·F` — and that line is already in the checkout. | Off-chain duties: `text/work_packages_and_reports.tex:15` (Honest Behavior), `guaranteeing.tex`, `assurance.tex`, `auditing.tex`, `best_chain.tex`, `safrole.tex`. |
| Reference engine | `polkajam/crates/node` (`hazmat` feature), reached over a socket from polkajam's `polkajam-m2-oracle` binary | Authoring engine, STF import, state diff. `polkajam-fuzz` is read for its trace framing and mutation vocabulary (§8), not depended on. |
| Tiny parameters | `w3f/jamtestvectors` README | V=6, C=2, E=12, Y=10, N=3, rotation R=4, **EC recovery 3 shards**. |

Tiny derived numbers used throughout: grid width W=⌊√6⌋=2 (rows {0,1},{2,3},{4,5}; columns
{0,2,4},{1,3,5}); three guarantor rotations per epoch (slots 0–3, 4–7, 8–11); `max(⌊E/30⌋,1)` =
`max(⌊E/60⌋,1)` = `max(⌊E/20⌋,1)` = 1 slot; epoch = 72 s.

Key wire facts: QUIC + TLS 1.3, Ed25519 self-signed X.509 with a single SAN `e` + base32(pubkey, 52
chars) (`:30-43`); ALPN `jamnp-s/1/<first 8 hex nibbles of genesis header hash>[/builder]` (`:48-59`);
endpoints in validator metadata bytes 0..18 = IPv6 + LE u16 port (`:66-68`); preferred-initiator
tie-break `P(a,b)` with ~5 s grace (`:70-80`); one stream-kind byte then `u32 LE len ++ GP-codec
content` messages (`:122-130`). Stream kinds: UP 0; CE 128, 129, 131, 132, 133, 134, 135, 136, 137,
138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148. There is no CE 130.

## 3. Architecture

```
 ┌──────────────────────────────── jam-m2-conformance (Rust workspace) ────────────────────────────────┐
 │                                                                                                      │
 │  m2-runner (bin)      scenario check functions ──► Scheduler (event-driven) ──► Report         │
 │        │                                             │                                               │
 │        │ spawns NUT (cmd template / docker preset)   │ drives                                        │
 │        ▼                                             ▼                                               │
 │  ┌───────────┐    QUIC/JAMNP-S     ┌──────────────────────────────┐    ┌────────────────────────┐    │
 │  │    NUT    │◄───────────────────►│ jamnp-s (lib)                │    │ m2-reference (lib)     │    │
 │  │ validator │  5 endpoints, one   │ - endpoint/cert/ALPN         │◄──►│  a client: one session │    │
 │  │  index k  │  Ed25519 id each    │ - UP/CE stream codecs        │    │  per chain, no engine  │    │
 │  └───────────┘                     │ - per-peer reactive handlers │    └───────────┬────────────┘    │
 │        ▲                           │ - message trace recorder     │            │ jam-m2-oracle-proto │
 │        │                           └──────────────────────────────┘            │ (unix socket)       │
 └────────┼────────────────────────────────────────────────────────────────────── │ ────────────────────┘
          │ both built from one polkajam revision                                 ▼
          │                                                   ┌──────────────────────────────────────┐
          └─────────────────────── same revision ────────────►│ m2-oracle (bin, outside the workspace)│
                                                              │  jam-node (hazmat): STF import,       │
                                                              │  authoring, signing for emulated      │
                                                              │  keys, refine, the assignment tables  │
                                                              └──────────────────────────────────────┘
```

| crate | responsibility |
|---|---|
| `jamnp-s` | Independent JAMNP-S: QUIC endpoint (quinn 0.11 + rustls), Ed25519 self-signed cert and SAN derivation, ALPN, preferred-initiator rule, stream-kind byte, `u32 LE` framing, typed codecs for every UP/CE message (GP codec via `jam-types`/`codec`), request/response helpers, full message trace recording, and the transport and clock boundaries below. No policy. |
| `jam-m2-oracle-proto` | The wire protocol between the harness and the reference engine: a 4-byte LE length prefix and a JAM-codec message. The fuzz protocol's tags keep their numbers so a fuzz client can speak to the same socket; M2's start above them. Also the home of anything both sides must compute identically -- `proxy_index`, the dev bootstrap service id -- because a second implementation of such a rule is a divergence nothing will catch. |
| `m2-oracle-conformance` | What any oracle speaking `jam-m2-oracle-proto` has to do, as checks that run against any binary: `cargo run -p m2-oracle-conformance -- path/to/an-oracle`. Framing, the handshake's three questions, session lifetime, the line between a caller's bug and the oracle falling over, that a reply is a function of its request, and that answers describing one thing agree with each other. It depends on the protocol crate and nothing else, so it cannot ask the engine what the right answer is -- which is the point, and a test keeps it that way (`findings.md` §84). |
| `m2-reference` | A **client** of the reference engine: one connection, one session per chain. Reference chain state for the 6-validator net; authors blocks for emulated slots; signs tickets/guarantees with the five emulated keysets; refines work packages; imports NUT blocks and diffs state. Every one of those is a request; this crate holds no engine and does not depend on `jam-node`. |
| `polkajam-m2-oracle` | **Not in this repository.** The reference engine behind a unix socket: the only thing that depends on `jam-node` and its `hazmat` feature, whose own documentation says its interfaces may change at any time. It lives in polkajam's tree and ships with each nightly; `scripts/prepare-nut.sh` fetches it by the tag and digest in `polkajam.pin`, the same revision the node under test is built from, which is the whole basis for trusting its answers (`findings.md` §86, §90). |
| `m2-emu` | The five emulated validators plus an optional builder / non-validator peer. One `jamnp-s` endpoint each; reactive handlers (serve CE 128/129/137/138/139/140/147/148/136/143; accept UP 0, CE 131/132/134/135/141/142/144/145/133/146); every inbound and outbound message goes to the observation log. Behaviour is data-driven by the scenario: `m2-emu` executes **no core protocol logic** — every value (report results, segments, shards, proofs) and every decision (audit verdicts, assurance bits) is computed once by `m2-reference` and injected; `m2-emu` only keeps per-peer state, frames, and signs. |
| `m2-scenario` | Scenario model and scheduler: steps keyed by `(slot_rel, offset_ms)`; actions (emulated side) and expectations (NUT side) with severity; lanes are scenario collections. |
| `m2-runner` | CLI: generates spec and keys, launches the NUT (command template / preset), runs the scenario, writes report and traces, sets the exit code. Carries `dev-genesis.bin`, the dev chain spec every run's genesis is patched out of, so that building a spec needs no oracle (§8, `findings.md` §80). |
| `m2-sim` | A simulated node under test: an in-process stand-in the harness can grade, honest or deliberately broken. Not a node — it keeps no state machine and validates nothing — but node-shaped enough for a lane to grade, which is what makes a check's ability to fail testable. |

The workspace depends on two polkajam crates, `jam-types` and `jam-std-common`, from crates.io
at the version the pinned revision carries, with `prepare-nut.sh` proving the published sources
are that revision's code (see §8). It does **not** depend on `jam-node`: the engine is the
oracle's, and `cargo tree -i jam-node` finds nothing here.

**Why the engine is out of process.** `hazmat` is an escape hatch whose interfaces may change
at any time, and it was reaching into six crates. Behind a socket it reaches into one, roughly
five hundred lines, so a breaking change upstream lands there instead of across the harness.
The harness also stops compiling the node to run its own tests. What the split costs is a
round trip per request -- about 5 to 14 ms measured over a live run, against a 6-second slot --
and one rule: anything both sides must compute identically lives in `jam-m2-oracle-proto`, because
the two defects this split introduced were both a second implementation of a rule that already
existed.

**The transport boundary.** `jamnp_s::transport` is what everything above `jamnp-s` sees of a
connection: open a bidirectional stream, accept one, write, finish, reset, read, stop. Two
carriers implement it — `transport::quic` over QUIC, which is what grades a real node, and
`transport::mock`, which carries the same streams between tasks in one process. No crate above
`jamnp-s` depends on `quinn` at all, so the boundary is enforced by the build and not by
convention.

Two properties of that boundary are load-bearing, because a lane reads them rather than the
bytes. **A reset is not an error**: `ReadError::Reset` carries the peer's application error
code, which is how the harness sees a node refuse a ticket (`simple.md:115-120`) and what two
N2 checks are built on. **A stream has a number**, unique for the life of its connection, which
is how a trace groups frames. Both are asserted against both carriers by the same tests, so a
carrier that lost one would fail rather than quietly make a check unobservable.

The mock authenticates nothing: no TLS, no certificate, no ALPN. The N0 rules about those are
properties of the QUIC carrier and are graded there; a run on the mock cannot exercise them.

**The clock boundary.** `jamnp_s::clock` is the other injectable the milestone asks for. A run
is a calendar — which slot a frame belongs to, when a ticket is due, how long to watch before
grading — and all of it is arithmetic on a timestamp. `SystemClock` is the machine's clock and
is what grades a real node, whose slots really do take six seconds. `VirtualClock` is time that
moves only when the runtime moves it, so a run against a *simulated* node costs the time the
computation takes rather than the time the protocol describes. One clock is installed per
process, before anything reads it, and `trace::mono_ts`/`trace::wall_ts` read it — a trace has
to carry the same calendar the waits that produced it were keeping, or the lanes would grade
frames against a clock nothing else is on.

Only the protocol's own waits moved onto it: the slot boundary, the epoch wait, the ticket
sender's delivery target and readiness poll, the initiator grace, the CE 129 probe delay and
the observation window. Waiting for a node *process* to start, or for a port to answer, is not
protocol time — it is about another program on this machine — and stays on the real clock
however the harness is run.

**What the two seams are for.** A check is an assertion about a node, and until a node makes
the mistake it describes, nobody knows whether it can fail. Every live run this harness has
done was against polkajam, which does not make those mistakes — which is why two harness
defects survived for weeks, passing a check that was grading the harness's own intentions.
`m2-sim` closes that: on the in-process carrier and the virtual clock, a deliberately broken
node can be graded in milliseconds, and a check that fails against it and passes against the
honest one has been *shown* to work. The test asserts the broken row is present **and**
failing: a row the grading never produced caught nothing, and accepting its absence would be
the same vacuous pass the lanes' own controls exist to prevent.

## 4. Run lifecycle

1. **Spec and key generation.** The runner picks the NUT's validator index `k` (default 0) and a base
   port. Emulated validators `v ≠ k` use deterministic keysets derived from the run seed
   (`SecretKeyset::trivial(i)`-style, `jam-std-common/src/keyset.rs:151-161`). NUT secrets are
   generated and handed over (§7). Validator metadata carries each validator's IPv6 endpoint and port.
   Genesis header has slot 0. The spec file (§7) is written to the run directory.
2. **NUT launch.** Command template substitution; the Docker preset runs
   `docker run --network host -e JAM_M2_* <image>`. The runner probes the NUT's QUIC port until a
   handshake succeeds or the startup timeout expires.
3. **Connectivity phase.** Each emulated validator that is the preferred initiator towards the NUT
   connects immediately; the others wait for the NUT to connect (5 s grace, then connect anyway and
   record a soft finding). Certificate, SAN and ALPN checks are recorded as assertions.
4. **Scenario execution.** The scheduler is event-driven: it fires each check's stimulus when its
   dependencies are satisfied, then matches the expected answer sequence against the observation log
   (§5). Blocks for emulated authors' slots are produced by `m2-reference` and announced (UP 0) and
   served (CE 128) like a real author.
5. **NUT block handling.** On a UP 0 announcement from the NUT: fetch via CE 128 from the NUT, import
   with the reference STF, compare state roots, check the header (seal, entropy VRF, markers, slot ≤
   wall clock), and check the extrinsic against the delivery ledger (inclusion of every valid item the
   scenario fed the NUT in time, exclusion of every injected-invalid item). Optionally
   (`--fuzz-sock`), if the NUT also exposes its M1 fuzz-proto socket, `GetState` after each NUT block
   yields a full state diff. Not required.
6. **Teardown and report.** Kill the NUT, collect its stdout/stderr, write `report.md`,
   `findings.json`, JAMNP trace and reference chain dump (§9). Exit code 0 iff all hard assertions
   passed and the scenario reached its final slot.

## 5. Scenario model

A scenario is a **conversation script**: for every stimulus the harness sends, the NUT's expected
**answer** is a sequence of messages that must appear in the observation log in response. Sequences
are **hard-coded in Rust** — authoring them in an external format (TOML/JSON) buys nothing and adds
a parser, a validation layer, and indirection for no benefit; the checks are code and need the full
expression power of code. Rust is also the language a conformance reviewer already needs to read
(the reference engine and harness both are it), so it doubles as the "spec as code" deliverable.

```rust
// src/scenarios/l3.rs — one function per scenario
use crate::{check, log, stimulus::{self, *}, expect::Seq as *};

/// N3: a work-package is submitted to the NUT; it must refine, share (CE 134 ×2)
/// with its co-guarantors and report (CE 135) to all validators.
pub fn wp_refine_and_report(net: &mut Net, sched: &mut Scheduler) -> CheckId {
    check("wp_refine_and_report", sched, |obs| {
        net.submit_wp(builder, nut, /*core*/ 1, /*profile*/ Full(Rng::seed(&seed, 7)));

        // The answer: sharing before the report leaves the NUT. Anything else in between
        // is allowed and recorded, just not counted towards the check.
        obs.expect_subseq(vec![
            // window relative to the previous matched event, not a slot offset,
            // checked with a soft-finding fallback for tolerance clauses.
            Obs::from(nut).ce134_msg1(to coguarantors).within(3s)  // Core ++ ShardCount ++ len++[…]
                .verify(|m| m.core == 1),
            Obs::from(nut).ce134_msg2(to coguarantors).within(1s)  // bundle bytes, byte-identical
                .verify(|m| m.bytes == reference_bundle()),
            Obs::from(nut).ce135_report(to all).within(2s)         // Report ++ Slot ++ len++[(Idx,Sig)]
                .verify(|m| m.report == reference_refine()),
        ]);

        // Standalone extra check on top of the sequence (runs regardless of the above :within):
        log::check("ce134_msg1_shard_count_is_6",
            obs.first::<Ce134Msg1>().map(|m| m.shard_count == 6),
            Severity::Hard);
    })
}
```

```rust
// src/scenarios/l7.rs — a fault as a delta: reuse an existing sequence, inject the failure
pub fn equivocating_emulated_author(net: &mut Net, sched: &mut Scheduler) -> CheckId {
    check("equivocating_emulated_author", sched, |obs| {
        // reuse the authoring base, then override the emulated slot with a second block
        let base = l1::authoring_basic(net, sched);
        net.fault(Fault::EquivocateAuthor /* bad sig, wrong slot, duplicate, … */);
        // same expectation, one-step window
        obs.expect_subseq(vec![Obs::from(nut).authors_block().within(0s, 4s)]);
    })
}
```

**Semantics.** Each check reads as "we did X; the NUT must answer with A, B, C":

- Expectations are matched as a **subsequence** of the observation log: messages in between are
  allowed and recorded, they just don't count towards the check. Order between listed events is
  enforced (CE 134 msg 1 before msg 2 before CE 135); anything not listed is ignored unless it is
  *invalid* for the protocol, which fails the check.
- Timing windows are **relative to the previous matched event** (`within(3s)`), not to a slot offset —
  "reach the expected point within a reasonable time". If a window expires the check fails (or is a
  soft finding for timing-tolerance clauses).
- A check fires after its dependencies are satisfied; a `trigger` variant fires when a prior
  expectation is observed (e.g. "once the CE 135 report is seen, we request shards"). `at_slot` is
  only used where the protocol itself is slot-relative (authoring, ticket epochs, assurance timing).
- `depends_on` gives ordering and fail-fast: if the NUT never opens CE 134, we never request shards,
  and the scenario stops at the first hard failure.
- **Extra checks live in the same check body**: `log::check(...)`-style assertions on the
  observation log (shard count is 6, WPHash equals reference, size caps, sorted keys, exclusive
  ranges) are embedded Rust checks that run alongside the sequence — they are how the §11 check
  catalogue's "asserts" column is expressed.**

```rust
// the plain assertions from §11 that need no stimulus fall out of the same DSL:
pub fn upgrade_asserts(net: &mut Net, sched: &mut Scheduler) -> CheckId {
    check("ce129_key_shape", sched, |obs| {
        net.send(emu0, Ce129Request{ range: KeyRange::AscExclusive(known_root) });
        obs.expect_subseq(vec![Obs::from(nut).serves_ce129()
            .verify(|m| { m.keys_sorted() && m.boundaries_parent_before_child() && m.len_prefixed_values() })]);
        log::check("ce129_size_cap", obs.last::<Ce129Served>().map(|m| m.size() <= max_size), Severity::Hard);
    })
}
```

**Hard-coded sequences + on-top tests, in one bucket.** Each scenario file is a module of `check`
functions; a scenario "runs" by executing its checks in dependency order. A standalone
JavaScript/TypeScript port of the sequence DSL is planned as a v1.1 companion so the conformance
group can hand-verify scenarios without the Rust toolchain — the Rust version is the source of truth.
(§7 keeps the machine-readable *spec file* that a NUT consumes; it is not a scenario format.)

**Stimuli (emulated side).** `connect` / `accept`, `announce_block`, `send_tickets`,
`submit_work_package`, `submit_bundle`, `share_work_package`, `distribute_report`,
`request_shards` (CE 137/138/139/140/148), `request_ce129`, `send_assurances`, `announce_preimage`,
`announce_audit`, `publish_judgment`, `skip_slot`, `kill_nut` / `restart_nut`, and `inject_fault`
(a mutation applied to any of the above: bad signature, wrong slot, duplicate, oversize, wrong
stream kind, truncated frame, stream reset mid-message; the mutation vocabulary follows
`polkajam-fuzz/src/mutator.rs`).

**Expected-answer events (NUT side).** `accept`, `open_up0`, `up0_announce`, `serves_ce128`
`serves_ce129`, `sends_tickets`, `ce134_msg1 { wphash, segroot }`, `ce134_msg2 { bytes }`,
`ce135_report { matches, sigs }`, `serves_ce137/138/139/140/147/148/136/143`,
`ce141_assurance`, `ce142_announce`, `ce143_request`, `ce144_announce`,
`ce145_judgment { validity }`, `authors_block { valid, on_time, includes, excludes }`,
`resets_stream`, `ignores` (no message, or no inclusion), `state_root_matches`.

**Severity.** `hard` fails the scenario; `soft` is reported only (timing outside tolerance,
"should" clauses, e.g. serving CE 148 when 139/140 would do).

**Role control.** Because the harness holds five of six keysets and sees every ticket, it knows in
advance who authors, guarantees, assures and audits what:

| Role | How the scenario forces it |
|---|---|
| Block author at slot s | Fallback mode: author sequence derived from η'₂. Ticket mode: harness owns the five emulated tickets and receives NUT tickets via CE 131/132, so the per-slot author is known before the epoch starts. Expectations are phrased as "the next slot the NUT authors". |
| Guarantor of core c | `(shuffle([0,0,0,1,1,1], η'₂)[v] + ⌊(s mod 12)/4⌋) mod 2` (GP `reporting_assurance.tex:230-236`). The rotation is added to the core *value*, not to the index into the shuffled vector: measured against the oracle, every validator's core changes at every rotation, so on two cores `(c + 1) mod C` is always the core it held in the previous rotation (`findings.md` §89). The harness does not compute this -- it asks the oracle through `core_assignments_for` -- so the formula is here to be read, not relied on. Work packages are submitted in a rotation where the NUT guarantees the target core; the two other validators on that core are the co-guarantors. |
| Assurer | Every validator. NUT's shard index is `i = (2c + k) mod 6` (`:506-521`). |
| Auditor | Tranche 0 selects min(10, #reports) cores, so in tiny every validator audits every report at tranche 0. Audit tests are deterministic. |
| Ticket proxy | `BE_u32(vrf_out[28..32]) mod 6` over the *next* epoch's validator list (`:318-325`); about one in six emulated tickets has the NUT as proxy. |
| Grid neighbour | With W=2 and k=0: neighbours 1, 2, 4; non-neighbours 3, 5 (`:182-190`). |

**Scenario catalogue.** Scenarios are hard-coded modules under `src/scenarios/<lane>/`; the runner
executes their checks and renders a coverage table (§11 row ↔ scenario module) into every
`report.md`. A module whose expectations are unsatisfiable (checked by simulating it against
`m2-reference` in virtual time before any NUT is spent) is rejected up front.

- Slot `s` starts at `JAM_COMMON_ERA + 6·s` (`jam-types/src/simple.rs:13`, 1735732800). Genesis
  has slot 0 (`jam-std-common/src/header.rs:70`); the first authored block carries the current
  wall-clock slot. The harness sets its reference `next_slot = (now − JCE) / 6` at start. Scenario
  timings are event-relative (`within_ms` windows, §5); a check pins to a slot only where the
  protocol is slot-relative. Lanes that need "start of epoch" wait for `slot % 12 == 0` (at most 72 s).
- The reference authoring engine is virtual-time (`node/src/chain/authoring/harness.rs:49,208-216`)
  and only claims a slot if its keystore holds the author's Bandersnatch key
  (`node/src/chain/authoring/mod.rs:431-458`). With only the five emulated keysets loaded it skips the
  NUT's slots by itself.
- Slot duration is a runtime parameter in polkajam (`slot_period_sec`, `jam-types/src/simple.rs:285`)
  but both tiny and full keep 6 s and other implementations hard-code it. The design uses P = 6 s and
  does not try to shrink it. A full lane set takes on the order of 30 minutes per target; parallel
  runs use disjoint port ranges.
- Intra-slot phases come from jam-np, not the graypaper: assurances ~2 s before the slot (`:682-683`);
  assurer keyset switch +4 s and author keyset switch −2 s around epoch start (`:683-687`); ticket
  proxy step after `E/60` and direct step after `E/20` slots (`:329-332`); third-guarantor grace 2 s
  (`:465-467`); audit tranche 8 s (GP `auditing.tex:30`). Polkajam's constants match
  (`node/src/util/periodic_event.rs:11-30,159`, `MAX_CLOCK_DRIFT` 250 ms).
- Default tolerances (soft in v1): NUT block announced within `[slot_start, slot_start + 4 s]`;
  assurance received within `[slot_start − 4 s, slot_start]`; CE 135 within 2 slots of the CE 133
  submission; tickets delivered before slot 10 of the epoch. Ordering and validity are hard.
- Lane sizing: N0 one epoch; most lanes two to three epochs so that epoch transitions and the
  rotation period (4 slots) are exercised.

## 7. Node-under-test contract

**Spec file** (JSON, one per run; proposed as the M2 standard):

```json
{
  "id": "m2-<seed>",
  "parameters": { "validators": 6, "cores": 2, "epoch_length": 12, "ticket_submission_end": 10,
                  "tickets_per_validator": 3, "rotation_period": 4, "max_lookup_anchor_age": 24,
                  "min_turnaround_period": 32, "slot_period_sec": 6, "...": "remaining GP constants" },
  "genesis_header": "0x…",
  "genesis_state": { "0x<31-byte key>": "0x<value>" },
  "bootnodes": []
}
```

Header plus key/values is what every M1 target already parses from fuzz-proto `Initialize`; named
parameters make tiny-specific values explicit (polkajam's tiny sets `max_lookup_anchor_age = 24` and
`min_turnaround_period = 32`, `jam-types/src/simple.rs:381-386`). Bootnodes are unnecessary because
validators locate each other via on-chain metadata (`:61-68`); the field stays optional. Polkajam
needs a small adapter from this format to its own spec JSON (`node/src/chainspec.rs:190-310`).

**Validator metadata** (`jam-std-common/src/keyset.rs:17-24`): `PeerAddr { ip: [u8;16], port: u16 LE }`
first (18 bytes, as in jam-np), then P-256 id, then filler. IPv4 loopback is written IPv4-mapped
(`::ffff:127.0.0.1`); a lane variant uses `::1` to exercise real IPv6 handling.

**Keys.** The NUT's public keys are in genesis, so its secrets are handed over explicitly rather than
as a single seed (a seed would force every team onto one derivation scheme): raw 32-byte Ed25519 and
Bandersnatch secrets, BLS optional (zero placeholder as in polkajam `keyset.rs:78-95`).

**Environment contract** (mirrors M1's `JAM_FUZZ_*`):

| variable | meaning |
|---|---|
| `JAM_M2=1` | enable M2 conformance mode |
| `JAM_M2_SPEC` | path to the spec file above, in the M2 standard format (`spec-m2.json`) |
| `JAM_M2_ED25519_SECRET`, `JAM_M2_BANDERSNATCH_SECRET` | hex, 32 bytes each |
| `JAM_M2_LISTEN` | `[::]:<port>` |
| `JAM_M2_PUBLIC_ADDR` | `<ipv6>:<port>` as carried in genesis metadata |
| `JAM_M2_DATA_PATH`, `JAM_M2_LOG_LEVEL` | as in M1 |

**Launch.** Command template with placeholders `{spec} {m2_spec} {ed25519_secret}
{bandersnatch_secret} {listen} {public_addr} {data} {log_level}`. `{spec}` is polkajam's native
format and `{m2_spec}` the M2 standard one; a preset passes whichever its node reads, and only
the `polkajam` preset reads the former. Presets: `docker` (host network, because QUIC is UDP and
the NUT must be able to *initiate* connections under the preferred-initiator rule) and `polkajam`
(`polkajam --chain {spec} run --key-seed-file … --listen-ip … --port … --mode validator`, once the
spec adapter exists).

## 8. Reference engine: how it is reached, and required polkajam changes

The engine is `jam_node::hazmat::AuthoringHarness`, and it runs **out of process**.
`polkajam-m2-oracle`, polkajam's own binary, owns it and answers requests on a unix socket;
`m2-reference` is a client with a session per chain. Importing a foreign block is still
`Chain::import_block(.., ImportParams::new_exec(hash))` (`node/src/chain/mod.rs:765`), now behind
an `ImportInto` request.

**The same-revision rule.** The oracle's answers are a standard to grade a node by only if the
two are the same engine. `scripts/prepare-nut.sh` builds `third_party/bin/{polkajam,m2-oracle}`
from one revision, read from the workspace `Cargo.toml`; the oracle reports that revision in its
handshake and `--revision`, and the script refuses to finish if the binary disagrees with the
pin.

**The same-codec rule.** The two are also separate cargo trees with separate lockfiles, and they
have resolved `jam-codec` differently once already -- the harness ending up laxer than the node it
grades, with no error anywhere (`findings.md` §7). Both now pin `=0.1.2`, declared in this
workspace root and in the oracle's manifest in polkajam's tree, so a divergence is a resolver
error rather than a silent one. The handshake still carries a probe, because a pin is a statement about one build and
this is a question about two: each side encodes a fixed set of compact integers and decodes a
fixed set of canaries *with its own codec*, and the client refuses an oracle whose answers differ.
Behaviour rather than a version string, because two builds can carry one number and act
differently, and because `jam-m2-oracle-proto` is compiled once in each tree, which makes one source
run in both places.

The one manifest that keeps a caret is `jam-m2-oracle-proto` itself, which is meant to be
published. A library that pinned `=` would force its own `jam-codec` on every consumer, and the
whole argument for publishing this one is that taking it costs a consumer nothing
(`findings.md` §78).

**The same-protocol rule.** Compiled once in each tree is what makes the codec probe work, and a
repository boundary is what threatens it: if the oracle moves into polkajam it needs its own copy
of `jam-m2-oracle-proto`, and the compiler stops being the thing that keeps the two in step. Taking
that copy from crates.io rather than vendoring it is what preserves the premise -- one source,
two trees, a boundary in between (`findings.md` §78). The handshake carries a second probe
anyway, over the shapes rather than the codec: an encoded exemplar of every type whose fields can
move silently (`WireState`, `WireItem`, `WireTicket`, `AssignmentView`), the declared constants,
and the output of `proxy_index`, which is shared behaviour rather than shape and the one rule
here a second implementation has already got wrong. `PROTOCOL_VERSION` is hand-bumped and catches
a change somebody declared; this catches the one nobody did (`findings.md` §62).

**The three questions, in order.** The handshake asks them in the only order in which each
answer is worth reading: do we agree on *what to probe*, do our codecs agree, do our protocols
agree. The first exists because the codec probe is measured against constants the protocol
declares, so two copies that disagree about the constants produce a codec probe that disagrees
about nothing -- and, before the order was fixed, a refusal that named `jam-codec` and sent the
reader to diff an innocent dependency across two trees. Those two constants are exemplified
without the codec, in fixed-width bytes, so that only a source change can move them
(`findings.md` §78).

**What the protocol crate is for.** `jam-m2-oracle-proto` holds the messages and, more importantly,
every rule both sides must compute identically. Every one of those rules has now been checked
against the graypaper and JAMNP-S rather than against the engine (`findings.md` §79): of 56
messages, 43 are spec-derived, 8 exist only because of how this harness drives a run, and 5 are
polkajam's. Two rules the file described as polkajam's -- `proxy_index` and the shard-index
rotation -- turned out to be in JAMNP-S verbatim, and the comments that said otherwise would have
sent a second implementation to read polkajam instead of the spec. Two defects found while building this were each
a second implementation of a rule that already existed on the other side -- a `proxy_index` that
folded the wrong bytes, and a session clock seeded from the oracle's own `SystemTime::now()`
instead of the caller's. Neither failed to compile and neither tripped an assertion; they were
found by comparing a run's numbers against the pre-split ones. Anything of that kind belongs in
the protocol crate, defined once.

**What the audit's list produced.** Three of the four things §79 said blocked a second oracle are
closed (`findings.md` §80). `Open` carries the spec's bytes rather than a path to them, so the
oracle no longer has to be on the harness's filesystem. `PeerInfo.polkajam_revision` is
`engine_revision`, free-form, because an oracle built on something else has no polkajam revision
and a field it can only leave empty stops meaning anything. And `DevSpec` -- the one message a
non-polkajam oracle genuinely cannot answer -- is off the run path: the dev genesis is a file in
this tree (`crates/m2-runner/dev-genesis.bin`, ~140 KB), regenerated by `m2-oracle --dev-genesis`,
checked against a live oracle by a test and by `prepare-nut.sh`. The dependency did not go away;
it moved from every run to the moment somebody re-pins polkajam, which is when the blob can
actually change. The fourth, `AssignmentView::Epoch`, is not a rename and is still open: see §10.

**Version numbers do not identify revisions, so the published code is diffed instead.** These
were git dependencies until 2026-12-02, because no published version was the code the harness
runs: polkajam publishes from a moving trunk, and a crates.io 0.1.29 once differed from the
pinned 0.1.29 in three field widths of `ServiceActivityRecord`, a struct that derives `Encode`.
polkajam published 0.2.0 on 2026-12-02 and it diffs clean against the pin, source file for
source file, so the three crates now come from crates.io. **The version is still not the
guarantee.** `prepare-nut.sh`'s `check_published_crates` runs after the checkout and asserts,
for each crate, that the declared version equals the pinned checkout's workspace version and
that the unpacked registry source diffs clean against the checkout -- on every prepare, not only
on a re-pin. That is stronger than the revision check it replaced: a revision proves where code
came from, bytes prove what it does, and only what it does can put the harness and the oracle on
different wire formats. findings.md §6 has the four runs of that check and what each found.

**The workspace carries a third, and it is the quiet one.** `jam-bootstrap-service-common` is the
payload shape the dev chain spec's bootstrap service reads: a work item that exports or imports
segments is an encoded `Instructions` addressed to it (`m2-reference::reports`). The other two
would fail loudly on a drift, because the harness decodes the node's own bytes with them. This one
would not -- a drifted copy encodes an instruction the running service misreads, and the harness
would be submitting work nobody asked for with every row still green. So `prepare-nut.sh` checks
*all three* by name against the checkout, not one: the check two revisions ago looked for
`jam-node` in a manifest that has never had one and so could never fire, and the one after it
compared revision strings, which the workspace stopped having.

`polkajam-fuzz` is no longer a dependency of anything here. The following small changes in
polkajam remain prerequisites:

1. Make the provisioners `tickets`, `guarantees`, `assurances`, `preimages`, `disputes`, `builder`
   public (`lib.rs:21-31`) and parameterise them on an explicit RNG instead of the global
   `rng_context!`, so a step can say "validator 3 produces its tickets now" deterministically.
2. `create_harness` (`fuzzer.rs:721`) loads all six `dev_validators_secrets()` (`fuzzer.rs:754`); add
   a constructor taking a keyset subset (`Keystore::from_secret_keysets` / `insert_keyset`,
   `node/src/keystore/mod.rs:146,207`).
3. Return signed artefacts instead of submitting them to the pool: `compose_guarantee`,
   `try_compose_assurances`, `table_tickets` (`harness.rs:352,574,621`) for a chosen validator index.
   The harness sends them over JAMNP and optionally feeds the reference pool.
4. ~~Hazmat export for "bundle → erasure shards + justifications + segment proofs"~~ **done**:
   merged as polkajam `57ff7a31c` (#1378) and carried by the pin. `hazmat::erasure` gives
   `erasure_shards`, `reconstruct`, `reconstruct_segment`, `recovery_threshold`, `segments_shards`
   and `shard_len`; `hazmat::availability` gives `bundle_justification`, `segment_justification`,
   `check_bundle_proof`, `check_segment_proof`, `decode_segment_justification` and the two
   `max_*_justification_bytes`. That is what CE 137/138/139/140/147/148 need served byte-exactly,
   and it is the last thing that blocked N4.
5. Keep the `ark-vrf` `test-vectors` feature (`polkajam-fuzz/Cargo.toml:35-37`) for deterministic
   RingVRF proofs on the harness side.

Reference computations the lanes need (union): STF import and state diff; deterministic authoring for
emulated slots; best-chain tracking; signing with five emulated keysets (seals, entropy VRF, RingVRF
tickets, guarantees, assurances, judgments, audit s₀/sₙ); refine (PVM) of scenario work packages
into report, exported segments and bundle bytes; authorizer evaluation; erasure coding (6 shards,
recovery 2), `M_B`, co-paths `T`, segment proofs; guarantor-assignment, author-per-slot, grid and
proxy calculators; a delivery ledger (item, peer, timestamp) to derive inclusion/exclusion. These
are computed exactly once, in the oracle, and reach a lane through `m2-reference`; `m2-emu`
consumes the outputs and never recomputes them.

**Relationship to `polkajam-fuzz` (what is and is not reused).** The M1 fuzzer is a seed-driven
generator and white-box mutator, not a repository of named test cases: its "cases" are produced on
the fly by its built-in authoring engine, and its conformance mode speaks fuzz-proto over a unix
socket (synchronous `Initialize`/`ImportBlock`/`GetState` requests). Neither maps onto M2's JAMNP-S
surface, so the harness does **not** replay fuzzer sessions and does **not** adopt fuzzer-generated
scenarios. Reuse is limited to:

- the `hazmat` reference engine as the **oracle** (§3 above), now behind a socket of its own
  whose framing and low tag numbers follow the fuzz protocol's, so a fuzz client can speak to it;
- the mutation vocabulary (`mutator.rs`) as the primitives behind `inject_fault` (§5);
- the `FUZZ_PROTOCOL_TRACE_DIR` framing for `trace/jamnp.bin` and the
  `TraceStep { pre_state, block, post_state }` shape for per-block records (§9);
- the M1 `JAM_*` environment contract and spec-file parsing as the model for the M2 contract (§7).

The one *content* reuse is the fuzzer's **work-package generator**: scenarios wrap new, curated
JAMNP-S choreography around fuzzer-generated package content (`profile = "full"`, §5). The fuzzer
may additionally be run as a bug-finding pass on top of the conformance suite — complementary, not a
substitute for the catalogue.

## 9. Traces and reports

- The harness side is seed-deterministic; the NUT side is not (randomised RingVRF proofs, connection
  timing). Replay is therefore at the **message level**, not the state level.
- `trace/jamnp.bin` (+ JSON mirror): every JAMNP message with direction, peer index, stream kind,
  stream id, monotonic and wall timestamps, raw bytes; framing as the `FUZZ_PROTOCOL_TRACE_DIR` dumps
  (`polkajam-fuzz/src/remote.rs:53-59`).
- Every NUT block also recorded as a fuzz-style `TraceStep { pre_state, block, post_state }`
  (`polkajam-fuzz/src/trace.rs:64-68`), so an authoring divergence can be re-checked offline with the
  M1 minifuzz tooling by any team.
- `findings.json` (severity, spec citation, slot, evidence pointer into the trace) and `report.md`
  rendered like `fuzz-reports/<gp>/<target>/`. Session directory layout
  `sessions/<id>/{logs,traces,report}` as in `scripts/fuzz-workflow.py`, so the existing fuzz web UI
  can list M2 sessions.

## 10. Known discrepancies to flag (polkajam vs spec)

- ALPN: polkajam emits `jamnp-s/0/…` (`node/src/net/mod.rs:99-105`); the spec says version `1`
  (`:51-53`). Polkajam's prefix `u32::from_be_bytes(first 4 bytes)` formatted `{:08x}` equals "first
  8 nibbles". Polkajam as NUT fails N0 until it bumps the version.
- Polkajam defines CE 149–152 (GRANDPA vote/commit/state/catch-up), absent from the spec. The harness
  refuses unknown kinds; a NUT opening an unknown kind is a soft finding.
- Finality is unspecified in jam-np (polkajam default `FinalityMode::Dummy`, `node/src/node/config.rs:404`).
  The harness defines "finalized" for the CE 128 exclusion rule and the epoch-transition rule
  (default: depth ≥ 2) and advances `Final` in its UP 0 messages accordingly.
- Polkajam also offers `h3` ALPN and a P-256 certificate for WebTransport (`net/endpoint.rs:157,216`);
  the harness offers only `jamnp-s/1/…`.
- CE 134's explicit `Shard Count` is the newest spec change (jam-np commit `06a2fe9`); verify
  polkajam's `WorkPackageSharing` sends it before using it as reference.
- Ticket attempts per validator: §2 records tiny `N = 3` from the `w3f/jamtestvectors` README, and
  that figure predates GP 0.8.0. Polkajam carried an explicit `tickets_attempts_number` (tiny = 3)
  until `7b7993c8 GP 0.8.0 (#1024)` replaced it with a quantity derived from two parameters that
  remain, `tickets_per_validator(val_count) = ⌈2·E / V⌉ = ⌈24/6⌉ = `**`4`**, applied as the cap at
  all three points it matters — generation, the CE 131 attempt check, and the Safrole STF. This
  harness targets GP 0.8.0 (§2) and pins a revision after that change, so **4 is the live figure**:
  it generates and judges against 4, and `spec-m2.json` declares 4. §2's `N = 3` is the stale one
  and is kept only as the provenance of the number. Confirm with the conformance group that the
  tiny vector set has followed GP 0.8.0 here; if it has not, a node built to the vectors will make
  three attempts where the harness expects four, and `m2-runner`'s
  `m2_spec_parameters_match_the_engine` is where that surfaces.

## 11. Lanes and check catalogue

Line numbers refer to `jam-np/simple.md`. Severity is hard unless marked *(soft)*.

### N0 — connectivity and sync (1 epoch)

| Check | Emulated side | Assertions on NUT | Faults → expected |
|---|---|---|---|
| TLS cert `:7-23` | spec-conformant Ed25519 self-signed certs | Ed25519 signature algorithm; key = on-chain Ed25519 key; exactly one SAN `e`+base32(key,52) `:30-43`; TLS 1.3 mutual | wrong SAN / RSA / two SANs / no cert → NUT closes connection |
| ALPN `:48-59` | `jamnp-s/1/<8 hex nibbles>` | NUT accepts it and offers the same when initiating; `/builder` accepted on NUT's accept side | `jamnp-s/0/…`, wrong nibbles → handshake fails |
| Preferred initiator `:70-80` | preferred emulated peers connect at once, others wait | NUT initiates where preferred within 5 s; accepts the others; no duplicate connection *(soft)* | preferred emulated peer never connects → NUT connects after ~5 s *(soft)* |
| Endpoint decoding `:66-68` | IPv6 + LE port in metadata[0..18] | NUT dials the exact address and port | one peer with port 0 → NUT tolerates it |
| Builder slots `:82-84` | 21 connections with `/builder` | ≥20 accepted *(soft)*; CE 133 accepted on any connection `:56-57` | — |
| UP 0 handshake `:192-236` | open UP 0 on initiated connections, send `Final ++ len++[Leaf]` | NUT opens UP 0 on connections it initiated, to grid neighbours *(soft if to all)*; kind byte 0; handshake Final = genesis; `u32 LE` framing | duplicate UP 0 → keep greatest stream id, reset other `:111-114`; malformed → reset |
| UP 0 announce | emulated author announces within 500 ms | NUT re-announces every valid block it learns or authors unless a descendant is announced `:207-212`; `Header ++ Final`, Final is an ancestor | invalid seal → no re-announce, at most one CE 128 fetch; non-descendant of finalized → may ignore |
| CE 128 serve `:238-265` | ascending-exclusive and descending-inclusive requests | ordered, ≤ Max, both halves FIN; ascending from genesis equals the reference chain; unknown hash → reset | Max=0, Max=2³²−1 (must cap), Dir=2 → reset |
| CE 128 fetch | reply to NUT requests | after an announcement of an unknown block the NUT fetches missing parents; never re-fetches known blocks *(soft)* | wrong-parent block → not announced; reset → retry another peer *(soft)* |
| CE 129 `:267-303` | ranges with various Max Size | 31-byte sorted keys in range; boundary nodes parent-before-child, no duplicates `:275-281`; size cap `:283-285`; `len++` values | unknown hash → reset |
| Rejection stays on its stream `:115-120` | every connection the run holds, dialled and accepted | a message the NUT refuses costs that stream, not the connection it arrived on *(soft)* | stand-in closes the connection on an assurance it will not pool → reported with the code and reason it closed with (`findings.md` §30) |

### N1 — block authoring, fuzzer-validated (2 epochs)

| Check | Assertions | Faults |
|---|---|---|
| Timing | NUT block for its slot announced within `[slot_start, slot_start + tolerance]`; header slot ≤ wall-clock slot | — |
| Parent | equals the reference best block (descends from finalized, no equivocation, audited; GP `best_chain.tex`) | equivocating emulated author → NUT builds on neither |
| Header and seal | seal and entropy VRF verify against the NUT's Bandersnatch key; markers as reference; extrinsic hash matches body | — |
| State root | reference STF import succeeds and root equals header root; otherwise an M1-style diff report (optionally via NUT fuzz socket `GetState`) | — |
| Extrinsic completeness | includes every valid ticket/guarantee/assurance/preimage/judgment delivered ≥2 s before the slot; excludes every injected-invalid item; assurance anchor = parent | item delivered 200 ms before the slot → inclusion optional *(soft)* |
| Skipped slots | emulated author skips → NUT's next block has the gap and the correct parent | — |

### N2 — Safrole tickets, CE 131/132 `:305-349` (2 epochs)

| Check | Assertions | Faults |
|---|---|---|
| Generation, step 1 (NUT → proxy, CE 131) | ≤ `A` tickets per epoch; proxy drawn from the next-epoch validator set, by the selection rule below *(soft)*; from slot ≥ epoch_start+1; `Epoch(next) ++ Attempt(<A) ++ [u8;784]` `:340-346`; proof verifies against ring root and η'₂ | — |
| Self-proxy (CE 132) | tickets the NUT generated **and** is itself the proxy for go directly to all current validators `:322-325`. A ticket it forwards as another validator's proxy is the row below, not this one | — |
| Proxy duty (accept 131, send 132) | verify, then forward to all five emulated; the forward is not before the arrival and lands inside the lottery (phase < `Y`); window per the formula below *(soft)*; stop after finalized inclusion *(soft)* | bad proof / wrong proxy / wrong epoch → no forward, no inclusion; slot ≥ `Y` → not included |
| Inclusion | NUT blocks have all valid received tickets, sorted, deduplicated; empty extrinsic when slot ≥ 10 | duplicate → once |
| Unknown epoch | ticket for epoch+2 → reset `:335-337` | — |
| Refusal scope | a refusal costs the stream it arrived on and nothing else: `:115-120` makes an acceptor's reset of a CE stream the rejection itself. Soft, like N0's report of the same shape across every protocol — `:335-337` names 131/132, but only for a ticket unverifiable because finality lags, which is not what the row sees. polkajam's close is deliberate and says so (§45); the row reports a policy the spec does not write down | any fault → the connection survives it |

`A` is the per-validator attempt cap, `tickets_per_validator(V) = ⌈2·E / V⌉` — **4** under
tiny, not the `N = 3` of §2, which predates GP 0.8.0 (§10). `Y` is `epoch_tail_start`, 10
under tiny.

**Proxy selection.** `proxy_index(ticket_id, V) = u32::from_be(ticket_id[28..32]) mod V`,
over the *next-epoch* validator set. Whether this is normative or implementation-defined is
§12 question 9; the harness grades it soft until that is settled. Note that set membership
on its own is not gradable with this topology — the harness holds endpoints only for
validators, so a CE 131 sent to a non-validator cannot be observed.

**Forward window.** The proxy delays before forwarding, to avoid exposing when the
generator sent:

| phase | formula | full (E=600) | tiny (E=12) |
|---|---|---|---|
| forward start | `conn + max(E/20, 1)` | 50 | 2 |
| forward end | `min(Y, max(Y/2, start + m))` | 250 | 7 |
| lottery end | `Y` | 500 | 10 |

with `conn = max(E/30, 1)` and `m = 5` (polkajam's `MIN_FORWARD_WINDOW`). Earlier revisions
of this table said "spread until slot 5", which is the nominal `Y/2` and correct at full
spec; under tiny the minimum-window clamp legitimately carries the end to 7, so a hard
bound at 5 would fail a conforming node. Only `phase < Y` is asserted hard.

**The stopping rule.** "Stop after finalized inclusion" is judged against the node's *own*
account of finality, not the harness's: §10 defines depth ≥ 2 for the rules the harness
applies, but this one is a decision the node makes, and it publishes what it considers
final in the `Final` of every UP 0 message. A forwarded ticket is finalized-included from
the first moment the node advertised a `Final` at or past the slot of its own block
carrying it. Two silences would otherwise read as obedience, so two controls gate the row:
the run must have watched on past that moment — a node still advertising a slot later
could have forwarded again — and the node must repeat a forward *somewhere* in the run.
polkajam sends exactly one CE 132 frame per ticket per peer, so against it the rule holds
however it is written and the row reports itself unexercised, which is the expected
verdict and not a defect in either the node or the rule. A node that re-gossips is the one
it bites.

**Which blocks.** The subject is every block the NUT authored in the epoch its tickets were
submittable in, not that epoch's newest. The tail rule, sortedness and "carried nothing the
harness never sent" are properties of a block on its own and are reported once per block;
"no faulted ticket" is a property of the epoch, since a node could otherwise bury one in
any block but the last. Coverage is judged once, against what the node held by its last
chance to include — the arrival lead of the N1 Extrinsic-completeness row — because a block
sealed before a ticket arrived is owed nothing, and a ticket carried early is on chain and
owed by no later block. Strict per-block completeness is the N1 row's; this lane does not
repeat it.

**Faults.** The prohibitions above are negatives, and are reported only alongside the
control that makes them mean something: a node that forwards nothing and authors nothing
satisfies every "must not" without deciding anything. "No forward" is further assertable
only for the faults delivered over CE 131 — a node forwards what it is *proxy* for and
does not rebroadcast a CE 132 arrival, so against a broadcast fault the rule holds in
every run and tests nothing. The wrong-epoch and late faults reach the node over CE 132
(sending them over CE 131 from a ticket the NUT does not proxy would make each of them a
wrong-proxy case too, and no verdict could say which defect the node answered), so for
those the assertion is "not included" alone.

**One stimulus per peer.** The faults are drawn round-robin by author
(`plan_faults` → `spread_by_author`), so each emulated validator carries at
most one — and a node that answers a bad ticket by closing the connection
(`findings.md` §45) cannot take the rest of the catalogue down with it: the
sender holds one connection for a peer's whole plan, so everything scheduled
after a close is lost. Seven wrong deliveries over five authors means two
doubled up, chosen so the pairs cost least: the bad-proof ticket shares with
the wrong-proxy delivery in the same slot, and the duplicate — the one fault
whose ticket must arrive *and* be included — rides with the late ticket,
lateness being the one stimulus no node has cause to call misbehaviour. A
delivery lost to a closed connection is recorded as `TICKET_SEND_LOST`
(`findings.md` §47).

### N3 — guaranteeing, CE 133/146/134/135/148 (2–3 epochs)

| Check | Assertions | Faults |
|---|---|---|
| CE 133 `:351-376` (builder → NUT in NUT's rotation) | NUT FINs, opens CE 134 to both co-guarantors within ~3 s | first message > 2+200·1024 bytes → refuse `:362-364`; NUT not guarantor of the core → ignore; unauthorized package → no sharing; extrinsic size mismatch → refuse |
| CE 146 `:378-404` | as 133, under row names of its own; the cap is on the **work-package message alone**, not on it plus the core index as CE 133's is | package > 200·1024 → reset. *(The bad-import-proof fault is not posed: this run's package imports no segments, so it carries no proof to spoil.)* |
| CE 134 send `:406-458` | message 1 `Core ++ ShardCount(6) ++ len++[WPHash ++ SegRoot]`; message 2 bundle byte-identical to reference `:421-425`; shard count valid `:433-437` | co-guarantor replies wrong hash → its signature excluded; reset → proceed with the other |
| CE 134 receive | NUT replies `WRHash ++ sig($jam_guarantee ++ blake(E(report)))`; hash equals reference (NUT refines) | **posed** (`m2-sim/tests/n3_ce134_sim_it.rs`): a share reset instead of answered; a reply naming a hash the bundle does not refine to; a share coded for the wrong validator count taken anyway. Bad mappings are not posed and cannot be: `:443-445` lets a guarantor refuse *or* trust them, so neither answer is wrong |
| CE 135 send `:460-485` | `Report ++ Slot ++ len++[(Idx,Sig)]`, 2–3 signatures sorted and valid; report equals reference; to all current validators, in the last rotation also to the next set `:469-471`; ~2 s wait for the third `:465-467` | **posed** (`m2-sim/tests/n3_ce135_sim_it.rs`): one signature; signatures descending; a signer that does not hold the core; a well-formed report refined from other items; distribution reaching one validator |
| CE 135 receive → inclusion | NUT includes reference-signed reports in its next block | **posed** (`m2-sim/tests/n3_ce135_inclusion_sim_it.rs`): a node that pools nothing. The four exclusion faults — one signature, unassigned signer, stale slot, duplicate core — are *harness-side*: they describe distributing a bad guarantee and asserting the node leaves it out, and no row asserts that yet. They are posable when one is written, unlike the assurance equivalent: `note_guarantee` takes a guarantee unchecked but block composition re-checks it (`guarantors/table.rs`, `context.check(guarantee)` → `continue`), so a node that pools a bad one authors a valid block without it rather than refusing to author |
| CE 148 `:653-676` | **graded in N4, not here** — see below |

**"Refuse" above means the node said no, by either route open to it:** a
reset of the stream the message arrived on, or a close of the whole
connection that the peer performed. The N3 rows ask only whether the rule
was applied. *Where* the refusal landed is one question about every
protocol rather than one per protocol, so it is graded once, by N0's
`rejection_keeps_the_connection` (`findings.md` §30). A row that graded
both at once reported a node enforcing the cap the hard way as a node
ignoring it, for five days (`findings.md` §8).

CE 148 moved to N4. The grouping above is by *purpose* — CE 148 completes a
bundle — but what decides which lane can ask the question is the plan. The
request names a segments root, and the only root the node is obliged to
serve is one it exported itself, which exists only once it has guaranteed a
package and published a report. That is the same report and the same mid-run
plan N4 already waits for (`findings.md` §12), so asking from N3 would mean
building it twice.

### N4 — availability, CE 137/138/139/140/141/148 (2 epochs)

| Check | Assertions | Faults |
|---|---|---|
| CE 137 serve `:523-556` | `BundleShard ++ [SegShard] ++ Justification` equals reference erasure coding; co-path `T(s,i,H)` `:530-543` | unknown root or index ≥6 → reset |
| CE 137 fetch | **built 2026-12-12**: the NUT asks a guarantor of the root, after the report naming it went out, for one index of one bundle. The emulator serves CE 137/138/139/140 out of shards the reference holds, which nothing did before. **Four assertions as of 2026-12-14**: a validator's shard index is its validator index *rotated by core*, and the rule was private to `jam-node` until polkajam #1445 exported it. The harness re-pinned to `2e592f89b` and the row now asserts the index asked for is the one the engine says the node holds (`findings.md` §64) | **posed since 2026-12-12**: whichever guarantor the node asks first answers with a wrong shard or a justification that will not walk, and keeps answering that way; every other stays honest. Resolving the liar from who asks first rather than naming them up front is what makes the fault fire every run (`findings.md` §65). The node turns to another guarantor *(soft: `:590` lets it recover over CE 138 instead)* and loses nothing — its rows are unchanged from a run with no fault |
| CE 141 send `:678-698` | `Anchor ++ Bitfield[1] ++ Sig`; bit set iff shard verified; ~2 s before the slot to all possible authors `:682-683`; epoch edge +4 s / −2 s `:683-687` | — |
| CE 141 receive → inclusion | all valid assurances included; report available at ≥5 of 6; **a faulty one costs the node no slot** | wrong anchor, bad signature, bit set for an empty core → excluded, and the node still authors (`findings.md` §22) |
| CE 138 serve `:558-583` | bundle shard + justification with segment-shard root `:566-568` | unknown → reset |
| CE 139/140 serve `:600-651` | 139 `[SegShard]`; 140 adds justification discriminator 0/1/2 `:640`; ≤2·3072 | over limit → reset |
| CE 139/140 fetch | NUT reconstructs imports from **3** shards; 139 first, 140 on inconsistency `:628-633` | one corrupt shard → retries via 140 and completes |
| CE 148 serve `:653-676` | two messages: `[Segment]` then `[Import-Proof]`, one segment per index asked for and one proof each, every proof walking to the segments root | refuse *(soft: `:663` lets a requester fall back to 139/140)*; ragged segments; short reply; a proof that does not verify |

### N5 — auditing and disputes, CE 136/144/145/147 (2–3 epochs)

Re-specified 2026-11-20 against `simple.md` at aa0e2b8, which rewrote CE 144
and CE 145 (`findings.md` §28). Three things changed shape, and all three
are properties a lane must assert rather than infer:

- **The tranche is not on the wire.** An announcement carries an `Intent`
  byte — 0 for the initial tranche, 1 plus a core index for a later one —
  and a recipient derives the tranche from the signature's VRF output
  (`:769-771`). A row that read a tranche field would be reading a field no
  node sends.
- **No-show evidence is gone.** A later-tranche announcement names one
  work-report on one core and proves the requirement with `S(r)` alone. The
  list of previous-tranche announcements that used to stand for the no-show
  count does not exist.
- **Both protocols batch.** CE 144 sends `[Announcement]` and CE 145 sends
  `[Judgment]`, each a length-prefixed vector, and CE 145 may mix auditors,
  work-reports and epochs in one message (`:814-815`). A lane that expected
  one value per message would fail a conforming node on its first batch.

| Check | Assertions | Faults |
|---|---|---|
| CE 144 initial tranche `:746-785` | per block with newly available reports: `[Announcement]`, each `HeaderHash ++ ValIdx ++ 0 ++ s₀(96)`; no core declared `:762-764`; **must** broadcast whenever newly required `:750-753`; none announced twice `:755-756`; nothing for reports audited because of a negative judgment `:752-753` | an announcement carrying a tranche byte, or a core on an initial-tranche intent → the node must not act on it |
| CE 144 later tranche `:765-766` | one work-report per announcement, `1 ++ Core Index` and `S(r)`; the tranche derivable from the signature and matching the one the harness forced | an intent discriminator outside {0,1} → reset |
| CE 147 `:585-598` | **serves own bundles — built 2026-12-04**: answers an auditor for a root it guaranteed, the bytes code to that root (asked of a second, non-exporting package, so the root is recomputable), and a root it never held is refused. **Request side built 2026-12-09**: told a report the harness guaranteed and withheld is invalid, and served that report over CE 136, the node must ask a guarantor for its bundle `:589-590` (`findings.md` §55) | serves nothing, serves other bytes, serves half of it, serves anything for any root; and, on the request side, obtains the report and asks nobody, or asks a peer that guaranteed nothing |
| CE 145 `:787-828` | **built 2026-12-04**: every report the run required an audit of is judged `:792-794`, no report it did not is `:750-753`, each judgment reaches every connected auditor `:795-799`, its Ed25519 signature verifies under `jam_valid`/`jam_invalid ++ WRHash`, it declares its own validator index `:821`, the frame is a bare `[Judgment]` `:825`, and a negative verdict on the reference's own work is reported *(soft)*. The epoch index is recorded and **not** asserted — `:821` and `:749-751` compute it differently for a report from the epoch before (`findings.md` §51) | eight in `m2-sim`: never judges, judges an unowed report, tells one peer, signs under the other verdict's context, declares another validator, judges honest work invalid, a truncated frame, a length-prefixed batch |
| Negative judgment — **built 2026-12-08/09** | the harness signs and publishes negative judgments of its own, and grades all three duties `:800-806` opens: the node must obtain a report it does not hold over CE 136 `:801`, forward the judgment past the peer that sent it `:803-805`, and audit and publish its own judgment `:805-806`. The subject of the last two is a report the harness guaranteed and **deliberately never distributed**, carrying the guarantees `:807` asks for, which is what makes `:801` gradeable without an inference (`findings.md` §52, §55). Disputes extrinsic not graded | in `m2-sim`: refuses the judgment, does not forward it, echoes it back to the publisher, does not ask for the report, asks the wrong peer, obtains the report and asks nobody for the bundle, publishes no judgment of its own |
| Batching | a CE 145 message carrying judgments from two auditors on two reports in two epochs is accepted whole `:814-815`; a CE 144 message carrying two announcements likewise `:773` | a vector whose compact length overstates its contents → reset |
| CE 136 `:487-504` | serves held reports; on an unknown negatively-judged report requests it from the judging peer `:494-495`. **Graded hard since 2026-12-09**, because the subject is a report the harness really guaranteed rather than a hash nobody built — the harness also serves it, so the duties after `:801` are reachable (`findings.md` §55) | in `m2-sim`: asks nobody, asks a peer that never claimed to have it |

**The CE 147 serve side is built; the request side cannot be reached yet.**
A guarantor owes an auditor the bundle (`simple.md:589-590`), and the NUT is a
guarantor in every run, so the harness asks it for a bundle it published a
report for and grades three things: that it answered, that what came back
erasure-codes to the root that was asked for, and that a root nobody
guaranteed is refused. The middle row is the one worth having and it needs no
prediction of the bundle — the node built that, and refining the package a
second time to guess at it would be calling the harness's own answer
authoritative, which is the position CE 137/138's shard rows already take. It
works only where the package exported no segments, because an erasure root
pairs each validator's bundle-shard hash with the root of its segment slices
and the harness does not hold the node's segments; with exports the lane
reports the root as not recomputed rather than guessing.

So a run asks for **two** bundles, not one. The availability plan's package
exports four segments on purpose, so that CE 139/140/148 have something to
ask for, and its bundle can only be counted; the importing and soliciting
submissions export nothing, and the first of those the NUT guarantees gives
the same node's bundle a root the harness can check. The second root cannot
be planned with the first — those submissions go out several slots later, so
at planning time it does not exist — so the runner keeps looking after the
plan is laid and the assurance loop asks once the root appears.

The *request* side — the node asking a guarantor before falling back to CE
138 — was unreachable rather than unwritten until 2026-12-09, and for two
reasons rather than one. Every report the node audits in a run is one it
guaranteed itself, so it holds the bundle and has nothing to ask for: the
first live N5 run carried twenty CE 144 announcements, twenty CE 145
judgments and **no** CE 147 request at all. And had it asked, the emulator
would have **reset** the stream — there was no CE 147 arm in the dispatch at
all, so a node doing the right thing would have been recorded as one that did
nothing. Both are fixed: the harness serves CE 147, and the run poses a
report the node did not guarantee by guaranteeing one and withholding it,
which is a shape it can produce without driving anything to availability
(`findings.md` §55).

Against polkajam all three rows hard-pass in `ce147-root-2` (2026-12-04):
the node serves the bundles auditors ask for, refuses a root no guarantor
produced, and the 2 259 bytes it serves for the exportless root code back to
that root. `findings.md` §50 holds all of it, including a claim the harness
spends once per run and did not give back, which cost the run before it the
refusal row.

**And the judgment is graded too, as of 2026-12-04.** Until then the
emulator had no CE 145 arm at all, so every judgment the node published fell
through to the stream refusal and was reset — not a gap in the grading but a
rejection of correct work (`findings.md` §51). The seven rows grade what
`:792-794` makes the conclusion of an announcement: a judgment for every
report the *run* required an audit of, no judgment for a report it did not,
a broadcast rather than one neighbour told, a signature that verifies, and
the declared signer beside it.

The signature and the signer are two rows because the signature covers the
verdict and the report hash and nothing else — the epoch index and the
validator index ride outside it. Verification therefore runs against the
NUT's own key, since who sent a frame is a fact of the connection, and a
node that signs correctly and labels itself as its neighbour fails exactly
one row rather than both.

What the lane leaves alone is the epoch index, which `:821` and `:749-751`
compute differently for a report from the epoch before. The negative
judgment's guarantee bound had no subject while the packages were honest; it
has one since 2026-12-09, because the harness signs its own negative
judgments and carries the real guarantees of a report it withheld (§55). Against polkajam the shape question turned out not to arise at all:
the node sends the **current** revision on CE 145 while sending the
superseded one on CE 144, in the same run (`findings.md` §51).

**The initial tranche is computable, and now computed.**
`m2-reference/src/audit.rs` implements it from the graypaper (v0.8.1,
`text/auditing.tex`, `text/utilities.tex`) rather than from the node: the
`jam_audit` VRF message, the Fisher-Yates shuffle, $\mathbf{a}_0$ -- shuffle
the per-core sequence, **take ten cores, then drop the idle ones** -- and
verification of an announcement's 96-byte signature against the auditor's
Bandersnatch key. So a row can hold a NUT announcement to the selection its
own signature implies, not merely to its shape.

**And $\mathbf{q}$, its one chain-state input, is now read rather than
assumed.** The selection is a function of the per-core sequence of reports
that *just became available*, which is not on the wire and not derivable
from an announcement: it is $\rho$ at the block's **parent**, filtered by
the super-majority rule over that block's own assurances extrinsic
(`reporting_assurance.tex`, eq. `availableworkreports`). `RefChain`
reads $\rho$ from `SystemKey::Availability` and counts the extrinsic's
bits; `audit::just_became_available` applies the rule. Both ways of getting
it wrong are reads of the wrong state -- $\rho$ at the block, from which
every newly available report has already been removed, or assurances from
the pool rather than from the block -- and a test drives a real package to
availability to pin them, rather than asserting against a hand-made
$\mathbf{q}$ that would agree with whichever mistake built it.

**And so the whole requirement is computable, for any key.**
`audit::required_initial_announcement` takes $\mathbf{q}$, an auditor's
Bandersnatch secret and $\mathsf{banderout}(H_\mathrm{vrfsig})$ -- the
header's entropy-source VRF *output*, which `audit::header_entropy` is the
only place that derives, so the 96-byte signature cannot reach the selection
by mistake -- and returns the $(\mathrm{core}, \mathrm{report})$ pairs that
validator is obliged to audit. The harness can evaluate it **for the node
under test**, because it generates the NUT's Bandersnatch secret and hands it
over at launch (§7): what a conforming NUT owes is computed, not inferred
from what it chose to announce. Two auditors of one block select differently,
which is the construction's point and is what the forty-core test pins; at
tiny they do not, which is `findings.md` §48's caveat and is pinned as a test
too, so the row is never read as stronger than it is.

**And the lane grades the duty, not the format.** The node on `main` sends
the pre-`aa0e2b8` CE 144 -- declared cores, declared tranche, an Ed25519
signature -- and the redesign that fixes it is still on a branch, 50 ahead of
`main` and 25 behind as of 2026-12-03 (`findings.md` §32). A lane written
against the current format alone would therefore fail every row for one
cause, every run: true, and useless, because a lane whose every row fails
stops being read.

So the format lives in one place, `jamnp_s::codec::ce144_wire`, which reads
either revision into a single `SeenAnnouncement`. Above that seam the lane
mentions no format at all. What it asserts is what neither revision changed:
announce when newly required (`:750-753`), never announce one report twice in
the context of one block (`:755-756`), announce nothing for a block that made
nothing available, broadcast to *every* auditor rather than one (`:750-751`),
and -- where the arriving shape declares its reports -- announce the ones the
computed requirement names and no others. The wire divergence then gets
exactly one row of its own, which is what keeps the rest informative while it
is outstanding.

Both halves of the seam are checked rather than assumed. The two shapes share
no encoded size below 1050 bytes, which nothing sends at any preset; both
decode paths must consume their payload exactly, so a damaged announcement of
one shape is refused instead of being read as a well-formed message of the
other; and a test asserts that against the superseded format the five duty
rows still pass while only the format row fails. When the redesign lands, the
switch is a decode.

**And the rows are posed against a node** (`m2-sim/tests/n5_sim_it.rs`),
which is what they were missing: the lane
landed with unit coverage over hand-built byte strings, and a row that has
only ever read a literal is a row nobody has seen fire. The stand-in is an
auditor here -- a package is guaranteed and assured to availability on the
reference chain, and the block that made it so is what obliges the
announcement -- and it is broken one named way at a time: silence; an
announcement about a block that obliged nothing; the same intent sent twice;
a broadcast that reaches one auditor; the superseded shape; a declared core
with nothing available on it; a report declared twice; a frame that decodes
as neither revision. Each costs exactly the row it should, and the
superseded-shape run is asserted whole -- every duty row passing, only the
format row failing -- against a node rather than a literal.

Two of those faults are reachable **only** through the superseded shape, and
that is a fact about the wire rather than a gap in the test: an initial
announcement of the current revision declares no cores (`:762-764`), so
"announced the required reports" and "announced one report twice" have
nothing to read on it. They therefore cost the format row too, and the test
records that rather than hiding it. When the redesign lands and the current
shape declares its cores again, both become reachable without a format
defect.

**Two things this lane deliberately does not do.** It does not send: the
faults in the table above -- a tranche byte or a core on an initial-tranche
intent, an intent discriminator outside `{0,1}` -- are the harness
*announcing* to the node, and are not implemented. The encoding half of that
now exists, because the stand-in announces; what is absent is the emulator
doing so and a row grading what the NUT does with what it hears. And it does
not grade the selection as such, for the reason the next paragraph gives.

**What this lane still cannot assert, and why it is not the harness's
fault.** The later-tranche rows. `simple.md:769-771` tells a recipient to
derive the tranche from the signature's VRF output, citing a graypaper
symbol that does not exist -- `$N(\mathbf{r})$` at the current pin, and
`$C(\mathbf{r})$`, the candidate bundle, before the errata pass at 0657635
replaced one with the other -- the graypaper signs the tranche index
*inside* the message and decides the requirement from a no-show threshold,
and polkajam's `main` and its redesign branch implement the two different
mechanisms accordingly (`findings.md` §48). A row cannot assert a quantity
the two documents define differently, so none is written. At tiny this costs
nothing: $|\kappa| = 6$ gives two active cores against a ten-core sample, so
$\mathbf{a}_0$ is every available report and no later tranche arises on
either reading.

**What the tiny preset costs the selection row**, written here so the row is
not read as stronger than it is: when the sample covers the whole chain, a
correct $\mathbf{a}_0$ and "announce everything" are the same answer. The row
bites where active cores outnumber the sample -- $|\kappa|/3 > 10$, so
$|\kappa| > 30$ -- which is an argument for running N5 at a wider preset one
day, not for skipping it: the signature must still verify, and the cores
named must still be in the selection.

### N6 — preimages, CE 142/143 (1–2 epochs)

Implemented 2026-11-20. The only lane that speaks as an **ordinary,
non-validator peer**: `simple.md:702-703` writes CE 142 as the way
non-validator nodes introduce preimages, and polkajam reads it the same way
-- `as_val_from_ordinary[PreimageAnnouncement]` is unlimited while
`as_val_from_non_neighbor[PreimageAnnouncement]` is disallowed, so an
announcement from a validator the NUT does not neighbour is refused on the
peer class alone, before the preimage is looked at.

**The precondition is on chain, not on the wire.** A node follows up "provided
the preimage has been requested on chain by the given service"
(`:705-707`), and polkajam enforces it: `note_preimage` returns
`NotRequested` otherwise. So the run must get a `Solicit` **accumulated**
before it announces, which means a package the node guarantees, includes
*and* has assured -- a report that is not available is never accumulated.
That is why the solicit rides the honest package rather than one of its own
(`findings.md` §31).

Until the solicit lands, the correct node behaviour is silence. Every row
below is gated on it and reports `n6_preimage_not_solicited` rather than
failing a node for the harness's timing.

**Two announcements, and the second is what makes the lane two-sided.** One
preimage a service solicited and one nobody did. A lane that announced only
solicited preimages would pass a node that asked for everything it was told
about, which is half the sentence at `:705-707`. The unsolicited row is
reported only where the solicited announcement beside it *did* draw a
request: that is its control, and without it the node's silence says
nothing.

| Check | Assertions | Faults |
|---|---|---|
| Announce → request `:700-744` | an ordinary peer announces `ServiceID ++ Hash ++ Len` for a preimage solicited on chain and holds the connection 10 s `:705-710`; the NUT opens CE 143 **back on that connection** and asks for the announced hash | **posed** (`m2-sim/tests/n6_sim_it.rs`): a node that reads the announcement and never follows up; one that follows up asking for a hash nobody announced |
| Unsolicited → silence `:705-707` | a second announcement, for a blob no service asked for, draws no CE 143 | **posed**: a node that asks for everything it is told about |
| Serve | the harness answers CE 143 with the blob, and only for the hash it announced | a request for another hash → reset, and the row says the node asked for something this run never announced |
| Inclusion | a preimage the node asked for and was served reaches a block it authored *after* the announcement. Soft: `simple.md` sets no deadline, and a node that asked, was served and has not yet authored is in breach of nothing the harness can cite | a blob that does not hash to what was asked for must **not** be included — Hard, because the preimage extrinsic is keyed on the hash and a node that included it would put a lookup under a key its own bytes do not produce |
| Gossip `:712-713` | the NUT announces an obtained preimage to **its grid neighbours**, named from `:188-189` rather than accepted as any announcement. Soft: `:712` says *should* | **posed** (`scenarios::n6`): gossip that reaches one of three neighbours, and gossip to a peer that is not a neighbour at all |

**Who neighbours whom is computed, not assumed.** Two validators neighbour
each other if they share a row (`index / W`) or a column (`index % W`), `W
= floor(sqrt(V))` (`:188-189`) — a function of the index alone, so it is
the same in every run with the same validator count.
`scenarios::n6::grid_neighbours` is the one implementation, checked against
the tiny grid §2 names rather than copied from it.

> An earlier draft of this section said the gossip row would "report itself
> unexercised more often than not" because the emulated validators are not
> the NUT's neighbours in every run, and that an unsolicited announcement
> "cannot be told apart from outside" from one whose precondition had not
> landed. **Both were wrong**, and both were rationalisations of a gap
> rather than constraints: the grid is deterministic, and the solicited
> announcement in the same run is the control for the unsolicited one. They
> are recorded here because a wrong justification left in place is worse
> than the gap — the next reader does not re-examine it.

**What this lane still does not do.** It grades inclusion but not the
ordering the GP asks of a preimage extrinsic, nor that the lookup is
updated; and it does not ask the NUT to *serve* a preimage over CE 143,
which polkajam allows only from a grid neighbour and so wants an emulated
validator chosen by the same helper above.

### N7 — adversarial and robustness (cross-cutting)

| Fault | Expected | Status |
|---|---|---|
| Unknown stream byte (130, 200) | the node is still serving afterwards. *How* it refuses — stream reset or connection close — is reported in its own words, not asserted *(soft)* | **built**, `findings.md` §34 |
| Length prefix mismatch / truncated / trailing bytes | no crash, and the node is still serving afterwards. The refusal path is reported, not asserted *(soft)* | **built**, `findings.md` §34 |
| Slow-loris CE stream (kind byte then 30 s silence) | timeout and reset *(soft)* | **built** |
| Flood: 500 CE 141 streams per second from one peer | stays responsive; authors on time | **built**, `findings.md` §37, §42 |
| Kill and restart NUT mid-epoch | re-syncs via CE 128/129; authors again in its next slot | **built**, `findings.md` §36 |
| NUT index rotation | every lane re-run with `k ∈ {1..5}` to catch index-dependent bugs (grid neighbours, shard index) | **built**, `findings.md` §39 |
| Equivocating emulated author | builds on neither; no re-announce *(soft)* | **blocked**, `findings.md` §38 |
| Reorg: emulated majority extends a sibling | NUT follows the reference best chain; CE 128 ascending reflects it | **blocked**, `findings.md` §38 |
| Epoch-transition connectivity `:86-98` | with a scheduled validator-set change: connect to the next set, keep the old set until the first block of the epoch is finalized **and** one slot elapsed; UP 0 topology re-evaluated `:200-202` | **blocked**, `findings.md` §40 |

Out of scope: GRANDPA/BEEFY (no JAMNP-S spec). Finality is emulated by the harness (§10).

**The first two rows used to say "reset stream, connection stays up", and
that was this table inventing a requirement.** `simple.md:116-120` defines
what a reset *means* — rejection, or failure to process — and nowhere
obliges a node to refuse that way rather than by closing the connection;
the one circumstance the document names for closing one is a missing or
invalid certificate (`:20`). polkajam confirmed on 2026-11-25 that closing
on a malformed message is deliberate, for DoS reasons, so the stricter
reading would have failed a node on a rule nobody wrote. What stays hard
is `n7_node_alive_after`, which needs no spec text: a node that a
malformed message takes down is broken under any reading of any document.
`findings.md` §34 has the argument, §30 and §35 the answers.

*A design document is not a source of requirements.* These tables plan
lanes; only `simple.md` decides what a node owes, and where the two
disagree this table is what changes.

**Six of the nine are built and three are blocked; none is unstarted.**
That is the whole lane accounted for, and the distinction matters because
a blocked row and an unwritten one look identical in a plan and are not
the same thing: the three below are not waiting on effort here.

Index rotation is the odd one of the six. It grades *across* runs rather
than within one — `--validator-index` re-runs the suite and
`m2-runner`'s `rotation.rs` compares the reports, calling out only a row
that passed at one index and failed at another. So it produces no row of
its own in a single run's report, and a run at one index has not
exercised it. `findings.md` §39 and §41 are what it has found so far.

**The three blocked rows** are blocked for the same class of reason: the
harness cannot *drive* the scenario, and in every case the checks
themselves would be easy to write.

The epoch-transition row needs a validator-set change. The spec can
schedule one — writing a different keyset into `Designates` (ι) activates
it two epoch boundaries later — but the oracle builds its keystore once, by
index, at session open, so after the change the reference chain can no
longer author for the active set and stalls exactly when the row wants to
watch. `findings.md` §40 has the measurement.

Equivocation and reorg both need the harness to hold a block its own
chain does not contain, and the
reference engine will not author one: it refuses any parent that is not the
chain's best block, because its preimage and guarantee tables are keyed to
the head. Building them needs either a change inside polkajam's authoring
or a second session driven down a different branch, which gives a fork but
cannot guarantee the same validator holds the slot on both. `findings.md`
§38 has the measurement and what was tried.

## 12. Open questions for the conformance group (with proposed defaults)

1. M2 spec-file format → header + key/values + named parameters (§7).
2. Secret hand-over → raw Ed25519 and Bandersnatch secrets via environment; BLS omitted.
3. Is finality/GRANDPA in scope for M2? → no; harness-defined finality, documented.
4. Which jam-np timings are normative? → soft in v1; ordering and validity hard.
5. Required protocols → CE 129 required; CE 147/148 optional (fallback to 138/139 verified);
   CE 136 required only in N5.
6. jam-np has no tags → pin the commit hash in every report; ask for tagging.
7. NUT index → 0 in all lanes; N7 rotates it.
8. Clock → shared host clock, NTP-synced, 250 ms drift budget.
9. Is the ticket proxy *selection* rule normative, or only the requirement that the proxy
   come from the next-epoch set? → membership normative, selection implementation-defined;
   the harness reports a mismatch against `proxy_index` as soft (§11 N2). Polkajam enforces
   its own rule with `Error::NotCorrectProxy`, so a client that selects differently is
   refused by it today.
10. What may a refusal cost — the stream, or the connection? → `:115-120` makes a refusal
    a stream-level act and the spec stops there, so a node that disconnects over a
    peer-attributable fault and one that resets the stream are both conformant on the
    text; polkajam does the former, deliberately. Proposed default: the acceptor *may*
    close for a fault attributable to the peer, must not for one that is not (timeout,
    finality lag), and initiators must not assume a connection survives a rejection.
    Asked as `zdave-parity/jam-np` issue #27, 2026-12-02; graded soft until it is
    answered (§45).
11. Where does a later audit tranche come from? → `:769-771` says to derive it from the
    announcement signature's VRF output and cites a graypaper symbol that does not exist;
    the graypaper puts the tranche index *inside* the signed message and gates on a
    no-show threshold, while polkajam's `feat/tranche-redesign` samples a delay tranche
    from the VRF output instead. The two readings do not interoperate and fail silently.
    No default is proposed: either answer is implementable and the choice is the
    protocol's, not the harness's. **No later-tranche row is written until it is
    answered** (§48). Costs nothing at tiny, where no later tranche arises.

## 13. Roadmap

| phase | content |
|---|---|
| P0 | polkajam prerequisite PRs (§8); `jamnp-s` crate (endpoint, cert, ALPN, framing, all codecs); runner skeleton; N0 |
| P1 | `m2-reference` wrapper; N1 authoring validation; N2 tickets |
| P2 | N3 guaranteeing; N4 availability (erasure coding export) |
| P3 | N5 auditing/disputes; N6 preimages |
| P4 | N7 adversarial, index rotation, IPv6 variant; fuzz web UI integration; public trace format |
