# jam-m2-conformance

Conformance harness for JAM prize Milestone 2 ("AUTHORER": fully conformant, produces blocks,
including networking and off-chain duties).

The harness runs a node under test (NUT) as one of six tiny-spec validators, emulates the other
five over JAMNP-S with an **independent** protocol implementation (`jamnp-s`, written from
`jam-np/simple.md` — not polkajam's networking stack), and validates every block and off-chain
artefact the NUT produces against the polkajam `hazmat` reference engine.

## Status

**Implemented and green:** P0 infrastructure complete plus conformance lanes **N0**
(connectivity/sync), **N1** (block authoring) and **N2** (Safrole tickets), which run by default,
plus **N3** (guaranteeing), **N4** (availability), **N5** (auditing), **N6** (preimages) and
**N7** (adversarial and robustness), which are graded by name — see the roadmap below for why.
All eight run against a live node in one session as of 2026-12-04. See
[DESIGN.md](DESIGN.md) for the design; this README documents the current implementation
state.

**N5 is the partial one.** It grades all four of the auditor's protocols as of 2026-12-09:
the CE 144 announce duty, CE 147 in both directions, CE 136 on a report the node does not
hold, and the CE 145 judgment that concludes an announced audit — both the judgments the
node publishes and, as of 2026-12-08, what it does with one published at it. It does not grade the *format* an announcement arrives in:
polkajam implements a superseded CE 144 wire shape, so the lane asserts *what* the node
announced and leaves *how* to a single row that reports the divergence (`findings.md` §32).
That divergence is CE 144's alone — the same node sends the pinned spec's CE 145, and the
judgment rows grade against what the run required rather than what an announcement declared,
so the two never mix (§51).

CE 145's **receive** side was added on 2026-12-08: the harness publishes negative judgments
of its own and grades what the node does about them. **The first run with them found that
polkajam cannot receive a negative judgment at all**: it reads CE 145 as two messages,
with the guarantee following the judgment rather than carried inside `Validity`, and closes
the connection over the spec's one-message form. The two framings are byte-identical for a
*positive* judgment and diverge for every negative one (§53). One row grades the frame itself, so the duty rows report a refusal as a refusal
rather than as unimplemented duties.

All three of `simple.md:800-806`'s duties are graded since 2026-12-09, together with CE 147's
**request** side, and the fetch row is now hard (§55). What made them reachable was not the
CE 135 distribution §52 expected but its opposite: the run guarantees a second report and
**deliberately never sends it**, then judges it invalid carrying the guarantees `:807` asks
for. A report distributed over CE 135 is one the node *holds*, which is the wrong question to
ask a duty that begins *"obtain the work-report ... if it does not already have it"*. Two
harness defects had to go first — CE 136 was recorded and never answered, and CE 147 had no
arm in the stream dispatch at all, so a node asking a guarantor for a bundle had the stream
**reset** and the row would have read it as a node that never asked (§51's defect, found
again). The CE 135 distributor's un-returned claim is fixed too, which is what `n3_ce135_inclusion`
was waiting on (§54).

- Workspace: `cargo build --workspace` ✓, `cargo test --workspace` **763 passed / 0 failed** ✓,
  `cargo fmt --all --check` ✓, no `unwrap`/`panic`/`expect`/`todo!` in non-test code.
- Dry-run baseline: `cargo run -p m2-runner -- --preset mock --dry-run --session-dir /tmp/x`
  exits 0 — the harness's own expectations are satisfiable. Over every lane
  (`--lanes n0,n1,n2,n3,n4,n5,n6,n7`) it reports **138 rows, 122 hard and 16 soft, all
  passing**. N5 and N7 report nothing there, and are meant to: a dry run provokes nobody and
  drives nothing to availability, so no block obliges an announcement. A fabricated pass on a
  robustness lane would be the one row nobody should trust, and the same goes for an auditing
  duty no block ever triggered.

## Crates

| Crate | Responsibility |
|---|---|
| `jamnp-s` | Independent JAMNP-S: QUIC/TLS endpoint (quinn 0.11 + rustls), Ed25519 cert + custom SAN, ALPN `jamnp-s/1/<8hex>[/builder]`, preferred-initiator rule, kind-once stream framing (`u32 LE` messages), typed codecs for every UP/CE protocol (UP 0, CE 128–148), message trace recorder, and the `transport` and `clock` boundaries (QUIC or an in-process mock; the machine's clock or a virtual one) that everything above it speaks through. |
| `jam-m2-oracle-proto` | The wire protocol between the harness and the reference oracle: a 4-byte length prefix and a JAM-codec message, with the fuzz protocol's own tags kept where they were. Depends on `jam-codec` and `thiserror` and nothing else, deliberately: it is the one crate here meant to be taken by another tree, whether that is polkajam building the oracle or somebody writing their own (`findings.md` §78). The three places it required polkajam for no reason -- a filesystem path to the spec, a field named for polkajam's revision, and the dev genesis -- are gone (`findings.md` §80). |
| `m2-oracle-conformance` | What any oracle speaking `jam-m2-oracle-proto` has to do, as checks that run against any binary: `cargo run -p m2-oracle-conformance -- path/to/an-oracle`. Framing, the handshake's three questions, session lifetime, the line between a caller's bug and the oracle falling over, that a reply is a function of its request, and that answers describing one thing agree with each other. It depends on the protocol crate and nothing else, so it cannot ask the engine what the right answer is -- which is the point, and a test keeps it that way (`findings.md` §84). |
| `m2-reference` | Client of the reference oracle: `RefChain` (tiny 6-validator chain, deterministic authoring of emulated slots), NUT-block import + state diff (`import.rs`/`state.rs`), ticket generation/planning/verification (`tickets.rs`), work packages and guaranteed reports (`reports.rs`), erasure-coded bundles and segment justifications (`availability.rs`). Holds a connection and a session id; the engine itself is in `oracle/`. |
| `oracle/` | **Outside the workspace.** The reference engine, behind a unix socket: the one crate that depends on polkajam's `jam-node` and its `hazmat` feature. Built by `scripts/prepare-nut.sh` from the same revision as the node under test, which is what makes its answers a standard to grade that node by. It takes `jam-m2-oracle-proto` from crates.io rather than from `crates/`, which is the arrangement that lets it leave this repository; `prepare-nut.sh` diffs the registry copy against the local source so the two cannot drift (`findings.md` §85). |
| `m2-emu` | Five emulated validators (skeletons — no core logic; all values/decisions injected from `m2-reference`): UP 0 announce, CE 128/129 serve, NUT-block fetch (N1), CE 131/132 ticket send/receive (N2), CE 133/146 submission and CE 134/135 share and report receive (N3), CE 137–140 and CE 148 fetch with CE 141 assurances (N4), CE 142/143 preimage announce and serve (N6), CE 144 announcements and CE 145 judgments received, CE 145 negative judgments published, CE 136 reports and CE 147 bundles served, and CE 147 bundle requests made (N5), and `robustness.rs` — the one module that speaks the protocol *wrongly* on purpose, for N7. |
| `m2-scenario` | The §5 DSL (`check`/`expect_subseq`/`log::check`) + hard-coded lanes: `n0.rs` (10 checks), `n1.rs` (6), `n2.rs` (8), `n3.rs` (6), `n4.rs` (6), `n5.rs` (21), `n6.rs` (3), `n7.rs` (7). A check reports one row per thing it graded, so a run's row count is far larger than its check count. |
| `m2-runner` | CLI: keygen → spec → NUT launch (docker/polkajam presets) → connectivity → scenario (N0–N7) → `report.md`/`findings.json`/trace → exit code. For N7 it also drives the provocations and, on an N7-only run, the kill-and-restart. |
| `m2-sim` | A simulated node the harness can grade in-process: honest, or broken in one named way, so a check can be shown to fail when it should. |

## Build and run

**Grading a node that is not polkajam: [RUNNING.md](RUNNING.md)** — what to
install, how to launch your node, how to read the report, and what the harness
still cannot do for you. What follows here is the short form.

**New here, bringing your own client: [CLIENTS.md](CLIENTS.md)** — the image
contract, a first run, and the four lines that add your node to the graded
matrix.

```sh
cargo build --workspace

# The tests need the reference oracle, and so does a dry run: both build a
# real chain, and the engine that builds one lives outside this workspace.
# Once, and again after a re-pin:
./scripts/prepare-nut.sh          # third_party/bin/{polkajam,m2-oracle}
cargo test --workspace            # or set M2_ORACLE_BIN to one you built
(cd oracle && cargo test)         # the workspace does not reach it (findings.md §69)

# Dry-run baseline (no real NUT; fabricates a conforming observation log):
cargo run -p m2-runner -- --preset mock --dry-run --session-dir /tmp/m2-dry

# Real surface against the polkajam NUT:
# (the NUT and the oracle, both built by scripts/prepare-nut.sh)
PATH="$PWD/third_party/bin:$PATH" \
cargo run -p m2-runner -- --seed 1 --validator-index 5 --base-port 40000 \
  --preset polkajam --session-dir sessions/p0 --startup-timeout 60 --observe-secs 90
```

CLI: `--seed` (run seed), `--validator-index` (default 5 — index 0 is degenerate for the
preferred-initiator rule), `--base-port`, `--preset` (`polkajam`/`docker`/`mock`),
`--session-dir`, `--startup-timeout`, `--observe-secs` (observation window),
`--lanes` (which lanes to grade, default `n0,n1,n2`; a lane left out is neither graded nor
exercised, and `--lanes n0` skips ticket proving entirely), `--dry-run`. N3, N4, N5, N6 and N7
are opt-in by name: `--lanes n0,n1,n2,n3,n4,n5,n6,n7`.

**N7 is opt-in for a stronger reason than the others.** It is the only lane
that deliberately sends the node malformed streams, and a node that answers
one by closing the connection takes every other protocol on it down too
(`findings.md` §30). It provokes on connections of its own, one per fault,
so the fallout is contained — but a run that did not ask for N7 is not
provoked at all.

## Real-surface results vs polkajam-as-NUT (2026-11 to 2026-12)

The harness runs end-to-end against the polkajam NUT and produces a genuine conformance
report (`sessions/<id>/report/{report.md,findings.json}`, `traces/jamnp.{bin,json}`).
`M2-status.md` records the milestone evidence in full, and how to point the suite at a
third-party node.

Latest run, `sessions/padbit-2` (2026-12-15, polkajam `c14dc9449`, GP 0.8.1), carrying
**all eight lanes** over a 480 s window: **823 rows — 669 hard passes, 91 soft passes, 5
hard findings** (N0 56, N1 187, N2 179, N3 93, N4 179, N5 109, N6 5, N7 15).

**One fewer hard finding than `pin1445-1`, and it is the first one to close because the
node was fixed.** `n3_ce146_oversized_refused` found that polkajam applied the
work-package size cap on CE 133 and not on CE 146 (`findings.md` §71); that became
polkajam [#1447](https://github.com/paritytech/polkajam/pull/1447), it merged, and the row
went FAIL to HARD PASS when the pin moved — without the row changing (§74).

The N4 lane poses a fourth assurance fault since this run: a bitfield with a bit set past
the last core, which polkajam refuses on decode and which nothing graded before (§75).

What is left is node-side:

| row | what it is |
|---|---|
| `ce129_boundary_parent_before_child` | a node defect, standing since the first N0 runs |
| `n5_announcement_is_current_format` | the node announces in polkajam's superseded CE 144 wire shape (`findings.md` §32). The lane keeps this to one row on purpose, so the announce duties it grades stay readable |
| `n5_accepted_the_negative_judgment` ×2 | `findings.md` §53 — the node reads CE 145 as **two** messages, taking the guarantee as a second one, where `:793-794` puts it inside `Validity` in the first. So the spec's negative judgment — 108 bytes bare, 306 carrying the three guarantees `:807` asks for — overruns the 103-byte judgment struct and the connection is closed over it. Positive judgments are byte-identical under both readings, which is why the send side grades clean. polkajam's `feat/tranche-redesign` carries the fix; upstream main does not |
| `n2_proxy_duty_forwarded` | `findings.md` §76 — **diagnosed 2026-12-15**. The node closes the whole connection on a bad ticket (§45), is slow to re-dial a peer it is the preferred initiator for, and a ticket broadcast falling in that gap is abandoned after one attempt, though `simple.md:305-337` gives it until half-way through the lottery to forward to *all* current validators. The node logs each loss itself — 22 of the 25 runs that failed a row carry its warning naming the same validator, and **26 further runs carry the warning with every row passing**, so the rows undercount it by half. **Intermittent**, and it moves between two sibling CE 132 rows: which row fires is not the defect; a single peer missing a broadcast is |

Each has a `findings.md` section. One further row is **intermittent and did not fire** —
`n4_ce141_invalid_assurance_cost_a_block`, which cannot fire against this pin at all, since
polkajam#1420 fixed the §22 defect this harness found and reported. That distinction is
what matters when reading a single report: **a row that does not appear is not a row that
passed**, and here the absence was checked rather than assumed —
`n4_ce141_invalid_assurance_excluded` hard-passes nine times in the same run, so the node
authored after the false claim and left it out, which is the fix working rather than a row
with nothing to grade.

**CE 145's send side passes every row; its receive side fails every row, and for one
reason.** The node judged all four reports it was required to audit and no others, reached
all five auditors with each, declared its own validator index, and signed every judgment so
that it verifies under `jam_valid ++ H(report)` against the Ed25519 key the run generated
for it — identically across `ce145-1`, `ce145-2`, `ce145-recv-1`, `-2` and `-3`, through
run-to-run variance that moved other lanes' rows around it.

It cannot be told anything on the same protocol. Both negative judgments the harness
published were refused as oversized and the connection closed over each (§53), so the
forwarding and CE 136 rows report consequences rather than duties, and say so. **The order
these are read in matters**: `n5_accepted_the_negative_judgment` is the defect, and the two
duty rows are what follows from it.

The two rows past them — `n5_asked_a_guarantor_for_the_bundle` and
`n5_published_its_own_judgment` — report themselves **not exercised**, which is the design
working rather than a gap. Both are gated on the harness having served the node the report
it asked for, and the node never asked, so it owes neither a bundle request nor an audit.
A row that failed it for that would be reporting one framing disagreement a fourth time
under a fourth name.

**The 148 soft findings are mostly one thing.** 79 are
`n4_ce141_inclusion_not_exercised` — a control the run did not reach, which
reports itself rather than crediting the node — and 20 are
`n4_ce141_sent_before_the_slot`. 24 are `rejection_keeps_the_connection`,
which is `findings.md` §30 seen passively; `n2_refusal_keeps_the_connection`
reports 4 of the same shape with the ticket named (§45), and N7, which
provokes the behaviour deliberately, 6 more across `n7_malformed_stream_contained` and
`n7_connection_reusable`. A soft row is
a report, not a verdict, and an `_not_exercised` row is neither: it is the
harness declining to grade something it did not exercise.

N7's restart row correctly reports itself unexercised here — the
kill-and-restart only runs when N7 is the only lane selected.

**Earlier runs reported seven hard findings, and every one of the four that went was ours.**
`n3_ce134_answered` was the harness sharing a bundle anchored to a block the node had
dropped from its eight-block recent window, so refusing it was correct (`findings.md` §5).
`n3_ce133_oversized_*` and `n3_ce133_extrinsic_mismatch_*` were the harness crediting the
node with accepting what it had in fact refused: polkajam enforces both size rules, and
refuses by closing the connection rather than by resetting the stream, which the lane could
not see (`findings.md` §8). Both rows pass now. The third, `n2_self_proxy_ce132_all_peers`,
was read the same way at the time — the node had closed the connection to that peer, so
there was nothing there to reach (§29, §30). That half is right and the conclusion drawn
from it was wrong: §76 shows the close explains why the broadcast failed and not why it was
never retried, which `simple.md:305-337` gives the node until half-way through the lottery
to do. It is an N2 defect after all.

All three were one blind spot: a refusal the harness could not read. It is now read once,
by the Soft row `rejection_keeps_the_connection`, which reports every connection the node
closed in the node's own words — twenty-two times in `ce147-root-2`.

The count moves between runs: the window length sets the ceiling and the lottery sets the
rest. `sessions/ce145-recv-3` is the largest run so far at 675 rows over 300 s, and that is
a ceiling rather than a baseline -- `ce147-req-1`, with two more checks in it, came in at
665.

- **N0 connectivity and sync**: 24 HARD PASS, one hard failure — real TLS 1.3 mutual handshake, Ed25519 cert +
  SAN, ALPN `jamnp-s/1/…` with a mismatched ALPN refused, preferred-initiator split, 21 `/builder`
  connections accepted, UP 0 handshake with genesis Final, and the node's own CE 128 and CE 129
  replies graded. One hard finding: `ce129_boundary_parent_before_child`. The lane also grades
  what becomes of the connections themselves: `rejection_keeps_the_connection` (Soft) reports
  every connection the node closed, with the code and reason it closed with.
- **N1 authoring**: the node authors, the harness imports and grades each block — parent,
  seal, prior and posterior state roots. No hard findings in the latest runs.
- **N2 Safrole tickets**: the node accepts the emulator's tickets, runs its own lottery and
  distributes to proxies; proofs, target epochs, attempt ranges, per-epoch caps, proxy
  routing, inclusion and the six deliberately-broken tickets are all graded. One hard
  finding: a ticket for an epoch past the node's horizon is rejected but the stream is not
  reset (`n2_unknown_epoch_reset_observed`). Beside it, softly, a ticket the node will not
  take costs the whole connection rather than its own stream
  (`n2_refusal_keeps_the_connection`, §45; deliberate, and the node says so) -- the two
  together are the lane asking what the node does with a bad ticket and then what the
  refusal cost. The proxy-forwarding duty
  (`n2_proxy_duty_forwarded`) passes — four times in `unitB-9`. Two soft rows there:
  the node refuses a bad-proof ticket (`invalid ticket signature` in its own log) without
  resetting the stream either, which is the same defect in a second place
  (`n2_proxy_duty_bad_proof_ignored`); and the stopping rule
  (`n2_forward_stops_at_finality`) reports itself unexercised, because polkajam sends each
  ticket to each peer exactly once and so never had a forward to stop.
  That "exactly once" is the defect §76 names: a broadcast the node cannot deliver because
  the peer is momentarily unreachable is abandoned rather than re-sent.
  `n2_self_proxy_ce132_all_peers` failed in earlier runs with one ticket short of one
  peer -- the peer whose connection the node had closed (§29, §30, §76) -- and passes
  every block in the latest run.
- **N3 guaranteeing**: the node takes the harness's work packages over CE 133 and CE 146,
  shares each with both co-guarantors over CE 134 with the right segments-root mappings,
  and distributes a correctly-signed report over CE 135 that it then includes. Four
  deliberately-broken CE 133 submissions and one over CE 146 are each graded by their own
  rule, since two of them ask for a reset and two for silence. One hard row fails: §4's
  CE 146 oversize row. The other three that used to fail here were the harness's own —
  §4's CE 133 row and §8's extrinsic mismatch were refusals delivered at the connection
  that the lane could not read, and §5 was a bundle anchored past the node's recent
  window.
- **N4 availability**: the node serves CE 137, CE 138 and CE 139/140 with justifications
  that verify against the engine, declines CE 148 (which the spec permits, and the row
  records as Soft), and its CE 141 assurances are graded well-formed, correctly aimed, and
  to inclusion. Its one hard row is §22's `n4_ce141_invalid_assurance_cost_a_block`, which
  reports only when a false assurance actually costs the node a slot and so appears in some
  runs and not others — what the node does to its own authoring, not to the protocol.
  `n4_ce148_answered` reads Soft: declining CE 148 is permitted.
- **N5 auditing**: the node announces its audit intentions over CE 144 — to every auditor,
  once per report, only for blocks that obliged it, and for exactly the `(core, report)`
  pairs its own Bandersnatch key makes it responsible for, which the harness *computes*
  rather than infers from the node's traffic. Over CE 147 it serves the bundle an auditor
  asks for, and the bytes it serves erasure-code to exactly the root they were asked for —
  the row that checks rather than counts, and the reason the lane exists (§50). It also
  refuses a root no guarantor produced. Over CE 145 it publishes the judgment its
  announcement promised: for every report the run required an audit of and no other, to
  every auditor, declaring its own validator index, under a signature the harness verifies
  outright against the node's Ed25519 key. One hard row fails: the announcements are
  in polkajam's superseded wire shape (§32), which the lane reports as a single row and
  otherwise keeps out of the duty rows — the judgments are in the pinned spec's shape, and
  the judgment rows read what the run required rather than what an announcement declared, so
  the divergence reaches neither (§51). On the **receive** side the harness publishes
  negative judgments of its own: one about a report the node holds, which the node should
  forward past the peer that sent it, and one about a report the harness guaranteed and
  **withheld**, which it should ask that peer for over CE 136, then ask a guarantor for the
  bundle of over CE 147, then audit and publish its own judgment about — all three of
  `simple.md:800-806`'s duties and CE 147's request side (§55). A further row grades the
  frame itself, because the node refuses every negative judgment the spec's shape produces
  and the duty rows would otherwise report a refusal as inaction (§52, §53).
- Runner exits 1 (correct — hard failures exist).

**Most hard failures the harness has ever reported against this node were its own.** In N0
to N2, five were found and closed, and they are one defect in five shapes: *the harness
grading the node against its own intentions rather than against what happened on the wire.*

- Ticket delivery ran on slot arithmetic with no readiness gate, so the first batch went out
  while the node was still finalizing the chain it had just been seeded. polkajam refused those
  tickets — `Error processing incoming ticket: finality lagging` — and the harness then graded
  it for not forwarding or including them. The sender now holds each ticket until the node's
  advertised finalized head is in the current epoch, and withholds one it cannot accept in
  time. `finality lagging` has not appeared in a run since.
- The lanes read the *plan* rather than the deliveries, so a ticket the emulator withheld was
  still demanded of the node. A ticket that never went out is now *not exercised*, not a failure.
- N1 demanded inclusion of the unknown-epoch probe — the one ticket the node is required to
  refuse.
- Each peer's plan was delivered out of slot order, so the ticket proxied to the NUT sat
  behind a broadcast scheduled several slots later and arrived past any forwarding window.
- **The CE 131/132 decoder rejected any ticket attempt above 1.** Under tiny a validator makes
  four attempts, so every ticket numbered 2 or 3 failed to decode and was dropped silently —
  a frame that will not decode is skipped, not reported. The node had sent it, the harness
  never saw it, and the lane recorded that the node had not sent it. This is what
  `n2_proxy_duty_forwarded` had been failing on all along: in `sessions/fwd-2` the node
  forwarded its one proxied ticket to all five validators one slot after receiving it and was
  graded as reaching none of them. A range the protocol parameters set does not belong in a
  decoder; the N2 lane judges it as `n2_gen_attempt_in_range`, where an out-of-range attempt is
  a reportable failure instead of an invisible one.

**A single run is not a baseline.** Check counts range from 82 to 278 across runs — the window
length sets the ceiling and the lottery sets the rest, since which slots the node wins and when
a proxied ticket arrives decide which rules can be demanded at all.
The run now waits for the node to be able to accept tickets before laying the plan out, and
trades a lottery it cannot exercise the proxy duty in for the next one, which makes the spread
narrower — but it does not remove it. Grade a client over several runs, read the soft
"not exercised" rows as coverage gaps rather than passes, and check a hard failure against the
node's own log before reporting it upstream.

**On reading the lanes.** Every check asserts what the *node* does. Several used to be recorded by
the emulator's own serve path — the harness answering the node, then entering a pass for itself —
so they could not fail; the CE 128 and CE 129 rows are now driven by requests the emulator makes
and graded on the replies (`m2-emu/src/sync_probe.rs`). A check that could only ever pass is worse
than a missing one, so findings carry the values that disagreed.

The same audit over N1 and N2 found the defect in five more shapes, every one of which made a
conforming node look wrong or a wrong one look conforming. Tickets were sealed against entropy
buffer entry 1 where a node checks entry 2, so **every ticket the emulator ever offered was
rejected** — invisible because the two entries agree whenever an epoch boundary happens to fall
between proving and delivery, which a genesis anchored 28 epochs in the past made likely. That
anchor was itself a defect: it was computed before the tiny protocol parameters were applied, so
it divided by an epoch period of 600 instead of 12. Tickets were also proved against the chain
*before* it was seeded, carrying genesis entropy; the node's own tickets were charged as tickets
nobody delivered, though a validator's own tickets belong in its own block; one block was asked to
carry every valid ticket of the epoch against a cap of three; and inclusion was judged on the
newest block even when it fell outside the epoch those tickets could be submitted in.

Where a rule genuinely was not exercised the harness now says so rather than passing: a ticket
that arrived too late in the lottery to demand a forward, an epoch with no NUT block to judge, and
a proof for an epoch the harness holds no context for are reported as soft "not exercised" rows.

The N2 lane had the same fault in a different form. It told a proxied ticket from a self-proxied
one by the peer index a frame arrived at, in a space where the node's own index never appears —
making two checks unfailable — while requiring frames from a peer the run never emulates, making
two others unpassable. The lane now reads CE 131 from CE 132 off the stream kind, takes the
emulated set from the run, counts tickets rather than frames, and derives the epoch a ticket must
name from the moment it was sent rather than pinning one for the whole run. Three further rules
are reported as **not exercised** rather than passed when a run cannot reach them: a proof for an
epoch the harness holds no ring for, a proxied ticket delivered too late in the lottery for any
forwarding window, and an unknown-epoch probe that was never scheduled.

## Dependency wiring

The workspace takes three polkajam crates **from crates.io**, at the version
the pinned revision carries, in the root `Cargo.toml` (DESIGN.md §8):
`jam-types` and `jam-std-common` for the types and codecs the harness reads
the wire with, and `jam-bootstrap-service-common` for the payload shape the
dev chain spec's bootstrap service reads -- a work item that exports or imports
segments is an encoded `Instructions` addressed to it. It does not take
`jam-node`: `cargo tree -i jam-node` finds nothing here, because the engine
runs out of process. Nothing from polkajam is vendored into this
repository.

These were git dependencies on the pinned commit until 2026-12-02. polkajam
publishes from a moving trunk, so a version number does not identify a
revision: the published 0.1.29 never matched the 0.1.29 the pin once claimed
(`ServiceActivityRecord` had `provided_count: u16` there and `u32` here, in a
struct that derives `Encode`, so a harness built against one and an oracle
built against the other would disagree about bytes in the state a lane
diffs), and for a while nothing at the pin's version was published at all.
polkajam published 0.2.0 on 2026-12-02 and it diffs clean against the pin,
source file for source file.

**The version is still not the guarantee**, and the build does not treat it
as one. `prepare-nut.sh` diffs the published sources against the checkout on
every prepare and refuses to build if they differ; findings.md §6 has the
four runs of that check and what each found.

The reference oracle (`oracle/`) is **outside the workspace** and keeps its
git pin, permanently: it needs `jam_node::hazmat`, and `jam-node` is not
published -- crates.io has the name at 0.0.0, a single `main.rs` printing
"Hello, world!". `prepare-nut.sh` reads the revision from the workspace
`Cargo.toml`, which has declared it since the three published crates went
back to git dependencies at the pin (§6.1), and refuses to build unless each
of them matches that revision's code, file for file. The oracle's manifest
was the declarer until 2026-12-09; it is held to the same value while it is
here, but it is no longer the thing that states it, so the oracle can be
moved without the pin losing its anchor. (Two guards ago it looked for `jam-node` in the workspace
manifest, which has never had one, so it read an empty string and could not
fire; the guard after that compared revision strings, which the workspace
stopped having.) The one that would drift quietly is
`jam-bootstrap-service-common`: the other two decode the node's own bytes
and would fail loudly, while a drifted payload shape encodes an instruction
the running service misreads, with every row still green. It produces both
binaries, from one revision, so the node under test and the engine that
grades it are the same build:

```sh
./scripts/prepare-nut.sh        # third_party/bin/{polkajam,m2-oracle}
export PATH="$PWD/third_party/bin:$PATH"
```

Being outside the workspace also means `cargo check --workspace` does not
compile it. On a re-pin, check the seventh crate by hand before trusting a
green workspace, or the first sign that the oracle's source no longer builds
is `prepare-nut.sh` failing partway through a ten-minute node build --
surfacing as tests failing against an oracle binary still built from the old
pin, which reads like the re-pin broke the thing those tests cover
(`findings.md` §44):

```sh
cargo check --workspace --all-targets
cargo check --manifest-path oracle/Cargo.toml
```

Two trees also mean two lockfiles, and both ask for `jam-codec` -- the codec
on the socket between them -- by a caret requirement. They resolved
differently once, and the harness ended up accepting a non-canonical length
the node under test rejects, with no error anywhere (`findings.md` §7). The
handshake now carries a probe of what each side's own codec does, and the
client refuses an oracle whose answers differ, naming the input they
disagree about.

`third_party/` is gitignored. The harness's own networking (`jamnp-s`) is an
independent implementation.

**Re-pinning policy.** Upstream HEAD has broken this workspace three times in
four weeks, so the revision moves deliberately: at most once per milestone, in
a commit of its own, recording what changed in the genesis writer
(`chainspec.rs`, `chain/exec/the_state.rs`) and the `hazmat` export list, with
a regenerated spec diffed against the old one. `POLKAJAM_REV` overrides the
revision for a one-off comparison and warns that the oracle no longer matches.

No patches are applied to the NUT. The ALPN patch this repository used to carry
(`jamnp-s/0` → `/1`) is obsolete: upstream carries `JAMNP_VERSION = 1` itself.
polkavm's generic sandbox is a one-line feature flip in the script, behind
`POLKAJAM_GENERIC_SANDBOX=1`, for hosts that deny unprivileged `userfaultfd`;
run the NUT with `POLKAVM_SANDBOX=generic` when it is enabled. The library
dependency needs neither, because the harness never runs polkajam's networking
and pins `PvmBackend::Interpreter`.

## Roadmap status (DESIGN §13)

| Phase | Content | Status |
|---|---|---|
| P0 | `jamnp-s`, runner skeleton, N0 | ✅ implemented |
| P1 | `m2-reference` (now an oracle client), N1 authoring, N2 tickets | ✅ implemented |
| P2 | N3 guaranteeing, N4 availability | ✅ implemented — graded by name (`--lanes n0,n1,n2,n3,n4`), not by default; see below |
| P3 | N5 auditing/disputes, N6 preimages | ◑ — **N6 implemented** 2026-11-20 and passing against polkajam. **N5 part-built** 2026-12-03/04 after a ten-day park: the CE 144 announce duty, the CE 147 serve duty and the CE 145 judgment are graded against the formats polkajam actually sends, with CE 144's divergence from the pinned spec reported by one row of its own rather than failing the duty rows (`findings.md` §32, §51). Unbuilt and unreachable rather than unstarted: the later-tranche rows (§48). CE 145's receive side built 2026-12-08 and completed 2026-12-09: all three of `simple.md:800-806`'s duties graded, together with **CE 147's request side** — which §50 had filed as unreachable and which the emulator was in fact *resetting*, having no arm for it in the stream dispatch (§55). The run now guarantees a report and deliberately withholds it, which is what makes the fetch duty hard. The first run with the receive side found the node cannot receive a negative judgment at all (§53). Disputes not started |
| P4 | N7 adversarial, index rotation, IPv6, web UI | ◑ — **N7 as far as it goes** 2026-11-25: six of DESIGN §11 N7's nine rows built, including index rotation (`findings.md` §34–37, §39). The other three are **blocked, not unstarted** — §38 and §40. IPv6 and the web UI not started |

**Why N3 and N4 are not in the default lane set.** A check nobody has seen
fail is a check nobody knows is a check. Every N4 check is now held to that
bar: `m2-sim/tests/n4_sim_it.rs` drives eleven faults through a simulated
guarantor for the serve and assurance rows, and
`m2-sim/tests/n4_inclusion_sim_it.rs` drives two more through a node that
mishandles the assurances it is sent. Writing the second found both of
`n4_ce141_inclusion`'s rows asking for the wrong block (`findings.md` §14).
N3's submission rows are now held to it too, by
`m2-sim/tests/n3_sim_it.rs`: a guarantor that refuses every package, one
that takes a package over its protocol's size cap, and one that shares with
a single co-guarantor each fail their own row, over CE 133 and CE 146 alike.
CE 148 is written and proven too, in N4 rather than N3: it asks by a
segments root the node exported, so it rides the same mid-run plan the rest
of availability does. CE 135 is proven at both ends:
`m2-sim/tests/n3_ce135_sim_it.rs` drives five faults through a guarantor
that distributes wrongly, and `m2-sim/tests/n3_ce135_inclusion_sim_it.rs`
drives one through a node that drops a report distributed to it. The
inclusion row had never fired against a *real* node until 2026-12-09, for a
harness reason and not a node one; it has since both failed and passed
against polkajam (§54).

CE 134 receive is proven too, by `m2-sim/tests/n3_ce134_sim_it.rs`: the
simulated node now refines a bundle it is sent and answers with the
report's hash, and three faults -- refusing a well-formed share, naming the
wrong hash, and taking a share coded for the wrong validator count -- each
cost their own row.

**Why N7 is opt-in, and what it found.** N7 is the only lane that sends the
node streams no conforming peer would send, so a run that did not ask for it
is not provoked at all. Each provocation uses a connection of its own, which
keeps the fallout off other lanes — measured, not assumed: `--lanes n0` and
`--lanes n0,n7` give identical results. The kill-and-restart row is gated
further, to runs where N7 is the only lane, because killing the node
mid-window destroys every other lane's subject.

Against polkajam it found that the node **already has the graceful path** —
an unassigned stream kind inside the CE span, and a stream held silent for
30 s, are both answered with a stream reset that leaves the connection
usable — while three other paths (a kind outside the span, a short message,
trailing bytes) close the whole connection. That narrows `findings.md` §30
from "the node closes connections" to one branch handling the unknown well
and three others treating a malformed stream as a connection-level offence.
Those rows are **soft**, and polkajam's 2026-11-25 answer says they must
stay that way: closing the connection on a malformed message is intended,
for DoS reasons, and tolerating an unassigned stream kind is a deliberate
forward-compatibility exception rather than an inconsistency. The NP
defines what a reset *means* but nowhere requires one over a connection
close; §34 records why grading these hard would fail a node on a rule
nobody wrote, and §30 and §35 record the answer that confirms it.

**Every row a node can cause in N3 and N4 has now been seen to fail.** The
last one that could not be reached was the CE 134 mapping row, and getting
to it found the row itself was wrong: it asked that the mappings name the
package being *shared*, when they name the package it *imports from*
(`findings.md` §27). It is now `n3_ce134_maps_the_imported_package`, the
run submits a package that imports a segment from an earlier one, and
`m2-sim/tests/n3_ce134_mappings_sim_it.rs` passes the honest pair and fails
three ways of getting it wrong -- including no mappings at all, which is the
case the old gate made unreportable.

**And every one of them has now been put to the real node.** The three
segment protocols were the last that had never been: until the harness
could build a package that *exports*, a run asked nothing over CE 139, CE
140 or CE 148 and all three reported themselves unexercised — truthfully,
and in a way that reads on a green report exactly like a node that
answered (`findings.md` §17). The dev bootstrap service turned out never to
have been the blocker, only unexplored. Opening that door immediately found
§26: the CE 140 justification check had been comparing each proof against
the size of the *request* rather than the tree it proves against, which no
simulated node could have caught, because the test held exactly as many
segments as it asked for.

**N5 is held to the same bar.** `m2-sim/tests/n5_sim_it.rs` drives a
simulated auditor through the announce *and* judgment rows — the same
stand-in does both, because a judgment is the conclusion of an announcement
and a node that announced an audit it never finished has to be catchable —
and `m2-sim/tests/n5_ce147_sim_it.rs` through the bundle rows: a guarantor
that refuses a bundle it holds, one that serves other bytes, one that serves
half of them, and one that answers for any root at all. Each costs exactly one
row, which is the property worth testing — a fault that breaks two rows is a
lane that can no longer say which defect it found, and the fourth of those
faults found exactly that defect in the root check while it was being
written.

The judgment faults add a claim the other lanes do not make: two of them are
asserted to be *independent*. A judgment declaring another validator's index
must fail the signer row and leave the signature row passing, and one signed
under the wrong verdict's context must do the reverse. The validator index is
outside the signature, so a harness that verified against the key a judgment
declares would collapse the two and report a mislabelled judgment as a badly
signed one (§51).

The same stand-in now also *receives*, and it runs the whole chain: it forwards
a negative judgment about a report it holds, asks the publisher for one it does
not, asks a guarantor for that report's bundle, and publishes its own judgment
about it. Seven faults, and the sharpest are near-misses the rows exist to
catch — a node that echoes the judgment back to whoever sent it has moved bytes
and informed nobody; one that asks a validator that never claimed to have the
report has ignored the half of `simple.md:495-496` that says whom to query
first; and one that obtains the report and then asks nobody for the bundle
looks, on every other row, exactly like a node that was never told anything.
The honest-node assertion checks all five receive rows were *exercised* before
checking they passed: they depend on the harness having published a judgment at
all, and a probe that never fired would leave them reporting themselves
unexercised, which reads like a pass in a list of greens and is not one (§52).
That assertion is also what caught the two rows contradicting each other on the
first honest run — a node obeying `:805-806` judges a report no block obliged
it to audit, which `n5_judged_a_report_it_owed` failed it for until the
exception its own doc had predicted went in (§55).

So the coverage reason for keeping N3 and N4 out of the default set is
gone twice over, and what is left is a judgement rather than a gap:
`n3_ce133_oversized_refused` and `n3_ce146_oversized_refused` are Hard
against a reading of `simple.md` that §4 records as unsettled, and making
these lanes default would fail a third-party node on a **should**. They stay
opt-in, and polkajam's 2026-11-25 answer does not change that. It confirms
the node should reject on both protocols — which makes the failing row a
real defect — but it is an answer about that node's intent, *"it's up to
the implementation, but"*, and not about what the protocol requires. A
third-party node that accepts an over-cap package on both has still not
been shown to violate anything.

**N4's assurance rows have now been answered by a real node.** As of
2026-11-18 a live run grades `n4_ce141_well_formed`,
`n4_ce141_bits_have_reports` and both inclusion rows —
`n4_ce141_valid_assurance_included` and
`n4_ce141_invalid_assurance_excluded` — against polkajam, and it passes all
four. Getting there took seven runs and six harness fixes
(`findings.md` §19 to §25): until then no live run had ever
engaged a core, so the node never sent an assurance and the rows reported
themselves *not exercised* — which on a green report reads exactly like a
node that did nothing. §21's second half then closed too: the engaged cores
are read per slot rather than fixed when the plan is written. What is left
is on the node's side, written up as `findings.md` §22: a peer that sends
one signature-valid, anchor-valid assurance claiming a core that carries no
report costs the node **every** authoring slot it owns until that peer
stops. polkajam refuses to author at all rather than dropping the
assurance, though it already holds the filter that would drop it — which is
what polkajam PR
[#1420](https://github.com/paritytech/polkajam/pull/1420) has it run on
every block. **That PR merged to upstream main on 2026-12-04 as
`dfb0c6c15`**, and the harness re-pinned to it on 2026-12-09 and has
moved on to `2e592f89b`, `c14dc9449`, `59f84d643` and `952ee844b` since — so the
behaviour above is what a node *before* that commit does, and the three
`n4_ce141_invalid_assurance_cost_a_block` rows in runs up to and including
`ce135-incl-1` are measuring a fixed defect against the old pin.

**The pin is on upstream main.** `polkajam.pin` declares it, and
`oracle/Cargo.toml` restates it until `oracle/` goes: polkajam `952ee844b`
(`polkajam 0.2.0`, GP 0.8.1) as of 2026-12-27, which exports four things the
harness cannot do without.
`hazmat::availability::our_shard_index` and `availability_shard_indices`
are the rotation that says which shard index a validator holds of a core,
without which the two fetch rows can say the node asked a guarantor but not
which shard it asked for (`findings.md` §64).
`hazmat::merkle` is what checks and builds a CE 137 justification —
`merkle_root` to check one, `merkle_proofs` and `pack_erasure_tree_entry` to
build one, which is what lets a simulated node serve shards at all — and
`cd_proof_root_ph`, without which a CE 148 import proof cannot be checked by
anything outside the node crate. `AuthoringHarness::submit_assurance` is
what lets a simulated node carry an assurance it *received*, without which
the CE 141 inclusion rows cannot be shown to fail. See `findings.md` §9,
§14, §16 and §64.

Those exports reached main as polkajam#1401, squash-merged to `d92cadd30`
(2026-11-18), and the pin moved there on 2026-11-19 — so the harness no
longer depends on an unmerged branch. It moved on again on 2026-11-30, to
`1e11eedfc` (GP 0.8.1, polkajam#1259), three commits further along the same
main. That bump cost three ports and one test fixture: `ring_vrf::RingContext`
is gone, split into free `ring_vrf::prover`/`commitment` functions and a
`RingCommitment::verifier` method; `AvailabilityAssurance` no longer carries
its anchor, because an assurances extrinsic is only valid anchored at the
block's parent and the item had no use for its own copy; and the new ring-VRF
outputs reroll every ticket id, which broke a test that had chosen an index
and an epoch where the node proxied its own tickets (`findings.md` §43, §44). Because it was a squash, the old pin
`b1ea8aca4` is not an ancestor of main and the move was to a different
commit rather than a fast-forward. Two other commits came with it: #1382
threads a chaos controller through the CE 133/134/146 receive path (gated
off in an ordinary run), and #1404 fixes an STF divergence, which is the
kind of thing that moves an N1 state diff without anyone intending it.
Neither moved a verdict — `sessions/repin-1` reports the same hard failures
as the run before, row for row.

Iterate-later items: full 2-epoch observation + epoch-boundary alignment of the ticket window;
independent (non-`import_block`) seal/entropy VRF re-verification; full M1-style keyvals diff on
state-root mismatch; emulator↔emulator links; `polkajam-fuzz` reuse for N3+ (provisioners still
private).

References:
- JAM prize: https://jam.web3.foundation/
- JAMNP-S spec: https://github.com/zdave-parity/jam-np (`simple.md`). Every `simple.md:NNN`
  in this repository refers to **0657635** (2026-11-16), re-pinned from aa0e2b8 on
  2026-12-02; `findings.md` §49 says what that errata pass changed, and §28 what the
  a96dc6b-to-aa0e2b8 re-pin on 2026-11-20 cost.
- Graypaper: https://graypaper.com/
- M1 conformance (fuzz-proto, reports): https://github.com/davxy/jam-conformance
