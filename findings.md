# Open findings

Things the harness has measured but not settled. Each entry says what was
observed, what it is not, and what would close it.

---

## 1. The reference chain never finalized, so its epoch view froze — CLOSED 2026-11-17

**Status:** root cause found and fixed. Opened 2026-11-11 as "two core
assignments, reading different entropy entries", which was wrong; what it
recorded was a symptom. The correction is below.

**What this was recorded as.** That polkajam computes the core assignment two
ways and they disagree — `storage.core_assignments_for(slot)` shuffling with
entropy entry 2 while the cached `EpochInfo::core_assignments(slot)` uses
entry 1 — measured against a live node as:

```
cached ee155ace9c402920  best-block[1] ee155ace9c402920
                         best-block[2] bb30a42c1e62f0af
```

**What it actually was.** `current_and_next_epochs` reads a cache that
polkajam writes in exactly one place: the finalization path
(`chain/mod.rs:1175`, "Publish the new finalized head"). Finality in dummy
mode is driven by `finality::dummy_run`, an async worker the **node** spawns
(`node/mod.rs:377`). `AuthoringHarness::new` builds a `JamChain` and spawns
nothing, so a harness session finalized once — at genesis — and never again.

The cached view was not lagging. It was **frozen at genesis for the whole
run**, while the head walked away from it. Authoring a `tiny` chain across
two boundaries, with no node involved at all:

```
period 12, genesis slot 0
slot  1 (epoch 0) cached_idx 0 state_idx 0 | cached ee155ace9c402920 entry1 ee155ace9c402920 entry2 bb30a42c1e62f0af
slot 12 (epoch 1) cached_idx 0 state_idx 1 | cached ee155ace9c402920 entry1 c782837d5e696d6c entry2 ee155ace9c402920
slot 24 (epoch 2) cached_idx 0 state_idx 2 | cached ee155ace9c402920 entry1 0c4e24ca0c0d8e0f entry2 c782837d5e696d6c
```

The first line reproduces the original measurement byte for byte. `cached`
never changes; the entries rotate past it. It equals entry 1 at slot 1, entry
**2** at slot 12 and neither at slot 24 — so "the cached view reads entry 1"
was a coincidence of *when* the measurement was taken, not a rule.

**Why the stale-cache hypothesis was wrongly refuted.** The finding said the
cache was not stale because "the cached epoch index matched the best-block
state epoch exactly (815264 against 815264)". Those indices agree for as long
as the run is still inside the genesis epoch, which is where that measurement
was taken — a frozen cache and a healthy one are indistinguishable there. The
test could not have told the two apart.

**Why the lane went quiet.** The epoch view answers only for the cached epoch
and the one after it. With the cache stuck at genesis, every slot more than
one epoch out resolved to nothing, so `submission_slot_for` found no slot and
N3 reported all four rows unexercised. `wait_for_the_epoch_view_to_catch_up`
made it worse: it waited up to half the observation window for a cache that
could never move, and the head drifted further away while it waited.

**The fix.** `advance_finality` in the oracle, called after authoring and
after a successful import. Not `dummy_run`'s rule of one slot behind the head:
the harness is asked to import blocks a node announced late, a block older
than the finalized head cannot be imported at all, and at a one-slot lag a
block two slots late is refused — which turned a late announcement into a
harness-side failure on `n1_header_seal_import_ok`, a row about whether the
block is well formed. It finalizes the *earliest block still in the head's
epoch*, the least that moves the epoch index, leaving the rest of the epoch
open to import; and it skips the head, so a fresh boundary does not leave
zero headroom.

**Measured after the fix**, on a live run:

```
[assignment] entropy: cached ee155ace9c402920  best-block[1] 4f739a0703289dcc
             best-block[2] ee155ace9c402920  -> cached matches entry 2 (the on-chain rule)
[assignment] cached epoch view 822125, best-block state epoch 822125
[assignment] slot 9865512 core 0: storage Ok(Some([2, 3, 4])) epoch Ok(Some([2, 3, 4]))
[assignment] slot 9865512 core 1: storage Ok(Some([0, 1, 5])) epoch Ok(Some([0, 1, 5]))
```

**The two views agree, on both cores.** There is no divergence to choose
between, so the three questions this finding left open — which view is
authoritative, whether a guarantee over the cached cohort can be included,
whether the harness should grade against the on-chain rule — do not arise.
Nor was there anything to raise upstream: the defect was ours.

N3 went from four unexercised rows to eleven running, nine of them passing.

**Pinned by** `the_cached_epoch_view_follows_the_chain` in `m2-reference`,
which authors across two boundaries and asserts the cached view has moved off
genesis and sits within one epoch of the head.

**One caution.** In the run above the cached entropy also equals entry 2, but
the chain was only a few epochs old and entry 2 may still hold genesis
entropy at that age. The cohorts agreeing is the direct evidence; the entropy
line is consistent with it rather than independent proof.

## 2. A distributed report is never included — CLOSED 2026-11-12

**Status:** closed. Every cause was the harness's; the node was right each
time, and said so in its own words once asked at debug level.

Hypothesis 1, that a report needs its bundle available first, is **wrong**.
`receive_guarantee` calls `distribution.prefetch_shard(&guarantee)` with the
comment "optimistically start downloading our availability shard before the
report is seen on chain", and then notes the guarantee into the table.
Availability is fetched after inclusion, never required before it.

What was actually wrong was four things, each hidden behind the one in front
of it. Running the node with
`RUST_LOG=jam_node::chain::guarantors=debug` is what made them visible: the
discard paths in `receive_guarantee` return `Ok(())`, so a rejected report
looks like a clean stream on the wire and says nothing at INFO.

1. **`Invalid guarantee: Wrong core assignment`.** The guarantee was composed
   by `try_compose_guarantee`, which signs over the storage view of the
   assignment, while the node checks the signers against its own. The same
   split as finding 1, and the same fix as the CE 134 answer: sign per
   validator over the epoch view's cohort.
2. **`Invalid guarantee: No signature from peer …`.** A node validates a
   received guarantee against the peer that sent it, so the sender has to be
   one of the signers. The distribution went out on whichever connection
   claimed the plan. It now goes out on the connection to a validator that
   signed.
3. **`Wrong core assignment` again.** The guarantee declared the slot it was
   composed in while being signed by the cohort of the slot it was aimed at.
   A node derives the expected signers from the declared slot, so both halves
   being individually right is not enough -- they have to name one slot.
4. **The submission refused with `Unwanted`.** The submitted package and the
   distributed report were built from the same empty work item, so they were
   the same package. While the guarantee was still being rejected this was
   invisible; once it was accepted the node noted the report and refused the
   CE 133 submission of that package as already reported. `Unwanted` covers a
   duplicate as well as a bad anchor, which is why it read like an anchor
   problem. The distributed report now carries a distinguishing payload.

With those four fixed, a run reached all 30 rows and exit 0 -- the first time
the inclusion row has ever passed.

**It is not yet reproducible.** The very next run scored 14, the node having
opened CE 134 to one co-guarantor instead of two. That is finding 1's
signature, not this one's: the submission had landed on the *first slot* of
the new epoch, one slot after the head, and the node's cached epoch view
rotates on finalization, which trails. At the boundary itself it is still
shuffling by the old epoch's entropy however much the two views agree on
paper. Aiming a few slots into the epoch rather than at its edge was tried as a
widening of that margin. **Measured over five consecutive runs, it is a
regression:** every one scored zero passes, in two distinct ways.

- Two runs produced no plan at all -- "no slot at or after N leaves 2 slots
  of its rotation". Aiming `epoch + 3` puts the target beyond what the cached
  epoch view can answer for: it holds only the current epoch and the next,
  and when finality lags the cached index trails the head, so the slot lands
  two epochs out and resolves to nothing.
- Three runs had the submission refused with `Unwanted`. The aim was about
  fourteen slots past the head and the package is built at plan time, so its
  anchor had aged out of recent history.

That second result does put a bound on the anchor window this file has twice
said was unestablished: about eleven slots ahead is accepted, about fourteen
is not. The settle is back to zero, and the bound was the useful part: the package is
now built two slots before its submission rather than when the run is
planned, which puts the anchor inside both limits.

**Measured over three consecutive runs: two scored 30 of 30 with exit 0, and
the third exercised nothing.** That third is finding 1 again -- the cached
epoch view had fallen more than one epoch behind the head, so the submission
slot resolved to neither the cached epoch nor the next and no plan was made.
It reported the rule unexercised rather than failing the node, which is the
right outcome for a question the harness could not pose, but it is still
finding 1 setting the ceiling on how often this lane can run at all.

So finding 2's chain is closed and finding 1 is what remains between this
lane and a deterministic pass.

---

## 3. The inclusion row fails when the submission waits a long time — CLOSED 2026-11-12

**Status:** closed. The node named the cause and the fix follows from it.

The outcome used to be predictable from the chain's phase within the epoch at
plan time. Ten consecutive runs separated totally:

| epoch phase at plan | slots waited | outcome |
|---------------------|--------------|---------|
| 5, 3, 3, 2, 1 | 7 to 11 | inclusion row FAILS, all five |
| 10, 9, 8, 7 | 2 to 5 | clean 30 of 30, all four |

The lane aims at the next epoch, so planning early in an epoch means waiting
most of one. Long waits failed.

**The node's words, from one instrumented run at phase 3:**

```
Discarded guarantee: Invalid guarantee: anchor is not recent
```

The stale thing is the report's *refine-context anchor*, not the guarantee's
slot. The report was composed when the run was planned and distributed seven
to eleven slots later, by which time its anchor had aged out of the node's
recent history.

**The fix is two constraints held at once**, which is why three earlier
attempts failed:

- Compose a short lead before the distribution, so the anchor is fresh.
  Composing at plan time leaves it stale; composing against the very head
  makes the guarantee name a slot the reference has reached and the node has
  not.
- Pass the *distribution* slot for the cohort and the declared slot, not the
  compose slot. The lane aims at phase 0, so two slots before the target is
  the previous epoch with a different cohort entirely -- a lead alone
  silently swaps one rejection for another.

Earlier attempts moved the declared slot and never the anchor, or moved both
together. They are stashed as `n3-send-time-build` and
`n3-report-send-time-compose`.

**Measured after the fix:** four consecutive runs clean at phases 8, 7, 5 and
5. Phase 5 is inside the old failing band, where every run had failed.

Phase 1, the deepest part of that band, has since come back clean twice,
which closes the sampling gap this entry was left with.

---

## 4. The node applies the work-package size cap on CE 133 and not on CE 146 — CLOSED 2026-11-25

**Status:** closed 2026-11-25, a **confirmed node defect**. Answered by
polkajam in issue #36: *"I mean it's up to the implementation but PolkaJam
should be rejecting oversized packages in both cases. If it isn't then that
is a bug."* The row is right, its severity is right, and the hedge it has
been carrying in three documents is removed.

Opened 2026-11-15 as "the node accepts a CE 133 first message over
the size cap". Rewritten 2026-11-20, when §8's investigation showed the
node had been enforcing that cap all along and the harness could not see
the refusal.

**What was wrong.** This finding said:

> polkajam reads its first message with `read_decoded`, which caps at the
> type's `max_encoded_len`, and a `WorkPackage`'s is far above 200 KiB — so
> it is enforcing a different limit, not no limit.

`WorkPackageWithCore` has a hand-written bound, not a derived one
(`chain/guarantors/protocol.rs:29-33`):

```rust
impl MaxEncodedLen for WorkPackageWithCore {
    fn max_encoded_len() -> usize {
        CoreIndex::max_encoded_len() + SANE_MAX_PACKAGE_SIZE
    }
}
```

`SANE_MAX_PACKAGE_SIZE` is `200 * 1024`, so the bound is **204,802** — the
spec's `2 + (200 * 1024)`, to the byte. The node refuses an over-cap CE 133
first message, and says so in the words of the rule
(`sessions/ce133-1`, the node's own `peer-misbehaved` log):

```
Message size 205071 outside expected range 0..=204802
```

It refuses by closing the connection, which is what the lane could not read
and reported as acceptance — §8, in full. **The impl is byte-identical at
`b1ea8aca4`**, the pin this finding was measured against, so this was a
misreading when it was written and not a change in the node since.

**What is left, and it is sharper than what it replaces.** The same run
put 205,069 bytes on CE 146's work-package message against its 204,800-byte
cap. The node accepted it: no refusal, no misbehaviour logged, nothing. The
honest CE 146 submission in the same run was taken and shared with both
co-guarantors, so the protocol works and this is the cap alone.

The two protocols reach the package through different types:

| | first message | read as | bound |
|---|---|---|---|
| CE 133 | `Core Index ++ Work-Package` | `WorkPackageWithCore` | `2 + SANE_MAX_PACKAGE_SIZE` = 204,802 |
| CE 146 | `Work-Package` alone, message 2 | `ImmutableWorkPackage` | the derived bound, far above 200 KiB |

So it is one rule read two ways, because two types carry it — and the type
that carries the spec's number is the one that was written for this
protocol. `simple.md:383` states CE 146's cap in the same SHOULD form and
with the same rationale as `:362-364`.

**The question that survived, and its answer.** The question put was
whether the cap binds the receiver at all: `:362-364` and `:383` are both
**should**, both addressed to the message, and both justified by a
protection offered to guarantors, which reads more like a licence to refuse
than a duty to. The finding had already narrowed it — polkajam could no
longer be cited as a node taking the permissive reading, because it takes
the strict one on CE 133, which made CE 146 look like an oversight rather
than a position.

It was an oversight. The answer confirms it directly, and the row grades a
real defect.

**What the answer does not settle.** It is about this node's intent, not
about the protocol: *"it's up to the implementation, but"*. So the
**should**/**must** reading of `:362` and `:383` stays open, and matters
the first time this suite is pointed at a second implementation — a node
that accepts an over-cap package on both protocols has not been shown to
violate anything the document requires. The row is correct against
polkajam, which is the only node that has ever been graded. §39's answer
came with *"we can probably say in JAM-NP that…"*; this one did not, and
the difference is worth keeping.

`n3_ce133_oversized_refused` passes against polkajam as of 2026-11-20.
`n3_ce146_oversized_refused` fails, and that failure is now a verdict.

---

## 5. The node resets a well-formed CE 134 share with `NoError` — CLOSED 2026-11-20

**Status:** CLOSED. A harness defect, and the node was right. The share the
harness offered was anchored to a block the node had dropped from its recent
blocks, so refusing it was correct. Both of this finding's open questions
are answered, and neither answer was the one it expected.

**Question 1: is `NoError` polkajam's way of declining a share it does not
want?** No, and the node says so itself. Immediately above the CE 134
receive path (`chain/guarantors/stream_receiver.rs:511-512`):

```rust
// TODO @dave: For many errors here we will just close the stream with
// NetErrorCode::NoError. It may be helpful to add some more error codes.
```

The mechanism matches the comment. When `receive_other_work_package`
returns `Err`, the `BiStream` is dropped, and `Drop for Stream`
(`net/stream.rs:276-285`) kills it with `code.unwrap_or(ErrorCode::NoError)`.
So `NoError` is the default on an error path with no code attached, not a
decision — the node is refusing and cannot say why.

Unlike §30, the *shape* of the refusal is right: `simple.md:115-120` gives
the acceptor's stream reset as the way to reject, and that is what this is.
Only the code is empty. It is already known upstream, so there is nothing
here to report that is not already written down in the node.

**Question 2: should the harness be sharing at that slot at all?** Not with
that bundle. The node's own log, once its guarantor target was turned up
(`sessions/ce134-1`):

```
failed to receive WorkPackageSharing(0): guarantee table error:
  invalid anchor 0xdfa8dd97427288ed...
```

`check_anchor` (`chain/guarantors/table.rs:1077-1085`) requires the bundle's
anchor to be in the node's recent-block ring, and `recent_block_count` is
**8**. The share was composed during `plan_package` and sent at
`honest_slot + 9`, so its anchor was one or two blocks past the window every
time. The node could not have accepted it.

**The harness had already fixed this once, in the sender beside it.**
`spawn_report_sender`'s own comment records the identical failure for
CE 135:

> Composed when the run is planned, the report's refine-context anchor has
> aged out by the time it goes out seven to eleven slots later:
> `Invalid guarantee: anchor is not recent`.

CE 134's sender was the one that never got the lead. It has one now,
`SHARE_COMPOSE_LEAD_SLOTS`, the same two slots and for the same reason on
both sides: long enough that the anchor is still recent when the share
arrives, short enough that the bundle does not name a head the reference has
reached and the node has not. A fix applied to one of two senders is a fix
for one of two senders.

**The worse half: the sibling row was passing for the wrong reason.** The
lane shares twice, once honestly and once offering a shard count that is not
the active validator count. *Both* were being refused for the stale anchor,
so `n3_ce134_wrong_shard_count_refused` reported a pass across two pins
without the shard count ever being the reason for anything.

A reset carries no reason, so this lane cannot read *why* a share was
refused. The only thing that can attribute it is the honest share beside it
— identical but for the count — being answered. That control was failing,
and the row took the credit anyway. It now reports
`n3_ce134_wrong_shard_count_not_exercised` when the honest share was not
answered: **a row that cannot fail for the reason it names is not grading
that reason.**

**The false pass was written down in three places, and all three agreed.**
The row took a refusal as a verdict. The sim test asserted
`ShareRefused must leave n3_ce134_wrong_shard_count_refused passing`, so a
stand-in that refused *every* share was credited with refusing the faulty
one for its shard count. And the unit test offered the faulty share with no
honest share beside it at all and asserted every row passed — a context in
which the question cannot be asked, answered in the affirmative.

That is what makes this kind of defect expensive: the tests were written
from the same reading as the code, so they agreed with it rather than
checking it. All three are inverted now, and each fails if the gate is
removed. The unit test grades the three cases that exist — control
answered and fault refused, control answered and fault answered, control
refused — where before it graded one, the one that could not distinguish
anything.

**Confirmed against the node** (`sessions/ce134-3`): `n3_ce134_answered` and
`n3_ce134_hash_equals_the_reference` pass, where the first had failed since
2026-11-16; and `n3_ce134_wrong_shard_count_refused` passes for the reason
it names, in the node's own words:

```
failed to receive WorkPackageSharing(0): unacceptable shard count 5
```

**One fragility this exposed and did not fix.** A run between the two above
(`sessions/ce134-2`) sent no share at all and the report said only
"not exercised". `start_share_to_nut` claims the whole share plan for the
first connection to reach it and holds that one connection across the nine
slots until the share is due, and a node that closes connections every few
slots (§30) can take it away in the meantime. The two silent returns in the
sender now say which it was and quote the connection's end, so the next
occurrence names itself rather than being read as the node staying quiet.
Whether the sender should re-dial instead is open; it has not recurred.

## 6. crates.io 0.1.29 is not the pinned 0.1.29, and the difference is on the wire — CLOSED 2026-12-02, REOPENED AND RESOLVED 2026-12-09

**Status:** the hazard is permanent and the workspace now sits on the far side
of it. Closed 2026-12-02 when polkajam published 0.2.0 and it diffed clean
against `1e11eedfc`; **reopened 2026-12-09** by the re-pin to `dfb0c6c15`,
which made the same immutable 0.2.0 differ from the pin again. The three
crates are git dependencies once more, which is the one arrangement the
hazard cannot reach. Found 2026-11-16, while moving the workspace off its git
dependencies, and re-verified at every re-pin since — five runs now, of which
the fourth was the only clean one. The closing section is at the end, and
§6.1 below is the reopening.

### 6.1 One week was the whole life of the clean state

The version named the revision from 2026-12-02 to 2026-12-09.

Re-pinning to `dfb0c6c15` — polkajam#1420, the fix for §22, which this
harness reported — ended it. That commit adds
`AvailabilityBitfield::is_subset_of` to
`crates/jam-std-common/src/availability.rs`, and polkajam's workspace version
is **still 0.2.0**: a trunk does not bump a version to add a method. So
crates.io 0.2.0 and the pinned revision became different code under one
immutable version number, which is this section's hazard precisely.

`check_published_crates` caught it, which is what it is for. Not months later
through a wire-format disagreement with no obvious cause — at the moment of
the re-pin, by name, with a diff.

**The resolution is the arrangement, not another clean diff.** A git
dependency *is* the revision by construction; the content comparison exists
only to buy back the provenance a registry version cannot give. Taking the
crates from git is therefore strictly stronger than taking them from
crates.io and proving the bytes match, and it cannot decay the next time
somebody re-pins. The script's own failure message had already prescribed
this — *"Put `$crate` back on a git dependency at `${PINNED}` until a publish
matches it"* — and it now recognises that state instead of refusing it,
because `MISMATCHED` has already proved every `polkajam.git` revision in the
manifest equals the pin.

The lesson is not "0.2.0 was bad". It is that **a clean diff is a fact about
one moment**, and the only re-pin that does not have to re-establish it is
one that never depended on it.

The polkajam split's last step was to stop depending on polkajam by git and
take `jam-types` and `jam-std-common` from crates.io instead. Both are
published at **0.1.29**, which is the workspace version at the pinned
revision `e3d216c2`, so the swap looked like a formality.

They are different code. Unpacking the published crates and diffing them
against the checkout at the pin:

```
jam-std-common/src/state.rs
  #[derive(Clone, Encode, Decode, Debug, Eq, PartialEq, Default)]
  pub struct ServiceActivityRecord {
-     pub provided_count: u32,     // the pin
+     pub provided_count: u16,     // crates.io 0.1.29
-     pub provided_size: u64,
+     pub provided_size: u32,
-     pub extrinsic_size: u64,
+     pub extrinsic_size: u32,
```

`ServiceActivityRecord` derives `Encode` and `Decode`, so those three widths
are a **wire format**, and that struct is in the state the N1 lane diffs. A
harness built against the published crate and an oracle built against the pin
would disagree about the bytes of a state value while agreeing about
everything else -- which is the failure this whole split exists to make
impossible, reintroduced at the last step.

The two are not simply older and newer, either. The published crate has a
`ProtocolParameters::large()` the pin does not; the pin has a
`max_refine_gas * core_count` overflow check and a `bundle_size_constants_match_gp`
test the published crate does not. They are points on different lines, both
calling themselves 0.1.29.

**Repeated on the re-pin to `d92cadd30` (2026-11-19):** unchanged. The pin
still has `provided_count: u32` and `provided_size: u64` where the
published 0.1.29 has `u16` and `u32`, so the conclusion stands and the
dependencies stay on git.

**What this means.** The version number is not a safe way to match a
published crate to a revision, because polkajam publishes 0.1.x from a moving
trunk and a crates.io version is immutable once published while the trunk is
not. So:

- `jam-types` and `jam-std-common` stay git dependencies on the pin. The
  rest of phase 4 -- dropping `jam-node` and `polkajam-fuzz` and the
  `jam-node` profile override -- stands, and is what the phase was for: the
  workspace no longer compiles the node.
- A re-pin must check this again rather than assume the published version
  caught up. The check is cheap: unpack
  `~/.cargo/registry/cache/*/jam-types-<v>.crate` and diff its `src` against
  the checkout under `~/.cargo/git/checkouts/polkajam-*/<short rev>/crates/`.
- Worth asking upstream whether a published version can be tagged, so a
  revision and a release can be matched without diffing them.

### Re-verified on the GP 0.8.1 re-pin, 2026-12-01 — and the question has changed

The pin is `1e11eedfc`, where the polkajam workspace version is **0.2.0**.
crates.io has no 0.2.0 of any of the three crates. The newest published
`jam-types`, `jam-std-common` and `jam-bootstrap-service-common` are all
still **0.1.29**, published **2026-10-15** -- before the pin this project
replaced (`d92cadd30`, 2026-11-18) and six weeks before the one it runs
(`1e11eedfc`, 2026-11-30).

So the finding's original shape -- *two things called 0.1.29 that are not
the same code* -- is no longer what stops the swap. What stops it now is
plainer: **there is no published release of the code the harness is pinned
to.** The git dependency is not a preference to be retired when the numbers
line up; it is the only way to name the revision at all.

The gap is no longer a field-width disagreement either. Every source file in
both crates differs, and the published crate is a protocol generation behind:

```
# jam-std-common/src/availability.rs
 pub struct AvailabilityAssurance {
-    pub statement: AvailabilityStatement,   // crates.io 0.1.29 -- GP 0.8.0
+    pub bitfield: AvailabilityBitfield,     // the pin -- GP 0.8.1
     pub signature: ValSignature,
 }
```

That is the same change the re-pin had to port in this repository's own
`m2-reference` (§45's commit). A harness built on the published crate and an
oracle built on the pin would not merely disagree about a field width -- they
would disagree about the shape of an assurances extrinsic item.

`ServiceActivityRecord` still differs as first recorded, and by more:

| field | crates.io 0.1.29 | the pin |
|---|---|---|
| `preimages_size` | `u32` | `u64` |
| `provided_count` | `u16` | `u32` |
| `provided_size` | `u32` | `u64` |
| `extrinsic_size` | `u32` | `u64` |

**What would close this.** Not a version number. A published release whose
`src` diffs clean against the pinned checkout -- which is the check this
entry has run three times now, and which is cheap enough to keep running.
Until polkajam publishes from the revisions it runs, or tags a release
against one, the dependencies stay on git and a re-pin keeps re-checking.

**2026-12-02: a publish is coming.** polkajam say the crates will go out in
the next few days. That does not close this by itself -- what closes it is
the same check as always, run against whatever is published: unpack it and
diff `src` against the checkout at the revision the harness is pinned to. A
new version number on code a generation behind would leave the harness
exactly where it is. If the diff is clean, the git dependencies come out and
this entry closes; if it is not, the table above gets a fourth column.

### Closed 2026-12-02: 0.2.0 is the pinned revision, byte for byte

polkajam published all three crates at **0.2.0** on 2026-12-02 (10:25-10:26
UTC), the workspace version the pin `1e11eedfc` carries. The check this entry
has described since 2026-11-16, run a fourth time, finally passes:

| crate | path at the pin | src files | result |
|---|---|---|---|
| `jam-types` | `crates/jam-types` | 12 | identical |
| `jam-std-common` | `crates/jam-std-common` | 30 | identical |
| `jam-bootstrap-service-common` | `services/bootstrap-service/common` | 3 | identical |

`diff -ru` is empty for all three, and the comparison went further than `src`:
`jam-std-common`'s embedded `data/zcash-srs-2-11-uncompressed.bin` is the same
blob, and the published manifests declare the same features and the same
dependency versions the pin's workspace resolves to -- including
`jam-std-common` depending on `jam-types` at exactly `0.2.0`, so there is one
instance of it in the graph and not two.

The diff was run against the bytes cargo actually resolves, not a lookalike
download: the three tarballs' sha256 are the checksums cargo wrote into
`Cargo.lock` (`c9bdc04e...`, `1c93f6e5...`, `97d282e8...`). `Cargo.lock`
changed three `source` lines and three checksums and nothing else -- the
dependency graph is identical. The workspace builds and **657 tests pass**,
the same count as on the git dependencies.

**What the git dependency was actually for, and what replaced it.** Not
provenance. The three crates decode bytes the oracle produces, so what matters
is that the harness and the oracle hold the *same code*; a matching revision
string was only ever a proxy for that. `scripts/prepare-nut.sh` enforced the
proxy, by requiring the workspace manifest to carry a polkajam git dependency
on the oracle's revision -- and that guard fires the moment the last git
dependency leaves, which is correct and was the whole blocker to closing this.
It is replaced by `check_published_crates`, which runs after the checkout and
asserts two things for each crate: the version declared in `Cargo.toml` equals
the pinned checkout's workspace version, and the unpacked registry source
diffs clean against the checkout. That is the stronger claim. A revision
proves where code came from; bytes prove what it does, and only what it does
can put the harness and the oracle on different wire formats.

It runs on every prepare rather than only on a re-pin: the checkout is already
on disk, the sources are already unpacked under `CARGO_HOME`, and the check is
three directory diffs. All three failure paths were exercised rather than
assumed -- a version that does not match the pin, a git dependency returning
in place of a version, and a source file altered in the checkout -- and each
reports which crate and what to do about it.

**What has not changed.** The oracle keeps its git pin, permanently. It needs
`jam_node::hazmat` -- the node's `auditing`, `chain`, `chainspec`, `keystore`
and `util` internals, re-exported behind a feature -- and `jam-node` is not
published: crates.io has the name at 0.0.0, a single `main.rs` printing
"Hello, world!". Nor should it be taken from a registry if it ever is, because
`prepare-nut.sh` builds the node under test and the oracle from one checkout
and that identity is the basis for trusting a verdict. `prepare-nut.sh` said
as much before this was done: *"the workspace is on its way to having no
polkajam dependency at all, and the oracle will still have one."*

**And the version is still not the guarantee.** polkajam publishes from a
moving trunk, so the next 0.2.x may or may not be the revision the oracle
runs. This entry closes because the check passes and now has somewhere to
live, not because a number lined up -- which is exactly the mistake the
original finding recorded, when two different things both called themselves
0.1.29.

**The other half stays open.** DESIGN open question 6 -- asking `jam-np` for
tags -- is about a different repository and is unaffected.

The equivalent ask for polkajam has been half answered already, and the half
that landed is instructive. **A `v0.2.0` tag now exists**, noticed
2026-12-02 while fetching that repository for something else. It points at
`e35d1b15b`, which is **two commits past the revision this harness pins**,
and the published crates are byte-identical across those two commits -- so
the tag corroborates the check rather than contradicting it, and nothing
here needs to move.

It does not make `check_published_crates` a formality, which is what this
paragraph expected a tag to do. A tag names the commit a version was
published *from*; the question the check asks is whether that version is
the revision the oracle is *built from*, and those are two different commits
here. They agreed this time by luck of what changed in between. The ask
worth making is therefore narrower than the one recorded above: not that
published versions be tagged, which is now done, but that the tag be
reachable from the published crate -- so that a consumer can tell which
revision it holds without diffing it against one.

## 7. The harness and the oracle resolved different codec versions — CLOSED 2026-11-19

**Status:** CLOSED 2026-11-19. The skew was fixed 2026-11-17; the guard
that was missing is now in the handshake.

`jam-codec` is the codec both sides of the oracle socket encode and decode
with. The workspace and `oracle/` are separate cargo trees with separate
lockfiles, and both asked for `"0.1.1"` -- a caret requirement. They resolved
differently: the workspace to **0.1.1**, the oracle to **0.1.2**.

Encoding is identical. A probe over 2,199 values -- every power-of-two
boundary from 2^0 to 2^63, each ±1, plus a pseudorandom spread -- produced
byte-identical output from both. On that evidence alone the skew looks
cosmetic, and this finding nearly said so.

Decoding is not identical. polkajam's own `8d9495219` ("Non-canonical compact
lenghts are rejected", #1392) names the change:

```
input           0.1.1                  0.1.2
80 00           Ok(0)                  Err(Codec error)
c0 00 00 00     Ok(0), 1 byte left     Err(Codec error)
80 01           Ok(1)                  Err(Codec error)
00  canonical   Ok(0)                  Ok(0)
```

0.1.1 accepts a compact integer written in more bytes than it needs; 0.1.2
rejects it. The harness decodes what the node under test sends, so on 0.1.1
the harness was **laxer than the node it grades**: a node emitting a
non-canonical length would have been accepted here while polkajam itself
rejects it. That is a missed detection rather than a wrong verdict, which is
the gentler of the two directions, but it is the wrong one for a conformance
harness.

Both trees are pinned to 0.1.2 now and the lockfiles agree.

**The guard, added 2026-11-19.** Nothing checked that they agree. Two
independently-resolved lockfiles can drift again on the next `cargo update`,
and the symptom would be a decoder disagreement across the socket with no
error anywhere -- the same shape as findings §6 and as the two defects the
oracle split introduced. DESIGN §8 states the rule this breaks: anything both
sides must compute identically belongs in one place. The codec is exactly
that, and it cannot live in `m2-oracle-proto` because each tree resolves its
own copy.

This entry proposed reading the resolved version out of each `Cargo.lock` in
a `build.rs` and comparing the two strings. What was built instead compares
the **behaviour**, because the version is a label and the behaviour is the
thing: `m2_oracle_proto::codec_probe()` encodes ten compact integers at the
width boundaries and decodes five canaries, and the handshake carries the
answers. `m2-oracle-proto` is compiled once in each tree against that tree's
own codec, so one source runs in both places and asks the question that
matters. It also costs no lockfile parsing and no guess about which lockfile
governs a crate that two trees compile.

Three of the canaries are the inputs that actually split the two versions,
measured against the published crates rather than assumed:

| input | 0.1.1 | 0.1.2 |
|---|---|---|
| `00` (canonical) | accepts | accepts |
| `80 00` | **accepts** | refuses |
| `c0 00 00 00` | **accepts** | refuses |
| `80 01` | **accepts** | refuses |
| `fc` (truncated) | refuses | refuses |

The last is there so the probe has a case both versions refuse: a probe whose
every canary discriminates cannot tell a codec that disagrees from one that
refuses everything. Encoding is compared too, byte for byte, even though §7
found it identical across these two -- a guard that only looks where the last
bug was is a guard for the last bug.

The probe cannot be defeated by the divergence it looks for. Encoding is what
puts the handshake on the wire, so a side that encoded lengths differently
would produce a frame the other could not decode at all, which the handshake
already reports as a malformed reply.

A mismatch names the input and both answers:

```
the oracle's codec and this build's do not agree -- decoding 8000: this
build refuses it, the other accepts it. They are separate cargo trees
asking for `jam-codec` by a caret requirement, so they can resolve
differently: compare `cargo tree -p jam-codec` here with the same in
`oracle/`, pin both to one version, and rebuild both.
```

`PROTOCOL_VERSION` goes to 9, because `PeerInfo` changed shape. That makes
an oracle binary built before this one unusable, which is the intent -- but
it cannot report itself as a version mismatch, because reading the version
is what fails: the old handshake is missing the probe, so it does not decode
at all. The handshake path says so instead, naming the likely cause and the
one command that fixes it, and a test drives a hand-encoded protocol-8
reply to prove it. Anyone pulling this runs `./scripts/prepare-nut.sh` once.

**Seen to fire.** `crates/m2-reference/tests/oracle_handshake_it.rs` stands a
fake oracle on a unix socket and drives the refusal through `Oracle::connect`,
with the lax probe set to 0.1.1's *measured* answers rather than an invented
pattern -- and a control where the codecs agree and the connection is
accepted, so the guard is not merely refusing everything. The protocol-version
guard, which had never been driven over a socket either, is tested there too.

## 8. The node accepts a CE 133 extrinsic message of the wrong size — CLOSED 2026-11-20

**Status:** CLOSED 2026-11-20. It was a harness defect, and the node was
right. The finding's title is the thing that was wrong: the node does not accept the
message, it refuses it — by closing the whole connection, which the lane
could not see and therefore reported as acceptance.

**What the node does.** CE 133's extrinsic message is read with
`read_exact(package.saturated_extrinsic_size())`
(`chain/guarantors/stream_receiver.rs:258`), and `read_exact` is not a byte
read:

```rust
pub async fn read_exact(&mut self, size: u32) -> Result<Vec<u8>, StreamErr> {
    self.read_range(size..=size).await
}
```

`read_range` reads the message's own 4-byte size and refuses anything
outside the range (`net/stream.rs:443-447`):

```rust
return Err(StreamErr::Misbehaviour(
    format!("Message size {size} outside expected range {size_range:?}").into(),
))
```

So the equality is enforced exactly as `simple.md:373` states it. But
`StreamErr::Misbehaviour` is routed by `handle_stream_err`
(`net/connection.rs:126`) to `handle_misbehaviour`, which is §30's two
lines: dock reputation, then `quic.close(...)`. The refusal lands on the
connection.

**What the harness did with that.** `spawn_package_sender` read the node's
verdict off one thing:

```rust
if let Err(ReadError::Reset(code)) = recv.read(&mut buf).await { ... refused = true ... }
```

A connection close fails that read a different way, so `refused` stayed
false and the row reported "the NUT accepted an extrinsic message whose
size did not equal the sum of the lengths its package declared". It had
rejected it as hard as it knows how. **A row that can see only one of the
two ways to say no will call the other one yes.**

**Measured on both sides**, `sessions/ce133-1`, with the node's own
misbehaviour log turned up:

| | |
|---|---|
| node (`peer-misbehaved`) | `Message size 1 outside expected range 0..=0` |
| harness (`[submission]`) | `closed by the peer: Message size 1 outside expected range 0..=0 (code 257)` |

The range is `0..=0` because the package in a fault submission declares no
extrinsics, and the fault is one byte on top of that
(`bodies.push(0xff)`). One byte over nothing is still a mismatch, and the
node found it.

**What this answers of the three questions §8 posed.** Question 1, does it
reproduce: yes, every run — but of the harness, not the node. Question 3,
which read path handles the message and did `saturated_extrinsic_size`
survive the re-pin: `read_and_verify_extrinsics`, and yes, it is alive at
`d92cadd30`. Question 2 — does it reproduce at the old pin — is moot: there
was never a node defect to date.

**Why it looked like a re-pin regression.** §8 guessed that the row "passed
before and failed after", with twenty-seven commits in between to blame.
The real explanation was the one §8 also offered and did not pursue: the
row only began running to completion after §1 was fixed. Before that it was
unexercised, and an unexercised row is not a passing one. Two candidate
explanations, and the finding chased the expensive one.

**The fix.** `SubmittedPackage` now carries the connection's end as well as
the stream's reset, and `refused_either_way()` counts both — a reset, or a
close the *peer* performed. A timeout or a hang-up on this side is still
not a verdict. The rows are renamed from `_reset` to `_refused`, because
they ask whether the node applied the rule and not where it put the answer.
Where it put the answer is `rejection_keeps_the_connection` in N0 (§30),
which now also sees the builder's connection. One row per question.

`n3_sim_it` grades the fix against a stand-in that closes on an over-cap
package in polkajam's own words, with a node that neither resets nor closes
as the control — the row must still fail that one, or widening the
predicate would have made it unfailable.

Related: §4, which had the same defect under it and one real node gap left
over once this was removed.

## 9. The hazmat availability export cannot build a justification — CLOSED 2026-11-19

**Status:** closed by polkajam#1401, squash-merged to `d92cadd30` on
2026-11-18; the pin moved there on 2026-11-19, and `hazmat::merkle` has
re-exported all four symbols at every pin since. Found 2026-11-17, starting
N4. The header carried "open upstream; the harness is pinned to the proposed
branch" until 2026-12-02, by which time the export had been on upstream main
for a fortnight and the pin had moved twice more — the body below said so
from the day it happened, and nothing swept the status line. Reviewed and
tagged 2026-12-02; nothing else in this entry changed.

polkajam #1378 exported erasure coding and the justification builders so the
harness could produce availability artifacts outside the node, and that is
what let the N4 lane start. It is not sufficient for half of it.

`bundle_justification` and `segment_justification` both take a `ShardProof`,
and nothing outside `jam-node` can build one. Every top-level module in that
crate is private except `hazmat`, so only its explicit re-exports are
reachable, and the Merkle layer is not among them. Tracing what the node
itself does to turn a bundle into a servable shard
(`availability/mod.rs:190-215`):

| step | exported |
|---|---|
| `erasure_shards(bundle, n)` | yes |
| `segments_shards(segments, n)` | yes |
| `merkle_root(s, len)` | **no** — `util::merkle` |
| `pack_erasure_tree_entry(hash, root)` | **no** — `util::merkle` |
| `merkle_proofs(entries, len)` | **no** — `util::merkle` |
| `bundle_justification(&ShardProof)` | yes, and uncallable without the above |

`check_bundle_proof` and `check_segment_proof` take wire types and are fully
usable. So the harness can **verify** a node's justification and cannot
**construct** its own.

**What that cost.** Five of DESIGN's seven N4 rows are the node producing
and the harness checking -- CE 137/138/139/140 serve, CE 141 send, CE 141
receive to inclusion -- and those were reachable with the verify half alone.
The two where the *harness* must serve shards to the node, CE 137 fetch and
CE 139/140 fetch, were not.

**And what it cost that was not obvious.** Without the construct half there
is also no way to *simulate* a node that serves shards, so none of the five
reachable rows could be shown to fail. Checks nobody has seen fail are
checks nobody knows are checks, and this harness has already paid for that
twice. With the pin moved, `m2-sim` holds a real coded bundle and
`n4_sim_it` drives eleven faults through it.

**Upstream** as polkajam#1401, from branch `jv-export-n4`, merged
2026-11-18:
`util::merkle` becomes `pub(crate)` and `hazmat::merkle` re-exports
`merkle_proofs`, `merkle_root`, `pack_erasure_tree_entry` and the proof
types. The same shape as #1378 -- a re-export and a visibility bump, no
behaviour change.

The pin moved to that branch on 2026-11-17 (`43689c3de`, then `0aaa2cb20`
with §14's export and `b1ea8aca4` with §16's), ahead of the PR
being opened, for two reasons. `merkle_root` is needed to *check* a CE 137
justification at all, since that protocol takes its segment root from the
shards rather than from the justification (§11b). And `merkle_proofs` with
`pack_erasure_tree_entry` are needed to *build* one, without which no
simulated node can serve shards and none of N4's serve rows could be shown
to fail. **#1401 merged 2026-11-18**, squashed as `d92cadd30`, and the pin moved
there on 2026-11-19. Because it was squashed, `b1ea8aca4` is not an
ancestor of upstream main, so the move was to a different commit rather
than a fast-forward: `hazmat::merkle` re-exports all four symbols there,
and `submit_assurance`, `submit_guarantee` and `engaged_cores` are public
on the harness. Two other commits came with it — #1382, which threads a
chaos controller through the CE 133/134/146 receive path, gated off in an
ordinary run, and #1404, an STF divergence fix. Neither moved a verdict:
the live run on the new pin (`sessions/repin-1`) reports the same hard
failures as the run before it.

## 10. DESIGN had the erasure recovery threshold wrong — CLOSED 2026-11-17

**Status:** fixed in DESIGN 2026-11-17.

DESIGN §2's tiny-parameter table said "EC recovery 2 shards" and the §11 N4
row said the node "reconstructs imports from 2 shards". It is **three**:

```rust
pub const fn erasure_recovery_count(val_count: usize) -> usize {
    let mut recovery_count = val_count / VALS_PER_CORE + 1;   // 6/3 + 1 = 3
    while !SEGMENT_LEN.is_multiple_of(POINT_LEN * recovery_count) { recovery_count -= 1; }
    recovery_count
}
```

polkajam pins it with `erasure_recovery_count_matches_gp`: 6 to 3, 78 to 27,
1023 to 342. A CE 139/140 fetch row written from DESIGN would have asked a
conforming node to reconstruct from one shard too few and failed it.

Found by asserting the wrong value in a reachability test and reading the
failure, rather than by reading the table -- which is the only reason it was
caught before the row was written. `CodedBundle` now carries the threshold
from the engine so no lane has to hold a copy of this number.

## 11. The harness's availability codecs were shape models, not the wire — CLOSED 2026-11-17

**Status:** closed. Found 2026-11-17, wiring the N4 emulator against the real
serving path; all three defects were the harness's own.

`crates/jamnp-s/src/codec/ce137_148.rs` opens by saying so:

> Shapes only: the harness does not produce real erasure data at this layer,
> so all shards/segments/bundles are opaque `Vec<u8>`.

That was a fair trade while nothing spoke those protocols. The moment N4
started it stopped being one, and three separate things were wrong — each of
which would have failed an honest node rather than erroring.

**a. CE 137/138/139/140 replies are framed messages, not one structure.**
`ShardResponse` and friends derive `Encode`/`Decode`, so a bundle shard
decoded as a compact-length-prefixed `Vec<u8>` and the segment shards as a
prefixed `Vec<Vec<u8>>`. The node writes neither. It writes a *sequence of
whole messages* — bundle shard, then CE 137's segment shards concatenated
with no boundary, then the justification — each with the stream's own
`[len: u32 LE]` framing (`availability/net/mod.rs:358-368`, read back by
`read_exact` / `read_decoded_bounded_seq`). Nothing in the reply says how
long a shard is, because the reader already knows: the frame does.

The justification is the sharpest case. Its elements are written back to
back with **no count in front of them**, while the engine's own
`BundleJustification` is a `BoundedVec` whose `Decode` expects a compact
count. Handing the wire bytes to that decoder reads the first element's
discriminator as a length.

**b. The two bundle protocols take their segment root from different
places.** CE 138 appends it as a final `0 ++ Hash` element and the reader
pops it off before checking the proof; CE 137 omits it and the reader takes
the Merkle root of the segment shards instead (`net/mod.rs:946-963` against
`:1030-1046`). Reading one the other's way turns a sound proof into a failed
one. This is now `CheckServedShard`'s `protocol` field, decided in the
oracle: it is a rule both sides must apply identically, so it is applied in
one place.

**c. CE 141's bitfield had a length prefix.** `Assurance.bitfield` was a
`Vec<u8>` with a derived codec, which puts a compact length in front of it.
The wire is `AvailabilityStatement ++ Signature` and the bitfield is
`[u8; ceil(C / 8)]` — fixed width, no prefix. Under tiny that is one extra
byte, which shifts the 64-byte signature out of place: every assurance the
harness sent would have been refused, and every one it received would have
been read as a bad signature from a node that signed correctly.

Two tests had the wrong vector written into them, which is why this survived
a full suite. They now assert the raw layout, and
`assurance::the_wire_and_the_engine_agree_about_the_width` holds the two
independent readings of the width together — `jamnp-s` derives it from the
core count, `m2-reference` asks the engine's type, and neither can drift
alone because the wire carries nothing to contradict either.

**The general shape.** All three are the same mistake in different places: a
self-describing codec standing in for a wire whose lengths are carried out of
band. A shape model is only safe while nothing sends it, and the comment
saying so is not a guard.

## 12. N4's plan cannot be written before the run, and that is the protocol's doing

**Status:** two things under one number. The fetch-plan half is a design
note — not a defect, recorded 2026-11-17 because the first attempt got it
wrong. The assurance half *was* a harness defect, found and fixed
2026-11-30; it is written up at the end of this section.

Every other plan this harness makes is laid out before the observation
window: the ticket schedule, the CE 133 submission, the report to distribute,
the bundles to share. N4's cannot be, and the reason is worth writing down
because the obvious alternative is wrong in a way that reads as a node
defect.

CE 137/138/139/140 are *fetches against an erasure root*. A node serves
shards for the bundles it holds, and it holds the ones it guaranteed. The
harness knows several erasure roots before a run starts — every bundle it
built itself — and the node is entitled to answer `NoData` for every one of
them, because it never saw those bundles. A lane that asked for one of those
would record a refusal and fail `n4_ce137_answered` against a node doing
exactly the right thing.

The only root a node owes shards for is one **it** published. That root
exists only once the node has guaranteed a package and distributed the
report, which is mid-run. So:

- the harness submits a package over CE 133 (N3's machinery, which N4 now
  also depends on — `LaneSet::needs_package` covers both),
- a watcher waits for the node's own CE 135 distribution and reads
  `package_spec.erasure_root`, `erasure_shards` and `exports_count` straight
  off the report's bytes,
- the plan goes out on a watch of its own, because `plans_set` has long
  since flipped by then and a driver waiting on that would read an empty
  plan and do nothing.

A run where the node guarantees nothing therefore exercises no N4 fetch. The
lane says so, which is the truth, rather than failing the node for the
harness having nothing to ask about.

**The assurance rounds are split for a related reason.** The three
deliberate faults (`WrongAnchor`, `BadSignature`, `EmptyCore`) must come from
validators that did *not* already send an honest assurance for the same
anchor — otherwise the node drops the second as a duplicate, and
`n4_ce141_invalid_assurance_excluded` passes for a reason that has nothing to
do with the assurance being invalid. So the honest round and the spoiled
round sit three slots apart, against different blocks. With a supermajority
threshold of 5 of 6, that also keeps the honest round complete enough for
`n4_availability_threshold_reached` to mean something.

### The defect this section was hiding — fixed 2026-11-30

The harness signed honest assurances, sent them to the node over CE 141,
recorded them in `assurances_offered`, and **never handed them to the
reference chain**. `drive_availability` had no way to; nothing in a live
run called `submit_assurances` outside a `#[test]`.

The reference chain authors every slot that is not the NUT's, which on the
tiny preset is five slots in six. So five blocks in six carried no
assurance for any core. A report became available only when the node's own
authoring turn happened to fall inside the five slots before its core timed
out — roughly a one-in-six coin flip per report, and it kept coming up
tails. That is why §31 measured package after package guaranteed, included,
and then timed out on its core, and why it went looking for a cause one
layer away and found the erasure root.

**The fix** is one closure. `drive_availability` takes a `pool` argument and
calls it for every assurance it signs that carries no deliberate fault; the
closure converts to the reference chain's `Received` form and submits on a
`spawn_blocking`, off the signing loop's critical path, because
`RefChain::submit_assurances` is a blocking socket round-trip and the loop
has a slot deadline.

**Measured, six runs, two seeds:**

| | accumulates | N6 passing rows |
|---|---|---|
| before | 1–2 | 0, 0, 5 |
| after | 4–5 | 5, 5, 5 |

The four hard findings are unchanged.

**It costs N4 coverage, and the reason is worth keeping.** Hard passes go
440–449 to 398–404. Nearly all of that is `n4_ce141_send` and
`n4_valid_assurance_included` grading fewer times, and those rows iterate
`ctx.assurances_seen` — **the node's own broadcast assurances**, not the
harness's offers. Before the fix, a core stayed engaged for five to ten
slots because only the timeout could free it -- availability never did --
so the node had something to assure on nearly every slot:

```
before:  core 1 engaged 10039095 ............ freed 10039105   (10 slots)
after:   core 0 engaged 10048070, freed 10048071               (1 slot)
         core 1 engaged 10048073, freed 10048074               (1 slot)
         core 1 engaged 10048075, freed 10048076               (1 slot)
```

The node is not assuring less; there is less to assure, because
availability now completes. The old abundance was a broken chain sampled
repeatedly. A row that gets more samples when the chain stops working is
not measuring what its name says — the same shape as §13 and §42, where a
row's result was decided by something other than the behaviour it named.

## 13. A timing row that could never fail — CLOSED 2026-11-17

**Status:** closed. Found by writing the simulated node that should have
broken it, which is the only reason it was found at all.

`n4_ce141_sent_before_the_slot` read:

```rust
seen.lead_ms > 0
```

against a `lead_ms` computed as the time remaining in the slot the assurance
arrived in. That quantity is positive by construction — it is bounded by
`(0, slot_period]` — so the row passed on every node, conforming or not,
and would have gone on passing forever.

`simple.md:682-683` asks for roughly two seconds' lead. The row now asks for
that, as a **floor** rather than a window: assuring *early* is not a defect,
since a node with nothing left to wait for may send as soon as it has
verified its shard, so only too little lead is reported. It stays Soft,
because "roughly" is not a number a node can be hard-failed on.

Two things worth keeping from this.

**The row looked fine in review and in its unit test.** The test fed
`lead_ms: -500` and watched the row fail — a value the real measurement
cannot produce. A unit test that fabricates its input can only prove the
comparison does what it says, never that the input can reach the values it
compares against. The simulated node is what closes that gap, because it
produces the measurement the way a run does.

**The first attempt at the fault did not work either.** `AssuranceLate`
slept one whole slot period before sending, which lands at exactly the same
phase of the next slot and reads as punctual. It now holds until the slot has
nearly run out. A fault that fails to break the thing it is aimed at looks
identical to a check that works.

## 14. The inclusion rows asked for the wrong block — CLOSED 2026-11-18

**Status:** closed. Found by writing the simulated node that should have
broken `n4_ce141_inclusion`, which had never been exercised against anything.

Both of its rows were wrong, in ways that compounded.

**An assurance can be carried in exactly one block.** `check_signatures`
refuses an assurances extrinsic unless every assurance in it anchors the
block's *parent*:

```rust
if assurance.statement.anchor != parent_hash {
    return Err(BadAttestationParent);
}
```

So the only block that can ever carry an assurance is the child of the block
it names. The row asked whether *any* NUT block after the offer carried it —
and the node authors about two slots in six, so most of its blocks are not
that child. A node keeping the rule exactly would have been failed for it.

**And the anchor was the wrong block to begin with.** The harness anchored
every offer at the last block the *NUT* had authored. The harness fills the
slots the node does not, so that block is usually several blocks behind the
head, and nothing is ever authored directly on top of it. Every offer named
a block that would never be a parent again. The two defects hid each other:
with the anchor stale, the "any later block" reading was the only one under
which the row could ever pass.

The anchor is now the chain's head, read at send time, and the rows are
judged against the one block that could carry the assurance — the child of
that anchor, authored at or after the slot the assurance was sent for.

Two more things came out of writing it.

**A node that includes an invalid assurance authors an invalid block.** A
bad signature fails `check_signatures`; a bit for a core with no assignment
fails with `CoreNotEngaged`. So the fault cannot be posed by pooling: the
authoring engine refuses to produce the block. `AssuranceIncludesInvalid`
rewrites the authored body instead, and fails N1's import row in company,
which the test asserts rather than remarks on. The wrong-anchor fault cannot
reach a block even then — the engine files assurances by anchor and the
author reads only the entry for its parent — so it is the other two that
make the exclusion row fail.

**Offering once was not enough.** With the rows tied to one block, a single
offer is graded only if the node happens to author that block. A run now
assures the head every slot, as a validator does, half the slots honestly
and half spoiled, so each row has several of the node's own slots to be
judged on.

### Why this took an upstream export

`AssuranceTracker` is a private field of `Authoring` and `note_dummy_assurance`
is unreachable outside `jam-node`. The authoring harness could sign its own
assurance and never take one it was handed, so nothing could simulate the
half that matters: a node's assurances extrinsic carries what its *peers*
sent it. `AuthoringHarness::submit_assurance` is the entry point, pushed to
the same branch as the Merkle exports (§9) and **merged as
paritytech/polkajam#1401** (2026-11-18, `d92cadd30`).

## 15. The same shape-model defect in CE 146 and CE 148 — CLOSED 2026-11-18

**Status:** closed for these two. The CE 137/138/139/140 response types are
still shape models; see below.

§11 found the availability codecs modelling *shapes* rather than the wire,
and fixed the ones the N4 lane reads. `BundleSubmission` (CE 146) and
`SegmentResponse` (CE 148) had the same defect and were not touched, because
nothing used them yet. Found by going to use them.

CE 146 is five messages and CE 148's reply is two. Both types derived
`Encode`/`Decode` over one structure, which writes a length prefix in front
of the work-package and of every extrinsic, segment and proof. A guarantor
reading that takes the prefix as package content. Worse for CE 146 than for
CE 137: the whole reason the bundle is split across messages is so a
guarantor can authorize the package *before* downloading the rest
(`simple.md:381-384`), and a single value throws that away even when the
bytes happen to parse.

Both are now per-message, matching `WorkPackageSubmission`, which had been
written correctly for CE 133 and whose `decode_extrinsics` both protocols
now share — the extrinsic message has one rule and it lives in one place.

**The test vectors were wrong, again.** `ce148_response_vector` and
`ce146_vector` asserted the derived bytes, so the suite confirmed the defect
rather than catching it. This is the second time (§11 found the same thing
in `assurance_vector_2byte_bitfield`). A vector written from the
implementation tests nothing; it has to be written from the grammar.

**What is left.** `ShardResponse`, `AuditShardResponse`,
`SegmentShardsResponse` and `ProvenSegmentShardsResponse` are still single
derived structures. Nothing grades through them — `m2-emu::avail_io` reads
those replies by position off the stream, which is what §11 changed — and
the only caller is `jamnp-s::proto`, a trace decoder nothing in the
workspace drives yet. They are left as the trap they are rather than
quietly: a frame is one message, and `proto`'s one-frame-one-message model
cannot represent a multi-message reply at all. CE 129, CE 133, CE 146 and CE
148 are each special-cased there for exactly that reason, and the four above
want the same treatment when something starts reading traces.

## 16. CE 148 could not be checked at all — CLOSED 2026-11-18

**Status:** closed by an upstream export, the third of its kind.

A CE 148 reply is whole segments and one import proof each, and the only
thing that says a proof is good is `cd_proof_root_ph`: it hashes the segment
into a leaf and walks the path back to the segments root. That function is
`pub` inside `jam-node`'s private `util::merkle` and was not re-exported.

The asymmetry is what made it worth a finding rather than a shrug. The
*builders* were already reachable — `cd_merkle_proof` and `cd_merkle_root`
are public in `jam-std-common`, which this harness links — so anything
outside the node crate could construct a proof and had no way to check one.
A harness in that position can only grade shape: how many segments came
back, whether the message is a whole number of them, whether a proof arrived
for each. All true of a node serving somebody else's segments.

**Merged upstream** in **paritytech/polkajam#1401** (2026-11-18,
`d92cadd30`): one more re-export in `hazmat::merkle`, beside the two added
for the justification builders (§9). The same shape as those, and as
`submit_assurance` (§14): a re-export and a visibility bump, no behaviour
change.

The pattern is now three for three. Every time this harness has gone to
grade a new protocol, the engine could do the thing and could not be asked
to do it from outside. Worth saying plainly for whoever writes the next
lane: check what `hazmat` exports *before* designing the rows, because the
rows that survive are the ones the engine will answer.

### Where the rows live

CE 148 is graded in N4, where DESIGN §11 groups it under N3. The grouping
there is by purpose — CE 148 completes a bundle — but what decides which
lane can ask is the plan: the request names a segments root, the only root
the node is obliged to serve is one it exported itself, and that exists only
once it has guaranteed a package and published a report. The same report and
the same mid-run plan N4 already waits for (§12). DESIGN is updated to say
so rather than left to disagree with the code.

## 17. The segment protocols cannot be exercised against a live node — CLOSED 2026-11-19

**Status:** closed 2026-11-19, and the status line said "open" until
2026-11-27 — the heading, the body and this line disagreed for eight days.
Found while writing the CE 148 rows, by asking what the run would actually
ask for. Opened 2026-11-18.

Every segment protocol — CE 139, CE 140 and now CE 148 — is driven from the
availability plan, and the plan's `segment_indices` come from the
`exports_count` on the report the node published:

```rust
let segment_indices: Vec<u16> = (0..spec.exports_count.min(MAX_SEGMENTS_ASKED)).collect();
```

The package this run submits is built from `work_item_with_payload`, which
declares `export_count: 0`. So `exports_count` is zero, `segment_indices` is
empty, and a live run asks nothing over any of the three. Their rows report
*not exercised*, which is the truth, and a reader skimming a green report
has no reason to look closer.

This is not a defect in the rows. They are held to the bar by
`m2-sim/tests/n4_sim_it.rs`, which drives a node holding real coded segments
and real proofs through eight faults across the three protocols. What is
missing is the *live* half: nothing has ever asked polkajam for a segment.

**What it took to close.** The service can be asked, and was not blocked at
all — only unexplored. The dev bootstrap service reads its payload as an
encoded `Instructions` and carries an `Export { data }` instruction that
calls `export_slice` per blob. `jam-bootstrap-service-common` is published
and host-buildable, and its own description is "useful for interoperating
and constructing work items".

So the honest submission now exports four segments, and a live run asks for
them. `a_work_item_asked_to_export_does` holds the service to it, with a
non-exporting control so a passing count cannot just be the engine echoing
back what it was handed.

**Measured** (`sessions/n4-exports-3`): CE 139 and CE 140 answer and
verify against polkajam, five of five on every row. CE 148 is declined,
which `simple.md:663` allows and the row records as Soft — the first time
any of the three has been put to a real node.

Opening the door immediately found §26 behind it: the row checking CE 140's
justifications had been comparing against the wrong tree the whole time,
and nothing could have noticed while no package exported anything.

**The import half, closed the same way.** The fourth row waiting on this
was `n3_ce134_shares_the_submitted_package`, which grades the mappings on a
share the node *sends*. It needed a package that imports segments, and the
exports made one possible: the run now submits a last package whose work
item imports segment 0 of the first one, naming it by work-package hash so
the node has to resolve the hash to a segments-root and say so.

Opening that door found the row was asking for the wrong thing — §27.

Related: §12, which is why the plan is mid-run at all.

---

## 18. Two N3 rows could not pass a conforming node — CLOSED 2026-11-18

**Status:** found and fixed the same day, by the first live run of N3 and N4
on the `b1ea8aca4` pin (`sessions/n3n4-1`). The mirror image of §13: that
was a row that could never fail, this is a pair that could never pass.

`n3_ce133_unauthorized_not_shared` and `n3_ce133_not_a_guarantor_ignored`
both ask whether the node *refrained* from sharing a package. The lane
answers by looking at the shares it saw:

```rust
let shared_after: Vec<u16> = ctx
    .shares
    .iter()
    .filter(|share| share.at_wall_ms >= submitted.sent_at_wall_ms)
    .map(|share| share.peer)
    .collect();
```

That is every CE 134 share in the rest of the run, not every share *of this
package*. A run submits seven packages a slot apart and two of them are
honest, so any submission with an honest one after it is graded against
shares the node was right to make. Both rows failed, with the same evidence:

```
n3_ce133_unauthorized_not_shared: the NUT shared a package built against an
  authorizer no core accepts; it reached [0, 1, 1, 0]
n3_ce133_not_a_guarantor_ignored: the NUT shared a package addressed to core
  1, which it does not hold at slot 9880528; it reached [0, 1, 1, 0]
```

`[0, 1, 1, 0]` is four shares to two peers — two co-guarantors twice over.
The honest CE 146 submission sits two slots after the second of these in the
plan, and the oversized CE 146 submission the node also accepted sits one
slot after that. Neither row is reading anything the package it names
caused.

**What this is not.** It is not evidence that polkajam shares unauthorized
packages or packages for cores it does not hold. The run says nothing either
way about those rules, which is the point: a row whose evidence is "somebody
shared something later" cannot distinguish a node that broke the rule from
one that kept it.

The positive direction has the same defect and it is the more comfortable
one: `n3_ce133_shares_with_both_co_guarantors` collects `answering` the same
way, so a node that ignored a submission can still pass that row on the
shares of a later one.

**Why nothing caught it.** `m2-sim/tests/n3_sim_it.rs` poses one honest
submission and one oversized one per protocol, and the two faults these rows
grade — `Unauthorized` and `NotAGuarantor` — are not posed at all. The
simulated node has never been asked to ignore a package while another
submission is in flight, which is the only arrangement in which the bug
shows.

**What would close it.** A correlation that names the package. Two keys are
available and neither is currently used:

- the share's bundle carries the work-package verbatim, so the harness can
  ask whether the bundle it received contains the package it sent;
- `SharingContext.core_index`, which separates the not-a-guarantor
  submission from the honest ones but not the unauthorized one.

**The fix.** `shares_answering` in `scenarios/n3.rs`, used by both
directions: a share answers the submission it followed, bounded by the next
submission the *node* saw — across both protocols, because bounding by the
next CE 133 submission alone would let the CE 146 one between them keep
attributing its shares backwards.

The key is the window, not the package, and the reason is that nothing a
share carries names one. `SharingContext.mappings` is keyed by the
work-package hash but is empty for a package that imports no segments, which
is every package this harness builds; the bundle in message 2 carries the
package but would have to go back to the engine to be read as one. The
window is sound here because the lane also grades how long the node took —
`shares_within_the_window` holds it to about three seconds while submissions
are a whole slot apart — so a share late enough to land in the wrong window
has already failed a row of its own.

**Proven.** `m2-sim/tests/n3_sim_it.rs` now poses the arrangement: a package
for a core the node does not hold, with an honest submission behind it. The
honest node passes the silence row and the new `SimFault::SharesForeignCore`
fails it. Reverting the bound to the old filter makes the honest node fail,
which is the bug reproduced on demand.

**What is still weaker than it reads.** `Unauthorized` is not posed
separately. The simulated node does not decode packages, so it cannot tell
an authorized one from an unauthorized one without being told, and the row
it feeds is graded by the same `shares_answering` the not-a-guarantor row
is. The correlation is proven; the node's judgement of authorization is not
simulated.

Related: §2 and §14, both of which were a row asking a question adjacent to
the one its rule is about.

---

## 19. The CE 135 report was never distributed, and nothing said so — CLOSED 2026-11-18

**Status:** found and fixed the same day, by the second live run on the
`b1ea8aca4` pin (`sessions/n3n4-2`). A race, so earlier runs may have
distributed and later ones not.

`n3_ce135_inclusion` reported *not exercised* on a live run that had planned
a report and said so:

```
[assignment] distributing report on core 0 in slot 9880524
```

The emulator gates every plan behind one `watch` channel, `plans_set`, and
the plans are written at different times: the ticket plans first, then the
report, the shares and the submission. Each connection task waited for the
gate, checked once, and returned:

```rust
while !*plans_set.borrow_and_update() { ... }
let Some(plan) = shared.claim_report_plan(peer) else { return };
```

So every task woke on the *ticket* plans, found no report plan yet, and gave
up. What saved the shares is that any connection may claim them and
connections keep arriving through a run, so a late one took them. The report
cannot be claimed by just any connection — only one validator in the cohort
may distribute it — and a run with no new connection to that validator after
the plan was written never distributed it at all.

The run said nothing, because a plan nobody claimed and a report nobody
answered leave the same rows empty. A diagnostic now reports it, and it is
what named the bug:

```
[distributor] the report for slot 9880680 was never distributed: no
  connection to validator 2, the only member of core 0's cohort that may
  send it
```

**The fix.** `claim_when_planned` in `m2-emu/src/emu.rs`: wait for the gate,
try the claim, and go back to waiting if there is nothing to claim yet.
Claiming is the only thing that ends the wait. Used by the report and the
shares alike, so the surviving half of the race is gone too.

Related: §13 and §18. All three are the same lesson from different angles —
a row that reports nothing is not a row that passed, and the run has to say
which it was.

---

## 20. The assurance window missed every slot the node authored — CLOSED 2026-11-18

**Status:** found and fixed 2026-11-18, on the second live run
(`sessions/n3n4-2`). Not a defect in the inclusion rows §14 fixed; a defect
in giving them anything to grade.

Every one of 32 assurance offers reported *not exercised*. The diagnostic
added in the same run says why:

```
[availability] none of 32 assurance offer(s) across slots 9880681..=9880692
  could be carried: an assurance is valid in exactly one block, the child of
  the block it anchors, and the NUT authored slots [9880662, 9880670,
  9880675, 9880693, 9880699, 9880704, 9880717, 9880718]
```

The node authored eight blocks in the window and the offers spanned twelve
slots that contained none of them — the nearest, 9880693, is one slot past
the last offer. `ASSURANCE_SLOTS` was a fixed epoch's worth, chosen when the
reasoning was "a full epoch puts several of the node's own slots among
them". With six validators the node authors about one slot in six, and
twelve slots is not several of anything.

**The fix.** The offers now run for whatever is left of the observation
window, less two slots of tail so the last offer still has a child block to
be carried in, with a floor of twelve. A run cannot choose which slots are
the node's, so the only thing that reliably puts one among the offers is
offering in all of them.

**What this cost.** Two live runs in which the N4 inclusion rows — the ones
PR #15 was written to fix — reported themselves unexercised, which on a
green report reads exactly like a node that carried nothing. §14 fixed what
the rows ask; this fixed whether they are ever asked.

**What widening it exposed.** Two defects that were already there and too
small to see: §24, a reconnection re-fetching shards the node had rightly
let go, which a twelve-slot window hid behind one or two repeats; and §23,
a row that had never been reached at all. Neither was caused by this
change. A longer run is a stronger test, and the first thing a stronger
test found was the harness.

---

## 21. Every assurance a live run sends is for a core that carries nothing — CLOSED 2026-11-18

**Status:** both halves landed. Found on the third live run
(`sessions/n3n4-3`), the first half the same day
(`sessions/n3n4-4` measured it), the second after PR #16
(`sessions/n4-cores-1`). A residual remains and belongs to §22 rather than
here. **Its description was wrong until 2026-11-25** and read "what a node
does with an assurance that was valid when it was sent" — the harness had a
second race of its own, and what is left after closing it is what a node
does with an assurance a peer knows to be false.

An assurance says "I hold my shard of the report on core *c*". It is valid
only where core *c* is **engaged** — carrying a report that is on chain
awaiting availability. The harness picks the core once, when the
availability plan is written:

```rust
cores: vec![decoded.core_index],
```

read off the report the NUT *distributed over CE 135*. Distributing a report
does not put it on chain. Some validator has to include it in a block, and
in a live run nobody does: the NUT's own blocks carried none
(`n3_ce135_report_included` failed with `the NUT's blocks carried []`), and
the reference chain — which authors five slots in six — never pools what the
NUT distributes at all. Nothing in the runner calls `submit_guarantee`.

So no core is ever engaged, and **every assurance the run sends is invalid**,
the honest half included. The node's log says so three times:

```
ERROR authoring  Error authoring block: block execution error:
  assurances error: core not engaged
```

**What it cost.** The node had six authoring opportunities in the run. The
three outside the assurance window succeeded; the three inside it — slots
9880826, 9880840 and 9880859 — all failed. The harness took away every slot
it owned while assurances were in flight, which is precisely the window the
inclusion rows need a block in. §20 widened that window from 12 slots to 35
and so widened the damage: run 2 lost some slots unnoticed, run 3 lost all
of them.

It also produced a false negative in another lane. `n3_ce135_inclusion`
failed — the first time it has ever been graded, §19 having just made it
reachable — with "the report ... distributed in slot 9880824 was never
included". True, and not the node's doing: it had no valid slot between the
distribution and the guarantee going stale.

**What this is not.** It is not evidence about how polkajam handles
availability. Nothing in three live runs has put a valid assurance in front
of it.

**What would close it.** The engaged cores are chain state and have to be
read like chain state — at send time, from the anchor, exactly as the
*anchor* itself had to be (§14). Two pieces:

- the reference chain should pool the reports the NUT distributes, so a core
  becomes engaged at all. `RefChain::submit_guarantee` now exists — it was
  added for the CE 135 inclusion rows — and `reports_seen` already holds
  what to pool;
- `AvailPlan.cores` should become a read rather than a value, answered per
  slot. `Harness::engaged_cores()` is public in polkajam and is not in the
  oracle protocol yet, so this is one new message and no upstream export.

**What the first half changed.** The emulator now pools what the NUT
distributes (`pool_distributed_report`), so a core engages. The fourth run
is the first in which polkajam **sent an assurance of its own** — 45 of
them, where every earlier run reported `n4_ce141_not_exercised` — and the
first in which `n4_ce141_valid_assurance_included` was graded at all, three
times. Two of N4's rows went from never-asked to asked in one change.

**What the second half changed.** `AvailPlan.cores` is gone.
`drive_availability` reads the engaged cores per slot through a closure,
exactly as it reads the anchor, because both are chain state and change for
the same reasons. The oracle answers from `Harness::engaged_cores()` —
`yolo_availability`, the same thing the assurances extrinsic is checked
against — so the harness asks the question the node will ask. No upstream
export was needed.

Measured over three runs, the node's own authoring slots:

| | opportunities | lost to `core not engaged` |
|---|---|---|
| before either half (`n3n4-4`) | 8 | 5 |
| first half only (`n3n4-5`) | 5 | 2 |
| both halves (`n4-cores-1`) | 7 | 2 |

and `n4_ce141_valid_assurance_included` went 3 → 5 → **9** graded, with
`n4_availability_threshold_reached` passing for the first time: a report
the harness assured actually became available.

**What is left, and why it is not this.** Two slots still went to `core not
engaged`, consecutively and right after availability completed. The harness
reads the engaged cores about two seconds before the slot and the node
checks them when it authors; a core freed in between leaves an assurance
that was valid when sent and stale when used. Whether the reference's view
also lags the node's by a block fetch is not yet separated out — a run now
prints the engaged set whenever it moves, which is what will tell them
apart.

Either way the harness is no longer claiming a core it has reason to think
is free, so what remains is a question about the node dropping a stale
assurance rather than refusing to author. That is §22.

Related: §14, the same mistake about the same protocol — a value fixed at
plan time that is a function of chain state. §20, which made it visible by
making it bigger.

---

## 22. One peer can stop a validator authoring, for as long as it keeps sending

**Status:** open, settled 2026-11-25, and **fixed upstream**: polkajam
PR [#1420](https://github.com/paritytech/polkajam/pull/1420) runs the filter
below on every block instead of only on disputes. Rebased onto upstream main
`e35d1b15b` and marked ready for review on 2026-12-02; open here until it
lands and the pin moves to a commit carrying it. First seen 2026-11-18
(`sessions/n3n4-3`),
reproduced through §21, and **re-diagnosed from scratch on 2026-11-25
because the mechanism recorded here was wrong.**

### Still live on upstream main, checked 2026-12-02

Re-read at `e35d1b15b` before rebasing the fix, because a fortnight is long
enough for someone else to have closed it. All three places below are
unchanged: `on_assurance_received` still checks leaf, signer, duplicate and
signature and never reads the bitfield; the composition filter is still
gated on `disputes.verdicts.is_empty()`; and `progress` still returns
`CoreNotEngaged` for the whole extrinsic.

**The rebase conflict was our own pin's doing.** The PR was written against
`92a7a16ee`, and `1e11eedfc` -- GP 0.8.1, polkajam#1259, the commit this
harness pins -- flattened `AvailabilityAssurance`: the `statement:
AvailabilityStatement` field became a bare `bitfield`, with a
`statement(anchor)` method to rebuild the signed form. The filter reads
`a.statement.bitfield` on one side of that commit and `a.bitfield` on the
other, which is the entire conflict; the bitfield helper and both tests
merged untouched. Dropping `statement.` also shortened the iterator chain
under 100 columns, so rustfmt rewraps it -- applied, and the branch adds no
`cargo +nightly fmt` diff that main does not already have.

The fix was re-proven rather than assumed to still work. With only the
composition hunk reverted on the rebased branch,
`an_assurance_claiming_an_unengaged_core_does_not_cost_the_block` fails at
`try_author_block` returning `None`, while
`an_assurance_for_an_engaged_core_is_still_carried` passes either way. So
the test still detects this bug as it exists on main today, and is not
merely detecting that some filter ran.

### What this finding used to say, and why it was wrong

It said: *"the node loses a block to an assurance that was valid when it
was sent"* — a core freed between the sender reading the engaged set and
the author checking it. That is not what was happening, and two sessions of
measurement went past it because the harness's log could not tell an
injected fault from an accident of the harness's own.

Two things were true at once and neither was the recorded one.

**The harness had a race of its own.** It read the anchor and the engaged
set in two separate oracle calls, which is two views of the chain: the
reference chain can import a block in between. A run showed the cost
plainly — at one slot validators 0 and 4 claimed core 1 while 2, 3 and 5
still claimed core 0, for the same slot, because their reads landed either
side of the same transition. An assurance whose two halves come from
different blocks is not imprecise, it is **invalid**, and the node is right
to refuse it.

Note which direction that race fires in, because it is the opposite of the
one this finding assumed. If the head *frees* a core between the two reads,
the bitfield claims a subset of what the anchor engaged — still valid. Only
a head that *engages* a core produces an invalid pair. "Valid when sent,
stale when used" was not merely unproven, it was the safe case.

Closed by `stable_anchor_and_cores`: read the head, read the cores, read
the head again, and use the pair only if it did not move. That is provable
from what the oracle already offers and needs no rebuild of it.

**Doing so removed two of the five lost slots** at validator index 1
(`sessions/fix22-k1`, against `sessions/fix41-k1`), and blocks authored
went from 10 to 14. So the race was real and was part of it. It was not all
of it.

### What is actually happening

The harness injects `AssuranceFaultKind::EmptyCore` from the midpoint of
its assurance plan: an assurance claiming a core that carries no report,
signed properly, anchored properly, so that **only the claim is false**. At
index 1 validators 2 and 5 pose it. The run log now says so at the moment
it goes out, which is what finally made the correlation visible:

```
EmptyCore sent in slots   9977695 .. 9977712
node authored (14)        every one at slot <= 9977694
node lost (3)             9977702, 9977703, 9977710
node authored again       9977716
```

**Every block the node authored was before the first faulty assurance, and
every authoring slot it owned inside the window was lost.** It recovered
the slot after the window closed. One peer, one false bit, and the
validator stops producing blocks until that peer stops.

Reproduced exactly across two consecutive runs (`fix22-k1`, `fix22-k1b`):
three lost slots, fourteen blocks, same window.

### Where it goes wrong, in the node

Three places, and polkajam already has the code for two of them.

1. **Receive.** `AssuranceTracker::on_assurance_received`
   (`availability/assurance_tracker.rs:140`) accepts an assurance when the
   leaf is known, the signer is known, it is not a duplicate and the
   signature verifies. It never reads the bitfield — though at that moment
   it holds the anchor, and so could check the claim against that block's
   ρ. A peer's false claim is pooled.
2. **Composition.** `assurances_at` (`:58`) returns the pool unfiltered.
   But `chain/authoring/mod.rs:327-343` *does* hold exactly the filter this
   needs — it drops any assurance claiming a core not engaged in ρ† — and
   gates it on `!disputes.verdicts.is_empty()`, with the reasoning stated
   in its own comment:

   > "So with no verdicts ρ† == ρ and every assurance is still valid,
   > letting us skip the per-core scan entirely (the common case)."

   The premise holds for an honest sender and fails for a dishonest one.
   Nothing makes every pooled assurance valid; a peer need only lie.
3. **Execution.** `progress` (`chain/exec/assurances.rs:63`) then returns
   `CoreNotEngaged` for the whole extrinsic, and authoring fails.

The chain rule at (3) is correct: a block carrying such an assurance *is*
invalid. That is precisely why the filter at (2) has to run unconditionally
— the author is the last party who can keep a peer's lie out of its own
block, and it already knows how.

**Guarantees are the instructive contrast**, and the asymmetry is the
single clearest way to put the question: block composition re-checks every
guarantee it holds and **skips** the ones that no longer apply. Assurances
are fatal instead. Whether that is deliberate is the first thing to ask.

### The lane could not see it, which is now fixed

`n4_ce141_invalid_assurance_excluded` exists to ask whether an invalid
assurance stayed out of the block. In the runs above it never appears at
all — 113 rows of `n4_ce141_inclusion_not_exercised` instead — because the
node does not produce the block that would have excluded it.

**A lane that only ever looks at blocks cannot see a missing one**, and
"the node authored no block" was this row's own precondition. So the lane
graded itself out of existence at exactly the moment it mattered: the
node's worst answer scored as *no coverage*, which on a report is
indistinguishable from a window that simply missed.

`n4_ce141_invalid_assurance_cost_a_block` closes it. The slot driver
already learns which slots the NUT owns — `author_block` answers `None` for
them — and the driver only reaches a slot the head has not passed, so a
slot it records is one the node had and did not take. `LostTurns` then
attributes a lost turn to an assurance only when all three hold: the turn
came after the assurance was sent, the anchor was **still the head** at
that slot (read off the chain, so the block the node would have built was
that anchor's child), and the assurance was one of the deliberately faulty
ones. An honest assurance the node could not author past is a node that
cannot build from valid input, which is N1's to report.

The row grades the **slot**, not the offer. A slot is lost once however
many peers had a false claim pooled for it, and one row per offer turned
three lost slots into eight hard failures in the first live run — which
reads as eight defects.

It also blames only `EmptyCore`. The other two faults are refusable the
moment they arrive — `WrongAnchor` names no block the node has, and
polkajam answers `BadSignature` by closing the connection, which every
run's log shows four times over. `EmptyCore` passes every check a receiver
makes: well formed, signed by the validator it claims, anchored at a real
block, and false only in the claim. It is the one fault that can still be
in the pool at composition, so it is the only one that can cost a slot.
The first version blamed all three and named peers whose assurances the
node had already thrown away.

Posed in the stand-in by `SimFault::AssuranceCostsTheSlot`, which pools an
assurance that does not hold and lets the engine refuse to compose. That
refusal is the engine's own rather than something the test simulates: it is
the same code polkajam runs.

**It under-counts, deliberately.** Across three runs the node logged five
`core not engaged` errors and the row claimed three of them. The other two
fail the "anchor was still the head" test, and the harness does not guess:
a lost turn it cannot tie to a specific assurance is one it does not
attribute. So the row is a floor on what the defect costs, not a measure
of it.

### What is deliberately not claimed

- Not that the node must accept the assurance. It must not; the block
  would be invalid.
- Not that the sender is doing anything the protocol permits. It is not —
  this is the harness misbehaving on purpose, which is what fault injection
  is for.
- Only this: **a node should lose the peer, not the slot.** One peer's
  provable lie costing a validator every block it owns is a denial of
  service that one unconditional filter — already written, already in the
  file — would close.

`simple.md` does not settle whether a receiver must validate an assurance's
bitfield before pooling it; it is thinner here than the on-chain rule is.
That is worth asking alongside the defect rather than instead of it.

---

## 23. The row grading a node's assurance bits compared them against a slot — CLOSED 2026-11-18

**Status:** found and fixed the same day, on the fourth live run
(`sessions/n3n4-4`) — the first run in which polkajam ever sent an assurance
of its own, which is the only reason the row ran at all.

`n4_ce141_bits_have_reports` asks whether every core an assurance claims
carried a report. It failed 45 times out of 45, with evidence that gives
itself away:

```
the assurance for anchor 2e13e595 claims core(s) [0] that carried no report;
  cores with reports were [50520]
```

There are two cores in `tiny`. `50520` is a slot number truncated to `u16`.
The set was built from

```rust
.guarantees_prehashed().into_iter().map(|(_, core, _)| core as u16)
```

and `Extrinsic::guarantees_prehashed` returns
`(WorkReportHash, Slot, &GuaranteeSignatures)`. The second element is the
slot the guarantors attested at; the core index lives on the report. So the
row compared core indices against truncated slots, which can never match,
and **failed every assurance a conforming node sent**.

The same helper is used correctly a few lines away in N3's `included`, where
only the hash is taken, which is presumably how the shape passed review.

**The fix.** Read `guarantee.report.core_index` off the guarantees
themselves — and off the **whole chain**, not only the node's own blocks,
which was a second defect in the same three lines. A core is engaged by
whichever block carries the guarantee; the node authors one slot in six, and
now that the reference pools what the node distributes (§21) the engaging
block is usually the reference's. Reading only the node's blocks would have
left the row failing for a new reason as soon as the old one was fixed.

**Why nothing caught it.** The row needs the node to send an assurance, and
until §21's first half landed no live run had ever engaged a core, so
polkajam never assured and the row never ran. The simulated node's
assurances go through `n4_inclusion_sim_it.rs`, which builds its context
directly and does not exercise this derivation. A row can be wrong for
months if nothing ever reaches it.

Related: §18, the same kind of row — one that could not pass a conforming
node — found the same way, by a live run finally reaching it.

---

## 24. A reconnection re-fetched shards the node had rightly let go — CLOSED 2026-11-18

**Status:** found and fixed 2026-11-18 on the fifth live run
(`sessions/n3n4-5`). A regression §20 introduced and §20's own widening
exposed, which is the tidiest kind to find.

`n4_ce137_answered` and `n4_ce138_answered` failed 19 times each against a
node that had answered the first request correctly:

```
the NUT reset the CE 137 stream for root 5969ac3b index 1
```

Five passes, nineteen failures — one pass per emulated validator, then
failures. The availability exchange is spawned per **connection**, not per
run, and a run re-dials. Every reconnection re-ran the whole thing: fetch
the shard, fetch the segments, then assure. By the later rounds the report
had left the core and the node no longer held the bundle, so it refused —
correctly — and the lane scored each refusal as a hard failure.

It was latent before. With §20's twelve-slot window a peer reconnected once
or twice and the repeats were few enough to pass unnoticed; widening the
window to the rest of the run turned two repeats into five and the rows
went red.

**The fix.** The fetches are claimed once per validator per run, in
`EmuShared::fetched_shards`. Assuring is deliberately *not* claimed: a
validator assures every slot, and a reconnection should pick that back up —
which is the whole reason the exchange is spawned per connection in the
first place.

The claim is taken *before* the attempt, so two connections for one
validator cannot both fetch, and given back if the attempt never reached
the node. A refusal counts as reached — that is an answer, and the serve
rows grade it — but a stream that never opened is a connection dying, and
without the give-back that validator would lose its fetch for the whole
run. The first cut of this fix claimed unconditionally and the next live
run graded three validators' fetches instead of five, which is how the
distinction showed up.

Reconnection had a second, smaller effect on the assurance loop, fixed with
it: the loop restarts at the plan's first slot, which is by then in the
past, so `sleep_until_lead` returned at once and the offer was recorded
against a slot its anchor had nothing to do with. The inclusion rows read
`sent_in_slot`, so a stale one sends them looking at the wrong blocks. Slots
already past are now skipped.

**What it says about the others.** §20 widened the window for a good
reason, and widening it turned a latent defect into a visible one and then
found a second (§23) by finally reaching a row. Both were already there.
A longer run is a stronger test, and this is the third time in one day that
making the harness ask more questions has found the harness wrong before it
found the node wrong.

Related: §21, the same shape — an availability plan written once and
re-used while the chain moves past what it describes.

---

## 25. Only the validators the node dialled ever asked it for anything — CLOSED 2026-11-18

**Status:** found and fixed 2026-11-18 on the seventh live run
(`sessions/n3n4-7`), by comparing subject counts between runs rather than
looking for red.

The availability exchange — the CE 137/138 shard fetch, the CE 139/140/148
segment fetches, and the assurances that follow — was started on the accept
path only, the connections the **NUT** opened to the harness. N0's
preferred-initiator rule means the node dials some peers and waits for the
rest, so roughly half the emulated validators never ran it at all. A run
fetched shards for three validators out of five.

Nothing failed. Three passing rows and five passing rows read alike, and the
missing two produced no row to be missing. It surfaced only because §24
changed the count and the two runs either side were compared.

This is the same defect, in the same function, as the one the dial path
already carries a comment about:

> This was missing, so a run whose designated sender was a peer the emulator
> dialled had no distributor at all and sent nothing — the node never saw a
> CE 135 and the inclusion row failed with no trace of why, in half the runs.

That note was written for `start_report_distribution` and
`start_availability` never got the same treatment.

**The fix.** Start it on both paths, with one correction that the second
path makes necessary: a peer can now have two live connections driving the
exchange at once, and the assurance loop's "the head has not moved" guard
was a local, so two loops would each think they were first and put two
assurances from one validator under one anchor — the exact thing the guard
exists to prevent. The last anchor assured is now shared per validator and
checked and claimed under one lock. The shard fetch was already claimed per
validator by §24.

**What it broke, and what that exposed.** Driving the exchange from both
sides made `m2-sim`'s N4 inclusion test fail for exactly one validator in
five — the one the test has dial the node. The mock transport carries no
peer identity, so the stand-in could attribute an assurance only on
connections *it* had opened; once a validator's assurance could arrive on
one the node merely accepted, it was dropped unattributed.

A real node reads the sender's index off the connection's certificate. The
stand-in now recovers it from the signature instead: CE 141 carries no
validator index, but exactly one validator's key verifies a given
assurance. That answers the same question from what is on the wire, and
leaves the stand-in no longer dependent on which side opened the
connection.

**What it says about coverage.** Three of the defects found today were
invisible as failures: §19 and §20 showed as rows reporting *nothing*, and
this one as fewer subjects than the run deserved. A report that is green
because a question went unasked looks exactly like a report that is green
because the answer was right.

---

## 26. The segment-shard justification was checked against the wrong tree — CLOSED 2026-11-19

**Status:** found and fixed the same day, on the first live run in which a
package exported anything (`sessions/n4-exports-1`). A harness defect that
the simulated node was structurally unable to see.

`n4_ce140_justifications_verify` failed five times out of five against a
node that was serving correctly:

```
CE 140 for root f38a03cd index 0: 0: did not verify, 1: did not verify,
  2: did not verify, 3: did not verify
```

Every one, not some, which is the shape of a bad input rather than a bad
proof.

A segment justification proves that a slice sits at its index in a Merkle
tree built over **every segment the package exported**. Checking one needs
the size of that tree. The runner passed the size of the *request*:

```rust
segment_index,
shards.requested.len() as u32,
```

**Why the simulated node could not catch it.** `n4_sim_it` held two
segments and asked for both, so `requested.len()` and the true count were
the same number. They are the same number in every arrangement the test
could make, because the test chose both. The two only come apart when a
package exports more than a run asks for — and until §17's fix landed, no
package exported anything at all, so the live surface could not come apart
either.

That is a blind spot with a shape worth naming: a test that supplies both
sides of an equation cannot discover that the equation is wrong.

**The fix, and the second number it took to get there.** `AvailPlan`
carries `segment_count`, `SegmentShardsServed` records it, and the check
uses it. What that number *is* took two live runs to settle, because three
of them meet at this call site:

| | |
|---|---|
| what a run asks for | `MAX_SEGMENTS_ASKED`, capped — what the code used |
| what the package exported | `exports_count` — the first fix, still wrong |
| what was actually coded | the exports **plus their import-proof pages** |

`import_proof_pages` appends one page per `PROVEN_PER_SEGMENT` (64)
segments to the vector *before* the set is erasure-coded
(`chain/logistics.rs:151`, `availability/mod.rs`: `segments.append(&mut
proof_segments)`), so a four-export package is coded as five segments. The
engine states the same formula at its maximum in
`jam_types::max_export_segments`, which is the cross-check that this is the
rule rather than an arithmetic that happens to fit.

The first fix passed the sim and failed live, which is what sent the search
to the engine instead of to another guess.

**Proven.** `n4_sim_it` now holds four segments and asks for two. The
honest node passes with the fix and fails all five rows without it, which
is the live failure reproduced on demand in 0.16 s.

**Why the simulated node cannot model the second half either.** It codes
exactly the segments it is handed and appends no proof pages, so for the
sim `segments.len()` really is the tree size. That is why the first fix
passed there and failed live. The count is a property of how a segment set
was produced, not a formula that holds everywhere, which is why it belongs
on the plan rather than being derived at the point of the check.

**Measured after the second fix** (`sessions/n4-exports-3`):
`n4_ce140_justifications_verify` five of five HARD PASS, with CE 139's
rows passing alongside. All three segment protocols have now been put to a
real node: CE 139 and CE 140 answer and verify, and CE 148 is declined,
which `simple.md:663` allows and the row records as Soft.

Related: §23, also a row that could not pass, also found the first time
anything reached it. §17, which had to be closed before this could be seen
at all.

---

## 27. The CE 134 mapping row asked for a mapping no node can send — CLOSED 2026-11-19

**Status:** found and fixed the same day, while building the importing
package §17 was waiting on. A harness defect, in a row that had never run
against anything.

`n3_ce134_shares_the_submitted_package` graded the segments-root mappings
on a share the node sends, and asked that they name **the package being
shared**:

```rust
let names_it = share
    .mappings
    .iter()
    .any(|(package, _)| package.0 == submitted.package_hash);
```

They never can. The mappings are `len++[Work-Package Hash ++
Segments-Root]` (`simple.md:449`), and `simple.md:412-415` says what they
are for: a guarantor may share a package only once "all import segments
have been retrieved. Note that this will involve mapping any WP hashes in
the import list to segments-roots." The mapping is the **import list's**
resolution, carried to the co-guarantors so they can fetch the same
segments and check the bundle against them.

The package being shared cannot appear in it. Its own segments-root does
not exist yet — producing it is the refining the share is asking for.

polkajam agrees, and says so in one line: `collect_imports` builds the
lookup from `RootIdentifier::Indirect(wph)` entries of the import list
(`chain/logistics.rs:51`), and `guarantor.rs:244` puts exactly that
`sr_lookup` into the sharing context.

**Why nothing caught it.** The row was gated on the mappings being
non-empty, and mappings are empty for a package that imports nothing,
which was every package this harness built. The gate never opened, so the
row never ran — against a live node or a simulated one. It was counted,
correctly, as unproven (§17), and the unprovenness was read as "waiting
for an arrangement" rather than "waiting to be found wrong".

The gate also made the most plausible defect unreportable. A node that
fetched its own import segments and never passed the resolution on sends
*no* mappings — and a row that only looks at shares with mappings cannot
fail that node.

**The fix.** `n3_ce134_maps_the_imported_package`, in a check of its own
(`n3_ce134_mappings`) because it is gated on something no other row needs:
a submission that imports. The submission carries what it imported from,
so the row compares against a known pair rather than against a shape:

| | |
|---|---|
| the key | the hash of the package imported from |
| the value | that package's `exports_root`, as the engine computed it |

Both halves, because a node that sends the right key under the wrong root
has resolved the import *wrongly*, and `simple.md:444-446` lets the
receiving guarantor trust the mapping blindly — so a wrong one sends it to
fetch the wrong segments.

**Proven.** `m2-sim/tests/n3_ce134_mappings_sim_it.rs` passes the pair a
conforming node sends and fails three ways of not sending it: no mappings
at all, a mapping for some other package, and the right package under the
wrong root. The positive is in the same arrangement as the negatives,
because a row that is absent is not a row that passed — which is the whole
of how this one survived.

**And the run can now ask it.** The last submission of a run imports
segment 0 of the first, by work-package hash. It is gated on the chain: a
guarantor resolves that hash out of the packages its chain has seen
(`state_db.rs:1309`), so until the guarantee for the exporting package is
in a block the import names nothing — and a node asked too early does not
refuse the submission, it takes it, fails to fetch, and never shares. That
would read on the report as a node refusing to share a package it was
given. So the builder checks first and skips rather than poses a question
the node cannot answer, and the row says it was not exercised.

Related: §18 and §23, also rows that could not pass a conforming node;
§26, also found the first time anything reached it. Three of the four were
invisible for the same reason — nothing had ever asked.

---

## 28. The spec moved under P3's design, and nothing said so — CLOSED 2026-11-20

**Status:** CLOSED. The repository is re-pinned to `simple.md` at **aa0e2b8
(2026-10-26)**, every citation renumbered against the old text, the CE 144
and CE 145 codecs rewritten, and DESIGN's N5 rows re-specified. Opened
2026-11-19 while checking §4's citations.

**What this finding got wrong about itself.** It said:

> Nothing is wrong in the code: N5 and N6 do not exist yet.

The *lanes* do not exist. The **codecs do**, and they modelled the
superseded wire in full: `AuditAnnouncementMsg` with its `Tranche` byte,
`Evidence` with `Tranche0`/`Subsequent` variants, `SubsequentEvidence` with
its no-show list, and a `Judgment` whose guarantee was an `Option` appended
after the signature. Fourteen tests asserted those shapes, three of them
hand-built byte vectors. §11 and §15 are the same defect — a codec that is
a shape model rather than the wire — and this is a third instance, found
before a lane was built on it rather than after.

**The four hunks, and what each cost:**

| section | change | cost |
|---|---|---|
| Shard assignment `:506-521` | $R$ for 6 validators, 2 → 3 | none. §10 had already taken 3 from the engine, before the spec said so. The citation's range is unchanged |
| CE 138 `:558-583` | `Auditor -> Assurer` becomes `Node -> Assurer`; non-validators may request, assurers may throttle | none behaviourally. The section grew three lines, so its own range and everything after it moved |
| CE 144 `:746-785` | announcement restructured | the codec, its tests, and DESIGN's N5 rows |
| CE 145 `:787-828` | judgments batched, guarantee moved inside the discriminator | the same |

**The three shape changes, as the lane must now assert them.**

*The tranche is not on the wire.* An announcement carries an `Intent` byte
— 0 for the initial tranche, `1 ++ Core Index` for a later one — and a
recipient derives the tranche from the signature's VRF output
(`:769-771`). The old codec sent a `Tranche` field no conforming node
reads.

*No-show evidence is gone.* A later-tranche announcement names one
work-report on one core and proves the requirement with `S(r)` alone. The
list of previous-tranche announcements standing for the no-show count does
not exist.

*The guarantee moved inside the validity discriminator.* `Validity = 0 ++
Guarantee (Invalid) OR 1 (Valid)`, so on a negative judgment the guarantee
sits **before** the work-report hash rather than after the signature. This
is the change most likely to be got wrong by someone patching the old
struct, because an `Option<Guarantee>` appended at the end still compiles,
still round-trips against itself, and is wrong on the wire by the width of
a guarantee. The codec's test asserts the hash's *position* after the
guarantee, not merely that both are present.

**Both protocols batch.** CE 144 sends `[Announcement]` and CE 145 sends
`[Judgment]`, and CE 145 may mix auditors, work-reports and epochs in one
message (`:814-815`). A lane expecting one value per message would fail a
conforming node on its first batch.

*Corrected 2026-11-20:* this paragraph originally called each of those a
"length-prefixed vector". They are not. `:148-152` says a sequence not
preceded by `len++` takes its length from context, and "in the case of a
message consisting of a single sequence, the length of the sequence is
implied by the message size in bytes". So `[Announcement]` and `[Judgment]`
are the items concatenated with no count in front, and a reader decodes
until the message runs out. §33 records what that error cost.

**The re-pin, and why it was not optional.** DESIGN §2 states the
invariant: *"Every `simple.md:NNN` in this repository refers to that
revision."* Re-specifying N5 against HEAD while the rest cited a96dc6b
would have broken it, and a repository carrying two spec revisions without
saying which is which is the defect class §6 and §7 record. So the pin
moved and everything moved with it.

**How, and what it cost.** Mechanically, against the old text rather than
by eye. Each `simple.md:NNN` citation was read at a96dc6b, matched
byte-for-byte against aa0e2b8, and rewritten only where exactly one
candidate matched: **93 renumbered across 14 files**, 157 already identical,
and the rest reported rather than guessed. Of those reported, all but four
were CE 144/145 citations being rewritten anyway.

Two lessons worth keeping:

- **Most citations moved by +3, and the ones that mattered did not.** The
  CE 144/145 citations moved by −2, −6, −8 or changed outright. Renumbering
  by a constant offset would have left the N5 citations plausible and
  wrong.
- **Do not run the renumberer over a file already written against the new
  revision.** Several citations in the rewritten codec were renumbered a
  second time, because their *old-revision* text happened to match
  somewhere else at HEAD — `:819` became `:811`, `:825` became `:819`. They
  were caught by reading every citation in that file back against HEAD,
  which is the check this work ends with and the one worth repeating on any
  future re-pin.

**What it does not close.** §4's question survives: the size-cap wording is
untouched since 2026-03-22, so it is still unanswered at HEAD.

## 29. A validator connection dies mid-run, and nothing re-dialled it — CLOSED 2026-11-19

**Status:** CLOSED 2026-11-19. The consequence is fixed and measured here;
the cause turned out to be a node defect and is §30.

Found 2026-11-19 while checking whether the advisory bumps had
broken anything. It is neither the bumps nor the re-pin: it reproduces on
both pins and both dependency sets.

The node loses its connection to one emulated validator part-way through a
run and does not get it back:

```
ERROR guarantee_broadcaster  failed to send guarantee to eled3vb5...:
      Error opening stream: Not connected to the peer
WARN  authoring  Ticket broadcast failure, communication error with peer
      eled3vb5...: Error opening stream: Not connected to the peer
```

That SAN is **validator 4** (`SecretKeyset::trivial(4)`). In
`sessions/bumps-1` the node went from five peers to four 102 seconds in and
stayed there, and the rows it cost were scattered across lanes that have
nothing to do with each other:

| row | lane | what the report said |
|---|---|---|
| `n2_self_proxy_ce132_all_peers` | N2 | "did not reach peer(s) [4]" |
| `n3_ce133_shares_with_both_co_guarantors` | N3 | "never opened CE 134 to validator 4 ... it reached {0}" |

Read off the report these are two unrelated node defects, one about ticket
broadcast and one about work-package sharing. They are one connection.

**Why it stayed dead.** `preferred_initiator` makes the *emulator* the one
that dials for validators 3 and 4, so the node is right to sit and wait
(`simple.md:70-80`). On this side `dial_nut` returns when its connection
ends, and both call sites discarded that with `let _ =`. The task finished,
nothing re-dialled, and nothing was logged — the harness did not know it
had lost a peer, and neither did the report.

**Counting it properly.** The first version of this entry said the drop
happened in most runs. That was wrong, and the way it was wrong is worth
keeping: three of the four occurrences were at 250 s, 259 s and 360 s into
a 300-second window — the run tearing its own dial tasks down at the end.
Only `bumps-1` lost a peer mid-run. Timestamps distinguished them; counting
log lines did not.

**The fix, in two halves.** A keep-alive, because quinn defaults to a
30-second idle timeout and **no** keep-alive and this harness set neither,
so any quiet link was a candidate. And `hold_connection`, which re-dials
when a connection ends and says so, for the peers this side is responsible
for initiating.

**Measured** (`sessions/keepalive-1`, the seed that failed before): no
`Not connected` in the node's log at all, five peers for the whole window,
and the hard rows back to the five known ones — `n2_self_proxy_ce132_all_peers`
and `n3_ce133_shares_with_both_co_guarantors` both gone.

**The cause, since 2026-11-19: §30.** The node closes the whole connection
when it will not accept a message, and the harness spoils one assurance per
validator partway through every run. Validator 4's is signed with the wrong
key, so from the spoil slot on, each of its assurances cost it the
connection — which is the "every 37 seconds" above.

Two things in this entry were wrong, and both are worth keeping. The
hypothesis — that the node was *also* dialling validator 4 and the two
connections displaced each other — was already contradicted by the run that
proposed it: `nut_waits_where_not_preferred` reads the whole log, not the
opening, and it passed. And "it is still only validator 4 — never 3" was an
artefact of this entry's own fix: validator 1 was being dropped twice as
often, on a connection the node re-dialled itself, and the fix logged only
the side the harness dials. A log that covers half the subject will find
half the pattern and make it look like the whole one.

Related: §18, §23 and §27 — rows that failed for reasons that were not the
node's. This one differs: the row was right and the *subject* was missing.
The node really did not reach validator 4, because there was nothing there
to reach.

## 30. A message the node refuses closes the whole connection — CLOSED 2026-11-25

**Status:** closed 2026-11-25. **Not a defect — intended behaviour**,
answered by polkajam in issue #36: *"If you send a malformed message then
you are not following the protocol and PolkaJam will close the connection.
This is intended."* The stated reasons are avoiding a DoS and clearing a
transient connection fault by turning it off and on again.

The finding had already concluded this was a policy question rather than a
bug, and had already kept the row **Soft** on that reading. The answer
settles the policy in the node's favour, so the row stays soft permanently
rather than pending a decision, and the escalation stops being something
the harness reports as wrong.

**What the finding keeps.** The cost is real and the measurement stands:
refusing one message takes down every unrelated protocol in flight with
that peer, and a peer cannot tell "this message was rejected" from "this
connection failed". That is recorded as a cost, not an accusation — and
it is why the harness reports each close in the node's own words rather
than silently.

Found 2026-11-19, chasing §29's
open half: a connection to one emulated validator that ended every few
slots and nothing could explain.

The node answers a message it will not accept by closing the QUIC
connection, with an application close that says what it did not like:

```
closed by peer: Bad assurance: Invalid message (code 257)
closed by peer: Invalid guarantee: Invalid work report hash (code 257)
```

A CE stream has one way to be refused. The acceptor resets it, and that
reset *is* the rejection: "resetting/stopping of a stream by the stream
acceptor should be considered rejection of the request or failure to
process the request" (`simple.md:115-120`, at a96dc6b, the revision
`DESIGN.md` §8 names — and byte-identical at those same lines at aa0e2b8 and
at the current pin 0657635, so §28's spec drift does not reach this). Closing the connection
instead takes every other protocol with that validator down with it —
block requests, ticket distribution, package sharing, availability — none
of which had anything to do with the message that offended.

**The evidence, from `sessions/teardown-2`.** The harness spoils one
assurance per validator from a chosen slot, and which fault each poses is
fixed by index (`spoil_for`, `peer % 3`): validators 0 and 3 send a wrong
anchor, 2 claims a core carrying nothing, **1 and 4 sign with the wrong
key**. From the spoil slot at t=217.9 s:

| validator | fault posed | assurances after the spoil | connections closed |
|---|---|---|---|
| 0 | wrong anchor | 6 | 0 |
| 1 | **bad signature** | 16 | **16** |
| 2 | empty core | 18 | 0 |
| 3 | wrong anchor | 18 | 0 |
| 4 | **bad signature** | 8 | **8** |

One close per bad-signature assurance, none anywhere else. The controls are
in the same run and on the same transport: validator 3 is dialled by the
same side as 4 and sends its assurance in the same instant, and its
connection survived the whole window. **An assurance the node cannot accept
is fine; an assurance it cannot verify costs the connection.**

The second reason closed one connection each on validators 0 and 1. That is
the same behaviour reached through CE 134 rather than CE 141, which is what
`bumps-1` — the session §29 was written from — had been showing all along.

One more control, found by running the lanes wrong. `sessions/teardown-1`
was launched without `--lanes`, so N3 and N4 never ran, no assurance was
ever sent — and across the whole 300-second window the node closed nothing
and held five peers throughout. No invalid message, no close.

**It reproduces.** `keepalive-1`, `bumps-2`, `repin-1` and `n3-imports-1`
all show it, before this was understood: in each, validator 4's *last*
assurance is the first one whose anchor diverges from validator 3's, which
is the spoil slot, and the connection never came back. Validator 1 poses
the same fault and was dropped just as often — invisibly, because the node
is the preferred initiator there and re-dialled itself within the
millisecond.

**What it costs a report.** §29's table: `n2_self_proxy_ce132_all_peers`
"did not reach peer(s) [4]" and `n3_ce133_shares_with_both_co_guarantors`
"never opened CE 134 to validator 4". Two lanes, two unrelated-looking node
defects, one connection — and neither row is about assurances at all.

**The hypothesis this replaces.** §29 proposed that the node was also
dialling validator 4 despite not being the preferred initiator, the two
connections displacing each other. That was wrong, and the run already had
the answer: `nut_waits_where_not_preferred` reads every `NUT_INITIATED`
observation in the log, not just the opening ones, and it passed. The node
never dialled 3 or 4 at all. What made the hypothesis attractive was that
validator 4's drops were the only ones visible — and that was an artefact
of §29's own fix, which logged re-dials on the side the harness dials and
said nothing on the side it accepts.

**The row.** `rejection_keeps_the_connection` (Soft), which reports each
close with the node's own code and reason. Soft on purpose: `simple.md`
gives the stream reset as the way to reject but nowhere forbids closing the
connection, and hard-failing a node on a rule nobody wrote is the mistake
§18 and §27 record.

Two write-ups, because the question splits in two. Whether the escalation
is allowed at all is the spec author's to answer (`ask_dave_rejection.md`),
and the behaviour itself is polkajam's to hear about
(`ask_polkajam_rejection.md`). If the answer is that a rejection must stay
on its stream, this row becomes Hard.

Writing them turned up two things the finding did not have. The measured
table is the source read back rather than a sample:
`AssuranceTrackerError::is_misbehaviour` is true for one variant, returned
from the signature check alone, so a wrong anchor returns `UnknownLeaf` and
an empty-core claim is never looked at — three of the five faults *cannot*
reach the close and two must. And the escalation is deliberate, not an
oversight: `Connection::handle_misbehaviour` adjusts reputation and closes
the connection in the same two lines, and `Stream::peer_misbehaved`'s own
comment assumes the connection is already gone. That makes this a policy
question rather than a bug, which is how both write-ups put it.

The spec reading also came out stronger than "nowhere forbids it". Every
refusal `simple.md` describes is a stream reset — `:115-120`, and again at
`:252` and `:336`, the latter for a ticket the node cannot verify because
finality is behind — not the same as a signature that fails, but the
closest the document comes to declining something it cannot check. The one
connection close it prescribes is at the certificate level (`:20`), and the
one behavioural consequence it puts at connection level (`:82-84`) is about
builders proving their credentials, not validators, who are instead asked
to stay connected to one another (`:61-63`). None of that forbids the
escalation, so the row stays Soft; all of it is why the question is worth
asking.

`crates/m2-sim/tests/n0_connection_close_sim_it.rs` grades both directions
against a stand-in that closes on a refusal, with the honest node as the
control. Both runs put the same bytes on the wire; only the answer differs.

**Live** (`sessions/teardown-4`, 581 rows): thirteen closes, thirteen rows,
each naming the validator, the node's own wording and code, and the instant
— which is the same clock the trace records, so a row points at the bytes
that preceded it. Eleven were `Bad assurance: Invalid message`, eight of
them validator 4's and three validator 1's; the other two were
`Invalid guarantee: Invalid work report hash`, one each on validators 0
and 1.

**What made it findable.** `handle_connection` discarded the error that
ended its accept loop, so every connection death looked alike. The
transport now reports the end as [`ConnectionEnd`] — the peer's close with
its code and reason kept apart from an idle timeout and from this side
hanging up — and the emulator records every one, on the connections it
dials and the ones it accepts. The accepted half had never been logged at
all, which is why validator 1 went unnoticed through five sessions.

---

## 31. Only one package a run submits can carry an on-chain effect — REWRITTEN 2026-11-26

**Status:** open as a harness limitation, **narrowed on 2026-11-29** by the
run this finding asked for, and **rewritten on 2026-11-26 because the
mechanism and the measurement recorded here were both wrong.**
The limitation is real; almost everything this finding said about why was
not. Found 2026-11-20 while building N6, the first lane to need anything
from *accumulate* rather than from the wire.

### What this finding used to say, and why it was wrong

It said: the availability plan is built from the first report the node
distributes, so the harness assures exactly one report per run, so **the
first package is the only one whose accumulate ever runs**. And it cited
`sessions/n6-2` as having accumulated exactly once.

**Neither half survives contact with the evidence.**

The plan governs the *fetches* — CE 137 through CE 140 and CE 148 all name
`plan.erasure_root` or `plan.segments_root`. It does not govern the
assurance. `drive_availability` signs with
`sign_assurance(peer, anchor, &engaged)`, where `engaged` is **every core
carrying a report at that moment**, read fresh each slot. That has been true
since `cafeba3` on 2026-11-18 — two days *before* this finding was written,
which is the part worth being uncomfortable about. The claim was never
checked against the code it described.

And `sessions/n6-2`, the session cited as proof, did not accumulate once:

```
13:53:00 ... #0 Bootstrap Service Accumulate, 0h @9907730
13:53:30 ... #0 Bootstrap Service Accumulate, 0h @9907735
```

Two packages, five slots apart, one per core. A fresh run at index 1
produced three. The harness log says plainly that both cores are assured:

```
[availability] validator 0 sees cores [0, 1] engaged at slot 9992222, was Some([])
```

So "every later package is guaranteed, included, and then sits there" is
false, and the rule drawn from it — that no later package's accumulate can
run — is false with it.

### What is actually constraining it

A core carries one report at a time. It is engaged when a block carries its
guarantee and freed once the report is available, and the guarantor rotation
holds a validator on one core for `rotation_period()` slots, which is four
under tiny.

So a soliciting package submitted one slot behind the honest one is
addressed to **the core the node is still holding, which the honest package
has just engaged**. It is not guaranteed, so it is not included, so it never
accumulates — and the reason has nothing to do with being second.

**Measured 2026-11-26**, solicit moved to its own submission one slot behind
the honest one, 300 s window, index 1:

```
[builder] slot 9992221 solicits N6's preimage in package 00f47753
[preimage] the solicit in package 00f47753 never reached the chain's state
```

while two other packages accumulated at 9992226 and 9992228 inside the same
run. The solicit package appears nowhere between those two lines: never
guaranteed, never included.

A second run placed the solicit last of eight submissions instead, eight
slots out, and failed a *different* way — the announcer's first wait, for
the submission to go out at all, expired before it did. Two placements, two
unrelated failures, neither of them "later packages do not accumulate".

### What the run it asked for found

**Measured 2026-11-29, twice, seeds 1 and 2.** The solicit moved to a
submission of its own eight slots behind the honest one -- two rotations
out, in the slot that already sat empty between the last fault and the
first share. The announcer's first wait was counted from that slot instead
of from when the run is planned, which is what defeated the second attempt
above: the run aims into the *next* epoch, so a flat twelve-slot budget was
spent mostly on waiting for the slot to arrive.

**The engagement this finding blames is no longer what stops it.** The node
refined the package in its own slot and a report for it reached a block:

```
[assignment] slot 10038884 solicits on core 1; the honest package took core 1 at slot 10038876
[availability] validator 4 sees cores [0, 1] engaged at slot 10038886, was Some([0])
[availability] validator 4 sees cores []     engaged at slot 10038891, was Some([1])
[preimage] the solicit in package 836ed5f2 never reached the chain's state, and it reached a block
```

`EngagedCores` reads the chain's state, so engaged means guaranteed *and*
included. Five slots later the core was free and the service had never run:
one `Bootstrap Service Accumulate` in the whole run, and it was the honest
package's. The report timed out on the core without becoming available.

The second run, a different seed and the other core, is the same shape to
the slot: submitted 10038968, engaged 10038970, freed 10038975. Both
windows sit in the *honest* half of the assurance plan -- which spoils from
10038895 and 10038980 respectively -- so the deliberately faulty half is
not the cause either.

**What this changes.** A second on-chain effect is not waiting on
scheduling. A core two rotations out is free, and a package aimed at it is
guaranteed and included. It was waiting on **availability**, and the first
cause written here for that was wrong: it blamed the availability plan
covering one erasure root. A plan's root governs which shards get fetched
over CE 137/138/139/140/148. It has nothing to do with whether a report
becomes available, because an assurance bitfield names cores, not roots.

**The real cause, measured 2026-11-30, is §12.** The harness signed honest
assurances and sent them to the node, and nothing ever pooled them on the
reference chain. The reference chain authors five slots in six, so five
blocks in six carried no assurance at all. A report became available only
when the node's own turn to author fell inside its five-slot window -- and
when it did not, the report timed out, which is every run this finding
measured. Pooling each honest assurance onto the reference chain as it is
sent closes it.

**The workaround is gone.** `Solicit` no longer rides the honest package.
It is a submission of its own again, two rotations out, and with pooling on
it is guaranteed, included, available and accumulated two slots after it is
sent -- `slot 10047992` submit, `slot 10047994` announce. N6 graded five
passing rows on it. The honest package is back to one job, which is what N3
and N4 grade.

**What was kept from the two runs.** The announcer budgets its first wait
from the slot the solicit goes out in rather than from when the run is
planned; and when it gives up it now says whether the package reached a
block, because the first of these two runs had to infer that from which
core the chain showed engaged. A wait that cannot distinguish "never
guaranteed" from "guaranteed and never available" cannot tell scheduling
from availability, and those have different fixes.

**What it costs a lane that needs two on-chain effects** is less than this
finding first claimed and more than its rewrite did. Two packages do
accumulate. But a submission on a free core is not enough on its own --
that was this paragraph's guess on 2026-11-26 and the runs of 2026-11-29
measured it false. The package was guaranteed and included and its report
still timed out unassured, because nothing pooled an assurance on the chain
that would have made it available. With §12 fixed, accumulates per run go
from one or two to four or five.

**A paragraph removed 2026-11-29.** This finding carried, to the end of
the rewrite that was supposed to retract it, a second copy of the claim
that "the second package's accumulate will never run". It is false, it is
contradicted three paragraphs above it in the same section, and the two
runs of 2026-11-29 measured a second package guaranteed and included. A
rewrite has to delete what it retracts; leaving both readings in place
leaves the next reader to pick one.

**What is left, and it is not what this finding thought.** The availability
plan does still cover one erasure root, and that does still limit how many
distinct roots N4's serve rows get to fetch against. That is a real gap and
§12 records it. But it is about the fetches and only the fetches. It never
had anything to do with accumulation, which needs nothing from the plan,
and writing it down as the cause of an accumulation failure is the mistake
this section is now the record of.

**The rule, and it is the third time this month.** §22 recorded a
mechanism that the code contradicted, and three sessions went past it
because the write-up read as settled. This finding did the same thing two
days after the code had already made it false. Then the rewrite that was
meant to fix *that* named the erasure root, which is a real limitation
sitting one layer away from the symptom, and it survived a day and a merge
because it sounded like the kind of thing that would be true. *A finding
that names a cause must cite the line that makes it true* — a plausible
mechanism and a measured symptom are not the same claim, and pairing them
reads like evidence when it is a guess wearing one. The line this one was
missing is that an assurance bitfield is indexed by core, not by root.

**Why this is not a node finding.** Nothing polkajam did here was wrong. A
report that is not available must not be accumulated, and the node declining
to act on a preimage no service had requested is the rule working.

---

## 32. The node implements the superseded CE 144/145 wire format

**Status:** open, but **not** the node finding it first looked like.

### Re-checked 2026-12-03, on picking N5 back up — still not landed

The park decision below turns on one event: the redesign reaching `main`.
Ten days on it has not, and the gap has widened rather than closed.

- `origin/main` at `e35d1b15b` still has no `crates/node/src/auditing/np.rs`,
  and still answers nothing for `select_cores_to_audit` or
  `later_tranche_from_entropy`. `auditing/mod.rs:202` is unchanged:
  `AnnouncementMessage { initiator, tranche_index, announcement }`, carrying
  declared cores and a 64-byte Ed25519 signature where `simple.md:778` asks
  for a validator index, an intent byte and a 96-byte Bandersnatch
  signature.
- `feat/tranche-redesign` is now **50 ahead of `main` and 25 behind**
  (`git rev-list --left-right --count origin/main...origin/feat/tranche-redesign`),
  against 46/22 on 2026-11-22. Its newest commit is #1422, 2026-11-27, so
  the branch is still being developed and has drifted further from the
  trunk in both directions.
- The announcement path is live on `main`, so the divergence is not
  theoretical: `controller.rs:904` builds the announcement and `:1475`
  sends it over CE 144 on every tranche with reports to audit.

**What changed on this side, and what it is worth.** The announce row still
cannot be written, but the quantity it would assert *can now be computed*.
The harness generates the NUT's Bandersnatch secret and hands it over at
launch, so it can evaluate `a_0` for the node's own key:
`audit::required_initial_announcement` takes `q`, the secret and
`banderout(H_vrfsig)` and returns the `(core, report)` pairs that validator
is obliged to audit. The node's superseded message declares exactly those
pairs, in `cores`. So the behavioural comparison -- *are the cores it
announced the cores the protocol requires* -- is one decode away from being
gradeable, against the format `main` actually sends, with no side taken on
the tranche question.

### The decision was re-taken on 2026-12-03: scaffolding, not format

The park held for ten days and the thing it waited on has not moved, so the
question was re-asked with today's numbers rather than inherited. The answer
is to build the lane and keep the format out of it.

The costs came out differently than the park assumed. The decoder is two
derive-only structs, ~15 lines, recoverable verbatim from `11e1de5^`; the
lane around it is the expense, and **none of that lane is format-specific**.
So the build splits along that line:

- `jamnp_s::codec::ce144_wire` is the only place either shape exists. It
  reads both into one `SeenAnnouncement`, and reports which it found.
- `m2_scenario::scenarios::n5` grades the duty and names no format: announce
  when newly required, never announce a report twice for one block, announce
  nothing for a block that obliged nothing, broadcast to every auditor, and
  announce the reports the computed requirement names. Six checks, fifteen
  unit tests.
- `m2_emu::audit_io` records what arrived, per peer, because `:750-751` asks
  for a broadcast and a row counting messages could not tell that from a
  node telling one neighbour.

The format divergence is one row, and a test asserts the property that makes
this worth doing: against the superseded shape the five duty rows pass and
only the format row fails. Two more pin the seam -- the shapes share no
encoded size below 1050 bytes, which nothing sends, and both paths consume
their payload exactly, so a damaged announcement of one shape is refused
rather than read as a well-formed message of the other.

**What this buys when the redesign lands:** a decode. The lane, the
recording, the context and the rows do not change.

**The rows were posed against a node on 2026-12-03**
(`m2-sim/tests/n5_sim_it.rs`), which the lane shipped without: every row had
been shown to read a hand-built byte string and none had been shown to fire
at a node. The stand-in now announces, and eight faults each cost exactly one
row. Two findings came out of writing it, both about what the current wire
format leaves ungradeable rather than about the lane:

- **Two rows are reachable only through the superseded shape.** A
  current-revision initial announcement declares no cores (`simple.md:762-764`),
  so "announced the required reports" and "announced one report twice" have
  nothing to read on one. Posing either therefore costs the format row as
  well. They become independently reachable when the redesign lands and the
  current shape declares its cores again.
- **The "never twice" rule is two rows, not one**, and which one a run gets
  depends on the shape: per report where the reports are on the wire, per
  message where they are not. That was written into the lane deliberately,
  but it took posing both shapes against a node to see that a list naming
  only one of them reads as a coverage gap in the other.

**The lane ran against a node on 2026-12-03** (`n5-live-1`, polkajam at the
pinned `1e11eedfc`, seed 1, validator index 5, 300 s of observation, lanes
n0-n6). It graded 618 checks, 69 of them N5, and the prediction the lane was
designed around held exactly: **every duty row hard-passed and the format row
was the only N5 failure.**

| row | result | count |
|---|---|---|
| `n5_announced_when_required` | HARD PASS | 4 |
| `n5_announced_only_when_obliged` | HARD PASS | 20 |
| `n5_report_announced_once` | HARD PASS | 20 |
| `n5_announced_the_required_reports` | HARD PASS | 20 |
| `n5_announced_to_every_auditor` | HARD PASS | 4 |
| `n5_announcement_is_current_format` | **FAIL** | 1 |

Four blocks obliged the node, and it announced about each of them to all five
auditor peers: twenty announcements, every one of them the superseded shape.
The run's other four hard failures are all pre-existing and all known --
`ce129_boundary_parent_before_child`, `n2_unknown_epoch_reset_observed`,
`n3_ce146_oversized_refused` (§4) and `n4_ce141_invalid_assurance_cost_a_block`
-- so the format row is the only thing this run added to the ledger, and it
adds a measurement rather than a discovery: §32 already said the node sends
the shape `aa0e2b8` replaced, and the lane was built format-independent
because of it. What was not established until now is that nothing *else*
about the node's announcing is wrong.

**The two findings from the sim work reproduced on the wire**, which is the
part that could not be shown from a hand-built byte string. Because every
announcement declared its cores, the run emitted `n5_report_announced_once`
and `n5_announced_the_required_reports` and never emitted
`n5_one_initial_announcement_per_block` -- the per-report branch of the
"never twice" rule, and the two superseded-only rows, all three reachable
here precisely because the node is on the old shape. When the redesign lands
this run's row list changes shape without any row changing meaning, and that
is worth expecting rather than reading as a regression.

**No harness defect.** Every other lane's first live run found one -- N6 took
four (`n6-1` through `n6-4`, below) -- so a clean first run is the exception
and not evidence that it will stay clean: a single live run is not a verdict
(§4.1), and this one exercised one node, one index and one seed.

**One row cannot be seen when it passes.** `n5_announcement_decodes` is
emitted only on failure, so a healthy run leaves no trace of it at all, where
every other row in the lane reports both ways. That is defensible -- it reads
an observation the emulator logs rather than a property of a decoded message
-- but it means the report cannot distinguish "every frame decoded" from "the
check did not run", which is the distinction the controls exist to make
everywhere else in the lane.

**What it does not do**, recorded so the lane is not read as more than it
is. It does not send, so the receive-side faults in DESIGN's N5 table are
still unimplemented. It does not grade the selection: at tiny `a_0` is every
available report (§48), so what the cores row catches is a core announced
with nothing on it or an available report left unannounced, not a wrong
selection. And the later-tranche rows stay unwritten, which is §48 and not
this.

**One answer landed 2026-11-25** (issue #36) and it is a node-side bug for
whenever N5 unparks: *"Yeah we should accept batched CE 144/145 messages.
This was recently added to the spec so possibly just not implemented fully
yet. Possibly there should be a maximum in the spec but this is likely to
be reworked again for gossiping so not going to worry about that for
now..."*

So the `ConstU32<1>` receive caps on the tranche-redesign branch are an
unfinished implementation rather than a position, batching is something a
receiver **must** accept, and a batch-receive row is a legitimate hard row
when the lane is built. No maximum is coming, deliberately — which means
the row asserts that a batch of two is accepted, not that a batch of N is
refused.

**The other half of that question got no answer**, and is worth re-asking:
`aa0e2b8` is not backward-compatible with `a96dc6b`, and a single positive
CE 145 judgment is byte-identical between the two revisions. Two nodes a
revision apart agree perfectly until the first negative judgment. Nothing
in the document says so.
Found 2026-11-20 while starting N5, and corrected the same day: the fix is
already written upstream, on a branch that has not reached `main`. What is
left is an integration-timing finding, which is a different thing to report
and a different thing to ask. See "Who has already fixed it" below, which
was written after the rest of this section and overrides its framing.

`jam-np` rewrote CE 144 and CE 145 at **aa0e2b8 (2026-10-26)**, which §28
records and which this repository is now pinned to. polkajam at
`d92cadd30` (HEAD 2026-11-18) still sends the shape that revision replaced.

**Measured, from the node's own traffic** (`sessions/n6-5`, five CE 144
streams and five CE 145 streams opened by the NUT):

```
CE 144, 132 bytes:
  74e5b68d…6dad  header hash (32)
  00             tranche
  01             compact length, one entry
  0100           core index 1
  8a897398…b214  work-report hash (32)
  44342640…5e0e  Ed25519 signature (64)
```

That is `Header Hash ++ Tranche ++ len++[Core ++ WRHash] ++ Ed25519`, the
pre-aa0e2b8 shape, to the byte. The current spec asks for
`Header Hash ++ Validator Index ++ Intent ++ Bandersnatch Signature`
(`simple.md:778`), where the tranche is *not* sent — recipients derive it
from the signature's VRF output (`:769-771`) — and the signature is 96
bytes rather than 64.

Confirmed in source rather than inferred from the bytes:
`auditing/mod.rs:202-213` is

```rust
pub struct AnnouncementMessage {
    pub initiator: HeaderHash,
    pub tranche_index: TrancheIndex,
    pub announcement: AnnouncementData,   // cores + ed25519::Signature
}
```

**CE 145 is the same story**, and subtler — subtler than this section
first claimed. Its 103 bytes are
`Epoch(4) ++ ValIdx(2) ++ 01 ++ WRHash(32) ++ Ed25519(64)`, and since
`[Judgment]` carries no length prefix (`:148-152`) and `Validity = 1` is
one byte in both revisions, **a single positive judgment is byte-identical
between them**. The node's CE 145 message above is already exactly what
`aa0e2b8` asks for. The divergence is entirely in batching and in the
negative form, where `aa0e2b8` inlines `Validity = 0 ++ Guarantee` and
`a96dc6b` sent the guarantee as a separate second message. A harness that
only ever saw single positive judgments could not tell the two apart at
all.

**The dates.** `auditing/mod.rs` was last changed by #1319 on 2026-10-09,
seventeen days before the spec revision. Nothing has touched it since, and
HEAD is three weeks past the change.

**What it costs N5.** A lane built against the current spec — which is what
§28 re-specified and what conformance means — fails polkajam on every
CE 144/145 row, for one reason, every run. That is true but not useful
feedback, and a lane whose every row fails for a known cause stops being
read. The plan was that N5 would grade the *behaviour* an auditor owes
(does it announce when newly required, does it publish a judgment for what
it announced, does it announce the same report twice) from whichever shape
arrives, and name the wire divergence in one row of its own.

**N5 is parked instead — decided 2026-11-23.** Reading both shapes means
re-adding the decoder §28 deleted, to grade a wire format expected to stop
existing within weeks, producing rows about a node nobody will run again.
The project gets nothing from grading something that is about to change.
So N5 waits for `feat/tranche-redesign` to reach `main`, and the harness
spends the interval on a lane the redesign cannot invalidate.

Two things to carry forward when it is picked up, because both are easy to
forget by then:

- **The redesign makes N5 harder, not easier.** The old format declares
  the tranche and the cores; `aa0e2b8` declares neither, deriving both from
  the Bandersnatch VRF output. The harness has `ring_vrf` for tickets but
  no audit VRF and no core selection, and `ce141_145.rs:139` holds the
  signature as an opaque `[u8; 96]` it never verifies. Grading a
  conformant announcement means implementing the GP's core selection and
  tranche derivation — **from the GP, not from `block_tracker.rs`**, or
  the lane checks only that polkajam agrees with polkajam, which is §18's
  rule and the reason this note exists.
- **The two formats are separable by length**, if a tolerant reader is
  ever wanted after all. Old CE 144 messages are `98 + 34n` bytes; new ones
  are sums of 131 and 133. Enumerated to twelve batched announcements, the
  sets first meet at 1050 bytes (eight announcements against a 28-core old
  one) and nothing sends either. An earlier draft of the polkajam document
  claimed a size check could not separate them; that was asserted, not
  computed, and it was wrong.

**What it is not.** Not a reading the spec leaves open, unlike §4. The
revision is unambiguous and current, and the harness is pinned to it.

### Who has already fixed it

Checked 2026-11-20, before writing any patch, by looking for prior art on
the remote rather than assuming there was none. There is:
`origin/feat/tranche-redesign` implements `aa0e2b8` in full, and was last
pushed to on **2026-11-20**, the same day as this finding.

- `crates/node/src/auditing/np.rs` on that branch is a new file holding
  exactly the current shapes: `AnnouncementMessage { initiator,
  validator_index, intent, signature: vrf::Signature }` with
  `AnnouncementIntent::{Initial, Later(CoreIndex)}`, and
  `JudgementMessage` with `Validity::{Invalid(Slot, GuaranteeSignatures),
  Valid}`. The Bandersnatch signature is 96 bytes
  (`PREOUT_SERIALIZED_SIZE + PROOF_SERIALIZED_SIZE`).
- `communication.rs` sends and reads both as vectors —
  `write_encoded_seq` / `read_decoded_bounded_seq` — one message per
  stream, so `--> [Announcement]` and `--> [Judgment]` are right too.
- The tranche is derived rather than declared:
  `block_tracker.rs:1092` calls
  `later_tranche_from_entropy(announcement.signature.vrf_output(), …)`,
  and `:1070` calls `select_cores_to_audit(announcement.signature
  .vrf_output())` for the initial case. That was the part this finding
  flagged as the hard one, and it is done.
- It arrived as two reviewed PRs inside the branch: **#1359** "Auditing:
  align with CE 144/145 updates from NP" and **#1370** "Small refactorings
  after the NP's CE-144/145 re-implementation".

**Why it has not landed.** `feat/tranche-redesign` is 46 ahead of `main`
and 22 behind it (`git rev-list --left-right --count
origin/main...origin/feat/tranche-redesign`, re-measured 2026-11-22; an
earlier draft of this section had the two figures the wrong way round).
The branch is still being developed rather than landed — its newest commit
is #1411, 2026-11-21 — and the wire format is not separable from the rest.
The
current CE 144 cannot be cherry-picked onto `main`, because an
initial-tranche announcement declares no cores and a later-tranche
announcement declares no tranche, so a receiver needs
`select_cores_to_audit` and `later_tranche_from_entropy` to read either
one — and neither exists on `main` (`git grep` on `origin/main` under
`crates/node/src/auditing/` returns nothing for them or for
`ApprovalEntry`). The format rides on the tranche redesign; it is one
change, not two.

**So the finding is not "polkajam is behind".** It is that `main` — the
branch everything builds from, the one this harness pins, and the one a
conformance run will reach for — ships a wire format `jam-np` replaced on
2026-10-26, while the replacement sits on a long-running branch. That is a
release question, and it belongs to whoever owns the redesign's landing
plan.

### The branch against `simple.md`, line by line

Tracked 2026-11-22 against `origin/feat/tranche-redesign` at `ed60548c3`
and `simple.md` at `aa0e2b8`. Read, not run: every row below is a source
reading, and the byte counts are arithmetic over the spec's common types
(`:163-171`: `Validator Index = Core Index = u16`, `Slot = Epoch Index =
u32`, `Hash = [u8; 32]`, `Ed25519 Signature = [u8; 64]`).

| `simple.md` | Branch | Verdict |
| --- | --- | --- |
| `Announcement = Header Hash ++ Validator Index ++ Intent ++ Bandersnatch Signature` (`:778`) | `AnnouncementMessage { initiator, validator_index, intent, signature }`, `np.rs:52-64` | matches, field for field and in order |
| `Intent = 0 (Initial) OR 1 ++ Core Index` (`:777`) | `AnnouncementIntent::{Initial, Later(CoreIndex)}` at `#[codec(index = 0/1)]`, `np.rs:35-43` | matches |
| `Bandersnatch Signature = [u8; 96]` (`:776`) | `vrf::Signature`, `PREOUT_SERIALIZED_SIZE + PROOF_SERIALIZED_SIZE` | matches |
| `--> [Announcement]` — bare sequence (`:782`, notation `:148-152`) | `write_encoded_seq` / `read_decoded_bounded_seq`, `communication.rs:184`, `:224` | matches — no length prefix |
| `Judgment = Epoch Index ++ Validator Index ++ Validity ++ Work-Report Hash ++ Ed25519 Signature` (`:818`) | `JudgementMessage { signer: ValKey, validity, report_hash, signature }`, `np.rs:80-86`; `ValKey = (EpochIndex, ValIndex)` | matches — the pair encodes as the spec's first two fields |
| `Validity = 0 ++ Guarantee OR 1` (`:817`) | `Validity::{Invalid(Slot, GuaranteeSignatures), Valid}` at codec index 0/1 | matches |
| `Guarantee = Slot ++ len++[GuaranteeSignature]` (`:816`) | `Invalid(Slot, BoundedVec<ValSignature, ConstU32<3>>)` | matches — `len++` is the `BoundedVec` prefix |
| `GuaranteeSignature = Validator Index ++ Ed25519 Signature` (`:815`) | `ValSignature { val_index, signature }`, `extrinsic.rs:313-317` | matches |
| "at most 3 elements", "2 or 3 elements only" (`:812`, `:816`) | bound is `VALS_PER_CORE = 3`; `TryFrom` rejects `< GUARANTEE_MIN_SIGNATURES = 2`, `np.rs:95-97` | matches, both ends |
| "recipients derive [the cores] from the signature" (`:762`) | `select_cores_to_audit(announcement.signature.vrf_output())`, `block_tracker.rs:1070` | matches |
| "derive the tranche from its VRF output" (`:770`) | `later_tranche_from_entropy(announcement.signature.vrf_output(), max_tranche)`, `:1092` | matches |
| "recipients should verify the signature" (`:769`) | `vrf_verify` against `AuditInitial`/`AuditSubsequent` before either derivation, `:1064`, `:1085` | matches — verify precedes derive |
| "never announce … in more than one tranche" (`:757`) | `ApprovalEntry::announced`, set on queueing in `mark_reports_announced`, gating `assigned_report_if_due`, `:1303-1319` | matches |
| "reports audited as a result of … a negative judgment are not announced" (`:754`) | the negative path builds a judgement directly (`own_judgement_for_disputed_report`, `controller.rs:1519`) with no announce step | matches |
| "obtain the work-report using CE 136" on a negative judgment (`:799`) | `request_audit_check_if_required` → CE 136 fetch, `controller.rs:780-800` | matches |
| "broadcast to the validator set(s) succeeding the relevant auditor set(s)" (`:794`) | `select_unique_broadcast_recipients` sends to epoch *and* epoch+1, `controller.rs:2412-2446` | superset — sends to the auditor set too |
| "forwarded to all other known auditors that are neighbours in the grid" (`:801`) | broadcast to the whole set, not the grid neighbourhood | superset — more recipients than asked, not fewer |
| "For positive judgments, this broadcasting may optionally be deferred" (`:796`) | not deferred; positives go out immediately | conformant — the option is not taken |
| "Multiple announcements may be sent in a single message" (`:773`); "Judgments … may be batched together" (`:814-815`) | **was** `ConstU32<1>` on both receive caps | **the one gap** — see below |

**The one conformance gap in the new code**, offered rather than claimed,
since it was a deliberate and documented choice: `np.rs` capped both
messages at one entry (`MaxAnnouncementsPerMessage = ConstU32<1>`,
`MaxJudgementsPerMessage = ConstU32<1>`), commented "The NP does not yet
specify a maximum… The current implementation relies on broadcast, so only
1 message." Sending one is fine; refusing to *receive* more than one is the
part that does not follow, and it does not fail gracefully —
`read_decoded_bounded_seq` reads at most `cap × max_encoded_len` bytes, so
a two-item message overruns the read before the item count is ever
checked, and a failed read on these streams routes through
`peer_misbehaved`, which closes the connection. The asymmetry is the sharp
edge: an implementation that batches is dropped by one that does not, while
the reverse works, so the incompatibility is invisible from the batching
side.

Raised as a PR against the branch (`jv-ce144-145-recv-caps`, pushed
2026-11-22), lifting both to `MaxValCount` — one per validator, which
covers everything one auditor can say about a block, since `MaxValCount` is
three times the core count. A full batch is 136 KB on CE 144 and 313 KB on
CE 145, pinned by a test. The send side is unchanged.

**A residual difference the PR does not close**, and cannot: the NP
specifies *no* maximum for either message, so any finite cap is local
policy rather than spec. `MaxValCount` is a generous bound, not a derived
one — a single auditor batching judgments across more than three blocks'
worth of cores would still be refused. The honest fix is for the NP to
state a bound; until it does, every implementation picks its own and they
will not agree. That is the open question the PR ends on.

**What this cost, and the rule it earns.** A patch was nearly written
against `main` before the remote was checked. It would have duplicated
#1359 and #1370, conflicted with 22 commits of redesign, and had to
reinvent the tranche derivation to work at all. The rule: *before writing
a fix for someone else's repository, look for the branch where they have
already written it.* `git branch -r` filtered on the subject would have
answered this in one command, and did.

---

## 33. The harness put a length prefix on every CE 144 and CE 145 message — CLOSED 2026-11-20

**Status:** CLOSED 2026-11-20, same day. A harness defect, introduced by
§28's re-spec and found before N5 shipped — but only by accident, which is
the part worth recording.

**What was wrong.** `proto.rs` held CE 144 as `Vec<Announcement>` and CE 145
as `Vec<Judgment>`, encoded with `m.encode()` and decoded with
`decode_full::<Vec<_>>`. `Vec`'s derived codec writes a compact length in
front of the items. The spec does not:

> `len++` preceding a sequence indicates that the sequence should be
> explicitly prefixed by its length. If a sequence is not preceded by
> `len++`, the length is either fixed or implied by context. In the case of
> a message consisting of a single sequence, the length of the sequence is
> implied by the message size in bytes. (`simple.md:148-152`)

CE 144 is written `--> [Announcement]` (`:782`) and CE 145 `--> [Judgment]`
(`:825`), neither with `len++`. So every message the harness would have
sent carried one byte no conforming node expects, and every message it read
would have taken the first announcement's header hash to start one byte
late. N5's whole CE 144/145 half would have graded wrongly, in the
direction that fails a correct node.

**Why the tests did not catch it.** The protocol round-trip test encodes and
decodes with the same codec, so a spurious prefix survives the trip
perfectly and the test passes. This is §18's rule in its purest form: *a
test that supplies both sides of an equation cannot discover the equation
is wrong.* The fix adds `ce144_and_ce145_messages_are_bare_sequences`, which
counts bytes against the field widths the spec lists — 131 for an initial
announcement, 133 for a later one, 103 for a positive judgment — rather than
against what the harness itself produces. Reverting the codec makes it fail
with `left: 265, right: 264`, the one byte.

**How it was actually found**, which is the uncomfortable part. Not by
reading the spec, and not by any check in this repository. It surfaced while
reading polkajam's `feat/tranche-redesign` for §32: their
`read_decoded_bounded_seq` decodes items until the input is empty rather
than reading a count, and the question "why would they not use the length?"
led to `:148-152`. The spec had said so plainly the whole time, in the
notation section, which §28 never re-read when it re-pinned.

**What it corrects elsewhere.** §28 described both protocols as sending "a
length-prefixed vector" and §32 repeated it; both are fixed in place. §32's
CE 145 conclusion gets *stronger*: with no prefix, a single positive
judgment is byte-identical between a96dc6b and aa0e2b8, so polkajam `main`'s
CE 145 message is already exactly conformant, and the divergence is confined
to batching and the negative form.

**The rule.** §28's own policy was "diff, do not re-read, when moving to a
newer one", and it was right about the protocol sections. But a diff shows
what changed, not what you misread in what did not change — the notation
section was identical across the re-pin and wrong in the harness's head both
times. *When a re-spec introduces a new message shape, read the notation
that governs it, not only the lines that moved.*

---

## 34. DESIGN's N7 table expects more than the NP requires — CLOSED 2026-11-25

**Status:** closed 2026-11-25. A defect in our own design document rather
than in any node, found 2026-11-23 writing the N7 lane, and **fixed where
it was**: DESIGN §11 N7's first two rows no longer state "reset stream,
connection stays up" as the expectation. They now say the node is still
serving afterwards, and that *how* it refuses is reported in its own words
rather than asserted.

Closing it needed two things. The argument below, which was always the
harness's own reading of `simple.md`; and polkajam's answer of 2026-11-25
(issue #36), which confirms the behaviour is deliberate rather than an
oversight — *"If you send a malformed message then you are not following
the protocol and PolkaJam will close the connection. This is intended."*
§30 and §35 record it in full. The table had been describing a
requirement that neither the document nor the implementer agrees exists.

**Numbering note.** §32 and §33 exist on the unmerged `jv-n5-auditing`
branch. This is §34 so the two cannot collide; if N7 lands first there will
be a gap until N5's branch merges.

DESIGN §11 N7 tabulates the robustness expectations, and marks these hard
by not marking them soft:

| Fault | Expected |
|---|---|
| Unknown stream byte (130, 200) | reset stream, connection stays up |
| Length prefix mismatch / truncated / trailing bytes | reset, no crash, connection reusable |

**The NP does not say this.** `simple.md:116-120` defines what a reset
*means* — "resetting/stopping of a stream by the stream acceptor should be
considered rejection of the request or failure to process the request" —
and nowhere obliges a node to reject that way rather than by closing the
connection. Searching `aa0e2b8` for "unknown", "unsupported" and
"unrecognised" returns nothing in the protocol sections: the document says
nothing whatever about a kind byte naming no protocol. The one circumstance
it names for closing a connection is a missing or invalid certificate
(`:20`).

So a lane that hard-failed a node here would be failing it on a rule nobody
wrote, which is the mistake §18 and §27 record and the reason
`n0::connection_close` is already **Soft** with that rationale spelled out.
Two lanes grading the same behaviour at two severities would also have been
its own defect.

**What N7 does instead.** Keeps N0's reading: *how* a node rejects is soft
and reported in the node's own words. One row is hard —
`n7_node_alive_after` — and it needs no spec text, because a node that a
malformed message takes down is broken under any reading of any document.

**What this is not.** Not an argument that closing the connection is fine.
§30 is open and the behaviour is bad: it takes every other protocol with
that peer down to refuse one stream. The claim here is narrower and only
about grading — that the harness may report the cost loudly without
asserting a conformance failure the spec does not define. The place to fix
this is the NP, and `ask_ce-144-145.md`'s third question already asks a
neighbouring version of it.

**The rule.** *A design document is not a source of requirements.* DESIGN
§11's tables were written to plan lanes, and a plan that says "expected:
reset" is a design intention; only `simple.md` decides what a node owes.
Every row's severity traces to spec text or to something true without it,
never to our own table — and where the table and the spec disagree, the
table is what changes.

**What it cost to leave the table unfixed for two days.** Nothing, as it
happens, because the lane was written to the spec and not to the table.
But that is luck rather than process: the next lane written from these
tables would have inherited the invented requirement, and the finding that
caught it only exists because someone compared the two by hand. The fix
belongs in the table, which is where the next reader looks — recording it
in `findings.md` alone would have left the trap armed.

---

## 35. The node contains an unassigned stream kind in range, and closes the connection for everything else — CLOSED 2026-11-25

**Status:** closed 2026-11-25. **Not a defect — a deliberate exception**,
answered by polkajam in issue #36: *"As an exception we do not currently
reject invalid stream protocol IDs. The reason for this is to achieve some
degree of forward-compatibility. This could change in the future once the
initial version of the protocol is finalized."*

So the asymmetry this finding measured — kind 130 contained, everything
else closing — is not an inconsistency. It is one rule with one stated
exception, for a stated reason, with a stated expiry. The harness should
not grade a node for being *more* forgiving on exactly the path where
forward-compatibility is the point.

**Worth keeping for later.** The exception is explicitly temporary. A
future polkajam may close the connection on an unassigned kind too, and a
row that hard-asserts today's containment on kind 130 would then fail a
node for conforming to the finalized protocol. N7's containment rows are
Soft, which is why this costs nothing — see §34.

A refinement of §30 rather than a new
one. Measured 2026-11-23 against polkajam `main` at `d92cadd30`, in
`sessions/n7-1` and reproduced in `sessions/n7-2`. First results from the
N7 lane.

Four provocations, each on a connection of its own, from an ordinary
non-validator peer:

| sent | the node | connection after |
|---|---|---|
| stream kind **130** (unassigned, inside the CE span) | **reset the stream** | **usable** |
| stream kind **200** (unassigned, outside it) | closed the connection: `Bad incoming stream protocol 200` (257) | dead |
| CE 128 message, length prefix claims 4096, 8 bytes sent | closed: `Message size 4096 outside expected range 0..=37` (257) | dead |
| complete CE 128 request + 16 junk bytes | closed: `Data received but was expecting finish` (257) | dead |

The node stayed up throughout: `n7_node_alive_after` is a hard pass, on a
fresh connection after all four.

**The first row is the interesting one.** polkajam already does the right
thing for a kind it does not recognise *inside* the assigned span — resets
the stream, keeps the connection, and the harness went on to make an
ordinary CE 128 request on that same connection and get an answer. So the
graceful path exists and is reachable. Kind 200 takes a different path
purely because it is out of range, and that path kills the connection.

That makes §30 narrower and more actionable than it looked. It is not "the
node closes connections when it dislikes something"; it is that **one
branch handles the unknown gracefully and the others treat a malformed
stream as a connection-level offence.** The three closes are three
different code paths — an unknown protocol number, a message-size bound,
and trailing data — and all three could plausibly do what the first does.

**Why the harness reports this soft.** The NP does not require a reset over
a connection close; it defines what a reset means (`simple.md:116-120`) and
names one circumstance for closing a connection, a bad certificate (`:20`).
§34 records that reasoning in full. The rows say what the node did, in the
node's own words, and leave the question of whether it is permitted to the
spec's author. The cost is real regardless: a connection carries every
protocol with that peer, so refusing one stream this way takes block
requests, tickets, package sharing and availability with it.

**What the messages are worth to whoever fixes it.** All three name their
own cause precisely, which is more than §30 had — that finding had to infer
the provocation from timing. `Message size 4096 outside expected range
0..=37` even gives CE 128's exact request width (32 + 1 + 4). A node this
articulate about *what* it refused is a few lines from being equally
graceful about *how*.

**Two harness defects this run exposed**, neither of which any test caught:

- Every row printed the provoker as "validator 78" — `PROVOKER_PEER` is
  `0x4E`, outside the validator range on purpose, and the row formatted it
  as a validator index against a run whose set is 0..=5. That is §8's
  confusion exactly, reintroduced in the one file whose doc comment cites
  §8 as the reason the constant is out of range. The unit tests missed it
  because the fixture used `peer: 1`, a real validator, where the lane
  always uses the provoker. Fixed, the fixture now uses what the lane uses,
  and a test asserts no row calls the provoker a validator.
- The check and its rows shared a name, so the report read
  `n7_malformed_stream_contained.n7_malformed_stream_contained`. Checks are
  now named by topic (`n7_containment`, `n7_reuse`, `n7_liveness`) as every
  other lane names them.

**The rule.** *Read the first real report, not just the test output.* Both
defects were in code with passing tests, and both were obvious in the first
line of output from a live run. A fixture that differs from production in
one field is a fixture that cannot see bugs in that field.

---

## 36. The node has a protocol timeout and survives a restart

**Status:** open only as a record; both results are the node behaving
correctly. Measured 2026-11-23 against polkajam `main` at `d92cadd30`,
`sessions/n7-4` through `n7-6`. The second and third N7 rows from DESIGN
§11's table.

**Slow-loris.** A CE 128 stream opened, named, and then held silent for 30
seconds with the stream never finished: the node **reset the stream and the
connection stayed usable**. So polkajam does have a protocol timeout for a
stream whose first message never arrives, and it reclaims rather than
accumulating held streams. This is the second row polkajam passes outright,
and it is the same graceful path §35 found for an unassigned kind inside
the CE span.

**Kill and restart.** The node was killed mid-run and relaunched on the
same data directory. It came back on its port, answered an ordinary CE 128
request on a fresh connection (hard pass), and authored again — slot
9954365 in `n7-4`, 9954469 in `n7-6`.

So N7 now covers four of nine rows, and polkajam passes two of the five
provocations outright: an unassigned kind in range, and the slow-loris. The
three it does not are the three §35 records, all of which close the
connection.

### Two limits of the restart row, both worth knowing before trusting it

**The harness cannot always say when the node was next due to author.**
There is no "who authors slot `s`" oracle here: the reference chain authors
for every validator *but* the node, so the node's turns are the gaps, and
under Safrole those come from tickets rather than a rotation the harness
can infer. `next_due_slot` therefore infers a stride from the node's
earlier blocks and returns `None` unless that stride is regular — which, on
a ticketed chain, it usually is not.

The first version gated the whole authoring row on that inference and so
reported itself unexercised against a node that had visibly just authored
(`sessions/n7-4`). The row now passes on the authoring itself, which needs
no schedule — a block after the restart is evidence regardless — and uses
the due-slot control only for the ambiguous case, where the node authored
nothing and the question is whether it was broken or merely not called on.

**The recovery window is a probability, not a bound.** `n7-5` waited four
slots and the node never got a turn, so the row reported itself
unexercised; the window is now eight slots, which made it conclusive in
`n7-6`. Six validators means a turn roughly every six slots, but "roughly"
is doing real work there — a run can still legitimately end with nothing to
grade, and the row says so rather than inventing a verdict.

### What neither row can be tested against

Both are graded by unit tests over `RestartFacts` and by live runs, and by
nothing in between: `SimNode` runs inside the test process, so there is no
process to kill and no stand-in that can pose "came back but will not
serve". The same is true of `n7_node_alive_after`. Three of N7's rows
therefore have no fault-injection coverage, which is a real gap in §18's
terms — the rows have been seen passing against a live node and failing
against fabricated facts, but never failing against a *node* that is wrong.

**Why the restart is gated to N7-only runs.** Killing the node mid-window
destroys every other lane's subject — N1 loses the blocks it grades, N2's
tickets go unanswered, N3 has nobody to submit to — and a combined run
would report all of that as node defects. `LaneSet::restarts_the_node()`
requires N7 and nothing else. The malformed-stream provocations need no
such gate, because they go out on connections of their own; that is
measured, not assumed (`sessions/n0-control` against
`sessions/n7-3-combined`: 24 hard passes, 3 soft, and the same single known
failure either way).

---

## 37. The node serves everyone else through a 480-stream-per-second flood

**Status:** open only as a record; the result is the node behaving
correctly. Measured 2026-11-24 against polkajam `main` at `d92cadd30`,
`sessions/n7-flood-2`. The fifth of DESIGN §11 N7's nine rows.

One peer opened **2400 CE 141 streams in five seconds — 480/s against the
500/s DESIGN asks for** — while a second, ordinary peer on its own
connection asked for a block. The bystander was answered during the flood
and after it, the node went on serving, and it did not even drop the
flooder.

### The row asks about bystanders, not about the flooder

This is the part worth keeping. The obvious shape for a flood row is
"did the flooding connection survive?", and that shape grades the wrong
thing: **a node that throttles or drops a peer opening streams as fast as
it can is defending itself**, which is correct, and a row that failed it
would mark good behaviour wrong and reward a node that let itself be
swamped. Worse, it would pass a node that stayed polite to the flooder
while going silent for everyone else — the actual failure.

So the measurement is taken on a second connection doing nothing unusual,
and the flooder's own fate is recorded but not graded. A unit test pins
that: both values of `flooder_survived` must produce identical rows.

### Two harness defects this row found before the node was asked anything

**The flood ran at half the rate it claimed.** The first version opened
streams one at a time, so the loop was paced by each open's round trip
rather than by the target: 1140 streams in five seconds, **228/s against a
500/s target** (`sessions/n7-flood-1`). A flood test that quietly runs at
half the specified rate is not testing the specified thing. Opening in
concurrent batches, ten ticks a second, reached 480/s. What the carrier
will not grant still shows in the reported count rather than being hidden.

**"Still serving" was measured as "connection alive".** `connection_still_serves`
reads its verdict from `connection.end_reason()`, which is right after a
provocation the node may answer by closing the connection — and wrong under
load, where the failure is a node that answers nobody while leaving every
connection open. The stand-in refuses by resetting streams, so the first
version of this row reported a deliberately-broken node as healthy. Caught
by the sim test, which is what it is for. `connection_answers` is the
stricter measure and the flood row uses it; the provocation rows keep the
other, because they are asking a different question.

### What the result does and does not say

It says polkajam survives this rate from **one connection**. It does not
say it survives 500/s from twenty, and the limit reached here is partly the
carrier's: QUIC bounds concurrent streams per connection, and polkajam
takes quinn's defaults — `net/endpoint.rs` carries a `TODO @dave: Review
configuration` over the transport config, so those bounds are unreviewed
rather than chosen. A flood across many connections is a different test
and is not one of DESIGN's nine rows.

The authoring half of the row reported itself unexercised: the node
authored nothing in the two slots after the flood, and this harness cannot
say whether it was due to. That is the same limit §36 records for the
restart row, and the same honest answer.

---

## 38. Two of N7's rows need a fork the reference engine cannot author

**Status:** open, and it is a limit of the harness's design rather than a
defect in anything. Found 2026-11-24, starting N7's equivocation row.

DESIGN §11 N7 asks for two rows that both need the harness to hold a block
its own chain does not contain:

| row | needs |
|---|---|
| Equivocating emulated author | two validly-sealed blocks, same slot, same author |
| Reorg: emulated majority extends a sibling | a competing branch from an earlier parent |

**The reference engine will not author either.** `author_block_no_import`
takes a `head: Option<(HeaderHash, &Storage)>` and so looks like it can
build on any parent. It cannot. Measured directly against the oracle:

```
parent == the chain's best block  ->  Authored(Some(..))
parent == genesis, head elsewhere ->  Error("Best block changed")
```

The cause is in polkajam's authoring, not in the oracle: the preimage table
and the guarantee table are keyed to the chain's head, and authoring checks
`table.head() != parent` and bails (`chain/authoring/mod.rs:313`, `:374`).
The `head` parameter is an optimisation for a caller that already read the
head, not fork support.

**What was tried and reverted.** An `AuthorBlockFrom { session, slot,
parent }` message, through `m2-oracle-proto`, the oracle handler and
`RefChain`. It works only when the parent is already the head, which is the
one case nobody needs, so it was removed rather than left as protocol
surface that errors for its only purpose. The measurement above is what it
was worth.

**The tempting wrong fix.** Mutate an authored block to make a second one
with the same slot. Its seal no longer verifies, so the node rejects it on
the seal — and the row would be measuring seal validation while claiming to
measure equivocation handling. A row that passes for the wrong reason is
worse than an absent one, and this is `findings.md` §18's rule pointed at
ourselves.

**What it would take.** Either an engine entry point that authors against a
supplied parent without consulting the head-keyed tables, which is a change
inside polkajam rather than in this repository; or a second oracle session
driven down a different branch, which gives two chains but cannot guarantee
the same validator holds the slot on both — Safrole picks the author from
the state at the parent, and the two states differ. The second is cheaper
and weaker: it produces *a* fork, but not reliably an equivocation.

**So the two rows are blocked, not pending**, and should be marked that way
in DESIGN rather than left looking like unstarted work — the same
distinction §32 draws for N5. Of DESIGN's nine N7 rows: five done, two
blocked here, and two left that need nothing new — epoch-transition with a
validator-set change, and index rotation.

**That last sentence did not survive the week** (2026-11-25). Index
rotation was built and found two defects on first use (§39), and the
epoch-transition row turned out to be blocked too, for a third unrelated
reason (§40). The standing count is **six built, three blocked, none
unstarted**, and DESIGN §11 N7 now carries it in the table itself rather
than in prose underneath, so the next reader does not have to reconcile
three documents to learn what is left. The note is kept rather than the
line rewritten because the arithmetic was right when it was written; what
changed is the world, which is the thing a finding is for.

---

## 39. N0's sync rows pass at index 5 by luck of the grid — CLOSED 2026-11-26

**Status:** closed 2026-11-26. Two defects, one in the harness and one a
node/spec divergence, found 2026-11-24 by the first use of N7's
index-rotation row and reproduced across two rounds of runs. **Both are
settled:** the harness defect was fixed the same day, and the divergence
was answered by polkajam on 2026-11-25 — the restriction is intended and
the NP is the document that moves. The note under *The node/spec
divergence* below has the answer and which way the amendment runs.

N0 graded at three validator indices, same seed, same window:

| index | result |
|---|---|
| 1 | 24 hard pass, 3 soft pass, 1 known failure |
| 3 | **18 hard pass, 3 soft pass, 3 failures** |
| 5 | 24 hard pass, 3 soft pass, 1 known failure |

```
ce128_serve.ce128_ascending_covers_reference — passed at [1, 5], failed at [3]
ce128_serve.ce128_both_halves_fin            — passed at [1, 5], failed at [3]
ce129_serve.ce129_served                     — passed at [1, 5], failed at [3]
```

All three fail the same way: the node resets the stream with
`Reset(91141958510814)` = `0x52e4a40fa8de`, which is polkajam's
`ErrorCode::TooMany`, *"Per-peer concurrency limit exceeded"*
(`net/error.rs:78`).

### Why the limit was hit with one stream open

It is not a concurrency limit in any ordinary sense. `node/config.rs:85-86`:

```rust
let mut as_val_from_non_neighbor = as_val_from_neighbor.clone();
as_val_from_non_neighbor[BlockOrStateRequest] = disallowed.clone();
```

`disallowed` is `max_per_peer: 0`, so **every** CE 128 or CE 129 stream from
a validator that is not a grid neighbour is refused, on the first one.
`TooMany` is the code for "the limit is zero" as much as for "you opened too
many".

With `W = floor(sqrt(6)) = 2`, the tiny grid gives NUT 3 the neighbours
{1, 2, 5}, NUT 1 {0, 3, 5}, and NUT 5 {1, 3, 4}. The sync probe runs on
whichever connection establishes first — `claim_sync_probe` is a race with
no neighbour check — so at index 3 it lands on a non-neighbour often enough
to fail every run of it so far, and at 1 and 5 it does not.

### The harness defect

**N0's CE 128/129 serve rows have been passing by luck of topology.** The
lane is the oldest in the project and these rows have read "26/27 hard
pass" for weeks against index 5. They would have failed the node at index 3
the whole time, for a restriction the node applies deliberately — which is
the harness accusing the node of a defect that is the harness's own
arrangement, the class of mistake §8 and §25 record and the reason §18
exists.

**Fixed.** `start_sync_probe` now claims only from a connection whose peer
is a grid neighbour of the node; `n6::grid_neighbours` already computed the
set, and the node's own index is derived from `emu_indices` — this harness
emulates every validator but one, so the node is the index missing from
that list.

Measured after the fix, same seed and window:

```
                       index 3                index 5
before   18 hard pass, 3 failures   24 hard pass, 1 failure
after    24 hard pass, 1 failure    24 hard pass, 1 failure

--compare sessions/rot3-k3 sessions/rot3-k5
  No row passed at one index and failed at another.
```

The one remaining failure at both indices is
`ce129_boundary_parent_before_child`, the node defect that has stood since
the first N0 runs.

**One consequence to know about.** If no grid neighbour ever connects, the
probe does not run and the CE 128/129 serve rows report nothing rather than
failing. That is the right answer — the harness cannot ask, so it cannot
grade — but it means those rows are now conditional on topology in a way
they were not before, and a run that reaches neither is a run that proved
nothing about sync serving.

### The node/spec divergence

Separately, and for whoever owns the NP: `simple.md` marks CE 128
**`Node -> Node`**, and says nothing about restricting it to grid
neighbours. The grid is introduced "primarily for the purpose of block and
preimage announcements" (`:184`), which is about *announcements*, not about
who may request a block. polkajam refusing CE 128/129 from a non-neighbour
validator is stricter than the protocol as written.

Whether that is the node being wrong or the NP being under-specified is not
ours to settle — a node that served every peer's block requests would be
trivially floodable, so the restriction is defensible engineering. But the
two documents disagree, and a conformance harness cannot grade this until
they agree.

**Answered 2026-11-25** in issue #36: *"This is working as intended. We can
probably say in JAM-NP that validators should not make block requests to
non-neighbour validators."* The node is right and the NP is the document
that moves.

Note which way the amendment runs. We read the gap as the node being
stricter than the protocol permits; the fix proposed is to restrict the
*requester* instead — a validator should not ask a non-neighbour, rather
than a node must serve whoever asks. The harness's fix is unaffected
either way, because it stopped the probe asking a non-neighbour, which is
exactly what the amendment would require of it. But a harness built on our
reading would have gone on to assert that a node must serve any validator,
and that row would have been wrong.

### What the row cost and bought

The row found both on its first use, which is the argument for it. It also
needed almost no machinery: `--validator-index` already existed, so the
work was the comparison (`rotation.rs`) and recording the index in the
report, without which two reports cannot be compared at all.

**The comparison is deliberately conservative.** Which lane work fires
inside a window varies run to run at a *fixed* index too, so a row present
in one run and absent in another is reported separately and is not called a
disagreement. Only a row that passed at one index and failed at another is.
Four rows fell in the first bucket here and none of them means anything.

---

## 40. The spec can schedule a validator-set change; the reference chain cannot follow one

**Status:** open. A feasibility answer rather than a defect, 2026-11-24,
asked before building N7's last row because the two rows before it turned
out to need a capability nothing had (§38) and making that mistake twice in
one lane would be careless.

DESIGN §11 N7's last unbuilt row wants a run "with a scheduled
validator-set change". Two halves, and they have different answers.

### The spec can schedule one — yes

JAM rotates the sets at each epoch boundary, confirmed in polkajam
`chain/exec/safrole.rs:110`:

```text
lambda' <- kappa ; kappa' <- gamma_k ; gamma_k' <- iota
```

`tiny_spec` writes **one** keyset into all four slots — `Validators` (κ),
`Designates` (ι), `PrevValidators` (λ) and Safrole's `waiting_validators`
(γ_k) — which is precisely why no set change ever happens in a run today.
Writing a *different* set into `Designates` schedules one, active two epoch
boundaries later. Two tests in `spec.rs` establish both halves of that: the
four slots agree today, and a rotation is a genuinely different set.

A **rotation** is the right shape: every validator keeps its keys and its
address, and only its index moves. The harness already holds the six
keysets and already listens on their addresses, so the emulated side needs
nothing new, while every index-derived thing the node computes — grid
neighbours, shard index, authoring turns — moves, which is what the row is
about.

### The reference chain cannot follow one — no

The oracle builds its keystore **once, by index, at session open**
(`oracle/src/session.rs:80-86`):

```rust
let validators = SecretKeysets(FixedVec::from_fn(|i| {
    if held.contains(&(i as u16)) { SecretKeyset::trivial(i as u32) }
    else { SecretKeyset::trivial(NON_VALIDATOR_KEYSET) }
}));
```

Position `i` holds `trivial(i)`. After a rotation the validator at index
`i` holds `trivial((i + 1) % 6)`, so the keystore no longer matches the
active set and the harness can no longer author for it. There is no
re-keying path: `AuthoringHarness::new(chain_spec, validators, config)`
takes the keystore by value and exposes no setter, and pins one identity at
construction (`harness.rs:123`, `// pick one`).

So the chain would reach the boundary and then stall — the reference chain
stops authoring exactly when the row wants to watch the node across the
transition.

### What it would take

Re-keying the session's authoring harness at the boundary, which means
either rebuilding it over the same database at the new keyset or a polkajam
entry point that accepts one. That is a change in the oracle and probably
in polkajam, not in the lanes.

**So the row is blocked for the same class of reason as §38's two**, and
for the record that is three of DESIGN's nine N7 rows blocked on the
reference engine rather than on effort: equivocation and reorg need
authoring on a chosen parent, this one needs authoring under a changed
keyset. All three are the harness being unable to *drive* a scenario, never
the checks being hard to write.

N7 therefore stands at **five rows done and four blocked**, which is the
lane's honest ceiling until the oracle can do those two things.

---

## 41. Two more rows were index-dependent, and both were the harness's timing — CLOSED 2026-11-25

**Status:** closed. Found 2026-11-24 by rotating every lane rather than only
N0, which is what §39 bought. Diagnosed and fixed 2026-11-25. **Neither row
was a node defect.** They are the fourth and fifth index-dependent rows
found, after §39's three, and all five have been the harness accusing the
node of the harness's own arrangement — the mistake §8, §18 and §25 record
in forms that did not happen to follow the index.

Seven lanes at validator indices 1, 3 and 5, 300 s windows:

| index | rows | hard pass | failures |
|---|---|---|---|
| 1 | 703 | 463 | 5 |
| 3 | 667 | 421 | 4 |
| 5 | 630 | 408 | 3 |

```
n3_ce135_inclusion.n3_ce135_report_included            — passed at [3, 5], failed at [1]
n6_ce142_announce.n6_ce143_requested_after_announcement — passed at [5], failed at [1, 3]
```

Not run-to-run variance: both rows failed in three further runs at index 1
and passed at index 5. The two rows turned out to have **different causes
of the same shape** — each lane measured a precondition by a proxy, and the
distance between the proxy and the real condition moved with the index.

### N6: the lane announced before the request existed

The row reads "the NUT did not ask for the preimage b16ae7fe that service 0
had solicited on chain, within the 10000 ms the announcer held the
connection open". A node may only ask for a preimage the chain has asked
for (`simple.md:705-707`), so the lane has to wait for the solicit before
it announces. It waited for **a block carrying the soliciting package, plus
two slots**.

A package reaches a block at *inclusion*. The request only exists once the
package has **accumulated**, which waits on availability. Measured from the
three sessions, announcement against the node's own `Solicited` line:

| index | announced | solicit accumulated | row |
|---|---|---|---|
| 1 | 16:55:30 | 16:55:48 | announced 3 slots **early** — fail |
| 3 | 17:01:36 | 17:01:48 | announced 2 slots **early** — fail |
| 5 | 17:07:30 | 17:07:24 | announced 1 slot **late** — pass |

The node was right every time. At index 5 the two-slot lead happened to
clear the gap; at 1 and 3 it did not, and the harness graded a node for not
answering a request that did not yet exist. §5's mistake in a new place,
and the fourth row to make it.

**Fixed** by asking the state instead of approximating it.
`RefChain::preimage_requested` reads the `(service, hash, len)` request key
at the chain's best block and reports whether its slot sequence is still
empty — the same key the node reads before deciding whether to follow up,
so the gate *is* the condition rather than a lead that stands in for it.
A test drives the real engine through solicit, inclusion and accumulation
and pins the ordering; it does not reproduce the five-slot lag, which only
a real run shows.

### N3: the core was full when the node's one chance came

The row reads "the report 526a86e5c75c2de7 guaranteed on core 1 and
distributed in slot 9967152 was never included; the NUT's blocks carried
["04c74d2a848d2001"]". The node received the distribution in all three runs
— one 602-byte CE 135 `rx` at the distribution slot, identical in each
trace — so this was never about the wire.

Two rules decide whether a distributed report can be included at all, and
the old gate knew neither of them. It asked only whether the node authored
*any* block after the distribution.

1. **The guarantee goes stale.** polkajam refuses a guarantee from before
   the previous rotation: `guarantee_slot / rp + 1 < block_slot / rp` is
   `ReportRotationBeforeLast` (`chain/exec/reports.rs:504`). With
   `rotation_period = 4` the window is between one and eight slots
   depending on where in the rotation the report lands, and the node's
   authoring turns do not move with it.
2. **A core carries one report at a time.** A block that put some other
   report on that core had no room for this one.

At index 1 both bit. The distribution went out in slot 9967152 on core 1;
the node's only block inside the window was 9967158, and at slot 9967157 it
had refined a package of its own on core 1 (`@1#0 Bootstrap Service
Refine`) and carried that instead. At index 3 the node authored 9967213,
one slot after the distribution; at index 5, 9967274, two slots after. Both
included it.

Choosing between two reports for one core is a choice neither the GP nor
the NP takes away from a node. The row was failing the node for making it.

**Fixed** by `had_an_opportunity`, which requires a block that is after the
distribution, inside the guarantee's rotation window, and not already
carrying another report on that core. Without all three the row reports
itself unexercised. `N3Ctx::included` carries the core now, because that is
what says whether there was room.

**It is not exact.** A core engaged by an *earlier* block and not yet freed
by availability is still invisible, so a block can be counted an
opportunity when the core was in fact taken. That direction leaves the row
able to fail rather than quietly stopping it grading, which is the safer
way round for a row whose whole job is to fail. Narrowing it further needs
the per-slot engagement the emulator reads live
(`RefChain::engaged_cores`), recorded rather than sampled.

### Verified

Three runs at indices 1, 3 and 5 after the fix (`sessions/fix41-k1`,
`-k3`, `-k5`), same seed and window as the ones that found it:

```
--compare sessions/fix41-k1 sessions/fix41-k3 sessions/fix41-k5
  Compared validator indices [1, 3, 5].
  No row passed at one index and failed at another.
```

| index | `n3_ce135_report_included` | `n6_ce143_requested_after_announcement` |
|---|---|---|
| 1 | not exercised (was FAIL) | **HARD PASS** (was FAIL) |
| 3 | not exercised | not exercised (was FAIL) |
| 5 | **HARD PASS** | **HARD PASS** |

All three indices now fail exactly the same three rows, every one of them
index-independent and already known: `ce129_boundary_parent_before_child`
(a standing node defect), `n2_unknown_epoch_reset_observed`, and
`n3_ce146_oversized_refused` (since confirmed a node bug — §4).

Index 1 reproduced the original N3 shape beat for beat, which is what makes
the diagnosis more than a plausible story: the distribution went out on
core 1 in slot 9977388, the node's only block inside the guarantee's window
was 9977394, and at 9977393 it had refined a package of its own onto core 1
(`@1#0 Bootstrap Service Refine`) and carried that. The next block, 9977398,
is past the window.

**Index 5 is the control that matters.** `n3_ce135_report_included` still
passes there, so the new gate has not quietly stopped the row grading —
which is the failure mode a gate like this invites and the one worth
checking for. The sim test `the_inclusion_check_catches_a_node_that_drops_a_distributed_report`
still shows it failing against a stand-in that drops the report.

**Two costs worth naming rather than burying.**

Neither row grades at index 1 any more. `n3_ce135_report_included` reports
itself unexercised because at that index the node genuinely never has a
free core inside the window. That is honest where a pass would not be, but
it is less coverage than the report used to claim, and it is §39's
consequence in a new place: a row that is now conditional on topology.

The index 3 run was degenerate for a reason that has nothing to do with
this finding — the node authored two blocks in the whole 300 s window
(against ten at index 1) and the soliciting package went out at slot
9977460, after its last authoring turn. So index 3 does not confirm either
row; it only fails to contradict them. A run that thin is its own question
and is not one this finding answers.

### What this says about the rotation row

Both causes were preconditions measured by proxy, and in both the proxy's
error moved with the index because the node's authoring turns do. **That is
what an index rotation is for.** Neither row could have been caught by
re-running at a fixed index: the failures were perfectly reproducible
there, three runs out of three.

It also sharpens §39's lesson. Of the five index-dependent rows found so
far, five were the harness's. A row that disagrees across indices is
evidence about the harness until proven otherwise, and the rotation's value
is not that it finds node defects but that it finds the rows that were only
ever passing by arrangement.

---

## 42. The flood rows were measured and never graded, and one of them cannot fail — CLOSED 2026-11-27

**Status:** closed. The first half on 2026-11-26, the second on 2026-11-27.
Found 2026-11-25 while reconciling N7's row bookkeeping (§38), which is the
point — nobody set out to look for this.

### The gap

`m2-sim`'s flood test built both halves of the experiment correctly: a
stand-in that answers its bystander throughout, and `StopsServingUnderLoad`,
which stops answering anybody once one peer crosses its tolerance. It then
asserted on `connection_answers` — the **measurement** — and stopped there.

So the thing proven was that the harness can tell a node defending itself
from a node falling over. What was never proven is that the *row* says so.
`n7_flood_serves_bystander_during` and `..._after` were graded only by unit
tests over a fabricated `N7Ctx`, which is the bar §36 describes for the
restart rows, in rows nobody had counted as sitting under it.

The distinction is not academic. §19 records a row whose subject never
arrived reporting a clean verdict, and §14 records two rows asking for the
wrong block — both were measurements that worked feeding a verdict that did
not. A measurement that never reaches a verdict grades nothing.

**Closed** by building the `FloodFacts` the live runner builds, running
`flood_serves_bystanders` and asserting the outcomes: `Pass` against the
honest stand-in, `Fail(Soft)` against the broken one, for both the during
and the recovery row. The recovery row fails too because this stand-in
counts streams over its whole life and never comes back, which the test
says out loud so the next reader does not take it for a recovery bug.

A second test covers the shape §19 records: a flood that ran with nobody
watching must report `n7_flood_bystander_not_measured` and must not also
claim the node served someone.

**Verified by mutation.** With the during row rewired to report `true`
whatever it measured, the test fails — `left: [Pass], right: [Fail(Soft)]`.
Restored, it passes. A test that has not been seen to fail is not evidence.

### The half that was left open: `n7_flood_authors` could not fail

```rust
if let Some(first) = flood.authored_during.iter().min().copied() {
    return vec![log::check_detail("n7_flood_authors", true, Severity::Soft, ...)];
}
vec![log::check_detail("n7_flood_authoring_not_exercised", false, ...)]
```

The row reports `true` or it reports nothing. There is no input that makes
it say the node failed to author under load — which is *the* thing a flood
row most wants to know, and the rule §13 closed another lane for.

**It is deliberate and the reason given is real.** The doc comment says
this harness cannot tell which slots the node was due in, so silence is
ambiguous and a verdict drawn from it would be a guess — and failing a node
for its own timing is the mistake §3, §18 and §41 all record.

**But the reason has expired.** §22's work built exactly the machinery this
needs: `drive_slots` now records on the NUT arm, so the harness *does* know
which slots the node owned and produced nothing in, and
`n4_ce141_invalid_assurance_cost_a_block` already grades a lost turn on
that basis. A node that owns a slot inside the flood window and authors
nothing there is a verdict, not a guess.

**Closed 2026-11-27**, with the care §22's row needed.

`FloodFacts::turns_missed` carries the slots the node owned and left empty,
and a slot lands there only when **both** hold:

- `drive_slots` recorded it, which happens only where the reference engine
  declined to author the slot — that is how the engine says the slot is the
  NUT's — and only where the head had not already passed it.
- No block of the node's for that slot ever reached the harness. The engine
  looks at the start of a slot and the node may author part-way through it,
  so the first condition alone over-counts. Checked against every NUT block
  of the run rather than the ones inside the window, since a block adopted
  late still proves the turn was taken.

The window is closed at both ends for the same reason: it starts at the
first slot that *begins* once the flood is under way, because the slot the
flood started in is part-spent before any load arrives, and it ends at the
last slot that is over, because the slot in progress is still the node's to
author in.

**A missed turn decides the row even where other slots were authored**, and
that is the one place it parts from `n7_restart_authors_again`. After a
restart the question is whether the node came back at all, so any block
answers it. Under load the question is whether it kept its turns, and one
it dropped is the answer however many it kept.

**Verified by mutation**, both losing arms. With the missed-turn arm
disabled, the dropped-turn test fails
(`left: [("n7_flood_authoring_not_exercised", Fail(Soft))]`) and the
authored-elsewhere test fails with the old verdict
(`left: [("n7_flood_authors", Pass)]`) — which is the row as it stood
before this change, failing the tests written for the row as it stands now.

The window arithmetic is a function of its own,
`turns_missed_in_window`, with its own tests: a slot the node filled late is
not a missed turn, a slot outside the window is not attributed to the
flood, and a window holding no turn of the node's reports nothing rather
than failing it (§5).

**What it still will not say.** A block authored and never announced reads
here as a turn dropped, because the harness grades what reached it. The
detail text says exactly that — "no block of its for it ever reached the
harness" — rather than claiming the node did not author.

### What the first live run of the row found

`sessions/flood-row-1` (2026-11-27, all seven lanes, 300 s window, 640 rows).
The row read **SOFT PASS** against the live node: 2350 streams at a target
of 500/s, the bystander answered during and after, and the node authored
through it with no turn missed. So the first thing the live run proves is
that the row does not fail a node that behaves — the failure mode a new
negative row is most likely to have.

**It also found a way the row could blame the flood for someone else's
defect.** The same run lost a slot to §22: *"the NUT owned slot 10007820,
whose parent would have been 960a20b5, and authored nothing there:
validator 2 sent an assurance claiming a core with no report."* That slot
is in `lost_slots`, and it is exactly what `turns_missed` collects. It fell
outside the flood window here only because the flood runs after the
observation window — but the emulated validators go on offering faulty
assurances while the flood runs, so the two windows can hold the same slot,
and the run that does would report one lost slot twice, as two defects, in
two lanes.

**Closed by giving the slot to N4's row.** `turns_missed_in_window` now
takes the slots a pooled `EmptyCore` assurance already explains — computed
with `LostTurns::turn_lost_on`, the same helper N4's row grades with, so the
two cannot drift apart — and leaves them out. Only `EmptyCore` is
subtracted, because the other two faults never reach composition and so
never cost a slot (§22). Verified by mutation: without the subtraction the
test claims both slots.

That hazard is the kind of thing only a live run finds, and it is the second
time this row has needed §22's machinery to be honest.

**The rule.** *Proving the measurement is not proving the row.* A test that
stops at the instrument has tested the instrument. Every lane's bar is that
the row reaches a verdict and the verdict is wrong against a node that is
wrong — and three findings now exist because a measurement was right while
the thing built on it was not.

---

## 43. A test chose its own luck, and the GP 0.8.1 re-pin rerolled it — CLOSED 2026-11-30

**Status:** harness defect, found by re-pinning polkajam from GP 0.8.0
(`d92cadd30`) to GP 0.8.1 (`1e11eedfc`) on 2026-11-30 and fixed the same
day. Not a node finding: polkajam did nothing wrong, and neither did the
re-pin.

`n2_sim_it` asserts that an honest simulated node passes
`n2_self_proxy_ce132_all_peers` — the row for a node proxying one of its own
tickets and broadcasting it to every peer. After the re-pin the row reported
`[]`, unexercised, and the assertion failed.

**Nothing about proxying had changed.** A ticket's proxy is the last four
bytes of its id modulo the validator count, and its id is a ring-VRF output.
GP 0.8.1 rewrote `bandersnatch.rs`, the outputs moved, and the ids with
them. Measured over the genesis fixture, the ids are still uniform across
the six proxies — 0:3, 1:3, 2:1, 3:4, 4:6, 5:3 over twenty tickets — so the
rule is intact. What changed is that **no validator proxies any of its own
four tickets** at that fixture, where under GP 0.8.0 validator 2 proxied two.

**The test had written its luck down and called it a constant.** The old
comment on `NUT_INDEX` said so plainly: *"At this clock anchor validator 2
proxies two of its four tickets itself ... which is the one index of the six
that exercises the CE 131 path and the CE 132 broadcast in the same run."*
That is a search result, recorded as though it were a property. Once the
entropy moved there was no index of the six that worked, so no amount of
choosing a different one could have rescued it.

**Fixed by searching instead of naming.** `advance_to_a_self_proxying_epoch`
walks both chains forward an epoch at a time until the node holds a ticket
it proxies itself, bounded at four epochs and panicking with a message that
says what went unexercised if it runs out. Measured: genesis entropy gives
nobody a self-proxy, and the very next epoch gives *all five* emulated
authors one.

| epoch | validators with a self-proxied ticket |
|---|---|
| 1 (genesis) | none |
| 2 | 1, 2, 3, 4, 5 |
| 3 | 1, 2, 3 |

**The rule, and it is the third time.** §39 had N0's sync rows passing at
index 5 by luck of the grid. §41 had two more rows that were index-dependent.
Both were fixed by making the harness pick rather than assume. This is the
same defect in a new place: *a fixture a test searched for is a value it
must keep searching for.* The giveaway in all three was a comment explaining
why one particular number worked — an explanation of why a constant is
correct is usually the evidence that it is not.

---

## 44. The oracle is outside the workspace, so `cargo check --workspace` cannot see it — CLOSED 2026-11-30

**Status:** procedural gap in re-pinning, hit on 2026-11-30 and worth one
paragraph so the next re-pin does not spend the same half hour.

`oracle/` is deliberately not a workspace member: it needs polkajam's
`hazmat` feature, and the workspace is meant to shed its polkajam dependency
entirely. The consequence is that `cargo check --workspace --all-targets`
compiles none of it.

So a re-pin can report a clean workspace while the oracle does not build at
all. On the GP 0.8.1 bump the workspace needed two ports and compiled; the
oracle needed a third, for the same `ring_vrf::RingContext` removal, and the
only thing that revealed it was `scripts/prepare-nut.sh` failing partway
through a ten-minute node build. The symptom reaching the surface first was
two ticket tests failing against an oracle binary still built from the old
pin — which reads like the re-pin broke ticket generation, and it had not.

**What to do instead.** After bumping the six `rev =` lines, build the
oracle before trusting a green workspace:

```
cargo check --workspace --all-targets      # six crates
cargo check --manifest-path oracle/Cargo.toml   # the seventh
./scripts/prepare-nut.sh                   # only once both are clean
```

`prepare-nut.sh` already guards the thing that would do quiet damage — it
refuses to build unless every polkajam pin in the repository agrees — so the
gap is not that the pins can drift. It is that the oracle's *source* can
stop compiling against a new pin without any workspace command noticing.

---

## 45. GP 0.8.1 closes the connection on a bad ticket, where a refusal belongs to the stream

**Status:** answered 2026-12-01, **deliberate** -- reported as this
repository's issue #46 and confirmed upstream as an intentional security
measure, not a defect. The row stays soft and keeps reporting; the answer is
at the end of this entry. **It has a consequence the answer did not cover**:
the close is the first half of the CE 132 broadcast defect, because a ticket
broadcast falling into the gap before the node re-dials is abandoned rather
than retried (§76). Deliberate or not, closing the connection costs the node
data it never recovers.
First measured 2026-11-30 on the GP 0.8.1 re-pin (`1e11eedfc`); a row of its
own since 2026-12-01, soft since the same day -- it was hard for an
afternoon, on a misread citation, and that correction is below too.

The first write-up of this said the harness had no row for it and that it was
a log observation rather than a verdict. That was wrong on both counts. N0's
`rejection_keeps_the_connection` reported every one of these closes, in the
node's own words, in the run's `findings.json`. What it did not do is name
tickets: it is deliberately **soft**, because the spec nowhere forbids closing
a connection in general and a row that hard-fails a node on a rule nobody
wrote is the mistake §18 and §27 record. The new row adds the ticket -- which
delivery the connection went away under, and what the harness had done to it
-- and is soft for the same reason N0's is.

**What the spec says.** `simple.md:115-120` is the general statement, and the
only one that reaches these faults: resetting a CE stream by the acceptor
*"should be considered rejection of the request or failure to process the
request"*. A refusal is a stream-level act. Nowhere does the spec reach for
the connection to express one -- and nowhere does it forbid that either,
which is what keeps this soft.

On GP 0.8.1 the node closes the whole QUIC connection, with an application
code of 257:

```
validator 0: closed by the peer: Bad ticket: current node is not the proxy for the ticket (257)
validator 1: closed by the peer: Bad ticket: invalid ticket signature (257)
validator 1: closed by the peer: Bad ticket: bad ticket epoch value (257)
```

**It is the re-pin, and the seed is controlled for.** The first GP 0.8.1 run
showed four of these and the obvious reading -- a new behaviour -- had a
confound: it ran at a different seed from the GP 0.8.0 run beside it, and a
seed moves every ticket id and so every fault the plan draws. Re-run at the
*same* seed as the last GP 0.8.0 run:

| | `Bad ticket` closures | hard findings |
|---|---|---|
| GP 0.8.0, `d92cadd30`, seed 3 | 0 | the usual four |
| GP 0.8.1, `1e11eedfc`, seed 3 | 2 | the same four |

And zero across **all 89** prior sessions on the GP 0.8.0 pin. The deliberate
ticket faults the harness sends have not changed; what the node does with
them has.

**Why it matters beyond the rule.** A reset stream costs one delivery. A
closed connection costs every later one on it, including deliveries that
have nothing to do with tickets -- the same run lost bundle shares to it:

```
[sharer] could not open a stream to share the bundle in slot 10054389:
         the connection had ended: closed by the peer: Bad ticket: ... (257)
```

So a peer that sends one unverifiable ticket stops being able to guarantee,
assure or share for the rest of the connection's life. That is the shape of
§22 -- *one peer's bad message costing a validator work it should still be
doing* -- reached by a different route.

**Not covered by the §35 answer.** polkajam's issue #36 explained the
connection close on an unassigned *stream protocol ID* as deliberate
forward-compatibility. This is a well-formed stream on an assigned protocol
carrying a ticket that fails verification, which is the case `simple.md`
legislates for directly. The two are different questions and the answer to
one is not the answer to the other.

**The row.** `n2_refusal_keeps_the_connection`, soft, in a new
`n2_refusal_scope` check. N2 already grades *what* the node does with a bad
ticket; this grades what the refusal cost.

> **Corrected 2026-12-01, hours after it landed.** The row was written
> **hard**, on the claim that `simple.md:335-337` names the remedy for these
> two protocols by name. It does name them, but the sentence is
> *"**If finality is running far enough behind that the state required to
> verify a received ticket is not known with certainty**, the stream should
> be reset/stopped. This applies to both protocol 131 and 132."* The
> condition was dropped in the quoting, here and in the row's own detail
> message, and without it the sentence reads as a general rule for an
> unverifiable ticket, which it is not.
>
> It is worse than a loose citation. The one case `:335-337` does legislate
> is the one polkajam gets right: `sender_fault()`
> (`ticket_communication.rs:711`) deliberately excludes `FinalityLagging`,
> so a ticket it cannot verify for want of finalized state does **not** cost
> the connection. What costs the connection is a bad epoch, a bad attempt, a
> bad signature or a wrong proxy -- sender faults, for which the spec
> prescribes no remedy by name.
>
> So the row stands on `:115-120` alone, which is the same ground N0's soft
> row stands on, and it is now soft to match. Hard-failing a node on a rule
> nobody wrote is exactly what §18 and §27 are in this document to stop, and
> this came within one merge of doing it. The behaviour, the evidence and
> the harm below are unaffected; only the severity and the citation were
> wrong. §3's `n2_unknown_epoch_reset_observed` keeps its `:335-337`
> citation and its hard severity: a ticket for an epoch past the node's
> horizon *is* one whose verifying state is not known with certainty, which
> is the case the sentence is about.

Three answers to a ticket are now distinguishable, where two were:

| the node | the harness records | the rows |
|---|---|---|
| resets the stream | `refused` | the refusal rules pass |
| finishes the stream cleanly | neither | `n2_unknown_epoch_reset_observed` fails (§3) |
| closes the connection | `closed`, with the node's code and reason | `n2_refusal_keeps_the_connection` fails |

**What ties a close to a ticket.** The emulator records one only when the read
awaiting *that* ticket's answer ended because the node closed the connection,
and keeps the node's own code and reason with it. A close that merely landed
in that window -- an assurance refused on the same connection, say -- would
say so in its reason, which is why the row prints the reason rather than
asserting the link silently. `SimFault::ClosesOnBadTicket` poses the defect
in polkajam's own shape, and the proxy sim test holds both ends: the honest
node passes the row, the posing node fails it.

**One thing it already cost.** At a seed where the closure landed early,
the unknown-epoch probe -- deliberately scheduled last in the window, so an
eager closer would not take out the honest deliveries before it -- never
reached the node, and `n2_unknown_epoch_reset` reported itself unexercised
rather than failing. The protection was written for exactly this and is now
one closure short of holding.

**What the row found on its first live run** (`sessions/row45-seed3`, seed 3,
GP 0.8.1, graded while the row was still hard): a fifth failing row beside
the four hard findings that reproduce, and one thing the write-up above did
not anticipate.

```
the connection carrying the ticket delivered for slot 10063646 (it names an
epoch that has already closed) went away under it: the NUT closed it with
"Bad ticket: current node is not the proxy for the ticket" (code 257)
```

The delivery outstanding when the connection died was the **stale-epoch**
fault. The node's own reason names the **wrong-proxy** one, an earlier fault
on the same connection. So the close did not answer the ticket it took down
-- which is the harm stated twice over. The ticket that paid for the close is
not the ticket the node objected to, and the node had no quarrel with it at
the moment it lost it. The row is written to say only what it saw, and to
print the node's reason beside it, because the gap between the two is the
finding.

**The run after the downgrade** (`sessions/softrow-seed3`, same seed, same pin)
reports two closes, and there the reasons line up: a corrupted ring signature
answered by `Bad ticket: invalid ticket signature`, and a wrong-proxy
delivery by `Bad ticket: current node is not the proxy for the ticket`, both
on one connection in slot 10067307. So the mismatch above is not the only
shape this takes -- which is the argument for a row that prints the node's
reason rather than one that asserts the link. That run drew no unknown-epoch
ticket at all, so §3's row is absent from it rather than passing.

It reports nothing on GP 0.8.0, where no session in 89 saw such a close.

### The answer: deliberate

Reported as issue #46 in this repository on 2026-12-01 and answered the same day:

> The change was introduced a security tightening measure and is very much
> intentional. polkajam disconnects peers for violations of the protocol when
> the fault can be assigned to the peer - it's either a bug or deliberate
> attack, as opposed to timeouts or other legitimate failures.

Three things follow from that.

**It confirms the reading taken from the source, exactly.** The correction
above rested on `sender_fault()` (`ticket_communication.rs:711`) excluding
`FinalityLagging` -- read out of the code, with nothing to say whether the
exclusion was designed or incidental. The answer says it is the design:
peer-assignable faults cost the connection, legitimate failures do not, and
that list is the line between them. So the hard row this entry nearly
shipped would have failed a node over a policy whose one spec-governed case
-- the ticket unverifiable because finality lags -- it already handles the
way `:335-337` asks. Reading the implementation, not the logs, is what
caught that.

**The cost stands, and under the policy it is the point.** Nothing in the
answer makes a closed connection cheaper than a reset stream, and it is not
meant to: if the peer is buggy or hostile, ending everything it was doing
with this node is the intent, not a side effect. The mismatch this row found
-- the close landing under a stale-epoch delivery while the node's reason
named an earlier wrong-proxy one -- is that policy working as designed. Same
peer, same connection, one assignable fault, everything in flight with it
goes. What the row measures is unchanged; what it means is now settled.

**What is left is a question for the spec, not the node.** `simple.md`
nowhere says that a peer-assignable fault may cost the connection:
`:115-120` makes a refusal a stream-level act and stops there, and
`:335-337` prescribes a reset only for the finality-lag case. So polkajam's
policy is defensible and unwritten, and an implementation that reset the
stream and kept the connection would be just as conformant. Two nodes can
differ here and both pass, which is a gap in the protocol document rather
than a defect in either of them. Raised against `:115-120` as
`zdave-parity/jam-np` issue #27 on 2026-12-02, carrying proposed wording:
that an acceptor **may** close the connection for a fault attributable to
the peer, that one which cannot be so attributed -- a timeout, or state not
known because finality lags -- costs at most the stream, and that initiators
should therefore not assume a connection survives a rejected submission. It
notes that the document already closes a connection for one peer-assignable
fault, the non-conforming certificate at `:20`, so the principle is present
and only ungeneralised. Open; if it is answered the permissive way, this
row's citation gains the sentence it currently lacks and the behaviour
becomes gradeable as conformant rather than unlegislated.

The row stays, and stays soft. It prints what a refusal cost -- which is
worth a reader's attention whether or not the node meant it -- and it is
soft precisely because the rule it cites does not forbid what the node does.
What changes is the framing: this is no longer an open question against
polkajam, and the report should not be read as one.

## 46. A posed connection close read as a polite finish, because the mock ended nothing — CLOSED 2026-12-01

**Status:** closed, harness defect, found 2026-12-01 while giving §45 a row.

`m2-sim` grades the harness against a simulated node over the mock transport,
and the new `SimFault::ClosesOnBadTicket` poses exactly the behaviour §45
found: answer a bad ticket by closing the whole connection. The sim posed it,
the row passed anyway, and nothing in the run said why.

The mock's `close` took the peer's channel -- which refuses *later* streams
and wakes a pending `accept_bi` -- and stopped there. A stream already open
was untouched. So what the harness saw on that stream was whatever happened
to it next, and what happened next was the handler returning: dropping its
send half, which the mock reads as a clean end because for a live stream it
is one. The emulator's ticket sender, parked waiting for the node's answer,
was handed a polite FIN. A node that had ended the connection looked exactly
like a node that had accepted the ticket.

Over QUIC a close ends every stream under it, and a stream whose connection
is gone cannot finish cleanly afterwards. The mock's own comment claimed the
first half -- *"as a closed QUIC connection wakes every stream waiting on
it"* -- about a line that woke only the accept. Both halves are now true:
both ends share the list of pipes opened on the connection, a close marks
them lost and wakes their readers, which `read` reports as
`ReadError::ConnectionLost`; and `finish`, along with the drop that stands in
for it, declines to set the FIN once the connection is lost. Ordering is the
whole of the second half -- bytes and a FIN written *before* the close still
reach the reader first, because they really did reach the peer.

**What this cost.** Nothing in a live run -- the real transport always
reported the close, which is how §45 was found at all. It cost the *test* of
§45's row: the one configuration written to make the row fail could not make
it fail, and read as a passing node. A posed fault that cannot be observed is
a control that silently proves nothing, which is the shape of §42.

**The class.** The mock is a stand-in for a transport, and a stand-in that is
missing the behaviour a row is about will report the row green. Of the three
answers a node can give a stream -- bytes, a reset, the connection going away
-- the mock could produce only the first two, and the third was the one under
test.

## 47. The whole fault catalogue rode one connection, so a close could swallow it — CLOSED 2026-12-01

**Status:** closed 2026-12-01, a **harness defect**, found by reading why
`sessions/softrow-seed3` reported §3's rule unexercised.

The run graded four hard findings and reported `n2_unknown_epoch_probed`
soft: *"no unknown-epoch ticket was scheduled, so the reset rule was not
exercised"*. Nothing was wrong with the node, the seed or the plan. The probe
had been scheduled and then quietly thrown away.

**Three things lined up.**

*The faults were handed out in index order.* `plan_faults` drew every
non-proxied stimulus from `(0..tickets.len()).filter(|i| proxy != nut)`, and
`generate_tickets` emits tickets grouped by author — all of validator 0's,
then all of validator 1's. So the wrong-proxy, stale-epoch, bad-attempt,
late and unknown-epoch deliveries all came from **one** emulated validator.

*One peer means one connection.* `plans_by_peer` keys the plan by
`ticket.author`, and `spawn_ticket_sender` holds a single `Conn` for the
whole of that peer's plan.

*The node closes connections on bad tickets* (§45). The wrong-proxy delivery
goes out at the window's second slot; the probe goes out at its last. In
between, the node closed the connection, `connection.open_bi()` failed for
every remaining delivery, and the loop did `continue` — no observation, no
trace frame, nothing in the report but a ticket counted as never put on the
wire.

The trace confirms it. In that session the harness put 12 CE 132 frames on
the wire and **every one of them named the graded epoch**: not one for
`target_epoch + 1` or `target_epoch - 1`. Neither the probe nor the
stale-epoch ticket ever left the harness.

**What it cost.** §3 is a standing hard finding we report upstream. It went
silent in a run that was supposed to be seed-controlled, and the only sign
was a soft row saying it had not been scheduled — which was not true. §45's
own write-up had already seen the same thing once ("the unknown-epoch probe
... never reached the node") and read it as a consequence of the node's
behaviour, which it is, but the harness did not have to arrange its plan so
that one close could take five stimuli with it.

**A second defect, in the same row.** The probe was picked out of the plan by
`target_epoch != ctx.target_epoch`. The **stale-epoch** delivery satisfies
that too — it names the epoch before the window. So in a run that lost the
probe but delivered the stale ticket, §3's rule reported itself exercised,
and a refusal of the stale ticket passed it. The two faults test different
rules and the row claimed the wrong one. There is no evidence this changed a
verdict — the hard failures in `gp081-seed3` and `row45-seed3` are each "1 of
1", and a stale ticket must be refused as surely as a probe — but the row was
no longer judging the ticket it named.

**The fix, in three parts.**

*One stimulus per peer.* `spread_by_author` draws the faults round-robin by
author: each of the five emulated validators carries one, so a connection the
node closes over one stimulus cannot take the others. Seven deliberately-wrong
deliveries over five authors means two authors carry two; the bad-proof
ticket's author is placed **first**, so its second stimulus is the wrong-proxy
delivery in the same slot — the two stand or fall together — and the
duplicate rides with the late ticket, whose lateness is the one stimulus in
the catalogue a node has no cause to call misbehaviour. The probe, last in
the window, has a peer to itself. Deterministic in the ticket set, so a plan
is still reproducible.

*The probe is read off its fault*, not off its epoch, so the stale-epoch
delivery can no longer stand in for it.

*A lost send says so.* `TICKET_SEND_LOST` (code 49) is recorded when the
connection a delivery was to go out on has already ended, and the gating row
distinguishes "scheduled and none reached the wire" from "never scheduled".

*And the remainder is resumed.* `spawn_ticket_sender` hands back whatever the
closed connection took with it, and `EmuShared::return_ticket_plan` puts it
where this peer's next connection will pick it up — the emulator already
re-dials. Bounded at three resumptions per peer: the close is the node's
behaviour, not a flaky link, and a node that closed on every ticket must not
be able to keep the harness re-sending for the whole window.

**Measured, in three runs at seed 3 on the same pin.**

| | CE 132 frames, by the epoch they name | §3's row | §2 forwarding |
|---|---|---|---|
| `softrow-seed3`, before | 12, all the graded epoch | unexercised | passes |
| `probe-seed3`, spread only | 11 + 1 stale + 1 probe | **fails**, reproduced | **fails** |
| `resume-seed3`, spread and resumed | 12 + 1 stale + 1 probe | **fails**, reproduced | passes |

The middle row is the half-fix, and it is why both halves are here. Spreading
one stimulus per peer means every peer now draws a close, so each one lost
the honest deliveries scheduled after its fault — enough of them that
`n2_proxy_duty_forwarded`, a standing pass, failed. Handing the remainder
back restores those: the run delivers more tickets than before the change,
not fewer, and the probe arrives.

**Not fixed, and deliberate:** the loss itself is still visible. A delivery
that went nowhere is recorded, the close that caused it is recorded against
the ticket it was outstanding for, and §45's row still reports it. The
harness works around the behaviour rather than hiding it.

---

## 48. The tranche redesign changes what a tranche is, and `simple.md` asks for a derivation the graypaper does not define

**Status:** open, spec finding, found 2026-12-02 on the first day of work
towards N5 — before a row was written, which is where this kind of thing is
cheapest to find. It does not block N5 at the tiny preset; it blocks the
later-tranche rows at any preset, and it is a question for `jam-np` and the
graypaper rather than for a node. **Still open at the current pin 0657635**,
whose errata pass changed the citation below and did not fix it (§49).

### The two documents disagree about where a tranche comes from

`simple.md:769-771`, on a later-tranche audit announcement:

> For a later tranche announcement, recipients should verify the signature
> and then derive the tranche from its VRF output ($N(\mathbf{r})$ in the
> GP).

There is no such function in the graypaper. Checked against every release
from v0.7.0 to **v0.8.1** (`text/auditing.tex`), and against `main` at
ab320d0, whose `auditing.tex` is identical to v0.8.1's:

- $N(\mathbf{r})$ appears nowhere. The only $N(\cdot)$ in the graypaper are
  the Merkle node function in `merklization.tex`, a deferred-transfer count
  in `accumulation.tex` and the PVM's $\Omega_N$ host call. None takes a
  work-report, and none has anything to do with tranches. Capital $N$
  otherwise means the naturals.
- The citation here **used to read $C(\mathbf{r})$**, which does exist and is
  the **candidate work-package bundle** — *"we are assured we will be able to
  reconstruct some candidate work-package bundle $C(\wrX) \in \blob$"*, a
  blob, not a tranche. The errata pass at 0657635 replaced it with
  $N(\mathbf{r})$, so an undefined symbol took the place of a wrong one and
  the sentence still cannot be followed (§49).
- The later-tranche signature is $s_n(\wrX)$, lower case, and capital $S$ is
  the set the **Ed25519 announcement statement** must be in. `simple.md`
  cites "$S(\mathbf{r})$" for the signature at `:765` and again in the format
  block at `:778`, which is neither — and the errata pass left both.
- The graypaper's tranche is not derived from anything. It is a *time*:
  *"Every $C_T = 8$ seconds following a new time slot, a new tranche
  begins"*. Whether tranche $n$ requires an audit of $\wrX$ is decided by a
  threshold against the no-shows of the tranche before:

      s_n(r) ∈ bssig{κ[v]_bs}{X_audit ⌢ banderout(H_vrfsig) ⌢ blake(r) ⌢ n}{[]}
      a_n(r) ≡ (|κ| / (65536·F)) · decode₂(banderout(s_n(r))₀‥₂) < |A_{n-1}(r) \ J_⊤(r)|

  with bias factor $F = 2$. **The tranche index is inside the signed
  message**, so a verifier must already know $n$ to check the signature at
  all — and `simple.md`'s announcement does not carry it.

So the instruction cannot be followed: there is nothing to derive the tranche
*from*, and the quantity a recipient would need to verify the signature is
the quantity it was told to derive.

### Both halves of polkajam are self-consistent, and they implement different protocols

| | later-tranche VRF message | how a recipient gets the tranche |
|---|---|---|
| graypaper v0.8.1 | `jam_audit ⌢ H_vrfsig ⌢ blake(r) ⌢ n` | it is the wall clock; the VRF decides *whether*, not *when* |
| polkajam `main` (the pin) | `AuditSubsequent(entropy, report, tranche)` — the same bytes | from the announcement, which carries the tranche and an Ed25519 statement over it |
| `simple.md` @ `0657635` | not stated | "derive … from its VRF output" |
| `feat/tranche-redesign` | `AuditSubsequent(entropy, report)` — **tranche dropped** | `later_tranche_from_entropy(out, max) = 1 + le_u64(out₀‥₈) mod max` |

The pinned node signs exactly the graypaper's message, which this repository
now checks rather than assumes: `audit.rs`'s `agrees_with_the_pinned_node`
builds both messages from the graypaper and asserts them against
`bandersnatch::Message`. It passes on the pin, and the later half of it would
fail on the redesign branch.

That is the real content of "the tranche redesign": not a wire format change
but a **mechanism** change. On the branch a tranche is a delay sampled from
your own VRF output, uniform in `1..=max_tranche`, fixed when you first see
the report and independent of anyone's no-shows — Polkadot's approval-voting
assignment, in other words. In the graypaper a tranche is a point in time at
which the no-show count is re-examined. `max_tranche_for(|κ|)` is 0 for
`|κ| ≤ 30` and grows as `(|κ| - 30)·100 / expected_tranche_size`, a bound
with no counterpart in either document.

This also explains §32's observation that the format could not be
cherry-picked onto `main`. It is not that the receiver needs two helper
functions; it is that the two branches do not agree on what they are
computing.

### What it costs this harness

**Nothing at the tiny preset, which is where N5 will run.** `|κ| = 6` gives
two active cores, the initial tranche samples ten, so $\mathbf{a}_0$ is every
available report for every auditor and no later tranche ever arises — on the
branch `max_tranche_for(6) = 0` rejects later-tranche announcements outright
(`Error::TrancheOutOfBounds`), and under the graypaper there is nothing for a
later tranche to do. The half of N5 that can run is the half both documents
define the same way.

**It blocks the later-tranche rows at any preset**, and they stay unwritten.
A row cannot assert a tranche that one document derives, another signs, and
the harness cannot compute without choosing a side.

**It weakens the initial-tranche selection row at tiny**, which is worth
saying before the row is read as stronger than it is: when the sample covers
the whole chain, "announce everything" and a correct $\mathbf{a}_0$ are the
same answer. The row only bites where active cores outnumber the sample,
`|κ|/3 > 10`, i.e. `|κ| > 30`. That is an argument for eventually running N5
at a wider preset, not for skipping the row — the signature still has to
verify, and the announcement still has to name cores that are actually in
the selection.

### What is implemented

`crates/m2-reference/src/audit.rs`, from the graypaper and not from
`block_tracker.rs` (§18): the initial-tranche message, the Fisher-Yates
shuffle and its numeric-sequence-from-hash, $\mathbf{a}_0$, signature
verification, signing for emulated validators, and the $a_n$ threshold in its
0.8.1 form. Eleven tests, including the boundary of the threshold and the
agreement check against the pinned node's encoding.

Two details the equations hide, both pinned by tests: the selection takes ten
**cores** and *then* drops the idle ones, which is not the same as taking ten
reports; and the threshold must be evaluated by multiplying out rather than
dividing, since the graypaper's left-hand side is a rational and the rule is
entirely about which side of it a sample falls.

### The question to ask

For `jam-np`, against `:769-771`: is the intended mechanism the sampled delay
tranche that `feat/tranche-redesign` implements? If so the graypaper needs it
too, since it currently defines a different one, and `$N(\mathbf{r})$` and
`$S(\mathbf{r})$` need to become symbols that exist. If not, the announcement
has to carry the tranche — as the graypaper's own statement $S$ does, and as
the format `aa0e2b8` replaced did.

The errata pass is the reason to ask rather than to keep reading. Someone
else looked at this line, judged the reference stale, and changed it; the
replacement does not resolve either, which says the intended target is not
recoverable from the text by anyone reading it from outside. Worth asking in
the same breath as `jam-np` #27, and worth asking before anyone else
implements CE 144 from this sentence alone.

## 49. The spec moved again, and this time the harness was already right — CLOSED 2026-12-02

**Status:** CLOSED. The repository is re-pinned to `simple.md` at **0657635
(2026-11-16)**, upstream HEAD of `zdave-parity/jam-np`. No citation was
renumbered and no code changed. Eleven lines in nine places: one of them
confirms §10 against the spec, and one is §48 and not a correction at all.

**What moved.** `aa0e2b8..0657635` is a single merge, PR #24 "Fix stale
references and typos", authored 2026-11-14 and merged **2026-11-16**. That is
four days *before* this repository re-pinned to `aa0e2b8` on 2026-11-20 and
recorded it as upstream HEAD (§28, and the sibling passage above that has now
been corrected). The pin was one commit stale from the day it was set, and
stayed so for twelve days. **Fetch before writing down that a revision is
HEAD** — the cost here was nil, but it was nil by luck.

**No citation moved.** Eleven lines changed, every one of them in place: 828
lines before, 828 after, and the changed line numbers are 163, 179, 356, 467,
589-590, 663, 708, 771 and 811-812. Verified by diffing the two files'
line-number sequences rather than by eye, which is what DESIGN §2's rule
(*"diff, do not re-read … renumber the citations mechanically"*) asks for; the
mechanical answer this time is that the renumbering is the identity. Every
`simple.md:NNN` in this repository still points at the text it was written
against.

| Line | What changed | What it costs here |
|---|---|---|
| `:163` | `Hash = Header Hash = Work-Report Hash` gains `= Work-Package Hash` | nothing. `jam_types::WorkPackageHash` is already a 32-byte hash and is already used as one (N3's CE 134 mappings) |
| `:179` | `Segment Shard = [u8; 4104 / R]` — *"2 with 6"* becomes **"3 with 6"** | nothing, and it is the interesting one; see below |
| `:356` | GP section name: "Computation of Work Results" → "Computation of Work-Report" | nothing; the repository cites GP sections by content, not by that name |
| `:467` | "distrubuted" → "distributed" | nothing |
| `:589-590` | "bundle" → "bundles", missing full stop | nothing |
| `:663` | missing full stop | nothing. The sentence `:663` is cited for — CE 148 may be refused because the requester can fall back to 139/140 — is otherwise untouched, so N4's soft row stands |
| `:708` | "(eg 10 seconds)" → "(e.g. 10 seconds)" | two verbatim quotes in `crates/m2-emu/src/preimage_io.rs` updated to match. The ten-second hold is unchanged |
| `:771` | `$C(\mathbf{r})$` → `$N(\mathbf{r})$` | **§48, and not a fix.** See below |
| `:811-812` | "judgement" → "judgment"; "The guarantees is" → "are" | nothing. The rule `:811` states — a positive judgment needs no guarantee — is unchanged, and the CE 145 codec already encodes it |

### `:179` is §10, from the other side

The spec now says the recovery threshold is **three** at six validators, where
it said two. That is exactly the number §10 corrected in `DESIGN.md` on
2026-11-17, found by asserting the wrong value in a reachability test and
reading the failure. The graypaper has always given three here:

    D(v) = max({ d : d ∈ N_{v/3 + 2}, 4104 mod 2d = 0 })
    D(6) = 3    (2d ∈ {2, 4, 6}, all divide 4,104; 3 is the largest d under 4)
    D(1023) = 342

So `simple.md`'s number was wrong for as long as this repository has been
reading it, and the repository has been right since 2026-11-17 —
`availability.rs:370` asserts *"D(6) is three, not two"* and
`oracle/tests/socket_it.rs:933` asserts it again at the socket. Nothing to
change. Worth recording because it is the first time the spec has moved
*onto* a position this harness took against it, and because the failure it
would have caused was a silent one: a CE 139/140 row written from the old
`:179` would have asked a conforming node to reconstruct a segment from one
shard too few and failed it for refusing.

### `:771` replaced a wrong symbol with a missing one

`$C(\mathbf{r})$` was at least a function the graypaper defines — the
candidate work-package bundle, a blob. `$N(\mathbf{r})$` is not defined at
all: the graypaper's `N(·)` are a Merkle node constructor, a deferred-transfer
count and a PVM host call, none of them taking a work-report. The two
neighbouring `$S(\mathbf{r})$` citations at `:765` and `:778` were left alone,
and capital $S$ remains the Ed25519 announcement-statement set rather than a
Bandersnatch signature.

An errata pass looking for stale references found this one, judged it stale,
and could not land it. That is evidence that the intended target is not
recoverable from the published text, which is the argument for asking rather
than for reading harder. §48 holds the question.

## 50. CE 147's serve side is gradeable against a node; its request side is not, and the row that matters needed a package that exports nothing

**Status:** open, harness finding, found 2026-12-04 while building the CE 147
lane. Two halves, both measured rather than reasoned: one says what a run
cannot reach, the other what a run reached but could not check.

### The request side is unreachable, not unwritten

`simple.md:589-590` makes CE 147 the auditor's first move — *"auditors
[request] work-package bundles from guarantors for auditing. In case the
guarantor fails to provide the valid bundle, the auditor should fall back to
recovering the bundle with CE 138"* — and DESIGN's N5 table has a row for it.
The node is an auditor in these runs and plainly does audit: the first live N5
run (`n5-live-1`, 2026-12-03) carried **20 CE 144 announcements and 20 CE 145
judgments**. It carried **no CE 147 request at all**.

That is correct behaviour, not a defect. Every report the NUT audits in a run
is one the NUT itself guaranteed — the harness submits packages to it as a
builder and it refines, guarantees and distributes them — so it already holds
every bundle it is obliged to audit and has nothing to ask anyone for. The
row needs a report the NUT did *not* guarantee driven to availability, which
means the emulated validators guaranteeing among themselves and the node
accepting it. `n3_ce134_receive_not_exercised` and
`n3_ce135_inclusion_not_exercised` in the same run say that path is not
driven today.

Worth recording because the failure mode is quiet: the row would report
itself unexercised every run, which on a report is indistinguishable from a
window that simply missed, and the explanation is three protocols away from
the row.

### The serve side works, and polkajam serves

`ce147-live-1` (2026-12-04, same pin and shape as `n5-live-1`):

| row | result | count |
|---|---|---|
| `n5_served_the_bundle_to_an_auditor` | HARD PASS | 4 |
| `n5_refused_a_bundle_it_does_not_hold` | HARD PASS | 1 |
| `n5_bundle_root_not_recomputed` | SOFT (control) | 1 |

Four auditors asked for a bundle the node had guaranteed and the node served
all four; one asked for a root no guarantor in the run produced and the node
refused it. Both are the right answers, and the second is what makes the
first mean anything — without it, a node that answered every request with
bytes would pass "served the bundle" while holding nothing.

### The row that matters went unexercised, and why

`n5_bundle_codes_to_the_root_asked_for` is the lane's reason to exist. The
bundle's bytes cannot be predicted — the node built it, and refining the
package a second time to guess at it would be calling the harness's own
answer authoritative, which is the position CE 137/138's shard rows already
take. But they can be **checked**: erasure-code what came back and the root
must be the root that was asked for. No prediction, self-certifying.

It works only where the package exported no segments. An erasure root pairs
each validator's bundle-shard hash with the root of its *segment* slices, so
recomputing it needs the coded segment set as well as the bundle, and the
harness does not hold the node's. The run's package exports four segments
(`planning against root 04f646c3 coded into 6 shards, 4 segment(s)`), so the
lane reported the root as not recomputed rather than guessing — which is the
control doing its job, and is still a row that said nothing.

The sim proves the other side of it: `n5_ce147_sim_it.rs` holds a bundle with
no exports, and the row catches a guarantor that serves other bytes and one
that serves half of them.

**Two ways to close it**, of which the second turned out to be much cheaper
than it looked:

- **Reach the coded segment set.** It is the exports *plus* their
  import-proof pages (§26), and `import_proof_pages` lives in `jam-node`.
  The harness can count the pages (`segment_tree_len`) and cannot build
  them; an oracle message exposing the construction would make the root
  recomputable for any package. That is the general fix, and it is still
  unbuilt.
- **Ask about a package that exports nothing.** Taken 2026-12-04; see below.

### Closed 2026-12-04: the run already had a package of the right shape

The sentence above -- *"it conflicts with the availability plan as written:
N4 deliberately wants exports, and there is one plan per run"* -- was true
about the plan and wrong about the run. There is one availability plan, and
there are **seven or eight submissions**. Two of the honest ones export
nothing, and say so in their own comments in `m2-reference/src/reports.rs`:

- the importing submission -- *"imports and exports nothing ... a package
  that also exported would give the run a second root to confuse that
  with"*;
- the soliciting submission -- *"It exports nothing: a second exporting
  package would give the run a second segments root to confuse the
  availability plan's with"*.

Both are honest, both are guaranteed by the NUT, and both are therefore
reports whose erasure root the node must serve a bundle for. Neither is the
plan's. So the row did not need the plan changed, nor a new oracle message:
it needed a **second root**, asked for alongside the first.

**What that cost.** The ask could not be hung off the plan, because the
packages that export nothing are submitted *after* the one the plan is
built from -- at planning time the root does not exist. So
`plan_availability` keeps looking after it has laid the plan, publishes the
first exportless root it finds to the emulator, and the assurance loop --
which already re-reads chain state every slot, for the anchor and the
engaged cores -- picks it up and asks. One validator asks, claimed under a
flag and given back if the stream never opened, for the same reason only
one asks for the unheld root: the bytes code to the same answer whoever
asked.

**One thing it fixed on the way.** The gate on recomputation was a
*run-wide* segment count, set from the plan. With two roots in play that is
the wrong shape -- it would have answered the same for both -- so it moved
onto the request itself as `BundleRequested::exports_nothing`, set from
`plan.segment_count == 0` for the plan's root and `true` for the exportless
one. The run-wide count had exactly one reader and is gone.

**What is still open here.** The request side, above, is untouched and
remains unreachable. And the general fix is still worth having: this one
works because the harness controls what it submits, so it cannot grade a
node whose own packages all export.

### The row is live. `ce147-root-1`, 2026-12-04

Same pin, seed and index; 300 s; the first run to carry **all eight lanes**
(636 checks, 444 hard passes, 36 soft passes, 5 hard findings).

```
[availability] planning against root a75f8a02 coded into 6 shards, 4 segment(s)
[availability] CE 147 can check a bundle against root a3f41055: its package exported nothing
```

Two different roots, as intended. The trace carries four CE 147 exchanges:
three validators asked for the plan's root and were served 280 bytes each,
and one asked for `a3f41055` and was served **2 259 bytes** that
erasure-code to `a3f41055`.

| row | result | count |
|---|---|---|
| `n5_bundle_codes_to_the_root_asked_for` | **HARD PASS** | 1 |
| `n5_served_the_bundle_to_an_auditor` | HARD PASS | 4 |
| `n5_no_unknown_root_asked` | SOFT (control) | 1 |

The first of those is the row this section exists for, and it had never been
exercised against a node before. polkajam serves a bundle whose bytes are
the bundle the root names.

### What the same run then cost, and the defect it exposed

`n5_refused_a_bundle_it_does_not_hold` **did not fire**, where it hard-passed
in `ce147-live-1` the day before. The control said so rather than the row
passing quietly, which is the control working -- but the cause was a harness
defect, not a run that happened to miss.

The unknown-root request was gated on a `bool` the caller computed:
`fetch_shards && !replace(asked_unknown_bundle, true)`. The claim was spent
*before* the request and never given back. In this run the first validator
to claim it could not open the stream -- `request_bundle` returned `None`,
which is a connection dying rather than the node answering -- so no trace
record exists, no other validator asked, and the row lost its subject for
the whole run.

Fixed by giving the claim back, the way the exportless claim already did:
both now go through `claim_once`, and both write `false` back when the
stream never opened. `claim_once` has a test of its own, and so does the
give-back.

`ce147-root-2`, the next run on the same pin and seed, has **all three CE
147 rows graded in one run** for the first time:

| row | result | count |
|---|---|---|
| `n5_served_the_bundle_to_an_auditor` | HARD PASS | 4 |
| `n5_bundle_codes_to_the_root_asked_for` | HARD PASS | 1 |
| `n5_refused_a_bundle_it_does_not_hold` | HARD PASS | 1 |

Its trace shows the shape the lane was built for: five CE 147 requests, of
which three ask the plan's root and are served 280 bytes each, one asks a
root no guarantor produced and gets nothing back, and one asks the
exportless root and is served 2 259 bytes that code to it. One validator
carries all three questions, which is what the claims are for.

Worth recording for its shape rather than its size. Claim-before-use is
right -- two peers in one slot must not both ask -- and it is the *give-back*
that is easy to leave out, because its absence costs nothing on every run
where the first claimant succeeds. The harness already knew this: the
shard-fetch claim beside it has carried a give-back since §24's fix, with a
comment saying why. The CE 147 claim was written next to it and did not copy
it, which is the ordinary way a known lesson fails to travel one line.

### One thing the two runs together already show

`n4_ce141_invalid_assurance_cost_a_block` failed once in `n5-live-1` and was
**not emitted at all** in `ce147-live-1` — same pin, same seed, same lane
set, one day apart. Not a pass: the row grades a slot the node owned and lost
to a false assurance, and the second run contains no such slot, so the row
had no subject. `n4_ce141_invalid_assurance_excluded` passed twice there
instead, which is the same assurances being refused without costing a block.

Whether a run contains a lost slot depends on where the node's authoring
turns fall against the spoiled offers, and nothing about the node changed. It
is the clearest demonstration yet of §4.1: **a single live run is not a
verdict**, not even of one row — and the two ways a row can say nothing, a
pass and an absence, are worth keeping apart when reading one.

## 51. CE 145 was not merely ungraded — the harness reset every judgment the node published

The N5 lane graded an auditor's announcements and its bundle service and said
nothing at all about its judgments. That was recorded as a gap. It was worse
than a gap.

`m2-emu`'s stream dispatch had no CE 145 arm, so every CE 145 frame fell
through to the default and was answered with `refuse` — both halves reset.
A node doing the audit work correctly, concluding it correctly and publishing
the result had the publication rejected by the harness, five times per report,
every run.

### What the node was actually sending

Read off `ce147-root-2`'s trace, which was captured before any of this was
built — the frames were recorded on arrival and discarded afterwards, so the
evidence for the lane predates the lane:

| | |
|---|---|
| CE 145 frames | 20 |
| size | 103 bytes, every one |
| peers | 4 to each of the five emulated validators |
| distinct reports judged | 4 |

103 bytes is `Epoch Index(4) ++ Validator Index(2) ++ Validity(1) ++
Work-Report Hash(32) ++ Ed25519 Signature(64)` — `simple.md:821` exactly, one
judgment per message, positive verdict.

**This contradicts what the previous session predicted.** The expectation on
record was that polkajam would diverge here as it diverges on CE 144, sending
a judgment shaped `{signer: ValKey, vote: bool, report_hash, signature}` with
the guarantee as a separate following message, and that the harness's
spec-shaped decoder would fail on all twenty. It does not. `aa0e2b8` rewrote
the audit announcement and left the judgment alone, and the node followed it
in exactly that way: **superseded on CE 144, current on CE 145, in the same
run, on the same connections.** The lane was designed around a mismatch that
is not there.

The parts that make the rows gradeable, all measured from the same trace:

- Every one of the four judged report hashes is a report the node announced
  an intent to audit over CE 144, and every announced report was judged.
  Neither set has a member the other lacks.
- The judgment follows its announcement by 3–6 ms, every time.
- **All twenty signatures verify** as `jam_valid ++ H(report)` under the
  node's Ed25519 key — the key the run itself generated, so this is a real
  check and not a comparison of the node against itself.

### The rows

Seven, six hard and one soft. The duty rows grade against what the *run*
required the node to audit, not against what its announcements declared: a
current-revision initial-tranche announcement declares no cores at all
(`simple.md:762-764`), so a judgment row reading `declared` would be grading
CE 145 through whichever CE 144 shape happened to arrive, and §32's divergence
would leak into rows that have nothing to do with it.

The signature and the declared signer are deliberately **two** rows. The
signature covers the verdict and the report hash and nothing else, so the
epoch index and the validator index ride outside it. Verifying against the key
the judgment *declares* would collapse the two: a node that signed correctly
and labelled itself as its neighbour would be reported as one that signed
badly. So verification runs against the NUT's own key — who sent it is a fact
of the connection — and the declared index is graded beside it.
`n5_sim_it.rs` pins that separation in both directions.

The soft row is `n5_judged_honest_work_valid`. Every report the node audits in
these runs came from a package the reference engine executed successfully, so
a negative judgment means the node and the reference disagree about the same
work. That is not a protocol defect and the harness is not the arbiter of it
— but it is otherwise invisible, because a negative judgment is as
well-formed, as well-signed and as well-broadcast as a positive one, and every
other row in the lane passes on it.

### The rows are live, and every one passes

`ce145-1` (2026-12-04, polkajam `1e11eedfc`, seed 1, index 5, 300 s, all eight
lanes): 673 rows, 465 hard passes, 41 soft passes, 7 hard findings. Twenty-two
of those rows are CE 145's, and all twenty-two pass.

| row | subjects | outcome |
|---|---|---|
| `n5_judged_a_required_report` | 4 | HARD PASS |
| `n5_judged_a_report_it_owed` | 4 | HARD PASS |
| `n5_judgment_reached_every_auditor` | 4 | HARD PASS |
| `n5_judgment_signature_verifies` | 4 | HARD PASS |
| `n5_judgment_declares_the_signer` | 1 | HARD PASS |
| `n5_judgment_decodes` | 1 | HARD PASS |
| `n5_judged_honest_work_valid` | 4 | SOFT PASS |

The run's trace reproduces the shape exactly: twenty CE 145 frames, 103 bytes
each, four to each of the five emulated validators. So does a second run on
the same pin and seed, `ce145-2`, which reports **the same seven rows with the
same counts and the same outcomes**.

That second run is worth keeping for the opposite reason. Its *other* rows
diverged sharply from the first's — the N4 CE 137/138/139/140 fetch rows and
`n5_served_the_bundle_to_an_auditor` all failed there and all passed in
`ce145-1`, on the same pin, the same seed and the same binary. The harness
asked more fetch questions in the second run (four CE 137 requests against
two) and the node answered proportionally fewer. §4.1 again: a single live run
is not a verdict. The judgment rows happen to be the stable part, and knowing
*which* rows are stable is only possible by running twice.

The one thing `ce145-1` says that `ce147-root-2` could not is that the
judgments are now **read** rather than reset — the twenty frames that used to
die at `refuse` now carry twenty-two graded rows.

### What is still not graded, and why

- **The epoch index.** Declared, unsigned, and left alone. `:821` says the
  epoch the judging validator belongs to; `:749-751` makes the auditors of a
  block *"the prior validator set"*. For a judgment published now about a
  report from the epoch before, those give two defensible answers and neither
  document settles which. A row cannot assert a quantity whose definition is
  ambiguous. The field is recorded, so the day it is settled the row is a
  comparison and not a rebuild.
- **The negative judgment's guarantees.** `:807` requires them inside a
  negative judgment and bounds them at three. Nothing in these runs provokes
  one — the packages are honest and the harness publishes no CE 145 of its
  own — so the bound has no subject. The codec carries it; the lane does not
  pretend to grade it.
- **The receive side.** `:800-806` has a node that *receives* a negative
  judgment fetch the report over CE 136, forward the judgment to its grid
  neighbours and publish its own. Unlike §32's CE 144 receive side this is not
  blocked by a format question: it needs the harness to publish a credible
  negative judgment about a report the node is responsible for, which is a
  scenario rather than a decode. It is the obvious next thing N5 can reach.

### The lesson, and it is the same one as §50

The gap was recorded as "CE 145 is ungraded, 20 judgments per run go
unexamined". That reading was half right and it hid the more serious half:
the harness was not failing to look at those judgments, it was rejecting them.
The difference matters because a node author reading the lane would have seen
silence about CE 145 and concluded the harness did not care, when what the
harness was actually doing was resetting their correct work.

And as in §50, the expensive premise turned out to be checkable for free. The
whole shape question — which revision, which fields, which signature context
— was answerable from a trace already on disk, before a line was written. It
cost one script and overturned the plan.

## 52. CE 145's receive side is gradeable, except for the duty that needs a report the node does not hold

§51 built the half of CE 145 where the node talks. `simple.md:800-806` is the
half where it listens, and it is three duties, not one:

```
800  Upon receipt of a negative judgment for a work-report that the node is
801  responsible for auditing, the node should obtain the work-report using
802  CE 136 if it does not already have it. The negative judgment itself
803  should be forwarded to all other known auditors that are neighbours in
804  the grid structure. The intent of this is to increase the likelihood
805  that negative judgments are seen by all auditors. The node should then
806  audit the work-report, if it has not already done so, publishing its
     own judgment.
```

Two of the three are reachable with what the harness already holds. The third
is not, and the reason is a harness defect, not a spec one.

### The probe is two judgments, and they are different questions

Which duties an arriving negative judgment reaches depends entirely on what
the node already has. A judgment about a report the node guaranteed, audited
and judged itself reaches exactly one duty — forwarding — because `:801`'s
fetch is conditioned on *not* already having it and `:805-806`'s audit on not
having already done it. A judgment about a report the node has never seen
reaches the fetch. So the harness publishes both, once each per run, and each
row grades the probe that reaches it.

The forwarding probe's subject is **a report the node published a judgment
about**. That is the harness's only evidence the node holds and has audited
it, and it is what makes the probe single-duty. It deliberately does *not*
also require the node's CE 135: that would tie this probe to N3's
distribution, a different lane's concern and a different thing to go wrong,
and in the run where that went wrong the row would report the node silent
when the harness had never asked it anything. The guarantees `:807` wants
inside a negative judgment come from the node's own CE 135 when the run has
one, which in a live run is every judged report — the four reports polkajam
judges are the four it distributes, checked against `ce145-1`'s trace by
hashing the frame prefix. Where the run has none, the judgment goes out
without them rather than not at all: `:807` says *should*.

The epoch index is **echoed from the node's own judgment** rather than
computed. §51 left open which epoch a judgment belongs to for a report from
the epoch before, because `:821` and `:749-751` disagree. The harness does not
have to resolve that to pose this probe: the one answer certain to be
acceptable to the node is the node's own.

### The partition keys on the signature, not the declared index

Once the harness publishes CE 145 of its own, every judgment the emulator
hears is one of two things: the node's, or the harness's own coming back as a
forward. The six send-side rows from §51 must see only the first, and the
forwarding row only the second.

The obvious split — on `validator_index` — is circular. §51's
`n5_judgments_declare_their_signer` grades exactly that field, so a partition
that trusted it would make that row vacuous: a judgment declaring the wrong
index would be sorted out of the set the row examines. The split is on the
**signature**, matched against what the harness itself published. A node
cannot forge that, and a node that mislabels its own judgments still has them
graded.

The unit test makes this explicit: it builds a harness judgment carrying the
*node's* validator index, and asserts the partition still puts it on the
forwarded side.

### At least one other auditor, not all of them

`:803` says the grid neighbours. The harness computes no grid. At `|κ| = 6`
every validator is plausibly every other's neighbour, but that is an inference
about a structure this harness does not model, and a row asserting "all four"
would be asserting it. What the sentence unambiguously asks is that the
judgment travel beyond the peer that sent it, and that is the bar
`n5_forwarded_the_negative_judgment` sets. The count reached is in the
message, so a run that did reach everyone says so without the row having
claimed it was required.

The near-miss worth naming is the echo: a node that sends the judgment back
where it came from has moved bytes and informed nobody. A row counting CE 145
frames would pass it. This row excludes the publisher explicitly, and
`AuditEchoesANegativeJudgmentBack` is in the fault table to keep it that way.

### The fetch row is soft, and what would make it hard

`n5_asked_for_the_judged_report` grades both halves of `:801` + `:495-496`:
that the node asked, and that it asked the validator who published the
judgment, whom the spec says to query first.

It is **soft**, and the reason is the honest limit of the probe. The report
hash it names (`0xd1` repeated) is nothing the run ever built, because the
only reports in a run are ones the node guaranteed itself and it holds every
one of them. A node that works out it is not responsible for a report it
cannot place, and declines to chase it, has not broken `:801` — `:800`
conditions the whole list on a report *"that the node is responsible for
auditing"*, and responsibility is a property of a report it can see. So the
row reports what happened and says in its message which reading a failure
would support, rather than ruling between them.

It becomes hard the day a run drives a report the node did **not** guarantee
to availability. Then the node is demonstrably responsible, the report is
demonstrably absent, and `:801` applies without an inference.

### The third duty, and why it is not merely unwritten

"Audit the work-report, if it has not already done so, publishing its own
judgment" needs a report the node has not already audited. That is the same
precondition the fetch row wants to be hard, and the same one §50's CE 147
request side waits on. All three are blocked on one thing: **the harness has
never distributed a report to the node, in any run on record.**

`(135, 'rx')` is zero in `ce147-root-2`, `ce145-1`, `ce145-2` and
`n5-live-1`, and `n3_ce135_inclusion` reports `not_exercised` every run. The
cause is in `m2-emu`:

- `claim_report_plan(peer)` does `plan.take()` — permanently;
- `start_report_distribution` captures a `Conn` and then sleeps 7–11 slots;
- the node closes connections on bad tickets (§45);
- the sleep ends, `open_bi()` fails on the dead connection, and the task
  returns;
- the re-dialled connection's `claim_when_planned` finds `None`, because the
  plan was taken and never given back.

This is the **third** instance of the pattern §24 named and §50 paid for: a
once-per-run claim taken before the attempt and not returned when the attempt
does not happen. The negative-judgment probes added here take their claims the
same way and give them back — `claim_once` plus an explicit write-back on
`None` from `publish_judgment` — which is why a node that closes a connection
mid-run does not cost this lane its one probe. The distributor still does not.

Fixing it is a small change in one function and it unblocks four things: N3's
`n3_ce135_inclusion`, this lane's third duty, the fetch row's promotion to
hard, and §50's CE 147 request side. It is filed as the next piece of work
rather than folded in here, because it is N3's defect and this branch is N5's.

### The switch had to be thrown before the dials, and the sim test said so

The probe reads whether it is turned on **once**, when the connection it
rides on is accepted. Turning it on in the runner alongside the other
per-lane plans put it after the dials, so every probe task read `None` and
returned, and the harness published nothing. The rows then reported
themselves unexercised — which, in a list of greens, reads exactly like a
pass.

That is the whole reason `n5_sim_it.rs` asserts the receive rows were
*exercised* before asserting they passed. The assertion was written against
the sim, where the switch is thrown before `accept_loop`; the runner had it
in the wrong place, and reading the two side by side is what found it. A
lane whose failure mode is silence needs a test that can tell silence from
agreement.

### What the lane grades now

Nineteen checks, up from sixteen: the two duty rows above and the frame row
§53 added once the first live run showed the node refusing the judgment
outright. They are the only rows in the harness that grade what the node does
when the harness speaks *first* on a protocol the node is otherwise the
author of.

## 53. polkajam sends a negative judgment's guarantee as a second message, so it cannot receive the spec's one-message form

§52 built the probes. The first live run with them answered a question nobody
had asked, because nobody had been able to: **the node under test will not
accept a negative judgment.** Not "ignores it" — refuses the frame and closes
the connection over it.

Both probes, `sessions/ce145-recv-1`:

```
validator 4: closed by the peer: Message size 108 outside expected range 0..=103 (code 257)
validator 3: closed by the peer: Message size 306 outside expected range 0..=103 (code 257)
```

### Corrected 2026-12-09: it is not a size cap, it is a framing disagreement

**The original reading of this section was wrong about the mechanism**, and
the source settles it. polkajam does not impose a cap on CE 145 at all. Its
`receive_judgement_from_stream` (`crates/node/src/auditing/communication.rs:363-387`)
reads the protocol as **two messages**:

```rust
// --> Epoch Index ++ Validator Index ++ Validity ++ Work-Report Hash ++ Ed25519
let auditor_judgement: AuditorJudgement = rx.read_decoded().await?;
let mut judgement = JudgementExt { fields: auditor_judgement, guarantee: None };

if !auditor_judgement.vote {
    // --> Guarantee [Optional, this message is present if and only if Validity == 0]
    let guarantee: (Slot, GuaranteeSignatures) = rx.read_decoded().await?;
```

and `send_judgement` (`:316-330`) writes the same two. The "cap" is simply
`read_decoded::<AuditorJudgement>()`, which bounds the read by
`D::max_encoded_len()` (`net/stream.rs:503-506`).
`AuditorJudgement { signer: ValKey, vote: bool, report_hash, signature }` with
`ValKey = (EpochIndex, ValIndex)` encodes to `6 + 1 + 32 + 64 = `**103**. The
number in the error is the size of polkajam's judgment struct, which has no
guarantee in it.

So the disagreement is about **where the guarantee goes**, not about size:

| | guarantee's place | a positive judgment | a negative one |
|---|---|---|---|
| `simple.md:787-794` | inside `Validity`, same message | 103 bytes | 108, or 306 with three guarantees |
| polkajam | a **separate** message after it | 103 bytes | 103, then the guarantee |

**The two framings are byte-identical for a positive judgment and diverge for
every negative one.** That is why polkajam's send side looked perfectly
conformant in §51 across twenty live frames: every one of them was positive,
and on that one case the two readings agree exactly.

There is a second divergence in the same place. `:792` makes the message
`[Judgment]`, a sequence, and `:814-815` says it may mix auditors, reports and
epochs; polkajam reads exactly one. It has the primitive for it --
`read_decoded_seq` (`net/stream.rs:517`) -- and CE 145 does not use it.

The rest of this section stands: what the node does on receiving the
spec-shaped frame, what that costs, and what the lane does about it. Only the
cause was misread, and the original text follows.

### The original reading

The three numbers are the whole finding. `simple.md:787-792` gives

```
Judgment = Epoch Index ++ Validator Index ++ Validity ++ Work-Report Hash
           ++ Ed25519 Signature
```

which is `4 + 2 + |Validity| + 32 + 64`. And `:793-794` gives

```
Validity = 0 ++ Guarantee (Invalid) OR 1 (Valid)
```

So a **positive** judgment is `102 + 1 = 103` bytes — exactly the cap. A
negative one carries the guarantee inside the discriminator: `Guarantee =
Slot ++ len++[GuaranteeSignature]`, so the smallest possible is `102 + 1 + 4 +
1 = 108`, and one carrying the three guarantees `:807` asks for is `102 + 1 +
4 + 1 + 3×66 = 306`. Both measured sizes are these two numbers exactly.

The cap therefore admits the one judgment shape `:800-806` is never about. A
positive judgment obliges a recipient nothing; the whole receive side —
obtain the report, forward the judgment, audit and publish your own — is
conditioned on *"receipt of a negative judgment"*. polkajam implements the
send side of CE 145 correctly, to the current revision, with signatures that
verify (§51). It cannot be told anything on it.

*(Read the paragraph above with the correction in mind: the admitted shape is
the one where the two framings coincide, and it coincides precisely because a
positive judgment has no guarantee to place.)*

There is a second consequence in the same number. `:792` makes the message
`[Judgment]` — a **bare sequence**, as §51 established by decoding twenty
live frames that had no length prefix. A sequence of two positive judgments
is 206 bytes and also over the cap, so the cap admits only the degenerate
one-element batch. A node batching its judgments, which the sequence exists
to allow, would be cut off by this one.

### It closes the connection, and when that lands decides what it costs

The node does not reset the stream. It closes the connection with code 257,
which is the §30 and §45 behaviour, and everything another lane had in
flight on that connection dies with it.

The first run with the probes said this cost nothing. `ce145-recv-1`
(`n0..n6`) had the same seven hard failures as `ce145-1` without the probes,
plus the one new row, while `ce145-2` — no probes at all — had eleven. The
obvious reading was that run-to-run variance dwarfs the probes.

**That reading was wrong, and the next run said so in the harness's own
words.** `ce145-recv-2`, all eight lanes:

```
ce128_ascending_covers_reference: CE 128 ascending from genesis failed:
  protocol error: closed by peer: Message size 108 outside expected range 0..=103
ce129_served: protocol error:
  closed by peer: Message size 108 outside expected range 0..=103
ce128_both_halves_fin: the node did not FIN its CE 128 response stream
```

Three N0 rows, and the reason given is the harness's own 108-byte frame. The
unknown-report probe was published at `t = 0`, on a connection N0 was using.
`ce145-recv-1` escaped only because its close landed on a peer that happened
to have nothing in flight; that is luck, and a lane that depends on it is not
a lane.

The timing data says where the probe can safely go, and where it cannot:

| | `ce145-1` | `ce145-recv-1` | `ce145-recv-2` |
|---|---|---|---|
| CE 128 | 0.0–341.1 s | 0.0–326.9 s | 0.0–338.5 s |
| CE 129 | 20.0 s | 20.0 s | **never happened** |
| the node's own CE 145 | 71.6–113.6 s | 70.0–112.1 s | 79.7–121.7 s |

CE 128 runs the whole window — it is the node's ongoing sync, not a probe —
so no warm-up makes the close free. But CE 129 fires once, at twenty seconds,
and in the damaged run it never fired at all.

So both probes now wait for the node's **first judgment**, around eighty
seconds in. That is not a tuned constant. It is the signal the forwarding
probe already needed, and it is the right one on its own terms: `:800`
conditions the entire receive side on a report *"that the node is
responsible for auditing"*, and the harness's only evidence that the node is
auditing anything is that it judged something. A run in which it never judged
has no receive side to grade, and both rows report themselves unexercised
rather than failing it.

`ce145-recv-3`, the same command with the probes moved, says it worked:

| | `ce145-recv-2` (probes at `t=0`) | `ce145-recv-3` (probes on first judgment) |
|---|---|---|
| CE 129 | never happened | **20.0 s**, as in every run without probes |
| N0 rows failing | 3, naming the 108-byte frame | **0** |
| probes published at | 0.0 s | **102.8 s**, 0.4 s after the node's first judgment |
| hard failures | 10 | **7** — four standing node defects and the three N5 rows |

What remains is a genuine cost and is recorded as one: a run grading N5 pays
one connection close per probe, against a node that refuses negative
judgments. N5 is opt-in by name, the re-dial recovers, and the finding is
worth more than the churn — but the next person to weigh that trade should
weigh it against `ce145-recv-2`, not against the run that got away with it.

### What the lane does with it

A third row, `n5_accepted_the_negative_judgment`, hard, and it is not a duty
row — it grades the frame. `simple.md:823-827` gives CE 145 as `--> [Judgment]
--> FIN <-- FIN`: there is no reply message, so what the node does with its
half of the stream is the whole of its answer, and a clean end means it read
the frame.

Without it the lane was actively misleading. The first run's duty rows read:

```
n5_forwarded_the_negative_judgment: the negative judgment validator 3
  published about report 0a0bb1e9 reached 0 of the 4 other connected auditor(s)
n5_asked_for_the_judged_report: told report d1d1d1d1 was invalid by
  validator 4, the NUT opened no CE 136 for it
```

Both true, and both pointing a node author at the wrong code. A node that
refused the frame cannot forward it; the defect is one size check, not three
unimplemented duties. The duty rows now say so in their own messages — *"and
it never read the judgment, so this row reports a consequence and not a
second defect"* — and still fail, because a consequence of a defect is not a
pass.

This is the same shape as §51's and §32's separation, applied once more: when
a row can fail for a reason outside what it grades, the lane says which, and
the reader is told what to go and fix.

---

## 54. The CE 135 distributor took the run's one distribution and never gave it back, so the harness has never distributed a report

**Status:** fixed 2026-12-09, harness defect, open since the CE 135 lane was
built. §52 named it and filed it as the next task; this is that task.

`(135, 'rx')` is zero in every run on record -- `ce147-root-2`, `ce145-1`,
`ce145-2`, `n5-live-1`, `ce145-recv-3` -- and `n3_ce135_inclusion` reports
`not_exercised` every time. The row has never graded a node. Neither has
anything downstream of it.

### What the run said

`ce145-recv-3`, three lines apart in the same log:

```
[assignment] distributing report on core 1 in slot 10172976
[connectivity] validator 0: the NUT-initiated connection ended:
  closed by the peer: Bad ticket: bad ticket epoch value 847747 (code 257)
[distributor] could not open a stream to distribute the report in slot 10172976
```

Core 1's cohort at that slot is `[0, 1, 3]`, and the plan named validator 0 --
`cohort.first()`. The node closed that connection over a bad ticket N1 had
deliberately posed, which is the node behaving correctly (§45). The
distributor was asleep until the distribution slot holding a `Conn` that was
by then dead, and the report never left the harness.

### The shape, which is §24's for the third time

- `claim_report_plan(peer)` does `plan.take()` -- permanently, at plan time;
- `start_report_distribution` captures a `Conn` and sleeps seven to eleven
  slots waiting for the distribution slot;
- `open_bi()` fails on the dead connection and the task returns;
- every later connection's `claim_when_planned` finds `None`, because the
  plan was taken and never put back.

A once-per-run claim taken before the attempt and not returned when the
attempt does not happen. §24 introduced the give-back for the availability
fetch, §50 is where its absence cost a row, §52's judgment probes were
written with it from the start -- and this is the one that was still
outstanding.

### Three changes, not one

The give-back alone would not have been enough, and saying why is the point.

**The claim moved to the send.** It is taken in the distribution slot, a few
microseconds before `open_bi`, rather than when the plan is first read. A
claim taken at plan time binds the run's one distribution to one connection
for every slot the distributor spends asleep, which is exactly the window the
node closes connections in. Composing is pure and costs the run nothing, so
every connection in the cohort composes off a *peek*; only one of them
claims, and it claims at the moment it can send.

**Any cohort member may send it.** `cohort.first()` made the whole exercise
depend on one validator still having a live connection in one slot. A
guarantee is signed by two or three validators and any signer may distribute
it -- the node's check is `No signature from peer`, not "the first signer" --
so `ScheduledReport` now carries the whole cohort and the claim admits any of
them. Three candidates instead of one.

**The plan is handed back recomposed, not re-aimed.** A returned plan aims at
a slot still ahead, and the core assignment and cohort are both properties of
the slot: patching the slot and keeping the sender would offer the report to
a peer the node refuses to accept it from. So the give-back recomposes
through `report_to_distribute` for `next_slot() + lead + 1`, which also means
a rotation can hand the plan to a validator with a live connection. Bounded
at three resumptions, for the reason the ticket plans are bounded (§47): the
close is the node's behaviour, not a transport error.

### `ce147-req-1`, 2026-12-09: the first CE 135 the harness has ever sent

```
[distributor] could not open a stream to distribute the report in slot 10178532:
  the connection to validator 2 died while the distributor waited for the slot
[distributor] the report for slot 10178532 goes back on the shelf, aimed at slot
  10178535 on core 1 for validator(s) [1, 2, 3] to send
[distributor] waiting for a connection to one of validator(s) [1, 2, 3] to
  distribute the report in slot 10178535
```

and three slots later the frame went out. `(135, 'rx')` in that run's trace is
**1**, where it is 0 in every run before it.

The row it unblocks is now live, and it **fails**:

```
n3_ce135_report_included: the report 626d2318 guaranteed on core 1 and
  distributed in slot 10178535 was never included; the NUT's blocks carried []
```

The gate in front of it is strict -- `had_an_opportunity` requires a NUT block
authored after the distribution, inside the rotation that signed it, with the
core free -- and slot 10178539 met all three. The node logged nothing at all
about the report: no `Invalid guarantee`, no rejection, no acknowledgement.

> **Amended 2026-12-09 (§57).** The second failure this section weighs was
> the harness's own off-by-one at a slot boundary, not a node miss. The
> row's record against a real node is two passes and **one** unexplained
> failure, so the "one in two" below is really one in three, and the
> "shape of a race" reading rests on a single data point. The rest stands.

**One run was not a verdict, and the second one answered it: the node does
include a report distributed to it.** `ce135-incl-1`, the same day, same
seed, same preset, over a 600 s window instead of 300 s:
`n3_ce135_report_included` **hard-passes**.

The two runs are the same shape, which is what makes the pair readable. In
both, the first attempt failed on a dead connection, the plan came back
recomposed, and the frame went out 2-3 ms into its slot. In both, the node's
next block was exactly four slots later -- the only opportunity the gate
allows, since `rotation_period` is 4 and a guarantee may not outlive its
rotation:

| run | distributed | NUT's next block | carried it |
|---|---|---|---|
| `ce147-req-1` | slot 10178535, +2 ms | 10178539 | no |
| `ce135-incl-1` | slot 10179663, +3 ms | 10179667 | **yes** |

So the capability is there and the harness's timing is not the problem. What
`ce147-req-1` caught was a **miss**, not a refusal, and the sample is one in
two.

**That is as far as two runs go, and this section stops there.** A row that
fails once in two runs on a four-slot deadline is the shape of a race, but
"the shape of a race" is a hypothesis, not a finding: separating "sometimes
misses the deadline" from "missed once for a reason neither run exposed"
needs repetition this project has not spent yet, and the node logs nothing
about the report in either run to narrow it. The honest state is that the row
works, grades a real node, and has one unexplained failure on record.

What is settled, and was the point: `(135, 'rx')` is no longer 0, and the row
is no longer reporting `not_exercised` into a list of greens. It passes when
the node does the right thing, which is the only way a failure from it will
ever mean anything.

### What it unblocks

`n3_ce135_inclusion` is the row that has been waiting, and it is N3's. The
rest are N5's and are in §55: a report the node did not guarantee is the
precondition CE 147's request side and `:805-806`'s audit duty both wanted.
§52 predicted that chain; §55 is where it turned out only half of it ran
through here.

---

## 55. CE 145's receive side reaches all three duties once the harness withholds a report it guaranteed -- and CE 147's request side was being reset

**Status:** open, two harness defects fixed and three rows added, 2026-12-09.
The task §52 left: the third receive duty, CE 147's request side, and the
fetch row's promotion to hard.

### §52's prediction was half right

§52 said all three were blocked on the CE 135 distributor, and that fixing it
would unblock them. Fixing it (§54) unblocks `n3_ce135_inclusion`. It does
**not** unblock the other three, and the reason is worth writing down because
it is a reasoning error and not a missing feature.

A report distributed over CE 135 is a report the node **holds**. `:801` asks
it to obtain a report it does *not* hold; `:805-806` asks it to audit a
report it has *not* audited. Handing the node the report over CE 135 and then
asking whether it would go and fetch one is asking the wrong question. The
distribution route reaches the node's own auditing, which is a different and
much longer chain -- include, assure, become responsible, audit -- and
depends on the node's initiative rather than the harness's.

What the three rows actually needed was the opposite of a distribution: a
report the harness guaranteed **and deliberately did not send**.

### The withheld report

The run now composes a second report on the same core as the distribution,
from its own payload, and never puts it on the wire. The fetch probe's
negative judgment names it and carries its guarantees, which `:807` asks a
negative judgment to include.

That is what makes `:801` gradeable without an inference. The old probe named
`0xd1` repeated:

```
n5_asked_for_the_judged_report: told report d1d1d1d1 was invalid by
  validator 4, the NUT opened no CE 136 for it -- either it did not chase a
  report it does not hold (`simple.md:801`), or it decided it was not
  responsible for one it cannot place (`:800`)
```

Two readings, and the row could not rule between them, which is why it was
soft. The withheld report closes the second: the guarantees are signed by the
cohort the node's own assignment names for that core and that slot, so the
node can check them against what it already knows. The report is real, the
node is in the epoch `:800` conditions on, and the one thing it does not have
is the report itself. That is `:801` word for word. The row is **hard**.

### The harness could not have answered either

Posing a duty and then refusing the thing the duty needs grades the node on
something the harness made impossible, so two serve sides had to exist first.

**CE 136 was recorded and not answered.** `handle_inbound_report_request`
decoded the request, logged which peer asked, and returned. A node that did
exactly what `:801` asks got a bare FIN and could go no further. It now
serves the report out of everything the reference composed for the run.

**CE 147 was *reset*.** There was no `CE147` arm in the stream dispatch at
all, so a bundle request fell through to the refusal the dispatch ends with.
This is §51's defect exactly -- CE 145 fell through the same way, and a node
doing its audit work correctly had every judgment it published dropped on the
floor. §50 concluded that the node never making a CE 147 request was correct
behaviour, because it held every bundle it was obliged to audit. That is
still true, and it was not the only thing going on: had the node asked, the
harness would have reset the stream and the row would have reported a node
that never asked. A row whose silence has two causes and can distinguish
neither is not a row.

### Three rows

- `n5_asked_for_the_judged_report` -- promoted **soft to hard**. Did the node
  chase a report it was told was invalid and does not hold, asking the
  publisher first (`:801`, `:495-496`)?
- `n5_asked_a_guarantor_for_the_bundle` -- new, hard. Having obtained the
  report, did the node ask a guarantor for the bundle it needs to audit it
  (`:589-590`)? Gated on the harness having served the report, so a node with
  nothing to audit is reported unexercised rather than failed. Which
  guarantor is in the message and not in the pass condition: `:589` says
  "from guarantors" and names no preference the way `:495-496` does.
- `n5_published_its_own_judgment` -- new, hard. The third duty `:800` opens:
  *"the node should audit the work-report, if it has not already done so,
  publishing its own judgment following this."* Either verdict passes. `:806`
  asks for a judgment, not for agreement -- the harness called the report
  invalid and the node is entitled to disagree -- and a row that insisted on
  agreement would be grading the node against the harness's claim.

### A row that would have contradicted another

`judges_only_what_it_owed` fails a judgment naming a report the run did not
require the node to audit. Its own doc said: *"that route cannot open here:
the harness never sends CE 145 ... the moment the harness starts publishing
judgments of its own this row needs the exception."*

It opened. A node doing exactly what `n5_published_its_own_judgment` asks
publishes a judgment about a report no block obliged it to audit, and would
have failed `n5_judged_a_report_it_owed` for it. Two rows disagreeing about
one correct behaviour is the worst thing a lane can do to a node author, and
the sim caught it on the first honest run -- `the honest auditor must pass
n5_judged_a_report_it_owed; it reported [Pass, Fail(Hard)]`. A report the
harness published a negative judgment about is now owed too, and the row's
message says which of the two routes made it owed.

That is the second time in two sections a comment predicting a future
conflict turned out to be worth more than the code it sat above.

### `ce147-req-1`, 2026-12-09: the rows behave, and two of them decline to grade

| row | result | why |
|---|---|---|
| `n5_asked_for_the_judged_report` | **HARD FAIL** | *"told report 733c1a3c was invalid by validator 3, the NUT opened no CE 136 for it -- and it never read the judgment (`n5_accepted_the_negative_judgment`), so this row reports a consequence and not a second defect"* |
| `n5_asked_a_guarantor_for_the_bundle` | not exercised | the node never asked for the report, so the harness never served one, so nothing owed a bundle request |
| `n5_published_its_own_judgment` | not exercised | same gate, one step earlier |

The probe went out at full strength -- **306 bytes**, carrying the three
guarantees `:807` asks for -- and polkajam closed the connection over it with
`Message size 306 outside expected range 0..=103`. That is §53 again, and
every row below it is downstream of that one check.

**The two unexercised rows are the design working, not a gap.** They are gated
on the harness having served the node the report, and it never got the chance.
A node that was never shown anything owes no bundle request and no audit, and
a row that failed it for that would be reporting §53 a fourth time under three
different names. The fetch row fails because it grades the *ask*, which the
node could have made and did not; the two after it grade what follows from
holding a report the node does not hold.

So the receive side now has the shape it should: one row names the defect, one
row fails as its consequence and says so, and two decline to grade rather than
pile on. Against a node that reads a 306-byte judgment, all four run.

### What the lane grades now

Twenty-one checks, up from nineteen. The whole of `simple.md:800-806` and CE
147 in both directions. What is still out of reach is `:805-806` against a
report the node audits *on its own initiative* -- the CE 135 route §52
expected -- and that is `n3_ce135_report_included`'s problem first (§54).

## 56. The ticket row asks a node to have validated a ring signature in 284 ms, because the two-second lead was never measured

`n1_extrinsic_includes_delivered` failed for the first time in **89
sessions** on 2026-12-09, in `ce135-incl-1`:

```
block at slot 10179652 owed 3 ticket(s), could carry 3, carried 2
```

The row is right about what it saw and wrong about what it was entitled to
demand.

### The margin

`expected_tickets_for_slot` calls a ticket *owed* by a block when it arrived
at least `TICKET_ARRIVAL_LEAD_MS` -- **2 000 ms** -- before that slot started.
Slot 10179652 began at 10:05:12.000 UTC, so the cutoff was 10:05:10.000. The
trace has three CE 131 frames at **10:05:09.716, .716 and .717**: inside the
cutoff by 284 ms, 284 ms and 283 ms.

So the node was handed three ring-signed tickets within one millisecond of
each other, and the row required all three in a block it began building
**2.28 seconds later**. It got two of them in.

### Why no earlier run caught it

Because no earlier run put a NUT block that close to a delivery. The same
lane passed in `ce147-req-1` on the same seed the day before, and the
comparison is stark:

| run | NUT's first block | tickets in hand | tightest margin | carried |
|---|---|---|---|---|
| `ce147-req-1` | 10178524 | 10 | **6.5 s** | 3 of 3 |
| `ce135-incl-1` | 10179652 | 3 | **2.28 s** | 2 of 3 |

Ten tickets with six to thirteen seconds of margin is the case the row was
written against and the case every run before this one happened to produce.
Three tickets with 284 ms of slack past an untested threshold is a different
question, and the row cannot tell them apart because the threshold is the
only thing it consults.

Both failing blocks are also the node's **first authored block of the run**,
seconds after start-up, which is the least favourable moment to ask it for
three Bandersnatch verifications it has never done before.

### Why this reads as a lag and not a drop

The very next block, 10179654, passes. One block in twenty is short by one
ticket and the node catches up immediately -- the signature of a node still
working through its pool, not one that discarded anything. `n2_inclusion`'s
coverage rows pass in the same run.

### What is actually wrong

`TICKET_ARRIVAL_LEAD_MS = 2000` is an **assumption with a comment and no
measurement behind it**: "tickets must arrive this long before a slot's start
to be expected in it". Nothing in `simple.md` or the graypaper obliges a node
to have verified a ring signature within two seconds of receiving it. The
constant encodes a guess about implementation speed and then grades a node
hard against it.

That makes this harness-side. A node that pools a ticket 2.28 s after
receiving it has not diverged from anything; the lane simply asked too early
and called the answer a failure.

### Not yet established

Which of the three it dropped, and why that one. All three arrived inside one
millisecond, so arrival order does not separate them, and two of the three
came from the same peer. Reading that needs the ticket ids per block, which
no run currently records. The lag explanation fits every fact here, but
"fits" is not "shown": a per-block ticket-id dump would settle it, and would
also tell us whether the node picked the two it could verify fastest or the
two it happened to see first.

### The fix, measured instead of guessed

Every delivery in all 89 sessions that lands within 30 s of a NUT block,
bucketed by how long before the block it arrived:

```
 0-1s     4        7-8s     5
 1-2s    19        8-9s   227
 2-3s   146       11-12s  106
 3-7s     0       14-15s  308   ... and up
```

**Nothing has ever arrived between 2 499 ms and 7 s.** The distribution is
two clusters with an empty band between them, and the reason is structural:
a ticket is either delivered partway through the slot before the block, or a
whole slot or more earlier. `plan_tickets` schedules every CE 131 ticket --
the ones where the NUT is the proxy -- at the *same* slot, `now_slot + 1`, so
the near cluster is a burst whose distance from the node's next block is
whatever is left of that slot.

The old threshold sat at 2 000 ms, **inside the near cluster**, with 146
deliveries between it and 2 499 ms. Whether a ticket was owed turned on a few
hundred milliseconds of jitter, which is why the row passed 88 times and
failed once without anything changing.

So the lead moves to **4 000 ms**, in the empty band. No observed delivery is
anywhere near it, the far cluster the row was written to grade is owed
exactly as before, and the near cluster becomes optional -- which is the
truthful reading, since a node handed a ring-signed ticket 2.3 s before it
starts building has not been given a fair chance to have verified it.

This is a threshold chosen because the data has a gap in it, not because 4 s
feels right. If the delivery schedule ever changes shape the band may move,
and the constant should be re-measured rather than nudged.

The two unit tests that hard-coded `2000` now ask for
`TICKET_ARRIVAL_LEAD_MS` instead: they were written to test the rule, and a
test that spells the threshold out in literals fails the next time it is
measured.

## 57. The CE 135 inclusion row failed a node while printing the hash its block carried

**Status:** fixed 2026-12-09, harness defect, one line.

`pin1420-1` failed `n3_ce135_report_included` with a message that contains
its own refutation:

```
the report 591959c750f55e66 guaranteed on core 1 and distributed in slot
10181628 was never included; the NUT's blocks carried
["591959c750f55e66", "0c0abfa49c2c488c"]
```

The report it says was never included is the first entry in the list of what
the node's blocks carried. `short()` prints eight bytes, so a coincidence
would be a 64-bit collision; it is the same report.

### What the row was actually testing

```rust
carried.report_hash == report.report_hash && carried.slot > report.sent_in_slot
```

Strictly greater. The node carried it in its block for slot **10181628**,
which is `sent_in_slot`, so the test rejected the block that did the right
thing.

### Why that is wrong, in milliseconds

| event | wall clock |
|---|---|
| slot 10181628 begins | 13:22:48.000 |
| harness's CE 135 frame reaches the node | 13:22:48.**002** |
| node authors its block for that slot | 13:22:48.**008** |

Six milliseconds. The node was handed a guaranteed report two milliseconds
into its own authoring slot and put it in the block it produced six
milliseconds later, which is as well as a node can possibly do, and the lane
graded it a hard failure.

**A slot number cannot order two events inside a slot.** `sent_in_slot` and
`carried.slot` are the same integer here, and the comparison that needed to
happen was between a wall-clock send and a wall-clock authoring. This is
§56's mistake in a different lane: a slot boundary used as a proxy for "did
the node have it in time", when the events being ordered are milliseconds
apart within one slot.

### The fix, and why it does not weaken the row

`>=`. Nothing is lost by admitting the boundary, because **a NUT block
carrying this hash is itself proof the node received the report**: the
harness composes it, on a core the NUT does not hold, signed by the
reference's own validators. There is no path by which a block carries it
before it was sent, so the slot guard was never doing the work its strictness
implied.

`had_an_opportunity` keeps its `>`. The two have different jobs: the
inclusion test asks *did a block carry it*, where a carrying block is
self-proving, while the gate asks *was there a block that could have*, where
a block authored in the same slot might have been built before the frame
arrived. Relaxing the gate would invent opportunities; relaxing the test only
stops it rejecting the evidence in front of it.

Two tests, because one of them is the pair the first needs: a block in the
distribution's own slot counts, and a block one slot earlier still does not.

### What this does to §54's tally

§54 recorded `n3_ce135_report_included` as 1 pass / 2 fails and called the
first failure "a miss, not a refusal", stopping short of a cause. The second
failure was never a node miss at all — it was this. The row's record against
a real node is now **two correct passes and one unexplained failure**
(`ce147-req-1`), and §54's open question stands unchanged, on a sample of one
rather than two.

The first failure is still unexplained. What has changed is that one of the
two data points behind "the shape of a race" was the harness's own
arithmetic, which is a reminder worth keeping: a row that has failed twice
has not necessarily failed twice for the same reason, and §54 came close to
reasoning from a pattern that had only one real member.

## 58. A row lost its proof the day the defect it leaned on was fixed

**Status:** fixed 2026-12-09, harness defect, surfaced by the re-pin.

Bumping the pin to `dfb0c6c15` broke exactly one test:

```
an_invalid_assurance_that_costs_the_slot_is_graded_rather_than_skipped
  a node that loses its turn to a peer's false claim must fail, not go
  unexercised; it reported []
```

Not a regression. The opposite — the test failed because polkajam#1420
**worked**.

### How the fault used to be posed

The stand-in did not simulate a node losing its turn. It pooled an assurance
naming an unengaged core and let the reference engine refuse to compose,
and the test's own doc said so with some pride:

> The stand-in poses it the only way it can be posed: by pooling an
> assurance that does not hold and letting the engine refuse to compose.
> That refusal is the engine's own, not something this test simulates —
> the same refusal polkajam makes, from the same code.

That was a real strength. The row was proven against behaviour a node
actually had, not against a simulation of it. It is also exactly why the
test died: the engine is built from polkajam, #1420 taught it to drop the
bad assurance and compose anyway, and the fault became unposeable.

### The dependency nobody wrote down

`n4_ce141_invalid_assurance_cost_a_block` is the row §22 exists for, and
this project's standard is that **a check nobody has seen fail is a check
nobody knows is a check**. That proof was, without anybody intending it,
conditional on the defect still being there. The harness reported §22,
polkajam fixed it, and the fix removed the harness's own evidence that the
row works.

A row whose proof depends on a bug being present has a shelf life, and
nothing in the test said so. This one expired the moment its report
succeeded.

### The fix

The stand-in declines its turn under `AssuranceCostsTheSlot` instead of
borrowing the engine's refusal. The assurance is still pooled, so the row
still has something to blame; what has gone is the dependency on somebody
else's bug.

The question the row asks is unchanged and still worth asking — *a node that
answers a peer's false claim by producing nothing* is a conformance failure
whoever wrote the node. polkajam no longer does it. The next implementation
graded by this harness has not been checked, which is the whole point of
keeping the row.

The honest control still holds: under `SimFault::None` the row must not
appear at all, because a row that fires on every run says nothing.

### What to take from it

The pin bump was worth running for this alone. Three hard failures went
green because a real defect was fixed, and one test went red because the
same fix pulled the floor out from under a proof — and only the second of
those was invisible from the report. A suite that had not been run against
the new pin would have kept a green row with nothing behind it.

Worth checking elsewhere: this is unlikely to be the only proof in
`m2-sim` that leans on the engine doing something wrong rather than on the
stand-in doing it. Nobody has audited for that.

## 59. The third-party launch path was broken in five places, and nothing had ever found out

`RUNNING.md` told implementors to expect this:

> **This preset has never been run against a real image.** Only its command
> string is under test; the polkajam preset is the only launch path with live
> evidence behind it. Expect to be its first user and budget for a round of
> fixes.

That was honest, and it was not enough. "Never run" was being carried as a
caveat on an otherwise finished feature. It was not a caveat. The `docker`
preset could not have worked, and the first person to try it would have spent
their first day on our bugs while believing they were looking at their own.

### What a conforming image would actually have hit

Five defects, in the order a run meets them.

| # | Defect | What the implementor would have seen |
|---|---|---|
| 1 | `JAM_M2_SPEC` and `JAM_M2_DATA_PATH` were host paths with **no mount behind them** | the node cannot open its spec; looks like a spec-parsing bug in their node |
| 2 | teardown killed `docker run`, **not the container** | the next run dies with `AddrInUse`; looks like a port-cleanup bug in their node |
| 3 | no `--rm`/`--name`, so nothing was reachable at teardown | containers accumulate silently |
| 4 | the **image pull was timed as startup** | a cold pull over `--startup-timeout` reads as a node that never came up |
| 5 | the contract handed over the Ed25519 **secret but not the identity it implies** | the node's cert SAN will not match unless it reimplements base32-over-Ed25519 |

Defect 1 is the one that matters most, because it is the one that makes the
caveat wrong rather than merely cautious. A path is not a value you can hand
across a container boundary. The preset was written as though the contract
were a list of strings, when half of it is a list of *things the node must be
able to reach*. Everything the contract promises now lives under one mount, at
the path it already had on the host, so an implementor needs no path
translation and the handed-over strings stay true on both sides.

Defect 5 is a judgment call rather than a bug. The peer id is derivable from
the secret, so the contract was formally complete. But deriving it means
base32 over an Ed25519 public key *before the node starts*, and the first real
image could not do it in its entrypoint. `JAM_M2_PEER_ID` is now handed over
as well. The harness still checks the SAN it gets back, so a node that ignores
it and derives its own is graded exactly as it was.

### What it took to find out

A container engine. That is the whole of it.

The preset had sat unexercised because running it needed a thing the
development environment was assumed not to have. That assumption was never
checked -- the probe that "established" it was malformed (`which` is not
installed here, so a test for two engines reported neither), and the
conclusion was held for an hour as though it were a fact. podman 4.9.3 was
installed the entire time.

This is the same shape as §58 and §6.1: a claim that was true when written,
left to stand until something made it answer. The difference is that here the
claim was about *our own machine*, which was always one command away from
being checked.

### The run

`JAM_M2_CONTAINER_ENGINE` now selects the engine, because podman is what
rootless CI images and several developer machines actually have, and a harness
drivable by only one engine would have gone on being untested for want of a
daemon.

Against `images/reference-polkajam`, lane N0, 45 s:

| | |
|---|---|
| hard passes | 24 |
| hard failures | 1 -- `ce129_boundary_parent_before_child` |
| containers left behind | 0 |

The single failure is one of the four known polkajam divergences that appear
in *every* run by the proven path. **The docker preset grades the node
identically to the preset with live evidence behind it.** That is what makes
this a proof rather than a demonstration: the two paths were made to disagree
about nothing, and the only row that fails is the node's own.

### What is still not proven

The reference image reads `spec.json`, polkajam's native format, not the
`JAM_M2_SPEC` the contract promises -- both are written to the session
directory and the entrypoint picks the sibling. A third-party image cannot do
that. So the contract's **spec format** is the one part of the launch path
still carried on assumption, and it is now the only part. It is called out in
`images/reference-polkajam/entrypoint.sh` at the line that makes the
concession, rather than left for someone to discover.

## 60. The pin was anchored to the one file we wanted to move

`scripts/prepare-nut.sh` read the polkajam revision out of `oracle/Cargo.toml`,
and that was the right file to read for as long as it was the only one that
could name a revision. `jam-node` is `publish = false`; the other three
polkajam crates are on crates.io. So the oracle's manifest was the only place
in the repository forced to say, explicitly and unambiguously, *which engine
this harness grades against*.

It was load-bearing in a way nobody had reason to notice until the oracle was
proposed for a move. A reference engine that is built somewhere else and
downloaded here cannot also be the place the pin is declared -- and with the
declaration living there, the harness would have been left with no statement
of its own about what it grades against.

### What made the fix available

§6.1, eight hours earlier and for an unrelated reason. Re-pinning the three
published crates from crates.io versions back to git dependencies was done to
close a pin-integrity gap, and it was noted at the time as a cost: it
narrowed who could build the harness. It also, unremarked, gave the workspace
manifest three explicit statements of the revision.

So the workspace could take over as declarer at no cost. Had §6.1 gone the
other way, moving the oracle would have required inventing somewhere for the
pin to live first.

| | declares the pin | checked against it |
|---|---|---|
| before | `oracle/Cargo.toml` | the workspace's three deps |
| after | the workspace's three deps | `oracle/Cargo.toml`, while it is here |

The check itself is unchanged -- every polkajam dependency in the tree must
name one revision, and the built oracle must stamp itself with it. Only the
direction of the assertion moved. If the oracle leaves, the downloaded
binary's own `--revision` is what has to agree with the workspace, which is
the same check it already passes today.

### The test that was describing the old world

`the_nut_binary_is_built_from_the_pinned_revision` carried a comment reading
"the workspace's is on its way out; the oracle's is not, which is why the
script reads that one" -- true when written, and by then exactly inverted. It
now asserts the property rather than the arrangement: that the `PINNED=`
derivation reads the workspace manifest and not the oracle's. Mutating the
script to read the old file makes it fail, which the previous assertion
(`script.contains("oracle/Cargo.toml")`) could not do -- the string survives
in the build step and in a comment, so it would have passed either way.

## 61. The public harness is compiled against a polkajam three weeks behind the one that grades it

The architecture is now: `m2-oracle` lives in polkajam, private, built and
released by the nightly alongside the other unpublishable binaries; the
harness is public and takes its three polkajam crates from crates.io, so it
builds and releases in CI with no credential at all.

The harness side of that works. It builds from `jam-types = "0.2.0"`,
`jam-std-common = "0.2.0"`, `jam-bootstrap-service-common = "0.2.0"` with
nothing reaching into a private repository.

What it does not do is build the same polkajam the oracle is built from.

### crates.io 0.2.0 is not the pinned 0.2.0

The workspace version at `dfb0c6c15` is `0.2.0`, and crates.io has `0.2.0`.
The numbers agree. The code does not.

| crate | published vs. pinned |
|---|---|
| `jam-types` | byte-identical |
| `jam-bootstrap-service-common` | byte-identical |
| `jam-std-common` | **differs**: `src/availability.rs` |

The difference is `AvailabilityBitfield::is_subset_of`, present at the pin and
absent from the published crate. `node/src/chain/authoring/mod.rs:346` uses
it:

```rust
assurances.into_iter().filter(|a| a.bitfield.is_subset_of(&engaged)).collect();
```

That is polkajam#1420 -- the fix our own §22 report produced, and the one §58
is about, where `n4_ce141_invalid_assurance_cost_a_block` stopped appearing
because the engine had stopped losing a slot to a false assurance.

So the published crate is frozen before our own fix landed, and the oracle,
built from the revision, has it.

### Why the numbers can agree while the code does not

polkajam publishes from a moving trunk and does not bump the version per
nightly. `publish-crates.yml` fires on `release: created`, and the scheduled
job creates a release every night with `tag="nightly-$(date)"` -- but the
workspace version stays `0.2.0`, and crates.io refuses a second `0.2.0`. The
published copy is therefore whatever the trunk held the first time `0.2.0`
was published, and every nightly after that widens the gap in silence.

This is §6 restated and made structural. §6 found a published `0.1.29` that
differed from the pinned `0.1.29` in three field widths of a struct deriving
`Encode`, which would have put the harness and the oracle on different wire
formats with every row still green. The mechanism that produced it has not
changed; going back to crates.io re-enters it deliberately.

### Why it is safe today and will not stay safe

The one deviation is additive -- a method and its tests -- and nothing in
this workspace calls it. The harness never evaluates assurance validity
itself; it observes what the node does and asks the oracle what should have
happened. So the harness compiles and behaves identically either way.

That is a fact about this difference, not about the arrangement. A deviation
that changed a type deriving `Encode` rather than adding a method would be
the §6 failure exactly, and nothing about taking crates from crates.io would
make it louder.

So the drift is recorded rather than tolerated. `polkajam.pin` carries the
revision, the version, and every file known to differ, each with a reason
somebody had to write down. `check_published_crates` fails on a difference
that is not listed. The check needs the polkajam source and so runs only
where there is access to it -- which is the right place for it: we verify the
pin, and everyone downstream consumes one already verified.

### The pin has moved twice in one day

It was `oracle/Cargo.toml`, as `jam-node`'s `rev =`, because that was the
only dependency that could not come from crates.io and so the only one forced
to name a revision. §60 moved it to the workspace manifest so the oracle
could leave. This architecture takes the revisions out of the workspace
manifest too, and the pin no longer fits in any manifest: a version is not a
revision, which is the entire reason `check_published_crates` exists.

`polkajam.pin` is a file whose only job is to say which revision this is. It
should have been one from the start; what kept it inside a manifest was that
a manifest happened to be somewhere it could hide.

### What would close it properly

A published version that corresponds to the pinned revision -- a per-nightly
version such as `0.2.0-nightly.20261205`, or a bump per release. Then the
harness tracks the pin through crates.io rather than around it, and the
deviation list goes empty and stays empty. That is a polkajam decision, and
it is the second half of the same request as shipping the oracle.

---

## 62. The protocol is about to stop being one file, and the only thing guarding it was a number someone has to remember to change

**Status:** closed by the shape probe, 2026-12-11. Found while sequencing the
oracle's move into polkajam, before the move rather than after it.

`m2-oracle-proto` is the wire protocol between the harness and the oracle. It
is one crate, compiled into both, and that is the whole of why the two sides
agree: a field added to `WireItem` on one side is added on both or it does not
build. The compiler is the guard, and it is free.

The move takes it away. Once the oracle lives in polkajam it carries a
vendored copy of the protocol, and the two copies are edited by people who can
each see only one of them.

### What was already there, and what it does not cover

`PROTOCOL_VERSION` is carried in the handshake and the client refuses a
mismatch rather than guessing. `CodecProbe` compares both sides' encodings of
ten compact integers and their verdicts on five canaries, which is what §7
left behind. Both are real guards and both were already tested.

Neither covers the case the move creates. `PROTOCOL_VERSION` is hand-bumped,
so it catches a change somebody declared -- and the change that matters is the
one nobody declared. The codec probe asks whether the two *codecs* agree, not
whether they are encoding the same *protocol*; two builds can share a codec
exactly and disagree about what a `WireItem` is.

### Why a source digest would have been the wrong guard

The obvious answer is to hash the protocol source and compare. It fails on
contact: a doc-comment typo fixed on one side changes the digest and refuses
every run, so the guard would be turned off within a week. What has to be
compared is the shape, not the text.

### The shape probe

Each side encodes a fixed exemplar of every type whose fields can move
silently, and the handshake compares the bytes. It covers the structs that
travel *inside* many `Message` variants -- `WireState`, `WireItem`,
`WireTicket`, `AssignmentView` -- the declared constants, and the output of
`proxy_index`.

It deliberately does **not** exemplify all 54 `Message` variants. A variant
that gained a trailing field fails `decode_full` outright, which is already
loud; 200 lines of construction to guard a case the decoder reports would
drift on its own and guard nothing new. What is silent is a field reordered
*inside* a leaf struct, which decodes to plausible nonsense -- and plausible
nonsense from the reference is a wrong verdict about somebody's node.

`proxy_index` is in the probe for a different reason: it is shared
*behaviour* rather than shape, and it is the one rule on this wire a second
implementation has already got wrong. One that folded the first sixteen bytes
instead of the last four sent every delivery in a simulated run to the wrong
peer, and the lane reported a node that had forwarded nothing. After the
vendoring there are two implementations of it again.

### What the tests had to establish

That the guard fails when the shapes move, and -- the harder half -- that it
does not simply refuse everything, which is the failure mode a test driving
only the bad case cannot tell from success. So the drift test has a control,
as §7's codec test does.

`every_exemplar_is_load_bearing` is a mutation test: it changes one byte of
each exemplar in turn and asserts the refusal names the type that moved. An
exemplar nothing notices is worse than no exemplar, because it reads as
coverage.

### One assertion was wrong and the test said so

`no_exemplar_is_all_zero` was written on the reasoning that a zero-filled
exemplar hides a width change, and it failed immediately on
`DEV_BOOTSTRAP_SERVICE_ID`, which is 0 and has to be. The premise is true of
composites, where two zero fields can swap unseen, and false of scalars: `0u32`
is four zero bytes and `0u16` is two, so a lone zero still reports a width
change. The assertion was narrowed to composites rather than the constant
being given a fake value to satisfy it.

### Sequencing

This is step 2 of five for the move, and it is the one that has to land
*before* the source crosses the boundary rather than after. The protocol is
still one file today, so the probe can be written with both copies in front of
you and proven against a real oracle; written afterwards it would be a guess
about what had already drifted.

---

## 63. Vendoring the protocol works, costs what we thought, and is not being taken yet

**Status:** tried end to end and reverted, 2026-12-11. A feasibility result,
not a change. The oracle stays in this repository and keeps depending on
`crates/m2-oracle-proto` until there is authorisation to move it into
polkajam and publish the binary.

**Superseded in part, 2026-12-16 (§78).** The second copy is being made a
*registry* copy rather than a vendored one, which answers the costliest
thing in this entry: with the crate on crates.io there is one source again,
and the control condition the codec probe rests on survives the repository
boundary. What is not superseded is the gap below, which turned out to be
live either way -- §78 closes it -- and the warning about the dependency
list, which publishing makes sharper rather than softer.

### What was built and thrown away

`oracle/proto/` as a copy of `crates/m2-oracle-proto`, with
`oracle/Cargo.toml` path-depending on it instead of reaching into the
workspace. The oracle built, the harness talked to an oracle compiled from
that separate copy, and the suite was green at 777 -- the post-move
arrangement running here, before the move. Then reverted, because proving
something works is not a reason to take its costs early.

### What it would cost

Two copies of one file, with a repository boundary about to appear between
them and no compiler checking that they agree.

More precisely, it costs a premise. `DESIGN.md` justified the codec probe
(§7) on the grounds that `m2-oracle-proto` is compiled once in each tree,
which makes one source run in both places -- and that sentence is the
*control condition* for the probe, not a convenience. The probe asks what
each tree's codec does with a fixed set of inputs; it only means anything if
the inputs are identical on both sides. One independent variable, everything
else held. Vendoring removes that guarantee and replaces it with an
argument, and the argument has to be written down before the copy exists
rather than after.

### Why it is cheap when it comes

The protocol crate is `jam-codec` and `thiserror` and nothing else, so a
copy costs polkajam no dependency it does not already have. That is only
true because the two unused polkajam dependencies came out first; while they
were declared, vendoring looked like a much larger question than it is.

**Which is the thing to protect.** If `m2-oracle-proto` ever acquires a
dependency that is not on crates.io, or a polkajam crate it actually uses,
the cheap option closes quietly and nothing would report it.

### A gap to close at vendoring time, not now

`ShapeProbe` (§62) does not cover `PROBE_VALUES` or `PROBE_CANARIES` -- the
codec probe's own inputs. There is no guard on the guard.

It is latent while there is one source. At vendoring it becomes live, and
the failure it produces is specifically misleading: `disagreement` reads the
value being reported from *this* build's constant, so a copy whose third
probe value moved from 63 to 65 would be refused with "encoding 63: this
build writes 3f, the other writes 41" -- asserting the other side encodes 63
differently when it never encoded 63 at all. Someone would go diffing
`cargo tree -p jam-codec` across two trees chasing a codec bug that does not
exist.

Adding the two constants to the shape probe reports the real cause instead.
Two lines, and they belong in the commit that creates the second copy.

### Where this leaves §62

The shape probe is merged and currently inert: it guards a second copy that
does not exist yet. That is the intended order. A probe written after the
copy would be a guess about what had already drifted, and the cost of having
it early is that it runs and agrees with itself.

## 64. A shard index is not a validator index, and the rule that maps them is not exported

The emulator gained an inbound serve path for CE 137/138/139/140 on
2026-12-12. Until then `handle_stream` had no arm for any of the four, so a
node asking a reference validator for a shard had the stream reset and the
run recorded a node that never asked. The same defect as CE 145 (§51) and CE
147 (§55), and the third time it has cost a row.

The arm works. In `n4-serve-1`, against polkajam, the harness distributed a
report on core 1, coded its bundle into six shards under the root the report
declares, and the node fetched:

```
tx peer 3 kind 137  7e457043…  0200
```

Root `7e457043`, shard index 2. The node under test is **validator 5**.

The first version of the fetch row read that as a defect, because it asserted
the index a node asks for is its own validator index. That assertion was
wrong, and the node was right. `jam-node`'s `availability::our_shard_index`
is:

```rust
(core_start_pos + our_val_index) % num_vals
   where core_start_pos = core_index * recovery_threshold(num_vals)
```

For validator 5 on core 1 with six validators: `(1 * 3 + 5) mod 6 = 2`.
Exactly what went on the wire.

**Why the harness's own requests look like they contradict this.** The same
trace shows the harness asking validator *N* for index *N*, five times over,
and the node serving all five. That is not a different rule — it is the same
rule on core 0, where the rotation is the identity. The availability plan's
package sits on a core where `core_start_pos` is zero, so the harness has
been asking for indices that happen to be right for a reason it does not
know, and a run against a plan on any other core would have had it asking for
other validators' shards without noticing.

**The gap.** `recovery_threshold` is exported through
`hazmat::erasure::recovery_threshold`. The rotation that uses it is not:
`availability::our_shard_index` and `availability::availability_shard_indices`
are private to `jam-node`, and both carry the comment *"WARNING: THIS FUNCTION
IS CRITICAL TO CONSENSUS"*. So the harness can reach one half of the mapping
and not the other, and composing the half it has into the whole would be
grading a node against a second copy of a consensus rule — which is the
`proxy_index` mistake this repository already made once.

So the row grades what is sound without that rule:

- the node asked a **guarantor** of the root it named;
- it asked **after** the report naming that root went out;
- it asked for **one** index of one bundle, however many guarantors it asked.

The last is the substitute for the index check and it is weaker on purpose. A
node fetching to assure holds one shard and owes one request; a node asking
two guarantors for two different indices is reconstructing rather than
assuring, and that is wrong whatever the right index turns out to be. It does
not catch a node that consistently asks for the wrong single index.

**It could not fail at all when it was written, and now it can.** A run
distributes one report; a node answered honestly asks once, and one index is
trivially one index. The check only acquires teeth when the harness spoils a
reply and the node re-asks -- the fault DESIGN §11 pairs with this row. That
fault was implemented and left **off** on the reasoning that spoiling replies
before the rows existed to grade them would cost the node its assurance of
the core and fail inclusion rows that pass today. It is on as of the same
day, and the reasoning turned out to be wrong in the node's favour: §65 has
the runs. Left in rather than rewritten, because the caution was the right
default and what overturned it was a measurement, not an argument.

**This is the answer to a question that was open and had been answered "no".**
Asked on 2026-12-11 whether any further hazmat change was needed for grading,
the answer given was that nothing was outstanding. That was reasoning from the
rows that existed. Building the next row found one in a day: the CE 137 fetch
row cannot state its central assertion until `our_shard_index` is reachable,
and no amount of reading the harness would have shown that — it took a live
node asking for an index the harness thought was wrong.

### What it would take — asked for 2026-12-12, polkajam #1445

Two names added to the `hazmat::availability` module that already exists —
it carries the justification builders and checkers from #1378 and #1401:

```rust
pub mod availability {
    pub use crate::availability::{
        availability_shard_indices,
        net::protocol::{ /* unchanged */ },
        our_shard_index,
    };
}
```

and, once they land, one oracle message pair carrying them. Neither changes a
type that derives `Encode`, so neither trips the rule `polkajam.pin` records
about deviations.

The first draft of this entry proposed *creating* `hazmat::availability`, not
adding to it. The module was already there; the read that missed it stopped
one line short of the declaration. Worth recording next to §9's lesson — read
what `hazmat` exports before designing around it — because this is the second
time the same file has been read too narrowly.

Until it lands the fetch row is three assertions rather than four, and this
entry is why.

### It landed, and the fourth assertion is written — 2026-12-14

polkajam#1445 merged, exporting both names from `hazmat::availability`
exactly as asked. The harness re-pinned to `2e592f89b` to pick it up, and the
mapping now reaches the rows through one oracle message pair --
`ShardIndicesFor { validator_count, core }` answered with `ShardIndices`, a
shard index per validator. Session-free, like the coding: the rotation is a
function of the validator count and the core and of nothing either chain
holds.

The oracle calls `our_shard_index` per validator and then **checks its answer
against `availability_shard_indices`**, which `jam-node` documents as the same
rule in a different shape. Two functions, one consensus-critical rule, and the
oracle is the only place that links both -- so a disagreement comes back as an
`Error` rather than as a row failing a node for it. Checked on every call and
not in a test, because the revision underneath moves.

What the two rows gained:

| row | before | now |
|---|---|---|
| `n4_ce137_fetch_asks_for_its_own_index` | did not exist; the one-index row stood in for it | the index asked is the one the engine says the NUT holds |
| `n4_ce139_140_fetch_covers_enough_indices` | did not exist; `asks_enough_validators` stood in for it | `D(v)` *distinct* shard indices, counting the one the node holds itself |

The second closes a real hole rather than a notional one. A node that asked
`D(v)` validators each for the same index passed the old row and had
reconstructed nothing; validators were a proxy for shards because shards could
not be counted. Both new rows report **unexercised** where the oracle could
not answer, rather than passing -- a missing answer that read as a pass is the
§69 failure, and these are the rows that would wear it.

**The fixtures were wrong in the direction the rotation hides.** Three unit
tests and the runner's fabricated baseline had every request naming one shard
index, or the node's own validator index, and all of them passed because
nothing could tell. The baseline is supposed to be a conforming node and was
not: it had the node asking validator 1 for shard 0 -- a shard validator 1
does not hold, and a duplicate of the one the node already had. The test
module now reads one literal table for core 1, where the rotation moves every
validator, instead of core 0 where it is the identity and a row that confused
the two would still pass.

**What the re-pin cost.** `dfb0c6c15..2e592f89b` is three commits, and two of
them change files the harness links a published copy of, so `polkajam.pin`
gained two deviations. One is a reordering of four assignments that build the
same struct. The other is polkajam#1440, ark-vrf 0.6.2 to 0.7.0 -- the
largest deviation recorded here, and the only one where the harness and the
oracle link different versions of a crypto backend rather than different
copies of one. What says they agree is that the file's own test vectors --
the serialized public key, the VRF input point, the output, both proofs --
are unchanged across it. What proves it is a live run: the harness signs
tickets with the published copy and the node verifies them with the pinned
one, so this particular deviation cannot fail quietly.

## 65. The shard fault is posed, polkajam retries, and the first way of posing it graded nothing a third of the time

§64 left the CE 137 fetch row with a check that could not fail and a fault
that was built but switched off. Both are now resolved, and the way the
first attempt failed is the part worth keeping.

### The node does the right thing

With a guarantor of the distributed report answering badly, polkajam turns to
another one. Twice, with each fault:

| Run | Liar | What it served | What the node did |
|---|---|---|---|
| `n4-fault-1` | validator 1 | another validator's shard | asked validator 3, same index |
| `n4-fault-3` | validator 1 | a justification that will not walk | asked validator 2, same index |

Both are `simple.md:530-543` behaviour. `n4_ce137_fetch_tries_another_guarantor`
soft-passes, and the row is five checks rather than four.

### The caution behind leaving it off was wrong, and cheaply so

The fault was off because denying a node a verifiable shard might cost it the
core: no assurance, and the inclusion rows that pass today failing for a
reason the harness created. That did not happen. The N4 rows in `n4-fault-1`
are **identical** to the honest `n4-serve-3` run, and `n4-fault-3` differs
from it by exactly one line -- the new row appearing. The node loses nothing
by being lied to once, because it recovers.

Worth stating plainly: the caution cost one run to disprove and would have
cost a silently broken lane to get wrong. Defaulting to off was right even
though the fear was unfounded.

### Naming the liars up front graded nothing a third of the time

The first version chose the liars from the cohort -- every guarantor but the
last -- and left the node to pick. With three guarantors and two liars the
node asks an honest one first about one run in three, and in `n4-fault-2` it
did: validator 3 answered honestly, the fault never fired, and the retry row
reported itself **absent**. The report had no failures and the run looked
clean while grading nothing.

That is the same shape as `n4_ce141_sent_before_the_slot`, the row that asked
whether a lead was positive when it is positive by construction -- except
intermittent, which is worse, because two runs out of three would have hidden
it.

**The liar is now whoever asks first.** The fault is resolved on the first CE
137 request and recorded against that validator, which fires it every run and
keeps the property the per-validator scheme was chosen for: once chosen, that
validator lies for the rest of the run, so a node re-asking *it* is told the
same thing again and cannot be mistaken for a node that turned to someone
else. Every other guarantor stays honest, so a node that does turn can still
finish. Which of the two faults a validator poses is fixed by its index, so
both are posed across a rotation and a failing run can be bisected.

A cohort of one is left alone. Spoiling it would leave the node nowhere to
turn, and the row would be grading the harness's own sabotage.

### What this does not reach

The retry row is soft, and it should be. `simple.md:590` offers CE 138
recovery as an alternative to pressing on with CE 137, so a node that gives
up on one guarantor and recovers the bundle instead has done something
defensible; a hard row would fail it for taking the other path.

And the index check is still the weaker substitute §64 describes. A node that
consistently asked for one wrong index would pass every check in this row.
Closing that needs `availability::our_shard_index` out of `jam-node`, which
is still the one outstanding ask.

## 66. The audit §58 asked for found no engine-leaning proof left, and two rows nothing had ever seen fail

**Status:** audited 2026-12-13, two gaps closed.

§58 ended with a warning and no sweep behind it:

> Worth checking elsewhere: this is unlikely to be the only proof in
> `m2-sim` that leans on the engine doing something wrong rather than on the
> stand-in doing it. Nobody has audited for that.

Audited now. The warning was wrong, and something else was wrong instead.

### No proof leans on the engine any more

Every fault in `m2-sim` is posed by the stand-in, by one of three
mechanisms, and the engine's cooperation is a precondition in none of them:

- **Wire faults** — the stand-in writes the wrong bytes, or resets, or stays
  silent. Most of the vocabulary. Nothing reaches the engine at all.
- **Body rewrites** — `ServesDuplicateTicket`, `ServesTicketsInTail`,
  `AssuranceIncludesInvalid`. The engine authors honestly and the stand-in
  edits the extrinsic afterwards, leaving the header alone so the block keeps
  the hash it was announced under. These exist *because* the engine will not
  produce the body, which is the opposite of leaning on it.
- **A declined turn** — `AssuranceCostsTheSlot`, the §58 repair itself.

The engine does appear in several tests as a *precondition*: the chain has to
be walked to the wall clock before it will refine, and `n3_ce134`,
`n3_ce135` and `n5` all say so. That is not the §58 failure mode. Those
either assert the precondition held (`assert!(authored > 1, ...)`) or fail
loudly when it stops holding; none of them need the engine to be *wrong*.

The suite is also structurally immune to the silent version of this. All
seventeen copies of `failed()` require the row to be **present and failing**,
and the helper carries its own reason:

> Not `!passed`: a row the grading never produced is not a row that caught
> anything, and accepting its absence as proof would be the same vacuous
> pass the lanes' own controls exist to prevent.

The two test files that define no helpers guard the same way, with an
explicit `!graded.is_empty()`. §58 went red rather than quietly green for
exactly this reason, which is why it was findable at all.

### What the sweep found instead

Asking a blunter question — *which rows are asserted to pass somewhere and
have never been seen to fail anywhere* — turns up a different gap. Across
`m2-sim`'s tests and `m2-scenario`'s row tests: 80 rows pass-asserted, 92
ever seen failing, 15 in the first set and not the second. Of those fifteen:

- ten were proof-shaped in a way a first pass missed — asserted through
  `!= Outcome::Pass`, or through a fault table whose row name is a loop
  variable, or (the CE 138 rows) generated from the same `{prefix}` template
  as a CE 137 row that *has* been seen to fail;
- one, `emulated_author_announces`, is a harness control rather than a
  conformance check, and no node fault can move it by design;
- **two had nothing behind them anywhere.**

**`n4_ce139_140_answered`.** `ShardRefused` resets CE 137/138 and
`SegmentsRefused` resets CE 148, but nothing reset CE 139/140 — the
protocols CE 148 is the optional shortcut *for*. A node that served bundle
shards and refused every segment shard would have passed the lane.

**`n6_preimage_included`.** Worse, because it could not have failed. The
stand-in authors nothing, so `n6_sim_it` models inclusion:

```rust
let included = requests.iter()
    .filter(|r| r.answered && r.served_matches_hash)
```

and the row then asks whether `included` contains what was asked for —
which is the same condition, so the check passed by construction however the
node behaved. The test said where the real proof lived:

> Both directions of the rows that read this are graded in `scenarios::n6`'s
> own tests, where the context is explicit.

True of `n6_mismatched_preimage_not_included`. Not true of
`n6_preimage_included`, which appeared in `scenarios/n6.rs` exactly once, at
its own definition. The pointer was written in good faith and nobody
followed it.

### The fixes

`SimFault::SegmentShardsRefused` resets CE 139/140, mirroring
`ShardRefused`, and `n4_sim_it` now asserts it fails the Hard answered row
while CE 137 and CE 138 keep passing — so the row cannot be standing in for
a node that serves nothing at all.

`n6_preimage_included` gets its proof where the stand-in cannot give one, as
a row test in `scenarios::n6`: a node that asked, was served a blob that
hashes right, and carried nothing fails Soft; one that carried it passes.

Two comments were corrected for saying the wrong thing about who poses a
fault. `AssuranceCostsTheSlot`'s own documentation still described the
engine refusing to compose — the mechanism §58 removed — which would have
told the next reader the dependency was live. And `n4_inclusion_sim_it`
credited the engine with filtering the wrong-anchor assurance when
`carry_refused_assurances` does it in the stand-in, four lines away.

### What to take from it

The thing §58 warned about had already been fixed everywhere it existed; the
warning outlived the problem. What it did not warn about was the quieter
case — not a proof leaning on somebody else's bug, but a proof that was
never there, with a comment pointing at where it supposedly was.

A pointer to a proof is not a proof. Both gaps here were documented
honestly and in detail by people who believed the coverage existed
elsewhere, and both survived review for that reason. The cheap defence is
mechanical: cross-reference the rows asserted to pass against the rows ever
seen to fail, and read whatever is left by hand. That took an afternoon and
is worth repeating whenever a lane is called complete.

## 67. Two packages exported the same bytes, so the import named something the node already held

**Status:** found 2026-12-13 on the seventh live run of the new plan, fixed
the same day.

`n4_ce139_140_fetch` is the row that watches the node fetch an imported
segment it cannot already have. The plan that makes such a segment exist is
the one §17 closed on, and it is sound: the harness guarantees a package that exports, distributes the report,
drives it to availability, and then submits a package that imports from it
by exports root — a root the NUT guaranteed nothing under and holds no
segment of.

The node received the importing submission and fetched nothing. Every other
N4 row passed; this one reported itself unexercised, run after run, with no
indication that anything had gone wrong.

### What the node was actually told

An import names a segment by its **exports root**, and an exports root is a
function of the exported bytes and nothing else — not the package hash, not
the salt in the work item, not the anchor the report was composed against.
Two packages whose refine produces identical segments are, to an importer,
the same package.

`work_item_that_exports` built its blobs from the count alone:

```rust
vec![(i as u8).wrapping_add(1); EXPORT_BLOB_LEN]
```

The run's honest submission exports `EXPORTS_PER_PACKAGE = 4`. The report
the harness distributes exports `DISTRIBUTED_EXPORTS = 4`. Same count, same
bytes, same root. The NUT had already guaranteed and refined the first of
those itself, so by the time the importing submission arrived the segments
the import named were sitting in its own store.

polkajam resolves imports in a fixed order
(`crates/node/src/availability/recovery/mod.rs:1023-1037`): in-memory
segment cache, then the local store, then proxies if any are configured,
then CE 148 from the guarantors, and only then CE 139/140 from EC shards.
Run with `RUST_LOG="info,availability=debug"` it names the branch it took:

```
1 Segments of SegmentRoot0xf8b552a4… are locally available
```

It took the second branch, which is correct. It would have been a defect to
fetch over the network for segments it held. The harness had asked it to
re-fetch something the harness had already arranged for it to have.

### The fix and the guard

The salt now goes into the exported bytes, not just into the work item:

```rust
let mut blob = vec![(i as u8).wrapping_add(1); EXPORT_BLOB_LEN];
blob[..salt.len()].copy_from_slice(&salt);
```

`two_salts_export_to_two_different_roots` builds the two packages the run
really uses, asserts their export counts agree — the collision is only
interesting when they do — and then asserts the roots and the segments
differ. It was verified to fail without the fix.

### What to take from it

The equality of the two counts was a coincidence. Each was chosen on its own
and for a good reason — the submission exports four to match the most the
availability plan will ask for, the distribution exports more than one so
the row can tell "asked for a segment" from "asked for *the* segment" — and
nothing anywhere recorded that the two packages had to differ in their
exported bytes. Both constants now say so.

The general shape is worth stating: wherever a harness builds two things
that must be distinguishable to the node, the distinguishing has to happen
in whatever the node actually uses as the name. Here the name was the
exported bytes, and every other field the two packages differed in —
hashes, salts, anchors, slots, cores — was invisible to the question being
asked.

## 68. The segment-fetch row failed a conforming node for doing what the spec says

**Status:** found 2026-12-13, on the first run that ever reached the check.
Fixed the same day.

With §67 out of the way the node asked. It opened CE 139 to five
validators and asked each for segment 0 of the harness's exports root and
for the proof page beside it. The row failed it, Hard, on
`n4_ce139_140_fetch_asks_a_guarantor`: the node had asked validators that
were not guarantors of the exporting package.

That check was wrong, and the citation it carried pointed at the reason.

### The two protocols run in opposite directions

CE 137 is fetched for **assurance**. `simple.md:525`:

> This protocol should be used by assurers to request their EC shards from
> the guarantors of a work-report.

and its wire line, `simple.md:548`, is `Assurer -> Guarantor`.

CE 139/140 is fetched for **reconstruction**. `simple.md:604`:

> This protocol should be used by guarantors to request import segment
> shards from assurers in order to complete work-package bundles for
> guaranteeing.

and its wire line, `simple.md:642`, is `Guarantor -> Assurer`.

The failing check cited `simple.md:530-531` — inside CE 137's section — as
the rule for CE 139/140. The node under test was a guarantor fetching from
assurers, which is the only thing the spec permits it to be here. Every
validator outside the cohort is a legitimate target, and the node had asked
all five.

### What replaced it

`n4_ce139_140_fetch_asks_enough_validators`. Each validator holds one shard
index per root, so a node reconstructing a segment must have asked enough
distinct peers to reach `D(v)` shards. That holds without knowing the
rotation.

The bound is `D(v) - 1`, not `D(v)`, and the subtraction matters. The run
drives the harness's report to availability, which the NUT assures, so the
node is holding one shard of that root before it imports anything and needs
`D(v) - 1` more. A flat `>= D(v)` would fail a node that had counted
correctly — the same mistake again, from a different direction.

`D(v)` is now carried rather than computed: the oracle answers
`MakeAvailable` with the engine's own
`hazmat::erasure::recovery_threshold`, `hold_report_shards` records it on
the `HarnessRoot` beside the cohort, and the row reads it there. Deriving it
locally would have been a second copy of a consensus quantity, which is what
§64 is about.

**It grades exactly what the literal it replaced graded.** `D(6)` is three,
so the bound is two either way, and the check was written expecting to be
stronger than it turned out to be. What changed is that the number now moves
with the validator count instead of coinciding with it, and a test holds
that: the same two requests pass at `D = 3` and fail at `D = 4`.

The gap that remains is narrower and is §64's. The row asserts how many
validators were asked, not that their shard *indices* were distinct, because
the rotation pairing index to validator is private to `jam-node`.

The row's tests were replaced to match. Asking a validator outside the
cohort now has a test saying it is fine; asking one validator repeatedly has
a test saying it is not.

### What to take from it

This is the failure the project exists to avoid. A harness that misses a
defect costs the node's team nothing; a harness that fails a conforming node
costs them an investigation, and the harness gets the benefit of the doubt
for as long as it takes them to prove it wrong.

Two things let it through. The row was written from its neighbour — CE 137
fetch is the counterpart and its code was the obvious template — and what
got copied along with the shape was an assertion about who may be asked,
with a line citation that named the right file and the wrong protocol. A
citation that names a line is not evidence that anything was read at that
line.

And it was shielded by §67. The check could not fail until the node asked,
and the node could not ask until the exports-root collision was fixed, so
every run before that one reported the whole row unexercised and graded
nothing in it. Two defects in the same path hid each other, and the second
only became visible once the first was gone. Nothing short of reading the
spec would have found it earlier.

## 69. Two more ways the fetch row graded nothing: the harness refused what it had asked for, and a check went quiet instead of red

**Status:** both found 2026-12-13, in the same investigation as §67 and §68,
and fixed the same day. They are recorded together because they are the same
family — a check that did not run — arrived at from opposite directions.

### The harness reset every request it had spent four runs provoking

With §67 and §68 cleared the node finally asked, and the harness refused it.
All five streams reset. `segment_shard_reply` has an early exit:

```rust
if held.segment_count == 0 {
    return None;
}
```

and `hold_report_shards` was recording the distributed report's shards with

```rust
// The distributed package exports nothing, so there are no slices
// to serve and CE 139/140 refuse under this root.
segment_count: 0,
```

That comment was true when it was written and false by the time it mattered.
`distributed_item` began exporting earlier the same day — it is half of
§67's fix — and the zero beside it was left behind. The same change left
`hold_report_shards` coding the bundle with `Vec::new()` for its segments,
so the harness was holding shards of a bundle it had erasure-coded without
the segments the report declared.

Both now come off the plan: `make_available(..., plan.segments.clone(), ...)`
and `segment_count: plan.segments.len()`. The length, not
`exports_count`: a shard row is each segment's slice concatenated with
nothing marking the boundaries, and the proof pages travel under the same
root and are asked for by index. The live request was `[0, 4]` for a package
exporting four, where index 4 is a proof page.

The node had done everything right and been refused five times, and the row
graded what it could see of a conversation the harness had broken.

### A check that stopped appearing rather than failing

`n4_ce139_140_fetch_asks_for_the_imported_segment` is the only check in the
row that compares what the node asked for against what the run meant it to
ask for. Everything else in the row is internally consistent — a root the
harness distributed, more than one peer, a request after the report — and
would pass for a node that fetched a correct-looking segment nobody had
offered it.

It is gated on `ctx.imported_segment_index`. `RealRunData` captured that
by value:

```rust
imported_segment_index: lock(&data.harness_import_source).map(|from| from.index),
```

which reads right, and was read before the observation window the
distributor fills that cell inside. So it was always `None`, the gate was
always false, and the check was never produced. The row reported Hard pass
on three checks and nothing anywhere said a fourth existed.

`RealRunData` now holds the `Arc` and the value is read at grading time.
And the absent case is said out loud rather than left to vanish: when the
harness made no offer, the row emits a `Control` naming the check that is
therefore missing.

### And a third, found while fixing the first two

`cargo test --workspace` does not test the oracle. `oracle/` is deliberately
outside the workspace — it is the one crate that depends on `jam-node` with
the `hazmat` feature, and keeping it out means the harness does not compile
the node — but the consequence is that the command everyone runs, and that
this document quotes as the bar, covers everything except the process the
whole reference side runs in.

It showed: `Message::GuaranteedWork` gained a `segments` field earlier on
2026-12-13, and `oracle/tests/socket_it.rs` matched that variant
exhaustively. The test had not compiled since. Nothing said so, because
nothing had asked it to compile. It is fixed, and asserts the honest thing
about the package it builds — one that exports nothing files no segments.

There is no CI in this repository, so the only defence is the habit:
`cargo test --workspace` **and** `cd oracle && cargo test`, which the
`PROTOCOL_VERSION` bump should be a standing reminder of, since a shape
change is exactly when both halves move.

### What to take from it

The first of these is §67's lesson again and needs no second telling: a
comment that states a premise is a claim with no test behind it, and the
change that falsifies it will not be made by someone reading it.

The second is worth more. §66 closed by proposing a mechanical defence —
cross-reference the rows asserted to pass against the rows ever seen to
fail, and read the remainder by hand. That defence does not catch this one.
`asks_for_the_imported_segment` has tests, is seen failing in them, and
would appear on both sides of the cross-reference; what went wrong was not
missing proof but a precondition that quietly stopped holding in the live
run, where no test is watching.

A gated check is a check plus a claim that the gate will be open, and the
second half is as unproven as any comment. The cheap defence is the one
applied here: when a gate is closed, emit something. A row that grades three
of its four checks should not be indistinguishable from a row that grades
four.

## 70. Three rows failed a conforming node, for three unrelated reasons, in eight days

**Status:** all three found and fixed between 2026-12-05 and 2026-12-13.
Recorded together because separately they read as three slips and together
they are a class.

This harness exists to tell a node's authors something true about their
node. A row that misses a defect costs them nothing. A row that fails a
conforming node costs them an investigation, and they have no way to know
which kind they are looking at until they have done it. That asymmetry is
the reason this entry exists.

### The three

**§68, the citation.** `n4_ce139_140_fetch_asks_a_guarantor` asserted that
a node fetching import segment shards asks a guarantor of the exporting
package, citing `simple.md:530-531`. That line is inside CE 137's section
and CE 137 runs the other way. polkajam asked assurers, which is the only
thing `simple.md:604` permits, and the row failed it on the first run that
ever reached the check.

**The threshold with no tolerance.** `n4_ce141_sent_before_the_slot` asked
for a lead of at least 2000 ms, `simple.md:682-683`'s "roughly two
seconds". The lane measures when an assurance *arrived*; polkajam sends at
exactly two seconds; every one of the twenty assurances in `n4-segfetch-10`
measured 1989-1996 ms and every one of them soft-failed. The row's own
documentation said "roughly" is not a number a node can be failed on, four
lines above the code that failed one on it.

**The harness's own sabotage, graded as the node's.** `spoil_the_first_asker`
has one emulated validator serve the node a justification that will not
walk. polkajam closes that validator's connection -- which is correct, and
which the CE 137 fetch row exists to reward on the other side. The harness
then used the same validator to ask the node for shards. In `n4-ce141-1`
validator 1 lied six seconds in, got cut off, and its own request landed at
392 seconds of a 420-second run; the node answered with silence on CE 138,
CE 139 and CE 140, and four Hard rows recorded a node that had done the
right thing twice:

```
n4_ce137_answered      the NUT reset the CE 137 stream for root b9de4a09 index 1
n4_ce138_answered      ... CE 138 ... index 1
n4_ce139_140_answered  ... CE 139 ... index 1
n4_ce139_140_answered  ... CE 140 ... index 1
```

The fix is to leave that validator out of the fetches. The other four ask,
so the rows are still graded; a run that spoiled every peer would report
them unexercised through the controls they already have, which is the
honest answer.

### What they have in common, and what they do not

Not a mechanism. One is a misread citation, one is a measurement with no
tolerance, one is a run grading a situation it created. No single review
question catches all three.

What they share is that **none of them had ever been run against a node
doing the right thing**. §68's check could not fail until §67 was fixed.
The lead row had been live for weeks and nobody read its twenty identical
soft failures as a verdict on the row rather than the node. The serve rows
needed a second root and a delayed connection to line up.

And all three were *reported*. The lead row's failures were in every
report. The serve failures are in `n4-ce141-1`'s. They were read as the
node's divergences because that is what a conformance report is for, and a
row's own output is the last place anybody looks for the row's defect.

### The cheap defence

**Every row that can fail should be seen failing, and seen passing, against
a node that is behaving.** The second half is the one that was missing.
§66's audit asked which rows had never been seen to *fail* and found two
gaps worth fixing; the mirror question -- which rows have never been seen to
*pass* against a live node -- would have caught the lead row immediately and
is one query over the same session reports.

A standing failure is a hypothesis about the node, not a measurement of it.
Before a row's failure goes to a node's authors it is worth asking what the
row would have to see to pass, and whether this node could ever produce it.

## 71. polkajam enforces the work-package cap on CE 133 and not on CE 146

**Status:** confirmed 2026-12-13 against the pinned revision. A node
finding, not a harness one, and the first one this harness has produced
that is not about itself. **Reported as polkajam#1447, merged, and
confirmed fixed on the live surface 2026-12-15 — the row went FAIL to
HARD PASS when the pin moved to `c14dc9449` (§74).**

`n3_ce146_oversized_refused` has been the lane's one standing Hard failure
for long enough to have been written down as "a known polkajam
divergence" without evidence beside it. §70 is the reason that was worth
re-reading rather than trusting. It survives the re-reading.

### What the spec asks

`simple.md:382-385`, in CE 146's own section:

> The `Work-Package` message should be limited to `200 * 1024` bytes. This
> ensures that Guarantors can not be forced to download huge work packages,
> before they can check that the Work-Package is actually authorized.

CE 133 carries the same rule at `simple.md:365`, with the cap two bytes
larger because its first message is `Core Index ++ Work-Package` rather
than the package alone.

So the rule is stated twice, once per protocol, in the same words and for
the same reason. It is not a CE 133 rule the harness has carried over.

### What the node does

Both halves in one run (`n4-ce141-1`). CE 133, a 205071-byte first message:

```
[submission] the connection carrying the CE 133 submission ended:
             closed by the peer: Message size 205071 outside expected
             range 0..=204802 (code 257)
```

Refused, in the node's own words, with the cap named. `0..=204802` is
`2 + (200 * 1024)` exactly, so the node knows the rule and has the right
number for it.

CE 146, a 205073-byte `Work-Package` message, over the same submission
sequence the honest CE 146 submission uses:

```
rx  8 bytes        Core Index ++ Segments-Root Mappings
rx  205073 bytes   Work-Package
rx  4 bytes        [Extrinsic]
rx  4 bytes        [Segment]
rx  4 bytes        [Import-Proof]
```

Every message read, nothing sent back, no reset and no close. The node
accepted 273 bytes over a cap it enforces elsewhere.

### Why this is the node's and not the lane's

The CE 146 lane works. In the same run `n3_ce146_accepted` and both
`n3_ce146_shares_with_both_co_guarantors` rows hard-pass, so the node reads
this protocol, authorizes what arrives on it, and shares it onward. The
oversized submission differs from the accepted one in the length of one
message and nothing else.

And the row's twin passes. `n3_ce133_oversized_refused` is the same check
against the same cap over the other protocol, and it has never failed. A
harness defect here would have to be one that affects a cap on one protocol
and not the identically-shaped cap on its sibling.

### What it is worth

Not much on its own: a guarantor that reads 273 extra bytes is not in
danger. The rule is about the unbounded case -- the cap is what stops a
builder sending a megabyte to a guarantor that has not authorized anything
yet -- and the harness has only ever posed one just over the line, because
a row that failed on a fifty-megabyte submission would not distinguish the
cap from a timeout. Worth saying to polkajam as a small inconsistency with
a one-line fix, not as a vulnerability.

## 72. The audit §70 asked for found five more rows failing a conforming node

**Status:** run 2026-12-13, both findings fixed 2026-12-14. Five rows, a
belief of this project's that turned out to be the harness's own defect,
and a script so the next sweep is a command rather than an afternoon.

§70 ended with a proposal and no sweep behind it: **which rows have
appeared in a live report and never once passed?** §66 had asked the
opposite question -- which rows had never been seen to *fail* -- and found
two that could not. This is the mirror, and it was proposed because three
rows had just been caught failing a conforming node by accident rather
than by looking.

`scripts/rows-never-passed.py` is the query. Over 126 live session reports:

```
183 distinct rows; 46 have never passed
  6  gone            -- the code no longer emits them
 21  control         -- reported in place of a gated check, cannot pass
 10  reports a problem -- emitted only with `false`
  9  unexplained     -- read these
```

Of the nine, two are the script's own blind spot: `n2_gen_proof_unjudged`
and `n2_self_proxy_proof_unjudged` reach `check_detail` through
`proof_verdict`, which emits them only with `false`, so they belong in the
third bucket and the regexes cannot see it. Two more are written down
already -- `ce129_boundary_parent_before_child` is a long-standing polkajam
divergence, and `n3_ce146_oversized_refused` is §71.

A third was written down too, and wrongly: `n2_unknown_epoch_reset_observed`
had been recorded as a polkajam divergence since the N2 lane was built, and
is one of the two defects below. So five rows to read, not four, and the
one the audit was least likely to look at twice is the one that had been
believed the longest.

### The first: three N5 duty rows failing for a format reason

```
n5_accepted_the_negative_judgment   FAIL x10 in 5 runs
n5_forwarded_the_negative_judgment  FAIL x6  in 6 runs
n5_asked_for_the_judged_report      FAIL x3, SOFT x3
```

The node's own words, from three different sessions:

```
the NUT refused the 306-byte negative judgment validator 3 published:
closed by the peer: Message size 306 outside expected range 0..=103
```

**103 bytes is one judgment of the superseded shape.** `Epoch Index ++
Validator Index ++ Validity ++ Work-Report Hash ++ Ed25519 Signature` is
`4 + 2 + 1 + 32 + 64`, and that is the whole of polkajam's cap. The
current spec puts the guarantees *inside* the validity discriminator --
`simple.md:787-820`, "A negative judgment should include the guarantees
supporting the report" -- so a conforming negative judgment cannot fit.
The harness's two sizes are exactly that encoding: 108 bytes with no
guarantee signatures (`Slot ++ len` and nothing after it) and 306 with
three (`103 + 4 + 1 + 3 * 66`).

The same cap also refuses what the spec explicitly allows in the next
paragraph:

> Multiple judgments may be sent in a single message. Judgments from
> different auditors, work-reports and epochs may be batched together.

So this is **§32 again** -- polkajam speaks the pre-redesign CE 144/145
wire format -- and it is already known. What is new is where the lane puts
it.

**CE 144 was deliberately given a format row and format-independent duty
rows.** That was the 2026-12-03 decision recorded in §32 and in the
milestone ladder: the decoder is about fifteen lines, none of the lane
around it is format-specific, and the divergence is confined to
`n5_announcement_is_current_format` so that the five duty rows pass
against a node speaking either shape.

**CE 145 never got that treatment.** Its format divergence surfaces as
three *duty* failures instead, which say the node will not accept a
judgment, will not forward one, and will not ask for the report it judged.
A node author reading that chases three missing behaviours; the node has
none of those defects and one decoder that is a version behind.

`accepts_a_negative_judgment`'s own documentation says why this matters,
four lines above the code that does it:

> This is the receive-side mirror of `n5_judgment_decodes`, and it exists
> for the same reason: a lane that grades only *what the node did* reads a
> refusal as inaction, and a node author chasing the wrong defect is worse
> served than one told nothing.

The row was written to prevent exactly the misreading it now produces.
`n5_forwarded_the_negative_judgment` already half-knows -- its detail ends
"it never read the judgment, so this row reports a consequence and not a
second defect" -- which is the right sentence attached to the wrong
severity: a consequence should not be a Hard failure.

**Fixed**, and more cheaply than CE 144's split was. No second decoder was
needed: polkajam's *positive* judgments are 103 bytes and decode perfectly,
so the send-side row `n5_judgment_decodes` was never in trouble, and the
divergence shows only on a negative judgment, which only the harness sends.
So the change is in where the lane attributes the refusal, not in what it
can parse.

`n5_accepted_the_negative_judgment` keeps the Hard failure and is now the
only row that takes it. Its detail carries the arithmetic -- what 103 bytes
is made of, how many guarantee signatures this judgment had and what they
cost -- so a size refusal diagnoses itself instead of requiring a reader to
take the encoding apart. The two duty rows filter to probes the node
actually read, which turns them into their own controls'
"unexercised" rather than a Hard failure.

The unit test asserting the old behaviour was explicit about it: *"a
refusal must fail both while only one of them is the defect. The forwarding
row says as much in its message rather than passing."* The message was the
mistake. A report's unit is the row and its outcome, and a reader scanning
Hard failures counts three whatever the third column says. "Unexercised" is
the outcome this project already has for a duty the run could not pose, and
the alternative that reasoning was guarding against -- a silent pass -- was
never the only other option.

### Confirmed: N2 carried §8's blind spot in two rows, not one

```
n2_proxy_duty_bad_proof_ignored   SOFT x42 in 42 runs
n2_unknown_epoch_reset_observed   FAIL x88 in 88 runs
```

The audit ranked the first of these a suspect and the second a known
polkajam divergence. **Both were the harness.** The second had been
written down as the node's behaviour since the N2 lane was built.

Both rows ask whether the node refused a ticket, and both read
`EmuTicket::refused`, which `ctx.rs:303` defines as *"the NUT refused this
ticket by resetting its stream"* and nothing else. That is §8 exactly: a
node that refuses by closing the whole connection leaves the read awaiting
the reset failing with no reset in it, so the refusal the node made is
recorded as the inaction it never took. N3 solved it with
`refused_either_way()`; N2 never did.

polkajam refuses both these tickets, by closing. From its source: a bad
ring proof is `Error::BadTicketSignature`, `sender_fault()` returns true
for it, `handle_ticket_stream` then calls `Stream::peer_misbehaved`, and
`Connection::handle_misbehaviour` calls `self.tc.quic.close(...)`. A
ticket for an impossible epoch is `Error::BadTicketEpoch`, same path.

**The harness saw it the whole time, in the same run, and said both
things.** From `sessions/pin1420-1`, slot 10181618:

```
n2_proxy_duty_bad_proof_ignored:   a ticket whose proof does not verify was
  proxied to the NUT in slot 10181618; it must refuse it by resetting the
  stream, and it did not

n2_refusal_keeps_the_connection:   the connection carrying the ticket
  delivered for slot 10181618 (its ring signature was corrupted) went away
  under it: the NUT closed it with "Bad ticket: invalid ticket signature"
  (code 257)
```

Two rows of one report, one ticket, and they contradict each other. The
emulator had recorded the close on the delivery (`EmuTicket::closed`,
plumbed end to end since §45) and the duty row read the field beside it.

**Fixed** by giving `EmuTicket` the `refused_either_way()` N3 has and
pointing both rows at it. Nothing is lost by doing so: that closing a
connection is a wider-scoped refusal than `simple.md:115-120` describes is
still reported, by `n2_refusal_keeps_the_connection`, which is the row
about it and which §45 already settled as a deliberate, defensible policy
rather than a defect. The duty rows ask only whether the node refused. It
did.

### What this cost, and the part worth keeping

`n2_unknown_epoch_reset_observed` is the one to sit with. It was not an
unexamined row: it was studied closely enough to earn the comment at
`n2.rs:815-819` explaining why it must be scoped per-ticket rather than read
an unscoped `obs.first`, and that refinement was correct. It was reported as
a polkajam divergence for 88 consecutive runs. The reason the error survived
that scrutiny is that **every check anyone ran was a check of the row against
itself**: its unit tests pass, the simulator fails it on demand, and its
reasoning is sound given the field it reads. Nothing in that loop compares the
row against the other rows in its own report, and the contradiction was sitting
two rows away in every one of the 88.

That is the same shape as §67 through §71 and the reason §70 asked for this
audit. The cross-check that catches it is not a better test. It is asking a
report whether it is self-consistent -- and, more cheaply, asking which rows
have never once passed.

### The cheaper sweep: a report that disagrees with itself

`scripts/report-contradicts-itself.py`.

The never-passed sweep needs a corpus of runs before it says anything. The
N2 defect needed one report: a row claiming the node had not refused a
ticket, and a row eleven lines later quoting the node's own words for
refusing it, about the same slot. Nothing compared them, because every
check this project had was a check of a row against *itself* -- unit tests,
simulator fixtures, and reasoning that is sound given the field the row
reads.

The rule is deliberately not a table of known row pairs, which would only
ever catch what someone had already thought of. It pairs generic English: a
finding that says the node did **not** do something, against a finding about
the **same subject** that quotes the node's own words off the wire. A reason
string is the strongest evidence a report carries, because it came off the
wire; a claim of inaction beside one is either reading the wrong field or
describing a different act. Rows added later are covered without being
named.

Over the 126 archived reports it returns **five row pairs and nothing
else**, and the N2 pair comes out first:

```
n2_proxy_duty_bad_proof_ignored
  ... in slot 10181618; it must refuse it by resetting the stream, and it did not
n2_refusal_keeps_the_connection
  ... slot 10181618 ... went away under it: the NUT closed it with
  "Bad ticket: invalid ticket signature" (code 257)
```

All five pairs are the defects above. Against `sessions/audit72-2` it
returns none.

**What that result does and does not say.** No false positives in 126
reports is better than this deserved to be, and it is a claim about the
heuristic's noise, not about the corpus: a row that names no subject cannot
be paired with anything and is invisible either way.

Which was true of `n2_unknown_epoch_reset_observed`, the row whose
eighty-eight failures are half the reason the script exists. Its detail read
*"1 of 1 ticket(s) ... were delivered and not refused"* -- a count and no
slot -- so the check could not see the defect it was written for. The row
now names the slots, which it should have done anyway: "1 of 1" gives a
reader nothing to look up in a trace.

The general form is the standing cost of this check and is worth more than
either script: **a finding that cannot be joined to another finding cannot
be cross-examined.** Naming the subject is what buys a row its place in the
sweep, and it is now a reason to prefer naming over counting when a row's
message is written.

### What the audit is worth

Five rows out of 183, in an afternoon. Three N5 rows that reported duty
failures for a decoder divergence, and two N2 rows that reported a node as
accepting tickets it had disconnected a peer over -- one of which this
project had believed and written down as polkajam's behaviour for 88 runs.

**Five rows failing a conforming node, found by one query, after five more
were found by accident in the eight days before it.** That is ten in nine
days, and the audit cost an afternoon against their eight.

Both queries belong in the loop that follows a live run, next to reading
the report:

```
python3 -I scripts/report-contradicts-itself.py sessions/<run>   # one run
python3 -I scripts/rows-never-passed.py                          # the corpus
```

The first takes a second and needs one report; run it on every run. The
second needs the corpus to have accumulated and is worth a sweep after a
batch of lane work.

**Neither is a test, and that is the point.** The five rows all passed
their own unit tests, and the simulator fails each of them on demand. What
nothing in this project did before this week was compare a row against the
other rows in its own report, or against its own history. Both of those are
one query. The ten defects found in nine days are the standing argument
for running them.

### Both are fixed; the report against polkajam should now be quieter

`findings.md` §71 remains the only confirmed node divergence with fresh
evidence, and the CE 145 format divergence is §32's, long known and now
confined to the one row that names it. The expected effect on a live run
is five fewer failing rows, none of which were ever the node's:

| row | was | now |
| --- | --- | --- |
| `n5_accepted_the_negative_judgment` | HARD FAIL | HARD FAIL -- unchanged, and now the only one |
| `n5_forwarded_the_negative_judgment` | HARD FAIL | unexercised |
| `n5_asked_for_the_judged_report` | HARD FAIL | unexercised |
| `n2_proxy_duty_bad_proof_ignored` | SOFT | PASS |
| `n2_unknown_epoch_reset_observed` | HARD FAIL | PASS |

**Verified**, `sessions/audit72-2`, all eight lanes, 2026-12-14. Every row
moved as predicted, and the probe fired: `n5_accepted_the_negative_judgment`
is a FAIL with its control absent, so the receive side was exercised and the
two duty rows report unexercised because they were gated, not because the
harness published nothing. (A first attempt on `n2,n5` alone proved only
half of this -- the receive probe waits for the node's first CE 145, and
with nothing to audit the node never judged. The lane set is part of the
test.)

Against the last comparable full-lane run, `sessions/pin1420-1`:

```
pin1420-1   681 rows, 9 hard failures, 8 distinct
audit72-2   660 rows, 5 hard failures, 4 distinct
```

What remains is four rows, and every one is a node-side fact this project
had already written down:

| row | why |
| --- | --- |
| `n5_accepted_the_negative_judgment` x2 | §32, CE 145's format divergence, now the only row carrying it |
| `n5_announcement_is_current_format` | §32, CE 144's, the one row it has had by design since 2026-12-03 |
| `n3_ce146_oversized_refused` | §71 |
| `ce129_boundary_parent_before_child` | long-standing |

The two format divergences are one defect in the node, reported by two rows
because they are two protocols. That is what the CE 144 split bought and
what CE 145 now has too.

---

## 73. The sweeps were re-run, found nothing new, and found two blind spots in themselves

§70 and §72 ended with two queries and an instruction to run them again once
post-fix sessions had accumulated. Run on 2026-12-14 over **129 live
reports**, the newest being `pin1445-1`:

| sweep | result |
|---|---|
| `rows-never-passed.py` | 197 distinct rows, 56 never passed, 7 unexplained |
| `report-contradicts-itself.py` | 5 pairs across the corpus, **0 in each of the six newest reports** |

**No new harness defect.** Every one of the seven is accounted for, and the
five still failing are node-side or an open protocol question:

| row | what it is |
|---|---|
| `ce129_boundary_parent_before_child` | node defect, 99 failures in 99 runs |
| `n2_refusal_keeps_the_connection` | the close-scope question (§45), asked as `zdave-parity/jam-np` #27 and unanswered; graded Soft until it is |
| `n3_ce146_oversized_refused` | §4, §71 — polkajam#1447 |
| `n5_accepted_the_negative_judgment` | §53 — fixed on polkajam's `feat/tranche-redesign`, not on main |
| `n5_announcement_is_current_format` | §32 |

The other two, `n5_forwarded_the_negative_judgment` and
`n5_asked_for_the_judged_report`, are §72's fix working: both now report
themselves unexercised instead of failing, so neither has appeared since
`pin1420-1`.

### What a sweep that finds nothing is worth

Both blind spots it exposed were in the sweeps, which is the only place a
clean run can find anything.

**A row that stopped being emitted reads exactly like a row failing today.**
"Never passed" is a statement about a corpus, and the corpus holds runs from
before every fix the project has made. The two N5 rows above sat in the
unexplained list looking like live failures; they have not been emitted for
weeks. The list is now split by whether the row appears in the newest report,
and the sweep orders reports by **mtime rather than by name** — `sessions/`
sorts alphabetically and `pin1420-1` precedes `audit72-2` by name while
following it by weeks, so "the newest report" was wrong before it was
printed.

**A name passed to a helper was invisible.** The filters read row names as
literals, so `proof_verdict`'s `unjudged_id` — a parameter, emitted with a
literal `false` inside the helper — made `n2_gen_proof_unjudged` and
`n2_self_proxy_proof_unjudged` look unexplained although neither can pass by
construction. The sweep now follows **one** level: a `fn` taking `&'static
str` row names is read for which verdict each parameter is emitted with, and
call sites supply the names positionally. A helper that computes its verdict,
or one reached through another helper, is still invisible, and that is the
direction to be wrong in.

**And the cross-check's subject keys are not equally strong.** It paired
`n5_forwarded_the_negative_judgment` with `rejection_keeps_the_connection` on
the shared subject `0` — validator 0 in both, one CE 145 and the other a CE
132 ticket, with nothing to do with each other. A slot, a report hash or a
root identifies an event; a validator index identifies a party, and every row
names some party. Written down beside the check rather than rediscovered by
whoever next triages a pair.

### The one live defect neither sweep is the right tool for

`n2_proxy_duty_forwarded` failed in `pin1445-1`: the forward reached
validators 2, 4, 3 and 1 and not 0. It has failed in **12 of the 83 runs that
graded it** and passes in the rest, which is why neither sweep names it —
`rows-never-passed` wants a row that never passes, and the report does not
contradict itself about it. §45 and §47 have the mechanism: the node closes
the whole connection on a bad ticket rather than resetting the stream, so
honest deliveries queued behind the fault on that connection are lost. What
is not established is which of two different things this row reports. Asking
which peers went missing, across every run that ever failed it, splits them
cleanly:

| shape | runs | reading |
|---|---|---|
| `not [0]` | 6 | forwarded to four of five; **peer 0 every time** |
| `not [0, 1, 2, 3, 4]` | 6 | forwarded to nobody at all |
| `not [1]` | 1 | forwarded to four of five, peer 1 |
| `not [0, 1, 2]` | 1 | forwarded to two of five |

Two failure modes under one row, and the collateral-loss mechanism §45 and
§47 describe only explains the first. A ticket that reached **no** peer is
not a delivery queued behind a close; it is a forward that never happened.
The six of those are also the older half — `clock-1`, `ce134-1`,
`solicit-rotation-2`, `probe-seed3` and two runs on 2026-12-04 — while every
failure since 2026-12-08 is the single-peer shape, so the two may not both
still be live.

And the single-peer shape names **peer 0** in six of seven. That is not
proof of anything on its own: peer 0 is a particular emulated validator in
every run, and the run's grid, connection order and preferred-initiator rule
all treat it as the lowest index. But it is a lead where there was none, and
it cost one query over reports already on disk. Recorded here rather than
left as "intermittent", which is what the row has been called for a month.

## 74. The first node finding closed, and the pin that closed it tripped a tripwire we wrote ourselves

**Status:** pin moved to polkajam `c14dc9449` and run live 2026-12-15
(`sessions/pin1447-1`). One row recovered, one deviation accepted on terms
that had to be argued rather than assumed, and one rule the node now
enforces that nothing grades.

### `n3_ce146_oversized_refused` went FAIL to HARD PASS

§71 found that polkajam closed a 205071-byte CE 133 message naming the cap
and read a 205073-byte CE 146 `Work-Package` message without a word, which
`simple.md:362-364` and `simple.md:382-385` both forbid in the same words.
That became polkajam#1447, it merged, and the pin bump picked it up.

The evidence is in the run log beside the rule it was modelled on:

```
closed by the peer: Message size 205071 outside expected range 0..=204802   (CE 133)
closed by the peer: Message size 205069 outside expected range 0..=204800   (CE 146)
```

Two caps, because the two protocols put the core index in different
messages, and now two refusals. Hard findings fell from 6 to 5.

**The row did not change.** It asked the same question of both protocols
before the fix and after it, which is the whole reason it could tell them
apart — a row written per protocol, phrased as "did the node refuse",
grading `refused_either_way()` so that *where* the refusal went stays N0's
question (§8). This is the first row in the project to close because the
node was fixed rather than because the harness was, and it closed without
anyone touching it.

### The deviation note predicted the next deviation, correctly

`polkajam.pin` records every file where crates.io 0.2.0 differs from the
pinned revision. The entry for `crates/jam-std-common/src/availability.rs`
had ended, since §22, with a warning:

> If a future deviation changes a type that derives `Encode` rather than
> adding a method, it must not be accepted: that is exactly the §6 failure,
> where the harness and the oracle disagree about a wire format while every
> row stays green.

polkajam#1441, three commits later, does exactly that. It drops `Decode`
from `AvailabilityBitfield`'s derive list and hand-writes one that refuses
a bitfield with any bit set past the last core — a real behaviour change on
a wire type, in the file the warning names.

It is accepted, and the reason is narrow enough to be worth writing in full
rather than summarising: **the harness never decodes an
`AvailabilityBitfield`.** It only builds them, `new()` then `set(core)` over
`0..core_count()`, at `crates/m2-reference/src/assurance.rs:54`, `:64` and
`:141`, so it cannot construct one carrying a padding bit. A wire assurance
arriving at the harness is read byte-wise out of `Assurance::bitfield` by
`statement_of`, which never calls `Decode`. The encoding is untouched by
#1441. The two copies therefore cannot disagree about anything the harness
can produce or parse.

That is a statement about today's call sites, not about the type, so the
pin entry now says the day the harness decodes one is the day the entry
stops being true. The warning did its job: it did not stop the deviation,
it stopped the deviation from being waved through.

### A rule the node now enforces and nothing grades

#1441 makes polkajam refuse an assurance it used to accept. No row poses
that. The harness's own reference has refused a spare bit since it was
written — `AssuranceFault::BitBeyondCores`, tested at `assurance.rs:280` —
but that is the reference grading itself, not the node. And
`assurance.rs:136` still says the spare bits "cannot smuggle a core in"
because only the first `core_count()` are read, which is now true of the
harness and false of the node.

Under tiny, two cores leave six spare bits in one byte, so the row is
constructible: send an assurance with bit 2 set and grade the refusal. The
emulator injects three assurance faults today (`avail_io.rs:920`:
`WrongAnchor`, `BadSignature`, `EmptyCore`) and this would be a fourth.
Written down here rather than built, because it belongs with N4's other
injected faults and not in a pin bump.

### What the run did not show

Two things in `sessions/pin1447-1` look like regressions and are not.

**693 rows against the previous run's 793.** Only two row *names* stopped
being graded. The gap is event volume: the node authored 11 blocks in the
window where the previous run authored 18, and N1 grades 11 rows per block
— 7 × 11 is the entire 77-row N1 delta. A run's row count is a function of
what the node did, which is worth remembering before reading a drop as lost
coverage.

**Twenty `Bad assurance: Invalid message (code 257)` closes.** The tempting
reading, on the run that first carries #1441, is that the node is now
refusing the harness's assurances. It is not: those are the three
deliberate faults being refused, none of which sets a bit beyond cores, and
`n4_ce141_valid_assurance_included` hard-passes eight times in the same run
— the direct evidence that the node decodes, accepts and includes the
harness's honest assurances at the new pin.

### One correction to §73

`n2_self_proxy_ce132_all_peers` failed this run — `did not reach peer(s)
[4]` — while `n2_proxy_duty_forwarded`, which §73 was about, passed. That
is the single-missing-peer shape appearing on the *sibling* row, which
makes the two CE 132 broadcast rows look like one defect rather than two.

It also corrects the lead §73 recorded. "Peer 0 in six of seven" was a
property of `n2_proxy_duty_forwarded`'s sample, not of the defect: here the
missing peer is 4. §73 was careful to say peer 0 was "not proof of anything
on its own"; this is what that caution was for.

## 75. A fourth assurance fault, and the arithmetic that had been posing the other three only by luck

**Status:** built and run live 2026-12-15 (`sessions/padbit-1`, `padbit-2`).
The row §74 wrote down rather than built. Building it turned up a defect in
how faults are assigned that was not about the new fault at all.

### The rule

polkajam#1441 makes the node refuse an assurance whose bitfield has a bit
set past the last core. `simple.md:690` gives the bitfield one bit per core,
so the spare bits a whole number of bytes leaves over are not bits the
format defines — under tiny, two cores in one byte leave six. The node's
grounds are that decoding a bit string is the inverse of encoding it and the
encoding never sets such a bit, so a node that reads one imports a block a
conforming node rejects.

Nothing graded it. The harness's *reference* has refused a spare bit since
it was written (`AssuranceFault::BitBeyondCores`), but that is the reference
grading itself.

### Posing it means setting the bit after signing

The fault cannot be built the way the other three are, and the reason is
worth stating because it is what makes the row discriminating.

The engine's `AvailabilityBitfield` has no bit past the last core to set,
and the statement a signature covers is formed from that type. So the bit
goes into the wire bytes *after* signing, and the signature is genuine over
the claim without it. A node lenient enough to mask the spare bits off
rebuilds exactly that statement, verifies the signature, finds a true claim
about real cores and has every reason to accept. **Only a node that refuses
the bytes refuses this at all** — which is precisely the rule under test,
and why posing it as a malformed signature instead would have graded a rule
the lane already grades.

The live run says the node refuses it, and says it in the node's own words:

```
validator 3: the connection to the NUT ended (closed by the peer:
  Malformed jam_node::availability::net::protocol::AssuranceMessage:
  Could not decode `AssuranceMessage::statement`)
```

Twelve times in `padbit-2`, eight in `padbit-1`. A **decode** refusal, which
is a different answer from the one the node gives any other assurance fault,
and the evidence that the rule reached is the one intended.

### The defect the fourth fault exposed

`spoil_for` assigned faults by `peer % 3`. A fourth fault makes that
`peer % 4`, which looks like a one-character change and is not.

The emulated assurers are every validator *but* the NUT. A live run puts the
NUT at index 5, so the assurers are 0–4 and `% 4` poses all four faults.
**The N4 simulations put the NUT at index 2**, so their assurers are
0, 1, 3, 4, 5 — and under `% 4` that is WrongAnchor, BadSignature,
PaddingBit, WrongAnchor, BadSignature. `EmptyCore` would never have been
posed in a simulation again.

`EmptyCore` is the only fault that survives to block composition, and so the
only one §22's lost-turn row can blame. The row would have kept passing, on
a stand-in nobody was accusing of anything, for exactly the reason §58
records: a fault nobody poses is a row that cannot fail.

**No assignment by validator index alone can work.** A fault given to one
validator is lost on the run where that validator *is* the node, so each
fault needs two validators; four faults need eight places in a set of six.
Checked exhaustively rather than argued — of the 4⁶ mappings, zero cover all
four faults for every choice of node index. With three faults it fit
exactly, six places for six, which is why `% 3` was correct right up until
it wasn't. The old arithmetic was not wrong; it had no margin, and nothing
said so.

The assignment now ranks the peer among the assurers, skipping the node, so
it stops depending on where the node sits. That needed `nut_index` on
`AvailPlan`. The test that replaced the old one asserts the property rather
than the mapping: every fault is posed for every node index.

### One failure that did not reproduce

`padbit-1` failed `n4_ce141_valid_assurance_included` — validator 1's honest
assurance was not carried — for the **first time in 92 runs that graded it**.
On the run that changed assurance faults, that deserved suspicion rather
than a shrug.

It did not reproduce: `padbit-2`, a different seed, hard-passes the row ten
times. Validator 1 poses `BadSignature` under both the old arithmetic and
the new one, so its treatment did not change, and its connection was closed
five times in `padbit-1` on its own bad signature. That is §45 and §47's
collateral loss — honest deliveries queued behind a refusal on a connection
the node closes — landing on this row rather than one of the N2 rows it
usually lands on. Recorded because the next person to see it should know it
has a precedent and a mechanism, and that it is not the padding bit.

Note that the churn went *down*, not up: `pin1447-1` had twenty assurance
closes with two validators posing `BadSignature`; `padbit-1` has thirteen,
five on the signature and eight on the padding bit. Whatever made the row
fire, it was not more connection resets.

## 76. The CE 132 broadcast defect, diagnosed: the node drops a ticket a closed connection cost it, and never tries again

**Status:** diagnosed 2026-12-15 from the 133 sessions already on disk. No
new run was needed and no row changed. The defect is the node's, it is
corroborated by the node's own log in 22 of the 25 runs that caught it, and
it occurs about twice as often as the rows report.

This is the harness's oldest live failure. It has been characterised since
§8 and never explained: a CE 132 broadcast reaches four of the five emulated
validators, which peer is short moves from run to run, and the failure moves
between two sibling rows — `n2_proxy_duty_forwarded` and
`n2_self_proxy_ce132_all_peers`. §73 and §74 both recorded it as open. The
two rows were the thing that made the diagnosis possible: one defect seen
from two angles is enough to tell which part is the signal.

### What the spec asks

`simple.md:305-337` is unusually emphatic. A Safrole ticket goes to its
proxy by CE 131, and "this proxy validator then sends the ticket to _all_
current validators" — the emphasis is the spec's own. The forwarding section
repeats it: "they should forward the ticket to all current validators",
"evenly spaced out from this point until half-way through the Safrole
lottery period".

It is worth saying what this is *not*, because the grid is right there in
the same document and would have excused the behaviour. `simple.md:182-190`
arranges validators in a grid, and UP 0 block announcement is opened only
between grid neighbours. CE 132 is not grid-scoped. Under tiny the NUT at
index 5 has grid neighbours {1, 3, 4}, and sure enough the harness opens UP
0 with exactly those three and not with 0 and 2 — which is correct, and was
a false lead until the grid arithmetic came out. The ticket broadcast has no
such licence. All current validators means all of them.

### The node says it itself

In `sessions/padbit-2`, `n2_proxy_duty_forwarded` failed with *reached
peer(s) [4, 3, 1, 2] and not [0]*. The node's own log, at the same instant:

```
WARN authoring  Ticket broadcast failure, communication error with peer
  eecgwpgwq3noky4ijm4jmvjtmuzv44qvigciusxakq5epnrfj2utb:
  Error opening stream: Not connected to the peer
```

That peer id is validator 0. Reading it took a detour worth recording,
because the obvious way fails silently: polkajam's peer-id text is base32
with the bits taken **least-significant first**, not RFC 4648. Decoded the
standard way every id in the log is a plausible-looking string that matches
no validator, which is the worst kind of wrong answer. With the real bit
order (`jam-std-common`'s `Text::new`, alphabet
`abcdefghijklmnopqrstuvwxyz234567`) the node's own id resolves to
`trivial(5)`, which is the NUT, and the warned peer resolves to validator 0
exactly.

Across all 133 sessions:

| | sessions |
|---|---|
| a CE 132 row failed | 25 |
| the node logged a ticket broadcast failure | 48 |
| both, naming the same validator | 22 |
| the node warned and every row passed | **26** |
| a row failed and the node was silent | 3 |

The 22 are an exact match, peer for peer. `n3n4-6` is the sharpest: the row
says the forward missed `[0, 1, 2]`, and the node logs a broadcast failure
to 0, to 1 and to 2. The harness is not mis-observing anything. The node
knows it failed to deliver, writes a warning, and carries on.

The 26 are the more useful number. **The defect happens about twice as often
as the rows catch it**, because a lost broadcast only fails a row if the
ticket it lost was one the rows were grading. Any claim about its frequency
built on the row failures alone understates it by half.

### Why the node thinks it is not connected

The connection is the node's own. The preferred initiator for a pair is
decided by `P(a, b)` on the two Ed25519 keys (`simple.md:70-80`), and on the
trivial keyset with the NUT at index 5 it gives the NUT validators 0, 1 and
2 to dial, and leaves 3 and 4 to dial in. The traces agree: on connections
to 0, 1 and 2 the node sends on client-parity QUIC streams, and on 3 and 4
on server-parity ones. The node dials exactly what it should.

So the sequence, in `padbit-2`, is the node's own doing from end to end:

- **t = 4.3s** The harness proxies a deliberately bad ticket. The node
  closes the *whole connection* to validator 0 — "Bad ticket: invalid
  ticket signature". That is §45, already known and already reported.
- **t = 7.7s** It closes it again, over "current node is not the proxy for
  the ticket".
- **t = 14.8s** A ticket broadcast falls due. The node is still not
  reconnected to validator 0 — seven seconds after a close it is itself
  responsible for repairing, since it is the preferred initiator for that
  pair. The stream cannot be opened. It logs the warning.
- **t ≈ 19s** The connection is back; the node's own `Net status` line goes
  from 4 peers to 5.
- **Never** The ticket is not re-sent. Four of the five tickets that run
  reached all five validators; the fifth reached four, and stayed that way
  for the remaining eight minutes of the run.

### What is actually chargeable

The close itself is §45 and is not new. What is new is the second half, and
it is a separate defect with a separate fix:

**A ticket broadcast that fails because a peer is momentarily unreachable is
abandoned after one attempt.** The spec does not ask for the broadcast to
be instantaneous; it asks for it to be spread out "until half-way through
the Safrole lottery period", which under tiny is minutes. There is both time
and obligation to try again. The node had the connection back within five
seconds and never used it for that ticket.

The two defects compose into the thing that matters: a node that drops a
whole connection on one bad ticket *and* does not retry what the drop cost
it will silently withhold tickets from a peer that sends it anything it
dislikes. Either behaviour alone is survivable. Together they lose data.

### Three things had been filed as one

The diagnosis separates them, and only the first is the above:

1. **One peer short, node warns.** 22 sessions. The defect described here.
2. **The node warns and no row fails.** 26 sessions. The same defect, not
   graded. The rows undercount it by half.
3. **The forward reached nobody and the node was silent.** `clock-1`,
   `probe-seed3`, `solicit-rotation-2` — the three row failures with no
   corroborating warning, and in each the row reports *reached peer(s) []*
   rather than four of five. The node did not fail to deliver the broadcast;
   it never attempted one. That is a different question — whether the duty
   was owed at all on that run — and it should not be filed under this
   finding. It is the open end of §76. **Answered 2026-12-15 in §77**: the
   node had been naming its reason all along, at a log level the harness
   dropped from the GP 0.8.1 re-pin onward.

### A dead end worth recording

Midway through, the connection topology looked inverted: `P(a, b)` says the
node should dial validators 0, 1 and 2, and the traces appeared to show it
dialling 3 and 4. If that had been true the N0 preferred-initiator rows
would have been passing against the very mistake they exist to catch, which
is the §6 shape and would have outranked this finding entirely.

It was not true. `trace.rs:21-26` defines the directions from the node's
side -- `Tx` is node to emulated peer, `Rx` is emulated peer to node -- and
they had been read the other way round. Every conclusion drawn from the
traces was inverted for about an hour, including a confident reading that
the node never gossiped on connections it accepted. Re-derived with the
directions the right way round, the topology matches `P(a, b)` exactly and
the N0 rows are sound.

The reason to write this down rather than quietly fix it: the inverted
reading was *coherent*. It explained the peer-index bias, it explained the
missing UP 0 streams, and it produced a tidier finding than the true one. A
trace field read backwards does not announce itself; it hands back a
consistent story about a different system. The check that caught it was
cheap and should have come first — read the definition of the field before
building on it.

## 77. §76's open end was a question the node had been answering all along, below the log threshold

**Status:** diagnosed and fixed 2026-12-15 (`sessions/fwd-drop-1`). §76 left
one thing open: three runs where `n2_proxy_duty_forwarded` reported *reached
peer(s) []* rather than four of five, with nothing in the node's log to
explain it. The answer is not that the node was silent. It is that the
harness had stopped listening.

### What the archive could and could not settle

Two things fell out of the archive before the run, and both are worth
keeping.

**Most unforwarded tickets are supposed to be unforwarded.** Every session in
the corpus has them, typically two of four or five, and they are the
harness's own fault tickets -- bad proofs, out-of-range attempt values,
tickets the NUT is not the proxy for. The node refuses them and the row
correctly excludes them. "Never forwarded" is not a signal by itself, and an
early count that treated it as one said every session was affected.

**The failing cases are not timing, connectivity or duplication.** Matching
every ticket by `(epoch, attempt, proof)` across the traces, `ce145-recv-1`
takes three graded tickets that arrive in one burst at t=2.3s and forwards
two of them at t=4.0s; `padbit-2` takes three that arrive at t=2.2s and
forwards all three at t=2.8s. Every forward in the corpus happens within
four to fifteen seconds of arrival, in runs lasting five to eight minutes,
so the window is never the explanation. Two tickets from the same peer in
the same burst go out fine, so the connection is not either. And `padbit-2`
forwards two attempt-3 tickets from different peers without complaint, so it
is not a duplicate-attempt rule.

What the archive could not settle is why. The node gave no reason.

### Why it gave no reason

It did give one. The harness threw it away.

polkajam names the reason it refuses a ticket -- `invalid ticket signature`,
`current node is not the proxy for the ticket`, `bad ticket attempt value 4`,
`received a ticket after the lottery period`. Until 2026-11-29 it said so at
WARN. From the GP 0.8.1 re-pin on 2026-11-30 it says so at DEBUG. The
harness launched the node at its default level, which keeps WARN and drops
DEBUG:

| session | date | ticket-refusal lines |
|---|---|---|
| `clock-1` | 2026-11-09 | 6, at WARN |
| `ce134-1` | 2026-11-20 | 6, at WARN |
| `solicit-rotation-2` | 2026-11-29 | 6, at WARN |
| `gp081-1` | 2026-11-30 | **none** |
| `ce145-1` | 2026-12-04 | **none** |
| `ce145-recv-1` | 2026-12-08 | **none** |
| `pin1445-1` | 2026-12-14 | **none** |
| `padbit-2` | 2026-12-15 | **none** |

The cutover is exact and it is the re-pin date. `sessions/fwd-drop-1`, run
with `authoring=debug`, gets all six lines back -- same messages, same
order, now tagged DEBUG.

So the three runs §76 could not explain are two different situations wearing
the same face. `clock-1` and `solicit-rotation-2` are from the WARN era and
their logs do carry refusal reasons. `probe-seed3` is from 2026-12-01, and
its log carries none because by then there were none to carry.

### The fix

The NUT is now launched under `info,authoring=debug` unless an operator sets
`RUST_LOG`, with an empty setting treated as unset. Three tests hold it:
the default keeps `authoring=debug`, an explicit setting wins, and an empty
one falls back.

The filter is set on the child process rather than written into the launch
command. `spawn_tagged` splits the command on whitespace and hands the first
token to `Command::new`, so there is no shell -- a `VAR=value` prefix would
have been taken as the program name and failed every launch. It was written
the wrong way first and caught by reading `spawn_tagged` rather than by the
build, which would have passed.

It does not reach the docker preset, where the variable needs `-e` to cross
the container boundary. Recorded rather than fixed, because the docker preset
has no run behind it yet.

### What the live run showed

`sessions/fwd-drop-1`, current pin, seed 11: **the `[]` shape did not
reproduce.** Both graded tickets forwarded to all five validators. That is
now ten runs since 2026-12-08 without it.

It did reproduce §76, on the other sibling row: `n2_self_proxy_ce132_all_peers`
failed with *did not reach peer(s) [3]*, and the node logged `Ticket
broadcast failure ... Not connected to the peer` naming validator 3. The
twenty-third exact corroboration, and the first from a run made after the
diagnosis was written.

### What is still open

Whether the `[]` shape still happens at all. It has not appeared in ten
runs, and the reason it was never explained is now fixed rather than the
shape itself. The next run that produces one will carry the node's own
answer in its log, which is the whole point -- the work here was to make the
question answerable the next time it is asked, not to force an answer out of
runs that cannot give one.

The general lesson is cheaper than the specific one. The harness grades what
the node does on the wire and reads its log only for corroboration, so a log
level is easy to treat as cosmetic. It is not: a node that explains itself
into a dropped stream is indistinguishable from a node that says nothing,
and the harness cannot tell those apart by watching the wire. **The node's
own account of its behaviour is evidence, and the level it is emitted at is
part of the harness's observational contract with it.** Worth a check
whenever the pin moves, alongside the published-crate diff that
`prepare-nut.sh` already makes.

## 78. Publishing the protocol instead of copying it, and the guard on the guard that was reporting the wrong culprit

**Status:** metadata, pins and guards landed 2026-12-16. Nothing is on
crates.io yet -- that is one command, below.

**The naming decision is settled, 2026-12-16 (§81).** The crate is
`jam-m2-oracle-proto`. Entries before that one name it `m2-oracle-proto`,
which is what it was called when they were written.

### Why publishing and not vendoring

§63 priced the second copy of `m2-oracle-proto` as a vendored one: a file
duplicated into polkajam's tree, with a repository boundary between the two
and no compiler checking they agree. Everything in that entry holds. What
changed is that a vendored copy turned out not to be the only way to have
two consumers.

The oracle depends on exactly one crate of ours. Its whole dependency list
is `m2-oracle-proto`, three polkajam crates and `jam-codec`, so if the
`m2-oracle` binary ever moves into polkajam's tree, this is the only thing
that would have to travel with it -- and a crate taken from a registry does
not travel. It is fetched, by both sides, from somewhere neither of them
owns.

That matters more than it sounds. The alternatives are all worse in a way
that is structural rather than inconvenient:

- a git dependency from polkajam to this repository makes the **graded**
  implementation's build depend on the **grader's** source tree, and needs
  our repository readable from their CI;
- vendoring gives two copies that drift, in a tree where we would not see
  the drift happen;
- moving the protocol crate into polkajam puts the wire format we grade
  against in the hands of the implementation we are grading.

A registry copy is the one arrangement where the protocol is downstream of
neither repository. It also preserves the thing §63 said vendoring would
cost: the codec probe's control condition is that one source is compiled in
both trees, and that is still true of a published crate.

### The ordering defect, which was not latent after all

§63 filed `ShapeProbe`'s blind spot -- it did not cover `PROBE_VALUES` or
`PROBE_CANARIES`, the codec probe's own inputs -- as "two lines, at
vendoring time". It is two lines plus an ordering change, and the ordering
is the part that was wrong.

`CodecProbe` compares what each side *did* with those constants, position by
position. That comparison only means anything if both sides were asked the
same question. The handshake asked the codec question first, so two copies
of the protocol whose constants had drifted would be refused by the codec
check, and the refusal looked like this -- the harness's own message, with
the check removed to produce it:

```
the oracle's codec and this build's do not agree -- encoding 16383: this
build writes bfff, the other writes bffe. They are separate cargo trees
...: compare `cargo tree -p jam-codec` here with the same in `oracle/`
```

The other side never encoded 16383. It encoded 16382, because its copy of
the constant said so. The message names `jam-codec`, which is innocent, and
sends whoever reads it to diff a dependency across two trees for a bug that
is not there.

Adding the constants to the shape probe is not enough on its own, because
the shape check ran *after* the codec check and would never have been
reached. Nor is simply swapping the two, which produces the same
misattribution pointing the other way: every other shape exemplar is encoded
with the codec, so a genuine codec divergence moves them too, and a shape
check that ran first would blame the protocol for a codec bug.

So the probe inputs are exemplified in a form the codec cannot touch --
fixed-width little-endian bytes rather than `Encode` -- and asked about
first, in their own check with its own message. Three questions in the order
that makes each one's answer worth reading:

1. do we agree on what to probe,
2. do our codecs agree,
3. do our protocols agree.

A test drives the first with a stand-in whose `PROBE_VALUES` moved by one,
asserts the refusal names `PROBE_VALUES`, and asserts it does **not** say
`jam-codec`. That second assertion is the whole change: without the
reordering the test fails with the message quoted above.

### What else had to be true

**The pin.** `jam-codec` was asked for by caret in four manifests across two
trees, which is the arrangement that let them resolve apart in §7 with every
conformance row green. It is now `=0.1.2`, declared once in the workspace
root and once in `oracle/Cargo.toml`, so the divergence is a resolver error
at build time rather than a handshake refusal at run time. `CodecProbe`
stays, because a pin is a statement about one build and the probe is a
question about two.

The one manifest that deliberately keeps the caret is `m2-oracle-proto`
itself. A published library that pinned `=` would force its own choice of
`jam-codec` on everyone downstream, which is exactly what we are asking
polkajam not to have to accept. The pin belongs in the binaries.

**The re-export.** `pub use codec` -- because a consumer cannot use
`Message` without the codec, and having to name `jam-codec` separately is
how a consumer ends up on a different version of it from the protocol they
are speaking. That is §7, one repository further out.

**The version bump.** `PROTOCOL_VERSION` went to 12 although no message
changed shape. A stale oracle now sends a handshake whose shape probe is
short, and without the bump that reports as a protocol drift between two
copies -- when what it is is an old binary. The version check says "rebuild
both from one checkout"; the shape check would send somebody looking for a
divergence between two copies that do not exist yet. It was caught by the
suite, which failed ten tests against the binary in `third_party/bin` until
it was rebuilt, each one naming the version it found.

**A test on the manifest.** §63's real warning was that the cheap option
closes quietly: if this crate ever acquires a path dependency or a polkajam
crate, nothing fails here, and the cost lands on whoever next tries to take
it. `tests/publishable.rs` asserts the dependency list against an explicit
allowlist and asserts nothing is reached by `path` or `git`. It reads the
manifest in both the form it has here and the form `cargo package` rewrites
it into, because the packaged crate ships that test and a panic there would
be the first thing a new consumer ran.

`cargo package` succeeds, and the normalised manifest it produces carries
the two crates.io dependencies and nothing else.

### What this does not do

It does not publish anything. That is `cargo publish` and a decision about
the name: `m2-oracle-proto` is generic for a global namespace, crates.io
names are permanent, and `jam-m2-oracle-proto` is the obvious alternative at
the cost of a rename through every `use` in two trees. Worth settling before
the command, not after.

It does not make the protocol a cross-implementation interface. Thirteen
places still reason in polkajam's terms -- `proxy_index` is documented as
"polkajam's rule", `DEV_BOOTSTRAP_SERVICE_ID` is a copy of the node's -- and
each needs classifying as spec-derived or polkajam-derived before anyone
builds an independent oracle against it. That audit is the next piece of
work and is useful on its own: the list of polkajam-derived messages is a
map of where "conformance" currently means "agrees with polkajam".

And it does not grade oracles. A second oracle without a suite to grade it
makes verdicts less trustworthy rather than more, because nothing then
distinguishes a wrong node from a wrong oracle -- §6's failure mode one
level up. The suite has to be written against the oracle that exists, before
the second one does, for the same reason §62's shape probe was written
before the copy it guards.

## 79. The protocol audited against the spec: less polkajam-shaped than its own comments said, and polkajam-shaped in a place they did not mention

**Status:** audit complete 2026-12-16. Two doc comments corrected in the
same commit. No wire change, no `PROTOCOL_VERSION` bump: what moved is what
the file claims about itself.

**Three of the four blockers below are closed (§80), 2026-12-16.** The names
in this entry are the names at the time of the audit: `Open.spec_path` now
carries the spec's bytes and `PeerInfo.polkajam_revision` is
`PeerInfo.engine_revision`. `DevSpec` still exists and is still polkajam's,
but no run asks it.

**The fourth is decided, 2026-12-17: `AssignmentView` is kept (§83).** Not
because the audit's objection stood -- it did not; the two views are one
rule, and the premise that polkajam computes the assignment two ways was
wrong. They differ only through the genesis epoch, and only because the
engine seeds its cached epoch info a position early. The enum stays while
that is true of the engine, because the harness grades the node that
exists: in epoch 0 the node acts on the cached value, and a row that aims
with the epoch view is matching it. The decision is dated rather than
permanent, and `oracle/tests/socket_it.rs` fails the day epoch 0 starts
agreeing, which is the day the enum can go. With that, every blocker this
audit raised is closed.

### The question

§78 made `m2-oracle-proto` publishable and said what it did not do: make the
protocol a cross-implementation interface. This is that. One question, asked
of each of the 56 `Message` variants and of the shared rules beside them:

> If another team implemented an oracle from the graypaper and JAMNP-S
> alone, with no access to polkajam, could they answer this?

Three answers:

- **Spec-derived.** The quantity and its shape come from the graypaper or
  JAMNP-S. Any conformant implementation answers the same, and a second
  oracle can be written from the documents.
- **polkajam-derived.** The message exists, or has the semantics it has,
  because of how polkajam works. A second oracle either cannot answer it or
  would answer differently without being wrong.
- **Harness-derived.** Neither. It exists because of how *this* harness
  drives a run -- sessions, a virtual clock, cost control. A second oracle
  must implement it to be usable, but nothing in it is a conformance claim.

### What the audit found first: the labels were wrong

Three rules in the file are flagged as things the harness must take from the
engine rather than compute. Two of them are in JAMNP-S verbatim.

**`proxy_index`.** Its doc comment read "polkajam's rule: the big-endian
last four bytes of the ticket id, modulo the validator count". JAMNP-S, CE
131/132:

> The index of the proxy validator for a ticket is determined by
> interpreting the last 4 bytes of the ticket's VRF output as a big-endian
> unsigned integer, modulo the number of validators.

Which is the function, to the byte range and the endianness.

**The shard index.** `ShardIndicesFor`'s doc said a validator's shard index
"is rotated by core -- and `jam-node` marks both halves of the rotation
*critical to consensus* in those words", with no mention that the rotation is
written down. JAMNP-S, under "Shard assignment":

```math
i = (cR + v) \bmod V
```

and `jam-node`'s `our_shard_index` is `(core_index * recovery_threshold +
our_val_index) % num_vals`, which is that expression with the names changed.
polkajam is implementing the spec, and the comment described it as polkajam's
own.

**Why this is worth a finding rather than a typo.** The label is the
instruction. A second implementer reading "polkajam's rule" goes and reads
polkajam, and arrives at the right answer by the wrong route -- which holds
only until polkajam changes and is unfalsifiable in the meantime, because
their oracle and ours agree by construction. Told the rule is the spec's,
they read the spec, and a disagreement between the two oracles then means
something.

The *advice* in the shard-index comment survives, for a reason that is not
provenance: the harness must not hold a second copy of a consensus quantity,
whatever its source, because a run would then grade a node against our
arithmetic rather than against the engine's. That is §64's lesson and it is
unchanged. Only the claim about where the rule comes from was false.

### What is actually polkajam-derived

Five whole messages, four fields, one constant and one type.

| | What makes it polkajam's |
|---|---|
| `CoreAssignment(30)`, via `AssignmentView` | The graypaper has one rule. `Storage` is it. `Epoch` exists because polkajam caches the assignment in an `EpochInfo` built from an epoch mark, and a polkajam guarantor choosing peers reads the cache rather than the state. |
| `DevSpec(45)` / `DevSpecIs(46)` | The dev genesis is built around polkajam's bootstrap-service blob, which lives inside the node crate. There is no spec answer to this question. |
| `EpochProbe(32)` / `EpochProbed(33)` | `cached_index`, `EpochInfo`, the cached entropy: polkajam internals throughout. Already marked as the one message expected to be deleted. |
| `PeerInfo(0).polkajam_revision` | A second oracle has no polkajam revision to report. |
| `Imported(41).error`, `ShardChecked(50).detail` | "In the engine's words". |
| `BuildPackage(26).authorized` | `false` builds against `Authorizer::any()`, whose code hash is zero -- polkajam's way of posing an unauthorized package. |
| `DEV_BOOTSTRAP_SERVICE_ID` | A copy of `jam_node::DEV_BOOTSTRAP_SERVICE_ID`, and says so. |

`EngagedCores(61)` is a near miss worth naming: the quantity -- which cores
carry a report awaiting availability -- is chain state and spec-derived, but
the doc justifies asking it by naming `yolo_availability`, which is what the
engine happens to call the check. The answer is the spec's; only the
argument for asking is polkajam's.

**The two error-text fields were checked rather than assumed.** No lane
grades on them. Every `contains(...)` over engine or node wording in the
scenario crates sits inside a `mod tests` -- `dsl.rs:722`, `n1.rs:683`,
`n2.rs:2165`, `n3.rs:2123`, `n7.rs:790` -- and each one is a test asserting
that the row *quotes* a reason its own fixture supplied. Nothing on a
production path branches on the words. So `error` and `detail` are reporting,
not grading, and a second oracle phrasing its refusals differently costs a
reader clarity rather than costing a row its verdict.

### The tally

Of 56 variants: **43 spec-derived** (4 of them carrying one polkajam-derived
field), **8 harness-derived** -- `Open`, `Opened`, `Close`, `ChainBlocks`,
`Blocks`, `Done`, `Error`, `OracleFault` -- and **5 polkajam-derived**.

Of the shared items: `proxy_index`, `WireState`, `WireItem` and `WireTicket`
are spec-derived; `PROTOCOL_VERSION` and `MAX_MESSAGE_SIZE` are ours;
`DEV_BOOTSTRAP_SERVICE_ID` and `AssignmentView` are polkajam's.

This is a better result than the premise expected. The worry behind the audit
was that the protocol had absorbed polkajam's answers diffusely, so that
"implementable from the spec" would turn out to be a rewrite. It has not. The
coupling is concentrated in four places, three of which are already isolated
and one of which is already marked for deletion.

### What blocks a second oracle today

Four things, and they are the work item this audit produces:

1. **`DevSpec` / `DevSpecIs`.** The hard one. A second oracle cannot produce
   the dev genesis because it does not have polkajam's bootstrap service.
   The fix is probably to stop asking: let the harness take the genesis from
   a spec file it already holds, and let the oracle's answer be optional.
2. **`Open.spec_path`.** A filesystem path, which assumes the oracle and the
   harness share a machine. Sending the spec's bytes instead would cost one
   copy of a small file per run and remove the assumption.
3. **`PeerInfo.polkajam_revision`.** Wants renaming to something an
   implementation-agnostic oracle can fill -- what it is for is "which build
   of the reference engine", and only this harness's pin check cares that the
   answer is a git revision.
4. **`AssignmentView::Epoch`.** The one with no spec answer. It does not
   block an oracle that declines to implement it; it blocks the rows that use
   it from meaning anything against a non-polkajam reference.

### What this says about "conformance"

The standing caveat on every verdict is that the reference engine is
polkajam, so "conformant" partly means "agrees with polkajam". This audit
puts a boundary around that sentence.

For 43 of 56 messages it is not true: the harness asks polkajam for a
quantity the spec defines, and a second oracle would be expected to agree.
The place where the harness genuinely grades against polkajam's *behaviour*
rather than against JAM is `core_for_in_epoch` and `guarantors_for_in_epoch`
-- the epoch view, used to decide which core a submission is aimed at and
who a package is shared with. A node that cached the assignment differently
from polkajam would be aimed at wrongly, and the row would report the node.

That is one named thing instead of a diffuse worry, which is what the audit
was for. It is also the first thing a second oracle would disagree with us
about, and the disagreement would be worth having.

## 80. Three of the audit's four blockers, closed -- and a reply that was not a function of its question

**Status:** done 2026-12-16. `PROTOCOL_VERSION` 12 -> 13. The fourth
blocker, `AssignmentView::Epoch`, is untouched: it is a decision, not a
rename, and §79 says why.

### What was blocking what

§79 ended with four things that stop somebody writing an oracle that is not
polkajam. Three are mechanical. They are done, and this is what each cost.

**`Open` carries the spec, not a path to it.** The field was
`spec_path: String` and the oracle opened the file. That said, in the
protocol, that the two processes share a filesystem -- which they do today,
and which nothing about the arrangement requires. It also meant the harness
could not distinguish its oracle from one that read a *different* file at
that path, which is a thing paths do.

It is now `spec: Vec<u8>`, the bytes `m2-reference` reads from the file it
just wrote. polkajam already had the reader for it:
`ChainSpec::parse_and_apply_parameters(&str)` is what
`load_from_file_and_apply_parameters` calls once it has read the file, so the
oracle lost a line rather than gaining one. The cost is one copy of ~290 KB
per run, once, at open.

A file is still written, because the node under test is a process that reads
one. What changed is that the oracle's copy is the bytes the harness holds
rather than a second read of the same name.

**`polkajam_revision` is `engine_revision`.** The field is how the harness
refuses an oracle built from something other than the revision it pinned. A
second oracle has no polkajam revision, so the only thing it could put there
is nothing, and a field that one implementation can only leave empty is a
field that has stopped meaning anything. Renamed, documented as free-form,
and the pin check is unchanged: it compares the string with the one it was
configured with, and for the polkajam oracle that string is a git revision
because that is what identifies a polkajam build.

This one does not change the encoding at all -- a `String` is a `String` --
which is why it is in the version bump rather than merely beside it. Two
builds either side of this rename agree on every byte on the wire and
disagree about what the bytes are for, and that is exactly the failure
`PROTOCOL_VERSION` exists to turn into a refusal.

**`DevSpec` is off the run path.** The hard one, and the one §79 called a
genuine dependency: the dev genesis is built around polkajam's
bootstrap-service blob, which lives inside the node crate, and every run
asked the oracle for it before it had done anything else. An oracle that
could not answer could not be used at all.

The answer is now a file in this tree -- `crates/m2-runner/dev-genesis.bin`,
the encoded `DevSpecIs`, about 140 KB -- written by a new
`m2-oracle --dev-genesis <path>`, which calls the same handler that answers
the message so the file cannot drift from the answer by being produced a
second way. `spec::tiny_spec` decodes it and patches it exactly as it patched
the reply.

The dependency has not gone away; nothing could make it go away, because the
blob is polkajam's. It has moved from every run to the moment somebody
re-pins polkajam, which is the only moment it can change. Two things check
that it moved and nobody noticed: a test that asks a live oracle and compares
the bytes, and `prepare-nut.sh`, which does the same immediately after
building the oracle -- the step a re-pin goes through. A stale copy fails
there, a second after the build, instead of surfacing as a genesis-hash
mismatch in every run and a search for the cause.

The base port the question is asked with moved into the protocol crate and
into the shape probe, because it is now part of what a stored answer is an
answer *to*: a copy generated under one port and compared against an oracle
asked with another would differ, and would differ for a reason that is not
the one the check is looking for.

A side effect worth naming: fourteen of `spec.rs`'s own unit tests used to
spawn an oracle to build a spec they then patched and threw away. They now
need no oracle at all.

### The thing that was not in the plan

The fixture could not be compared with the oracle's answer, because the
oracle's answer was not a function of the question. First attempt: same
length, different bytes.

`ChainSpec::build_storage` returns a `HashMap`, and `DevSpec` collected its
pairs in iteration order. Two calls, one process, one revision, one base
port -- and the reply's bytes differed. Nothing had ever noticed, because
nothing had ever compared two replies: the runner drops them straight into a
`BTreeMap`, where order is discarded on arrival.

It is sorted now, and documented as part of the answer. The general shape is
worth keeping: *a reply nobody compares can be nondeterministic for years
without costing anything, and the first thing that compares it pays the whole
bill at once*. The same would be true of any other message here whose
payload comes out of a hash map, and the fix is the same -- sort at the
source, not at the one call site that happens to care.

### What is left

`AssignmentView::Epoch`, which §79 already set out: polkajam caches the core
assignment and a polkajam guarantor reads the cache rather than the state, so
rows that aim submissions with the cached view would report a node that
derived the assignment the graypaper's way. There is no spec answer to copy
and no rename that helps. It stays open, documented in `IMPLEMENTORS.md` §9
where a team holding a failed row would find it.

Three down is not "a second oracle is now possible" -- the oracle conformance
suite does not exist yet, and without it "behaves like ours" has no answer
but comparing behaviour in production. It is that the protocol no longer
*requires* polkajam at the three places where it did so for no reason.

## 81. The protocol crate took the name it will have forever

**Status:** done 2026-12-16. A rename and nothing else: no behaviour, no
wire change, no `PROTOCOL_VERSION` move. Still not published.

§78 left `cargo publish` blocked on one question it declined to answer:
whether `m2-oracle-proto` is a name worth having on crates.io. It is not.

The registry is one flat global namespace and the names in it are
permanent -- a published name cannot be taken back, only abandoned, and an
abandoned one stays reserved. `m2-oracle-proto` names nothing a stranger
could place: not which M2, not which oracle, not whose protocol. Somebody
arriving from a search rather than from this repository would have to open
it to find out what it is for, and the ecosystem this crate belongs to
already answers that in a prefix. Every crates.io crate this harness takes
from the JAM ecosystem is prefixed -- `jam-codec`, `jam-types`,
`jam-std-common`, `jam-bootstrap-service-common` -- so the convention
existed and we were simply not following it in the one place where we were
the ones publishing.

`jam-m2-oracle-proto` was free when the rename was made. Checking that was
the only part of this with a wrong answer available.

### The thing that was actually decided

Not the name. Whether our source should read the way a stranger's does.

A `package = "jam-m2-oracle-proto"` line in each of the three dependent
manifests would have kept every `use m2_oracle_proto::` where it was: cargo
supports exactly this, it is three lines, and the diff would have been
about twenty files smaller. It was rejected.

The crate exists to be taken by a tree that is not this one. Code in that
tree will say `jam_m2_oracle_proto::`, because that is what they will have
typed into their manifest. Had we aliased, our own code would have been the
one place in the world reading differently from the published name -- and
the examples somebody copies out of this repository would not have compiled
in theirs. An alias is worth having when a long name is imposed on you.
This one we chose, and a name you chose and then hide is a name you should
not have chosen.

### What it cost, measured

65 `use` sites and qualified paths across the two trees, 27 mentions in the
docs, five manifest entries, and the directory, which moved with `git mv` so
the history follows. Both trees build, both test suites pass, and
`cargo package` produces `jam-m2-oracle-proto-0.1.0.crate`.

Two things a mechanical rename does not catch, both found by grepping for
the old name afterwards rather than by any test. A crate has two spellings
-- `jam-m2-oracle-proto` in manifests and prose, `jam_m2_oracle_proto` in
`use` lines -- and a sed for one does not touch the other. Four hyphenated
mentions were left behind *inside Rust files*, where only the underscore
sed had run: a module doc and two of the handshake's refusal messages,
which would have told a reader to go and look at a crate that no longer
exists. The ASCII architecture diagram in `DESIGN.md` also lost its
alignment, because the name is four characters longer than the box drawn
around it.

Mentions in `findings.md` were left alone on purpose. Entries up to §80
were written when the crate was called `m2-oracle-proto`, and that is what
they say; §78 carries a pointer here. The same discipline as §79's field
names: a finding records what was true when it was found, and a search that
turns up the old name should land on the entry that explains it rather than
on nothing.

## 82. A pin declared in one place, restated in two others, and one of the restatements had gone wrong

**Status:** pin moved to polkajam `59f84d643` on 2026-12-16.

The move itself was the cheapest kind. `c14dc9449` to `59f84d643` is a
single upstream commit, polkajam#1333, and its whole diff is fourteen files
under `crates/corevm-*`. It touches none of the four polkajam crates this
harness or the oracle compiles against, and none of the three files
`polkajam.pin` records a deviation for. `check_published_crates` found the
same three deviations and no fourth.

This was the first re-pin since `dev-genesis.bin` was checked in (§80), so
it is the first time `scripts/prepare-nut.sh` compared the fixture against
a freshly built oracle for real rather than against the oracle that had
just produced it. The fixture was byte-identical, all 146,715 of them.
Worth saying precisely what that establishes: it establishes that the check
runs and does not fire spuriously. It does not establish that the check
would catch a changed genesis, because this re-pin could not have changed
one -- the bootstrap blob's inputs are not in the diff. The first re-pin
that touches `jam-bootstrap-service-common` is the one that tests the
check, and that test will arrive unannounced.

### The finding

Grepping for the outgoing revision before editing anything is a habit, not
a procedure, and this time it paid. The hits fell into three groups, and
only the first was expected.

The declarations: `polkajam.pin` line 14, three `rev =` values in
`oracle/Cargo.toml`, and eight lines of `oracle/Cargo.lock` that cargo
rewrites on its own. These are what the build reads.

The records: five mentions across `M2-status.md`, `README.md` and this
file, each of them a dated statement about a run that happened at
`c14dc9449`. They keep that revision. Same discipline as §79's field names
and §81's crate name -- a record says what was true when it was written,
and moving the revision in it would be falsifying a result rather than
updating a pointer.

And then the third group, which should not exist. `README.md` line 590
read: "**The pin is on upstream main.** `polkajam.pin` declares it and
nothing else does: polkajam `c14dc9449` ... as of 2026-12-15." A sentence
that asserts nothing else states the pin, in the course of being something
else that states the pin. It is not a declaration -- nothing resolves it,
nothing builds from it -- but it is a claim that can be false, and it goes
stale on exactly the occasions when somebody is least likely to reread the
README.

`scripts/prepare-nut.sh` was worse, because its copy had already gone
wrong. Its header said the revision "is read from oracle/Cargo.toml rather
than repeated here", and explained at some length why the oracle's manifest
was the right home for it. That was true until §60 and §61 moved the pin
into `polkajam.pin`. The code fifteen lines below reads `polkajam.pin`, and
a second comment block immediately above that code explains why the pin
could not live in a manifest at all. So the file carried both stories, the
dead one first, and a reader starting at the top of the file got the wrong
answer to the only question the file exists to settle.

Nothing failed. Nothing could have failed: comments do not run, and the
README is not an input. That is the point. "The pin is declared in one
place" is a property of the build, and the build does have one source.
Prose has as many sources as somebody typed, none of them checked, and the
cost of each one is paid by whoever next believes it.

Both are corrected here, and the README's copy is now checked.
`scripts/prepare-nut.sh` greps the paragraph beginning "The pin is on
upstream main" for the short revision and fails the re-pin if it is not
there, or if the paragraph has been reworded out from under the check.
Pointed at the README as it stood this morning it fires, which is the only
evidence about a check worth having: this re-pin is the one it would have
caught.

The script's own header is not protected the same way and cannot easily be.
A comment describing where a value lives has nothing mechanical to compare
itself against, which is why it could drift for two sections' worth of
changes without anything noticing. What it has instead is proximity: it now
sits fifteen lines above the code that reads `polkajam.pin`, saying what
that code says. Two statements that disagree are harder to leave alone when
a reader meets them together.

## 83. The two assignment views are one rule, and the genesis epoch is where the cache is wrong

**Status:** measured 2026-12-17 at polkajam `59f84d643`. Not reported
upstream; see the open end.

§79 called `AssignmentView::Epoch` the most polkajam-shaped thing in the
protocol, on the reading that polkajam computes the core assignment two
different ways and the harness has to model both. That reading is wrong.
**It is one rule:** both views end in the same
`CoreAssignments::new(entropy, slot, val_count)` with the same slot, and the
entropy indices match one for one -- the head's epoch takes entry 2 on both
paths, the next epoch's entry 1, the previous epoch's entry 3
(`chain/mod.rs:630`, `:636`, `:644` against `storage/misc_stuff.rs:175`).

**What is wrong is narrower, and real.** For the whole of epoch 0 on a chain
started from genesis, `EpochInfo::core_assignments` and
`Storage::core_assignments_for` return different core-to-validator tables
for the same slot: eleven of thirty-six slots measured, all of them before
the first epoch boundary. The cached current-epoch entropy equals the live
buffer's entry 1 while the storage rule reads entry 2. At the boundary the
buffer rotates entry 1 into entry 2 and the cache becomes correct by
accident rather than by being refreshed.

Three readings of that were measured and killed before the right one: that
finality lag across a boundary explains it, the cache being written only in
the finalization path while `Storage` resolves to the best block
(`authoring/harness.rs:497`) -- false, the views agree on every slot where
the cache is an epoch behind; that it is our own artefact, epoch 0 being
where this repository substitutes for the node's finality worker (§1) --
false, `oracle/tests/epoch_seeding_it.rs` drives the engine under no
finality policy, under polkajam's own `dummy_run` and under the oracle's,
and all three diverge through epoch 0 by twelve, eleven and eleven slots;
and that the first block
rotates the buffer under a correctly seeded cache -- false, at genesis and
before any block, entry 1 and the cached value are both `ee15` while entry 2
is `bb30`. The cache is seeded one position off, not rotated out from under.

### Where the seeding goes wrong

The authoring harness is not implicated: the same result comes out of
`JamChain::new` called exactly as `node/mod.rs:299` calls it, with
`test_spec` rather than the dev spec. Calling the two seeding functions
directly settles which half is at fault --

    eta1=ee15  eta2=bb30  eta3=e88b
    cached   current=ee15  next=ee15
    seeding  current=bb30  next=ee15   <- load_*_epoch_info, called directly

-- so the seeding is right and the promotion overwrites it. `insert_block`
fills in a genesis epoch mark's unset validator fields from the Safrole
waiting validators (`chain/mod.rs:1387-1405`), which gives the commit a
`next_epoch_info` carrying the mark's entropy, entry 1 (`state_db.rs:893`,
`chainspec.rs:401`). `load_epoch_info` then seeds correctly at `:590` and
`finalize_block` promotes at `:591`, one line later. Both land on entry 1.

Genesis is not a transition. It starts epoch 0 rather than moving into it,
so there is no previous epoch to promote out of, and the step runs once too
often. The earlier reading missed that by stopping at
`next_epoch_validators: None`, passed literally at `chain/mod.rs:580`, and
never asking what `insert_block` does with `None` -- which is why the probe
that called both seeding functions side by side is what cracked it.

### The stored record is wrong too, and that one does not heal

Before rotating, the promotion writes the pre-promotion `next_epoch_info`
under the finalized block's own epoch index. At a real transition that is
right: entering epoch N, the cached next is epoch N's info. At genesis the
index is 0 while the cached next describes epoch 1, so epoch 1's info is
filed under epoch 0. Read straight from the DB, past the in-memory
short-circuit in `JamChain::epoch`, the record for epoch 0 holds entry 1 and
the record for epoch 1 is absent; walking into epoch 2 does not change it,
because a stored record does not rotate the way the live buffer does.

That inverts which symptom matters. The in-memory disagreement this entry
started from is transient and heals at the first boundary. The stored one is
permanent: for the life of the chain, asking what the assignment was in
epoch 0 answers with epoch 1's.

### Which callers the stored record reaches

The guarantor paths are the protected ones. `validated_guarantee` and
`validator` both reach epoch info through `active_epoch`, which rejects any
index outside `(c - 1, c, c + 1]` -- so epoch 0 is never served to them from
the DB, and they are exposed to the transient error during epoch 0 and to
nothing after it.

The caller that reads the stored record *and* uses the entropy is
availability recovery (`availability/recovery/mod.rs:748`). It derives the
epoch from the package's own `guarantee_slot`, so an epoch-0 package means
`chain.epoch(0)`, and feeds the result to `core_assignments` to decide which
validators to ask for shards. No bound on how old the package is. Two other
callers are reached and do not care: `resolve_block_availability` takes only
`val_count()`, and the preimage gossip helper is driven from
`net_next_epoch - 2`.

So §79 spent its worry on the guarantor, which the index guard protects,
and the exposure is in a recovery path nobody would have thought to look at.

Retention does not make it moot. Availability info is kept for
`availability_data_expiration() + availability_timeout()`, and the first
term is `28 * 24 * 60 * 60 / slot_period_sec()` -- 403,200 slots, a
wall-clock constant rather than a tiny override. Measured: 403,205 slots,
which is 33,600 epochs under tiny and 672 under full. `chain.epoch(0)`
starts answering from the stored record after two epochs, so the window in
which an epoch-0 package can be asked about and answered wrongly is the
whole retention period bar its first two epochs.

### The open end

What is still not established is that a recovery is actually triggered for
such a package in a running network. The value is wrong, the caller reads
it, and nothing expires it in time; whether anything asks is the one link
left, and the upstream draft asserts the disagreement and stops there. The
three plausible next sentences killed above are the argument for that
discipline.

The bound worth stating is epoch 0 *from genesis* -- twelve slots under
tiny, an hour under full parameters. A node that joins by syncing seeds its
cache from the synced head, which is past the boundary, so this is a
new-network and dev-network condition rather than a standing one.

For the protocol decision §79 left open: if this is a defect and it is
fixed, the two views agree everywhere and `AssignmentView` stops needing two
variants, and the last audit blocker closes by deletion rather than by being
lived with. `socket_it.rs` asserts in both directions -- no disagreement
after epoch 0, and at least one inside it -- so the day epoch 0 starts
agreeing, a test says so and names the consequence.

## 84. The conformance suite's first run disagreed with the oracle, and the suite was wrong

**Status:** suite written 2026-12-17, 20 checks, the oracle passes all of
them. The protocol's own wording is what changed.

`crates/m2-oracle-conformance` says what an oracle speaking this protocol
has to do, as checks that run against any binary. It exists now rather than
later for one reason: there is still only one oracle. A suite written after
a second arrives is a suite written by looking at what two implementations
happen to do, and the places they happen to agree are exactly the places
nobody will think to write down.

The design constraint is the dependency list, which is `jam-m2-oracle-proto`
and nothing else. The suite *cannot* link the engine, so it cannot ask
polkajam what the right answer is, so every check it makes is one another
implementation could also pass. A test asserts the manifest stays that way,
because the mistake it prevents is reasonable, invisible in review, and
fatal: reach for the engine once to settle a hard case and the suite
quietly becomes a test of polkajam.

### What it checks, and what it refuses to

Framing, the handshake's three questions, session lifetime, the line
between a caller's bug and the oracle falling over, that a reply is a
function of its request (§80's lesson, generalised into a check), and that
answers describing one thing agree with each other -- an assignment naming
validators the session has, no validator holding two cores at one slot,
engaged cores the assignment knows, a fresh session's head at the genesis
its open reported.

It deliberately does not check whether any answer is *right*. Knowing a
core assignment is correct means computing it another way, which means an
engine. The suite asks whether answers are well-formed, self-consistent and
stable, and leaves the arithmetic to the harness, which has a node to
compare against.

### The first run

Seventeen of twenty passed. The three failures were one disagreement in
three places: the suite required `Error` for a session that was never
opened, a spec that would not parse, and a request on a closed session; the
oracle answered `OracleFault` to all three.

The suite was wrong, and the oracle had already written down why. Its test
`a_missing_session_is_a_fault_not_an_error` says a request the oracle has
no session for is "its own fault to report, not the node's", and the
harness end agrees in code: `OracleFault` becomes a hard `ChainError` while
an `Error` is returned as an ordinary reply, "the engine refusing
something, which is an answer". A lane turns that answer into a row's
verdict. So an `Error` for a bad session identifier would publish a finding
against a node that did nothing.

The defect was in the protocol's wording, which is where an implementer
would look and where neither of those two explanations lives. `Error` was
documented as "the oracle's verdict that something it was given was
invalid" -- and a session id that was never opened *is* something it was
given and *is* invalid, so the suite's reading was the natural one. The
operational rule is narrower and is now written in the enum: `Error` is the
engine's verdict on something **the node under test produced**, and is
evidence about the node; `OracleFault` is everything else that went wrong,
including the caller's own bugs, and is evidence about nothing.

That is the whole return on writing the suite early. The first independent
reading of the protocol found a sentence that reads correctly, matches both
implementations' behaviour nowhere it matters, and would have sent a second
implementer straight into publishing false findings. No wire change, no
version bump: what moved is what the file claims about itself, which is the
same shape as §79.

## 85. The oracle takes the protocol from crates.io, and the bytes are checked

**Status:** `jam-m2-oracle-proto` 0.1.0 published 2026-12-17.
`oracle/Cargo.toml` pins `=0.1.0` from the registry instead of
`../crates/jam-m2-oracle-proto`.

This is what the crate was published for. The oracle is meant to leave this
repository, into polkajam's tree or somebody else's, and a relative path
into a sibling directory is the tie that makes leaving a rewrite rather than
a move. Taking it from the registry is the one arrangement where neither
repository owns the copy, and being its first consumer is how we find out
whether that works. It does: the oracle builds and its 21 tests pass against
the published crate.

The pin is `=`, like `jam-codec`'s and for the same reason (§7). The two
trees speak to each other over this crate, and a resolver free to pick
different versions on the two sides of one socket is the failure that pin
exists to prevent.

### What it costs, and the guard that pays for it

Editing `crates/jam-m2-oracle-proto` no longer changes what the oracle
compiles against. A protocol change is now publish-then-bump rather than
edit-and-build, and in between, the harness speaks the local crate while the
oracle speaks the published one.

The handshake does not close that gap. `ShapeProbe` and `CodecProbe` catch a
*shape* change, which is what they are for; they do not catch a change in
what a message means, and they cannot catch a variant one side will simply
never send. This is §6 in our own code -- the version is not the guarantee,
the bytes are -- so `scripts/prepare-nut.sh` now diffs the registry copy the
oracle built against the source in `crates/` and refuses if they differ.
Checked by provoking it: it passes today, fires on a local edit, and fires
on a version nobody published.

The three harness crates that use the protocol keep their path dependency.
They are workspace members beside the source, and pointing them at the
registry would mean an edit to the protocol had no effect on the harness
until a publish, which is friction bought for nothing: they ship together
anyway. The asymmetry is the point -- the tree that is leaving takes the
registry copy, the tree that stays does not.

## 86. The oracle left for polkajam, and the panic it was catching turned out to be the right way to fail

**Status:** polkajam PR #1452, open as of 2026-12-21, eight commits on
`jv-m2-oracle` over polkajam `59f84d643`. The oracle is
`crates/polkajam-m2-oracle` there, a workspace member. `oracle/` still stands
in this tree and still builds; nothing here has switched over yet.

§85 published the protocol so that the oracle could leave. This is the
leaving. It went in as a workspace member rather than as the excluded
directory with its own `Cargo.lock` that it had been, and the crate took the
name `polkajam-m2-oracle` -- the name whoever unpacks a release tarball will
see.

### The exclusion existed for panics, and aborting was the better answer

The crate was excluded from polkajam's workspace for one reason. The root
profiles set `panic = "abort"` for both `dev` and `release`, and the oracle
caught panics per request and turned them into an `OracleFault`, because
`hazmat` says they are possible: "Logic may easily panic and interfaces may
change at any time", `crates/node/src/lib.rs:28`, the only place in that tree
that says so.

Both ways of keeping the catching were tried in a throwaway workspace rather
than argued about. A `panic` key in a `[profile.*.package.*]` override is a
hard manifest error, so the oracle cannot opt out one package at a time. A
custom profile inheriting `dev` can set `panic = "unwind"`, so that route
does exist.

What the experiment turned up is the reason to write any of this down: under
`panic = "abort"`, a unit test calling `catch_unwind` still passes, because
libtest forces unwinding for its own harness. The binary spawned by an
integration test aborts instead -- `SIGABRT`, wait status 6. A half-finished
migration therefore leaves a green test asserting a property the shipped
binary does not have.

The catching was deleted instead, along with the test that asserted it.
Aborting is the more correct behaviour and not merely the cheaper one: a
caught `hazmat` panic means answering from state that unwound part-way
through a mutation, and a wrong reference answer is indistinguishable, in a
report, from a node that misbehaved. Dying hands the client a closed
connection, which this harness already reads as
`ChainError::Oracle("the oracle closed the connection")` and fails the
scenario with -- a loud failure in the one place it cannot be mistaken for a
verdict about the node.

The cost looks like nothing. No oracle panic appears in any graded run: zero
across 134 session reports and all four transcripts, and the only panic in
the oracle's source was an assertion in its own unit test. That evidence is
weaker than it sounds, because sessions persist the node's logs rather than
the oracle's. What makes it hold is structural -- `ChainError::Oracle` fails
a scenario rather than producing a clean report, so a panicking oracle could
not have passed unnoticed.

### A build may not say which build it is

The crate first identified itself with a `build.rs` that read git `HEAD` into
`ORACLE_POLKAJAM_REV`. Review objected on two grounds: build scripts poking
at git, and a mechanism specific to one binary where a uniform one would do.
Both were fair and both were taken. The build script is gone, and the tag now
arrives as `POLKAJAM_DIST_TAG`, set by `scripts/build-dist.sh` on the one
cargo invocation that builds every dist binary and read with `option_env!`,
falling back to the crate version -- a plain environment variable any other
binary can read the same way.

The third part of the review was that the graypaper and protocol versions
ought to be all the oracle reports. That one does not survive contact with
polkajam's own history. Between `1e11eedfc` ("GP 0.8.1") and `59f84d643`, the
revision this tree pins today, there are 11 commits, every one of them
reporting `GP_VERSION = "0.8.1"`, and at least four change what the engine
answers: #1447 (the CE 146 work-package size limit), #1441 (rejecting an
assurance bitfield with a bit set past the last core), #1446 (the SR lookup
dictionary for directly sent bundles) and #1440 (ark-vrf 0.7.0). A report
saying only "graded against gp0.8.1" names a dozen different engines.

So the string got both halves, `<tag>+gp<graypaper>`, and `--version` prints
the tag, the graypaper version and the protocol number as three lines on
stdout -- readable before a run rather than out of a handshake in the middle
of one. The published protocol documents `engine_revision` as free-form
(`jam-m2-oracle-proto` 0.1.0, `src/lib.rs:840-849`), so none of this needs a
protocol bump.

None of it pins the build either, and the record should say so plainly: a
nightly tag covers a day of commits, and a string a process prints about
itself is the weakest evidence in the room. What pins a run is the sha256 of
the binary the harness was handed, recorded beside the result. That is this
tree's job, and it needs nothing from polkajam.

### What the move gave up

§85 recorded the protocol pin as `=0.1.0`, "like `jam-codec`'s and for the
same reason (§7)". The polkajam copy is `0.1.0`, caret, after review. The
record should carry the disagreement rather than quietly keep both.

What `=` bought was that the two sides could not be *built* against different
protocol crates. What is left is weaker in exactly one direction and adequate
in practice: the lock file pins 0.1.0, so every build from the repository
agrees, and a mismatch that does slip through is caught at
`crates/m2-reference/src/oracle.rs:193`, where the handshake compares
`protocol_version` and refuses. The failure moved from unconstructible to a
run that will not start. The gap left is an additive 0.1.x release that does
not change `PROTOCOL_VERSION`: both sides would handshake, and one of them
could encode something the other has never seen.

`scripts/prepare-nut.sh`'s guard -- diffing the registry copy the oracle
built against the source in `crates/` -- goes away with the same move, since
it only works while we are the ones building the oracle. Its replacement is
the digest above, plus the protocol number the handshake already reports,
both written into the report.

### Distribution, and what is left here

`scripts/build-dist.sh` builds the oracle with the other binaries and packs
it into the same tarball, so polkajam's nightly (03:00, tag `nightly-<date>`,
four targets) carries it to `paritytech/polkajam-releases` with no change to
the publishing job at all. CI runs its tests from one row of the `test`
matrix, `--package polkajam-m2-oracle`, replacing the standalone job the
excluded crate needed: `--workspace --lib` does not reach them, because they
are a binary's.

One detail works only in that tree. `cargo-jam-build` keys on `DEBUG`, baking
the PVM blobs in with `include_bytes!` when `debug = false` and building them
at runtime otherwise (`crates/cargo-jam-build/src/build_script.rs:7-24`). The
dist profile takes the first path, which needs `jam-bootstrap-service`
present as a package. It is, in polkajam's tree, and it never was in this
one. Checked rather than assumed: the oracle builds under
`--profile=production`.

Left here, once the PR merges and one nightly has run: fetch the published
binary instead of building `oracle/`, pin it by digest instead of by the
`--revision` string, record the tag and the digest in every report, and
delete `oracle/`.

## 87. The CE 129 boundary order was a hash-set artifact, and the caveat on detecting it is closed

**Status:** polkajam PR #1459, open as of 2026-12-27, one commit on
`jv-ce129-boundary-order` over polkajam `d841d7636`. The row keeps failing
here until that merges and a nightly carries it.

`ce129_boundary_parent_before_child` has failed in 99 of 99 runs, the oldest
standing row in the suite and the one carrying the longest caveat. The cause
is one container.

`Trie::prove_range` collects both boundary walks into a `HashSet<ProofNode>`
(`crates/trie/src/trie.rs:19`), and `StateDb::range_proof` drains that set to
the wire with no sort (`crates/node/src/chain/state_db.rs:1192`). What a peer
receives is hash-table iteration order, which is why the failing index pairs
move from run to run while the failure itself never does.

Nothing in polkajam's own tree notices. Its `verify_range_proof` rebuilds the
nodes into a `HashMap` keyed by node hash and never looks at sequence, so the
rule is only observable from outside, by a grader reading the order on the
wire. A node can serve every range proof correctly by its own lights and
still break the protocol on every one.

`prove_key` already walks root to leaf, so parent-before-child was always the
order the nodes were produced in and only the container lost it. The fix holds
them in an `IndexSet`, which keeps insertion order and the uniqueness the set
already gave; neither call site changes. It carries a test that fails when the
fix is reverted, which is the part the node's own suite could not have had.

### The caveat is closed

M2-status.md recorded that the check assumed a reference is blake2b-256 with
the top bit of the first byte cleared, and that if polkajam used another
convention the match was a coincidence. It does not, and it was not. polkajam
hashes the 64-byte node with blake2b-256 (`crates/trie/src/trie.rs:54`,
`:201`), reads `data[0] & 0b10000000` as the branch/leaf discriminator
(`:205-212`), and clears that bit when storing a left child's hash, keeping
the real one in `tag` (`:240-241`). The convention the check assumed is the
convention the node uses.

## 88. A block full of the node's own tickets and owed ones was graded incomplete, and a third party found it

**Status:** fixed on `jv-n1-own-ticket-room`, reported as issue
[#102](https://github.com/paritytech/jam-m2-conformance/issues/102) against
harness `d0fe845`. The first defect in this suite found by someone else's
node.

`n1_extrinsic_includes_delivered` required `min(owed, max_tickets_per_block)`
owed tickets in every block (`crates/m2-scenario/src/scenarios/n1.rs:310`).
That arithmetic assumes every slot in the ticket extrinsic is available to
tickets the emulator delivered. It is not. The node under test is one of the
six validators and runs the lottery itself, so a ticket of its own fills a
slot in the same `BoundedVec`, and a block filled to the cap with a mix of
both carried everything it had room for and failed anyway.

The reporter's case: 11 owed, a cap of three, and a block holding three
tickets, two owed and one of the node's own. The lane asked for three of the
owed set, counted two, and called the block incomplete.

**The suite had already decided this and did not carry it across.** The
sibling check in the same function, `n1_extrinsic_no_undelivered`, counts the
node's own tickets as legitimately in hand (`n1.rs:269`), under a comment
saying its own tickets belong in its own blocks. So one check accepted an own
ticket as legal to carry while the other penalised the room it took. Two
readings of the same fact sat eight lines apart.

The room owed tickets can claim is now the cap less what the node spent on
its own. Only its own buy room: a ticket delivered too late to be obligatory
still does not excuse leaving an obligatory one behind, which is the case
§56 is about and is unchanged. The failure message names the own tickets now,
so the arithmetic is legible without the source.

### What it says about the suite

polkajam never hit this. One failure of the check in 101 sessions, and that
one was the delivery-lead problem in §56, so the row read as solid for the
whole project. A node that picks tickets differently hit it in 5 of 20 runs.

The lane was written against one node's behaviour and encoded an assumption
that node happened never to violate. Nothing in the harness could have
revealed that, because the harness agreeing with polkajam is what it looks
like either way. It took a second implementation, which is the argument for
grading more than one.

## 89. The not-a-guarantor fault names the core the node just left, and a conforming node may still guarantee it

**Status:** fixed on `jv-n3-prior-rotation`, reported as issue
[#78](https://github.com/paritytech/jam-m2-conformance/issues/78). The second
defect in this suite found by someone else's node, after §88.

`n3_ce{133,146}_not_a_guarantor_ignored` posed a package addressed to
`(core + 1) % core_count()` and required the node to stay silent
(`crates/m2-runner/src/run.rs:1262`, commented "deliberately the core it does
*not* hold").

On tiny that core is not an arbitrary other core. Six validators, two cores,
and the core index turns every rotation, so the only core the node does not
hold now is the one it held one rotation ago. Measured against the oracle
rather than read off the formula: **12 of 12** within-epoch rotation steps,
across all six validators, change the core, and in all 12 `(core + 1) % C` is
the previous rotation's core.

That matters because the graypaper lets a guarantee come from the previous
rotation's guarantors (`reporting_assurance.tex:285-301`): the signing
validators must have been assigned to the core in a timeslot in this block's
rotation **or the previous one**. So a node that takes the package, dates the
guarantee back a rotation and shares it with that rotation's co-guarantors is
exercising a right the graypaper gives it, and the row failed it, hard.

The lane already knew the shape of this hazard and aimed it at the wrong
target. `run.rs:1250` says a package aimed at the core the NUT held before is
"the not-a-guarantor fault by accident", and uses that to pick the assignment
at the fault's own slot. The fault core itself was never checked against the
same objection.

### Why the obvious fix is not available

The report proposed posing the fault for a core held in neither rotation.
With two cores there is no such core: the one the node does not hold is the
one it just left. The exception is the first rotation of an epoch, where the
shuffle is redrawn, and there the assignment a rotation back often does not
resolve at all. A fix along those lines would leave the row unexercised in
most runs.

### What the row asks now

Where the share went, not whether there was one.

- Silence passes, as before, and needs no assignment to judge.
- A share confined to the validators who held that core alongside the NUT in
  the previous rotation passes.
- A share reaching anyone else fails, which is the defect the row was written
  for.
- When the assignment a rotation back does not resolve, the row is
  unexercised rather than failed. A row that cannot fail for the reason it
  names is not grading that reason, and guessing here would fail conforming
  nodes exactly as the old row did.

The harness cannot resolve an assignment at grading time, so the finding is
computed when the submission is planned and carried on it, the same
arrangement `fault` already uses.

## 90. The oracle is fetched, not built, and the genesis fixture had to move with it

**Status:** `oracle/` is deleted. `scripts/prepare-nut.sh` fetches polkajam's
published `polkajam-m2-oracle` and verifies it against the digest in
`polkajam.pin`. Closes the plan in §86 and the standing exception in §44.

§85 published the protocol, §86 moved the oracle into polkajam's tree. This
is the part left here: stop building a local copy, fetch the published one,
and delete the seventh crate.

The fetch is by `oracle_tag` and the per-architecture digest `polkajam.pin`
records. The digest is the whole provenance story, not a formality. A
published build reports the tag `build-dist.sh` stamped into it and cannot
report a revision, because a dozen commits share a tag (§86). So the old
check, `m2-oracle --revision` against the pin, had nothing to compare and is
gone. What replaces it: the tarball's hash against the pin, the binary's
`engine` line against the tag, its `protocol` line against the
`PROTOCOL_VERSION` this workspace compiles, and `m2-oracle-conformance`
against the binary in full.

That last one also replaces the source diff §85 relied on. `prepare-nut.sh`
used to diff the registry copy of `jam-m2-oracle-proto` against `crates/`,
which needed a local oracle manifest naming a version to look up. There is
no such manifest now, so the comparison is between what each side says the
protocol is, and then the conformance suite holds the binary to it.

### The fixture held a blob no shipped binary has

`crates/m2-runner/dev-genesis.bin` is the genesis every run is built from
(§80), and `prepare-nut.sh` and `tests/dev_genesis_it.rs` both held it to
being what a live oracle answers. Both passed at the pin, against the local
oracle. The published oracle at the same revision answers differently:
146,715 bytes against 148,788, differing from byte 753, 138,008 bytes apart.

Same commit, different build. §86 recorded the cause while describing the
move: `cargo-jam-build` keys on `DEBUG`, baking the PVM blobs in with
`include_bytes!` when `debug = false` and building them at runtime
otherwise. The dist profile takes the first path, a local build the second,
and the bootstrap-service blob in the genesis differs accordingly.

Runs never noticed, and could not have. `Open` carries the spec's bytes, so
the oracle authors against the genesis it is handed rather than its own
default; the oracle's default is only ever read by the two staleness checks.
That is why CI has been grading cleanly against a fetched oracle while the
fixture held a blob that oracle does not contain.

The fixture is regenerated from the published oracle, which is the one the
checks were always trying to track: the live oracle is the dist build now,
permanently, and in CI the node under test comes out of the same tarball, so
the dist blob is the one both sides actually have. The old fixture held a
blob no shipped binary carries.

**What is assumed, and where it would show.** The fixture was regenerated on
aarch64. If the two architectures' dist builds bake different blobs, an
x86_64 developer would see `dev_genesis_it` fail. The workflow runs no test
job, so nothing in CI would say so, and a run would not: the fixture is what
runs use either way. Confirming it costs one `--dev-genesis` on an x86_64
dist oracle.

## 91. The co-guarantors' CE 134 answer is one cell, and the next package replaced it mid-exchange

**Status:** fixed on `jv-n6-sharing-answer`, reported as issue
[#112](https://github.com/paritytech/jam-m2-conformance/issues/112). The
third defect in this suite found by someone else's node, after §88 and §89.

The emulated co-guarantors answer every CE 134 out of one
`sharing_answer` cell, and `submit_one` filled it where the package was
built. Building runs `PACKAGE_BUILD_LEAD_SLOTS` (2) ahead of the submission
slot while submissions are `SUBMISSION_SPACING_SLOTS` (1) apart, so a package
built on schedule replaced the answer a whole slot before the package it
supersedes had even been submitted.

The importing package does not build on schedule: it waits for the exporting
guarantee first (`wait_for_the_exporting_guarantee`), which lands its build
on top of the previous package's CE 134 exchange instead. The reporter
measured the replacement 2 to 3 ms before the reply, twice out of two runs.

What follows is quiet. The co-guarantors sign a report for the wrong
package, the node rejects the signatures as it should, the package carrying
N6's solicit is never guaranteed, the preimage never reaches the chain, and
the N6 lane reports itself **unexercised** rather than failed. Nothing says
the harness was the reason. It hit `jam-forge-m2` in run 53010336103 while
an earlier run the same day graded N6, which is what a race looks like from
the outside.

### Why the cell cannot simply be keyed

The obvious fix is to answer each CE 134 for the package it asks about, and
that is not available. `n3::shares_answering` already records why: nothing a
share carries names the package. `SharingContext.mappings` is keyed by
work-package hash but is empty for a package that imports no segments, which
is nearly every package the harness builds, and the bundle in message 2
would have to go through the engine to be read as one -- an oracle round
trip on the path that has to answer in milliseconds.

So the cell can only ever mean "the package most recently submitted". That
is a sound meaning. It was simply not what the code implemented: it meant
"the package most recently built", and those two differ by two slots and by
however long the importing package waits.

### The fix

The write moves from the build to the submission, after the sleep that waits
for the package's own slot. The answer now changes when the thing it
describes changes, and a package built early no longer speaks for a package
still being shared.

The report proposed building the importing package at its own slot instead.
That narrows the window by delaying the build, but it leaves the cell
meaning "most recently built" and pays for it with build time inside the
submission slot, where the margin is what keeps the node on one core for the
whole exchange (`a_submission_slot_holds_its_core_for_the_whole_margin`).
Moving the write costs nothing and closes the window rather than narrowing
it.

### What this fix does not have

A test that fails when it is reverted, which every other fix here carries.
The ordering lives inside an async function that dials QUIC and sleeps on
slots, and asserting it would mean refactoring `submit_one` around a seam
that exists only for the test. It is recorded here rather than left for
somebody to notice.

Nor do the local runs show it working. N6 graded in three full-lane runs
against the published node: the fix twice, and unmodified main once. The
race does not reproduce here, so what those runs establish is that the lane
still grades, not that the window is closed. They are also too noisy to
prove no regression: the same command gave 2, 9 and 7 hard failures across
those three runs, one of them an equivocation cascade that did not repeat
and that no change to a signature cell can cause. The case rests on the
mechanism and on the reporter's measurement, not on a local run.

## 92. The preferred-initiator row failed a node for taking the fallback the spec hands it

Reported as issue #113 against JavaJAM, and correct. `simple.md:70-80` gives
each pair one preferred initiator, and then this: "after a reasonable timeout
(e.g. 5 seconds), the other validator may choose to initiate the connection".
A node that waits out the grace and dials anyway is following the rule.

`nut_waits_where_not_preferred` failed any dial to a peer the emulator is
preferred for, whenever it happened. In the reporter's run the node's server
came up at 21:16:17, it waited its five seconds, dialled at 21:16:23, and the
harness did not make its own first dial until 21:16:24. Both connections
completed, the node kept the preferred initiator's, and the row failed it for
the one it had every right to open.

The harness was already of two minds about this. `FALLBACK_DIAL` marks a peer
the *emulator* dialled only because the grace expired, and
`nut_initiates_within_grace` grades that **Soft**: when we take the fallback it
is an observation, when the node takes it, it was a hard failure. The same
`INITIATOR_GRACE` constant, cited to the same spec lines, sits on both sides.

### Why the emulator is so late

Not an accident of that one run. The real dials are spawned after the whole P0
preamble: `run_connectivity` probes, which sleep `INITIATOR_GRACE` themselves
between the two halves of the split, then the wrong-ALPN probe, then the
builder probe's twenty-one connections. Seven seconds to first dial is the
normal shape, not a slow host, so *every* node that implements the five-second
fallback will reach for it.

Dialling sooner is the report's other suggestion and is the one thing here that
cannot be done cheaply: those probes are deliberately sequenced before the
split is observed, because twenty-one builder connections and a deliberately
failed handshake in flight would be read as the node's own dialling. The
ordering is load-bearing for other rows.

### What changed

The grading, not the timing. `preferred_initiator` now takes the moment the
node became reachable plus the grace, and fails an unexpected dial only if it
landed before then, which is the only case that proves the node did not wait.
A dial after it is reported as `nut_fallback_dial_after_grace`, Soft, which is
the mirror of what the emulator's own fallback already gets. With no timing to
go on the deadline is `None` and every unexpected dial is a breach, which is
all a fabricated log can honestly say.

The grace is measured from the node answering on its port, which is the
earliest its own timer can have started. That is the conservative end: a node
whose timer started earlier could dial before our deadline and still be
conforming, so the row can still be wrong in the node's disfavour, just no
longer for the ordinary case.

### What this does not settle

Whether a node is *right* to open the second connection at all is between it
and the spec's "may". The row no longer judges it. The redundant connection
the emulator's lateness provokes is still a real cost in every run, and the
only fix for that is to dial sooner, which the preamble forbids.

## 93. The builder CE 133 probe sent a message no node can decode, then demanded a code the spec never defined

Reported as issue #115, and right on both counts.

`submit_ce133` framed a single zero byte, commented as "the core index and an
empty work package body". CE 133's first message is `Core Index ++
Work-Package`, and `simple.md:362-364` limits it to `2 + (200 * 1024)` bytes:
the `2` is the core index, a `u16`. One byte cannot hold it, so every
conforming node fails to decode and rejects. The probe was not testing the
builder surface, it was testing what a node does with a malformed message.

Then it graded the rejection by its reset code. `is_clean_reset` accepted only
`0x100`, called "no error". `simple.md:117-120` says resetting or stopping a CE
stream by the acceptor "should be considered rejection of the request or
failure to process the request", full stop. There is no error-code table
anywhere in the document. `0x100` was ours. The reporter's node resets with
code 1 and keeps the connection open, which the spec permits and the row
failed, hard.

### What is actually checkable

Not "was the stream kind accepted": with an undecodable body and no code table,
a single connection's reset says nothing. What the spec does require is
`simple.md:57-59`, that guarantors accept CE 133 "on all connections,
regardless of how they were opened". That is a comparison, and a comparison
survives both problems: whatever a node makes of the stand-in body, it should
make of it twice.

So the probe now sends the same first message down a `/builder` connection and
an ordinary one and fails only when the builder connection fares worse,
ranking answered above reset above no stream at all. The reporter's node resets
both with code 1 and passes. A node that serves CE 133 only on ordinary
connections still fails, which is the defect the row is for.

The body is still a stand-in, and the first message now carries the `u16` core
index the spec asks for. `0x100` is gone from the crates entirely, the tests
included: a test that named it would keep teaching the number, and the point
is that no code means anything here. The remaining mentions are in this file
and in `M2-status.md`, where they record what a node once sent, not what the
harness asks of one. Judging a node's handling of a *package* was never
this lane's job and still is not: that is N3.

### What this gives up

The row no longer says anything about a node that refuses CE 133 on every
connection alike, because the comparison cannot see it. `simple.md:57` wants
the stream kind served everywhere, and nothing in N0 now asserts it is served
anywhere. N3 exercises CE 133 for real, with a decodable package, and that is
where such a node fails -- but it fails there as a guaranteeing defect, with no
row tying it back to the builder surface.

## 94. The pin moves to nightly-2026-12-31, and the last standing node defect goes with it

`ce129_boundary_parent_before_child` had failed every run since the first
ones. It was diagnosed here in §87 and fixed upstream as polkajam#1459, which
landed in trunk as `fb1d4b1ce`. The pin was still on `nightly-2026-12-24`,
eleven days behind it, so every report the harness published carried a
failure that was already fixed.

On the new pin the row passes. A full-lane run against the published node
gives 458 checks, 373 hard passes and one failure,
`n2_proxy_duty_forwarded`, which is not new: it failed in two of the three
full-lane runs on the old pin as well, and passed in the third. The run
before this one, on the old pin and the same seed, failed ce129 and nothing
else.

### What the move had to clear

`revision` and `oracle_tag` have to name the same build, and the tag is
checked by resolving it in polkajam's repository, not by asking the binary,
which reports only the tag its build stamped (§86).

`nightly-2026-12-31` and `nightly-2027-01-01` resolve to the same commit,
trunk not having moved that day. The earlier is recorded, because the file
says the tag is the first nightly that names the revision, and a reader
comparing the two otherwise has to work out which one the rule meant. The
later tag is noted in the file so nobody derives it twice.

`README.md` named the old revision in two places, and `prepare-nut.sh`
refused the move until both were changed. That check is the reason the two
cannot drift.

The three recorded deviations did not move across the eleven days, and the
oracle conformance suite passes 20 of 20 on the new binary.

### The fixture did not move this time

`dev-genesis.bin` is byte-identical under the new oracle, which §90 is the
reason to check rather than assume: that file tracks how the oracle was
built, not only what revision it came from, and it did move the last time
the oracle changed. `dev_genesis_it` is what says so, and it passes
untouched.
