//! Audit selection, derived from the graypaper rather than from a node.
//!
//! N5 grades what an auditor announces: which work-reports it declares an
//! intent to audit, and whether the Bandersnatch signature it offers as
//! evidence actually selects them. That is a claim about the *protocol*, so
//! every rule in this module is read off the graypaper -- v0.8.1,
//! `text/auditing.tex` (equations `initialaudit`, `latertranches`,
//! `auditselection`) and `text/utilities.tex` (the shuffle) -- and not off
//! `block_tracker.rs`. A lane built from the node's own selection code would
//! only ever establish that polkajam agrees with polkajam, which is the
//! mistake `findings.md` §18 records.
//!
//! What the graypaper defines, and this module implements:
//!
//! - **`s₀`**, the initial-tranche VRF signature over `$jam_audit` and the
//!   block header's entropy-source VRF output (eq. `initialaudit`).
//! - **`a₀`**, the reports to audit: shuffle the per-core sequence `q` by
//!   `banderout(s₀)`, take the first ten, drop the empty slots (eq. after
//!   `initialaudit`).
//! - **`sₙ(r)`** and **`aₙ(r)`**, the later-tranche signature and the
//!   no-show threshold that decides whether an audit is required
//!   (eq. `latertranches`).
//!
//! **The later-tranche half is not usable for grading yet**, and the reason
//! is a contradiction between the two documents rather than a gap in this
//! code: `simple.md:769-771` tells a recipient to *derive* the tranche from
//! the signature's VRF output, and the graypaper defines no such function --
//! it puts the tranche index *inside* the signed message and decides the
//! requirement from the no-show count. `findings.md` §48 has the detail.
//! [`later_message`] therefore follows the graypaper, and the test below
//! pins it against the pinned node's own encoding; the row that would use it
//! is not written.
//!
//! **On the context string.** The graypaper writes the token as
//! `$jam_audit`, with a leading dollar, and so it does for `$jam_ticket_seal`
//! and the rest. No implementation signs the dollar -- the pinned node's
//! `bandersnatch::Message` uses `jam_audit`, as the harness's own ticket path
//! has used `jam_ticket_seal` through every run that the node accepted a
//! generated ticket in. The dollar is read here as the graypaper's marker for
//! a token, not as a byte. [`agrees_with_the_pinned_node`] is where that
//! reading is checked rather than assumed.

use jam_std_common::{bandersnatch, Entropy};
use jam_types::WorkReportHash;

/// `X_audit`, the audit VRF context (`auditing.tex`, eq. `initialaudit`).
///
/// See the module note on the graypaper's leading dollar.
pub const AUDIT_CONTEXT: &[u8] = b"jam_audit";

/// How many cores the initial tranche samples: *"a verifiably random
/// selection of ten cores"* (`auditing.tex`, after eq. `initialaudit`).
///
/// A literal in the graypaper, not a named constant, so it is a literal here.
pub const INITIAL_SAMPLE: usize = 10;

/// `F = 2`, the audit bias factor: the expected number of validators required
/// to judge a report given one no-show in the tranche before
/// (`auditing.tex`, after eq. `latertranches`).
pub const AUDIT_BIAS_FACTOR: u64 = 2;

/// `banderout(H_vrfsig)`: the entropy every audit signature is taken over,
/// from a block header's entropy-source signature (`auditing.tex`, eq.
/// `initialaudit`).
///
/// The quantity the graypaper signs is the VRF **output** of the header's
/// entropy source, not the 96-byte signature itself; they are different
/// lengths of different things, and the output is not a prefix of the
/// signature. Every function below takes the output, and this is the only
/// place a header is turned into one, so a caller cannot reach them with the
/// signature by mistake.
pub fn header_entropy(entropy_source: &bandersnatch::vrf::Signature) -> Entropy {
    entropy_source.vrf_output()
}

/// The message `s₀` signs: `X_audit ⌢ banderout(H_vrfsig)`.
///
/// `H_vrfsig` is the block header's entropy-source signature; the quantity
/// signed is its VRF *output*, not the signature.
pub fn initial_message(header_entropy_source: &Entropy) -> Vec<u8> {
    let mut msg = Vec::with_capacity(AUDIT_CONTEXT.len() + 32);
    msg.extend_from_slice(AUDIT_CONTEXT);
    msg.extend_from_slice(&header_entropy_source.0);
    msg
}

/// The message `sₙ(r)` signs: `X_audit ⌢ banderout(H_vrfsig) ⌢ blake(r) ⌢ n`.
///
/// The tranche index is part of the message, which is the graypaper's
/// mechanism and the pinned node's: a verifier must already know `n` to check
/// the signature. `simple.md` asks for the opposite — see the module note and
/// `findings.md` §48.
pub fn later_message(
    header_entropy_source: &Entropy,
    report: &WorkReportHash,
    tranche: u8,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(AUDIT_CONTEXT.len() + 32 + 32 + 1);
    msg.extend_from_slice(AUDIT_CONTEXT);
    msg.extend_from_slice(&header_entropy_source.0);
    msg.extend_from_slice(&report.0);
    msg.push(tranche);
    msg
}

/// `Q(l, h)`: the numeric-sequence-from-hash (`utilities.tex`,
/// eq. `sequencefromhash`).
///
/// Item `i` is the four bytes at `4i mod 32` of `blake(h ⌢ encode₄(⌊i/8⌋))`,
/// decoded little-endian.
fn seq_from_hash(len: usize, hash: &[u8; 32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(len);
    let mut block = [0u8; 32];
    let mut block_index = u32::MAX;
    for i in 0..len {
        let wanted = (i / 8) as u32;
        if wanted != block_index {
            let mut preimage = Vec::with_capacity(36);
            preimage.extend_from_slice(hash);
            preimage.extend_from_slice(&wanted.to_le_bytes());
            block.copy_from_slice(
                blake2b_simd::Params::new()
                    .hash_length(32)
                    .hash(&preimage)
                    .as_bytes(),
            );
            block_index = wanted;
        }
        let at = (4 * i) % 32;
        out.push(u32::from_le_bytes([
            block[at],
            block[at + 1],
            block[at + 2],
            block[at + 3],
        ]));
    }
    out
}

/// `F(s, h)`: the Fisher-Yates shuffle of a sequence of `len` items by a hash
/// (`utilities.tex`, eq. `suffle` and its hash form).
///
/// Returns the permutation as indices into the original sequence, which is
/// the same order the graypaper's recursion produces for the sequence itself:
/// take the item at `r₀ mod l`, move the last item into the hole, recurse on
/// the first `l - 1`.
pub fn fy_shuffle(len: usize, entropy: &Entropy) -> Vec<usize> {
    let r = seq_from_hash(len, &entropy.0);
    let mut pool: Vec<usize> = (0..len).collect();
    let mut out = Vec::with_capacity(len);
    for step in 0..len {
        let remaining = len - step;
        let at = (r[step] as usize) % remaining;
        out.push(pool[at]);
        pool[at] = pool[remaining - 1];
    }
    out
}

/// `a₀`: the reports the initial tranche requires, as `(core, report)` pairs.
///
/// `q` is the graypaper's per-core sequence — index is the core, the entry is
/// the report that *just became available* there, or `None` (eq.
/// `auditselection`). Its length is the active core count, `|κ|/3`.
///
/// The graypaper shuffles `q` itself and then takes ten; shuffling the index
/// sequence and mapping gives the same ten, and keeps the core index, which
/// the wire format needs and a shuffled `Option<WorkReport>` has lost.
///
/// Note the order: **take ten, then drop the empty slots**. Dropping first
/// would select up to ten *reports* rather than ten *cores*, and on a chain
/// with idle cores the two differ.
pub fn initial_selection(
    q: &[Option<WorkReportHash>],
    seed_output: &Entropy,
) -> Vec<(u16, WorkReportHash)> {
    fy_shuffle(q.len(), seed_output)
        .into_iter()
        .take(INITIAL_SAMPLE)
        .filter_map(|core| q[core].map(|report| (core as u16, report)))
        .collect()
}

/// Whether a core's assurance count makes its report available
/// (`reporting_assurance.tex`, eq. `availableworkreports`).
///
/// *"A work-report is said to become available if and only if there are a
/// clear ⅔ super-majority of validators who have marked its core as set
/// within the block's assurance extrinsic"* --
/// `Σ_{a ∈ E_A} a_availabilities[c] > ⅔|κ|`.
///
/// Strict, and multiplied out rather than divided, for the same reason
/// [`later_tranche_required`] is: the boundary is the whole content of the
/// rule, and integer division would round it to the wrong side. At `|κ| = 6`
/// this asks for five assurances. Four is `⅔|κ|` exactly, and exactly is not
/// a super-majority.
pub fn is_available(assured: u64, val_count: u64) -> bool {
    3 * assured > 2 * val_count
}

/// `q`: per active core, the work-report that *just became available* there,
/// or `None` (`auditing.tex`, eq. `auditselection`).
///
/// `prior` is ρ as the block's *prior* state holds it -- one entry per active
/// core, the report assigned there or `None` -- and `assured` is how many
/// assurances in this block's extrinsic set each core's bit. The result has
/// `prior`'s length, which the graypaper gives as `|κ|/3`.
///
/// **On ρ versus ρ‡.** `auditselection` reads ρ, *"said block's prior
/// availability assignments"*, while `availableworkreports` builds `R` from
/// ρ‡, the assignments after this block's verdicts have cleared disputed
/// cores. Taking the report from `prior` and the availability from the rule
/// gives the same answer under either reading: a core a verdict cleared is
/// `None` in ρ‡, so its report cannot be in `R`, so this returns `None` for
/// it whichever of the two `prior` was.
///
/// A core beyond `assured`'s length counts as zero assurances, which is what
/// a bitfield that does not mention it says.
pub fn just_became_available(
    prior: &[Option<WorkReportHash>],
    assured: &[u64],
    val_count: u64,
) -> Vec<Option<WorkReportHash>> {
    prior
        .iter()
        .enumerate()
        .map(|(core, assignment)| {
            let count = assured.get(core).copied().unwrap_or(0);
            assignment.filter(|_| is_available(count, val_count))
        })
        .collect()
}

/// `aₙ(r)`: whether tranche `n > 0` requires an audit of `r`
/// (`auditing.tex`, eq. `latertranches`, as amended for GP 0.8.1).
///
/// The graypaper's inequality is
/// `(|κ| / (65536·F)) · decode₂(banderout(sₙ(r))₀‥₂) < |A_{n-1}(r) \ J_⊤(r)|`
/// — the count of validators known to be required to audit `r` at the
/// previous tranche from whom no positive judgment has been seen.
///
/// Evaluated here by multiplying out rather than dividing, so the rational on
/// the left is exact: integer division would round a boundary case to the
/// wrong side, and the boundary is the whole content of the rule.
///
/// GP 0.8.0 read the first byte against a denominator of `256·F`; 0.8.1 reads
/// the first *two*, little-endian, against `65536·F`. The pinned node is
/// 0.8.1, and so is this.
pub fn later_tranche_required(val_count: u64, seed_output: &Entropy, unmatched: u64) -> bool {
    let sample = u64::from(u16::from_le_bytes([seed_output.0[0], seed_output.0[1]]));
    val_count * sample < unmatched * 65536 * AUDIT_BIAS_FACTOR
}

/// Verify an initial-tranche signature against an auditor's Bandersnatch key,
/// returning its VRF output — the entropy `a₀` is drawn from.
///
/// `None` means the signature does not verify, which for a received
/// announcement is a refusal to act on it rather than evidence of anything
/// about the sender's selection.
pub fn verify_initial(
    public: &[u8; 32],
    header_entropy_source: &Entropy,
    signature: &[u8; 96],
) -> Option<Entropy> {
    let message = bandersnatch::Message::AuditInitial(*header_entropy_source);
    let signature = bandersnatch::vrf::Signature(*signature);
    signature
        .vrf_verify(&message, &[], &bandersnatch::Public(*public))
        .ok()
        .map(|()| signature.vrf_output())
}

/// The VRF output of this validator's `s₀`, without producing the signature.
///
/// Signing and asking the secret for the output are the same 32 bytes -- the
/// signature carries the pre-output that the output is the hash of -- and
/// `the_output_is_the_same_signed_or_not` checks that rather than taking it
/// on trust. This is the cheaper half, and the half a harness wants: to know
/// what a validator must announce it needs the output, not the proof.
pub fn initial_output(secret: &bandersnatch::Secret, header_entropy: &Entropy) -> Entropy {
    secret.vrf_output(&bandersnatch::Message::AuditInitial(*header_entropy))
}

/// What the validator holding `secret` is **required to announce** for a
/// block: `a₀`, as `(core, report)` pairs.
///
/// The two inputs come from opposite ends of the block. `q` is chain state --
/// [`just_became_available`] over ρ at the block's *parent* -- and
/// `header_entropy` is [`header_entropy`] of the block's own header. Neither
/// is on the wire, which is why an announcement can be graded against the
/// protocol rather than against its own claims.
///
/// The seed is **this validator's** VRF output, so two validators holding the
/// same `q` select differently. That is the whole construction: the selection
/// is unpredictable to everyone but the auditor until the auditor publishes
/// the signature that proves it.
///
/// The harness can evaluate this for the node under test, which is the point:
/// it generates the NUT's Bandersnatch secret and hands it over at launch
/// (`m2-runner`'s `keygen`), so what a conforming NUT owes is *computed*, not
/// inferred from what it chose to announce.
///
/// Pairs come back in selection order -- the shuffle's order, not ascending
/// by core. Compare as sets unless the order is meant to be asserted too.
pub fn required_initial_announcement(
    q: &[Option<WorkReportHash>],
    secret: &bandersnatch::Secret,
    header_entropy: &Entropy,
) -> Vec<(u16, WorkReportHash)> {
    initial_selection(q, &initial_output(secret, header_entropy))
}

/// Sign `s₀` for an emulated validator, so the harness can announce as one.
pub fn sign_initial(secret: &bandersnatch::Secret, header_entropy_source: &Entropy) -> [u8; 96] {
    secret
        .vrf_sign(
            &bandersnatch::Message::AuditInitial(*header_entropy_source),
            &[],
        )
        .0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entropy(byte: u8) -> Entropy {
        Entropy([byte; 32])
    }

    fn report(byte: u8) -> WorkReportHash {
        WorkReportHash([byte; 32])
    }

    fn secret(seed: u8) -> bandersnatch::Secret {
        bandersnatch::Secret::from_seed([seed; 32])
    }

    /// The graypaper's bytes, checked against the node the harness grades.
    ///
    /// This is the one place the two are allowed to meet. If a re-pin moves
    /// the node's encoding — the tranche index leaving the later message is
    /// exactly what the redesign branch does — this test is what says so,
    /// rather than every audit row failing for an unexplained reason.
    #[test]
    fn agrees_with_the_pinned_node() {
        let source = entropy(7);
        let from_gp = initial_message(&source);
        bandersnatch::Message::AuditInitial(source)
            .using_encoded(|enc| assert_eq!(enc, &from_gp[..], "the initial message moved"));

        let r = report(9);
        let from_gp = later_message(&source, &r, 3);
        bandersnatch::Message::AuditSubsequent(source, r, 3)
            .using_encoded(|enc| assert_eq!(enc, &from_gp[..], "the later message moved"));
    }

    #[test]
    fn the_context_is_nine_bytes_and_leads() {
        let msg = initial_message(&entropy(1));
        assert_eq!(&msg[..9], b"jam_audit");
        assert_eq!(msg.len(), 9 + 32, "context and one VRF output");
        assert_eq!(later_message(&entropy(1), &report(2), 0).len(), 9 + 64 + 1);
    }

    #[test]
    fn a_shuffle_is_a_permutation() {
        for len in [0usize, 1, 2, 6, 10, 23] {
            let out = fy_shuffle(len, &entropy(len as u8));
            let mut sorted = out.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, (0..len).collect::<Vec<_>>(), "len {len}");
        }
    }

    #[test]
    fn a_shuffle_follows_its_entropy() {
        let a = fy_shuffle(12, &entropy(1));
        assert_eq!(a, fy_shuffle(12, &entropy(1)), "same entropy, same order");
        assert_ne!(a, fy_shuffle(12, &entropy(2)), "different entropy");
    }

    /// The hash-derived sequence changes block every eight items, and reads
    /// four bytes at `4i mod 32`. A sequence of nine forces the second block.
    #[test]
    fn the_numeric_sequence_turns_the_page_every_eighth_item() {
        let h = [3u8; 32];
        let seq = seq_from_hash(9, &h);
        let first = blake2b_simd::Params::new()
            .hash_length(32)
            .hash(&[&h[..], &0u32.to_le_bytes()[..]].concat());
        let second = blake2b_simd::Params::new()
            .hash_length(32)
            .hash(&[&h[..], &1u32.to_le_bytes()[..]].concat());
        assert_eq!(
            seq[0],
            u32::from_le_bytes(first.as_bytes()[0..4].try_into().unwrap())
        );
        assert_eq!(
            seq[7],
            u32::from_le_bytes(first.as_bytes()[28..32].try_into().unwrap())
        );
        assert_eq!(
            seq[8],
            u32::from_le_bytes(second.as_bytes()[0..4].try_into().unwrap())
        );
    }

    #[test]
    fn the_initial_selection_takes_ten_cores_not_ten_reports() {
        // Twelve cores, every other one idle: ten cores sampled, so at most
        // ten reports and in general fewer.
        let q: Vec<Option<WorkReportHash>> =
            (0..12u8).map(|c| (c % 2 == 0).then(|| report(c))).collect();
        let picked = initial_selection(&q, &entropy(5));
        assert!(picked.len() <= INITIAL_SAMPLE);
        assert!(
            picked.len() < 10,
            "half the sampled cores are idle, so the selection is short of ten: {}",
            picked.len()
        );
        for (core, r) in &picked {
            assert_eq!(q[*core as usize], Some(*r), "a pair names its own core");
        }
    }

    #[test]
    fn every_core_is_selected_when_the_sample_covers_the_chain() {
        // The tiny preset: two active cores, both carrying a report. Ten
        // samples cover both, so a conformant auditor announces both.
        let q = vec![Some(report(1)), Some(report(2))];
        let picked = initial_selection(&q, &entropy(4));
        assert_eq!(picked.len(), 2);
        let mut cores: Vec<u16> = picked.iter().map(|(c, _)| *c).collect();
        cores.sort_unstable();
        assert_eq!(cores, vec![0, 1]);
    }

    #[test]
    fn an_empty_chain_selects_nothing() {
        assert!(initial_selection(&[None, None], &entropy(1)).is_empty());
        assert!(initial_selection(&[], &entropy(1)).is_empty());
    }

    /// The threshold at its boundary, which is the only interesting part of
    /// it: with `|κ| = 6` and two unmatched announcements, the inequality
    /// turns over at `sample = 2·65536·2/6 = 43690.67`.
    #[test]
    fn the_later_threshold_turns_over_where_the_graypaper_puts_it() {
        let mut out = entropy(0);
        let put = |out: &mut Entropy, sample: u16| {
            out.0[0..2].copy_from_slice(&sample.to_le_bytes());
        };

        put(&mut out, 43690);
        assert!(later_tranche_required(6, &out, 2), "just inside");
        put(&mut out, 43691);
        assert!(!later_tranche_required(6, &out, 2), "just outside");

        // No unmatched announcements is never a requirement, whatever the
        // signature says.
        put(&mut out, 0);
        assert!(!later_tranche_required(6, &out, 0));
    }

    #[test]
    fn a_signature_verifies_against_its_own_key_and_no_other() {
        let source = entropy(11);
        let mine = secret(1);
        let signature = sign_initial(&mine, &source);

        let output = verify_initial(&mine.public().0, &source, &signature)
            .expect("the signature was made over this message with this key");
        assert_eq!(
            output,
            bandersnatch::vrf::Signature(signature).vrf_output(),
            "the verified output is the one the selection is drawn from"
        );

        assert!(
            verify_initial(&secret(2).public().0, &source, &signature).is_none(),
            "another validator's key must not verify it"
        );
        assert!(
            verify_initial(&mine.public().0, &entropy(12), &signature).is_none(),
            "a signature for another block must not verify"
        );
    }

    /// The whole initial-tranche claim, end to end: sign, verify, select.
    /// This is the shape of the row N5 will assert against a NUT
    /// announcement.
    #[test]
    fn an_auditor_selection_is_reproducible_from_the_signature_alone() {
        let source = entropy(21);
        let auditor = secret(3);
        let q = vec![Some(report(1)), Some(report(2))];

        let signature = sign_initial(&auditor, &source);
        let output = verify_initial(&auditor.public().0, &source, &signature)
            .expect("our own signature verifies");
        let theirs = initial_selection(&q, &output);

        // A grader holding only the announcement reaches the same set.
        let recomputed = verify_initial(&auditor.public().0, &source, &signature)
            .map(|out| initial_selection(&q, &out))
            .expect("verifies again");
        assert_eq!(theirs, recomputed);

        // And a different auditor draws its own entropy, so the two
        // selections are not required to agree.
        let other = sign_initial(&secret(4), &source);
        let other_out = verify_initial(&secret(4).public().0, &source, &other).expect("verifies");
        assert_eq!(
            initial_selection(&q, &other_out).len(),
            2,
            "both cores are in every ten-core sample at this width"
        );
    }
    // --- the availability rule and `q` ------------------------------------

    #[test]
    fn a_super_majority_is_strictly_more_than_two_thirds() {
        // |κ| = 6: ⅔|κ| is exactly 4, and the rule is strict, so five.
        assert!(!is_available(4, 6), "exactly ⅔ is not a super-majority");
        assert!(is_available(5, 6));
        // |κ| = 1023, where the fraction is not whole: ⅔|κ| = 682.
        assert!(!is_available(682, 1023));
        assert!(is_available(683, 1023));
    }

    #[test]
    fn q_keeps_the_core_index_and_drops_the_unassured() {
        let prior = vec![Some(report(1)), None, Some(report(3))];
        // Core 0 reaches the threshold, core 2 does not.
        let q = just_became_available(&prior, &[5, 5, 4], 6);
        assert_eq!(q, vec![Some(report(1)), None, None]);
        assert_eq!(q.len(), prior.len(), "q is one entry per active core");
    }

    #[test]
    fn an_assured_core_with_no_assignment_is_still_none() {
        // The bit may only be set for a core that has an assignment
        // (`reporting_assurance.tex`), so this is a malformed block rather
        // than a selection -- but `q` is a lookup into ρ, and ρ has nothing
        // there. Nothing is invented for it.
        assert_eq!(just_became_available(&[None], &[6], 6), vec![None]);
    }

    #[test]
    fn a_core_the_bitfield_does_not_reach_counts_as_unassured() {
        let prior = vec![Some(report(1)), Some(report(2))];
        assert_eq!(
            just_became_available(&prior, &[6], 6),
            vec![Some(report(1)), None]
        );
    }

    #[test]
    fn q_feeds_the_selection_it_was_built_for() {
        // The two halves meet: everything available at tiny is selected,
        // because two active cores are inside a ten-core sample.
        let prior = vec![Some(report(1)), Some(report(2))];
        let q = just_became_available(&prior, &[5, 4], 6);
        let picked = initial_selection(&q, &entropy(7));
        assert_eq!(picked, vec![(0, report(1))]);
    }

    #[test]
    fn the_output_is_the_same_signed_or_not() {
        // `required_initial_announcement` predicts a selection without
        // building a proof. That is only sound if the output the secret
        // gives directly is the output a verifier recovers from the
        // signature, so it is checked rather than assumed.
        let secret = secret(3);
        let header = entropy(9);
        let signature = sign_initial(&secret, &header);
        let from_signature = verify_initial(&secret.public().0, &header, &signature)
            .expect("our own signature verifies");
        assert_eq!(initial_output(&secret, &header), from_signature);
    }

    #[test]
    fn the_header_entropy_is_the_output_and_not_the_signature() {
        // The one way to get `banderout` wrong is to pass the signature's
        // own bytes, which are the right type and the wrong value. The
        // output is a hash of the pre-output, so it is not a prefix of the
        // signature either, and a test that only checked the length would
        // not catch it.
        let signature = bandersnatch::vrf::Signature(sign_initial(&secret(4), &entropy(2)));
        let out = header_entropy(&signature);
        assert_eq!(out, signature.vrf_output());
        assert_ne!(out.0, signature.0[..32]);
    }

    #[test]
    fn two_auditors_of_one_block_do_not_select_the_same_cores() {
        // The construction's purpose, and the reason the selection takes a
        // secret rather than a block. Forty cores against a ten-core sample,
        // because at tiny every auditor selects everything and this says
        // nothing -- which is `findings.md` §48's point about what the row
        // is worth at `|kappa| = 6`.
        let q: Vec<Option<WorkReportHash>> = (0..40).map(|i| Some(report(i as u8))).collect();
        let header = entropy(11);
        let ours = required_initial_announcement(&q, &secret(1), &header);
        let theirs = required_initial_announcement(&q, &secret(2), &header);
        assert_eq!(ours.len(), INITIAL_SAMPLE);
        assert_eq!(theirs.len(), INITIAL_SAMPLE);
        assert_ne!(ours, theirs);
    }

    #[test]
    fn at_tiny_every_auditor_is_required_to_announce_everything() {
        // Stated as a test so the selection row is never read as stronger
        // than it is. Two active cores are inside a ten-core sample, so a
        // correct `a_0` and "announce whatever is available" are the same
        // answer, for every key.
        let q = vec![Some(report(1)), Some(report(2))];
        let header = entropy(12);
        for seed in 0..8u8 {
            let picked = required_initial_announcement(&q, &secret(seed), &header);
            assert_eq!(picked.len(), 2);
            assert!(picked.contains(&(0, report(1))));
            assert!(picked.contains(&(1, report(2))));
        }
    }

    #[test]
    fn a_block_that_made_nothing_available_requires_no_announcement() {
        // `simple.md:750-753` makes the duty conditional on becoming
        // required. A block with an empty `q` requires nothing, and silence
        // after one is correct behaviour rather than a missed announcement.
        let q = vec![None, None];
        assert!(required_initial_announcement(&q, &secret(1), &entropy(13)).is_empty());
    }
}
