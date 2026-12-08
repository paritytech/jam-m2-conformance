//! CE 145 judgments the harness publishes, for N5's receive side
//! (`simple.md:800-806`).
//!
//! The counterpart of [`crate::assurance`], and it needs no oracle for the
//! same reason: a judgment is signed over `jam_valid`/`jam_invalid` and the
//! report hash, and the context, the key derivation and the signature all
//! live in `jam-std-common`. There is no second implementation to diverge
//! from, so a round trip would add latency and no agreement.
//!
//! What this module exists for is the **negative** judgment. N5's send side
//! grades judgments the node publishes; `:800-806` describes what a node
//! owes on *receiving* one, and nothing in a run of honest packages produces
//! a negative judgment to receive. The harness has to make one, and it has
//! to be credible -- signed by a validator in the auditor set, over a report
//! the node is responsible for, carrying the guarantees `:807` requires --
//! or the node is right to ignore it and the rows grade nothing.

use jam_std_common::{ed25519, SecretKeyset};
use jamnp_s::codec::ce141_145::{Guarantee, GuaranteeSignature, Judgment, Validity};

/// The epoch a judgment published in `slot` belongs to.
///
/// Asked of the engine's own `epoch_period` rather than written as a
/// constant: the two agree today, and a harness carrying its own copy is one
/// re-pin away from declaring an epoch the node stopped using. A judgment
/// whose epoch index is wrong is one the node is entitled to drop as none of
/// its business, which would read as a node that ignored it.
pub fn epoch_of(slot: u32) -> u32 {
    slot / jam_types::epoch_period()
}

/// Sign a negative judgment of `report_hash` as validator `index`.
///
/// `guarantees` is the `(validator, signature)` list the report arrived
/// with, and `guarantee_slot` the slot it could be included in -- both read
/// off the CE 135 the node itself sent, not invented. `:807` requires the
/// supporting guarantees inside a negative judgment and bounds them at
/// three, so a judgment built from anything else is one a conforming node
/// may reject before it ever reaches the duty being graded.
///
/// The signature covers `jam_invalid ++ report_hash` and nothing else: not
/// the epoch, not the validator index, and not the guarantees. That is why
/// they are taken from the node's own traffic rather than defaulted -- a
/// wrong one costs nothing cryptographically and everything in whether the
/// message is believed.
pub fn sign_negative_judgment(
    index: u16,
    epoch_index: u32,
    report_hash: [u8; 32],
    guarantee_slot: u32,
    guarantees: &[(u16, [u8; 64])],
) -> Judgment {
    let keyset = SecretKeyset::trivial(u32::from(index));
    let signature = keyset.ed25519.sign(&ed25519::Message::Judgement(
        false,
        jam_types::WorkReportHash(report_hash),
    ));
    Judgment {
        epoch_index,
        validator_index: index,
        validity: Validity::Invalid(Guarantee {
            slot: guarantee_slot,
            // Truncated rather than refused: `:808` bounds the vector at
            // three and a core carries two or three, so this only ever bites
            // if the node sent more -- which N3 grades under
            // `n3_ce135_has_enough_signatures` and is not this module's to
            // report twice.
            signatures: guarantees
                .iter()
                .take(3)
                .map(|(validator_index, signature)| GuaranteeSignature {
                    validator_index: *validator_index,
                    signature: *signature,
                })
                .collect(),
        }),
        report_hash,
        signature: signature.0.to_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guarantees() -> Vec<(u16, [u8; 64])> {
        vec![(1, [0x11; 64]), (3, [0x33; 64])]
    }

    #[test]
    fn the_signature_verifies_as_a_negative_judgment() {
        let judgment = sign_negative_judgment(2, 7, [0xaa; 32], 99, &guarantees());
        let public = SecretKeyset::trivial(2).ed25519.public();
        let signature =
            <ed25519::Signature as jam_types::Decode>::decode(&mut &judgment.signature[..])
                .expect("64 bytes decode");
        assert!(public
            .verify(
                &ed25519::Message::Judgement(false, jam_types::WorkReportHash([0xaa; 32])),
                &signature,
            )
            .is_ok());
    }

    /// The context binds the signature to the claim. A negative judgment
    /// must not verify as the positive one, or a node could be told its work
    /// was rejected by a signature that said the opposite.
    #[test]
    fn it_does_not_verify_as_a_positive_judgment() {
        let judgment = sign_negative_judgment(2, 7, [0xaa; 32], 99, &guarantees());
        let public = SecretKeyset::trivial(2).ed25519.public();
        let signature =
            <ed25519::Signature as jam_types::Decode>::decode(&mut &judgment.signature[..])
                .expect("64 bytes decode");
        assert!(public
            .verify(
                &ed25519::Message::Judgement(true, jam_types::WorkReportHash([0xaa; 32])),
                &signature,
            )
            .is_err());
    }

    #[test]
    fn the_guarantees_the_report_arrived_with_ride_inside_it() {
        let judgment = sign_negative_judgment(2, 7, [0xaa; 32], 99, &guarantees());
        let Validity::Invalid(guarantee) = judgment.validity else {
            panic!("a negative judgment carries its guarantees");
        };
        assert_eq!(guarantee.slot, 99);
        assert_eq!(guarantee.signatures.len(), 2);
        assert_eq!(guarantee.signatures[0].validator_index, 1);
        assert_eq!(guarantee.signatures[1].signature, [0x33; 64]);
    }

    /// `simple.md:808` bounds the vector at three.
    #[test]
    fn more_guarantees_than_the_bound_are_truncated() {
        let many: Vec<(u16, [u8; 64])> = (0..5).map(|i| (i, [i as u8; 64])).collect();
        let judgment = sign_negative_judgment(2, 7, [0xaa; 32], 99, &many);
        let Validity::Invalid(guarantee) = judgment.validity else {
            panic!("a negative judgment carries its guarantees");
        };
        assert_eq!(guarantee.signatures.len(), 3);
    }

    #[test]
    fn the_epoch_comes_from_the_slot_and_the_engines_own_period() {
        let period = jam_types::epoch_period();
        assert_eq!(epoch_of(0), 0);
        assert_eq!(epoch_of(period - 1), 0);
        assert_eq!(epoch_of(period), 1);
        assert_eq!(epoch_of(10_107_470), 10_107_470 / period);
    }
}
