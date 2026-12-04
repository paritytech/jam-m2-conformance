//! CE 145: receiving the judgments the NUT publishes (`simple.md:787-828`).
//!
//! The lane this feeds is N5, and like CE 144 it is receive-only. The
//! protocol is `--> [Judgment] --> FIN <-- FIN`: the auditor talks, the
//! validator listens. The emulator's job is to listen rather than reset,
//! which is the whole of the change this module made -- CE 145 fell through
//! to the stream refusal until 2026-12-04, so a node doing its audit work
//! correctly had every judgment it published dropped on the floor and the
//! harness graded none of it (`findings.md` §51).
//!
//! What arrives is read as the pinned revision and nothing else. CE 144
//! needs a two-shape seam because `aa0e2b8` replaced that protocol and the
//! node still speaks what it replaced (`findings.md` §32); the same commit
//! left CE 145 alone, and a run against the pinned node confirms the node
//! sends the current shape here. So a frame that will not decode is
//! malformed, which is a fact worth one code of its own and not a format
//! question.
//!
//! Recorded per peer, because `simple.md:795-799` asks for a broadcast and a
//! row counting judgments without their recipients could not tell one node
//! publishing five times from a broadcast that reached five auditors.

use std::sync::Mutex;

use jam_types::Decode;
use jamnp_s::codec::ce141_145::Judgment;
use m2_scenario::dsl::{ObsKind, ObsLog};
use m2_scenario::scenarios::n5::HeardJudgment;
use m2_scenario::scenarios::obs::NUT_SENT_BAD_145;

use crate::emu::{lock, record};

/// Decode one CE 145 frame and record the judgments it carried.
///
/// A frame that will not decode is recorded as such and otherwise ignored:
/// the lane reports it, and inventing a judgment from bytes nobody could
/// read would put a defect in the wrong row.
pub fn handle_inbound_judgment(
    content: &[u8],
    peer: u16,
    at_wall_ms: u64,
    obs: &Mutex<ObsLog>,
    heard: &Mutex<Vec<HeardJudgment>>,
) {
    let Some(judgments) = decode_batch(content) else {
        record(obs, peer, ObsKind::Other(NUT_SENT_BAD_145));
        return;
    };
    // An empty message is a well-formed message carrying nothing. It is not
    // a judgment and is not a defect, so it is recorded as neither.
    for judgment in judgments {
        record(obs, peer, ObsKind::Ce145Judgment);
        lock(heard).push(HeardJudgment {
            peer,
            at_wall_ms,
            judgment,
        });
    }
}

/// `[Judgment]`: the items concatenated, with no `len++` in front of them
/// (`simple.md:148-152`, `:825`).
///
/// The count comes from the message length and nothing else, so the payload
/// must be consumed exactly -- a frame with a trailing byte is refused
/// rather than read as the judgments it happens to start with. Each element
/// is self-delimiting through its `Validity` discriminator, which is what
/// makes the bare sequence readable at all: a positive judgment is 103
/// bytes and a negative one carries its guarantees, and nothing in front
/// says which is coming.
fn decode_batch(payload: &[u8]) -> Option<Vec<Judgment>> {
    let mut input = payload;
    let mut out = Vec::new();
    while !input.is_empty() {
        out.push(Judgment::decode(&mut input).ok()?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jam_types::Encode;
    use jamnp_s::codec::ce141_145::{Guarantee, GuaranteeSignature, Validity};

    fn log() -> Mutex<ObsLog> {
        Mutex::new(ObsLog::default())
    }

    fn codes(obs: &Mutex<ObsLog>) -> Vec<u8> {
        lock(obs)
            .events()
            .iter()
            .map(|(_, e)| e.kind.code())
            .collect()
    }

    fn valid(report: u8) -> Judgment {
        Judgment {
            epoch_index: 7,
            validator_index: 5,
            validity: Validity::Valid,
            report_hash: [report; 32],
            signature: [9u8; 64],
        }
    }

    fn invalid(report: u8) -> Judgment {
        Judgment {
            validity: Validity::Invalid(Guarantee {
                slot: 11,
                signatures: vec![GuaranteeSignature {
                    validator_index: 1,
                    signature: [2u8; 64],
                }],
            }),
            ..valid(report)
        }
    }

    #[test]
    fn a_judgment_is_recorded_against_the_peer_that_sent_it() {
        let (obs, heard) = (log(), Mutex::new(Vec::new()));
        handle_inbound_judgment(&valid(1).encode(), 3, 400, &obs, &heard);
        assert_eq!(codes(&obs), vec![ObsKind::Ce145Judgment.code()]);
        let heard = lock(&heard);
        assert_eq!(heard.len(), 1);
        assert_eq!(heard[0].peer, 3);
        assert_eq!(heard[0].at_wall_ms, 400);
        assert_eq!(heard[0].judgment.report_hash, [1u8; 32]);
    }

    /// `simple.md:813-815` allows judgments about different reports to share
    /// a message, and the sequence carries no count. Reading only the first
    /// would lose the rest silently, which is the failure this pins.
    #[test]
    fn a_batch_yields_every_judgment_in_it() {
        let (obs, heard) = (log(), Mutex::new(Vec::new()));
        let mut batch = valid(1).encode();
        batch.extend_from_slice(&valid(2).encode());
        batch.extend_from_slice(&valid(3).encode());
        handle_inbound_judgment(&batch, 0, 0, &obs, &heard);
        assert_eq!(codes(&obs).len(), 3);
        let heard = lock(&heard);
        let reports: Vec<u8> = heard.iter().map(|h| h.judgment.report_hash[0]).collect();
        assert_eq!(reports, vec![1, 2, 3]);
    }

    /// The two shapes have different lengths and no prefix says which is
    /// coming, so a batch mixing them is the case that proves the elements
    /// are self-delimiting rather than merely fixed-size.
    #[test]
    fn a_batch_may_mix_positive_and_negative_judgments() {
        let (obs, heard) = (log(), Mutex::new(Vec::new()));
        let mut batch = valid(1).encode();
        batch.extend_from_slice(&invalid(2).encode());
        batch.extend_from_slice(&valid(3).encode());
        assert_ne!(valid(1).encode().len(), invalid(2).encode().len());
        handle_inbound_judgment(&batch, 0, 0, &obs, &heard);
        let heard = lock(&heard);
        assert_eq!(heard.len(), 3);
        assert_eq!(heard[1].judgment, invalid(2));
    }

    /// A bare sequence takes its length from the message, so trailing bytes
    /// are not slack to ignore: the frame is refused whole. Without this the
    /// decoder would report the judgments it managed to read and the lane
    /// would grade a malformed message as a good one.
    #[test]
    fn a_frame_with_a_trailing_byte_is_refused_whole() {
        let (obs, heard) = (log(), Mutex::new(Vec::new()));
        let mut batch = valid(1).encode();
        batch.push(0xff);
        handle_inbound_judgment(&batch, 1, 0, &obs, &heard);
        assert_eq!(codes(&obs), vec![NUT_SENT_BAD_145]);
        assert!(lock(&heard).is_empty());
    }

    /// `Vec`'s own `Encode` writes a compact length first. That byte is what
    /// `findings.md` §33 cost, and a node that wrote it must fail the format
    /// row rather than be quietly tolerated here.
    #[test]
    fn a_length_prefixed_batch_is_not_a_bare_sequence() {
        let (obs, heard) = (log(), Mutex::new(Vec::new()));
        handle_inbound_judgment(&vec![valid(1)].encode(), 1, 0, &obs, &heard);
        assert_eq!(codes(&obs), vec![NUT_SENT_BAD_145]);
        assert!(lock(&heard).is_empty());
    }

    #[test]
    fn undecodable_bytes_are_recorded_and_produce_no_judgment() {
        let (obs, heard) = (log(), Mutex::new(Vec::new()));
        handle_inbound_judgment(&[1, 2, 3], 1, 0, &obs, &heard);
        assert_eq!(codes(&obs), vec![NUT_SENT_BAD_145]);
        assert!(lock(&heard).is_empty());
    }

    #[test]
    fn an_empty_frame_is_neither_a_judgment_nor_a_defect() {
        let (obs, heard) = (log(), Mutex::new(Vec::new()));
        handle_inbound_judgment(&[], 1, 0, &obs, &heard);
        assert!(codes(&obs).is_empty());
        assert!(lock(&heard).is_empty());
    }
}
