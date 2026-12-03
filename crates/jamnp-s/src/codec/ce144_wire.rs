//! The CE 144 seam: one normalised announcement, two wire shapes.
//!
//! `simple.md` replaced CE 144 at `aa0e2b8` and polkajam's `main` has not
//! followed (`findings.md` §32). So the lane that grades an auditor cannot
//! assume which bytes arrive, and this module is the one place that
//! difference is allowed to exist. Everything above it works on
//! [`SeenAnnouncement`], which both shapes decode into.
//!
//! The split is deliberate and is the whole point of the module. What an
//! auditor *owes* -- announce when newly required, never announce a report
//! twice, announce nothing for a block that made nothing available -- is a
//! duty neither revision changed, and a row asserting it is worth having
//! against whichever format the node speaks. What changed is the carrier.
//! Keeping the carrier here means the lane above does not mention a format
//! at all, and the day polkajam lands the redesign the switch is a decode,
//! not a rewrite.
//!
//! ## The two shapes
//!
//! Current (`simple.md:778`), one value per announcement, batched as a bare
//! sequence:
//!
//! ```text
//! Header Hash ++ Validator Index ++ Intent ++ Bandersnatch Signature(96)
//! ```
//!
//! Superseded (pre-`aa0e2b8`, and what polkajam `main` sends today), one
//! value per *message*:
//!
//! ```text
//! Header Hash ++ Tranche ++ len++[Core Index ++ Work-Report Hash] ++ Ed25519(64)
//! ```
//!
//! They differ in four ways at once -- a declared tranche where the current
//! revision derives it, declared cores where the current revision derives
//! them from the signature, a 64-byte signature where the current one is 96,
//! and no validator index, the signer being implicit in the connection. That
//! is why neither can be read as a damaged version of the other, and why
//! [`decode`] reports which it found rather than coercing.

use codec::{Decode, Encode};
use jam_types::HeaderHash;

use super::ce141_145::{Announcement, Intent};

/// The superseded CE 144 announcement body: declared cores and an Ed25519
/// signature over them.
///
/// `Announcement = len++[Core Index ++ Work-Report Hash] ++ Ed25519 Signature`
/// in the revision before `aa0e2b8`. Restored from the codec `findings.md`
/// §28 deleted, unchanged, because the node still sends it.
#[derive(Clone, Debug, Eq, PartialEq, Encode, Decode)]
pub struct SupersededAnnouncement {
    /// Cores and work-report hashes the auditor declares an intent to audit.
    pub entries: Vec<(u16, [u8; 32])>,
    /// Ed25519 signature over the announcement statement.
    pub signature: [u8; 64],
}

/// The superseded CE 144 message: `Header Hash ++ Tranche ++ Announcement`.
///
/// One announcement per message, not a sequence: batching arrived with the
/// same revision that changed the shape (`simple.md:773`), so a node sending
/// this format sends one stream per announcement.
#[derive(Clone, Debug, Eq, PartialEq, Encode, Decode)]
pub struct SupersededMessage {
    /// Header hash of the block being audited.
    pub header_hash: HeaderHash,
    /// The tranche the auditor committed in, declared rather than derived.
    pub tranche: u8,
    /// The announced work-reports.
    pub announcement: SupersededAnnouncement,
}

/// Which revision's CE 144 a message was read as.
///
/// Carried on every [`SeenAnnouncement`] so a lane can report the divergence
/// in a row of its own instead of every row failing for one reason
/// (`findings.md` §32).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shape {
    /// `simple.md` at the pinned revision.
    Current,
    /// The revision `aa0e2b8` replaced, which polkajam `main` still sends.
    Superseded,
}

/// One announcement, in the terms a lane grades: who announced, about which
/// block, naming which `(core, report)` pairs.
///
/// Fields a shape does not carry are `None`, and that is information rather
/// than a gap: a current-revision initial-tranche announcement has no
/// `entries` because the signature selects them, and a superseded one has no
/// `validator` because the signer is the connection's key. A lane that needs
/// a field the arriving shape does not carry has to say so, which is better
/// than reading a default and grading it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeenAnnouncement {
    /// The revision this was read as.
    pub shape: Shape,
    /// The block whose newly available reports are being audited.
    pub header_hash: [u8; 32],
    /// The announcing validator, where the shape declares one.
    pub validator: Option<u16>,
    /// The tranche, where the shape declares one.
    ///
    /// `None` on the current revision by design: the tranche is derived from
    /// the signature's VRF output and is not a field (`simple.md:769-771`).
    pub tranche: Option<u8>,
    /// The `(core, report)` pairs declared, where the shape declares them.
    ///
    /// `None` on a current-revision initial-tranche announcement, whose
    /// cores are *not* declared (`simple.md:762-764`); `Some` on a later
    /// tranche, which names exactly one, and on every superseded
    /// announcement, which names all of them.
    pub declared: Option<Vec<(u16, [u8; 32])>>,
    /// The signature as it arrived: 96 bytes of Bandersnatch on the current
    /// revision, 64 of Ed25519 on the superseded one.
    pub signature: Vec<u8>,
}

/// Read a CE 144 payload as whichever revision it is.
///
/// Tries the current revision first and falls back to the superseded one.
/// **Both paths must consume the payload exactly**, and that is what makes
/// the fallback safe rather than merely likely to be right: a message that
/// fails the first grammar is handed to the second, and without the
/// exactness check the second would accept damaged input and report an
/// honest-looking announcement of nothing. The tests pin both halves of the
/// argument -- that well-formed messages of the two shapes share no size
/// below 1050 bytes, which nothing sends, and that the nearest near-miss a
/// damaged message can reach is refused.
///
/// An empty payload is `Ok(vec![])`: the current revision's message is a bare
/// sequence, so zero announcements is a well-formed message carrying none,
/// and reporting it as a decode failure would turn a node saying nothing into
/// a node saying something wrong.
pub fn decode(payload: &[u8]) -> Result<Vec<SeenAnnouncement>, codec::Error> {
    if payload.is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(current) = decode_current(payload) {
        return Ok(current);
    }
    let mut input = payload;
    let message = SupersededMessage::decode(&mut input)?;
    if !input.is_empty() {
        return Err(codec::Error::from(
            "trailing bytes after a superseded CE 144 message",
        ));
    }
    Ok(vec![SeenAnnouncement {
        shape: Shape::Superseded,
        header_hash: message.header_hash.0,
        validator: None,
        tranche: Some(message.tranche),
        declared: Some(message.announcement.entries),
        signature: message.announcement.signature.to_vec(),
    }])
}

/// The current revision's `[Announcement]`: a bare sequence, so the payload
/// must be consumed exactly (`simple.md:148-152`).
fn decode_current(payload: &[u8]) -> Result<Vec<SeenAnnouncement>, codec::Error> {
    let mut input = payload;
    let mut out = Vec::new();
    while !input.is_empty() {
        let announcement = Announcement::decode(&mut input)?;
        out.push(SeenAnnouncement {
            shape: Shape::Current,
            header_hash: announcement.header_hash.0,
            validator: Some(announcement.validator_index),
            tranche: None,
            declared: match announcement.intent {
                Intent::Initial => None,
                Intent::Later(core) => Some(vec![(core, [0u8; 32])]),
            },
            signature: announcement.signature.to_vec(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn superseded(cores: usize) -> SupersededMessage {
        SupersededMessage {
            header_hash: HeaderHash([7u8; 32]),
            tranche: 0,
            announcement: SupersededAnnouncement {
                entries: (0..cores).map(|i| (i as u16, [i as u8; 32])).collect(),
                signature: [9u8; 64],
            },
        }
    }

    fn current(n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..n {
            out.extend_from_slice(
                &Announcement {
                    header_hash: HeaderHash([1u8; 32]),
                    validator_index: i as u16,
                    intent: Intent::Initial,
                    signature: [2u8; 96],
                }
                .encode(),
            );
        }
        out
    }

    #[test]
    fn the_superseded_message_reads_as_what_the_node_sends() {
        let seen = decode(&superseded(1).encode()).expect("decodes");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].shape, Shape::Superseded);
        assert_eq!(seen[0].tranche, Some(0));
        assert_eq!(seen[0].declared, Some(vec![(0, [0u8; 32])]));
        assert_eq!(seen[0].signature.len(), 64);
        // The signer is the connection's key, not a field.
        assert_eq!(seen[0].validator, None);
    }

    #[test]
    fn a_current_initial_announcement_declares_no_cores() {
        let seen = decode(&current(1)).expect("decodes");
        assert_eq!(seen[0].shape, Shape::Current);
        assert_eq!(seen[0].validator, Some(0));
        // Not an empty list: the cores are derived from the signature, and a
        // lane must be able to tell "none declared" from "declared none".
        assert_eq!(seen[0].declared, None);
        assert_eq!(seen[0].signature.len(), 96);
    }

    #[test]
    fn a_current_message_carrying_two_announcements_reads_as_two() {
        // `simple.md:773`: batching is the current revision's, and a lane
        // that read one value per message would fail a conforming node on
        // its first batch.
        let seen = decode(&current(2)).expect("decodes");
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1].validator, Some(1));
    }

    #[test]
    fn an_empty_payload_is_no_announcements_rather_than_a_bad_message() {
        assert_eq!(decode(&[]).expect("decodes"), Vec::new());
    }

    #[test]
    fn trailing_bytes_after_a_superseded_message_are_a_decode_failure() {
        let mut padded = superseded(1).encode();
        padded.push(0);
        assert!(decode(&padded).is_err());
    }

    #[test]
    fn a_damaged_current_announcement_is_refused_rather_than_read_as_the_other_shape() {
        // The risk a fallback decoder carries: a message that fails the
        // first grammar is handed to the second, which may accept it and
        // report the wrong thing instead of nothing. A current announcement
        // is 131 bytes and a one-core superseded message is 132, so one
        // trailing byte brings a damaged current message to exactly a
        // superseded length -- the nearest thing to a collision either shape
        // can reach.
        //
        // Requiring both paths to consume the payload exactly is what keeps
        // it a refusal. Read as superseded, those bytes give a zero-entry
        // announcement and leave 34 bytes over, and the leftovers are the
        // signal. Without the exactness check this would decode, and a lane
        // would grade a damaged message as an honest announcement of
        // nothing.
        let mut padded = current(1);
        padded.push(0);
        assert!(decode(&padded).is_err());
    }

    #[test]
    fn the_two_shapes_do_not_overlap_at_any_size_either_sends() {
        // Why `decode` may try one and fall back to the other without
        // risking a misread. The superseded message is 98 + 34n bytes; a
        // batch of k current announcements is a sum of k terms, each 131
        // (initial) or 133 (later). Enumerated well past anything a real
        // preset reaches -- 28 cores is the full-size core count, 12 is a
        // batch no node builds -- the sets are disjoint until 1050 bytes.
        let superseded_sizes: Vec<usize> = (0..=28).map(|n| 98 + 34 * n).collect();
        let mut current_sizes = std::collections::HashSet::new();
        for k in 1..=12usize {
            for later in 0..=k {
                current_sizes.insert(131 * (k - later) + 133 * later);
            }
        }
        let collisions: Vec<usize> = superseded_sizes
            .iter()
            .copied()
            .filter(|n| current_sizes.contains(n))
            .collect();
        assert_eq!(
            collisions,
            vec![1050],
            "the only size both shapes can take is 1050 bytes"
        );

        // And the sizes that actually arrive are nowhere near it. At tiny
        // there are two active cores, so a superseded announcement is at
        // most 98 + 68 bytes.
        assert!(superseded(2).encode().len() < 1050);
        assert!(current(4).len() < 1050);
    }

    #[test]
    fn the_superseded_byte_layout_is_the_one_the_node_was_measured_sending() {
        // `findings.md` §32 recorded 132 bytes off the wire for a
        // one-core announcement: 32 header hash, 1 tranche, 1 compact
        // length, 2 core, 32 report, 64 signature. If this codec drifts from
        // that, the lane stops reading the node rather than failing loudly.
        let bytes = superseded(1).encode();
        assert_eq!(bytes.len(), 132);
        assert_eq!(&bytes[..32], &[7u8; 32]);
        assert_eq!(bytes[32], 0, "tranche");
        assert_eq!(bytes[33], 1, "length of one entry");
        assert_eq!(&bytes[34..36], &[0, 0], "core index 0, little-endian u16");
    }
}
