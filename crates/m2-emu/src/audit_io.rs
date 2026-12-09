//! CE 144: receiving the audit announcements the NUT broadcasts
//! (`simple.md:746-785`), and CE 147's serve side (`:585-598`).
//!
//! The lane this feeds is N5. CE 144 is receive-only: `simple.md:749-751`
//! makes the announcement a duty of *"auditors of a block (defined to be the
//! prior validator set)"*, broadcast to all other such auditors, so the
//! harness's emulated validators are the audience and have nothing to send
//! back -- the protocol is `--> [Announcement] --> FIN <-- FIN`.
//!
//! CE 147 is not. There the node is the auditor and the harness is the
//! guarantor it asks for a bundle (`:589-590`), so this module answers. It
//! had to start answering before the request-side row could exist: until
//! 2026-12-09 the stream dispatch had no CE 147 arm and **reset** anything
//! the node opened on it, which a row grading "did the node ask" reads as a
//! node that never asked (`findings.md` §55).
//!
//! What arrives may be either revision's shape, which is
//! `jamnp_s::codec::ce144_wire`'s problem and not this module's. Here the
//! announcement is recorded per peer, because *which* auditors heard it is
//! part of what `:750-753` asks for -- a broadcast that reached one
//! neighbour is not a broadcast -- and because a row that counted messages
//! without their sender could not tell one node announcing twice from two
//! nodes announcing once.

use std::sync::Mutex;

use jam_types::Decode;
use jamnp_s::codec::ce137_148::BundleRequest;
use jamnp_s::codec::ce144_wire::{self, SeenAnnouncement, Shape};
use m2_scenario::dsl::{ObsKind, ObsLog};
use m2_scenario::scenarios::n5::{BundleAsked, HeardAnnouncement};
use m2_scenario::scenarios::obs::{
    EMU_REFUSED_147, EMU_SERVED_147, NUT_SENT_144, NUT_SENT_147, NUT_SENT_BAD_144,
    NUT_SENT_BAD_147, NUT_SENT_SUPERSEDED_144,
};

use crate::emu::{lock, record};

/// Decode one CE 144 frame and record what it said.
///
/// A frame that decodes as neither revision is recorded as such and
/// otherwise ignored: the lane reports it, and inventing an announcement
/// from bytes nobody could read would put a defect in the wrong row.
pub fn handle_inbound_announcement(
    content: &[u8],
    peer: u16,
    at_wall_ms: u64,
    obs: &Mutex<ObsLog>,
    heard: &Mutex<Vec<HeardAnnouncement>>,
) {
    let Ok(announcements) = ce144_wire::decode(content) else {
        record(obs, peer, ObsKind::Other(NUT_SENT_BAD_144));
        return;
    };
    // An empty message is a well-formed message carrying nothing. It is not
    // an announcement and is not a defect, so it is recorded as neither.
    for announcement in announcements {
        record(obs, peer, ObsKind::Other(NUT_SENT_144));
        if announcement.shape == Shape::Superseded {
            record(obs, peer, ObsKind::Other(NUT_SENT_SUPERSEDED_144));
        }
        lock(heard).push(HeardAnnouncement {
            peer,
            at_wall_ms,
            announcement,
        });
    }
}

/// The announcements one peer heard, in the order they arrived.
pub fn by_peer(heard: &[HeardAnnouncement], peer: u16) -> Vec<&SeenAnnouncement> {
    heard
        .iter()
        .filter(|h| h.peer == peer)
        .map(|h| &h.announcement)
        .collect()
}

/// Serve a CE 147 bundle request the NUT opened (`simple.md:585-598`).
///
/// The request side of a protocol the harness only ever served before --
/// and, until this existed, *refused*: CE 147 had no arm in the stream
/// dispatch, so a node that did ask a guarantor for a bundle had the stream
/// reset, and `n5_requested_the_bundle_for_auditing` would have reported
/// silence where the node was asking. The same defect as CE 145's, found
/// the same way and worth the same sentence (`findings.md` §51, §55).
///
/// `--> Erasure-Root --> FIN <-- Work-Package Bundle <-- FIN`. The reply
/// carries no kind byte: the node opened the stream, so what comes back on
/// it is a bare message.
///
/// A root the harness holds no bundle for gets a bare FIN. That is not a
/// defect on either side -- an auditor may ask a guarantor that does not
/// hold what it wants, and `:590`'s CE 138 recovery is what it does next --
/// so it is recorded as a request that was not served rather than not
/// recorded at all.
pub async fn handle_inbound_bundle_request(
    content: &[u8],
    send: &mut jamnp_s::transport::SendHalf,
    peer: u16,
    at_wall_ms: u64,
    obs: &Mutex<ObsLog>,
    asked: &Mutex<Vec<BundleAsked>>,
    reports: &Mutex<Vec<m2_reference::reports::ScheduledReport>>,
) {
    let mut input = content;
    let Ok(request) = BundleRequest::decode(&mut input) else {
        record(obs, peer, ObsKind::Other(NUT_SENT_BAD_147));
        return;
    };
    if !input.is_empty() {
        record(obs, peer, ObsKind::Other(NUT_SENT_BAD_147));
        return;
    }
    record(obs, peer, ObsKind::Other(NUT_SENT_147));
    let erasure_root = request.erasure_root;
    let bundle = lock(reports)
        .iter()
        .find(|r| r.erasure_root == erasure_root)
        .map(|r| r.bundle.clone());
    lock(asked).push(BundleAsked {
        peer,
        at_wall_ms,
        erasure_root,
        served: bundle.is_some(),
    });
    match bundle {
        Some(bundle) => {
            record(obs, peer, ObsKind::Other(EMU_SERVED_147));
            eprintln!(
                "[audit] validator {peer} served the NUT a {} byte bundle over CE 147; N5's \
                 request-side row has its subject",
                bundle.len()
            );
            let _ = send
                .write_all(&jamnp_s::framing::frame_message(&bundle))
                .await;
        }
        None => record(obs, peer, ObsKind::Other(EMU_REFUSED_147)),
    }
    send.finish();
}

#[cfg(test)]
mod tests {
    use super::*;
    use jam_types::Encode;
    use jam_types::HeaderHash;
    use jamnp_s::codec::ce141_145::{Announcement, Intent};

    fn log() -> Mutex<ObsLog> {
        Mutex::new(ObsLog::default())
    }

    fn codes(obs: &Mutex<ObsLog>) -> Vec<u8> {
        lock(obs)
            .events()
            .iter()
            .filter_map(|(_, e)| match e.kind {
                ObsKind::Other(code) => Some(code),
                _ => None,
            })
            .collect()
    }

    fn current_announcement() -> Vec<u8> {
        Announcement {
            header_hash: HeaderHash([3u8; 32]),
            validator_index: 1,
            intent: Intent::Initial,
            signature: [4u8; 96],
        }
        .encode()
    }

    #[test]
    fn an_announcement_is_recorded_against_the_peer_that_sent_it() {
        let (obs, heard) = (log(), Mutex::new(Vec::new()));
        handle_inbound_announcement(&current_announcement(), 2, 100, &obs, &heard);
        assert_eq!(codes(&obs), vec![NUT_SENT_144]);
        let heard = lock(&heard);
        assert_eq!(heard.len(), 1);
        assert_eq!(heard[0].peer, 2);
        assert_eq!(heard[0].at_wall_ms, 100);
    }

    #[test]
    fn the_superseded_shape_is_recorded_as_an_announcement_and_as_a_divergence() {
        // Both codes, not one. A run against the pinned node must still see
        // that it announced -- the duty it is being graded on -- and the
        // format is a separate fact that one row of its own reads.
        let message = ce144_wire::SupersededMessage {
            header_hash: HeaderHash([5u8; 32]),
            tranche: 0,
            announcement: ce144_wire::SupersededAnnouncement {
                entries: vec![(0, [6u8; 32])],
                signature: [7u8; 64],
            },
        };
        let (obs, heard) = (log(), Mutex::new(Vec::new()));
        handle_inbound_announcement(&message.encode(), 1, 0, &obs, &heard);
        assert_eq!(codes(&obs), vec![NUT_SENT_144, NUT_SENT_SUPERSEDED_144]);
        assert_eq!(lock(&heard).len(), 1);
    }

    #[test]
    fn a_batch_is_recorded_as_every_announcement_it_carries() {
        let mut batch = current_announcement();
        batch.extend_from_slice(&current_announcement());
        let (obs, heard) = (log(), Mutex::new(Vec::new()));
        handle_inbound_announcement(&batch, 1, 0, &obs, &heard);
        assert_eq!(codes(&obs), vec![NUT_SENT_144, NUT_SENT_144]);
        assert_eq!(lock(&heard).len(), 2);
    }

    #[test]
    fn an_undecodable_frame_records_a_fault_and_invents_no_announcement() {
        let (obs, heard) = (log(), Mutex::new(Vec::new()));
        handle_inbound_announcement(&[1, 2, 3], 1, 0, &obs, &heard);
        assert_eq!(codes(&obs), vec![NUT_SENT_BAD_144]);
        assert!(lock(&heard).is_empty());
    }

    #[test]
    fn an_empty_message_is_neither_an_announcement_nor_a_fault() {
        // A bare sequence of zero values. Recording it as an announcement
        // would credit the node with a duty it has not performed; recording
        // it as a fault would invent one.
        let (obs, heard) = (log(), Mutex::new(Vec::new()));
        handle_inbound_announcement(&[], 1, 0, &obs, &heard);
        assert!(codes(&obs).is_empty());
        assert!(lock(&heard).is_empty());
    }

    #[test]
    fn announcements_are_readable_per_peer() {
        let (obs, heard) = (log(), Mutex::new(Vec::new()));
        handle_inbound_announcement(&current_announcement(), 1, 0, &obs, &heard);
        handle_inbound_announcement(&current_announcement(), 2, 0, &obs, &heard);
        handle_inbound_announcement(&current_announcement(), 1, 0, &obs, &heard);
        let heard = lock(&heard);
        assert_eq!(by_peer(&heard, 1).len(), 2);
        assert_eq!(by_peer(&heard, 2).len(), 1);
        assert!(by_peer(&heard, 3).is_empty());
    }
}
