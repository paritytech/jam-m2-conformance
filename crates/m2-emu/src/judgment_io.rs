//! CE 145 in both directions, and the CE 136 it provokes
//! (`simple.md:787-828`, `:487-504`, `:800-806`).
//!
//! The lane this feeds is N5. The protocol is `--> [Judgment] --> FIN <--
//! FIN`: the auditor talks, the validator listens. The harness does both
//! halves. It listens to the judgments the node publishes, which is what
//! §51 built; and it publishes negative judgments of its own, which is what
//! §52 added, because `:800-806` is a list of things a node owes on being
//! *told* a report is invalid and no run can grade them until something
//! tells it. A CE 136 arriving here is one of those things: the node asking
//! for a report the harness claimed was bad.
//!
//! The emulator's job on the receive half is to listen rather than reset,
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

use std::sync::{Arc, Mutex};

use jam_types::{Decode, Encode};
use jamnp_s::codec::ce131_136::WorkReportRequest;
use jamnp_s::codec::ce141_145::Judgment;
use jamnp_s::framing::{frame, CE145};
use jamnp_s::trace::{Direction as TraceDir, Trace};
use jamnp_s::transport::{Conn, RecvHalf};
use m2_scenario::dsl::{ObsKind, ObsLog};
use m2_scenario::scenarios::n5::{HeardJudgment, JudgmentAnswer, PublishedJudgment, ReportAsked};
use m2_scenario::scenarios::obs::{
    EMU_SENT_145, EMU_SERVED_136, NUT_REFUSED_145, NUT_SENT_136, NUT_SENT_BAD_136, NUT_SENT_BAD_145,
};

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

/// Decode one CE 136 frame and record the report the NUT asked for.
///
/// `simple.md:487-504`. The emulator answers nothing: the only CE 136 a run
/// provokes names a report nobody built, so there is no work-report to send
/// and a FIN is the whole truthful answer. What matters to the lane is that
/// the question was asked, and of whom -- `:495-496` says to ask the
/// validator that published the negative judgment first.
pub async fn handle_inbound_report_request(
    content: &[u8],
    send: &mut jamnp_s::transport::SendHalf,
    peer: u16,
    at_wall_ms: u64,
    obs: &Mutex<ObsLog>,
    asked: &Mutex<Vec<ReportAsked>>,
    reports: &Mutex<Vec<m2_reference::reports::ScheduledReport>>,
) {
    let mut input = content;
    let Ok(request) = WorkReportRequest::decode(&mut input) else {
        record(obs, peer, ObsKind::Other(NUT_SENT_BAD_136));
        return;
    };
    if !input.is_empty() {
        record(obs, peer, ObsKind::Other(NUT_SENT_BAD_136));
        return;
    }
    record(obs, peer, ObsKind::Other(NUT_SENT_136));
    let report_hash = request.report_hash.0;
    lock(asked).push(ReportAsked {
        peer,
        at_wall_ms,
        report_hash,
    });
    // Served if the harness has it, which it does for both of this run's
    // reports -- the one distributed over CE 135 and the one withheld. The
    // duties after `:801` all need the node to end up holding the report,
    // and a harness that asked a node to chase a report and then would not
    // hand it over would be grading the node on something it had made
    // impossible (`findings.md` §55).
    //
    // No reply at all for a hash the harness does not hold, which is what
    // `:487-504` leaves for that case: the protocol has one answer shape
    // and no refusal, so a bare FIN is the only thing a validator that does
    // not have the report can send.
    let served = lock(reports)
        .iter()
        .find(|r| r.report_hash == report_hash)
        .map(|r| r.report_wire.clone());
    if let Some(wire) = served {
        record(obs, peer, ObsKind::Other(EMU_SERVED_136));
        eprintln!(
            "[judgment] validator {peer} served the NUT report {} over CE 136",
            hex4(&report_hash)
        );
        let _ = send
            .write_all(&jamnp_s::framing::frame_message(&wire))
            .await;
    }
    send.finish();
}

/// Publish one negative judgment to the NUT over CE 145.
///
/// One message then FIN, which is the whole protocol from this side
/// (`simple.md:823-827`): the auditor talks and the validator listens, so
/// there is no answer to read. Whether the node acted on it shows up on the
/// *other* connections, as a forward, and on this one as a CE 136 -- not
/// here.
///
/// Returns what went out, or `None` if it did not, so the caller can give
/// its claim back rather than spend the run's one probe on a stream that
/// never opened. That give-back is the whole lesson of `findings.md` §50,
/// and §52 is what its absence cost a third time.
pub async fn publish_judgment(
    connection: &Conn,
    judgment: Judgment,
    report_held_by_the_node: bool,
    peer: u16,
    trace: &Arc<Mutex<Trace>>,
    obs: &Mutex<ObsLog>,
) -> Option<PublishedJudgment> {
    let Ok((mut send, mut recv)) = connection.open_bi().await else {
        return None;
    };
    let wire = frame(CE145, &judgment.encode());
    crate::emu::trace_record(peer, CE145, send.id(), &wire, trace, TraceDir::Rx);
    if send.write_all(&wire).await.is_err() {
        return None;
    }
    send.finish();
    record(obs, peer, ObsKind::Other(EMU_SENT_145));
    let answer = read_the_answer(&mut recv, connection).await;
    if let JudgmentAnswer::Refused(why) = &answer {
        record(obs, peer, ObsKind::Other(NUT_REFUSED_145));
        eprintln!("[judgment] validator {peer} published a judgment and the NUT refused it: {why}");
    }
    Some(PublishedJudgment {
        peer,
        at_wall_ms: jamnp_s::trace::wall_ts(),
        judgment,
        report_held_by_the_node,
        answer,
    })
}

/// How long to wait for the node's FIN before calling it no answer.
///
/// A node that refuses answers at once -- polkajam's size check fires before
/// it has read the frame -- and a node that accepts closes its half as soon
/// as it has read, so this bounds a wait that in practice is milliseconds.
const ANSWER_WAIT_SECS: u64 = 5;

/// Read the node's half of a CE 145 stream, which is its whole answer.
///
/// `simple.md:823-827` gives the auditor's side as `--> [Judgment] --> FIN`
/// and the validator's as `<-- FIN`. There is no reply message, so what the
/// node does with its half is the only thing it says: a clean end means it
/// read the frame, and anything else means it would not take it.
///
/// Bytes arriving here are not a protocol error this function rules on --
/// it keeps reading to the end and reports what the end was. A node sending
/// a reply on a protocol with no reply is a different defect from refusing,
/// and belongs to a different row than the one this feeds.
async fn read_the_answer(recv: &mut RecvHalf, connection: &Conn) -> JudgmentAnswer {
    let clock = jamnp_s::clock::current();
    let deadline = clock.sleep(std::time::Duration::from_secs(ANSWER_WAIT_SECS));
    tokio::pin!(deadline);
    let mut buf = [0u8; 256];
    loop {
        tokio::select! {
            biased;
            () = &mut deadline => return JudgmentAnswer::NoAnswer,
            read = recv.read(&mut buf) => match read {
                Ok(None) => return JudgmentAnswer::Read,
                Ok(Some(_)) => continue,
                Err(e) => {
                    // The connection's reason where it has one: a node that
                    // closed the whole connection over one frame said why,
                    // and that sentence is the finding.
                    return JudgmentAnswer::Refused(match connection.end_reason() {
                        Some(end) => end.to_string(),
                        None => e.to_string(),
                    });
                }
            },
        }
    }
}

/// How long to wait for the node to publish a judgment of its own before
/// giving up on the forwarding probe.
///
/// The probe needs a report the node holds, and the only evidence the
/// harness has that it holds one is a judgment it published about it. That
/// arrives a few milliseconds after the announcement, which arrives once a
/// block makes a report available -- about ninety seconds into a run with
/// the current submission schedule, and later if a submission slips.
const PROBE_WAIT_MS: u64 = 1_000;

/// Publish this run's negative judgments to the NUT (`simple.md:800-806`).
///
/// Two probes, and they are different questions, not one question asked
/// twice:
///
/// - a judgment about a report the node **holds**, which reaches the
///   forwarding duty and nothing else, because a node that guaranteed and
///   audited the report owes neither the fetch of `:801` nor the audit of
///   `:805-806`;
/// - a judgment about a report the node has **never seen**, which reaches
///   the fetch duty of `:801`, the bundle request of `:589-590` and the
///   audit of `:805-806`.
///
/// The second names a report the harness guaranteed for real and
/// deliberately never distributed, carrying the guarantees `:807` asks for.
/// It used to name `0xd1` repeated -- a hash nobody built -- and a node
/// that declined to chase a report it cannot place had not broken anything,
/// which is what kept the fetch row soft. A report the real cohort really
/// signed closes that reading, and the harness serves it when asked
/// (`findings.md` §55).
///
/// Both wait for the node to judge something of its own, which is both the
/// forwarding probe's subject and the harness's evidence that the node is
/// auditing at all. The timing is not incidental: publishing the second one
/// early cost three N0 rows in `ce145-recv-2`, because the node closes the
/// connection over a negative judgment and that close landed in front of
/// work another lane was doing on it (`findings.md` §53).
///
/// Each is claimed once per run and the claim is **given back** if the
/// stream does not open. That is the third time this pattern has mattered:
/// `findings.md` §24 introduced the give-back, §50 is where its absence cost
/// a row, and §52 is the N3 distributor that still loses its plan the same
/// way.
#[allow(clippy::too_many_arguments)]
pub async fn drive_judgment_probes(
    connection: &Conn,
    peer: u16,
    judgments: &Arc<Mutex<Vec<HeardJudgment>>>,
    reports: &Arc<Mutex<Vec<m2_scenario::scenarios::n3::ReportSeen>>>,
    withheld: &Arc<Mutex<Option<m2_reference::reports::ScheduledReport>>>,
    claimed_held: &Arc<Mutex<bool>>,
    claimed_unknown: &Arc<Mutex<bool>>,
    published: &Arc<Mutex<Vec<PublishedJudgment>>>,
    deadline_secs: u64,
    trace: &Arc<Mutex<Trace>>,
    obs: &Arc<Mutex<ObsLog>>,
) {
    let deadline = jamnp_s::trace::wall_ts() + deadline_secs * 1_000;
    loop {
        if let Some(subject) = held_report(judgments, reports) {
            // The unknown-report probe needs nothing from the run and was
            // posed at once, until a run measured what that cost. The node
            // closes the connection over a negative judgment (§53), and at
            // `t=0` that close landed in front of N0's own work: in
            // `ce145-recv-2` the CE 129 request that fires at 20 s never
            // happened at all, and two CE 128 rows failed naming the
            // harness's 108-byte frame as the reason.
            //
            // So both probes wait for the same signal, the node's first
            // judgment. By then its early serve work is done, and the
            // signal is the right one on its own terms: `simple.md:800`
            // conditions the whole receive side on a report *"the node is
            // responsible for auditing"*, and the harness's only evidence
            // that it is doing audit work at all is that it judged
            // something. A run where it never judged has no receive side to
            // grade, and both rows say so rather than failing it.
            // Cloned out of the lock before the `if let`, not inside its
            // scrutinee: a guard in an `if let` lives for the whole body,
            // and the body awaits.
            let withheld_plan = lock(withheld).clone();
            if let Some(plan) = withheld_plan {
                if claim_once(claimed_unknown) {
                    // The epoch the report's own slot sits in, not the one
                    // echoed from the node. There is nothing to echo: the
                    // node has never seen this report, which is the whole
                    // point of it.
                    let judgment = m2_reference::judgment::sign_negative_judgment(
                        peer,
                        m2_reference::judgment::epoch_of(plan.slot),
                        plan.report_hash,
                        plan.slot,
                        &plan.guarantees,
                    );
                    match publish_judgment(connection, judgment, false, peer, trace, obs).await {
                        Some(sent) => {
                            eprintln!(
                                "[judgment] validator {peer} told the NUT report {} -- which it \
                                 has never seen, guaranteed by {:?} in slot {} -- is invalid; \
                                 N5's CE 136 and CE 147 rows have a subject",
                                hex4(&plan.report_hash),
                                plan.cohort,
                                plan.slot,
                            );
                            lock(published).push(sent);
                        }
                        None => *lock(claimed_unknown) = false,
                    }
                }
            }
            if claim_once(claimed_held) {
                let report_hash = subject.report_hash;
                let judgment = m2_reference::judgment::sign_negative_judgment(
                    peer,
                    subject.epoch_index,
                    report_hash,
                    subject.guarantee_slot,
                    &subject.guarantees,
                );
                match publish_judgment(connection, judgment, true, peer, trace, obs).await {
                    Some(sent) => {
                        eprintln!(
                            "[judgment] validator {peer} told the NUT its own report {} is \
                             invalid; N5's CE 145 forwarding row has a subject",
                            hex4(&report_hash),
                        );
                        lock(published).push(sent);
                    }
                    None => *lock(claimed_held) = false,
                }
            }
            return;
        }
        if jamnp_s::trace::wall_ts() >= deadline {
            // Taking the claim here is not bookkeeping: every connection's
            // probe shares this deadline, so the first one to reach it is
            // the last word on the run. Said rather than returned silently,
            // because a run where the node never judged anything and one
            // where the harness never asked it to leave the same blank row,
            // and they are different facts.
            if claim_once(claimed_held) {
                eprintln!(
                    "[judgment] the NUT published no judgment at all; N5's CE 145 forwarding \
                     row has no subject this run"
                );
            }
            return;
        }
        jamnp_s::clock::current()
            .sleep(std::time::Duration::from_millis(PROBE_WAIT_MS))
            .await;
    }
}

/// A report the node has judged, with the epoch it declared about it and
/// whatever guarantees the harness holds for it.
///
/// **The judgment alone is the subject.** It is the harness's only evidence
/// that the node holds and has already audited the report, and that is
/// exactly what makes the forwarding probe reach one duty rather than three.
/// Requiring a CE 135 as well would tie this probe to N3's distribution,
/// which is a different lane's concern and a different thing to go wrong --
/// and in the run where that went wrong the probe would report the node
/// silent when the harness had never asked it anything.
///
/// The guarantees come from the node's own CE 135 when it sent one, which in
/// a live run is every judged report: the four reports polkajam judges in a
/// run are the four it distributed, checked against `ce145-1`'s trace. They
/// are what `:807` asks a negative judgment to carry, so a judgment built
/// with them is the one a node has least excuse to ignore. Where the run has
/// none -- a stand-in that judges without distributing -- the judgment goes
/// out without them rather than not at all: `:807` says *should*, and a
/// probe that declined to pose the duty would grade nothing.
///
/// The epoch is **echoed from the node's own judgment** rather than
/// computed. `:821` and `:749-751` disagree about which epoch a judgment
/// belongs to for a report from the epoch before (`findings.md` §51), so the
/// one answer certain to be the node's is the node's.
fn held_report(
    judgments: &Arc<Mutex<Vec<HeardJudgment>>>,
    reports: &Arc<Mutex<Vec<m2_scenario::scenarios::n3::ReportSeen>>>,
) -> Option<Subject> {
    let judgments = lock(judgments);
    let reports = lock(reports);
    judgments.first().map(|judged| {
        let report_hash = judged.judgment.report_hash;
        let distributed = reports.iter().find(|r| r.report_hash == report_hash);
        Subject {
            report_hash,
            guarantee_slot: distributed.map(|r| r.slot).unwrap_or_default(),
            guarantees: distributed
                .map(|r| r.signatures.clone())
                .unwrap_or_default(),
            epoch_index: judged.judgment.epoch_index,
        }
    })
}

/// What the forwarding probe needs to build its negative judgment.
struct Subject {
    report_hash: [u8; 32],
    /// The slot the guarantees below belong to; zero when the run has none.
    guarantee_slot: u32,
    guarantees: Vec<(u16, [u8; 64])>,
    epoch_index: u32,
}

/// Take a once-per-run claim, or report that someone else has it.
///
/// The caller writes `false` back if what it claimed the right to do did not
/// happen, which is what keeps a run's one probe from being spent on a
/// stream that never opened.
fn claim_once(claimed: &Arc<Mutex<bool>>) -> bool {
    let mut claimed = lock(claimed);
    if *claimed {
        return false;
    }
    *claimed = true;
    true
}

fn hex4(hash: &[u8; 32]) -> String {
    hash[..4].iter().map(|b| format!("{b:02x}")).collect()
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
