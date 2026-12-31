//! Protocol dispatch layer for JAMNP-S.
//!
//! [`Message`] wraps every typed UP/CE codec value from `crate::codec` and
//! dispatches on the stream-kind byte: [`encode_message`] produces
//! `(kind, payload)`, [`decode_message`]/[`from_kind_and_payload`] recover a
//! [`Message`] from `(kind, payload)`, and [`frame_message`] wraps the payload
//! in the wire frame from `crate::framing`. These are the pure helpers the m2
//! emulator drives; the quinn connection wiring lands with m2-emu.
//!
//! ## Per-kind decode target
//!
//! Every protocol whose message is a single SCALE value decodes to exactly that
//! value. Protocols with multiple messages per stream decode as follows:
//!
//! | Kind | Decodes to |
//! |------|------------|
//! | UP 0 | `Handshake` (first message; announcements are separate) |
//! | CE 128/136/137/138/139/140/143/147/148 | request side; falls back to the server-response side when the payload is a response |
//! | CE 129 | request side; else the response's **first** message (`BoundaryNodes`) when the payload is a whole number of 64-byte nodes, else its second (`KeyValues`) |
//! | CE 133 | `initial` (`WorkPackageSubmission::decode_initial`) |
//! | CE 134 | `SharingContext` (message 1; bundle/reply are separate) |
//!
//! Kinds 130 and 149..=152 are spec-known but refused ([`ProtoError::RefusedKind`]);
//! any other byte is [`ProtoError::UnknownKind`].
//!
//! ## CE 129's two response messages
//!
//! A CE 129 response is two messages (`simple.md:300-302`), and both are
//! size-implied sequences, so which one a payload is depends on its **position
//! on the stream**, not its content. From `(kind, payload)` alone the two are
//! not always separable: an empty payload is read as `BoundaryNodes` (the first
//! message), and a `KeyValues` payload whose length happens to be a multiple of
//! 64 is read the same way. A scanner that tracks stream state should classify
//! by message index instead of calling this.

use codec::Decode;
use std::fmt;

use crate::codec::{ce128_129, ce131_136, ce137_148, ce141_145, up0};
use crate::framing;

/// A decoded UP/CE message, one variant per protocol.
#[derive(Debug, Clone)]
pub enum Message {
    Up0Handshake(up0::Handshake),
    Up0Announcement(up0::Announcement),
    Ce128BlockRequest(ce128_129::BlockRequest),
    Ce128BlockResponse(ce128_129::BlockResponse),
    Ce129StateRequest(ce128_129::StateRequest),
    /// CE 129 response, message 1 (`simple.md:300`).
    Ce129BoundaryNodes(ce128_129::BoundaryNodes),
    /// CE 129 response, message 2 (`simple.md:301`).
    Ce129KeyValues(ce128_129::KeyValues),
    Ce131Ticket(ce131_136::TicketDistribution),
    Ce132Ticket(ce131_136::TicketDistribution),
    Ce133Submission(ce131_136::WorkPackageSubmission),
    Ce134SharingContext(ce131_136::SharingContext),
    Ce134SharingBundle(ce131_136::SharingBundle),
    Ce134Reply(ce131_136::SharingReply),
    Ce135Report(ce131_136::GuaranteedWorkReport),
    Ce136Request(ce131_136::WorkReportRequest),
    Ce136Reply(ce131_136::WorkReportReply),
    Ce137Request(ce137_148::ShardRequest),
    Ce137Response(ce137_148::ShardResponse),
    Ce138Request(ce137_148::ShardRequest),
    Ce138Response(ce137_148::AuditShardResponse),
    Ce139Request(ce137_148::SegmentShardRequest),
    Ce139Response(ce137_148::SegmentShardsResponse),
    Ce140Request(ce137_148::SegmentShardRequest),
    Ce140Response(ce137_148::ProvenSegmentShardsResponse),
    Ce141Assurance(ce141_145::Assurance),
    Ce142Announce(ce141_145::PreimageAnnouncement),
    Ce143Request(ce141_145::PreimageRequest),
    Ce143Reply(ce141_145::PreimageReply),
    Ce144Announce(Vec<ce141_145::Announcement>),
    Ce145Judgment(Vec<ce141_145::Judgment>),
    Ce146Submission(ce137_148::BundleSubmission),
    Ce147Request(ce137_148::BundleRequest),
    Ce147Response(ce137_148::BundleResponse),
    Ce148Request(ce137_148::SegmentRequest),
    /// CE 148 response, message 1 (`simple.md:673`): the segments, as they
    /// came.
    ///
    /// Opaque, because this message carries no boundaries of its own. How
    /// long a segment is comes from the protocol parameters, not from these
    /// bytes, and a decoder that guessed would be inventing the one thing
    /// the wire does not say.
    Ce148Segments(Vec<u8>),
    /// CE 148 response, message 2 (`simple.md:674`): one proof per segment.
    Ce148ImportProofs(Vec<ce137_148::ImportProof>),
}

impl Message {
    /// The UP/CE stream-kind byte for this message.
    pub fn kind(&self) -> u8 {
        use crate::framing::{
            CE128, CE129, CE131, CE132, CE133, CE134, CE135, CE136, CE137, CE138, CE139, CE140,
            CE141, CE142, CE143, CE144, CE145, CE146, CE147, CE148, UP,
        };
        match self {
            Message::Up0Handshake(_) | Message::Up0Announcement(_) => UP,
            Message::Ce128BlockRequest(_) | Message::Ce128BlockResponse(_) => CE128,
            Message::Ce129StateRequest(_)
            | Message::Ce129BoundaryNodes(_)
            | Message::Ce129KeyValues(_) => CE129,
            Message::Ce131Ticket(_) => CE131,
            Message::Ce132Ticket(_) => CE132,
            Message::Ce133Submission(_) => CE133,
            Message::Ce134SharingContext(_)
            | Message::Ce134SharingBundle(_)
            | Message::Ce134Reply(_) => CE134,
            Message::Ce135Report(_) => CE135,
            Message::Ce136Request(_) | Message::Ce136Reply(_) => CE136,
            Message::Ce137Request(_) | Message::Ce137Response(_) => CE137,
            Message::Ce138Request(_) | Message::Ce138Response(_) => CE138,
            Message::Ce139Request(_) | Message::Ce139Response(_) => CE139,
            Message::Ce140Request(_) | Message::Ce140Response(_) => CE140,
            Message::Ce141Assurance(_) => CE141,
            Message::Ce142Announce(_) => CE142,
            Message::Ce143Request(_) | Message::Ce143Reply(_) => CE143,
            Message::Ce144Announce(_) => CE144,
            Message::Ce145Judgment(_) => CE145,
            Message::Ce146Submission(_) => CE146,
            Message::Ce147Request(_) | Message::Ce147Response(_) => CE147,
            Message::Ce148Request(_)
            | Message::Ce148Segments(_)
            | Message::Ce148ImportProofs(_) => CE148,
        }
    }
}

/// Encodes a message as `(kind, payload)`, the inputs to [`frame_message`].
pub fn encode_message(msg: &Message) -> Result<(u8, Vec<u8>), ProtoError> {
    use codec::Encode;
    let payload = match msg {
        Message::Up0Handshake(m) => m.encode(),
        Message::Up0Announcement(m) => m.encode(),
        Message::Ce128BlockRequest(m) => m.encode(),
        Message::Ce128BlockResponse(m) => m.encode(),
        Message::Ce129StateRequest(m) => m.encode(),
        Message::Ce129BoundaryNodes(m) => m.encode(),
        Message::Ce129KeyValues(m) => m.encode(),
        Message::Ce131Ticket(m) | Message::Ce132Ticket(m) => m.encode(),
        Message::Ce133Submission(m) => m.encode_initial(),
        Message::Ce134SharingContext(m) => m.encode(),
        Message::Ce134SharingBundle(m) => m.encode(),
        Message::Ce134Reply(m) => m.encode(),
        Message::Ce135Report(m) => m.encode(),
        Message::Ce136Request(m) => m.encode(),
        Message::Ce136Reply(m) => m.encode(),
        Message::Ce137Request(m) | Message::Ce138Request(m) => m.encode(),
        Message::Ce137Response(m) => m.encode(),
        Message::Ce138Response(m) => m.encode(),
        Message::Ce139Request(m) | Message::Ce140Request(m) => m.encode(),
        Message::Ce139Response(m) => m.encode(),
        Message::Ce140Response(m) => m.encode(),
        Message::Ce141Assurance(m) => m.encode(),
        Message::Ce142Announce(m) => m.encode(),
        Message::Ce143Request(m) => m.encode(),
        Message::Ce143Reply(m) => m.encode(),
        Message::Ce144Announce(m) => encode_seq(m),
        Message::Ce145Judgment(m) => encode_seq(m),
        // Message 1 only, as CE 133's arm does: the rest of a CE 146
        // bundle is four further messages, and this layer carries one.
        Message::Ce146Submission(m) => m.encode_initial(),
        Message::Ce147Request(m) => m.encode(),
        Message::Ce147Response(m) => m.encode(),
        Message::Ce148Request(m) => m.encode(),
        Message::Ce148Segments(bytes) => bytes.clone(),
        Message::Ce148ImportProofs(proofs) => {
            let response = ce137_148::SegmentResponse {
                segments: Vec::new(),
                import_proofs: proofs.clone(),
            };
            response.encode_import_proofs()
        }
    };
    Ok((msg.kind(), payload))
}

/// Dispatches on the stream-kind byte and SCALE-decodes the payload. See the
/// module docs for which message each kind decodes to.
pub fn from_kind_and_payload(kind: u8, payload: &[u8]) -> Result<Message, ProtoError> {
    use Message::*;
    match kind {
        framing::UP => decode_full::<up0::Handshake>(payload).map(Up0Handshake),
        framing::CE128 => decode_pair(payload, Ce128BlockRequest, Ce128BlockResponse),
        framing::CE129 => decode_full::<ce128_129::StateRequest>(payload)
            .map(Ce129StateRequest)
            .or_else(|_| {
                // Both response messages are size-implied sequences, so only a
                // whole number of 64-byte nodes can be the boundary-node one.
                decode_full::<ce128_129::BoundaryNodes>(payload).map(Ce129BoundaryNodes)
            })
            .or_else(|_| decode_full::<ce128_129::KeyValues>(payload).map(Ce129KeyValues)),
        framing::CE131 => decode_full::<ce131_136::TicketDistribution>(payload).map(Ce131Ticket),
        framing::CE132 => decode_full::<ce131_136::TicketDistribution>(payload).map(Ce132Ticket),
        framing::CE133 => ce131_136::WorkPackageSubmission::decode_initial(&mut &payload[..])
            .map(|(core_index, work_package)| {
                Ce133Submission(ce131_136::WorkPackageSubmission {
                    core_index,
                    work_package,
                    extrinsics: Vec::new(),
                })
            })
            .map_err(|e| ProtoError::Decode(e.to_string())),
        framing::CE134 => {
            decode_full::<ce131_136::SharingContext>(payload).map(Ce134SharingContext)
        }
        framing::CE135 => decode_full::<ce131_136::GuaranteedWorkReport>(payload).map(Ce135Report),
        framing::CE136 => decode_pair(payload, Ce136Request, Ce136Reply),
        framing::CE137 => decode_pair(payload, Ce137Request, Ce137Response),
        framing::CE138 => decode_pair(payload, Ce138Request, Ce138Response),
        framing::CE139 => decode_pair(payload, Ce139Request, Ce139Response),
        framing::CE140 => decode_pair(payload, Ce140Request, Ce140Response),
        framing::CE141 => decode_full::<ce141_145::Assurance>(payload).map(Ce141Assurance),
        framing::CE142 => {
            decode_full::<ce141_145::PreimageAnnouncement>(payload).map(Ce142Announce)
        }
        framing::CE143 => decode_pair(payload, Ce143Request, Ce143Reply),
        framing::CE144 => decode_seq::<ce141_145::Announcement>(payload).map(Ce144Announce),
        framing::CE145 => decode_seq::<ce141_145::Judgment>(payload).map(Ce145Judgment),
        framing::CE146 => {
            let mut input: &[u8] = payload;
            ce137_148::BundleSubmission::decode_initial(&mut input)
                .map(|(core_index, mappings)| {
                    Ce146Submission(ce137_148::BundleSubmission {
                        core_index,
                        mappings,
                        work_package: Vec::new(),
                        extrinsics: Vec::new(),
                        segments: Vec::new(),
                        import_proofs: Vec::new(),
                    })
                })
                .map_err(|e| ProtoError::Decode(e.to_string()))
        }
        framing::CE147 => decode_pair(payload, Ce147Request, Ce147Response),
        framing::CE148 => match decode_full::<ce137_148::SegmentRequest>(payload) {
            Ok(request) => Ok(Ce148Request(request)),
            // The two response messages are both size-implied, so which one
            // a payload is depends on its position on the stream. The proofs
            // are self-delimiting and the segments are not, so a payload
            // that reads cleanly as a run of proofs is taken for one -- and
            // an empty payload, which is both, is read as the first message.
            Err(_) => match ce137_148::SegmentResponse::decode_import_proofs(payload) {
                Ok(proofs) if !payload.is_empty() => Ok(Ce148ImportProofs(proofs)),
                _ => Ok(Ce148Segments(payload.to_vec())),
            },
        },
        // CE 130 (reserved) and GRANDPA 149..=152 are spec-known but refused.
        130 | 149..=152 => Err(ProtoError::RefusedKind(kind)),
        _ => Err(ProtoError::UnknownKind(kind)),
    }
}

/// Alias of [`from_kind_and_payload`]; the entry point the emulator uses when a
/// frame `(kind, content)` arrives from a peer.
pub fn decode_message(kind: u8, bytes: &[u8]) -> Result<Message, ProtoError> {
    from_kind_and_payload(kind, bytes)
}

/// Wraps `payload` in a wire frame for `kind` (`[kind] ++ [len: u32 LE] ++
/// [payload]`, see [`framing::frame`]).
pub fn frame_message(kind: u8, payload: &[u8]) -> Vec<u8> {
    framing::frame(kind, payload)
}

/// Encodes a message that is a bare sequence: the items concatenated, with no
/// count in front of them.
///
/// `simple.md:148-152` is explicit, and it is the opposite of what a derived
/// codec does: a sequence *not* preceded by `len++` takes its length from
/// context, and "in the case of a message consisting of a single sequence, the
/// length of the sequence is implied by the message size in bytes". CE 144's
/// `[Announcement]` and CE 145's `[Judgment]` are written without `len++`, so
/// `Vec`'s own `Encode` -- which writes a compact length first -- puts a byte
/// on the wire that no conforming reader expects. `findings.md` §33 records
/// what that cost and why the round-trip test did not catch it.
fn encode_seq<T: codec::Encode>(items: &[T]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        item.encode_to(&mut out);
    }
    out
}

/// Decodes a bare sequence: items until the payload runs out.
///
/// The count comes from the message length and nothing else, which is why
/// every element of these two protocols has to be self-delimiting. Both are:
/// an `Intent` and a `Validity` each carry a one-byte discriminator that says
/// how much follows.
fn decode_seq<T: Decode>(payload: &[u8]) -> Result<Vec<T>, ProtoError> {
    let mut input: &[u8] = payload;
    let mut items = Vec::new();
    while !input.is_empty() {
        items.push(T::decode(&mut input).map_err(|e| ProtoError::Decode(e.to_string()))?);
    }
    Ok(items)
}

/// SCALE-decodes `T` from `payload`, requiring the whole payload to be consumed.
fn decode_full<T: Decode>(payload: &[u8]) -> Result<T, ProtoError> {
    let mut input: &[u8] = payload;
    let value = T::decode(&mut input).map_err(|e| ProtoError::Decode(e.to_string()))?;
    if input.is_empty() {
        Ok(value)
    } else {
        Err(ProtoError::Decode("trailing bytes after message".into()))
    }
}

/// Decodes the request side of a request/response kind, falling back to the
/// server-response side when the payload does not fully decode as a request.
fn decode_pair<R: Decode, S: Decode>(
    payload: &[u8],
    request: fn(R) -> Message,
    response: fn(S) -> Message,
) -> Result<Message, ProtoError> {
    match decode_full::<R>(payload) {
        Ok(req) => Ok(request(req)),
        Err(_) => decode_full::<S>(payload).map(response),
    }
}

/// Errors produced while encoding or decoding protocol messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    /// The stream-kind byte is not part of the harness protocol surface.
    UnknownKind(u8),
    /// Spec-known stream kind refused by the harness (CE 130, GRANDPA 149..=152).
    RefusedKind(u8),
    /// The payload failed to SCALE-decode as the kind's message.
    Decode(String),
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtoError::UnknownKind(kind) => write!(f, "unknown stream kind {kind}"),
            ProtoError::RefusedKind(kind) => write!(f, "refused stream kind {kind}"),
            ProtoError::Decode(err) => write!(f, "message decode failed: {err}"),
        }
    }
}

impl std::error::Error for ProtoError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{
        ce128_129::{
            BlockRequest, BlockResponse, BoundaryNode, BoundaryNodes, Direction, KeyValue,
            KeyValues, StateRequest,
        },
        ce131_136::{
            GuaranteedWorkReport, SharingBundle, SharingContext, SharingReply, Ticket,
            TicketDistribution, WorkPackageSubmission, WorkReportReply, WorkReportRequest,
            TICKET_PROOF_LEN,
        },
        ce137_148::{
            AuditShardResponse, BundleRequest, BundleResponse, BundleSubmission, Justification,
            ProvenSegmentShardsResponse, SegmentJustification, SegmentRequest, SegmentShardRequest,
            SegmentShardsResponse, ShardRequest, ShardResponse,
        },
        ce141_145::{
            Announcement as AuditAnnouncement, Assurance, Intent, Judgment, PreimageAnnouncement,
            PreimageReply, PreimageRequest, Validity,
        },
        up0::{Announcement as BlockAnnouncement, Final as Up0Final, Handshake as Up0Handshake},
    };
    use codec::Encode;
    use jam_std_common::{Block, Extrinsic, Header, ImmutableHeader, WorkPackageSpec, WorkReport};
    use jam_types::{AuthTrace, HeaderHash, RefineContext, WorkPackageHash, WorkReportHash};
    use std::sync::Arc;

    // --- Minimal codec fixtures (mirrors the codec modules' own test vectors) ---

    fn up0_final() -> Up0Final {
        Up0Final {
            header_hash: HeaderHash::from([0x11; 32]),
            slot: 0x0403_0201,
        }
    }

    fn up0_handshake() -> Up0Handshake {
        Up0Handshake {
            final_block: up0_final(),
            leaves: vec![],
        }
    }

    fn block_announcement() -> BlockAnnouncement {
        BlockAnnouncement {
            header: Header::genesis(),
            final_block: up0_final(),
        }
    }

    fn test_block() -> Block {
        Block {
            header: Arc::new(ImmutableHeader::from(Header::genesis())),
            extrinsic: Arc::new(Extrinsic::default()),
        }
    }

    fn sample_work_report() -> WorkReport {
        WorkReport {
            package_spec: WorkPackageSpec {
                hash: [0u8; 32].into(),
                len: 0,
                erasure_root: [0u8; 32].into(),
                erasure_shards: 0,
                exports_root: [0u8; 32].into(),
                exports_count: 0,
            },
            context: RefineContext {
                anchor: [0u8; 32].into(),
                anchor_slot: 0,
                state_root: [0u8; 32].into(),
                beefy_root: [0u8; 32].into(),
                lookup_anchor: [0u8; 32].into(),
                lookup_anchor_slot: 0,
                lookup_anchor_state_root: [0u8; 32].into(),
                prerequisites: Default::default(),
            },
            core_index: 0,
            authorizer_hash: [0u8; 32].into(),
            auth_gas_used: 0,
            auth_output: AuthTrace::new(),
            sr_lookup: Default::default(),
            results: Default::default(),
        }
    }

    fn ticket() -> Ticket {
        Ticket {
            attempt: 0,
            proof: [0u8; TICKET_PROOF_LEN],
        }
    }

    fn sig64() -> [u8; 64] {
        [0u8; 64]
    }

    /// CE 144 and CE 145 messages carry no length prefix.
    ///
    /// `simple.md:148-152`: a sequence not preceded by `len++` takes its
    /// length from context, and "in the case of a message consisting of a
    /// single sequence, the length of the sequence is implied by the message
    /// size in bytes". Both protocols are written `[Announcement]` and
    /// `[Judgment]`, without `len++`.
    ///
    /// The round-trip test below cannot see this, and did not: it encodes and
    /// decodes with the same codec, so a spurious compact length survives the
    /// trip intact. That is how this harness shipped `Vec`'s derived codec on
    /// both protocols -- a byte in front of every message that no conforming
    /// node would expect (`findings.md` §33). So this test counts bytes
    /// against the field widths the spec lists instead of trusting the
    /// round trip.
    #[test]
    fn ce144_and_ce145_messages_are_bare_sequences() {
        let announcement = |intent| AuditAnnouncement {
            header_hash: HeaderHash::from([0x55; 32]),
            validator_index: 0x0005,
            intent,
            signature: [0x50; 96],
        };
        // Header Hash (32) ++ Validator Index (2) ++ Intent ++ Bandersnatch
        // Signature (96), where `Intent` is one byte for the initial tranche
        // and three for a later one, which names a core (`simple.md:777-778`).
        const INITIAL: usize = 32 + 2 + 1 + 96;
        const LATER: usize = 32 + 2 + 3 + 96;

        let (kind, payload) = encode_message(&Message::Ce144Announce(vec![
            announcement(Intent::Initial),
            announcement(Intent::Later(1)),
        ]))
        .expect("the announcements encode");
        assert_eq!(kind, framing::CE144);
        assert_eq!(
            payload.len(),
            INITIAL + LATER,
            "a batch is its items concatenated and nothing else"
        );
        assert_eq!(
            payload[0], 0x55,
            "the message starts at the first header hash, not at a count"
        );

        // Epoch Index (4) ++ Validator Index (2) ++ Validity (1, for Valid)
        // ++ Work-Report Hash (32) ++ Ed25519 Signature (64)
        // (`simple.md:820-821`).
        const VALID_JUDGMENT: usize = 4 + 2 + 1 + 32 + 64;
        let judgment = Judgment {
            epoch_index: 7,
            validator_index: 0x0005,
            validity: Validity::Valid,
            report_hash: [0xab; 32],
            signature: sig64(),
        };

        let (kind, payload) = encode_message(&Message::Ce145Judgment(vec![
            judgment.clone(),
            judgment.clone(),
        ]))
        .expect("the judgments encode");
        assert_eq!(kind, framing::CE145);
        assert_eq!(payload.len(), 2 * VALID_JUDGMENT);

        // And one judgment on its own is exactly the judgment: this is the
        // case where a length prefix is least visible, because the pre-aa0e2b8
        // message was the same bytes.
        let (_, payload) =
            encode_message(&Message::Ce145Judgment(vec![judgment])).expect("the judgment encodes");
        assert_eq!(payload.len(), VALID_JUDGMENT);
        assert_eq!(
            payload[..4],
            [7, 0, 0, 0],
            "the message starts at the epoch index"
        );
    }

    /// Every variant decodable from `(kind, payload)` alone: one per protocol,
    /// including the server-response side for request/response kinds.
    fn all_decodable_messages() -> Vec<Message> {
        use Message::*;
        vec![
            Up0Handshake(up0_handshake()),
            Ce128BlockRequest(BlockRequest {
                header_hash: HeaderHash::from([0xAA; 32]),
                direction: Direction::AscendingExclusive,
                max_blocks: 5,
            }),
            Ce128BlockResponse(BlockResponse { blocks: vec![] }),
            Ce129StateRequest(StateRequest {
                header_hash: HeaderHash::from([0xAA; 32]),
                start: [0x11; 31],
                end: [0x22; 31],
                max_size: 4096,
            }),
            // Both samples must be unambiguous from the payload alone: one
            // 64-byte node, and a key/value whose length is not a multiple of 64.
            Ce129BoundaryNodes(BoundaryNodes(vec![BoundaryNode([0x5a; 64])])),
            Ce129KeyValues(KeyValues(vec![KeyValue {
                key: [0x33; 31],
                value: vec![0xde, 0xad, 0xbe, 0xef],
            }])),
            Ce131Ticket(TicketDistribution {
                epoch_index: 42,
                ticket: ticket(),
            }),
            Ce132Ticket(TicketDistribution {
                epoch_index: 43,
                ticket: ticket(),
            }),
            Ce133Submission(WorkPackageSubmission {
                core_index: 0x0102,
                work_package: vec![0xaa, 0xbb, 0xcc],
                extrinsics: vec![],
            }),
            Ce134SharingContext(SharingContext {
                core_index: 7,
                shard_count: 5,
                mappings: vec![(WorkPackageHash::from([1u8; 32]), [2u8; 32])],
            }),
            Ce135Report(GuaranteedWorkReport {
                report: sample_work_report(),
                slot: 0,
                signatures: vec![],
            }),
            Ce136Request(WorkReportRequest {
                report_hash: WorkReportHash::from([0x13; 32]),
            }),
            Ce136Reply(WorkReportReply {
                report: sample_work_report(),
            }),
            Ce137Request(ShardRequest {
                erasure_root: [0x11; 32],
                shard_index: 0x0102,
            }),
            Ce137Response(ShardResponse {
                bundle_shard: vec![0xaa, 0xbb, 0xcc],
                segment_shards: vec![],
                justification: Justification::Left([0x11; 32]),
            }),
            Ce138Request(ShardRequest {
                erasure_root: [0x11; 32],
                shard_index: 0x0102,
            }),
            Ce138Response(AuditShardResponse {
                bundle_shard: vec![0xde, 0xad],
                justification: Justification::Right([0x11; 32], [0x22; 32]),
            }),
            Ce139Request(SegmentShardRequest {
                erasure_root: [0x11; 32],
                shard_index: 0x0102,
                segment_indices: vec![0x0001],
            }),
            Ce139Response(SegmentShardsResponse {
                segment_shards: vec![vec![0xde]],
            }),
            Ce140Request(SegmentShardRequest {
                erasure_root: [0x11; 32],
                shard_index: 0x0102,
                segment_indices: vec![0x0001],
            }),
            Ce140Response(ProvenSegmentShardsResponse {
                segment_shards: vec![vec![0xde]],
                justifications: vec![SegmentJustification::Left([0x11; 32])],
            }),
            Ce141Assurance(Assurance {
                anchor: HeaderHash::from([0x11; 32]),
                bitfield: vec![0xaa; assurance_width()],
                signature: sig64(),
            }),
            Ce142Announce(PreimageAnnouncement {
                service_id: 9,
                hash: [0x24; 32],
                length: 1000,
            }),
            Ce143Request(PreimageRequest { hash: [0x13; 32] }),
            Ce143Reply(PreimageReply {
                preimage: vec![0xde, 0xad, 0xbe, 0xef],
            }),
            Ce144Announce(vec![AuditAnnouncement {
                header_hash: HeaderHash::from([0x55; 32]),
                validator_index: 0x0005,
                intent: Intent::Initial,
                signature: [0x50; 96],
            }]),
            Ce145Judgment(vec![Judgment {
                epoch_index: 7,
                validator_index: 0x0005,
                validity: Validity::Valid,
                report_hash: [0xab; 32],
                signature: sig64(),
            }]),
            Ce146Submission(BundleSubmission {
                core_index: 0x0102,
                mappings: vec![],
                work_package: vec![],
                extrinsics: vec![],
                segments: vec![],
                import_proofs: vec![],
            }),
            Ce147Request(BundleRequest {
                erasure_root: [0x13; 32],
            }),
            Ce147Response(BundleResponse {
                bundle: vec![0xde, 0xad],
            }),
            Ce148Request(SegmentRequest {
                segments_root: [0x21; 32],
                segment_indices: vec![0x0001],
            }),
            Ce148ImportProofs(vec![vec![[0x11; 32]]]),
        ]
    }

    /// Variants reachable only via encoding (their kind's payload decodes to a
    /// different, protocol-order-mandated message).
    fn encode_only_messages() -> Vec<(Message, Vec<u8>)> {
        vec![
            (
                Message::Up0Announcement(block_announcement()),
                block_announcement().encode(),
            ),
            (
                Message::Ce134SharingBundle(SharingBundle {
                    bundle: vec![0xaa; 4],
                }),
                // The message is the bundle: the frame's length delimits it,
                // so it carries no second length of its own.
                vec![0xaa, 0xaa, 0xaa, 0xaa],
            ),
            (
                Message::Ce134Reply(SharingReply {
                    report_hash: WorkReportHash::from([0x42; 32]),
                    signature: sig64(),
                }),
                {
                    let mut v = vec![0x42; 32];
                    v.extend_from_slice(&sig64());
                    v
                },
            ),
        ]
    }

    /// One bit per core, rounded up: an assurance bitfield's width is not on
    /// the wire, so it follows whatever parameters are in force.
    fn assurance_width() -> usize {
        (jam_types::core_count() as usize).div_ceil(8)
    }

    #[test]
    fn decode_encode_roundtrips_every_protocol() {
        crate::params::fuzz()
            .apply()
            .expect("the fuzz parameters are valid");
        for msg in all_decodable_messages() {
            let (kind, payload) = encode_message(&msg).unwrap();
            let decoded = decode_message(kind, &payload).unwrap();
            assert_eq!(
                std::mem::discriminant(&decoded),
                std::mem::discriminant(&msg),
                "variant mismatch for kind {kind}"
            );
            let (dkind, dpayload) = encode_message(&decoded).unwrap();
            assert_eq!(
                (dkind, dpayload),
                (kind, payload),
                "byte roundtrip failed for kind {kind}"
            );
        }
    }

    #[test]
    fn encode_only_variants_carry_their_kind_and_wire_bytes() {
        for (msg, expected) in encode_only_messages() {
            let (kind, payload) = encode_message(&msg).unwrap();
            assert_eq!(kind, msg.kind());
            assert_eq!(payload, expected, "kind {kind} payload mismatch");
        }
    }

    #[test]
    fn kind_maps_to_stream_byte() {
        let cases: Vec<(Message, u8)> = vec![
            (Message::Up0Handshake(up0_handshake()), 0),
            (Message::Up0Announcement(block_announcement()), 0),
            (
                Message::Ce128BlockRequest(BlockRequest {
                    header_hash: HeaderHash::from([0; 32]),
                    direction: Direction::AscendingExclusive,
                    max_blocks: 1,
                }),
                128,
            ),
            (
                Message::Ce129StateRequest(StateRequest {
                    header_hash: HeaderHash::from([0; 32]),
                    start: [0; 31],
                    end: [0; 31],
                    max_size: 1,
                }),
                129,
            ),
            (
                Message::Ce131Ticket(TicketDistribution {
                    epoch_index: 1,
                    ticket: ticket(),
                }),
                131,
            ),
            (
                Message::Ce132Ticket(TicketDistribution {
                    epoch_index: 1,
                    ticket: ticket(),
                }),
                132,
            ),
            (
                Message::Ce133Submission(WorkPackageSubmission {
                    core_index: 0,
                    work_package: vec![],
                    extrinsics: vec![],
                }),
                133,
            ),
            (
                Message::Ce134SharingBundle(SharingBundle { bundle: vec![] }),
                134,
            ),
            (
                Message::Ce134Reply(SharingReply {
                    report_hash: WorkReportHash::from([0; 32]),
                    signature: [0; 64],
                }),
                134,
            ),
            (
                Message::Ce135Report(GuaranteedWorkReport {
                    report: sample_work_report(),
                    slot: 0,
                    signatures: vec![],
                }),
                135,
            ),
            (
                Message::Ce136Reply(WorkReportReply {
                    report: sample_work_report(),
                }),
                136,
            ),
            (
                Message::Ce137Response(ShardResponse {
                    bundle_shard: vec![],
                    segment_shards: vec![],
                    justification: Justification::Left([0; 32]),
                }),
                137,
            ),
            (
                Message::Ce138Response(AuditShardResponse {
                    bundle_shard: vec![],
                    justification: Justification::Left([0; 32]),
                }),
                138,
            ),
            (
                Message::Ce139Response(SegmentShardsResponse {
                    segment_shards: vec![],
                }),
                139,
            ),
            (
                Message::Ce140Response(ProvenSegmentShardsResponse {
                    segment_shards: vec![],
                    justifications: vec![],
                }),
                140,
            ),
            (
                Message::Ce141Assurance(Assurance {
                    anchor: HeaderHash::from([0; 32]),
                    bitfield: vec![],
                    signature: [0; 64],
                }),
                141,
            ),
            (
                Message::Ce142Announce(PreimageAnnouncement {
                    service_id: 0,
                    hash: [0; 32],
                    length: 0,
                }),
                142,
            ),
            (Message::Ce143Reply(PreimageReply { preimage: vec![] }), 143),
            (
                Message::Ce144Announce(vec![AuditAnnouncement {
                    header_hash: HeaderHash::from([0; 32]),
                    validator_index: 0,
                    intent: Intent::Initial,
                    signature: [0; 96],
                }]),
                144,
            ),
            (
                Message::Ce145Judgment(vec![Judgment {
                    epoch_index: 0,
                    validator_index: 0,
                    validity: Validity::Valid,
                    report_hash: [0; 32],
                    signature: [0; 64],
                }]),
                145,
            ),
            (
                Message::Ce146Submission(BundleSubmission {
                    core_index: 0,
                    mappings: vec![],
                    work_package: vec![],
                    extrinsics: vec![],
                    segments: vec![],
                    import_proofs: vec![],
                }),
                146,
            ),
            (
                Message::Ce147Response(BundleResponse { bundle: vec![] }),
                147,
            ),
            (Message::Ce148Segments(vec![]), 148),
        ];
        for (msg, expected) in cases {
            assert_eq!(msg.kind(), expected, "kind mismatch");
        }
    }

    #[test]
    fn refused_kinds_are_rejected() {
        for kind in [130u8, 149, 150, 151, 152] {
            assert!(
                matches!(from_kind_and_payload(kind, &[]), Err(ProtoError::RefusedKind(k)) if k == kind),
                "kind {kind} must be refused"
            );
        }
    }

    #[test]
    fn unknown_kind_is_rejected() {
        for kind in [200u8, 0xFE, 5] {
            assert!(
                matches!(from_kind_and_payload(kind, &[]), Err(ProtoError::UnknownKind(k)) if k == kind),
                "kind {kind} must be unknown"
            );
        }
    }

    #[test]
    fn truncated_payload_yields_decode_error() {
        let req = BlockRequest {
            header_hash: HeaderHash::from([0xAA; 32]),
            direction: Direction::AscendingExclusive,
            max_blocks: 5,
        }
        .encode();
        let truncated = &req[..req.len() - 1];
        assert!(matches!(
            from_kind_and_payload(framing::CE128, truncated),
            Err(ProtoError::Decode(_))
        ));

        let assurance = Assurance {
            anchor: HeaderHash::from([0x11; 32]),
            bitfield: vec![0xaa; assurance_width()],
            signature: [0u8; 64],
        }
        .encode();
        let truncated = &assurance[..assurance.len() - 1];
        assert!(matches!(
            from_kind_and_payload(framing::CE141, truncated),
            Err(ProtoError::Decode(_))
        ));
    }

    #[test]
    fn frame_message_matches_framing_frame() {
        let payload = vec![0xde, 0xad, 0xbe, 0xef];
        assert_eq!(
            frame_message(framing::CE128, &payload),
            framing::frame(framing::CE128, &payload)
        );
    }
}
