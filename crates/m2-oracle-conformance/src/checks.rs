//! The checks themselves, grouped by what they are about.
//!
//! Each carries the obligation it is checking in prose, because a failing
//! check has to tell an implementer what to do rather than what broke. The
//! prose is the specification; the code is how this suite reads it.

use jam_m2_oracle_proto::{
    codec_probe, frame, shape_probe, Message, PeerInfo, SessionId, MAX_MESSAGE_SIZE,
    PROTOCOL_VERSION,
};

use crate::client::{Conn, Oracle, Reply};

pub struct Check {
    pub group: &'static str,
    pub name: &'static str,
    /// What the protocol obliges an oracle to do.
    pub requires: &'static str,
    pub run: fn(&mut Oracle) -> Result<(), String>,
}

pub fn all() -> Vec<Check> {
    let mut checks = Vec::new();
    checks.extend(framing());
    checks.extend(handshake());
    checks.extend(sessions());
    checks.extend(discipline());
    checks.extend(determinism());
    checks.extend(consistency());
    checks
}

// --- helpers shared by the checks -------------------------------------

fn hello(conn: &mut Conn) -> Result<PeerInfo, String> {
    let ours = PeerInfo {
        protocol_version: PROTOCOL_VERSION,
        engine_revision: String::new(),
        name: "m2-oracle-conformance".into(),
        codec: codec_probe(),
        shape: shape_probe(),
    };
    match conn.ask(Message::PeerInfo(ours))? {
        Message::PeerInfo(theirs) => Ok(theirs),
        other => Err(format!("the handshake answered {other:?}, not PeerInfo")),
    }
}

/// Open a session on the oracle's own default spec.
fn open(conn: &mut Conn) -> Result<(SessionId, u32), String> {
    match conn.ask(Message::Open {
        spec: Vec::new(),
        holds: (0..6).collect(),
        now_slot: 0,
    })? {
        Message::Opened {
            session,
            genesis_slot,
            ..
        } => Ok((session, genesis_slot)),
        other => Err(format!("Open answered {other:?}, not Opened")),
    }
}

fn ready(oracle: &Oracle) -> Result<Conn, String> {
    let mut conn = oracle.connect()?;
    hello(&mut conn)?;
    Ok(conn)
}

// --- framing -----------------------------------------------------------

fn framing() -> Vec<Check> {
    vec![
        Check {
            group: "framing",
            name: "a reply is one length-prefixed frame",
            requires: "Every reply is a 4-byte little-endian length followed by \
                       exactly that many bytes of JAM-codec message, with nothing \
                       after it in the same frame.",
            run: |oracle| {
                let mut conn = oracle.connect()?;
                hello(&mut conn)?;
                Ok(())
            },
        },
        Check {
            group: "framing",
            name: "a frame over the maximum is refused, not allocated",
            requires: "A length prefix larger than MAX_MESSAGE_SIZE must be \
                       refused. The oracle must not attempt the allocation and \
                       must still be serving afterwards: a peer that can name a \
                       number must not be able to fell the process with it.",
            run: |oracle| {
                let mut conn = oracle.connect()?;
                let oversized = (MAX_MESSAGE_SIZE as u32).saturating_add(1);
                conn.send_raw(&oversized.to_le_bytes())?;
                // Whatever it does with the claim, it must not hang.
                match conn.read() {
                    Reply::TimedOut => {
                        return Err("the oracle neither refused nor closed: it waited \
                                    for a frame it had already been told was too large"
                            .into())
                    }
                    _ => {}
                }
                if !oracle.still_running() {
                    return Err("the oracle exited after being sent an oversized \
                                length prefix"
                        .into());
                }
                // And it must still serve a new connection.
                let mut fresh = oracle.connect()?;
                hello(&mut fresh)?;
                Ok(())
            },
        },
        Check {
            group: "framing",
            name: "two requests on one connection get two replies",
            requires: "A connection carries many request/response pairs in order. \
                       The second request must be answered without reconnecting.",
            run: |oracle| {
                let mut conn = ready(oracle)?;
                let (session, _) = open(&mut conn)?;
                let first = conn.ask(Message::Head(session))?;
                let second = conn.ask(Message::Head(session))?;
                match (first, second) {
                    (Message::HeadIs { .. }, Message::HeadIs { .. }) => Ok(()),
                    (a, b) => Err(format!("expected two HeadIs, got {a:?} then {b:?}")),
                }
            },
        },
    ]
}

// --- the handshake's three questions ------------------------------------

fn handshake() -> Vec<Check> {
    vec![
        Check {
            group: "handshake",
            name: "the shape probe agrees",
            requires: "Question one of three: are the two sides asking each other \
                       the same thing? The oracle's ShapeProbe must match the \
                       caller's, exemplar for exemplar. Until it does, the codec \
                       comparison is comparing answers to two different questions.",
            run: |oracle| {
                let mut conn = oracle.connect()?;
                let theirs = hello(&mut conn)?;
                match shape_probe().disagreement(&theirs.shape) {
                    None => Ok(()),
                    Some(where_) => Err(where_),
                }
            },
        },
        Check {
            group: "handshake",
            name: "the codec probe agrees",
            requires: "Question two of three: do the two codecs agree? Every length \
                       prefix on this socket is a compact integer, so a codec that \
                       differs here differs everywhere, silently.",
            run: |oracle| {
                let mut conn = oracle.connect()?;
                let theirs = hello(&mut conn)?;
                match codec_probe().disagreement(&theirs.codec) {
                    None => Ok(()),
                    Some(where_) => Err(where_),
                }
            },
        },
        Check {
            group: "handshake",
            name: "the protocol version is the one this suite speaks",
            requires: "Question three of three: do the two protocols agree? The \
                       oracle reports its PROTOCOL_VERSION and it must equal the \
                       caller's. This suite grades one version at a time.",
            run: |oracle| {
                let mut conn = oracle.connect()?;
                let theirs = hello(&mut conn)?;
                if theirs.protocol_version == PROTOCOL_VERSION {
                    Ok(())
                } else {
                    Err(format!(
                        "the oracle speaks protocol {} and this suite speaks {PROTOCOL_VERSION}",
                        theirs.protocol_version
                    ))
                }
            },
        },
        Check {
            group: "handshake",
            name: "the handshake works before any session exists",
            requires: "PeerInfo is answerable on a connection that has opened \
                       nothing. It is how a caller decides whether to go on, so it \
                       cannot require having already gone on.",
            run: |oracle| {
                let mut conn = oracle.connect()?;
                hello(&mut conn)?;
                Ok(())
            },
        },
    ]
}

// --- sessions -----------------------------------------------------------

fn sessions() -> Vec<Check> {
    vec![
        Check {
            group: "sessions",
            name: "an empty spec opens the oracle's own default",
            requires: "Open with an empty spec means the oracle's default \
                       development spec. It is how a caller with no spec of its own \
                       gets a chain to talk about.",
            run: |oracle| {
                let mut conn = ready(oracle)?;
                open(&mut conn).map(|_| ())
            },
        },
        Check {
            group: "sessions",
            name: "two sessions get different identifiers",
            requires: "Session identifiers distinguish open sessions. Two opens on \
                       one connection must not collide, because a run holds two \
                       chains at once and a collision silently merges them.",
            run: |oracle| {
                let mut conn = ready(oracle)?;
                let (first, _) = open(&mut conn)?;
                let (second, _) = open(&mut conn)?;
                if first == second {
                    return Err(format!("both opens returned session {first}"));
                }
                Ok(())
            },
        },
        Check {
            group: "sessions",
            name: "the same spec gives the same genesis",
            requires: "Opening the same spec twice yields the same genesis hash and \
                       slot. A genesis that varies per session is a chain nobody \
                       can agree with.",
            run: |oracle| {
                let mut conn = ready(oracle)?;
                let first = conn.ask(Message::Open {
                    spec: Vec::new(),
                    holds: (0..6).collect(),
                    now_slot: 0,
                })?;
                let second = conn.ask(Message::Open {
                    spec: Vec::new(),
                    holds: (0..6).collect(),
                    now_slot: 0,
                })?;
                match (first, second) {
                    (
                        Message::Opened {
                            genesis_hash: a,
                            genesis_slot: sa,
                            ..
                        },
                        Message::Opened {
                            genesis_hash: b,
                            genesis_slot: sb,
                            ..
                        },
                    ) if a == b && sa == sb => Ok(()),
                    (a, b) => Err(format!("two opens of one spec gave {a:?} and {b:?}")),
                }
            },
        },
        Check {
            group: "sessions",
            name: "an unknown session is a fault, not an Error",
            requires: "A request naming a session that was never opened is the \
                       caller's bug, so it must be an OracleFault. Error is reserved \
                       for the engine's verdict on what the node under test produced, \
                       and a caller turns Errors into verdicts: answering one here \
                       would publish a finding against a node that did nothing.",
            run: |oracle| {
                let mut conn = ready(oracle)?;
                match conn.ask(Message::Head(60_000))? {
                    Message::OracleFault(_) => Ok(()),
                    Message::Error(e) => Err(format!(
                        "an unknown session answered Error({e:?}), which a caller \
                         attributes to the node under test"
                    )),
                    other => Err(format!("an unknown session answered {other:?}")),
                }
            },
        },
        Check {
            group: "sessions",
            name: "a spec that will not parse is a fault, not an Error",
            requires: "Bytes that are not a spec are the caller's bug, not the \
                       node's: answer OracleFault, and keep serving.",
            run: |oracle| {
                let mut conn = ready(oracle)?;
                let reply = conn.ask(Message::Open {
                    spec: b"this is not a spec".to_vec(),
                    holds: vec![0],
                    now_slot: 0,
                })?;
                match reply {
                    Message::OracleFault(_) => {}
                    Message::Error(e) => {
                        return Err(format!(
                            "a bad spec answered Error({e:?}), which a caller \
                             attributes to the node under test"
                        ))
                    }
                    other => return Err(format!("a bad spec answered {other:?}")),
                }
                // Still serving.
                open(&mut conn).map(|_| ())
            },
        },
        Check {
            group: "sessions",
            name: "a closed session stops answering",
            requires: "Close drops the session. Requests naming it afterwards are \
                       faults, like any other unopened session, so that a caller \
                       cannot keep using a chain it has told the oracle to forget.",
            run: |oracle| {
                let mut conn = ready(oracle)?;
                let (session, _) = open(&mut conn)?;
                conn.ask(Message::Close(session))?;
                match conn.ask(Message::Head(session))? {
                    Message::OracleFault(_) => Ok(()),
                    other => Err(format!("a closed session still answered {other:?}")),
                }
            },
        },
    ]
}

// --- request and reply discipline ---------------------------------------

fn discipline() -> Vec<Check> {
    vec![
        Check {
            group: "discipline",
            name: "a response sent as a request is an OracleFault",
            requires: "Responses are not requests. A peer that sends one is \
                       confused, and saying so beats answering it: the alternative \
                       is a caller that believes it asked something.",
            run: |oracle| {
                let mut conn = ready(oracle)?;
                match conn.ask(Message::Done)? {
                    Message::OracleFault(_) => Ok(()),
                    other => Err(format!(
                        "a response sent as a request answered {other:?}, not OracleFault"
                    )),
                }
            },
        },
        Check {
            group: "discipline",
            name: "a dropped connection does not take the oracle with it",
            requires: "A caller that goes away mid-conversation is ordinary. The \
                       oracle keeps serving, and a new connection is unaffected by \
                       the old one's death.",
            run: |oracle| {
                {
                    let mut conn = ready(oracle)?;
                    let _ = open(&mut conn)?;
                    // Half a request, then drop.
                    conn.send_raw(&[0xff, 0xff])?;
                }
                if !oracle.still_running() {
                    return Err("the oracle exited when a client dropped".into());
                }
                let mut fresh = ready(oracle)?;
                open(&mut fresh).map(|_| ())
            },
        },
    ]
}

// --- an answer is a function of its question ----------------------------

fn determinism() -> Vec<Check> {
    vec![Check {
        group: "determinism",
        name: "asking twice gives the same bytes",
        requires: "A reply is a function of the request and the session's state. \
                   Asking the same question twice, with nothing in between, must \
                   give byte-identical answers. An oracle whose reply depends on \
                   anything else -- a hash map's iteration order, a clock -- cannot \
                   be checked against a copy of itself, and nobody notices until \
                   something compares two of them.",
        run: |oracle| {
            let mut conn = ready(oracle)?;
            let (session, genesis_slot) = open(&mut conn)?;
            let questions = vec![
                Message::Head(session),
                Message::EngagedCores(session),
                Message::CoreAssignment {
                    session,
                    slot: genesis_slot,
                    view: jam_m2_oracle_proto::AssignmentView::Storage,
                },
                Message::CoreAssignment {
                    session,
                    slot: genesis_slot,
                    view: jam_m2_oracle_proto::AssignmentView::Epoch,
                },
                Message::TicketCtx(session),
            ];
            for question in questions {
                let described = format!("{question:?}");
                let described: String = described.chars().take(50).collect();
                let first = conn.ask(question.clone())?;
                let second = conn.ask(question)?;
                if frame(&first) != frame(&second) {
                    return Err(format!(
                        "{described} answered differently when asked twice: \
                         {first:?} then {second:?}"
                    ));
                }
            }
            Ok(())
        },
    }]
}

// --- answers that have to hang together ---------------------------------

fn consistency() -> Vec<Check> {
    vec![
        Check {
            group: "consistency",
            name: "an assignment names validators the session has",
            requires: "Every validator index in a CoreAssignment is a validator of \
                       that session: below the count TicketCtx reports. An index \
                       outside the set names nobody, and a caller aiming at it \
                       aims at nothing.",
            run: |oracle| {
                let mut conn = ready(oracle)?;
                let (session, genesis_slot) = open(&mut conn)?;
                let val_count = match conn.ask(Message::TicketCtx(session))? {
                    Message::TicketContext { pks, .. } => pks.len(),
                    other => return Err(format!("TicketCtx answered {other:?}")),
                };
                let table = assignment(&mut conn, session, genesis_slot)?;
                for (core, holders) in table.iter().enumerate() {
                    for validator in holders.iter().flatten() {
                        if (*validator as usize) >= val_count {
                            return Err(format!(
                                "core {core} is held by validator {validator}, but the \
                                 session has {val_count} validators"
                            ));
                        }
                    }
                }
                Ok(())
            },
        },
        Check {
            group: "consistency",
            name: "no validator holds two cores at one slot",
            requires: "The assignment is a partition: at one slot a validator \
                       guarantees at most one core. A table that repeats a \
                       validator describes a validator in two places at once.",
            run: |oracle| {
                let mut conn = ready(oracle)?;
                let (session, genesis_slot) = open(&mut conn)?;
                let table = assignment(&mut conn, session, genesis_slot)?;
                let mut seen: Vec<(u16, usize)> = Vec::new();
                for (core, holders) in table.iter().enumerate() {
                    for validator in holders.iter().flatten() {
                        if let Some((_, first)) = seen.iter().find(|(v, _)| v == validator) {
                            return Err(format!(
                                "validator {validator} holds core {first} and core {core} \
                                 at the same slot"
                            ));
                        }
                        seen.push((*validator, core));
                    }
                }
                Ok(())
            },
        },
        Check {
            group: "consistency",
            name: "every engaged core is a core the assignment knows",
            requires: "EngagedCores and CoreAssignment describe one set of cores. \
                       An engaged core with no row in the assignment is a core \
                       nobody is assigned to and something is engaged on.",
            run: |oracle| {
                let mut conn = ready(oracle)?;
                let (session, genesis_slot) = open(&mut conn)?;
                let engaged = match conn.ask(Message::EngagedCores(session))? {
                    Message::Cores(cores) => cores,
                    other => return Err(format!("EngagedCores answered {other:?}")),
                };
                let table = assignment(&mut conn, session, genesis_slot)?;
                for core in engaged {
                    if (core as usize) >= table.len() {
                        return Err(format!(
                            "core {core} is engaged, but the assignment has only \
                             {} cores",
                            table.len()
                        ));
                    }
                }
                Ok(())
            },
        },
        Check {
            group: "consistency",
            name: "the head starts at the genesis the open reported",
            requires: "A freshly opened session's head is its genesis. The two \
                       answers come from different messages and have to agree, or \
                       a caller cannot tell which one the chain actually starts at.",
            run: |oracle| {
                let mut conn = ready(oracle)?;
                let (session, genesis_slot) = open(&mut conn)?;
                match conn.ask(Message::Head(session))? {
                    Message::HeadIs { slot, .. } if slot == genesis_slot => Ok(()),
                    Message::HeadIs { slot, .. } => Err(format!(
                        "the session opened at genesis slot {genesis_slot} but its \
                         head is at slot {slot}"
                    )),
                    other => Err(format!("Head answered {other:?}")),
                }
            },
        },
    ]
}

fn assignment(
    conn: &mut Conn,
    session: SessionId,
    slot: u32,
) -> Result<Vec<Option<Vec<u16>>>, String> {
    match conn.ask(Message::CoreAssignment {
        session,
        slot,
        view: jam_m2_oracle_proto::AssignmentView::Storage,
    })? {
        Message::Assignment(table) => Ok(table),
        other => Err(format!("CoreAssignment answered {other:?}")),
    }
}
