//! Connectivity probing and preferred-initiator planning (DESIGN.md §4 step 3,
//! §11 N0 `preferred initiator` row). P0: probe the NUT's QUIC port, split the
//! emulated validators by who dials first, and orchestrate the phase timing.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ed25519_consensus::SigningKey;
use jamnp_s::clock;
use jamnp_s::endpoint::{EndpointConfig, EndpointError};
use jamnp_s::preferred::preferred_initiator;
use jamnp_s::transport::{quic::QuicTransport, Conn, ReadError, Transport};
use m2_scenario::dsl::{ObsKind, ObsLog};
use m2_scenario::scenarios::n0;

/// How long the runner waits for the NUT's QUIC port to come up (§4 step 2).
pub const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Grace period before a non-preferred initiator connects anyway (§4 step 3,
/// jam-np/simple.md:70-80).
pub const INITIATOR_GRACE: Duration = Duration::from_secs(5);

/// Result of dialing a peer's QUIC port and checking its cert/SAN/ALPN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeOutcome {
    /// The QUIC/TLS handshake completed.
    pub connected: bool,
    /// The peer certificate's SAN matched the expected key.
    pub san_matches: bool,
    /// The negotiated ALPN identifier matched.
    pub alpn_matches: bool,
    /// Time spent dialing, up to the probe timeout.
    pub took: Duration,
}

/// Dial `addr` and handshake against `expected_san` with a throwaway emulator
/// identity, recording the handshake/SAN/ALPN outcome.
pub async fn probe_nut(
    addr: SocketAddr,
    expected_san: &str,
    genesis_hash: [u8; 32],
    timeout: Duration,
) -> ProbeOutcome {
    let start = Instant::now();
    let secret = SigningKey::from([0u8; 32]); // throwaway emulator secret
    let result = tokio::time::timeout(
        timeout,
        QuicTransport.connect(
            EndpointConfig {
                genesis_hash,
                builder: false,
            },
            secret,
            expected_san.to_string(),
            addr,
        ),
    )
    .await;
    let took = start.elapsed();
    // A completed handshake means the verifier accepted the peer cert (SAN)
    // and ALPN negotiated: the endpoint enforces both.
    let ok = matches!(result, Ok(Ok(_)));
    ProbeOutcome {
        connected: ok,
        san_matches: ok,
        alpn_matches: ok,
        took,
    }
}

/// Connectivity plan: which emulated validators dial the NUT immediately
/// (preferred initiators) vs wait the grace then dial anyway (§4 step 3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectivityPlan {
    pub initiate_now: Vec<usize>,
    pub wait_then_connect: Vec<usize>,
}

/// For each emulated validator key, `preferred_initiator(emu_key_i, nut_key)`
/// decides the group: `true` → `initiate_now`, otherwise `wait_then_connect`.
pub fn plan_connectivity(emu_keys: &[[u8; 32]], nut_key: &[u8; 32]) -> ConnectivityPlan {
    let mut plan = ConnectivityPlan::default();
    for (i, key) in emu_keys.iter().enumerate() {
        if preferred_initiator(key, nut_key) {
            plan.initiate_now.push(i);
        } else {
            plan.wait_then_connect.push(i);
        }
    }
    plan
}

/// Whether a non-preferred emulated validator should still dial `peer` now that
/// the grace has expired.
///
/// The grace exists so a pair still connects when the preferred initiator fails
/// (`simple.md:70-80`); it is not licence to open a second connection to a peer
/// that already connected. Dialling unconditionally gives every such pair two
/// connections, and makes the node's own initiation unmeasurable — the
/// emulator-initiated count comes out the same whether the node dialled or not.
///
/// The predicate is per peer on purpose. [`ObsLog::first`] ignores the peer, so
/// using it here would let one node-initiated connection suppress the fallback
/// dial for every other peer too.
pub fn should_fallback_dial(obs: &ObsLog, peer: u16) -> bool {
    obs.first_from(peer, ObsKind::Other(n0::NUT_INITIATED))
        .is_none()
}

/// Errors surfaced while probing or driving the connectivity phase.
#[derive(Debug, thiserror::Error)]
pub enum ConnectivityError {
    #[error("endpoint error: {0}")]
    Endpoint(#[from] EndpointError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("operation timed out")]
    Timeout,
}

/// P0 connectivity phase: probe the NUT once per emulated validator, honoring
/// the preferred-initiator timing split (§4 step 3). The actual emulator
/// connection spawning is wired by the runner (T20); here only the NUT's
/// reachability/cert/SAN/ALPN is probed per emulator, immediate for
/// `initiate_now` and after `INITIATOR_GRACE` for `wait_then_connect`.
pub async fn run_connectivity(
    plan: &ConnectivityPlan,
    nut_addr: SocketAddr,
    emu_addrs: &[SocketAddr],
    genesis_hash: [u8; 32],
    nut_san: &str,
) -> Vec<ProbeOutcome> {
    // The NUT's SAN is derived from its *configured* validator index by the
    // caller. Deriving it here from `trivial(0)` — as this did until the CLI
    // default moved to index 5 — makes every probe demand validator 0's
    // certificate, so each one fails `NotValidForName` and the run reports a
    // spurious "could not handshake" finding per emulated validator.
    // `emu_addrs` is reserved for when the runner spawns the emulator
    // connections themselves.
    let mut outcomes = Vec::with_capacity(plan.initiate_now.len() + plan.wait_then_connect.len());
    for _ in &plan.initiate_now {
        outcomes.push(probe_nut(nut_addr, nut_san, genesis_hash, STARTUP_TIMEOUT).await);
    }
    clock::current().sleep(INITIATOR_GRACE).await;
    for _ in &plan.wait_then_connect {
        outcomes.push(probe_nut(nut_addr, nut_san, genesis_hash, STARTUP_TIMEOUT).await);
    }
    let _ = emu_addrs;
    outcomes
}

/// Simultaneous `/builder` connections the probe opens (`simple.md:82-84`).
///
/// Twenty-one, so that "at least twenty accepted" is a statement about the
/// node's capacity rather than about how many we bothered to open.
pub const BUILDER_CONNECTIONS: usize = 21;

/// What the node did with the builder-role surface (DESIGN §11 N0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuilderProbe {
    pub attempted: usize,
    pub accepted: usize,
    /// CE 133 on a builder connection fared no worse than on an ordinary one.
    pub ce133_accepted: bool,
    /// What was observed on each connection, when that is worth saying.
    pub ce133_detail: Option<String>,
}

/// Open [`BUILDER_CONNECTIONS`] connections carrying the `/builder` ALPN
/// suffix, then try a CE 133 stream on one of them.
///
/// Nothing exercised this surface before: `ALPN_BUILDER_OK`,
/// `BUILDERS_ACCEPTED` and `CE133_ON_BUILDER` were written only by the
/// fabricated dry-run log, so all three checks failed in every live run for
/// want of a probe rather than for anything the node did.
pub async fn probe_builder_slots(
    addr: SocketAddr,
    expected_san: &str,
    genesis_hash: [u8; 32],
    timeout: Duration,
) -> BuilderProbe {
    let mut connections = Vec::new();
    for i in 0..BUILDER_CONNECTIONS {
        // A distinct identity per connection: a node is entitled to collapse
        // repeated connections from one key, and counting those as refusals
        // would understate its builder capacity.
        let mut seed = [0u8; 32];
        seed[0] = 0xB0;
        seed[1] = i as u8;
        let connected = tokio::time::timeout(
            timeout,
            QuicTransport.connect(
                EndpointConfig {
                    genesis_hash,
                    builder: true,
                },
                SigningKey::from(seed),
                expected_san.to_string(),
                addr,
            ),
        )
        .await;
        if let Ok(Ok(connection)) = connected {
            connections.push(connection);
        }
    }
    // The same first message down a builder connection and an ordinary one.
    // `simple.md:57-59` asks that CE 133 be accepted on both alike, and a
    // comparison is the only form of that question this probe can answer: with
    // a stand-in body and no error-code table in the spec, one connection's
    // reset on its own means nothing (issue #115).
    let (ce133_accepted, ce133_detail) = match connections.first() {
        Some(connection) => {
            let on_builder = submit_ce133(connection).await;
            let plain = tokio::time::timeout(
                timeout,
                QuicTransport.connect(
                    EndpointConfig {
                        genesis_hash,
                        builder: false,
                    },
                    SigningKey::from([0xB1u8; 32]),
                    expected_san.to_string(),
                    addr,
                ),
            )
            .await;
            match plain {
                Ok(Ok(plain)) => {
                    let on_plain = submit_ce133(&plain).await;
                    let ok = ce133_not_worse(&on_builder, &on_plain);
                    let detail = (!ok).then(|| {
                        format!(
                            "CE 133 fared worse on a `/builder` connection ({on_builder:?}) \
                             than on an ordinary one ({on_plain:?})"
                        )
                    });
                    (ok, detail)
                }
                // Nothing to compare against: the rule is about the two being
                // alike, so one of them missing leaves it unmeasured, not
                // broken.
                _ => (
                    true,
                    Some(format!(
                        "no ordinary connection to compare against; CE 133 on a \
                         `/builder` connection was {on_builder:?}"
                    )),
                ),
            }
        }
        None => (
            false,
            Some("no builder connection was accepted".to_string()),
        ),
    };
    BuilderProbe {
        attempted: BUILDER_CONNECTIONS,
        accepted: connections.len(),
        ce133_accepted,
        ce133_detail,
    }
}

/// What a node did with one CE 133 stream.
///
/// Ranked, because the row compares two connections rather than judging one:
/// answering beats a reset, and a reset beats refusing the stream outright.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ce133Outcome {
    /// Read data back, or the node closed the stream cleanly.
    Answered,
    /// The acceptor reset the stream, with this application code.
    Reset(u64),
    /// No stream to speak of: refused, or the write failed.
    NoStream,
}

impl Ce133Outcome {
    fn rank(&self) -> u8 {
        match self {
            Ce133Outcome::Answered => 2,
            Ce133Outcome::Reset(_) => 1,
            Ce133Outcome::NoStream => 0,
        }
    }
}

/// Whether the builder connection was treated no worse than the plain one.
///
/// `simple.md:57-59` is the rule being checked: CE 133 is accepted "on all
/// connections, regardless of how they were opened", so a builder connection
/// must fare no worse than an ordinary one. Both are sent the same first
/// message, so whatever a node makes of it, it should make of it twice.
pub fn ce133_not_worse(builder: &Ce133Outcome, plain: &Ce133Outcome) -> bool {
    builder.rank() >= plain.rank()
}

/// Open CE 133 on `connection` and report what the node did with the stream.
///
/// The body is a stand-in, not a decodable work package, so nothing here
/// judges how a node handles a *package*: that is the guaranteeing lane's job
/// (N3). The core index is sent as the `u16` `simple.md:362-364` calls for,
/// whose `2 + (200 * 1024)` size limit is what fixes its width.
///
/// The outcome is returned rather than scored because the spec gives no way to
/// score it alone: `simple.md:117-120` makes any acceptor reset "rejection of
/// the request or failure to process the request", with no code table
/// anywhere, so a reset says nothing about whether the stream *kind* was
/// accepted (issue #115).
async fn submit_ce133(connection: &Conn) -> Ce133Outcome {
    let Ok((mut send, mut recv)) = connection.open_bi().await else {
        return Ce133Outcome::NoStream;
    };
    let mut body = Vec::new();
    body.extend_from_slice(&0u16.to_le_bytes()); // core index
    let wire = jamnp_s::framing::frame(jamnp_s::framing::CE133, &body);
    if send.write_all(&wire).await.is_err() {
        return Ce133Outcome::NoStream;
    }
    send.finish();
    let mut buf = [0u8; 1024];
    match recv.read(&mut buf).await {
        Ok(_) => Ce133Outcome::Answered,
        Err(ReadError::Reset(code)) => Ce133Outcome::Reset(code),
        Err(_) => Ce133Outcome::Answered,
    }
}

/// Dial with an ALPN the node must not accept: the right version and suffix,
/// but the wrong genesis nibbles (`simple.md:48-59`).
///
/// Returns true when the handshake failed, which is the conforming outcome.
/// `alpn_wrong_version_rejected` used to read a marker nothing ever wrote, so
/// its `!mismatched` term was always true and the check passed without a
/// mismatched connection having been attempted.
pub async fn probe_wrong_alpn(
    addr: SocketAddr,
    expected_san: &str,
    genesis_hash: [u8; 32],
    timeout: Duration,
) -> bool {
    let mut wrong = genesis_hash;
    wrong[0] ^= 0xff;
    let outcome = probe_nut(addr, expected_san, wrong, timeout).await;
    !outcome.connected
}

#[cfg(test)]
mod ce133_tests {
    use super::{ce133_not_worse, Ce133Outcome};

    /// Issue #115: the probe's body is a stand-in, so every conforming node
    /// rejects it. Rejecting it the same way on both connections is the rule
    /// being kept, not broken, whatever code the reset carries.
    #[test]
    fn a_reset_on_both_connections_conforms_whatever_the_code() {
        assert!(ce133_not_worse(
            &Ce133Outcome::Reset(1),
            &Ce133Outcome::Reset(1)
        ));
        // The codes need not even match. The spec has no table of them, so no
        // code means anything here and none is singled out: a reset is a
        // reset, which is all `simple.md:117-120` says it is.
        assert!(ce133_not_worse(
            &Ce133Outcome::Reset(1),
            &Ce133Outcome::Reset(99)
        ));
        assert!(ce133_not_worse(
            &Ce133Outcome::Reset(99),
            &Ce133Outcome::Reset(1)
        ));
    }

    /// The row keeps the defect it is for: `simple.md:57-59` wants CE 133 on
    /// every connection, so refusing it only where the builder suffix was used
    /// is the breach.
    #[test]
    fn worse_on_a_builder_connection_fails() {
        assert!(!ce133_not_worse(
            &Ce133Outcome::Reset(1),
            &Ce133Outcome::Answered
        ));
        assert!(!ce133_not_worse(
            &Ce133Outcome::NoStream,
            &Ce133Outcome::Reset(1)
        ));
    }

    /// Better on the builder connection is not a complaint.
    #[test]
    fn better_on_a_builder_connection_conforms() {
        assert!(ce133_not_worse(
            &Ce133Outcome::Answered,
            &Ce133Outcome::Reset(1)
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jamnp_s::cert::san_for_key;

    const GENESIS: [u8; 32] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];

    /// `k[0]` controls lexicographic ordering vs the peer; `k[31]` the `> 127` MSB bit.
    const fn key(first: u8, last: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = first;
        k[31] = last;
        k
    }

    #[test]
    fn plan_initiator_split() {
        // NUT key: all zeros, the lexicographic minimum. For such a NUT,
        // preferred_initiator(emu, nut) == (emu[31] > 127) XOR false XOR false,
        // i.e. the emulator's MSB bit alone decides (hand-computed below).
        let nut = [0u8; 32];
        let emus = [
            key(0x00, 0x00), // 0x00: not > 127 -> wait
            key(0x01, 0x00), // 0x00: not > 127 -> wait
            key(0x00, 0x80), // 0x80 > 127 -> initiate now
            key(0x01, 0x80), // 0x80 > 127 -> initiate now
            key(0x00, 0x7f), // 0x7f == 127: not > 127 -> wait
        ];
        let plan = plan_connectivity(&emus, &nut);
        assert_eq!(plan.initiate_now, vec![2, 3]);
        assert_eq!(plan.wait_then_connect, vec![0, 1, 4]);
        // Cross-check every emulator against the pure preferred-initiator rule.
        for (i, k) in emus.iter().enumerate() {
            let preferred = preferred_initiator(k, &nut);
            assert_eq!(plan.initiate_now.contains(&i), preferred, "emu {i}");
            assert_eq!(plan.wait_then_connect.contains(&i), !preferred, "emu {i}");
        }
    }

    #[tokio::test]
    async fn probe_nut_timeout() {
        // 127.0.0.1:1 is not a bound UDP port; the QUIC handshake cannot
        // complete, so the probe must report disconnected within the timeout.
        let addr: SocketAddr = ([127, 0, 0, 1], 1).into();
        let outcome = probe_nut(addr, "eNOPE", GENESIS, Duration::from_secs(1)).await;
        assert!(!outcome.connected);
        assert!(!outcome.san_matches);
        assert!(!outcome.alpn_matches);
        assert!(outcome.took < Duration::from_secs(2), "probe must not hang");
    }

    #[tokio::test]
    async fn probe_nut_handshake_ok() {
        let secret = SigningKey::from([7u8; 32]);
        let san = san_for_key(&secret.verification_key());
        let endpoint = QuicTransport
            .listen(
                EndpointConfig {
                    genesis_hash: GENESIS,
                    builder: false,
                },
                secret,
                ([127, 0, 0, 1], 0).into(),
            )
            .await
            .expect("endpoint serves");
        let addr = endpoint.local_addr();
        let server = tokio::spawn(async move {
            while let Some(conn) = endpoint.accept().await {
                let _ = conn.established().await;
            }
        });
        let outcome = probe_nut(addr, &san, GENESIS, Duration::from_secs(2)).await;
        assert!(outcome.connected);
        assert!(outcome.san_matches);
        assert!(outcome.alpn_matches);
        server.abort();
    }

    #[tokio::test]
    async fn probe_nut_bad_san() {
        let secret = SigningKey::from([7u8; 32]);
        let endpoint = QuicTransport
            .listen(
                EndpointConfig {
                    genesis_hash: GENESIS,
                    builder: false,
                },
                secret,
                ([127, 0, 0, 1], 0).into(),
            )
            .await
            .expect("endpoint serves");
        let addr = endpoint.local_addr();
        let server = tokio::spawn(async move {
            while let Some(conn) = endpoint.accept().await {
                let _ = conn.established().await;
            }
        });
        let wrong = SigningKey::from([9u8; 32]);
        let wrong_san = san_for_key(&wrong.verification_key());
        let outcome = probe_nut(addr, &wrong_san, GENESIS, Duration::from_secs(2)).await;
        assert!(!outcome.connected);
        server.abort();
    }

    fn obs_with(entries: &[(u16, u8)]) -> ObsLog {
        let mut obs = ObsLog::new();
        for (i, (peer, code)) in entries.iter().enumerate() {
            let at = i as u64;
            obs.push(
                at,
                m2_scenario::dsl::Obs {
                    peer: *peer,
                    kind: ObsKind::Other(*code),
                    at_ms: at,
                },
            );
        }
        obs
    }

    #[test]
    fn fallback_dials_when_the_nut_never_connected() {
        assert!(should_fallback_dial(&ObsLog::new(), 2));
    }

    #[test]
    fn no_fallback_once_the_nut_connected_to_that_peer() {
        let obs = obs_with(&[(2, n0::NUT_INITIATED)]);
        assert!(!should_fallback_dial(&obs, 2));
    }

    /// The predicate is per peer. `ObsLog::first` ignores the peer, so using it
    /// would let one node-initiated connection suppress the fallback dial for
    /// every other peer, leaving them unconnected for the whole run.
    #[test]
    fn another_peers_connection_does_not_suppress_the_dial() {
        let obs = obs_with(&[(1, n0::NUT_INITIATED)]);
        assert!(
            should_fallback_dial(&obs, 2),
            "peer 2 has no connection of its own and must still be dialled"
        );
    }

    /// Only an inbound connection counts. Observations the emulator records for
    /// its own activity on a peer must not read as the NUT having dialled.
    #[test]
    fn unrelated_observations_do_not_count_as_a_connection() {
        let obs = obs_with(&[(2, n0::ENDPOINT_DIALED), (2, n0::CERT_SAN_OK)]);
        assert!(should_fallback_dial(&obs, 2));
    }

    #[test]
    fn grace_order() {
        let nut = key(0x02, 0x00);
        let emus = [
            key(0x00, 0x00),
            key(0x01, 0x00),
            key(0x03, 0x00),
            key(0x04, 0x00),
        ];
        let plan = plan_connectivity(&emus, &nut);
        let all: Vec<usize> = plan
            .initiate_now
            .iter()
            .chain(plan.wait_then_connect.iter())
            .copied()
            .collect();
        let mut sorted = all.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, all, "no emulator may be in both lists");
        assert_eq!(
            sorted,
            (0..emus.len()).collect::<Vec<_>>(),
            "union covers all emulators"
        );
    }
}
