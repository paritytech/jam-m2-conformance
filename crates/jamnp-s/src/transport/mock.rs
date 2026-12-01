//! Connections between tasks: no sockets, no wire, no handshake. The
//! transport a self-test runs on.
//!
//! **It authenticates nothing** -- no TLS, no certificate, no ALPN. `connect`
//! reaches a listener if one is bound at that address; the identity arguments
//! are ignored. N0's certificate, SAN and ALPN checks are properties of
//! [`super::quic`] and can only be graded there.
//!
//! What it does reproduce is what the lanes read: independent bidirectional
//! streams, a clean end on finish, and a reset carrying the peer's code.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ed25519_consensus::SigningKey;
use tokio::sync::{mpsc, Notify};

use super::{
    Conn, Connection, ConnectionEnd, Incoming, Listener, ReadError, RecvHalf, RecvStream, SendHalf,
    SendStream, Transport, TransportError,
};
use crate::endpoint::{EndpointConfig, EndpointError};

/// A set of addresses that can reach each other, and nothing outside it.
///
/// Clones share one network: that is how a dialer and a listener meet.
#[derive(Clone, Debug, Default)]
pub struct MockNetwork {
    inner: Arc<Mutex<Net>>,
}

#[derive(Debug, Default)]
struct Net {
    /// Each address's listener, tagged with the id of the bind that made it.
    bound: HashMap<SocketAddr, (u64, mpsc::UnboundedSender<MockIncoming>)>,
    /// Hands out ports for binds that asked for "any".
    next_port: u16,
    /// Tags each bind, so closing a listener cannot unbind a later one that
    /// took over its address.
    next_listener: u64,
}

impl MockNetwork {
    /// An empty network with nothing bound on it.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether anything is listening at `addr`.
    pub fn is_bound(&self, addr: SocketAddr) -> bool {
        self.inner
            .lock()
            .expect("mock network")
            .bound
            .contains_key(&addr)
    }
}

#[async_trait]
impl Transport for MockNetwork {
    async fn listen(
        &self,
        _config: EndpointConfig,
        _secret: SigningKey,
        addr: SocketAddr,
    ) -> Result<Box<dyn Listener>, EndpointError> {
        let (tx, rx) = mpsc::unbounded_channel();
        let (addr, id) = {
            let mut net = self.inner.lock().expect("mock network");
            // Port 0 means "any". The counter starts high enough not to
            // collide with a port a caller named.
            let addr = if addr.port() == 0 {
                net.next_port = net.next_port.max(49152).wrapping_add(1);
                SocketAddr::new(addr.ip(), net.next_port)
            } else {
                addr
            };
            if net.bound.contains_key(&addr) {
                return Err(EndpointError::Io(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("{addr} is already bound on this mock network"),
                )));
            }
            let id = net.next_listener;
            net.next_listener += 1;
            net.bound.insert(addr, (id, tx));
            (addr, id)
        };
        Ok(Box::new(MockListener {
            addr,
            id,
            incoming: tokio::sync::Mutex::new(rx),
            net: self.clone(),
        }))
    }

    async fn connect(
        &self,
        _config: EndpointConfig,
        _secret: SigningKey,
        _server_name: String,
        addr: SocketAddr,
    ) -> Result<Conn, EndpointError> {
        let listener = {
            let net = self.inner.lock().expect("mock network");
            net.bound.get(&addr).map(|(_, tx)| tx.clone())
        };
        let Some(listener) = listener else {
            return Err(EndpointError::Io(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("nothing is listening at {addr} on this mock network"),
            )));
        };
        let (dialer, accepted) = connection_pair();
        // Handed over before this returns, so a stream opened immediately
        // after `connect` finds someone to accept it.
        listener
            .send(MockIncoming { conn: accepted })
            .map_err(|_| {
                EndpointError::Io(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("the listener at {addr} is gone"),
                ))
            })?;
        Ok(dialer)
    }
}

/// A bound mock address.
#[derive(Debug)]
struct MockListener {
    addr: SocketAddr,
    /// Which bind this is; see [`Net::next_listener`].
    id: u64,
    incoming: tokio::sync::Mutex<mpsc::UnboundedReceiver<MockIncoming>>,
    net: MockNetwork,
}

#[async_trait]
impl Listener for MockListener {
    async fn accept(&self) -> Option<Box<dyn Incoming>> {
        let conn = self.incoming.lock().await.recv().await?;
        Some(Box::new(conn))
    }

    fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    fn close(&self) {
        // Dropping the sender refuses later dials and wakes `accept`. Only
        // while the address is still ours: this runs again on drop, by which
        // time another listener may have bound it.
        let mut net = self.net.inner.lock().expect("mock network");
        if net
            .bound
            .get(&self.addr)
            .is_some_and(|(id, _)| *id == self.id)
        {
            net.bound.remove(&self.addr);
        }
    }
}

impl Drop for MockListener {
    fn drop(&mut self) {
        self.close();
    }
}

/// A connection waiting to be accepted. Nothing is negotiated, so completing
/// it cannot fail.
struct MockIncoming {
    conn: Conn,
}

#[async_trait]
impl Incoming for MockIncoming {
    async fn established(self: Box<Self>) -> Result<Conn, TransportError> {
        Ok(self.conn)
    }
}

/// Both ends of one connection.
///
/// Stream numbers come from disjoint series -- the dialer's even, the
/// listener's odd -- so a trace tells them apart by number, as over QUIC.
fn connection_pair() -> (Conn, Conn) {
    let (to_accepted, accepted_incoming) = mpsc::unbounded_channel();
    let (to_dialer, dialer_incoming) = mpsc::unbounded_channel();
    // One slot per end, each held by both: a close is written into the
    // *peer's* slot, because what ended a connection is a fact about the end
    // that did not decide it.
    let dialer_end = Arc::new(Mutex::new(None));
    let accepted_end = Arc::new(Mutex::new(None));
    // Shared by both ends: a close kills the connection's streams whichever
    // end decided it, and in both directions.
    let streams: Arc<Mutex<Vec<Arc<Pipe>>>> = Arc::new(Mutex::new(Vec::new()));
    let dialer = Arc::new(MockConnection {
        incoming: tokio::sync::Mutex::new(dialer_incoming),
        peer: Mutex::new(Some(to_accepted)),
        ended: Arc::clone(&dialer_end),
        peer_ended: Arc::clone(&accepted_end),
        streams: Arc::clone(&streams),
        next_id: AtomicU64::new(0),
        step: 2,
    });
    let accepted = Arc::new(MockConnection {
        incoming: tokio::sync::Mutex::new(accepted_incoming),
        peer: Mutex::new(Some(to_dialer)),
        ended: accepted_end,
        peer_ended: dialer_end,
        streams,
        next_id: AtomicU64::new(1),
        step: 2,
    });
    (dialer, accepted)
}

/// One end of a connection.
#[derive(Debug)]
struct MockConnection {
    incoming: tokio::sync::Mutex<mpsc::UnboundedReceiver<(SendHalf, RecvHalf)>>,
    /// `None` once this end has closed: the peer's accept wakes with nothing.
    peer: Mutex<Option<mpsc::UnboundedSender<(SendHalf, RecvHalf)>>>,
    /// Why *this* end is over, as the other end's close wrote it.
    ended: Arc<Mutex<Option<ConnectionEnd>>>,
    /// The other end's slot, which this end's close writes.
    peer_ended: Arc<Mutex<Option<ConnectionEnd>>>,
    /// Every stream opened on this connection, either way, so a close can
    /// end them all. Over QUIC a closed connection ends its streams under
    /// whoever was reading them; a mock that only refused *later* streams
    /// left an open one to whatever happened next, which was the handler
    /// returning and its dropped half reading as a clean finish -- so a
    /// peer that ended the connection looked like one that had answered
    /// politely (`findings.md` §46).
    streams: Arc<Mutex<Vec<Arc<Pipe>>>>,
    next_id: AtomicU64,
    step: u64,
}

#[async_trait]
impl Connection for MockConnection {
    async fn open_bi(&self) -> Result<(SendHalf, RecvHalf), TransportError> {
        // A connection that has ended opens nothing, whichever side ended it.
        // QUIC refuses here and the caller asks `end_reason()` why; a mock
        // that kept handing out streams let a peer go on talking to a node
        // that had closed on it, and the failure a lane is built to see --
        // the rest of a plan lost to a close (`findings.md` §45, §47) --
        // could not be posed at all.
        if let Some(end) = self.end_reason() {
            return Err(TransportError(format!("the connection ended: {end:?}")));
        }
        let id = self.next_id.fetch_add(self.step, Ordering::Relaxed);
        // Two pipes: one each way.
        let (out_send, out_recv, outbound) = pipe(id);
        let (in_send, in_recv, inbound) = pipe(id);
        {
            let mut streams = self.streams.lock().expect("mock connection");
            streams.push(outbound);
            streams.push(inbound);
        }
        let peer = self.peer.lock().expect("mock connection");
        peer.as_ref()
            .ok_or_else(|| TransportError("the peer is gone".to_string()))?
            .send((in_send, out_recv))
            .map_err(|_| TransportError("the peer is gone".to_string()))?;
        Ok((out_send, in_recv))
    }

    async fn accept_bi(&self) -> Result<(SendHalf, RecvHalf), TransportError> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| TransportError("the peer is gone".to_string()))
    }

    fn end_reason(&self) -> Option<ConnectionEnd> {
        self.ended.lock().expect("mock connection").clone()
    }

    fn close(&self, code: u64, reason: &str) {
        *self.peer_ended.lock().expect("mock connection") = Some(ConnectionEnd::PeerClosed {
            code,
            reason: reason.to_string(),
        });
        *self.ended.lock().expect("mock connection") = Some(ConnectionEnd::Local);
        // Wakes the peer's accept with nothing, as a closed QUIC connection
        // wakes every stream waiting on it.
        self.peer.lock().expect("mock connection").take();
        for stream in self.streams.lock().expect("mock connection").drain(..) {
            stream.state.lock().expect("mock pipe").lost = true;
            stream.wake.notify_waiters();
        }
    }
}

/// One direction of bytes, as a send half and the receive half reading it.
fn pipe(id: u64) -> (SendHalf, RecvHalf, Arc<Pipe>) {
    let shared = Arc::new(Pipe::default());
    (
        Box::new(MockSend {
            id,
            pipe: Arc::clone(&shared),
        }),
        Box::new(MockRecv {
            pipe: Arc::clone(&shared),
        }),
        shared,
    )
}

/// Bytes in flight one way, and how the direction ended.
#[derive(Debug, Default)]
struct Pipe {
    state: Mutex<PipeState>,
    /// Woken on every write, finish, reset or stop.
    wake: Notify,
}

#[derive(Debug, Default)]
struct PipeState {
    chunks: VecDeque<Vec<u8>>,
    /// How much of the front chunk the reader has already taken.
    taken: usize,
    /// The writer finished cleanly.
    fin: bool,
    /// The writer reset the stream with this code.
    reset: Option<u64>,
    /// The reader asked the writer to stop with this code.
    stopped: Option<u64>,
    /// The connection under this stream is gone.
    lost: bool,
}

struct MockSend {
    id: u64,
    pipe: Arc<Pipe>,
}

#[async_trait]
impl SendStream for MockSend {
    fn id(&self) -> u64 {
        self.id
    }

    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), TransportError> {
        {
            let mut state = self.pipe.state.lock().expect("mock pipe");
            if let Some(code) = state.stopped {
                return Err(TransportError(format!(
                    "the peer stopped the stream: {code}"
                )));
            }
            if state.reset.is_some() || state.fin {
                return Err(TransportError("the stream is closed".to_string()));
            }
            state.chunks.push_back(bytes.to_vec());
        }
        self.pipe.wake.notify_waiters();
        Ok(())
    }

    fn finish(&mut self) {
        {
            let mut state = self.pipe.state.lock().expect("mock pipe");
            // A connection that is already gone cannot carry a clean end:
            // over QUIC the FIN would never be sent, and letting it land
            // here lets a node that answered by closing look as though it
            // had answered on the stream (`findings.md` §46).
            if state.lost {
                return;
            }
            state.fin = true;
        }
        self.pipe.wake.notify_waiters();
    }

    fn reset(&mut self, code: u32) {
        let mut state = self.pipe.state.lock().expect("mock pipe");
        // Discards unread bytes, as RESET_STREAM does.
        state.chunks.clear();
        state.taken = 0;
        state.reset = Some(u64::from(code));
        drop(state);
        self.pipe.wake.notify_waiters();
    }
}

/// Dropped without a finish or a reset, the stream ends cleanly, as quinn
/// 0.11 finishes a dropped `SendStream`. Without this a reader on the other
/// side would wait forever where over QUIC it sees the end.
impl Drop for MockSend {
    fn drop(&mut self) {
        let mut state = self.pipe.state.lock().expect("mock pipe");
        // `lost` for the same reason `finish` checks it: dropping the half
        // after the connection has gone is not a clean end on the wire.
        if state.fin || state.reset.is_some() || state.lost {
            return;
        }
        state.fin = true;
        drop(state);
        self.pipe.wake.notify_waiters();
    }
}

struct MockRecv {
    pipe: Arc<Pipe>,
}

/// Dropped before the stream ended, it asks the writer to stop with code 0,
/// as quinn does for a dropped `RecvStream`.
impl Drop for MockRecv {
    fn drop(&mut self) {
        let mut state = self.pipe.state.lock().expect("mock pipe");
        if state.fin || state.reset.is_some() || state.stopped.is_some() {
            return;
        }
        state.stopped = Some(0);
        drop(state);
        self.pipe.wake.notify_waiters();
    }
}

#[async_trait]
impl RecvStream for MockRecv {
    async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, ReadError> {
        loop {
            // Register before looking: a write between the look and the wait
            // would otherwise be missed and both sides would park.
            let waiting = self.pipe.wake.notified();
            tokio::pin!(waiting);
            waiting.as_mut().enable();
            {
                let mut state = self.pipe.state.lock().expect("mock pipe");
                if let Some(code) = state.reset {
                    return Err(ReadError::Reset(code));
                }
                if let Some(chunk) = state.chunks.front() {
                    let taken = state.taken;
                    let n = (chunk.len() - taken).min(buf.len());
                    buf[..n].copy_from_slice(&chunk[taken..taken + n]);
                    if taken + n == chunk.len() {
                        state.chunks.pop_front();
                        state.taken = 0;
                    } else {
                        state.taken = taken + n;
                    }
                    return Ok(Some(n));
                }
                if state.fin {
                    return Ok(None);
                }
                // Last: bytes already written and a clean finish are the
                // stream's own answer and outlive the connection here, so a
                // close that lands after one does not erase it.
                if state.lost {
                    return Err(ReadError::ConnectionLost(
                        "the connection was closed".to_string(),
                    ));
                }
            }
            waiting.await;
        }
    }

    fn stop(&mut self, code: u32) {
        self.pipe.state.lock().expect("mock pipe").stopped = Some(u64::from(code));
        self.pipe.wake.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> EndpointConfig {
        EndpointConfig {
            genesis_hash: [0u8; 32],
            builder: false,
        }
    }

    fn key() -> SigningKey {
        SigningKey::from([1u8; 32])
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    async fn connected(net: &MockNetwork, at: SocketAddr) -> (Box<dyn Listener>, Conn, Conn) {
        let listener = net
            .listen(config(), key(), at)
            .await
            .expect("the mock binds");
        let bound = listener.local_addr();
        let dialer = net
            .connect(config(), key(), "peer".to_string(), bound)
            .await
            .expect("the mock connects");
        let accepted = listener
            .accept()
            .await
            .expect("an attempt arrives")
            .established()
            .await
            .expect("it establishes");
        (listener, dialer, accepted)
    }

    #[tokio::test]
    async fn a_stream_carries_bytes_both_ways() {
        let net = MockNetwork::new();
        let (_listener, dialer, accepted) = connected(&net, addr(4000)).await;

        let (mut send, mut recv) = dialer.open_bi().await.expect("the dialer opens");
        send.write_all(b"ping").await.expect("the write lands");
        let (mut peer_send, mut peer_recv) = accepted.accept_bi().await.expect("the peer accepts");

        let mut buf = [0u8; 16];
        let n = peer_recv
            .read(&mut buf)
            .await
            .expect("a read")
            .expect("bytes");
        assert_eq!(&buf[..n], b"ping");

        peer_send.write_all(b"pong").await.expect("the reply lands");
        let n = recv.read(&mut buf).await.expect("a read").expect("bytes");
        assert_eq!(&buf[..n], b"pong");
    }

    /// A close ends the streams already open on the connection, as QUIC
    /// does. The read that is parked waiting for an answer is the one that
    /// matters: it is how the harness learns that a peer answered a message
    /// by ending the connection rather than the stream (`findings.md` §45).
    #[tokio::test]
    async fn a_close_ends_the_streams_already_open() {
        let net = MockNetwork::new();
        let (_listener, dialer, accepted) = connected(&net, addr(4003)).await;

        let (mut send, mut recv) = dialer.open_bi().await.expect("the dialer opens");
        send.write_all(b"ask").await.expect("the write lands");
        let (peer_send, peer_recv) = accepted.accept_bi().await.expect("the peer accepts");

        accepted.close(257, "Bad ticket: invalid ticket signature");
        // The peer's halves go out of scope as its handler returns, which on
        // a live stream is a clean end. After a close it is not one, and a
        // mock that let it be read as one hid the close behind it.
        drop(peer_send);
        drop(peer_recv);

        let mut buf = [0u8; 16];
        assert!(
            matches!(recv.read(&mut buf).await, Err(ReadError::ConnectionLost(_))),
            "a read awaiting an answer must end when the connection does"
        );
        assert_eq!(
            dialer.end_reason(),
            Some(ConnectionEnd::PeerClosed {
                code: 257,
                reason: "Bad ticket: invalid ticket signature".to_string(),
            }),
            "and the peer's own code and reason must be readable from it"
        );
    }

    /// And opens no new ones. A peer whose connection the node closed cannot
    /// start a stream on it, in QUIC or here: it finds out by being refused,
    /// and asks `end_reason()` why.
    ///
    /// Posing the lost half of `findings.md` §45 needs this. A mock that went
    /// on handing out streams let the emulator deliver its whole plan to a
    /// node that had hung up, so the loss §47 is about could not be
    /// reproduced in a test at all.
    #[tokio::test]
    async fn a_closed_connection_opens_nothing_further() {
        let net = MockNetwork::new();
        let (_listener, dialer, accepted) = connected(&net, addr(4004)).await;

        dialer.open_bi().await.expect("an open connection opens");
        accepted.close(257, "Bad ticket: invalid ticket signature");

        assert!(
            dialer.open_bi().await.is_err(),
            "the side that was closed on opens nothing further"
        );
        assert!(
            accepted.open_bi().await.is_err(),
            "nor does the side that closed"
        );
        assert_eq!(
            dialer.end_reason(),
            Some(ConnectionEnd::PeerClosed {
                code: 257,
                reason: "Bad ticket: invalid ticket signature".to_string(),
            }),
            "and the refusal is explained by the connection's end, not guessed"
        );
    }

    /// The property the whole boundary exists to preserve: a refusal has to
    /// stay distinguishable from a broken connection, because two N2 checks
    /// are built on reading one.
    #[tokio::test]
    async fn a_reset_reaches_the_peer_as_a_reset_with_its_code() {
        let net = MockNetwork::new();
        let (_listener, dialer, accepted) = connected(&net, addr(4001)).await;

        let (mut send, _recv) = dialer.open_bi().await.expect("the dialer opens");
        send.write_all(b"half a message").await.expect("it lands");
        let (_peer_send, mut peer_recv) = accepted.accept_bi().await.expect("the peer accepts");
        send.reset(7);

        let mut buf = [0u8; 16];
        match peer_recv.read(&mut buf).await {
            Err(ReadError::Reset(code)) => assert_eq!(code, 7),
            other => panic!("expected a reset carrying its code, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_finished_stream_reads_as_a_clean_end() {
        let net = MockNetwork::new();
        let (_listener, dialer, accepted) = connected(&net, addr(4002)).await;

        let (mut send, _recv) = dialer.open_bi().await.expect("the dialer opens");
        send.write_all(b"all of it").await.expect("it lands");
        send.finish();
        let (_peer_send, mut peer_recv) = accepted.accept_bi().await.expect("the peer accepts");

        let mut buf = [0u8; 64];
        let n = peer_recv
            .read(&mut buf)
            .await
            .expect("a read")
            .expect("bytes");
        assert_eq!(&buf[..n], b"all of it");
        assert!(
            peer_recv.read(&mut buf).await.expect("a read").is_none(),
            "a finished stream ends cleanly rather than erroring"
        );
    }

    /// A read parked before anything was written must wake when it is, or
    /// every persistent stream in the harness deadlocks on this transport.
    #[tokio::test]
    async fn a_read_waiting_on_an_empty_stream_wakes_when_bytes_arrive() {
        let net = MockNetwork::new();
        let (_listener, dialer, accepted) = connected(&net, addr(4003)).await;

        let (mut send, _recv) = dialer.open_bi().await.expect("the dialer opens");
        let (_peer_send, mut peer_recv) = accepted.accept_bi().await.expect("the peer accepts");
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            let n = peer_recv
                .read(&mut buf)
                .await
                .expect("a read")
                .expect("bytes");
            buf[..n].to_vec()
        });
        // Let the reader park first: the wake-up, not the buffer, is what is
        // under test.
        tokio::task::yield_now().await;
        send.write_all(b"late").await.expect("it lands");
        assert_eq!(reader.await.expect("the reader finishes"), b"late");
    }

    /// Streams are independent: a reset on one says nothing about another, the
    /// way `simple.md`'s stream model requires.
    #[tokio::test]
    async fn one_stream_being_reset_leaves_another_alone() {
        let net = MockNetwork::new();
        let (_listener, dialer, accepted) = connected(&net, addr(4004)).await;

        let (mut first, _) = dialer.open_bi().await.expect("the first opens");
        let (mut second, _) = dialer.open_bi().await.expect("the second opens");
        first.write_all(b"one").await.expect("it lands");
        second.write_all(b"two").await.expect("it lands");
        let (_, mut first_recv) = accepted.accept_bi().await.expect("the peer accepts");
        let (_, mut second_recv) = accepted.accept_bi().await.expect("the peer accepts");
        assert_ne!(first.id(), second.id(), "stream numbers are distinct");

        first.reset(3);
        let mut buf = [0u8; 16];
        assert!(matches!(
            first_recv.read(&mut buf).await,
            Err(ReadError::Reset(3))
        ));
        let n = second_recv
            .read(&mut buf)
            .await
            .expect("the other stream is unaffected")
            .expect("bytes");
        assert_eq!(&buf[..n], b"two");
    }

    #[tokio::test]
    async fn dialing_an_address_nothing_is_bound_to_is_refused() {
        let net = MockNetwork::new();
        let err = net
            .connect(config(), key(), "peer".to_string(), addr(4005))
            .await
            .expect_err("there is nothing there");
        assert!(
            matches!(&err, EndpointError::Io(e) if e.kind() == io::ErrorKind::ConnectionRefused),
            "expected a refused connection, got {err:?}"
        );
    }

    /// A closed listener is as good as an unbound address, which is what the
    /// N0 lane's redial behaviour reads.
    #[tokio::test]
    async fn a_closed_listener_stops_accepting() {
        let net = MockNetwork::new();
        let listener = net
            .listen(config(), key(), addr(4006))
            .await
            .expect("the mock binds");
        let bound = listener.local_addr();
        assert!(net.is_bound(bound));
        listener.close();
        assert!(!net.is_bound(bound));
        assert!(net
            .connect(config(), key(), "peer".to_string(), bound)
            .await
            .is_err());
    }

    /// A send half dropped without finishing ends the stream for the reader
    /// instead of leaving it parked, as over QUIC.
    #[tokio::test]
    async fn a_dropped_send_half_reads_as_a_clean_end() {
        let net = MockNetwork::new();
        let (_listener, dialer, accepted) = connected(&net, addr(4007)).await;

        let (mut send, _recv) = dialer.open_bi().await.expect("the dialer opens");
        send.write_all(b"partial").await.expect("it lands");
        let (_peer_send, mut peer_recv) = accepted.accept_bi().await.expect("the peer accepts");
        drop(send);

        let mut buf = [0u8; 16];
        let n = peer_recv
            .read(&mut buf)
            .await
            .expect("a read")
            .expect("bytes");
        assert_eq!(&buf[..n], b"partial");
        assert!(
            peer_recv.read(&mut buf).await.expect("a read").is_none(),
            "a dropped send half ends the stream"
        );
    }

    /// A receive half dropped early tells the writer to stop, as quinn's
    /// STOP_SENDING on drop does.
    #[tokio::test]
    async fn a_dropped_recv_half_stops_the_writer() {
        let net = MockNetwork::new();
        let (_listener, dialer, accepted) = connected(&net, addr(4008)).await;

        let (mut send, _recv) = dialer.open_bi().await.expect("the dialer opens");
        send.write_all(b"first").await.expect("it lands");
        let (_peer_send, peer_recv) = accepted.accept_bi().await.expect("the peer accepts");
        drop(peer_recv);
        assert!(send.write_all(b"second").await.is_err());
    }

    /// Dropping a listener that was already closed must not unbind the one
    /// that has bound its address since.
    #[tokio::test]
    async fn dropping_a_closed_listener_leaves_its_successor_bound() {
        let net = MockNetwork::new();
        let first = net
            .listen(config(), key(), addr(4009))
            .await
            .expect("the mock binds");
        first.close();
        let second = net
            .listen(config(), key(), addr(4009))
            .await
            .expect("the address is free again");
        drop(first);
        assert!(net.is_bound(second.local_addr()));
        assert!(net
            .connect(config(), key(), "peer".to_string(), second.local_addr())
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn binding_any_port_twice_gives_two_addresses() {
        let net = MockNetwork::new();
        let first = net
            .listen(config(), key(), addr(0))
            .await
            .expect("the mock binds");
        let second = net
            .listen(config(), key(), addr(0))
            .await
            .expect("the mock binds");
        assert_ne!(first.local_addr(), second.local_addr());
        assert_ne!(first.local_addr().port(), 0);
    }
}
