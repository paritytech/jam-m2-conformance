//! Enough of a client to interrogate an oracle, and no more.
//!
//! Deliberately hand-rolled rather than lifted from `m2-reference`: that
//! client is built to run a conformance session and recovers from things
//! this suite needs to observe. A check that wants to see a malformed frame
//! refused has to be able to send one.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use jam_m2_oracle_proto::{frame, read_frame, Message};

/// How long any single read waits before the check calls it a hang.
///
/// A hang and a wrong answer are different failures and a suite that cannot
/// tell them apart reports the wrong one. Every read here is bounded.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(20);

/// An oracle process on a socket of this run's own, killed when dropped.
pub struct Oracle {
    child: std::process::Child,
    path: String,
}

impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Oracle {
    /// Start `binary` on a private socket and wait for it to bind.
    pub fn start(binary: &Path, tag: &str) -> Result<Self, String> {
        let path = std::env::temp_dir()
            .join(format!(
                "m2-oracle-conf-{tag}-{}-{:?}.sock",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos())
                    .unwrap_or(0),
            ))
            .to_string_lossy()
            .into_owned();
        let _ = std::fs::remove_file(&path);
        let child = std::process::Command::new(binary)
            .arg(&path)
            .stdout(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("could not start {}: {e}", binary.display()))?;

        let oracle = Oracle { child, path };
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if UnixStream::connect(&oracle.path).is_ok() {
                return Ok(oracle);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err(format!("the oracle never bound {} within 20s", oracle.path))
    }

    /// Is the process still up? Asked after a check that may have felled it.
    pub fn still_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn connect(&self) -> Result<Conn, String> {
        let stream = UnixStream::connect(&self.path)
            .map_err(|e| format!("could not connect to {}: {e}", self.path))?;
        stream
            .set_read_timeout(Some(REPLY_TIMEOUT))
            .map_err(|e| format!("could not set a read timeout: {e}"))?;
        Ok(Conn {
            stream,
            buffered: Vec::new(),
        })
    }
}

/// What came back, including the ways it can fail to be a message.
#[derive(Debug)]
pub enum Reply {
    Message(Message),
    /// The peer closed without answering.
    Closed,
    /// Nothing arrived inside [`REPLY_TIMEOUT`].
    TimedOut,
    /// Bytes arrived that are not a frame this protocol can read.
    Undecodable(String),
}

impl Reply {
    pub fn message(self, what: &str) -> Result<Message, String> {
        match self {
            Reply::Message(m) => Ok(m),
            other => Err(format!("{what}: expected a message, got {other:?}")),
        }
    }
}

pub struct Conn {
    stream: UnixStream,
    buffered: Vec<u8>,
}

impl Conn {
    /// Frame a request, send it, and read one reply.
    pub fn ask(&mut self, request: Message) -> Result<Message, String> {
        let described = format!("{request:?}");
        let described = described.chars().take(60).collect::<String>();
        self.send(request)?;
        self.read().message(&described)
    }

    pub fn send(&mut self, request: Message) -> Result<(), String> {
        self.send_raw(&frame(&request))
    }

    /// Put bytes on the socket as they are. For checks about framing.
    pub fn send_raw(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(bytes)
            .map_err(|e| format!("the request did not go: {e}"))
    }

    /// Read until a whole frame is in hand, or the read stops being useful.
    pub fn read(&mut self) -> Reply {
        let mut chunk = [0u8; 64 * 1024];
        loop {
            match read_frame(&self.buffered) {
                Ok((message, tail)) => {
                    let keep = tail.len();
                    let from = self.buffered.len() - keep;
                    self.buffered.drain(..from);
                    return Reply::Message(message);
                }
                Err(e) if is_incomplete(&e) => {}
                Err(e) => return Reply::Undecodable(format!("{e:?}")),
            }
            match self.stream.read(&mut chunk) {
                Ok(0) => return Reply::Closed,
                Ok(n) => self.buffered.extend_from_slice(&chunk[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Reply::TimedOut
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => return Reply::Closed,
                Err(e) => return Reply::Undecodable(format!("read failed: {e}")),
            }
        }
    }
}

/// Is this error "keep reading" rather than "this will never be a frame"?
///
/// `Short` is the only one that can become a frame with more bytes.
/// `TooLarge` and `Malformed` are verdicts, and a reader that waited on
/// them would turn a refusal into a hang.
fn is_incomplete(error: &jam_m2_oracle_proto::FrameError) -> bool {
    matches!(error, jam_m2_oracle_proto::FrameError::Short)
}
