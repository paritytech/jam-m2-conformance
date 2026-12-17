# jam-m2-oracle-proto

The wire protocol between the [JAM M2 conformance
harness](https://github.com/paritytech/jam-m2-conformance) and the
out-of-process reference oracle it grades nodes against.

The harness grades a JAM node against the graypaper and JAMNP-S by
comparing it with a reference engine. The engine runs in a separate
process; this crate is the message set that process answers. It is
published so the oracle need not live in the harness's repository: an
oracle written by somebody else, or an engine carrying the binary in its
own tree, takes this one crate from the registry, which is the single
arrangement where neither repository owns the copy.

Today's oracle is built on polkajam. Nothing in this crate requires that.

## Framing

A 4-byte little-endian length prefix, then a JAM-codec `#[repr(u8)]`
message. Taken from polkajam's fuzz protocol unchanged, so tags 0 to 5 and
255 keep the meaning they have there and a reader of one is a reader of the
other. M2's own messages start at 16, and the two sets cannot collide.

```rust
use jam_m2_oracle_proto::{frame, read_frame, Message, PROTOCOL_VERSION};

let bytes = frame(&Message::Head(session));
// ... write bytes, read a reply ...
let (reply, rest) = read_frame(&buffered)?;
```

`read_frame` is strict about trailing bytes inside a frame: a body that
decodes and leaves bytes over is an error, not a message.

## Errors are not faults

The protocol's one deviation from the fuzz protocol it borrows from, and
the thing most worth getting right in a new implementation:

- **`Error`** is the engine's verdict on something **the node under test
  produced** -- a block it refused, a signature that did not verify. It is
  evidence about the node, and a caller turns it into a row's verdict.
- **`OracleFault`** is everything else that went wrong: the oracle fell
  over, or the caller asked for something incoherent -- an unopened
  session, bytes that are not a spec, a response sent where a request
  belongs. None of it is the node's doing.

Answering `Error` for your own caller's mistake publishes a finding against
a node that did nothing. The fuzz protocol's own documentation makes the
same point in the other direction: internal failures must not be signalled
with its `Error`.

## Versioning

`PROTOCOL_VERSION` is hand-bumped and exchanged in the `PeerInfo`
handshake, which asks three questions in order: do the two sides agree on
what to probe (`ShapeProbe`), do their codecs agree (`CodecProbe`), and do
their protocol versions match. Until the first answers yes the second is
comparing answers to two different questions.

This crate's semver tracks the Rust API. The protocol version tracks the
wire. They move independently, and the handshake is what two builds should
trust.

## Writing an oracle

The harness repository carries a conformance suite that says what any
oracle speaking this protocol has to do, runnable against any binary:

```
cargo run -p m2-oracle-conformance -- path/to/your-oracle
```

It depends on this crate and nothing else, so every check it makes is one
an oracle built on any engine could pass. It checks framing, the handshake,
session lifetime, the `Error`/`OracleFault` line, that a reply is a
function of its request, and that answers describing one thing agree with
each other. It does not check whether an answer is *right*: that needs an
engine, and an engine in the suite would make it a test of that engine.

## Dependencies

`jam-codec` and `thiserror`, and nothing else. A test in this crate fails
if that stops being true, because the whole reason it is cheap to take from
outside is that it drags nothing with it.

## Licence

Apache-2.0
