# Running your node as a NUT

This is what a JAM client has to implement to be graded by the M2 conformance
harness as the **node under test** (NUT).

The shape of the deal: you publish a container image, we run it against a
reference chain driven by five emulated validators, and you get a report
saying which rules your node kept and which it broke, row by row, with the
evidence attached. The harness grades behaviour on the wire against
[`jam-np/simple.md`][simple] and the graypaper. It does not read your source.

[simple]: https://github.com/polkadot-fellows/JAMNP-S

A node that fails rows is the normal first result, not a rejected submission.
The report is the product.

---

## 1. The launch contract

Your image is started with host networking and a set of `JAM_M2_*` variables.
It must read its entire configuration from them — no config file, no flags
baked into the image, no assumptions about the working directory.

| Variable | Meaning |
|---|---|
| `JAM_M2` | always `1`. Signals conformance mode |
| `JAM_M2_SPEC` | absolute path to `spec-m2.json` (§2) |
| `JAM_M2_ED25519_SECRET` | 32-byte Ed25519 secret, hex |
| `JAM_M2_BANDERSNATCH_SECRET` | 32-byte Bandersnatch secret, hex |
| `JAM_M2_LISTEN` | address to bind, `[::]:<port>` |
| `JAM_M2_PUBLIC_ADDR` | `<ipv6>:<port>` as carried in genesis metadata — advertise exactly this |
| `JAM_M2_DATA_PATH` | writable directory for node state |
| `JAM_M2_LOG_LEVEL` | log level |
| `JAM_M2_PEER_ID` | `"e"` + base32 of your Ed25519 public key: the SAN your certificate must carry (§3) |

Three things that are easy to get wrong:

- **Paths are host-identical.** One directory is bind-mounted at the same path
  inside the container as outside. Every path handed to you resolves as given.
  Do not rewrite or relativise them.
- **`JAM_M2_DATA_PATH` is not empty.** It is the session directory, and it also
  holds the spec files, the key files and the harness's own `logs/`, `traces/`
  and `report/` subdirectories. Put your state in a subdirectory of it.
- **`JAM_M2_PEER_ID` is handed to you** because deriving it means base32 over
  an Ed25519 public key, which an entrypoint shell script cannot reasonably do.
  Use it verbatim. If you derive it yourself, the two must agree.

Secrets also appear as files in `JAM_M2_DATA_PATH`, if that suits you better
than parsing hex out of the environment:

| File | Contents |
|---|---|
| `nut_ed25519.hex`, `nut_bandersnatch.hex` | the same secrets, hex text |
| `seed.seed` | the raw 32-byte Ed25519 secret, mode 0600 |

Both are provided because no team should be forced onto someone else's key
derivation scheme.

`images/reference-polkajam/entrypoint.sh` in this repository is a worked
example — a plain POSIX shell adapter, no dependencies, translating the
contract into one node's command line.

---

## 2. The spec file

`JAM_M2_SPEC` points at `spec-m2.json`. This is the **only** file the contract
promises, and it is a JSON format designed to be read by an implementation that
has never seen polkajam's internals.

```json
{
  "id": "m2-1",
  "parameters": {
    "validators": 6,
    "cores": 2,
    "epoch_length": 12,
    "ticket_submission_end": 10,
    "tickets_per_validator": 4,
    "rotation_period": 4,
    "max_lookup_anchor_age": 24,
    "min_turnaround_period": 32,
    "slot_period_sec": 6
  },
  "genesis_header": "0x0000...",
  "genesis_state": { "0x000f00d8...": "0x4f00156a...", ... },
  "bootnodes": []
}
```

| Field | Meaning |
|---|---|
| `id` | chain id; includes the run seed, so it identifies the run |
| `parameters` | the nine protocol parameters, named. Configure from these — do not hardcode |
| `genesis_header` | `0x`-hex SCALE encoding of the genesis header |
| `genesis_state` | 21 entries, `0x`-hex 31-byte trie key → `0x`-hex value |
| `bootnodes` | always empty — validators find each other through on-chain metadata, not here |

**All hex is `0x`-prefixed and lowercase**, keys and values alike.

**`tickets_per_validator` is derived, not declared.** It is
`ceil(2 × epoch_length ÷ validators)` = 4 under these parameters. It replaced a
declared `tickets_attempts_number` of 3 in GP 0.8.0. Read it from the file; a
node that makes three attempts an epoch while being graded against four will
see the harness's fourth attempt as a ticket over the cap.

### Finding the other validators

There are no bootnodes. Peer addresses come from validator metadata in the
genesis state: `PeerAddr { ip: [u8; 16], port: u16 little-endian }` — 18 bytes,
as in jam-np — followed by the P-256 id, then filler. IPv4 loopback is written
IPv4-mapped, so `127.0.0.1` appears as `::ffff:127.0.0.1`.

### A warning worth reading

A second file, `spec.json`, is written alongside it in polkajam's native
format. **It is not part of the contract.** Its parameters are an opaque SCALE
blob of a private struct, and its hex is bare — polkajam's own reader rejects a
`0x` prefix, so the two files are not interchangeable in either direction.

Be aware that `spec-m2.json` has never been parsed by a node that had only the
contract to go on: our own reference image reads the native file. You are
likely to be the first. **If it does not parse, tell us rather than working
around it by reading `spec.json`** — that is a row we cannot check ourselves,
and a workaround hides it.

---

## 3. Identity: certificate and ALPN

Connections are QUIC with TLS 1.3. Your certificate must
(`simple.md:7-23,30-43`):

- be **self-signed** and signed with **Ed25519** (OID 1.3.101.112);
- carry the Ed25519 public key matching `JAM_M2_ED25519_SECRET`, which is also
  your on-chain validator key;
- have **exactly one** DNS SAN, equal to `"e"` + base32 of that public key —
  the string in `JAM_M2_PEER_ID`.

The self-signature itself is not cryptographically verified, but the
key/SAN/on-chain-key consistency always is. One SAN, not two.

**ALPN** is `jamnp-s/1/<h>` where `<h>` is the first 8 lowercase hex nibbles
(4 bytes) of the genesis header hash. Offer it when you dial; accept it when
you listen. A builder connection adds a `/builder` suffix:
`jamnp-s/1/<h>/builder`. A mismatched version or chain hash must fail the
handshake rather than fall back.

---

## 4. Connection behaviour

**Preferred initiator** (`simple.md:70-80`). Between two validators, exactly
one is expected to dial. For Ed25519 keys `a` and `b`, `a` is preferred when

```
(a[31] > 127) XOR (b[31] > 127) XOR (a < b)
```

with `a < b` a lexicographic byte comparison. If you are preferred, **dial** —
the harness grades that you initiated, and a node that only ever listens fails
those rows. The non-preferred side may dial after a grace period of about 5 s.
Dial the exact address and port in the metadata.

**UP 0**, the block announcement stream: stream kind byte `0`, and the
handshake's `Final` must be the genesis hash. If two UP 0 streams exist between
a pair, keep the one with the greatest stream id and reset the other.

Be aware that closing a connection to reject one malformed stream takes every
other protocol on that connection down with it. The harness notices.

---

## 5. What each lane requires

Lanes are graded independently. **A lane you do not implement is reported as
*not attempted*, not as failed** — so a client that does one thing well gets a
report that says so.

| Lane | Default | What it grades | Protocols |
|---|---|---|---|
| **N0** | yes | connectivity, certificates, ALPN (including `/builder`), preferred initiator, block and state serving | UP 0, CE 128, CE 129, CE 133 on a builder connection |
| **N1** | yes | block authoring: timing, parent ancestry, seal, state root, extrinsic completeness, skipped-slot gaps | authoring |
| **N2** | yes | Safrole tickets: generation, self-proxy broadcast, proxy forwarding and when it stops, block inclusion, unknown-epoch reset | CE 131, CE 132 |
| **N3** | opt-in | guaranteeing: accepting a submitted package, opening sharing to both co-guarantors, emitting the report | CE 133, 134, 135 |
| **N4** | opt-in | availability: serving shards and segments, and assuring | CE 137–140, CE 141 |
| **N5** | opt-in | the auditor's duty: announce when newly required, never twice per block, bundle requests, judgments | CE 144, 145, 147 |
| **N6** | opt-in | preimages introduced by a non-validator, after an on-chain solicit | CE 142, 143 |
| **N7** | opt-in | robustness against streams no conforming peer would send | — |

**Start with N0.** It is a complete, meaningful milestone on its own:
certificate, ALPN, dialling, and answering block and state requests. The
default set is `n0,n1,n2`.

N5 grades a *duty* rather than a wire format deliberately, because `simple.md`
changed CE 144's shape and not every implementation has followed. It accepts
either shape and reports the divergence in a row of its own.

N7 is opt-in for a stronger reason than cost: it deliberately sends malformed
streams. On an N7-only run it also kills and restarts your node.

---

## 6. Packaging the image

- `linux/amd64`. Our CI runners are x86-64, and that is also what the M1
  fuzzing targets publish.
- The entrypoint must start the node directly, in the foreground, as PID 1's
  child or as PID 1 — it must die when the container is stopped.
- Log to stderr.
- Do not fork into the background or daemonise; the harness watches the
  process and tears the container down by name.
- No network configuration of your own: host networking is used so QUIC can
  initiate outbound connections.

Six UDP ports must be free on the host, `base_port` through `base_port + 5`
(default 40000–40005). You listen on the one given in `JAM_M2_LISTEN`.

---

## 7. Checking it yourself

If you can run the harness, the quickest smoke test needs no conformance at
all — just the contract:

```bash
export JAM_M2_IMAGE="ghcr.io/<team>/<client>:<tag>"
m2-runner --preset docker \
  --session-dir "$PWD/sessions/<team>" \
  --lanes n0 --observe-secs 90
```

If your node binds its port and answers the handshake, you will get a report
with real rows in it. If it does not, the run fails as a startup timeout —
and the first place to look is whether you parsed `spec-m2.json`.

---

## 8. Reading your report

```
sessions/<team>/
  report/report.md       coverage table and findings
  report/findings.json   the same, machine-readable
  logs/                  node stderr
  traces/                the wire, as observed
```

Each row is **pass**, **fail**, or **not exercised**. Severity is hard or soft;
soft rows are timing tolerances and similar, and do not fail the run.

*Not exercised* usually means the observation window was too short for the
rule to come up. 90 s is the floor; 300 s is what a full run wants.

The exit code is `0` only if every hard row passed and the node started, `1` on
a hard failure or a startup failure, `2` on an internal harness error.

---

## 9. Where to push back

The harness is graded against a reference implementation, and the reference has
been wrong before — several rows in `findings.md` are our own bugs, found
because someone disagreed with a verdict.

If a row says you are wrong and you believe you are right, say so, and cite the
spec. Include the session directory: the traces are the argument. A disputed
row is more useful to us than a passing one.

The one area where we already know we are flying blind is §2's spec parsing.
Tell us what you find there first.

### One place where the reference is the rule, and we know it

The reference engine is polkajam, so "conformant" carries a risk of meaning
"agrees with polkajam". We audited the whole oracle protocol against the
graypaper and JAMNP-S to find out how far that goes (`findings.md` §79). For
the great majority of it the answer is: not at all -- the harness asks the
reference for quantities the spec defines, and any conformant engine would
give the same ones.

There is one exception, and it is worth knowing before it costs you a row.
**Core assignment has two answers in polkajam** -- one read from the state,
which is the graypaper's rule, and one from a cached epoch view, which is
what a polkajam guarantor actually uses when it decides who to share a
package with. Some rows aim submissions using the cached view, because that
is what makes a *polkajam* node accept them. If your node derives the
assignment the way the graypaper says and the two disagree at some slot, a
row may report you for the reference's choice rather than for yours.

If a guarantee or submission row fails and the core looks wrong to you, that
is the first thing to check, and the strongest kind of push-back you can
send us.
