#!/bin/sh
# Reference implementation of the JAM_M2_* launch contract (RUNNING.md §3).
#
# This is the adapter a third-party image has to write for its own node, done
# once for polkajam so the `docker` preset has something real to be proven
# against. It is deliberately a plain POSIX shell script with no dependencies:
# everything it needs is in the environment the harness sets.
set -eu

: "${JAM_M2:?the harness sets JAM_M2=1}"
: "${JAM_M2_SPEC:?no spec path}"
: "${JAM_M2_LISTEN:?no listen address}"
: "${JAM_M2_PUBLIC_ADDR:?no public address}"
: "${JAM_M2_DATA_PATH:?no data path}"

# polkajam parses its own native spec, not the M2 standard one. The harness
# writes both into the session directory, so the sibling of JAM_M2_SPEC is
# the one this node can read.
#
# A third-party image would not do this: it would parse JAM_M2_SPEC, which is
# the only file the contract promises. This line is the shape of the
# concession a reference image makes, and worth seeing for what it is.
spec_dir=$(dirname "$JAM_M2_SPEC")
chain="$spec_dir/spec.json"
[ -f "$chain" ] || chain="$JAM_M2_SPEC"

# `[::]:40005` -> host `::`, port `40005`; `::ffff:127.0.0.1:40005` -> host
# `::ffff:127.0.0.1`. Port is always after the last colon.
listen_port="${JAM_M2_LISTEN##*:}"
listen_host="${JAM_M2_LISTEN%:*}"
listen_host="${listen_host#\[}"
listen_host="${listen_host%\]}"

external_host="${JAM_M2_PUBLIC_ADDR%:*}"
external_host="${external_host#\[}"
external_host="${external_host%\]}"

set -- --chain "$chain" run --temp \
    --key-seed-file "$JAM_M2_DATA_PATH/seed.seed" \
    --listen-ip "$listen_host" \
    --port "$listen_port" \
    --external-ip "$external_host" \
    --mode validator

# Derivable from JAM_M2_ED25519_SECRET, and handed over because deriving it
# here would mean base32 over an Ed25519 public key in a shell script.
if [ -n "${JAM_M2_PEER_ID:-}" ]; then
    set -- "$@" --peer-id "$JAM_M2_PEER_ID"
fi

echo "[entrypoint] polkajam $*" >&2
exec polkajam "$@"
