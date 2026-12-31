#!/usr/bin/env bash
# Prepares the two binaries a real-surface run needs:
#
#   third_party/bin/polkajam    the node under test
#   third_party/bin/m2-oracle   the reference oracle the run grades against
#
# Both are built from one polkajam revision. That is the whole basis for
# trusting a verdict: the oracle's answers are only a standard to grade the
# node by if the two are the same engine. The oracle states the revision it
# was built from in its handshake, and the runner checks it.
#
# The revision is read from polkajam.pin rather than repeated here -- a
# second copy is a second thing to forget to update. See the block above
# PINNED below for why the pin ended up in a file of its own rather than in
# any manifest.
#
# Everything lives in third_party/ which is gitignored: nothing from polkajam
# is committed to this repository.
set -euo pipefail
cd "$(dirname "$0")/.."

REPO=${POLKAJAM_REPO:-ssh://git@github.com/paritytech/polkajam.git}
DEST=third_party/polkajam
BIN=third_party/bin

# The pin is declared by polkajam.pin. oracle/Cargo.toml restates it, once
# per polkajam dependency, and the check below holds the two together; that
# restatement goes when `oracle/` does.
#
# It lived in oracle/Cargo.toml while `jam-node`'s `rev =` was the only
# dependency forced to name a revision, then briefly in the workspace
# manifest. Neither survives the architecture: the oracle moves to polkajam,
# and the workspace takes its three polkajam crates from crates.io at a
# version. A version is not a revision -- see check_published_crates below,
# which exists entirely because those two can disagree -- so the revision
# needs a home that is not a manifest at all (findings.md §60, §61).
PINNED=$(sed -n 's/^revision = \([0-9a-f]\{40\}\)$/\1/p' polkajam.pin | head -1)
if [ -z "$PINNED" ]; then
    echo "could not read the polkajam revision from polkajam.pin" >&2
    exit 1
fi

# oracle/Cargo.toml is what cargo actually builds the local oracle from, so a
# pin move that misses it yields an oracle from the old engine. The
# `--revision` check at the end of this script does catch that, but only
# after a full jam-node build. Catch it here, where it costs a second.
ORACLE_REVS=$(grep -o 'polkajam\.git", rev = "[0-9a-f]\{40\}"' oracle/Cargo.toml |
    grep -o '[0-9a-f]\{40\}' | sort -u || true)
if [ -z "$ORACLE_REVS" ]; then
    echo "oracle/Cargo.toml names no polkajam revision at all." >&2
    exit 1
fi
if [ "$ORACLE_REVS" != "$PINNED" ]; then
    echo "polkajam.pin pins ${PINNED}, but oracle/Cargo.toml names:" >&2
    echo "${ORACLE_REVS}" >&2
    echo "Re-pin both together." >&2
    exit 1
fi

# Every polkajam dependency the workspace carries has to be on the oracle's
# revision: the reference would otherwise be built from one engine and the
# oracle from another, and nothing downstream would notice.
#
# Read off every polkajam.git line rather than off one crate name. This
# looked for `jam-node` in the workspace manifest, which has never had one --
# `jam-node` lives in oracle/Cargo.toml, which is the whole point of the
# split -- so the guard was empty and could not fire. There are three such
# dependencies now, and the newest of them is the one that would do damage
# quietly: `jam-bootstrap-service-common` is the *payload shape* the dev
# service reads, so a drifted copy encodes an instruction the running
# service misreads, and the harness would be submitting work nobody asked
# for while every row stayed green.
# `|| true` because the happy path is `grep -v` matching nothing, which
# exits 1 and would take `set -e` with it -- a guard that killed the build
# whenever the pins agreed would have been found at once, but the same
# reflex is what left the old one unable to fire at all.
MISMATCHED=$(grep -o 'polkajam\.git", rev = "[0-9a-f]\{40\}"' Cargo.toml |
    grep -o '[0-9a-f]\{40\}' | grep -v "^${PINNED}\$" | sort -u || true)
if [ -n "$MISMATCHED" ]; then
    echo "oracle/Cargo.toml pins polkajam at ${PINNED}, but the workspace also" >&2
    echo "pins: ${MISMATCHED}. Re-pin every polkajam dependency together." >&2
    exit 1
fi
# The workspace used to be required to carry at least one polkajam git
# dependency, so that the check above had something to compare. It no longer
# has any: `jam-types`, `jam-std-common` and `jam-bootstrap-service-common`
# come from crates.io (findings.md §6). The comparison did not go away, it
# moved -- see `check_published_crates` below, which runs once the checkout
# exists and compares code rather than revision strings.

REV=${POLKAJAM_REV:-$PINNED}
if [ "$REV" != "$PINNED" ]; then
    echo "WARNING: building the NUT from ${REV}, while the reference oracle is" >&2
    echo "         pinned to ${PINNED}. The node under test and the engine that" >&2
    echo "         grades it will be different builds." >&2
fi

if [ -d "$DEST/.git" ]; then
    echo "reusing existing checkout at $DEST"
    git -C "$DEST" fetch --quiet origin "$REV" 2>/dev/null || git -C "$DEST" fetch --quiet origin
    git -C "$DEST" checkout --quiet --force "$REV"
    git -C "$DEST" clean -qfd
else
    mkdir -p third_party
    rm -rf "$DEST"
    git clone --quiet "$REPO" "$DEST"
    git -C "$DEST" checkout --quiet --force "$REV"
fi
echo "polkajam at $REV"

# The workspace takes its three polkajam crates from crates.io, so its manifest
# holds versions where it used to hold a revision, and a version cannot be
# compared with the oracle's pin. What replaces that comparison is stronger
# than it was: the published crates must *be* the pinned revision's code. A
# revision string proves provenance; bytes prove behaviour, and only behaviour
# can make the harness and the oracle disagree about a wire format.
#
# This is not belt-and-braces. polkajam publishes from a moving trunk, so a
# version number does not identify a revision, and a crates.io version is
# immutable while the trunk is not: a published 0.1.29 once differed from the
# pinned 0.1.29 in three field widths of a struct that derives `Encode`, which
# would have put the harness and the oracle on different wire formats while
# every row stayed green (findings.md §6).
#
# It runs on every prepare rather than only on a re-pin. The checkout is
# already on disk, the published sources are already unpacked under
# CARGO_HOME, and the whole check is three directory diffs.
check_published_crates() {
    local wsver crate path declared registry found entry
    # One list, read twice. A second copy of it is a second thing to forget
    # when a fourth crate arrives.
    local crates=(
        "jam-types:crates/jam-types"
        "jam-std-common:crates/jam-std-common"
        "jam-bootstrap-service-common:services/bootstrap-service/common"
    )

    wsver=$(sed -n '/^\[workspace.package\]/,/^\[/p' "$DEST/Cargo.toml" |
        sed -n 's/^version = "\(.*\)"/\1/p' | head -1)
    if [ -z "$wsver" ]; then
        echo "could not read the workspace version from $DEST/Cargo.toml" >&2
        exit 1
    fi

    # Two passes, because the version check must be allowed to speak first.
    # A wrong version makes `cargo fetch` fail on resolution, and cargo's
    # message would name the crates that conflict rather than the pin they
    # were supposed to match.
    for entry in "${crates[@]}"; do
        crate=${entry%%:*}
        declared=$(sed -n 's/^'"$crate"' = "\([0-9][0-9A-Za-z.+-]*\)"$/\1/p' Cargo.toml | head -1)
        if [ -z "$declared" ]; then
            # A git dependency at the pin is the state this check's own
            # failure message prescribes, so recognise it instead of
            # refusing it. It needs no content comparison: the crate *is*
            # the pinned revision by construction, and `MISMATCHED` above
            # has already proved every polkajam.git rev in this manifest
            # equals ${PINNED}. Comparing bytes is what buys back the
            # provenance a crates.io version cannot give; from git there is
            # nothing to buy back.
            #
            # Still a hard failure for a line that is neither -- a crate
            # that has quietly stopped being checked is the thing this
            # whole function exists to prevent.
            if grep -q "^$crate = {.*polkajam\.git\", rev = \"${PINNED}\"" Cargo.toml; then
                echo "$crate: git dependency at ${PINNED}, covered by the revision check"
                continue
            fi
            echo "Cargo.toml does not take $crate from crates.io at a plain version," >&2
            echo "and is not a polkajam.git dependency at ${PINNED} either." >&2
            echo "Pin it to ${PINNED} or restore the version line; do not leave" >&2
            echo "it unchecked." >&2
            exit 1
        fi
        if [ "$declared" != "$wsver" ]; then
            echo "$crate is taken from crates.io at $declared, but the pinned" >&2
            echo "revision ${PINNED} has workspace version $wsver. A published" >&2
            echo "version only tracks a revision by content, never by number." >&2
            exit 1
        fi
    done

    cargo fetch --quiet --manifest-path Cargo.toml

    for entry in "${crates[@]}"; do
        crate=${entry%%:*}
        path=${entry##*:}
        declared=$(sed -n 's/^'"$crate"' = "\([0-9][0-9A-Za-z.+-]*\)"$/\1/p' Cargo.toml | head -1)
        # Taken from git: no published copy to compare against. The first
        # loop has already accepted it and said why.
        [ -n "$declared" ] || continue

        found=
        for registry in "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"$crate-$declared"; do
            [ -d "$registry/src" ] || continue
            found=$registry
            break
        done
        if [ -z "$found" ]; then
            echo "no unpacked source for $crate $declared under CARGO_HOME; the" >&2
            echo "fetch above should have produced one." >&2
            exit 1
        fi

        # Differences recorded in polkajam.pin are expected; anything else
        # is not. polkajam publishes from a moving trunk and does not bump
        # the version per nightly, so crates.io freezes at whatever the
        # trunk held when the version was first published while the pin
        # moves on. That makes some drift normal and none of it safe to
        # ignore: each one is written down with a reason, and a difference
        # nobody has looked at still stops the build.
        unrecorded=
        while IFS= read -r differing; do
            [ -n "$differing" ] || continue
            if grep -qxF "deviation = $differing" polkajam.pin; then
                echo "$crate: $differing differs from ${PINNED}, recorded in polkajam.pin"
            else
                unrecorded="$unrecorded $differing"
            fi
        done <<EOF
$(diff -r -q "$DEST/$path/src" "$found/src" 2>/dev/null |
    sed -n 's|^Files '"$DEST"'/\(.*\) and .* differ$|\1|p')
EOF

        if [ -n "$unrecorded" ]; then
            echo "published $crate $declared is not the code at ${PINNED}:" >&2
            for differing in $unrecorded; do
                echo "  $differing (not recorded in polkajam.pin)" >&2
            done
            echo >&2
            echo "The harness would decode the node's bytes with one of these and" >&2
            echo "the oracle would produce them with the other. Put $crate back on" >&2
            echo "a git dependency at ${PINNED} until a publish matches it, and" >&2
            echo "record what differed in findings.md §6." >&2
            exit 1
        fi
    done

    echo "published crates match ${PINNED} (${#crates[@]} crates at $wsver)"
}
check_published_crates

# polkavm chooses a sandbox at run time, and the Linux one needs userfaultfd.
# Some hosts deny that to unprivileged processes (vm.unprivileged_userfaultfd=0)
# and offer no sudo, which leaves no way to execute a work package. Building the
# generic sandbox in gives POLKAVM_SANDBOX=generic something to select; it is
# off by default because it is slower and most hosts do not need it.
#
# This is a one-line feature flip, made here rather than carried in patches/.
# A patch file pins the polkavm version in its own context and so rots at every
# re-pin -- silently, since the script that applied it was never run in CI.
# That is exactly how the two patches this replaced came to be both stale and
# malformed.
if [ "${POLKAJAM_GENERIC_SANDBOX:-0}" = "1" ]; then
    # `|| true`: grep exits 1 when it matches nothing, and under `set -o pipefail`
    # that would abort the script before the explanation below is printed.
    line=$(grep -n '^polkavm = {.*features = \[\] *}' "$DEST/Cargo.toml" | head -1 | cut -d: -f1 || true)
    if [ -z "$line" ]; then
        echo "no polkavm dependency line to patch in $DEST/Cargo.toml -- upstream" >&2
        echo "changed its shape; update this script rather than skipping the flip" >&2
        exit 1
    fi
    sed -i "${line}s/features = \[\]/features = [\"generic-sandbox\"]/" "$DEST/Cargo.toml"
    echo "enabled polkavm's generic sandbox; run the NUT with POLKAVM_SANDBOX=generic"
fi

cargo build --release --manifest-path "$DEST/Cargo.toml" --bin polkajam

# The oracle is outside the workspace and has its own lockfile and target
# directory, so it is a separate build. It is pinned to $PINNED by its own
# manifest; the agreement with the checkout above was already checked.
echo
echo "building the oracle at $PINNED"
cargo build --release --manifest-path oracle/Cargo.toml --bin m2-oracle

# The oracle takes `jam-m2-oracle-proto` from crates.io; the harness compiles
# the copy in `crates/`. That is the arrangement the crate was published for,
# and it opens a gap the two sides of the socket cannot see.
#
# Editing the local crate changes what the harness speaks and leaves the
# oracle on the published version. The handshake catches a *shape* change --
# that is what `ShapeProbe` and `CodecProbe` are for -- but not a change in
# what a message means, and not a new variant the other side will simply
# never send. This is `findings.md` §6 in our own code: the version is not
# the guarantee, the bytes are, so compare the bytes.
#
# A version mismatch is the ordinary case after a protocol change, and the
# answer is to publish and bump the pin together.
PROTO_VER=$(sed -n 's/^jam-m2-oracle-proto = "=\([0-9.]*\)"$/\1/p' oracle/Cargo.toml | head -1)
if [ -z "$PROTO_VER" ]; then
    echo "could not read the jam-m2-oracle-proto version from oracle/Cargo.toml." >&2
    echo "It should read: jam-m2-oracle-proto = \"=<version>\"" >&2
    exit 1
fi
PROTO_SRC=$(find "${CARGO_HOME:-$HOME/.cargo}/registry/src" -maxdepth 2 -type d \
    -name "jam-m2-oracle-proto-${PROTO_VER}" 2>/dev/null | head -1)
if [ -z "$PROTO_SRC" ]; then
    echo "the oracle pins jam-m2-oracle-proto ${PROTO_VER}, but no copy of it is" >&2
    echo "in the registry cache -- so the build above did not use the registry." >&2
    exit 1
fi
if ! diff -q "$PROTO_SRC/src/lib.rs" crates/jam-m2-oracle-proto/src/lib.rs >/dev/null; then
    echo "jam-m2-oracle-proto ${PROTO_VER} on crates.io is not the crate in" >&2
    echo "crates/jam-m2-oracle-proto. The oracle and the harness would speak" >&2
    echo "different protocols over the same socket." >&2
    echo >&2
    diff "$PROTO_SRC/src/lib.rs" crates/jam-m2-oracle-proto/src/lib.rs | head -20 >&2
    echo >&2
    echo "Publish the local crate and move oracle/Cargo.toml's pin to match." >&2
    exit 1
fi
echo "jam-m2-oracle-proto ${PROTO_VER} from crates.io matches crates/"

mkdir -p "$BIN"
cp -f "$DEST/target/release/polkajam" "$BIN/polkajam"
cp -f oracle/target/release/m2-oracle "$BIN/m2-oracle"

# Fail here rather than three hours into a run: a binary that cannot say
# which revision it is cannot be trusted to grade one.
STAMPED=$("$BIN/m2-oracle" --revision)
if [ "$STAMPED" != "$PINNED" ]; then
    echo "the oracle reports revision ${STAMPED}, not the pinned ${PINNED}" >&2
    exit 1
fi

# The harness builds every run's genesis from a checked-in copy of the dev
# spec rather than asking the oracle for it (findings.md 80), and a copy
# goes stale when the pin moves. The copy is only ever wrong just after a
# re-pin, which is here: catching it now costs a second, and catching it
# later costs a genesis-hash mismatch in every run and a search for why.
FIXTURE=crates/m2-runner/dev-genesis.bin
FRESH=$(mktemp)
trap 'rm -f "$FRESH"' EXIT
"$BIN/m2-oracle" --dev-genesis "$FRESH" >/dev/null
if ! cmp -s "$FIXTURE" "$FRESH"; then
    echo "$FIXTURE no longer matches the dev genesis at ${PINNED}." >&2
    echo "regenerate it and commit the result:" >&2
    echo "  $BIN/m2-oracle --dev-genesis $FIXTURE" >&2
    exit 1
fi

# README.md states the pin in prose, in the one paragraph that claims
# `polkajam.pin` is the only thing that states it. That sentence was wrong
# for exactly as long as nobody reread it (findings.md 82). Prose is not an
# input to any build, so nothing else will ever notice it drifting; this is
# the cheapest place to notice, because a re-pin is the only event that can
# make it wrong.
#
# If the paragraph is reworded so the revision no longer appears in it, this
# fails and the answer is to fix the pattern -- which is the right outcome,
# because a claim about where the pin lives should not be able to quietly
# stop being checked.
SHORT=${PINNED:0:9}
if ! grep -q "The pin is on upstream main" README.md; then
    echo "README.md no longer has the paragraph that states the pin." >&2
    echo "it was the one beginning 'The pin is on upstream main'; either" >&2
    echo "restore it or drop this check (findings.md 82)." >&2
    exit 1
fi
if ! grep -A3 "The pin is on upstream main" README.md | grep -q "$SHORT"; then
    echo "README.md states a different revision than the pinned ${SHORT}." >&2
    grep -A3 "The pin is on upstream main" README.md | grep -oE '`[0-9a-f]{9}`' >&2
    exit 1
fi

echo
echo "both binaries are in $BIN, built from $PINNED:"
echo "  $BIN/polkajam"
echo "  $BIN/m2-oracle"
echo "add it to PATH before a real-surface run:"
echo "  export PATH=\"\$PWD/$BIN:\$PATH\""
