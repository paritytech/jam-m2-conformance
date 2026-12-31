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

# The pin is declared by polkajam.pin, and now by nothing else. That was the
# claim all along and `oracle/Cargo.toml` was the standing exception to it
# until the oracle was retired (findings.md 90).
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

# The oracle is fetched, not built, so its pin is a tag and a digest rather
# than a revision: a published build reports the tag it was stamped with and
# cannot report which commit it is (findings.md 86, 90). The digest is what
# establishes *which* build this is; the tag only says where to look.
ORACLE_TAG=$(sed -n 's/^oracle_tag = \(.*\)$/\1/p' polkajam.pin | head -1)
if [ -z "$ORACLE_TAG" ]; then
    echo "polkajam.pin records no oracle_tag, so there is nothing to fetch." >&2
    exit 1
fi
case "$(uname -m)" in
    x86_64) ORACLE_ARCH=x86_64 ;;
    aarch64 | arm64) ORACLE_ARCH=aarch64 ;;
    *)
        echo "no published oracle for $(uname -m); polkajam.pin records" >&2
        echo "x86_64 and aarch64 only." >&2
        exit 1
        ;;
esac
ORACLE_SHA=$(sed -n "s/^oracle_sha256_linux_${ORACLE_ARCH} = \(.*\)$/\1/p" polkajam.pin | head -1)
if [ -z "$ORACLE_SHA" ]; then
    echo "polkajam.pin records no oracle_sha256_linux_${ORACLE_ARCH}." >&2
    echo "Add one, or grade against a build nobody has vouched for." >&2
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

# The oracle is polkajam's own binary now, published with the rest of a
# nightly, so this fetches it rather than building it (findings.md 86, 90).
# Its own empty directory, and nothing in it runs until the digest below has
# vouched for it.
DIST="third_party/dist"
ORACLE_NAME="polkajam-${ORACLE_TAG}-linux-${ORACLE_ARCH}"
echo
echo "fetching the oracle: ${ORACLE_NAME}"
rm -rf "$DIST"
mkdir -p "$DIST"
curl --proto '=https' --tlsv1.2 -sSfL --retry 3 -o "${DIST}/${ORACLE_NAME}.tgz" \
    "https://github.com/paritytech/polkajam-releases/releases/download/${ORACLE_TAG}/${ORACLE_NAME}.tgz"

# This is the whole provenance story. A published build reports the tag it
# was stamped with, which a dozen commits share, so the tag cannot say which
# build this is and the file's hash is the only thing that can.
GOT=$(sha256sum "${DIST}/${ORACLE_NAME}.tgz" | cut -d' ' -f1)
if [ "$GOT" != "$ORACLE_SHA" ]; then
    echo "polkajam.pin wants sha256 ${ORACLE_SHA} for ${ORACLE_NAME}.tgz," >&2
    echo "got ${GOT}." >&2
    echo "Either the release was replaced or the pin is stale; do not grade" >&2
    echo "against a build nobody has vouched for." >&2
    exit 1
fi
echo "sha256 ${GOT}, as pinned"
tar -xzf "${DIST}/${ORACLE_NAME}.tgz" -C "$DIST"

mkdir -p "$BIN"
cp -f "$DEST/target/release/polkajam" "$BIN/polkajam"
# Published as `polkajam-m2-oracle`, installed as `m2-oracle`: the name the
# harness looks for by default (`m2-reference/src/oracle.rs:33`), so nothing
# downstream has to know the binary changed hands.
cp -f "${DIST}/${ORACLE_NAME}/polkajam-m2-oracle" "$BIN/m2-oracle"
chmod +x "$BIN/m2-oracle"

# Fail here rather than three hours into a run.
#
# This used to compare `--revision` against the pin. A published build cannot
# answer that: it reports the tag `build-dist.sh` stamped in, and a dozen
# commits share a tag (findings.md 86). The digest above is what says which
# build this is, so what is left to check here is that the binary is the one
# the digest vouched for and speaks a protocol this harness understands.
STAMPED=$("$BIN/m2-oracle" --version)
echo "$STAMPED" | sed 's/^/  /'
if ! echo "$STAMPED" | grep -q "^engine ${ORACLE_TAG}"; then
    echo "the oracle reports an engine that is not ${ORACLE_TAG}:" >&2
    echo "$STAMPED" >&2
    exit 1
fi

# The oracle takes `jam-m2-oracle-proto` from crates.io; the harness compiles
# the copy in `crates/`. That is the arrangement the crate was published for,
# and it opens a gap the two sides of the socket cannot see: editing the
# local crate changes what the harness speaks and leaves the oracle on the
# published version.
#
# Comparing the sources is no longer available -- there is no local oracle
# manifest naming a version to look up -- so compare what each side says the
# protocol is. `m2-oracle-conformance` then holds the binary to that protocol
# in full, which is the gate the oracle README promises and the one failure a
# fetched oracle can have that a built one cannot: a nightly that moved the
# protocol on.
WANT_PROTO=$(sed -n 's/^pub const PROTOCOL_VERSION: [a-z0-9]* = \([0-9]*\);$/\1/p' \
    crates/jam-m2-oracle-proto/src/lib.rs | head -1)
if [ -z "$WANT_PROTO" ]; then
    echo "could not read PROTOCOL_VERSION from crates/jam-m2-oracle-proto." >&2
    exit 1
fi
if ! echo "$STAMPED" | grep -q "^protocol ${WANT_PROTO}$"; then
    echo "the harness speaks protocol ${WANT_PROTO}; the oracle reports:" >&2
    echo "$STAMPED" | grep '^protocol' >&2
    echo "Publish the local crate and move oracle_tag to a nightly that has it." >&2
    exit 1
fi

echo "grading the oracle against the protocol"
cargo build --release -p m2-oracle-conformance
./target/release/m2-oracle-conformance "$BIN/m2-oracle"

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
