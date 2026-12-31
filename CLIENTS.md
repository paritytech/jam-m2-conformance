# Grade your node against the M2 conformance harness

[jam-m2-conformance](https://github.com/paritytech/jam-m2-conformance) runs your node as one
of six tiny-spec validators, emulates the other five over JAMNP-S, and checks every block and
off-chain artefact it produces against the polkajam `hazmat` reference engine.

The emulated side is an independent implementation of `jam-np/simple.md`, not polkajam's
networking stack, so a disagreement is evidence about the protocol rather than about one
codebase. Every check cites the line it grades, and every run keeps the trace it judged.

Results, per team and per lane: **https://paritytech.github.io/jam-m2-conformance/**

## What your image has to do

The harness starts your node. It does not attach to one you are already running. Your image is
launched on the host network with the session directory bind-mounted at the same path it has
outside, so the paths it hands you are true inside the container:

| variable | meaning |
|---|---|
| `JAM_M2=1` | conformance mode |
| `JAM_M2_SPEC` | path to the chain spec, M2 standard format |
| `JAM_M2_ED25519_SECRET`, `JAM_M2_BANDERSNATCH_SECRET` | hex, 32 bytes each |
| `JAM_M2_LISTEN` | `[::]:<port>` to listen on |
| `JAM_M2_PUBLIC_ADDR` | `<ipv6>:<port>` as carried in genesis metadata |
| `JAM_M2_DATA_PATH`, `JAM_M2_LOG_LEVEL` | as in M1 |

Build for `linux/amd64`: the runners are x86_64.

## Run it yourself first

```sh
cargo build --workspace
./scripts/prepare-nut.sh

JAM_M2_IMAGE=ghcr.io/<you>/<node>:<tag> \
cargo run -p m2-runner -- --preset docker --session-dir sessions/<you>-1 \
  --seed 1 --validator-index 5 --base-port 40000 \
  --startup-timeout 60 --observe-secs 300 --lanes n0,n1,n2
```

`RUNNING.md` lists what polkajam itself still fails, so you can tell an open node defect from
your checkout being wrong.

## Add yourself to the workflow

One PR, four lines in the `nut` matrix of `.github/workflows/m2-conformance.yml`:

```yaml
          - name: <your-node>
            build_from_dist: false
            image: ghcr.io/<you>/<node>:<tag>
            container_args: ""
```

`container_args` are extra flags for `docker run`, empty unless your node needs something from
the host. Make the package public, or the pull fails and the row grades nothing.

Runs are manual. The default grades `n0,n1,n2,n3,n4,n6`; N5 is left out while two of its rows
are standing upstream divergences, and N7 wants a run of its own. If your node needs longer than
60 s to listen, say so in the PR and dispatch with a larger `startup_timeout`.

## Reading what comes back

A **hard** failure is a conformance defect. A **soft** finding is a divergence the suite records
without failing the run. A row can also be unexercised, which is reported as such rather than as
a pass. Each row links to the run's artifacts: the node's stdout and stderr, the runner log, and
every framed message in `traces/`.

The oracle is pinned by tag and digest in `polkajam.pin`, so two runs of the same pin grade
against the same engine.
