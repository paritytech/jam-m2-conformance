# Grading third-party clients: published oracle or not

One decision drives everything else: **is the reference oracle a public
artifact?** Whoever can obtain the oracle can run the harness, so that answer
decides who grades third parties, and what credentials sit where.

The oracle is a ~8 MB binary built from `jam-node`, which is `publish = false`
in a private repository. Today only we can build it.

---

## Option A — publish the oracle

polkajam's nightly ships `m2-oracle` as a public release asset or public
ghcr image, per revision.

**Pros**
- **No credential anywhere.** Our CI downloads instead of building; the
  `POLKAJAM_DEPLOY_KEY` problem disappears rather than shrinking.
- Implementors can grade themselves, iterate privately, and submit a result
  they already understand. No queue through us.
- Makes a row in `jam-conformance`'s matrix nearly free — 26 implementations
  already publish public conformance images there for M1.
- Drops the Rust toolchain and two cold builds out of our CI; grading becomes
  pull-and-run.

**Cons**
- Publishes a compiled artifact of a private codebase. That is the real
  decision, and it is polkajam's to make, not ours.
- Sessions are no longer guaranteed to come from the same reference at the
  same revision, so two implementors' results stop being trivially
  comparable. Fixable — the session must record the oracle's revision — but
  **it does not today**.
- A public oracle is a public target: it answers questions about polkajam's
  internals that the private repo currently does not.

---

## Option B — keep the oracle private

Grading stays with us. The question becomes where the credential lives.

**B1. Deploy key in the public harness repo** — what the workflow assumes now.

- Pro: works today, nothing to build.
- **Con, and it is disqualifying:** in a public repo, secrets are readable by
  workflows on *any* branch, so anyone with write access can print the key.
  Deploy keys do not expire. This grants polkajam source read to every
  write-access holder on the public repo, permanently.

**B2. Narrow token instead of a deploy key** — a GitHub App installation
token, releases-read-only, scoped to polkajam.

- Pro: short-lived, revocable, not tied to a person. Blast radius drops from
  "clone the source" to "download oracle binaries".
- Pro: pairs well with shipping the oracle as a *private* ghcr image, which
  also removes the Rust build and the glibc-matching problem from our CI.
- Con: still a secret in a public repo, so still exfiltrable by anyone with
  write access — just worth much less.
- Con: needs the same polkajam build work as Option A, minus the benefit.

**B3. Drive the run from a private repo** — harness stays public, the
workflow holding the credential lives in a private repo and publishes
sessions back out.

- Pro: **available now**, needs nothing from polkajam.
- Pro: no polkajam credential ever touches a public repo.
- Con: third parties cannot read the workflow that grades them.
- Con: session collection gains a hop, and we remain the bottleneck.

---

## Ruled out

**Self-hosted runner in Parity infra.** It does move the credential off the
public repo, but this workflow's whole purpose is executing untrusted
third-party container images — on a machine inside our network.

**"polkajam pushes the artifact to us."** Anything our public CI can read is
public, so this is Option A wearing a different hat.

---

## Recommendation

**Option A**, with the session recording the oracle revision before anyone
self-grades. It is the only option that ends with no credential anywhere, and
it is what turns third-party conformance from something we administer into
something implementors do.

**Option B3 as the interim**, if a run is wanted before polkajam decides. Do
not set a deploy key in the public repo to buy a few days.
