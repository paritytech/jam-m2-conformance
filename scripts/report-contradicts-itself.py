#!/usr/bin/env python3
"""Does a conformance report disagree with itself about what the node did?

`findings.md` §72 is why this exists. Two N2 rows read whether the NUT had
refused a ticket, and both read a field that only ever held a stream reset.
polkajam refuses by closing the connection, so for eighty-eight consecutive
runs one row reported the node as having ignored a ticket it had just
disconnected a peer over -- while, two rows down the same report,
`n2_refusal_keeps_the_connection` printed the node's own words for doing it:

    n2_proxy_duty_bad_proof_ignored: ... in slot 10181618; it must refuse it
      by resetting the stream, and it did not
    n2_refusal_keeps_the_connection: the connection carrying the ticket
      delivered for slot 10181618 ... went away under it: the NUT closed it
      with "Bad ticket: invalid ticket signature" (code 257)

Nothing caught it. The row's unit tests pass, the simulator fails it on
demand, and its reasoning is sound given the field it reads -- because every
check the project had was a check of a row against *itself*. Nothing
compared a row against the other rows in its own report.

That is what this does, and it is the cheaper of the two sweeps §72 ended
with: `rows-never-passed.py` needs a corpus of runs to say anything, where
this needs one report.

**The rule.** A finding that says the node did *not* do something is
suspicious when another finding in the same report, about the same subject,
quotes the node's own words. The node's words are the strongest evidence a
report carries -- a reason string came off the wire -- and a row claiming
inaction beside one is either reading the wrong field or describing a
different act. Both are worth a minute.

**What this is not.** It is a surfacer, not a prover: it matches English and
will offer pairs that are not contradictions at all (a node can legitimately
close one connection and fail to forward on another). Read what it prints.
The cost of a false positive is a minute; the cost of the false negative it
was written for was eighty-eight runs and a wrong entry in this project's
own record of polkajam's behaviour.

**A validator index is the weakest subject key there is.** The corpus sweep
on 2026-12-14 paired `n5_forwarded_the_negative_judgment` with
`rejection_keeps_the_connection` on the shared subject `0` -- validator 0 in
both, but one is CE 145 and the other a CE 132 ticket, and they have nothing
to do with each other. Slots, report hashes and roots identify an event;
a validator index identifies a party, and every row in the report names some
party. Pairs joined on a bare small integer are the ones to discount first.

**A pair needs a shared subject, so a row that names no subject is
invisible here.** On its first run that was true of
`n2_unknown_epoch_reset_observed` -- the row whose eighty-eight failures
are half the reason this script exists. Its detail read *"1 of 1 ticket(s)
... were delivered and not refused"*, a count and no slot, so there was
nothing to pair it on. The row now names the slots. That is the standing
cost of this check: **a finding that cannot be joined to another finding
cannot be cross-examined**, and "name the thing you are talking about" is
what buys a row its place in the sweep.

Run it over every session, or over one:

    python3 -I scripts/report-contradicts-itself.py
    python3 -I scripts/report-contradicts-itself.py sessions/audit72-1
"""
import collections
import glob
import os
import re
import sys

# `lane_group: row_name: detail`, which is how a finding's detail is
# printed. The row name is what the reader needs; the group is noise here.
FINDING = re.compile(r"^([a-z][a-z0-9_]*): ([a-z][a-z0-9_]*): (.+)$")

# What a finding is *about*. Two findings that share one of these are
# talking about the same thing; two that share none are not comparable, and
# pairing them would drown the real pairs in noise.
#
# Slots and wall-clock stamps are both long digit runs, so a slot is only a
# subject where the word is there to say so.
SUBJECT = [
    re.compile(r"\bslot (\d{4,})\b"),
    re.compile(r"\breport ([0-9a-f]{8})\b"),
    re.compile(r"\bpackage ([0-9a-f]{8})\b"),
    re.compile(r"\broot ([0-9a-f]{8})\b"),
    re.compile(r"\bvalidator (\d{1,3})\b"),
]

# "The node did not do this." Generic English, not row names: a row added
# tomorrow is checked by the same list.
DENIES = [
    re.compile(r"\band it did not\b"),
    re.compile(r"\bit never\b"),
    re.compile(r"\bnever read\b"),
    re.compile(r"\bdid not refuse\b"),
    re.compile(r"\bnot refused\b"),
    re.compile(r"\bneither reset\b"),
    re.compile(r"\bneither closed nor reset\b"),
    re.compile(r"\bopened no\b"),
    re.compile(r"\bsent no\b"),
    re.compile(r"\bserved no\b"),
    re.compile(r"\bnever asked\b"),
    re.compile(r"\bnever sent\b"),
    re.compile(r"\breached 0 of\b"),
    re.compile(r"\bof the \d+ .* were delivered and not\b"),
]

# The node's own words, off the wire. A quoted reason string is the
# strongest thing a report can hold, which is what makes it the right thing
# to pair a denial against.
QUOTES_THE_NODE = re.compile(r'"[^"]{4,}"')

# A concrete act attributed to the node, for reports whose evidence is a
# described action rather than a quoted string.
ACTS = [
    re.compile(r"\bthe NUT closed\b"),
    re.compile(r"\bthe NUT reset\b"),
    re.compile(r"\bthe NUT refused\b"),
    re.compile(r"\bthe NUT asked\b"),
    re.compile(r"\bthe NUT read\b"),
    re.compile(r"\bclosed the whole connection\b"),
    re.compile(r"\bwent away under it\b"),
]


def subjects(detail: str) -> set:
    found = set()
    for pattern in SUBJECT:
        for match in pattern.finditer(detail):
            found.add((pattern.pattern, match.group(1)))
    return found


def denies(detail: str) -> bool:
    return any(p.search(detail) for p in DENIES)


def evidences(detail: str) -> bool:
    return bool(QUOTES_THE_NODE.search(detail)) or any(p.search(detail) for p in ACTS)


def findings(path: str) -> list:
    out = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            match = FINDING.match(line.strip())
            if match:
                out.append((match.group(2), match.group(3)))
    return out


def contradictions(path: str) -> list:
    """Pairs of findings in one report that disagree about the same subject."""
    rows = findings(path)
    denied = [(n, d, subjects(d)) for n, d in rows if denies(d)]
    shown = [(n, d, subjects(d)) for n, d in rows if evidences(d)]

    seen, pairs = set(), []
    for name_a, detail_a, subj_a in denied:
        for name_b, detail_b, subj_b in shown:
            # A row is not evidence against itself, and one row denying
            # while another row of the same name shows is the ordinary case
            # of one rule judged per probe.
            if name_a == name_b:
                continue
            shared = subj_a & subj_b
            if not shared:
                continue
            key = (name_a, name_b, tuple(sorted(shared)))
            if key in seen:
                continue
            seen.add(key)
            pairs.append((name_a, detail_a, name_b, detail_b, shared))
    return pairs


def main(argv: list) -> int:
    if argv:
        reports = [os.path.join(d, "report", "report.md") for d in argv]
    else:
        reports = sorted(glob.glob("sessions/*/report/report.md"))
    reports = [r for r in reports if os.path.exists(r)]
    if not reports:
        print("no reports found", file=sys.stderr)
        return 1

    # Across a corpus the same pair recurs in every run that provoked it,
    # so the useful unit is the pair and the count, not one entry per run.
    tally = collections.Counter()
    example = {}
    for report in reports:
        run = report.split(os.sep)[1]
        for name_a, detail_a, name_b, detail_b, shared in contradictions(report):
            pair = (name_a, name_b)
            tally[pair] += 1
            example.setdefault(pair, (run, detail_a, detail_b, shared))

    print(f"{len(reports)} report(s); {len(tally)} row pair(s) to read\n")
    for (name_a, name_b), count in tally.most_common():
        run, detail_a, detail_b, shared = example[(name_a, name_b)]
        subject = ", ".join(sorted(f"{v}" for _, v in shared))
        print(f"  {name_a}")
        print(f"      says the node did not, in {count} report(s)")
        print(f"      {detail_a[:150]}")
        print(f"  {name_b}")
        print(f"      shows it doing something, same subject ({subject}), e.g. {run}")
        print(f"      {detail_b[:150]}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
