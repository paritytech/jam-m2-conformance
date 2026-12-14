#!/usr/bin/env python3
"""Which graded rows have appeared in a live report and never once passed?

`findings.md` §66 asked the opposite question -- which rows had never been
seen to *fail* -- and found two that could not. §70 is the three rows that
turned out to be failing a conforming node, and the defence it proposes is
this query: a row that has run many times against a real node and never
passed is either telling us something about the node or something about
itself, and the two are not distinguishable from the report.

Run it from the repository root:

    python3 -I scripts/rows-never-passed.py

Three kinds of row can never pass and are not defects. They are filtered
out by name, read from the source rather than guessed:

  * controls -- `Control::new`'s absent row, reported in place of a gated
    check the run could not reach;
  * report-a-problem rows -- emitted only with `false`, inside an `if`, so
    they appear when there is something to say and not otherwise;
  * rows the code no longer emits, left behind in old session reports.

What is left is the list worth reading by hand. Its first run, on
2026-12-13, found five rows failing a conforming node: three N5 duty rows
carrying a CE 145 format divergence, and two N2 rows that read a stream
reset where polkajam refuses by closing the connection. One of the two had
been written down as the node's own behaviour for 88 consecutive runs.

A cheaper cross-check exists for that last class and is not implemented
here: the N2 contradiction was visible *within a single report*, where one
row said the node had not refused a ticket and another named the node's own
words for refusing it. A report that disagrees with itself is worth a query
of its own.

The filters read the source with regular expressions, so they see a row
name only where it is written as a literal at the call site. A name handed
to a helper that emits it -- `proof_verdict`'s `unjudged_id`, for one --
is classified as unexplained even though it can never pass. That is the
safe direction to be wrong in: the list is short enough to read, and a
false positive costs a minute where a false negative costs the audit.
"""
import collections
import glob
import os
import re
import subprocess
import sys

ROWS = re.compile(r'"([a-z][a-z0-9_]{4,})"')


def source_text() -> str:
    out = []
    for path in glob.glob("crates/**/*.rs", recursive=True):
        if "/tests/" in path:
            continue
        with open(path, encoding="utf-8") as handle:
            out.append(handle.read())
    return "\n".join(out)


def control_rows(src: str) -> set:
    """Names used as a control's absent row, which exist to not pass."""
    names = set()
    for call in re.finditer(r"Control::new\(\s*([^,]+),", src):
        names.update(ROWS.findall(call.group(1)))
    for call in re.finditer(r"log::negative\(\s*([^,]+),", src):
        names.update(ROWS.findall(call.group(1)))
    return names


def only_ever_false(src: str) -> set:
    """Rows whose every emission passes a literal `false` as the verdict."""
    verdicts = collections.defaultdict(set)
    for call in re.finditer(r'check_detail\(\s*(?:leak\()?\s*([^,]+),\s*([^,\n]+),', src):
        for name in ROWS.findall(call.group(1)):
            verdicts[name].add(call.group(2).strip())
    return {name for name, seen in verdicts.items() if seen == {"false"}}


def emitted(src: str, row: str) -> bool:
    """Can the code still produce this row, literally or from a template?"""
    if f'"{row}"' in src:
        return True
    stem = re.sub(r"^n\d_", "", re.sub(r"^n\d_ce\d+_", "", row))
    return bool(re.search(r'format!\("[a-z0-9_{}]*' + re.escape(stem), src))


def main() -> int:
    reports = sorted(glob.glob("sessions/*/report/report.md"))
    if not reports:
        print("no session reports under sessions/*/report/report.md", file=sys.stderr)
        return 1

    seen = collections.Counter()
    passed = collections.Counter()
    outcomes = collections.defaultdict(collections.Counter)
    runs = collections.defaultdict(set)

    for report in reports:
        run = report.split(os.sep)[1]
        with open(report, encoding="utf-8") as handle:
            for line in handle:
                cells = [c.strip() for c in line.split("|")]
                if len(cells) < 6 or "." not in cells[2]:
                    continue
                row, outcome = cells[2].split(".", 1)[1], cells[4]
                seen[row] += 1
                outcomes[row][outcome] += 1
                runs[row].add(run)
                if outcome.endswith("PASS"):
                    passed[row] += 1

    src = source_text()
    controls, always_false = control_rows(src), only_ever_false(src)
    never = [r for r in sorted(seen) if not passed[r]]

    buckets = collections.defaultdict(list)
    for row in never:
        if not emitted(src, row):
            buckets["gone"].append(row)
        elif row in controls:
            buckets["control"].append(row)
        elif row in always_false:
            buckets["reports a problem"].append(row)
        else:
            buckets["unexplained"].append(row)

    print(f"{len(seen)} distinct rows over {len(reports)} live reports; "
          f"{len(never)} have never passed\n")
    for kind in ("gone", "control", "reports a problem"):
        if buckets[kind]:
            print(f"{len(buckets[kind]):3d}  {kind}")
    print(f"{len(buckets['unexplained']):3d}  unexplained -- read these\n")
    for row in buckets["unexplained"]:
        tally = ", ".join(f"{k} x{v}" for k, v in outcomes[row].most_common())
        print(f"  {row}")
        print(f"      {seen[row]} appearance(s) in {len(runs[row])} run(s): {tally}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
