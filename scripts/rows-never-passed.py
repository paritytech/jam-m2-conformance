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
name where it is written as a literal -- at the call site, or passed to a
helper that emits it. **One level of indirection is followed** and no more:
a `fn` taking `&'static str` row names is read for which verdict each of
those parameters is emitted with, and its call sites supply the names
positionally. `proof_verdict`'s `unjudged_id` is the case that prompted
this; before it was followed, `n2_gen_proof_unjudged` and
`n2_self_proxy_proof_unjudged` sat in the unexplained list although neither
can pass by construction.

A helper that computes its verdict, or one called through another helper,
is still invisible and its rows land in the unexplained list. That is the
safe direction to be wrong in: the list is short enough to read, and a
false positive costs a minute where a false negative costs the audit.

Helper bodies are taken as "from the `fn` line to the next one", which is
sound on rustfmt'd source and would not be on source with nested items.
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


ROW_PARAM = re.compile(r"(\w+)\s*:\s*&'static str")
EMITS = re.compile(r"(?:check_detail|log::check)\(\s*(\w+)\s*,\s*([^,\n]+),")


def split_top(args: str) -> list:
    """Split an argument list on commas that are not nested or quoted."""
    out, depth, quoted, current = [], 0, False, []
    for ch in args:
        if quoted:
            current.append(ch)
            if ch == '"':
                quoted = False
            continue
        if ch == '"':
            quoted = True
        elif ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append("".join(current))
            current = []
            continue
        current.append(ch)
    if current:
        out.append("".join(current))
    return [a.strip() for a in out if a.strip()]


def helper_verdicts(src: str) -> dict:
    """Helpers that emit a row under a name their caller supplies.

    Returns `{fn name: (parameter order, {parameter: verdicts emitted})}`,
    so a call site's positional string literals can be paired with the
    verdicts the helper hands them.
    """
    helpers = {}
    for match in re.finditer(r"^\s*(?:pub )?fn (\w+)\(", src, re.M):
        name, open_paren = match.group(1), match.end() - 1
        params = read_balanced(src, open_paren)
        if params is None:
            continue
        row_params = set(ROW_PARAM.findall(params))
        if not row_params:
            continue
        order = [p.split(":")[0].strip() for p in split_top(params)]
        # The body as far as the next item. Sound on rustfmt'd source,
        # where every `fn` starts its own line at a known indent.
        rest = src[match.end():]
        end = re.search(r"\n(?:pub )?(?:fn|struct|enum|impl|mod) ", rest)
        body = rest[: end.start()] if end else rest
        verdicts = collections.defaultdict(set)
        for call in EMITS.finditer(body):
            if call.group(1) in row_params:
                verdicts[call.group(1)].add(call.group(2).strip())
        if verdicts:
            helpers[name] = (order, verdicts)
    return helpers


def read_balanced(src: str, open_paren: int):
    """The text inside the parentheses starting at `open_paren`."""
    depth, i = 0, open_paren
    while i < len(src):
        if src[i] == "(":
            depth += 1
        elif src[i] == ")":
            depth -= 1
            if depth == 0:
                return src[open_paren + 1 : i]
        i += 1
    return None


def only_ever_false(src: str) -> set:
    """Rows whose every emission passes a literal `false` as the verdict."""
    verdicts = collections.defaultdict(set)
    for call in re.finditer(r'check_detail\(\s*(?:leak\()?\s*([^,]+),\s*([^,\n]+),', src):
        for name in ROWS.findall(call.group(1)):
            verdicts[name].add(call.group(2).strip())

    # One level of indirection: a name the call site writes as a literal and
    # a helper emits under a parameter of its own.
    for fn, (order, by_param) in helper_verdicts(src).items():
        for call in re.finditer(r"\b" + re.escape(fn) + r"\(", src):
            args = read_balanced(src, call.end() - 1)
            if args is None:
                continue
            for position, arg in enumerate(split_top(args)):
                if position >= len(order):
                    break
                for name in ROWS.findall(arg):
                    verdicts[name].update(by_param.get(order[position], set()))

    return {name for name, seen in verdicts.items() if seen == {"false"}}


def emitted(src: str, row: str) -> bool:
    """Can the code still produce this row, literally or from a template?"""
    if f'"{row}"' in src:
        return True
    stem = re.sub(r"^n\d_", "", re.sub(r"^n\d_ce\d+_", "", row))
    return bool(re.search(r'format!\("[a-z0-9_{}]*' + re.escape(stem), src))


def main() -> int:
    # Oldest first, by when the report was written. `sessions/` sorts
    # alphabetically and that is not chronological: `pin1420-1` precedes
    # `audit72-2` by name and follows it by weeks. The order matters because
    # the last report a row appeared in is what separates a row failing
    # today from one a fix stopped emitting.
    reports = sorted(glob.glob("sessions/*/report/report.md"), key=os.path.getmtime)
    if not reports:
        print("no session reports under sessions/*/report/report.md", file=sys.stderr)
        return 1

    seen = collections.Counter()
    passed = collections.Counter()
    outcomes = collections.defaultdict(collections.Counter)
    runs = collections.defaultdict(set)
    last_seen = {}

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
                last_seen[row] = run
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

    # A row that stopped being emitted is not the same finding as one that
    # fails today, and "never passed" alone cannot tell them apart. Two of
    # the seven in the 2026-12-14 sweep were rows a fix had replaced with a
    # control runs earlier; they read exactly like the live failures beside
    # them.
    latest = reports[-1].split(os.sep)[1]
    current = [r for r in buckets["unexplained"] if last_seen.get(r) == latest]
    stale = [r for r in buckets["unexplained"] if last_seen.get(r) != latest]

    print(f"{len(seen)} distinct rows over {len(reports)} live reports; "
          f"{len(never)} have never passed\n")
    for kind in ("gone", "control", "reports a problem"):
        if buckets[kind]:
            print(f"{len(buckets[kind]):3d}  {kind}")
    print(f"{len(buckets['unexplained']):3d}  unexplained -- read these\n")

    def report_on(rows, heading):
        if not rows:
            return
        print(f"  {heading}")
        for row in rows:
            tally = ", ".join(f"{k} x{v}" for k, v in outcomes[row].most_common())
            print(f"    {row}")
            print(f"        {seen[row]} appearance(s) in {len(runs[row])} "
                  f"run(s): {tally}")
            if last_seen.get(row) != latest:
                print(f"        last seen in {last_seen.get(row)}")
        print()

    report_on(current, f"still failing as of {latest}:")
    report_on(stale, "not in the newest report -- a fix may have taken them:")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
