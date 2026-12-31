#!/usr/bin/env python3
"""Render one self-contained HTML page from one or more graded sessions.

Reads each session's `report/report.md` and `report/findings.json` and writes a
single file with no external requests: styles, script and data are inlined, so
the page works from a file:// path, out of a CI artifact, or on a share.

    python3 -I scripts/report-web.py out.html sessions/ci-jampy sessions/ci-...
        --repo paritytech/jam-m2-conformance --run-id 52118998014
"""

import argparse
import html
import json
import os
import re
import sys

# Status palette. Fixed, never themed, and never the only carrier of meaning:
# every status ships with a glyph and a word beside it.
STATUS = {
    "HARD PASS": ("good", "pass", "+"),
    "SOFT PASS": ("good-soft", "soft pass", "+"),
    "FAIL": ("critical", "fail", "x"),
    "SOFT": ("warning", "soft", "!"),
}
ORDER = ["HARD PASS", "SOFT PASS", "SOFT", "FAIL"]


def read_session(path):
    """Pull the coverage rows, the findings and the header out of one session."""
    report = os.path.join(path, "report", "report.md")
    if not os.path.isfile(report):
        raise SystemExit(f"{path}: no report/report.md")
    with open(report, encoding="utf-8") as fh:
        text = fh.read()

    meta = {}
    for key in ("Run", "Timestamp", "Validator index", "Checks", "Findings"):
        m = re.search(rf"^- {re.escape(key)}: (.+)$", text, re.M)
        if m:
            meta[key] = m.group(1).strip()

    rows = []
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) != 4 or cells[0] in ("Lane", "---") or set(cells[0]) <= {"-"}:
            continue
        lane, check, severity, result = cells
        if result not in STATUS:
            continue
        rows.append({"lane": lane, "check": check, "severity": severity, "result": result})

    findings = []
    fjson = os.path.join(path, "report", "findings.json")
    if os.path.isfile(fjson):
        with open(fjson, encoding="utf-8") as fh:
            findings = json.load(fh)

    return {"meta": meta, "rows": rows, "findings": findings}


def summarise(rows):
    """Totals overall and per lane, in a fixed lane order."""
    lanes = {}
    totals = dict.fromkeys(ORDER, 0)
    for r in rows:
        lane = lanes.setdefault(r["lane"], dict.fromkeys(ORDER, 0))
        lane[r["result"]] += 1
        totals[r["result"]] += 1
    return totals, dict(sorted(lanes.items()))


CSS = """
.viz-root {
  color-scheme: light;
  --surface-1: #ffffff; --plane: #f9f9f9;
  --text-primary: #191919; --text-secondary: #666666;
  --grid: #e7e7e7; --axis: #c2c2c2; --ring: rgba(11,11,11,0.10);
  --good: #0aac23; --good-soft: #006c10; --warning: #fbb315; --critical: #dc3c3d;
  --on-fill: #ffffff; --on-warning: #0b0b0b;
}
@media (prefers-color-scheme: dark) {
  :root:where(:not([data-theme="light"])) .viz-root {
    color-scheme: dark;
    --surface-1: #191919; --plane: #0b0b0b;
    --text-primary: #efefef; --text-secondary: #9c9c9c;
    --grid: #303030; --axis: #474747; --ring: rgba(255,255,255,0.10);
    --good-soft: #53c556;
  }
}
:root[data-theme="dark"] .viz-root {
  color-scheme: dark;
  --surface-1: #191919; --plane: #0b0b0b;
  --text-primary: #efefef; --text-secondary: #9c9c9c;
  --grid: #303030; --axis: #474747; --ring: rgba(255,255,255,0.10);
  --good-soft: #53c556;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--plane); }
.viz-root {
  background: var(--plane); color: var(--text-primary); min-height: 100vh;
  font: 15px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  padding: 32px 24px 64px;
}
.wrap { max-width: 1080px; margin: 0 auto; }
h1 { font-size: 24px; margin: 0 0 4px; letter-spacing: -0.01em; }
h2 { font-size: 19px; margin: 0; letter-spacing: -0.01em; }
h3 { font-size: 14px; margin: 24px 0 8px; color: var(--text-secondary);
     text-transform: uppercase; letter-spacing: 0.06em; }
.sub { color: var(--text-secondary); font-size: 14px; margin: 0 0 20px; }
.chips { display: flex; flex-wrap: wrap; gap: 6px; margin: 12px 0 28px; }
.chip { font: 12px/1 ui-monospace, SFMono-Regular, Menlo, monospace;
        padding: 6px 9px; border: 1px solid var(--ring); border-radius: 6px;
        background: var(--surface-1); color: var(--text-secondary); }
.chip b { color: var(--text-primary); font-weight: 600; }
.card { background: var(--surface-1); border: 1px solid var(--ring);
        border-radius: 10px; padding: 20px 22px; margin: 0 0 20px; }
.card-head { display: flex; align-items: center; gap: 12px; flex-wrap: wrap;
             margin-bottom: 4px; }
.tiles { display: flex; flex-wrap: wrap; gap: 28px; margin: 18px 0 4px; }
.tile .n { font-size: 26px; font-weight: 600; letter-spacing: -0.02em;
           font-variant-numeric: tabular-nums; }
.tile .l { font-size: 12px; color: var(--text-secondary); text-transform: uppercase;
           letter-spacing: 0.06em; }
.badge { display: inline-flex; align-items: center; gap: 6px; font-size: 13px;
         font-weight: 600; padding: 4px 10px; border-radius: 999px;
         border: 1px solid var(--ring); }
.badge .g { font: 11px/1 ui-monospace, monospace; width: 14px; height: 14px;
            border-radius: 50%; display: grid; place-items: center; color: var(--on-fill); }
.badge.ok { color: var(--good-soft); } .badge.ok .g { background: var(--good); }
.badge.bad { color: var(--critical); } .badge.bad .g { background: var(--critical); }
table { border-collapse: collapse; width: 100%; font-size: 14px; }
th { text-align: left; font-size: 12px; text-transform: uppercase;
     letter-spacing: 0.06em; color: var(--text-secondary); font-weight: 500;
     padding: 6px 10px 6px 0; border-bottom: 1px solid var(--axis); }
td { padding: 7px 10px 7px 0; border-bottom: 1px solid var(--grid);
     vertical-align: middle; }
td.n, th.n { text-align: right; width: 64px; padding-right: 14px; }
td.n { font-variant-numeric: tabular-nums; }
code, .mono { font: 13px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; }
.bar { display: flex; gap: 2px; height: 10px; min-width: 180px; }
.seg { height: 100%; }
.seg:first-child { border-top-left-radius: 4px; border-bottom-left-radius: 4px; }
.seg:last-child { border-top-right-radius: 4px; border-bottom-right-radius: 4px; }
.seg.pass { background: var(--good); } .seg.softpass { background: var(--good); opacity: .45; }
.seg.soft { background: var(--warning); } .seg.fail { background: var(--critical); }
.st { display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; }
.st .g { font: 10px/1 ui-monospace, monospace; width: 15px; height: 15px; flex: none;
         border-radius: 4px; display: grid; place-items: center;
         color: var(--on-fill); font-weight: 700; }
.st.pass .g { background: var(--good); }
.st.softpass .g { background: transparent; box-shadow: inset 0 0 0 1.5px var(--good);
                  color: var(--good-soft); }
.st.softpass { color: var(--text-secondary); }
.st.soft .g { background: var(--warning); color: var(--on-warning); }
.st.fail .g { background: var(--critical); }
details { margin-top: 10px; } summary { cursor: pointer; color: var(--text-secondary);
  font-size: 13px; padding: 4px 0; }
summary:hover { color: var(--text-primary); }
.links { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 6px; }
.links a { font-size: 13px; text-decoration: none; color: var(--text-primary);
           border: 1px solid var(--ring); border-radius: 6px; padding: 6px 11px;
           background: var(--plane); }
.links a:hover { border-color: var(--axis); }
.finding { border-left: 2px solid var(--grid); padding: 2px 0 2px 12px; margin: 10px 0; }
.finding.hard { border-left-color: var(--critical); }
.finding .msg { font: 13px/1.5 ui-monospace, monospace; word-break: break-word; }
.finding .where { font-size: 12px; color: var(--text-secondary); margin-top: 2px; }
#tip { position: fixed; pointer-events: none; opacity: 0; transition: opacity .1s;
       background: var(--surface-1); color: var(--text-primary); font-size: 12px;
       border: 1px solid var(--axis); border-radius: 6px; padding: 6px 9px;
       box-shadow: 0 4px 14px rgba(0,0,0,.14); z-index: 9; max-width: 260px; }
.toggle { position: absolute; top: 24px; right: 24px; font-size: 13px;
          background: var(--surface-1); color: var(--text-secondary);
          border: 1px solid var(--ring); border-radius: 6px; padding: 6px 11px;
          cursor: pointer; }
.empty { color: var(--text-secondary); font-size: 14px; font-style: italic; }
"""

SEG_CLASS = {"HARD PASS": "pass", "SOFT PASS": "softpass", "SOFT": "soft", "FAIL": "fail"}
ST_GLYPH = {"HARD PASS": ("pass", "+", "hard pass"), "SOFT PASS": ("softpass", "+", "soft pass"),
            "SOFT": ("soft", "!", "soft"), "FAIL": ("fail", "x", "hard fail")}


def e(s):
    return html.escape(str(s), quote=True)


def status_cell(result):
    cls, glyph, word = ST_GLYPH[result]
    return f'<span class="st {cls}"><span class="g" aria-hidden="true">{glyph}</span>{word}</span>'


def bar(counts, total):
    """A thin segmented bar: status fills, 2px surface gaps, rounded ends."""
    if not total:
        return ""
    out = []
    for key in ORDER:
        n = counts.get(key, 0)
        if not n:
            continue
        pct = 100.0 * n / total
        label = ST_GLYPH[key][2]
        out.append(
            f'<span class="seg {SEG_CLASS[key]}" style="width:{pct:.3f}%" '
            f'data-tip="{e(f"{n} {label}")}"></span>'
        )
    return '<span class="bar">' + "".join(out) + "</span>"


def artifact_links(team, repo, run_id):
    links = []
    if repo and run_id:
        run = f"https://github.com/{repo}/actions/runs/{run_id}"
        links.append((f"session-{team} artifact", f"{run}#artifacts"))
        links.append(("workflow run", run))
    if not links:
        return (
            '<p class="empty">No run was named, so there is nothing to link to. '
            'Pass --repo and --run-id for the artifact links.</p>'
        )
    inner = "".join(f'<a href="{e(u)}" rel="noreferrer">{e(t)}</a>' for t, u in links)
    return f'<div class="links">{inner}</div>' + (
        '<p class="sub" style="margin:10px 0 0">The artifact holds the session: '
        '<code>logs/</code> (the node\'s stdout and stderr, and the runner log), '
        '<code>traces/jamnp.json</code> and <code>traces/jamnp.bin</code> (every '
        'framed message), <code>report/</code>, and the chain spec and keys.</p>'
    )


def render_team(team, data, repo, run_id):
    totals, lanes = summarise(data["rows"])
    n = sum(totals.values())
    fails = totals["FAIL"]
    ok = fails == 0
    badge = (
        f'<span class="badge {"ok" if ok else "bad"}">'
        f'<span class="g" aria-hidden="true">{"+" if ok else "x"}</span>'
        f'{"every hard check passed" if ok else f"{fails} hard failure" + ("s" if fails != 1 else "")}'
        "</span>"
    )

    tiles = "".join(
        f'<div class="tile"><div class="n">{v}</div><div class="l">{k}</div></div>'
        for k, v in (
            ("checks", n),
            ("hard passes", totals["HARD PASS"]),
            ("hard failures", fails),
            ("soft findings", totals["SOFT"]),
        )
    )

    lane_rows = []
    for lane, counts in lanes.items():
        tot = sum(counts.values())
        lane_rows.append(
            f"<tr><td><b>{e(lane)}</b></td><td class='n'>{tot}</td>"
            f"<td class='n'>{counts['HARD PASS']}</td>"
            f"<td class='n'>{counts['FAIL'] or ''}</td>"
            f"<td class='n'>{counts['SOFT'] or ''}</td>"
            f"<td>{bar(counts, tot)}</td></tr>"
        )

    failed = [r for r in data["rows"] if r["result"] == "FAIL"]
    if failed:
        rows = "".join(
            f"<tr><td>{e(r['lane'])}</td><td><code>{e(r['check'])}</code></td>"
            f"<td>{status_cell(r['result'])}</td></tr>"
            for r in failed
        )
        fail_block = (
            "<h3>Hard failures</h3><table><thead><tr><th>Lane</th><th>Check</th>"
            f"<th>Result</th></tr></thead><tbody>{rows}</tbody></table>"
        )
    else:
        fail_block = '<h3>Hard failures</h3><p class="empty">None.</p>'

    hard = [f for f in data["findings"] if f.get("severity") == "hard"]
    soft = [f for f in data["findings"] if f.get("severity") != "hard"]
    def finding_html(f):
        where = " ".join(
            x for x in (f.get("spec_citation") or "", f"slot {f['slot']}" if f.get("slot") else "",
                        f.get("evidence") or "") if x
        )
        return (
            f'<div class="finding {"hard" if f.get("severity") == "hard" else ""}">'
            f'<div class="msg">{e(f.get("message", ""))}</div>'
            f'<div class="where">{e(where)}</div></div>'
        )
    findings_block = ""
    if hard:
        findings_block += "<h3>Findings, hard</h3>" + "".join(finding_html(f) for f in hard)
    if soft:
        findings_block += (
            f"<details><summary>{len(soft)} soft finding"
            f"{'s' if len(soft) != 1 else ''}</summary>"
            + "".join(finding_html(f) for f in soft)
            + "</details>"
        )

    all_rows = "".join(
        f"<tr><td>{e(r['lane'])}</td><td><code>{e(r['check'])}</code></td>"
        f"<td>{status_cell(r['result'])}</td></tr>"
        for r in data["rows"]
    )

    meta = data["meta"]
    meta_chips = "".join(
        f'<span class="chip">{e(k.lower())} <b>{e(v)}</b></span>'
        for k, v in meta.items() if k in ("Run", "Validator index", "Checks", "Findings")
    )

    return f"""
<section class="card" id="{e(team)}">
  <div class="card-head"><h2>{e(team)}</h2>{badge}</div>
  <div class="chips">{meta_chips}</div>
  <div class="tiles">{tiles}</div>
  <h3>By lane</h3>
  <table><thead><tr><th>Lane</th><th class="n">Checks</th><th class="n">Pass</th>
  <th class="n">Fail</th><th class="n">Soft</th><th>Mix</th></tr></thead>
  <tbody>{''.join(lane_rows)}</tbody></table>
  {fail_block}
  {findings_block}
  <h3>Artifacts</h3>
  {artifact_links(team, repo, run_id)}
  <details><summary>Every check ({n})</summary>
    <table><thead><tr><th>Lane</th><th>Check</th><th>Result</th></tr></thead>
    <tbody>{all_rows}</tbody></table>
  </details>
</section>"""


SCRIPT = """
(function () {
  var tip = document.getElementById('tip');
  document.addEventListener('mouseover', function (ev) {
    var t = ev.target.closest('[data-tip]');
    if (!t) { tip.style.opacity = 0; return; }
    tip.textContent = t.getAttribute('data-tip');
    tip.style.opacity = 1;
  });
  document.addEventListener('mousemove', function (ev) {
    if (tip.style.opacity === '0' || tip.style.opacity === '') return;
    var pad = 14, w = tip.offsetWidth, h = tip.offsetHeight;
    var x = ev.clientX + pad, y = ev.clientY + pad;
    if (x + w > innerWidth - 8) x = ev.clientX - w - pad;
    if (y + h > innerHeight - 8) y = ev.clientY - h - pad;
    tip.style.left = x + 'px'; tip.style.top = y + 'px';
  });
  var btn = document.getElementById('theme');
  btn.addEventListener('click', function () {
    var root = document.documentElement;
    var now = root.getAttribute('data-theme');
    if (!now) {
      now = matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    }
    root.setAttribute('data-theme', now === 'dark' ? 'light' : 'dark');
  });
})();
"""


def render(teams, repo, run_id, title, pin):
    cards = []
    for team, data in teams:
        totals, _ = summarise(data["rows"])
        fails = totals["FAIL"]
        ok = fails == 0
        cards.append(
            f'<tr><td><a href="#{e(team)}" style="color:inherit"><b>{e(team)}</b></a></td>'
            f'<td class="n">{sum(totals.values())}</td>'
            f'<td class="n">{totals["HARD PASS"]}</td>'
            f'<td class="n">{fails or ""}</td>'
            f'<td class="n">{totals["SOFT"] or ""}</td>'
            f'<td>{status_cell("HARD PASS" if ok else "FAIL")}</td></tr>'
        )

    chips = "".join(
        f'<span class="chip">{e(k)} <b>{e(v)}</b></span>'
        for k, v in pin.items() if v
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title>
<style>{CSS}</style>
</head>
<body>
<div class="viz-root">
  <button class="toggle" id="theme" type="button">light / dark</button>
  <div class="wrap">
    <h1>{e(title)}</h1>
    <p class="sub">Every node graded against the same oracle, lane by lane.
      A hard failure is a conformance defect; a soft finding is a divergence the
      suite records without failing the run.</p>
    <div class="chips">{chips}</div>
    <section class="card">
      <h2>All teams</h2>
      <table><thead><tr><th>Team</th><th class="n">Checks</th><th class="n">Pass</th>
      <th class="n">Fail</th><th class="n">Soft</th><th>Verdict</th></tr></thead>
      <tbody>{''.join(cards)}</tbody></table>
    </section>
    {''.join(render_team(t, d, repo, run_id) for t, d in teams)}
  </div>
</div>
<div id="tip" role="status"></div>
<script>{SCRIPT}</script>
</body>
</html>
"""


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out", help="the HTML file to write")
    ap.add_argument("sessions", nargs="+", help="session directories to read")
    ap.add_argument("--repo", default="", help="owner/name, for the artifact links")
    ap.add_argument("--run-id", default="", help="workflow run id, for the artifact links")
    ap.add_argument("--title", default="JAM M2 conformance")
    ap.add_argument("--pin", default="", help="polkajam.pin to read the pin and tag from")
    args = ap.parse_args(argv)

    teams = []
    for path in args.sessions:
        name = os.path.basename(os.path.normpath(path))
        # Local runs are `ci-<nut>`; a downloaded CI artifact is `session-<nut>`.
        for prefix in ("session-", "ci-"):
            if name.startswith(prefix):
                name = name[len(prefix):]
                break
        teams.append((name, read_session(path)))

    pin = {}
    if args.pin and os.path.isfile(args.pin):
        with open(args.pin, encoding="utf-8") as fh:
            src = fh.read()
        for key, label in (("revision", "pin"), ("oracle_tag", "oracle")):
            m = re.search(rf"^{key} = (.+)$", src, re.M)
            if m:
                pin[label] = m.group(1).strip()[:9] if key == "revision" else m.group(1).strip()
    if args.run_id:
        pin["run"] = args.run_id

    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(render(teams, args.repo, args.run_id, args.title, pin))
    print(f"{args.out}: {len(teams)} team(s), {os.path.getsize(args.out):,} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
