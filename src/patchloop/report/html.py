"""`--html FILE`: one self-contained HTML page (no scripts, no outside files) to read or share.

Every value from scanners and advisories is escaped. Like the PR body it lists failing
tests by name only, never their output.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from urllib.parse import quote

from patchloop import __version__
from patchloop.models import Finding, FixResult, FixStatus, Severity
from patchloop.pr_body import _plural
from patchloop.report.console import (
    FixRow,
    ScanRow,
    exploit_label,
    fix_label,
    found_by,
    kind_label,
    via_label,
)
from patchloop.report.summary import fix_counts, report_label
from patchloop.runner import FixOutcome
from patchloop.scanner import ScanResult

_OSV = "https://osv.dev/vulnerability/"
_SEVERITIES = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
_STATUS_CLASS = {
    FixStatus.FIXED_AND_VALIDATED: "good",
    FixStatus.FIXED_NOT_TESTED: "good",
    FixStatus.FIXED_BUT_TESTS_FAILED: "bad",
    FixStatus.STILL_PRESENT: "bad",
    FixStatus.NO_SAFE_FIX: "warn",
    FixStatus.FIXED_IN_SOURCE: "info",
    FixStatus.OUT_OF_SCOPE: "info",
    FixStatus.INTRODUCED: "bad",
    FixStatus.SKIPPED: "muted",
    FixStatus.ERROR: "bad",
}
_STATUS_TEXT = {
    FixStatus.FIXED_AND_VALIDATED: "Fixed, tested",
    FixStatus.FIXED_NOT_TESTED: "Fixed, not tested",
    FixStatus.FIXED_BUT_TESTS_FAILED: "Breaks tests",
    FixStatus.STILL_PRESENT: "Still present",
    FixStatus.NO_SAFE_FIX: "No safe fix",
    FixStatus.FIXED_IN_SOURCE: "Rebuild the image",
    FixStatus.OUT_OF_SCOPE: "Base image",
    FixStatus.INTRODUCED: "New",
    FixStatus.SKIPPED: "Skipped",
    FixStatus.ERROR: "Error",
}

_CSS = """
:root{--bg:#fff;--fg:#1f2328;--muted:#656d76;--line:#d0d7de;--card:#f6f8fa;
--crit:#8b0a1a;--high:#cf222e;--med:#9a6700;--low:#0969da;--good:#1a7f37;--warn:#9a6700;
--bad:#cf222e;--info:#0969da}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#8d96a0;
--line:#30363d;--card:#161b22;--crit:#ff7b72;--high:#f85149;--med:#d29922;--low:#58a6ff;
--good:#3fb950;--warn:#d29922;--bad:#f85149;--info:#58a6ff}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif}
main{max-width:1200px;margin:0 auto;padding:24px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 4px}
h3{font-size:15px;margin:20px 0 8px}
.meta,.note{color:var(--muted)}
.cards{display:flex;flex-wrap:wrap;gap:12px;margin:16px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;
padding:10px 16px;min-width:110px}
.card b{display:block;font-size:22px}.card span{color:var(--muted);font-size:12px}
table{border-collapse:collapse;width:100%;margin:8px 0 16px}
th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
th{font-size:12px;color:var(--muted);font-weight:600}
td.num,th.num{text-align:right}
table.compact{width:auto;min-width:50%}table.compact td,table.compact th{padding:6px 16px}
.tag{display:inline-block;border-radius:10px;padding:0 8px;font-size:12px;font-weight:600;
border:1px solid currentColor;white-space:nowrap}
.CRITICAL{color:var(--crit)}.HIGH{color:var(--high)}.MEDIUM{color:var(--med)}
.LOW{color:var(--low)}.UNKNOWN,.muted{color:var(--muted)}
.good{color:var(--good)}.warn{color:var(--warn)}.bad{color:var(--bad)}.info{color:var(--info)}
a{color:var(--low)}code{font-size:13px}
footer{margin-top:32px;color:var(--muted);font-size:12px}
"""


def write_html(page: str, path: Path) -> None:
    path.write_text(page, encoding="utf-8")


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def _page(title: str, subtitle: str, body: list[str]) -> str:
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    return "\n".join(
        [
            "<!DOCTYPE html>",
            '<html lang="en"><head><meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            f"<title>{_e(title)}</title><style>{_CSS}</style></head><body><main>",
            f"<h1>{_e(title)}</h1>",
            f'<p class="meta">{_e(" · ".join(x for x in (subtitle, now) if x))}</p>',
            *body,
            f"<footer>Made by PatchLoop {_e(__version__)} · "
            '<a href="https://ayushsingh012.github.io/PatchLoop/">docs</a></footer>',
            "</main></body></html>",
            "",
        ]
    )


def _tag(text: str, css: str) -> str:
    return f'<span class="tag {_e(css)}">{_e(text)}</span>'


def _advisory(f: Finding) -> str:
    link = f'<a href="{_OSV}{quote(f.advisory_id, safe="")}">{_e(f.advisory_id)}</a>'
    others = [a for a in f.aliases if a != f.advisory_id]
    return link + (f'<br><span class="note">{_e(", ".join(others[:3]))}</span>' if others else "")


def _cards(items: list[tuple[str, int, str]]) -> str:
    cells = [
        f'<div class="card"><b class="{_e(css)}">{n}</b><span>{_e(label)}</span></div>'
        for label, n, css in items
    ]
    return f'<div class="cards">{"".join(cells)}</div>'


def _table(
    header: list[str], rows: list[list[str]], numeric: set[int] | None = None, css: str = ""
) -> str:
    """``rows`` hold HTML that is already escaped."""
    numeric = numeric or set()
    th = "".join(
        f'<th class="num">{_e(h)}</th>' if i in numeric else f"<th>{_e(h)}</th>"
        for i, h in enumerate(header)
    )
    trs = [
        "<tr>"
        + "".join(f'<td class="num">{c}</td>' if i in numeric else f"<td>{c}</td>"
                  for i, c in enumerate(row))
        + "</tr>"
        for row in rows
    ]  # fmt: skip
    attr = f' class="{css}"' if css else ""
    return f"<table{attr}><thead><tr>{th}</tr></thead><tbody>{''.join(trs)}</tbody></table>"


def _anchor(i: int) -> str:
    return f"p{i}"


def _project_heading(i: int, label: str, detail: str) -> str:
    return f'<h2 id="{_anchor(i)}">{_e(label)}</h2><p class="meta">{_e(detail)}</p>'


# --- scan ----------------------------------------------------------------------------------


def _scan_section(i: int, label: str, result: ScanResult) -> list[str]:
    project = result.project
    detail = f"{project.manager} · {project.lockfile.name}"
    if project.commit_sha:
        detail += f" · {project.commit_sha[:8]}"
    counts = Counter(f.severity for f in result.shown)
    out = [
        _project_heading(i, label, detail),
        _cards(
            [("findings", len(result.shown), "")]
            + [(s.value.lower(), counts[s], s.value) for s in _SEVERITIES]
        ),
    ]
    if result.shown:
        rows = []
        for f in result.shown:
            exploit = exploit_label(f).replace("[bold red]", "").replace("[/]", "")
            rows.append(
                [
                    _tag(f.severity.value, f.severity.value),
                    f"<code>{_e(f.package)}</code>",
                    _e(f.installed_version),
                    _advisory(f),
                    _e(fix_label(f)),
                    _e(kind_label(f)),
                    _e(via_label(f)),
                    _e(exploit),
                    _e(found_by(f)),
                ]
            )
        header = ["Severity", "Package", "Installed", "Advisory", "Fixed in", "Type", "Via",
                  "Exploit", "Found by"]  # fmt: skip
        # Via, Exploit and Found by only when some row has one
        keep = [i for i in range(len(header)) if i < 6 or any(row[i] for row in rows)]
        out.append(_table([header[i] for i in keep], [[row[i] for i in keep] for row in rows]))
    else:
        out.append('<p class="good">No findings at or above the threshold.</p>')
    extras = []
    if result.ignored:
        extras.append(f"{len(result.ignored)} ignored by config")
    if result.below_threshold:
        extras.append(f"{len(result.below_threshold)} below the threshold")
    if extras:
        out.append(f'<p class="note">Not shown: {_e(", ".join(extras))}.</p>')
    out += [f'<p class="warn">{_e(w)}</p>' for w in result.warnings]
    return out


def scan_html(rows: list[ScanRow]) -> str:
    body: list[str] = []
    if len(rows) > 1:
        body += _overview_scan(rows)
    for i, r in enumerate(rows):
        if r.result is None:
            body += [
                _project_heading(i, report_label(r.label), "failed"),
                f'<p class="bad">{_e(r.error)}</p>',
            ]
        else:
            body += _scan_section(i, report_label(r.label), r.result)
    title = "PatchLoop scan" + (f": {report_label(rows[0].label)}" if len(rows) == 1 else "")
    return _page(title, f"{len(rows)} projects" if len(rows) > 1 else "", body)


def _overview_scan(rows: list[ScanRow]) -> list[str]:
    table = []
    for i, r in enumerate(rows):
        link = f'<a href="#{_anchor(i)}">{_e(report_label(r.label))}</a>'
        if r.result is None:
            table.append([link, "", "", "", "", "", f'<span class="bad">{_e(r.error)}</span>'])
            continue
        counts = Counter(f.severity for f in r.result.shown)
        note = "" if r.result.shown else '<span class="good">clean</span>'
        table.append(
            [link, str(len(r.result.shown)), *(str(counts[s] or "") for s in _SEVERITIES), note]
        )
    header = ["Project", "Findings", "Critical", "High", "Medium", "Low", "Note"]
    return ["<h2>Overview</h2>", _table(header, table, {1, 2, 3, 4, 5}, "compact")]


# --- fix -----------------------------------------------------------------------------------


def _pr_html(outcome: FixOutcome) -> str:
    pr = outcome.pr
    if outcome.dry_run or outcome.report is None:
        return f"Dry run: {_plural(len(outcome.resolvable), 'upgrade')} planned; nothing changed."
    if pr is not None and outcome.pr_action in ("created", "updated", "unchanged"):
        word = {"created": "Opened", "updated": "Updated", "unchanged": "No new changes for"}
        number = f"PR #{pr.number}"
        link = (
            f'<a href="{_e(pr.url)}">{_e(number)}</a>' if pr.url.startswith("https://") else number
        )
        return f"{word[outcome.pr_action]} {link}."
    if outcome.pr_action == "local":
        return f"Committed to the local branch <code>{_e(outcome.branch)}</code>; nothing pushed."
    return _e(outcome.pr_note or "Nothing to change.")


def _plan_rows(outcome: FixOutcome) -> str:
    plan = outcome.plan
    if plan is None or not plan.upgrades:
        return "<p>No upgrades to make.</p>"
    resolvable = {u.package: u for u in outcome.resolvable}
    rows = []
    for u in plan.upgrades:
        r = resolvable.get(u.package)
        rows.append(
            [
                f"<code>{_e(u.package)}</code>",
                _e(f"{u.from_version} → {u.to_version}"),
                _e(r.method if r else u.method),
                str(len(u.finding_keys)),
                '<span class="good">yes</span>'
                if r
                else f'<span class="bad">no</span>: {_e(outcome.blocked.get(u.package, ""))}',
            ]
        )
    return _table(["Package", "Change", "How", "Fixes", "Resolves"], rows, {3})


def _tests_html(outcome: FixOutcome) -> str:
    report = outcome.report
    if report is None or report.final is None:
        return ""
    if not report.final.ran:
        return '<p class="note">Tests are turned off, so the upgrades were not tested.</p>'
    if report.final.passed:
        return (
            f'<p class="good">Tests passed before and after the change '
            f"({_plural(outcome.test_runs, 'test run')}).</p>"
        )
    return '<p class="bad">Tests failed with the upgrades; see "Breaks tests" below.</p>'


def _result_row(r: FixResult, f: Finding) -> list[str]:
    change = f"{r.upgrade.from_version} → {r.upgrade.to_version}" if r.upgrade else ""
    return [
        _tag(_STATUS_TEXT[r.status], _STATUS_CLASS[r.status]),
        _tag(f.severity.value, f.severity.value),
        f"<code>{_e(f.package)}</code> {_e(f.installed_version)}",
        _advisory(f),
        _e(change),
        _e(r.note),
    ]


def _fix_section(i: int, label: str, outcome: FixOutcome) -> list[str]:
    scan = outcome.scan
    detail: str = scan.project.manager if scan else ""
    if outcome.ref:
        detail += f" · {outcome.ref}"
    if scan and scan.project.commit_sha:
        detail += f" @ {scan.project.commit_sha[:8]}"
    out = [_project_heading(i, label, detail), f"<p>{_pr_html(outcome)}</p>"]
    report = outcome.report
    if outcome.dry_run or report is None:
        return [*out, "<h3>Planned upgrades</h3>", _plan_rows(outcome)]
    c = fix_counts(report)
    out.append(
        _cards(
            [
                ("fixed", c["fixed"], "good"),
                ("still open", c["open"], "bad" if c["open"] else ""),
                ("new from upgrades", c["introduced"], "bad" if c["introduced"] else ""),
                ("skipped", c["skipped"], "muted"),
            ]
        )
    )
    out.append(_tests_html(outcome))
    by_key = {f.key: f for f in [*report.findings_before, *report.findings_after]}
    order = list(FixStatus)
    results = sorted(
        report.results,
        key=lambda r: (order.index(r.status), -by_key[r.finding_key].severity.rank,
                       by_key[r.finding_key].package.lower()),
    )  # fmt: skip
    rows = [_result_row(r, by_key[r.finding_key]) for r in results]
    header = ["Status", "Severity", "Package", "Advisory", "Change", "Why"]
    out += ["<h3>Every finding</h3>", _table(header, rows)] if rows else []
    edits = [
        f"<li><code>{_e(file)}</code> ({_e(pkg)}): <code>{_e(old)}</code> → "
        f"<code>{_e(new)}</code></li>"
        for pkg, changes in outcome.manifest_changes.items()
        for file, old, new in changes
    ]
    if edits:
        out += ["<h3>Manifest changes</h3>", f"<ul>{''.join(edits)}</ul>"]
    check = outcome.image_check
    if check is not None:
        out.append(
            f"<p>Image check ({_e(', '.join(check.scanners))}): {check.total_before} → "
            f"{check.total_after} findings in the rebuilt image.</p>"
        )
    out += [f'<p class="warn">{_e(w)}</p>' for w in outcome.warnings]
    tools = ", ".join(f"{k} {v}" for k, v in sorted(report.tool_versions.items()))
    out.append(f'<p class="note">Run {_e(report.run_id)}{" · " + _e(tools) if tools else ""}</p>')
    return out


def _overview_fix(rows: list[FixRow]) -> list[str]:
    table = []
    for i, r in enumerate(rows):
        link = f'<a href="#{_anchor(i)}">{_e(report_label(r.label))}</a>'
        if r.outcome is None:
            table.append([link, "", "", f'<span class="bad">{_e(r.error)}</span>'])
            continue
        report = r.outcome.report
        c = fix_counts(report) if report else None
        table.append(
            [
                link,
                str(c["fixed"]) if c else "",
                str(c["open"] + c["introduced"]) if c else "",
                _pr_html(r.outcome),
            ]
        )
    header = ["Project", "Fixed", "Left", "Result"]
    return ["<h2>Overview</h2>", _table(header, table, {1, 2}, "compact")]


def fix_html(rows: list[FixRow]) -> str:
    body: list[str] = []
    if len(rows) > 1:
        body += _overview_fix(rows)
    for i, r in enumerate(rows):
        if r.outcome is None:
            body += [
                _project_heading(i, report_label(r.label), "failed"),
                f'<p class="bad">{_e(r.error)}</p>',
            ]
        else:
            body += _fix_section(i, report_label(r.label), r.outcome)
    dry = any(r.outcome and r.outcome.dry_run for r in rows)
    title = "PatchLoop fix" + (" (dry run)" if dry else "")
    title += f": {report_label(rows[0].label)}" if len(rows) == 1 else ""
    return _page(title, f"{len(rows)} projects" if len(rows) > 1 else "", body)
