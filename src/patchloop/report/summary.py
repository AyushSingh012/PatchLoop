"""Markdown run summary, for the GitHub Actions job page (`--summary $GITHUB_STEP_SUMMARY`).

It reuses the PR description's sections, so the job page and the PR read the same. Like the
PR body it lists failing tests by name only, never their output.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path, PureWindowsPath

from patchloop.models import FixStatus, RunReport, Severity
from patchloop.pr_body import BodyInput, _advisory, _cell, _plural, _table
from patchloop.pr_body import body as pr_body
from patchloop.report.console import FixRow, ScanRow, fix_label, kind_label, via_label
from patchloop.runner import FixOutcome
from patchloop.scanner import ScanResult

MAX_ROWS = 50
"""Per table: GitHub shows at most 1 MiB of summary per step."""
_SEVERITIES = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)


def report_label(label: str) -> str:
    """A project's name for a report others may read: never a full path from this machine."""
    path = PureWindowsPath(label)  # reads both / and \ separators, on any system
    if label.startswith(("/", "\\", "~")) or path.drive:
        return path.name or label
    return label


def append_summary(text: str, path: Path) -> None:
    """Append, as GitHub expects: several steps (or projects) can write to the same file."""
    with path.open("a", encoding="utf-8") as fh:
        fh.write(text if text.endswith("\n") else text + "\n")


def _severity_counts(counts: Counter[Severity]) -> str:
    parts = [f"{counts[s]} {s.value.lower()}" for s in reversed(Severity) if counts[s]]
    return f" ({', '.join(parts)})" if parts else ""


# --- scan ----------------------------------------------------------------------------------


def _scan_line(result: ScanResult) -> str:
    shown = result.shown
    if shown:
        packages = len({f.package.lower() for f in shown})
        line = (
            f"**{_plural(len(shown), 'finding')}** in {_plural(packages, 'package')}"
            + _severity_counts(Counter(f.severity for f in shown))
        )
    else:
        line = "No findings at or above the threshold."
    extras = []
    if result.ignored:
        extras.append(f"{len(result.ignored)} ignored by config")
    if result.below_threshold:
        extras.append(f"{len(result.below_threshold)} below the threshold")
    return line + (f" · {' · '.join(extras)}" if extras else "")


def _scan_table(result: ScanResult) -> list[str]:
    rows = [
        [
            f.severity.value,
            f"`{f.package}`",
            f.installed_version,
            _advisory(f, with_severity=False),  # severity has its own column
            fix_label(f),
            kind_label(f) + (f" (via {via_label(f)})" if via_label(f) else ""),
        ]
        for f in result.shown
    ]
    header = ["Severity", "Package", "Installed", "Advisory", "Fixed in", "Type"]
    return _table(header, rows, MAX_ROWS) if rows else []


def _scan_details(result: ScanResult) -> list[str]:
    out = [_scan_line(result)]
    table = _scan_table(result)
    if table:
        out += ["", *table]
    out += [f"- {_cell(w)}" for w in result.warnings]
    return out


def scan_summary(rows: list[ScanRow]) -> str:
    if len(rows) == 1 and rows[0].result is not None:
        return "\n".join(
            [
                f"## PatchLoop scan: {_cell(report_label(rows[0].label))}",
                "",
                *_scan_details(rows[0].result),
            ]
        )
    out = [f"## PatchLoop scan: {len(rows)} projects", ""]
    table = []
    for r in rows:
        if r.result is None:
            table.append(
                [f"`{report_label(r.label)}`", "", "", "", "", "", "", f"failed: {r.error}"]
            )
            continue
        counts = Counter(f.severity for f in r.result.shown)
        table.append(
            [
                f"`{report_label(r.label)}`",
                r.result.project.manager,
                str(len(r.result.shown)),
                *(str(counts[s] or "") for s in _SEVERITIES),
                "" if r.result.shown else "clean",
            ]
        )
    header = ["Project", "Type", "Findings", "Critical", "High", "Medium", "Low", "Note"]
    out += _table(header, table, None)
    for r in rows:
        if r.result is not None and r.result.shown:
            out += ["", f"<details><summary>{_cell(report_label(r.label))}</summary>", ""]
            out += [*_scan_details(r.result), "", "</details>"]
    return "\n".join(out)


# --- fix -----------------------------------------------------------------------------------


def fix_counts(report: RunReport) -> dict[str, int]:
    """fixed / open / introduced / skipped, by finding."""
    c = {"fixed": 0, "open": 0, "introduced": 0, "skipped": 0}
    for r in report.results:
        if r.status.counts_as_fixed:
            c["fixed"] += 1
        elif r.status is FixStatus.SKIPPED:
            c["skipped"] += 1
        elif r.status is FixStatus.INTRODUCED:
            c["introduced"] += 1
        else:
            c["open"] += 1
    return c


def pr_line(outcome: FixOutcome) -> str:
    """What happened to the PR, in one line (Markdown)."""
    pr = outcome.pr
    if outcome.dry_run or outcome.report is None:
        return f"Dry run: {_plural(len(outcome.resolvable), 'upgrade')} planned; nothing changed."
    if pr is not None and outcome.pr_action in ("created", "updated", "unchanged"):
        word = {"created": "Opened", "updated": "Updated", "unchanged": "No new changes for"}
        return f"{word[outcome.pr_action]} PR [#{pr.number}]({pr.url})."
    if outcome.pr_action == "local":
        return f"Committed to the local branch `{outcome.branch}`; nothing pushed."
    return _cell(outcome.pr_note) or "Nothing to change."


def _tests_line(report: RunReport, test_runs: int) -> str:
    final = report.final
    if final is None:
        return ""
    if not final.ran:
        return "Tests: turned off, so the upgrades were not tested."
    if final.passed:
        return f"Tests: passed before and after the change ({_plural(test_runs, 'test run')})."
    return "Tests: failed with the upgrades; see *Needs code changes*."


def _plan_table(outcome: FixOutcome) -> list[str]:
    resolvable = {u.package: u for u in outcome.resolvable}
    plan = outcome.plan
    if plan is None or not plan.upgrades:
        return ["No upgrades to make."]
    rows = []
    for u in plan.upgrades:
        ok = u.package in resolvable
        rows.append(
            [
                f"`{u.package}`",
                f"{u.from_version} → {u.to_version}",
                (resolvable[u.package].method if ok else u.method),
                str(len(u.finding_keys)),
                "yes" if ok else f"no: {outcome.blocked.get(u.package, '')}",
            ]
        )
    return _table(["Package", "Change", "How", "Fixes", "Resolves"], rows, MAX_ROWS)


def _fix_details(outcome: FixOutcome) -> list[str]:
    out = [pr_line(outcome)]
    report = outcome.report
    if outcome.dry_run or report is None:
        return [*out, "", *_plan_table(outcome)]
    c = fix_counts(report)
    line = f"Fixed **{c['fixed']}** · still open **{c['open']}**"
    if c["introduced"]:
        line += f" · **{c['introduced']} new** from the upgrades"
    if c["skipped"]:
        line += f" · {c['skipped']} skipped"
    out += ["", line]
    tests = _tests_line(report, outcome.test_runs)
    if tests:
        out.append(tests)
    data = BodyInput(
        report=report,
        base_ref=outcome.ref,
        manifest_changes=outcome.manifest_changes,
        manifest=outcome.manifest,
        project_rel=outcome.display_name,
        image_check=outcome.image_check,
    )
    sections = pr_body(data, max_rows=MAX_ROWS, for_pr=False).strip().splitlines()
    # one level below this summary's own "## PatchLoop fix" heading
    out += ["", *("#" + line if line.startswith("#") else line for line in sections)]
    out += [f"- {_cell(w)}" for w in outcome.warnings]
    return out


def fix_summary(rows: list[FixRow]) -> str:
    if len(rows) == 1 and rows[0].outcome is not None:
        return "\n".join(
            [
                f"## PatchLoop fix: {_cell(report_label(rows[0].label))}",
                "",
                *_fix_details(rows[0].outcome),
            ]
        )
    out = [f"## PatchLoop fix: {len(rows)} projects", ""]
    table = []
    for r in rows:
        if r.outcome is None:
            table.append([f"`{report_label(r.label)}`", "", "", f"failed: {r.error}"])
            continue
        report = r.outcome.report
        c = fix_counts(report) if report else None
        table.append(
            [
                f"`{report_label(r.label)}`",
                str(c["fixed"]) if c else "",
                str(c["open"] + c["introduced"]) if c else "",
                pr_line(r.outcome),
            ]
        )
    out += _table(["Project", "Fixed", "Left", "Result"], table, None)
    for r in rows:
        if r.outcome is not None and (r.outcome.report or r.outcome.dry_run):
            out += ["", f"<details><summary>{_cell(report_label(r.label))}</summary>", ""]
            out += [*_fix_details(r.outcome), "", "</details>"]
    return "\n".join(out)
