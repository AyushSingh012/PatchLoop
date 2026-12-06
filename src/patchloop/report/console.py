"""Human-readable scan output."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from rich.console import Console
from rich.table import Table

from patchloop.models import ExitCode, Finding, FixStatus, Severity
from patchloop.runner import FixOutcome
from patchloop.scanner import ScanResult
from patchloop.versions import is_major_upgrade

_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.UNKNOWN: "dim",
}


def fix_label(f: Finding) -> str:
    if not f.fixed_versions:
        return "none"
    target = f.fixed_versions[0]
    if is_major_upgrade(f.installed_version, target):
        return f"{target} (major)"
    return target


def kind_label(f: Finding) -> str:
    if not f.in_lockfile:
        return {"os": "os package", "PyPI": "not in lockfile"}.get(f.ecosystem, "image only")
    if f.fixed_in_source:
        return "fixed in lockfile"
    kind = "direct" if f.is_direct else "transitive"
    return f"{kind}, dev" if f.dev_only else kind


def exploit_label(f: Finding) -> str:
    parts = ["[bold red]KEV[/]"] if f.in_kev else []
    if f.epss is not None and f.epss >= 0.001:
        parts.append(f"EPSS {f.epss:.1%}")
    return " · ".join(parts)


def found_by(f: Finding) -> str:
    return ", ".join(dict.fromkeys(h.tool.removesuffix("-scanner") for h in f.sources))


def via_label(f: Finding) -> str:
    """For transitive packages: the shortest chain of parents, without the project itself."""
    if f.is_direct or not f.dependency_paths:
        return ""
    return " → ".join(f.dependency_paths[0][1:-1])


def render_scan(result: ScanResult, console: Console) -> None:
    rel = result.project.lockfile.name
    console.print(
        f"[bold]{result.project.root.name}[/bold] · {result.project.manager} · {rel}"
        + (f" · {result.project.commit_sha[:8]}" if result.project.commit_sha else "")
    )
    if result.shown:
        table = Table(show_lines=False, header_style="bold")
        for col in ("Severity", "Package", "Installed", "Advisory", "Fixed in", "Type"):
            table.add_column(col, no_wrap=True)
        show_via = any(via_label(f) for f in result.shown)
        if show_via:
            table.add_column("Via", overflow="fold", min_width=8)
        show_exploit = any(exploit_label(f) for f in result.shown)
        if show_exploit:
            table.add_column("Exploit", no_wrap=True)
        if result.imports:
            table.add_column("Found by", overflow="fold")
        for f in result.shown:
            row = [
                f"[{_STYLE[f.severity]}]{f.severity.value}[/]",
                f.package,
                f.installed_version,
                f.advisory_id,
                fix_label(f),
                kind_label(f),
            ]
            extra = [via_label(f)] if show_via else []
            if show_exploit:
                extra.append(exploit_label(f))
            if result.imports:
                extra.append(found_by(f))
            table.add_row(*row, *extra)
        console.print(table)

    counts = Counter(f.severity for f in result.shown)
    parts = [f"{counts[s]} {s.value.lower()}" for s in reversed(Severity) if counts[s]]
    packages = len({f.package for f in result.shown})

    def plural(n: int, word: str) -> str:
        return f"{n} {word}" + ("" if n == 1 else "s")

    summary = (
        f"{plural(len(result.shown), 'finding')} in {plural(packages, 'package')}"
        + (f" ({', '.join(parts)})" if parts else "")
        if result.shown
        else "No findings at or above the threshold."
    )
    extras = []
    if result.ignored:
        extras.append(f"{len(result.ignored)} ignored by config")
    if result.below_threshold:
        extras.append(f"{len(result.below_threshold)} below threshold")
    console.print(summary + (f" · {' · '.join(extras)}" if extras else ""))
    for rule in result.expired_rules:
        console.print(
            f"[yellow]Ignore rule for {rule.id} expired on {rule.expires}; "
            "it no longer hides that finding.[/yellow]"
        )
    for warning in result.warnings:
        console.print(f"[yellow]Warning: {warning}[/yellow]")
    console.print(f"[dim]Raw scanner output: {result.raw_dir}[/dim]")


_STATUS_STYLE = {
    FixStatus.FIXED_AND_VALIDATED: "green",
    FixStatus.FIXED_NOT_TESTED: "green",
    FixStatus.FIXED_BUT_TESTS_FAILED: "red",
    FixStatus.STILL_PRESENT: "red",
    FixStatus.NO_SAFE_FIX: "yellow",
    FixStatus.FIXED_IN_SOURCE: "cyan",
    FixStatus.OUT_OF_SCOPE: "cyan",
    FixStatus.INTRODUCED: "bold red",
    FixStatus.SKIPPED: "dim",
    FixStatus.ERROR: "bold red",
}


def render_plan(outcome: FixOutcome, console: Console) -> None:
    plan = outcome.plan
    if plan is None:
        return
    for warning in plan.warnings:
        console.print(f"[yellow]{warning}[/yellow]")
    resolvable = {u.package: u for u in outcome.resolvable}
    if plan.upgrades:
        table = Table(title="Planned upgrades", header_style="bold", title_justify="left")
        for col in ("Package", "From", "To", "How", "Fixes", "Left", "Resolves"):
            table.add_column(col, no_wrap=col != "Resolves", overflow="fold")
        for u in plan.upgrades:
            r = resolvable.get(u.package)
            how: str = r.method if r else u.method
            if r and r.parents:
                how += f" ({', '.join(r.parents)})"
            table.add_row(
                u.package,
                u.from_version,
                u.to_version,
                how,
                str(len(u.finding_keys)),
                str(len(u.unfixed_keys)) if u.unfixed_keys else "",
                "[green]yes[/green]"
                if r
                else f"[red]no[/red]: {outcome.blocked.get(u.package, '')}",
            )
        console.print(table)
    else:
        console.print("No upgrades to make.")
    if plan.no_fix:
        console.print(f"{len(plan.no_fix)} findings have no safe fix (details in the full run).")


def render_fix(outcome: FixOutcome, console: Console) -> None:
    scan = outcome.scan
    if scan is not None:
        console.print(
            f"[bold]{outcome.display_name or scan.project.root.name}[/bold] · "
            f"{scan.project.manager} · "
            f"worktree of {outcome.ref} @ {(scan.project.commit_sha or '')[:8]}"
        )
    if outcome.dry_run or outcome.report is None:
        render_plan(outcome, console)
        console.print("[dim]Dry run: nothing was tested or changed.[/dim]")
        return
    report = outcome.report
    by_key = {f.key: f for f in [*report.findings_before, *report.findings_after]}
    table = Table(header_style="bold")
    for col in ("Status", "Package", "Advisory", "Change", "Note"):
        table.add_column(col, no_wrap=col in ("Status", "Package", "Advisory"), overflow="fold")
    order = list(FixStatus)
    shown = [r for r in report.results if r.status is not FixStatus.SKIPPED]
    shown.sort(key=lambda r: (order.index(r.status), by_key[r.finding_key].package))
    for r in shown:
        f = by_key[r.finding_key]
        change = f"{r.upgrade.from_version} → {r.upgrade.to_version}" if r.upgrade else ""
        table.add_row(
            f"[{_STATUS_STYLE[r.status]}]{r.status.value}[/]",
            f.package,
            f.advisory_id,
            change,
            r.note,
        )
    console.print(table)
    counts = Counter(r.status for r in report.results)
    console.print(" · ".join(f"{n} {s.value}" for s, n in counts.items()))
    for pkg, changes in outcome.manifest_changes.items():
        for file, old, new in changes:
            console.print(f"{file} ({pkg}): {old} → {new}")
    if outcome.changed:
        console.print(f"Changed files: {', '.join(outcome.changed)}")
    check = outcome.image_check
    if check is not None:
        console.print(
            f"Image check ({', '.join(check.scanners)}): {check.total_before} → "
            f"{check.total_after} findings in the rebuilt image; {len(check.gone)} gone"
        )
    console.print(f"Test runs after the baseline: {outcome.test_runs}")
    if outcome.worktree_path:
        console.print(f"Worktree kept at {outcome.worktree_path}")
    render_publish(outcome, console)
    console.print(f"[dim]Run folder: {outcome.run_dir}[/dim]")


def render_publish(outcome: FixOutcome, console: Console) -> None:
    sha = (outcome.commit_sha or "")[:8]
    pr = outcome.pr
    if outcome.pr_action == "created" and pr:
        console.print(f"[green]Opened PR #{pr.number}[/green]: {pr.url}")
    elif outcome.pr_action == "updated" and pr:
        console.print(f"[green]Updated PR #{pr.number}[/green] ({sha} pushed): {pr.url}")
    elif outcome.pr_action == "unchanged" and pr:
        console.print(
            f"PR #{pr.number} already has these exact changes; description refreshed: {pr.url}"
        )
    elif outcome.pr_action == "local":
        console.print(
            f"--no-push: committed {sha} on local branch '{outcome.branch}'; nothing pushed."
        )
        console.print(f"PR title: {outcome.pr_title}")
        console.print(f"PR body: {outcome.body_path}")
    if outcome.pr_note:
        console.print(f"[yellow]{outcome.pr_note}[/yellow]")
    for warning in outcome.warnings:
        console.print(f"[yellow]Warning: {warning}[/yellow]")


# --- several projects in one run ---------------------------------------------------------


@dataclass
class ScanRow:
    label: str
    result: ScanResult | None = None
    error: str = ""

    @property
    def exit_code(self) -> int:
        if self.error:
            return ExitCode.ERROR
        return ExitCode.FINDINGS_REMAIN if self.result and self.result.shown else ExitCode.OK


@dataclass
class FixRow:
    label: str
    outcome: FixOutcome | None = None
    error: str = ""

    @property
    def exit_code(self) -> int:
        if self.error or self.outcome is None:
            return ExitCode.ERROR
        return int(self.outcome.exit_code)


def overall_exit_code(codes: list[int]) -> int:
    """2 if any project failed, else 1 if findings remain anywhere, else 0."""
    for code in (ExitCode.ERROR, ExitCode.FINDINGS_REMAIN):
        if code in codes:
            return int(code)
    return int(ExitCode.OK)


def _short(text: str, limit: int = 90) -> str:
    line = text.strip().splitlines()[0] if text.strip() else ""
    return line if len(line) <= limit else line[: limit - 1] + "…"


def render_scan_summary(rows: list[ScanRow], console: Console) -> None:
    table = Table(title=f"{len(rows)} projects", header_style="bold", title_justify="left")
    table.add_column("Project", overflow="fold")
    table.add_column("Type")
    for name in ("Findings", "Critical", "High", "Medium", "Low"):
        table.add_column(name, justify="right")
    table.add_column("Note", overflow="fold")
    for row in rows:
        if row.result is None:
            table.add_row(row.label, "", "", "", "", "", "", f"[red]{_short(row.error)}[/red]")
            continue
        shown = row.result.shown
        counts = Counter(f.severity for f in shown)
        cells = [
            str(counts.get(s, 0) or "")
            for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
        ]
        table.add_row(
            row.label,
            row.result.project.manager,
            str(len(shown)),
            *cells,
            "" if shown else "[green]clean[/green]",
        )
    console.print(table)
    with_findings = sum(1 for r in rows if r.result and r.result.shown)
    errors = sum(1 for r in rows if r.error)
    console.print(
        f"{with_findings} with findings · {len(rows) - with_findings - errors} clean"
        + (f" · {errors} failed" if errors else "")
    )
    console.print("[dim]Details for one project: patchloop scan <folder>[/dim]")


def _fix_result(outcome: FixOutcome) -> str:
    if outcome.dry_run or outcome.report is None:
        return f"dry run: {len(outcome.resolvable)} upgrade(s) planned"
    pr = outcome.pr
    if outcome.pr_action in ("created", "updated", "unchanged") and pr is not None:
        word = {"created": "opened", "updated": "updated", "unchanged": "already up to date"}
        return f"PR #{pr.number} {word[outcome.pr_action]}: {pr.url}"
    if outcome.pr_action == "local":
        return f"local branch {outcome.branch}"
    return _short(outcome.pr_note) or "nothing to change"


def render_fix_summary(rows: list[FixRow], console: Console) -> None:
    table = Table(title=f"{len(rows)} projects", header_style="bold", title_justify="left")
    table.add_column("Project", overflow="fold")
    table.add_column("Fixed", justify="right")
    table.add_column("Left", justify="right")
    table.add_column("Result", overflow="fold")
    for row in rows:
        if row.outcome is None:
            table.add_row(row.label, "", "", f"[red]{_short(row.error)}[/red]")
            continue
        report = row.outcome.report
        results = report.results if report else []
        fixed = sum(1 for r in results if r.status.counts_as_fixed)
        left = sum(
            1 for r in results if not r.status.counts_as_fixed and r.status is not FixStatus.SKIPPED
        )
        table.add_row(
            row.label,
            str(fixed) if report else "",
            str(left) if report else "",
            _fix_result(row.outcome),
        )
    console.print(table)
