"""The results document: one stable, versioned JSON format for ``--json`` and uploads.

Every ``scan`` and ``fix`` run, with one project or many, produces the same envelope::

    {"schema_version": 1, "kind": "scan" | "fix", "projects": [...], ...}

Versioning: adding an optional field keeps ``schema_version`` at 1, so readers must ignore
fields they don't know. Removing, renaming or changing the meaning of a field raises it.
``schema/results-v1.schema.json`` is generated from these models (``make schema``) and a
test fails if the two drift apart, so every change to the format is deliberate.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path, PurePath
from typing import TYPE_CHECKING, Any, Literal

from pydantic import Field

from patchloop import __version__
from patchloop.models import (
    Finding,
    Manager,
    RunReport,
    Upgrade,
    ValidationResult,
    _Model,
)

if TYPE_CHECKING:
    from patchloop.report.console import FixRow, ScanRow
    from patchloop.runner import FixOutcome
    from patchloop.scanner import ScanResult

SCHEMA_VERSION: Literal[1] = 1
SCHEMA_FILE = "results-v1.schema.json"
PROGRESS_SCHEMA_FILE = "progress-v1.schema.json"


class GitHubContext(_Model):
    """Where the run happened, when it ran in GitHub Actions (from the runner's variables)."""

    server_url: str | None = None
    repository: str | None = None
    """owner/name."""
    repository_id: str | None = None
    run_id: str | None = None
    run_attempt: str | None = None
    workflow: str | None = None
    ref: str | None = None
    sha: str | None = None


class IgnoredFinding(_Model):
    finding_key: str
    rule: str
    """The advisory ID in the ``ignore`` rule that matched."""
    reason: str


class ScanSection(_Model):
    findings: list[Finding] = Field(default_factory=list)
    """At or above the severity threshold and not ignored, most severe first."""
    below_threshold: list[Finding] = Field(default_factory=list)
    ignored: list[IgnoredFinding] = Field(default_factory=list)
    not_picked: list[str] = Field(default_factory=list)
    """``fix --pick``: keys of findings left out of this run."""
    expired_ignore_rules: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class Plan(_Model):
    upgrades: list[Upgrade] = Field(default_factory=list)
    """Upgrades that resolve; ``fix`` tries these."""
    blocked: dict[str, str] = Field(default_factory=dict)
    """package -> why its upgrade can't be applied."""
    no_fix: dict[str, str] = Field(default_factory=dict)
    """finding key -> why no fix is possible."""


class PullRequestInfo(_Model):
    action: Literal["created", "updated", "unchanged", "local", "none"]
    """``local``: committed to a local branch only (``--no-push``)."""
    url: str | None = None
    number: int | None = None
    branch: str = ""
    title: str = ""
    commit_sha: str | None = None


class FixSection(_Model):
    dry_run: bool = False
    plan: Plan | None = None
    report: RunReport | None = None
    """What happened to each finding; None for a dry run."""
    pull_request: PullRequestInfo | None = None
    changed_files: list[str] = Field(default_factory=list)
    test_runs: int = 0
    warnings: list[str] = Field(default_factory=list)


class ProjectResult(_Model):
    label: str
    """The project as named on the command line (a folder path), or the folder's name."""
    manager: Manager | None = None
    lockfile: str | None = None
    """File name, relative to the project folder."""
    run_id: str | None = None
    commit_sha: str | None = None
    exit_code: int
    error: str | None = None
    """Why this project stopped; the other fields may then be empty."""
    tool_versions: dict[str, str] = Field(default_factory=dict)
    scan: ScanSection | None = None
    """The scan; for ``fix``, the scan before any change."""
    fix: FixSection | None = None


class Results(_Model):
    schema_version: Literal[1] = SCHEMA_VERSION
    kind: Literal["scan", "fix"]
    patchloop_version: str
    generated_at: datetime
    exit_code: int
    """0: nothing at or above the threshold remains; 1: findings remain; 2: a project failed."""
    github: GitHubContext | None = None
    projects: list[ProjectResult]


def github_context(env: Mapping[str, str] | None = None) -> GitHubContext | None:
    env = os.environ if env is None else env
    if env.get("GITHUB_ACTIONS") != "true":
        return None
    return GitHubContext(
        server_url=env.get("GITHUB_SERVER_URL"),
        repository=env.get("GITHUB_REPOSITORY"),
        repository_id=env.get("GITHUB_REPOSITORY_ID"),
        run_id=env.get("GITHUB_RUN_ID"),
        run_attempt=env.get("GITHUB_RUN_ATTEMPT"),
        workflow=env.get("GITHUB_WORKFLOW"),
        ref=env.get("GITHUB_REF"),
        sha=env.get("GITHUB_SHA"),
    )


def _scan_section(result: ScanResult) -> ScanSection:
    return ScanSection(
        findings=result.shown,
        below_threshold=result.below_threshold,
        ignored=[
            IgnoredFinding(finding_key=f.key, rule=r.id, reason=r.reason) for f, r in result.ignored
        ],
        not_picked=[f.key for f in result.not_picked],
        expired_ignore_rules=[r.id for r in result.expired_rules],
        warnings=result.warnings,
    )


def _relative_log(v: ValidationResult | None, run_dir: Path | None) -> ValidationResult | None:
    """Log paths relative to the run folder: the absolute path is local and says nothing
    to a reader elsewhere."""
    if v is None or v.log_path is None:
        return v
    log = Path(v.log_path)
    try:
        rel = log.relative_to(run_dir).as_posix() if run_dir else log.name
    except ValueError:
        rel = log.name
    return v.model_copy(update={"log_path": rel})


def _fix_section(outcome: FixOutcome) -> FixSection:
    report = outcome.report
    if report is not None:
        report = report.model_copy(
            update={
                "baseline": _relative_log(report.baseline, outcome.run_dir),
                "final": _relative_log(report.final, outcome.run_dir),
            }
        )
    plan = None
    if outcome.plan is not None:
        plan = Plan(
            upgrades=outcome.resolvable, blocked=outcome.blocked, no_fix=outcome.plan.no_fix
        )
    pr = None
    if outcome.pr_action != "none" or outcome.pr is not None:
        pr = PullRequestInfo.model_validate(
            {
                "action": outcome.pr_action,
                "url": outcome.pr.url if outcome.pr else None,
                "number": outcome.pr.number if outcome.pr else None,
                "branch": outcome.branch,
                "title": outcome.pr_title,
                "commit_sha": outcome.commit_sha,
            }
        )
    return FixSection(
        dry_run=outcome.dry_run,
        plan=plan,
        report=report,
        pull_request=pr,
        changed_files=outcome.changed,
        test_runs=outcome.test_runs,
        warnings=outcome.warnings,
    )


def _project_from_scan(
    label: str, result: ScanResult | None, exit_code: int, error: str
) -> ProjectResult:
    if result is None:
        return ProjectResult(label=label, exit_code=exit_code, error=error or None)
    return ProjectResult(
        label=label,
        manager=result.project.manager,
        lockfile=result.project.lockfile.name,
        run_id=result.run_id,
        commit_sha=result.project.commit_sha,
        exit_code=exit_code,
        error=error or None,
        tool_versions=result.tool_versions,
        scan=_scan_section(result),
    )


def scan_results(rows: list[ScanRow], *, env: Mapping[str, str] | None = None) -> Results:
    from patchloop.report.console import overall_exit_code

    projects = [_project_from_scan(r.label, r.result, r.exit_code, r.error) for r in rows]
    return Results(
        kind="scan",
        patchloop_version=__version__,
        generated_at=datetime.now(UTC),
        exit_code=overall_exit_code([p.exit_code for p in projects]),
        github=github_context(env),
        projects=projects,
    )


def fix_results(rows: list[FixRow], *, env: Mapping[str, str] | None = None) -> Results:
    from patchloop.report.console import overall_exit_code

    projects = []
    for r in rows:
        outcome = r.outcome
        p = _project_from_scan(r.label, outcome.scan if outcome else None, r.exit_code, r.error)
        if outcome is not None:
            update: dict[str, Any] = {"fix": _fix_section(outcome)}
            if outcome.report is not None:
                update["run_id"] = outcome.report.run_id
                update["commit_sha"] = outcome.report.commit_sha
                update["tool_versions"] = outcome.report.tool_versions or p.tool_versions
            p = p.model_copy(update=update)
        projects.append(p)
    return Results(
        kind="fix",
        patchloop_version=__version__,
        generated_at=datetime.now(UTC),
        exit_code=overall_exit_code([p.exit_code for p in projects]),
        github=github_context(env),
        projects=projects,
    )


def to_json(results: Results, *, home: PurePath | None = None) -> str:
    """The document as JSON text, with the home folder written as ``~`` so local paths
    (in warnings and error messages) don't carry the user name."""
    return redact_home(results.model_dump_json(indent=2), home) + "\n"


def redact_home(json_text: str, home: PurePath | None = None) -> str:
    """Write the home folder as ``~`` inside JSON text."""
    home = home if home is not None else Path.home()
    # Both spellings: Windows paths appear as C:\Users\x and as C:/Users/x.
    for form in sorted({str(home), home.as_posix()}, key=len, reverse=True):
        if len(form) > 1:
            json_text = json_text.replace(json.dumps(form)[1:-1], "~")
    return json_text


def write_results(results: Results, path: Path) -> None:
    path.write_text(to_json(results), encoding="utf-8")


Stage = Literal[
    "started", "scanning", "scanned", "planned", "testing", "rescanning", "publishing",
    "finished", "failed",
]  # fmt: skip
"""Where a run is. ``started``: the run, before any project. ``finished`` / ``failed``: one
project. The results document, sent last, marks the end of the run."""


class ProgressEvent(_Model):
    """One step of a run, sent while it happens (``--send-results``) so a dashboard can show
    live progress. Same versioning rules as :class:`Results`."""

    schema_version: Literal[1] = SCHEMA_VERSION
    kind: Literal["progress"] = "progress"
    command: Literal["scan", "fix"]
    patchloop_version: str
    at: datetime
    sequence: int
    """1, 2, 3… within the run, so a receiver can order events and spot gaps."""
    github: GitHubContext | None = None
    project: str | None = None
    """The project's label, as in the results' ``projects[].label``. None for ``started``,
    and in a run with one project (there is only one to match)."""
    stage: Stage
    message: str
    """The step in plain words, as the terminal shows it."""
    detail: dict[str, int | str] = Field(default_factory=dict)
    """Numbers for a progress bar, e.g. ``{"findings": 4}``, ``{"attempt": 2, "upgrades": 3}``."""


def _schema(model: type[_Model], file: str) -> dict[str, Any]:
    schema = model.model_json_schema()
    schema["$id"] = f"https://raw.githubusercontent.com/AyushSingh012/PatchLoop/main/schema/{file}"
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    return schema


def json_schema() -> dict[str, Any]:
    return _schema(Results, SCHEMA_FILE)


def schema_text() -> str:
    return json.dumps(json_schema(), indent=2, sort_keys=True) + "\n"


def progress_schema_text() -> str:
    return json.dumps(_schema(ProgressEvent, PROGRESS_SCHEMA_FILE), indent=2, sort_keys=True) + "\n"
