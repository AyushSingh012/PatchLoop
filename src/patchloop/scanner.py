"""The `scan` pipeline: detect -> collect -> merge -> annotate -> filter."""

from __future__ import annotations

import os
import sys
import uuid
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from patchloop import pipreqs
from patchloop.build import BuildSpec, build_image, remove_image
from patchloop.config import Config, IgnoreRule
from patchloop.detect import detect_project
from patchloop.enrich import enrich
from patchloop.files import remove_tree
from patchloop.images import leak_warning, scan_images
from patchloop.lockgraph import load_graph, project_lock_versions
from patchloop.models import Finding, Project, Severity, ecosystem_of
from patchloop.prioritize import always_fix, gate_severity, sort_key
from patchloop.proc import Runner
from patchloop.sources.imports import load_import
from patchloop.sources.merge import annotate, merge_findings
from patchloop.sources.osv import OsvSource


def cache_dir() -> Path:
    """XDG_CACHE_HOME, else %LOCALAPPDATA% on Windows, else ~/.cache."""
    base = os.environ.get("XDG_CACHE_HOME")
    if not base and sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA")
    return (Path(base) if base else Path.home() / ".cache") / "patchloop"


def osv_db_dir() -> Path:
    """Where the local OSV database lives (PATCHLOOP_OSV_DB overrides; the tests share one)."""
    override = os.environ.get("PATCHLOOP_OSV_DB")
    return Path(override) if override else cache_dir() / "osv-db"


def new_run_id(now: datetime | None = None) -> str:
    stamp = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{uuid.uuid4().hex[:6]}"


KEEP_RUNS = timedelta(days=7)


def prune_runs(now: datetime | None = None) -> None:
    """Delete run folders (logs, reports, raw scanner output) older than KEEP_RUNS."""
    now = now or datetime.now(UTC)
    runs = cache_dir() / "runs"
    if not runs.is_dir():
        return
    for run in runs.iterdir():
        try:
            started = datetime.strptime(run.name[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        except ValueError:
            continue  # not a run folder PatchLoop made
        if now - started > KEEP_RUNS:
            remove_tree(run)


@dataclass
class ScanResult:
    project: Project
    run_id: str
    raw_dir: Path
    findings: list[Finding]
    """Every merged finding, sorted most severe first."""
    shown: list[Finding] = field(default_factory=list)
    """Findings at or above the threshold and not ignored."""
    ignored: list[tuple[Finding, IgnoreRule]] = field(default_factory=list)
    below_threshold: list[Finding] = field(default_factory=list)
    expired_rules: list[IgnoreRule] = field(default_factory=list)
    tool_versions: dict[str, str] = field(default_factory=dict)
    imports: list[Path] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    not_picked: list[Finding] = field(default_factory=list)
    """`fix --pick`: findings at or above the threshold left out of this run."""


def _matching_rule(f: Finding, rules: list[IgnoreRule]) -> IgnoreRule | None:
    ids = set(f.aliases)
    return next((r for r in rules if r.id in ids), None)


def apply_filters(
    result: ScanResult,
    cfg: Config,
    only: set[Severity] | None = None,
    today: date | None = None,
) -> None:
    today = today or date.today()
    active = [r for r in cfg.ignore if not r.is_expired(today)]
    result.expired_rules = [r for r in cfg.ignore if r.is_expired(today)]
    for f in result.findings:
        rule = _matching_rule(f, active)
        if rule is not None:
            result.ignored.append((f, rule))
        elif not always_fix(f) and (
            (only is not None and gate_severity(f) not in only and f.severity not in only)
            or (only is None and gate_severity(f).rank < cfg.threshold.rank)
        ):
            result.below_threshold.append(f)
        else:
            result.shown.append(f)


def run_scan(
    path: Path,
    cfg: Config,
    only: set[Severity] | None = None,
    run: Runner | None = None,
    today: date | None = None,
    imports: list[Path] | None = None,
    build_args: dict[str, str] | None = None,
) -> ScanResult:
    project = detect_project(path, base_branch=cfg.pr.base_branch)
    prune_runs()
    run_id = new_run_id()
    raw = cache_dir() / "runs" / run_id
    all_imports = [*(imports or []), *image_reports(cfg, raw / "images")]
    tag = f"patchloop-{run_id.lower()}:scan"
    built = False
    build_warnings: list[str] = []
    try:
        if cfg.build is not None:
            spec = BuildSpec(
                project.root / cfg.build.dockerfile, project.root / cfg.build.context,
                build_args or {},
            )  # fmt: skip
            build_image(spec, tag, raw / "logs" / "build.log")
            built = True
            scans = scan_images(
                [tag], list(cfg.image_scanners), raw / "images", cfg.image_platform,
                build_args or {},
            )  # fmt: skip
            all_imports += [s.report for s in scans]
            leaked = {n for s in scans for n in s.leaked}
            if leaked:
                build_warnings.append(leak_warning(leaked))
        result = scan_project(project, cfg, run_id, raw, only, run, today, imports=all_imports)
        result.warnings += build_warnings
        return result
    finally:
        if built:
            remove_image(tag)


def image_reports(cfg: Config, out_dir: Path) -> list[Path]:
    """Scan ``cfg.images`` with each of ``cfg.image_scanners``; return the reports."""
    if not cfg.images:
        return []
    scans = scan_images(cfg.images, list(cfg.image_scanners), out_dir, cfg.image_platform)
    return [s.report for s in scans]


def resolve_imports(project_root: Path, cfg: Config, extra: list[Path] | None) -> list[Path]:
    """``imports:`` from patchloop.yml (relative to the project) plus --import files."""
    paths = [p if p.is_absolute() else project_root / p for p in cfg.imports]
    paths += [p.resolve() for p in extra or []]
    return list(dict.fromkeys(p.resolve() for p in paths))


def scan_project(
    project: Project,
    cfg: Config,
    run_id: str,
    raw_dir: Path,
    only: set[Severity] | None = None,
    run: Runner | None = None,
    today: date | None = None,
    *,
    imports: list[Path] | None = None,
) -> ScanResult:
    """Collect, merge, annotate and filter findings for an already-detected project."""
    # Imported reports are read first: a bad file fails at once, not after a scan.
    imported: list[Finding] = []
    warnings: list[str] = []
    imported_versions: dict[str, str] = {}
    if imports:
        lock = project_lock_versions(project)
        lock_ecosystem = ecosystem_of(project.manager)
        for path in imports:
            imp = load_import(path, lock, lock_ecosystem)
            imported += imp.findings
            warnings += imp.warnings
            if imp.tool_version:
                imported_versions[imp.tool] = imp.tool_version
    offline_db = osv_db_dir() if cfg.osv_offline else None
    osv = OsvSource(raw_dir, run=run, offline_db=offline_db)
    scan_file = None
    if project.manager == "pip":
        # No lockfile: scan what a fresh install would get, dependencies of dependencies too.
        resolved = pipreqs.resolve(project.root, pipreqs.files(project.root))
        raw_dir.mkdir(parents=True, exist_ok=True)
        scan_file = raw_dir / "requirements.resolved.txt"
        scan_file.write_text(resolved.text, encoding="utf-8")
    collected = osv.collect(project, scan_file) + imported
    findings = merge_findings(collected)
    if cfg.enrich:
        warnings += enrich(findings, cache_dir() / "enrich")
    findings = annotate(findings, load_graph(project))
    findings.sort(key=sort_key)
    result = ScanResult(
        project=project,
        run_id=run_id,
        raw_dir=raw_dir,
        findings=findings,
        imports=list(imports or []),
        warnings=warnings,
    )
    result.tool_versions.update(imported_versions)
    version = next(
        (
            h.tool_version
            for f in findings
            for h in f.sources
            if h.tool == "osv-scanner" and h.tool_version
        ),
        None,
    )
    if version:
        result.tool_versions["osv-scanner"] = version
    apply_filters(result, cfg, only, today)
    return result
