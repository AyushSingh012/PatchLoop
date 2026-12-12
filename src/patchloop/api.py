"""Use PatchLoop from Python code instead of the command line.

    from patchloop import scan, fix

    result = scan("path/to/project", min_severity="MEDIUM")
    for finding in result.shown:
        print(finding.package, finding.installed_version, finding.advisory_id)

    outcome = fix("path/to/project", push=False)      # commit to a local branch only
    print(outcome.exit_code, outcome.report.results if outcome.report else [])

Both take the same settings as ``patchloop.yml`` (as a :class:`Config`, a dict, or read from
the project folder) and return the same models the CLI uses. Nothing is printed.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from patchloop.build import resolve_build_args
from patchloop.config import BuildConfig, Config, load_config
from patchloop.images import parse_scanners
from patchloop.models import Severity
from patchloop.progress import Reporter
from patchloop.runner import FixOutcome, run_fix
from patchloop.scanner import ScanResult, resolve_imports, run_scan


def _config(
    path: Path,
    config: Config | dict[str, Any] | None,
    min_severity: str | None,
    images: list[str] | None,
    scanners: str | None,
    build: bool,
) -> Config:
    if isinstance(config, Config):
        cfg = config
    elif isinstance(config, dict):
        cfg = Config.model_validate(config)
    else:
        cfg = load_config(path)
    update: dict[str, Any] = {}
    if min_severity is not None:
        update["severity_threshold"] = Severity(min_severity.upper()).value
    if images:
        update["images"] = list(dict.fromkeys([*cfg.images, *images]))
    if scanners is not None:
        update["image_scanners"] = parse_scanners(scanners)
    if build and cfg.build is None:
        update["build"] = BuildConfig()
    return cfg.model_copy(update=update) if update else cfg


def _build_args(cfg: Config, given: list[str] | None) -> dict[str, str]:
    if cfg.build is None:
        if given:
            raise ValueError("build_args need build=True (or `build:` in patchloop.yml)")
        return {}
    return resolve_build_args(cfg.build.args, given or [])


def scan(
    path: str | Path = ".",
    *,
    config: Config | dict[str, Any] | None = None,
    min_severity: str | None = None,
    imports: list[str | Path] | None = None,
    images: list[str] | None = None,
    scanners: str | None = None,
    build: bool = False,
    build_args: list[str] | None = None,
) -> ScanResult:
    """Find vulnerable dependencies. Changes nothing in the project."""
    root = Path(path).resolve()
    cfg = _config(root, config, min_severity, images, scanners, build)
    args = _build_args(cfg, build_args)
    extra = [Path(p) for p in imports or []]
    return run_scan(root, cfg, imports=resolve_imports(root, cfg, extra), build_args=args)


def fix(
    path: str | Path = ".",
    *,
    config: Config | dict[str, Any] | None = None,
    min_severity: str | None = None,
    push: bool = True,
    dry_run: bool = False,
    imports: list[str | Path] | None = None,
    images: list[str] | None = None,
    scanners: str | None = None,
    build: bool = False,
    build_args: list[str] | None = None,
    progress: Reporter | None = None,
) -> FixOutcome:
    """Upgrade, test, rescan; then open or update the PR (``push``) or commit locally.

    ``progress(stage, message, detail)`` is called as each step starts."""
    root = Path(path).resolve()
    cfg = _config(root, config, min_severity, images, scanners, build)
    args = _build_args(cfg, build_args)
    extra = [Path(p) for p in imports or []]
    return run_fix(
        root,
        cfg,
        dry_run=dry_run,
        push_pr=push,
        imports=resolve_imports(root, cfg, extra),
        build_args=args,
        progress=progress,
    )


__all__ = ["Config", "FixOutcome", "ScanResult", "fix", "scan"]
