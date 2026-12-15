"""Command-line entry point."""

from __future__ import annotations

import io
import os
import signal
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal, NoReturn

import typer
from rich.console import Console
from rich.table import Table

from patchloop import __version__, doctor, proc
from patchloop.build import BuildError, resolve_build_args
from patchloop.config import BuildConfig, Config, ConfigError, load_config
from patchloop.detect import DetectError
from patchloop.fixers.base import LockError
from patchloop.git_ops import GitError, repo_slug
from patchloop.github import GitHubError
from patchloop.hints import hint_for
from patchloop.images import ImageScanError, parse_scanners
from patchloop.models import ExitCode, Severity
from patchloop.pick import Picker, PickError, package_picker, parse_packages, terminal_picker
from patchloop.progress import Detail, Reporter
from patchloop.report.console import (
    FixRow,
    ScanRow,
    overall_exit_code,
    render_fix,
    render_fix_summary,
    render_scan,
    render_scan_summary,
)
from patchloop.report.html import fix_html, scan_html, write_html
from patchloop.report.sarif import build_sarif, remaining, write_sarif
from patchloop.report.sarif import merge as merge_sarif
from patchloop.report.summary import append_summary, fix_summary, scan_summary
from patchloop.results import (
    ProgressEvent,
    Results,
    Stage,
    fix_results,
    github_context,
    redact_home,
    scan_results,
    to_json,
    write_results,
)
from patchloop.runner import FixError, run_fix
from patchloop.scanner import resolve_imports, run_scan
from patchloop.schedule import (
    ScheduleError,
    check_cron,
    cron_for,
    describe,
    find_target,
    workflow_text,
    write_workflow,
)
from patchloop.sources.base import SourceError
from patchloop.targets import Target, TargetError
from patchloop.targets import select as select_targets
from patchloop.upload import ProgressSender, UploadError, audience_for, send_results
from patchloop.worktree import WorktreeError

app = typer.Typer(
    name="patchloop",
    help="Fix vulnerable dependencies in Python and JavaScript projects: upgrade, test, "
    "rescan, and open one pull request.",
    epilog=(
        "What do you want to do?\n\n"
        "  Check my setup ............. patchloop doctor\n\n"
        "  See what is vulnerable ..... patchloop scan\n\n"
        "  Preview the fixes .......... patchloop fix --dry-run\n\n"
        "  Fix on a local branch ...... patchloop fix --no-push\n\n"
        "  Fix and open a PR .......... patchloop fix\n\n"
        "  Run it every week on GitHub  patchloop schedule\n\n"
        "Run `patchloop COMMAND --help` for a command's options. "
        "Docs: https://ayushsingh012.github.io/PatchLoop/"
    ),
    no_args_is_help=True,
    add_completion=False,
)
console = Console()
err_console = Console(stderr=True)

PathArg = Annotated[
    Path,
    typer.Argument(exists=True, file_okay=False, resolve_path=True, help="Project directory."),
]
PathsArg = Annotated[
    list[Path] | None,
    typer.Argument(
        exists=True,
        file_okay=False,
        resolve_path=True,
        show_default=False,
        help="Project folder(s). Default: this folder.",
    ),
]
AllOpt = Annotated[
    bool,
    typer.Option(
        "--all", help="Every project found in the folder(s), including ones inside projects."
    ),
]
SkipOpt = Annotated[
    list[str] | None,
    typer.Option("--skip", help="Leave out this project folder, e.g. legacy/app. Repeatable."),
]
ImportOpt = Annotated[
    list[Path] | None,
    typer.Option(
        "--import",
        exists=True,
        dir_okay=False,
        help="Trivy or Wiz JSON file to merge in. Repeatable.",
    ),
]
SeverityOpt = Annotated[
    str | None,
    typer.Option("--severity", help="Only these severities, e.g. MEDIUM,HIGH,CRITICAL."),
]
ConfigOpt = Annotated[
    Path | None,
    typer.Option(
        "--config",
        dir_okay=False,
        resolve_path=True,
        help="Config file to use instead of <PATH>/patchloop.yml.",
    ),
]
ImageOpt = Annotated[
    list[str] | None,
    typer.Option("--image", help="Container image to scan (repeatable), e.g. myapp:latest."),
]
ScannerOpt = Annotated[
    str | None,
    typer.Option("--scanner", help="Image scanner: trivy (default), wiz, or trivy,wiz."),
]
PlatformOpt = Annotated[
    str | None,
    typer.Option("--platform", help="Image platform for multi-platform images, e.g. linux/amd64."),
]
BuildOpt = Annotated[
    bool,
    typer.Option("--build", help="Build the image from the Dockerfile and scan it."),
]
DockerfileOpt = Annotated[
    Path | None,
    typer.Option(
        "--dockerfile", help="Dockerfile path, relative to the project (implies --build)."
    ),
]
BuildArgOpt = Annotated[
    list[str] | None,
    typer.Option(
        "--build-arg",
        help="NAME=VALUE or NAME (value from the environment). Never logged. Repeatable.",
    ),
]
HtmlOpt = Annotated[
    Path | None,
    typer.Option("--html", dir_okay=False, help="Write an HTML report to read or share."),
]
SummaryOpt = Annotated[
    Path | None,
    typer.Option(
        "--summary",
        dir_okay=False,
        help="Add a Markdown summary to this file, e.g. $GITHUB_STEP_SUMMARY in GitHub Actions.",
    ),
]
SendResultsOpt = Annotated[
    str | None,
    typer.Option(
        "--send-results",
        metavar="URL",
        help="Send the results (the --json document) to this URL. GitHub Actions only: "
        "proves the origin with the job's OIDC token (needs `permissions: id-token: write`).",
    ),
]
JsonOpt = Annotated[
    Path | None,
    typer.Option("--json", dir_okay=False, help="Write the results as JSON (schema_version 1)."),
]
MinSeverityOpt = Annotated[
    str | None,
    typer.Option(
        "--min-severity",
        help="Lowest severity to include (LOW, MEDIUM, HIGH, CRITICAL). "
        "Overrides severity_threshold in patchloop.yml; the default is HIGH.",
    ),
]


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"patchloop {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """PatchLoop: fix vulnerable dependencies, test, rescan, open one PR."""
    _utf8_output()
    # A kill (SIGTERM) unwinds like Ctrl+C, so the temporary worktree is removed and a
    # running install or test command is stopped with it.
    signal.signal(signal.SIGTERM, _exit_on_sigterm)


def _utf8_output() -> None:
    """On Windows, output piped to a file or CI log uses the ANSI code page by default,
    which can't print symbols like "→": write UTF-8 there instead of crashing."""
    if sys.platform != "win32":
        return
    for stream in (sys.stdout, sys.stderr):
        if not isinstance(stream, io.TextIOWrapper):
            continue
        if stream.encoding.lower().replace("-", "") != "utf8":
            stream.reconfigure(encoding="utf-8", errors="replace")


def _exit_on_sigterm(signum: int, frame: object) -> NoReturn:
    raise SystemExit(128 + signum)


@app.command(
    "doctor",
    epilog="Run this first on a new machine. Exit code 2 means a required tool is missing.",
)
def doctor_cmd(path: PathArg = Path(), config: ConfigOpt = None) -> None:
    """Check that the tools PatchLoop needs are installed, and how to install any missing."""
    cfg = _load_config_or_exit(path, config)
    results = doctor.run_checks(gh_user=cfg.pr.gh_user)
    table = Table(title="patchloop doctor", show_lines=False)
    table.add_column("Tool")
    table.add_column("Status")
    table.add_column("Version")
    table.add_column("Detail")
    for r in results:
        if r.ok:
            status = "[green]ok[/green]"
        elif r.required:
            status = "[red]missing[/red]"
        else:
            status = "[yellow]optional[/yellow]"
        table.add_row(r.name, status, r.version or "-", r.detail)
    console.print(table)
    if not doctor.all_required_ok(results):
        err_console.print("[red]Some required tools are missing or not ready.[/red]")
        raise typer.Exit(ExitCode.ERROR)


def _fail(message: str | Exception) -> NoReturn:
    err_console.print(f"[red]Error:[/red] {message}", highlight=False)
    hint = hint_for(message) if isinstance(message, Exception) else None
    if hint:
        err_console.print(f"[yellow]Fix:[/yellow] {hint}", highlight=False)
    raise typer.Exit(ExitCode.ERROR)


def _load_config_or_exit(path: Path, file: Path | None = None) -> Config:
    try:
        return load_config(path, file)
    except ConfigError as exc:
        _fail(exc)


def lockfile_uri(lockfile: Path) -> str:
    """The lockfile's path from the repo root (what SARIF viewers expect), else its name."""
    try:
        top = proc.run(["git", "rev-parse", "--show-toplevel"], cwd=lockfile.parent, timeout=30)
    except (proc.ToolNotFoundError, proc.ToolTimeoutError):
        return lockfile.name
    if not top.ok:
        return lockfile.name
    try:
        return lockfile.resolve().relative_to(Path(top.stdout.strip()).resolve()).as_posix()
    except ValueError:
        return lockfile.name


_THRESHOLDS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def with_build(cfg: Config, build: bool, dockerfile: Path | None) -> Config:
    if not build and dockerfile is None:
        return cfg
    spec = cfg.build or BuildConfig()
    if dockerfile is not None:
        spec = spec.model_copy(update={"dockerfile": dockerfile})
    return cfg.model_copy(update={"build": spec})


def _build_args(cfg: Config, cli: list[str] | None) -> dict[str, str]:
    if cfg.build is None:
        if cli:
            _fail("--build-arg needs --build")
        return {}
    try:
        return resolve_build_args(cfg.build.args, cli or [])
    except BuildError as exc:
        _fail(exc)


def with_images(
    cfg: Config, images: list[str] | None, scanner: str | None, platform: str | None
) -> Config:
    update: dict[str, object] = {}
    if images:
        update["images"] = list(dict.fromkeys([*cfg.images, *images]))
    if scanner is not None:
        try:
            update["image_scanners"] = parse_scanners(scanner)
        except ValueError as exc:
            _fail(str(exc))
    if platform is not None:
        update["image_platform"] = platform
    return cfg.model_copy(update=update) if update else cfg


def with_min_severity(cfg: Config, value: str | None) -> Config:
    if value is None:
        return cfg
    name = value.strip().upper()
    if name not in _THRESHOLDS:
        _fail(f"unknown --min-severity '{value}'; use: {', '.join(_THRESHOLDS)}")
    return cfg.model_copy(update={"severity_threshold": name})


def parse_severity_option(value: str | None) -> set[Severity] | None:
    if value is None:
        return None
    wanted: set[Severity] = set()
    for part in value.split(","):
        name = part.strip().upper()
        if not name:
            continue
        try:
            wanted.add(Severity(name))
        except ValueError:
            choices = ", ".join(s.value for s in Severity)
            _fail(f"unknown severity '{part.strip()}'; use: {choices}")
    return wanted or None


_STOPS = (
    ConfigError,
    DetectError,
    SourceError,
    ImageScanError,
    BuildError,
    WorktreeError,
    FixError,
    LockError,
    GitError,
    GitHubError,
)


def _targets(
    paths: list[Path] | None, all_projects: bool, skip: list[str] | None, *, expand: bool
) -> list[Target]:
    try:
        targets = select_targets(
            paths or [Path()], all_projects=all_projects, expand=expand, skip=skip
        )
    except TargetError as exc:
        _fail(exc)
    return targets


def _project_config(path: Path, file: Path | None, min_severity: str | None) -> Config:
    return with_min_severity(load_config(path, file), min_severity)


def _check_send_results(url: str | None) -> None:
    """Fail before the run, not after it, when the results couldn't be sent anyway."""
    if not url:
        return
    try:
        audience_for(url)
    except UploadError as exc:
        _fail(exc)
    if not os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL"):
        if os.environ.get("GITHUB_ACTIONS") == "true":
            _fail(
                "--send-results needs an OIDC token: add `permissions: id-token: write` to "
                "the workflow (or the job)"
            )
        _fail(
            "--send-results only works in GitHub Actions (it proves the origin with the "
            "job's OIDC token)"
        )


def _actions_warning(text: str) -> None:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::warning title=PatchLoop::{text}".replace("\n", " "))


class _Progress:
    """Prints each step of the run, and sends it as a progress event with --send-results."""

    def __init__(self, command: Literal["scan", "fix"], send_to: str | None, many: bool) -> None:
        self.command = command
        self.many = many
        self.sequence = 0
        self.github = github_context()
        self.sender = ProgressSender(send_to) if send_to else None

    def emit(self, project: str | None, stage: Stage, message: str, detail: Detail) -> None:
        self.sequence += 1
        if stage not in ("started", "finished", "failed"):  # those show in the results
            prefix = f"{project}: " if self.many and project else ""
            dots = "" if stage in ("scanned", "planned") else "…"  # results, not actions
            err_console.print(f"[dim]{prefix}{message}{dots}[/dim]", highlight=False)
        if self.sender is None:
            return
        event = ProgressEvent(
            command=self.command,
            patchloop_version=__version__,
            at=datetime.now(UTC),
            sequence=self.sequence,
            github=self.github,
            project=project,
            stage=stage,
            message=message,
            detail=detail,
        )
        self.sender.send(redact_home(event.model_dump_json()))

    def started(self, projects: int) -> None:
        self.emit(None, "started", f"Starting {self.command}", {"projects": projects})

    def reporter(self, project: str | None) -> Reporter:
        def report(stage: Stage, message: str, detail: Detail) -> None:
            self.emit(project, stage, message, detail)

        return report

    def finished(self, project: str | None, exit_code: int, error: str = "") -> None:
        if error:
            self.emit(project, "failed", error, {"exit_code": exit_code})
        else:
            self.emit(project, "finished", "Done", {"exit_code": exit_code})

    def close(self) -> None:
        if self.sender is None:
            return
        self.sender.close()
        if self.sender.error:
            text = f"live progress not sent after {self.sender.sent} event(s): {self.sender.error}"
            err_console.print(f"[yellow]Warning:[/yellow] {text}", highlight=False)
            _actions_warning(text)


def _results_out(results: Results, json_out: Path | None, send_to: str | None) -> None:
    if json_out is not None:
        write_results(results, json_out)
        console.print(f"JSON report: {json_out}")
    if not send_to:
        return
    try:
        send_results(to_json(results), send_to)
    except UploadError as exc:
        err_console.print(f"[yellow]Warning:[/yellow] results not sent: {exc}", highlight=False)
        _actions_warning(f"results not sent: {exc}")
        return
    console.print(f"Results sent to {audience_for(send_to)}")


def _scan_reports(
    rows: list[ScanRow],
    html_out: Path | None,
    summary_out: Path | None,
    json_out: Path | None = None,
    send_to: str | None = None,
) -> None:
    if json_out is not None or send_to:
        _results_out(scan_results(rows), json_out, send_to)
    if html_out is not None:
        write_html(scan_html(rows), html_out)
        console.print(f"HTML report: {html_out}")
    if summary_out is not None:
        append_summary(scan_summary(rows), summary_out)


def _fix_reports(
    rows: list[FixRow],
    html_out: Path | None,
    summary_out: Path | None,
    json_out: Path | None = None,
    send_to: str | None = None,
) -> None:
    if json_out is not None or send_to:
        _results_out(fix_results(rows), json_out, send_to)
    if html_out is not None:
        write_html(fix_html(rows), html_out)
        console.print(f"HTML report: {html_out}")
    if summary_out is not None:
        append_summary(fix_summary(rows), summary_out)


def _can_prompt() -> bool:
    return sys.stdin.isatty()


def _picker(pick: bool, only: str | None = None) -> Picker | None:
    if pick and only is not None:
        _fail("--pick and --only both choose the packages: use one of them")
    if only is not None:
        try:
            return package_picker(parse_packages(only), console)
        except PickError as exc:
            _fail(str(exc))
    if not pick:
        return None
    if not _can_prompt():
        _fail("--pick asks in the terminal, so it can't run in CI or with piped input")
    return terminal_picker(console)


def _scan_many(
    targets: list[Target],
    severity: str | None,
    min_severity: str | None,
    config: Path | None,
    json_out: Path | None,
    sarif_out: Path | None,
    html_out: Path | None,
    summary_out: Path | None,
    send_to: str | None = None,
) -> NoReturn:
    only = parse_severity_option(severity)
    rows: list[ScanRow] = []
    progress = _Progress("scan", send_to, many=True)
    progress.started(len(targets))
    for t in targets:
        progress.emit(t.label, "scanning", f"Scanning {t.label}", {})
        try:
            cfg = _project_config(t.path, config, min_severity)
            result = run_scan(t.path, cfg, only, imports=resolve_imports(t.path, cfg, None))
        except _STOPS as exc:
            rows.append(ScanRow(t.label, error=str(exc)))
            progress.finished(t.label, rows[-1].exit_code, str(exc))
            continue
        rows.append(ScanRow(t.label, result))
        progress.finished(t.label, rows[-1].exit_code)
    progress.close()
    render_scan_summary(rows, console)
    if sarif_out is not None:
        payloads = []
        for r in rows:
            if r.result is not None:
                lock = r.result.project.lockfile
                payloads.append(build_sarif(r.result.shown, lock, lockfile_uri(lock)))
        write_sarif(merge_sarif(payloads), sarif_out)
        console.print(f"SARIF report: {sarif_out}")
    _scan_reports(rows, html_out, summary_out, json_out, send_to)
    raise typer.Exit(overall_exit_code([r.exit_code for r in rows]))


def _fix_many(
    targets: list[Target],
    severity: str | None,
    min_severity: str | None,
    config: Path | None,
    json_out: Path | None,
    sarif_out: Path | None,
    html_out: Path | None,
    summary_out: Path | None,
    *,
    dry_run: bool,
    no_push: bool,
    keep_worktree: bool,
    pick: Picker | None,
    send_to: str | None = None,
) -> NoReturn:
    only = parse_severity_option(severity)
    rows: list[FixRow] = []
    progress = _Progress("fix", send_to, many=True)
    progress.started(len(targets))
    for i, t in enumerate(targets, 1):
        console.rule(f"{t.label}  ({i}/{len(targets)})")
        try:
            cfg = _project_config(t.path, config, min_severity)
            outcome = run_fix(
                t.path, cfg, only, dry_run=dry_run, push_pr=not no_push,
                keep_worktree=keep_worktree, imports=resolve_imports(t.path, cfg, None),
                pick=pick, progress=progress.reporter(t.label),
            )  # fmt: skip
        except _STOPS as exc:
            err_console.print(f"[red]Error:[/red] {exc}", highlight=False)
            hint = hint_for(exc)
            if hint:
                err_console.print(f"[yellow]Fix:[/yellow] {hint}", highlight=False)
            rows.append(FixRow(t.label, error=str(exc)))
            progress.finished(t.label, rows[-1].exit_code, str(exc))
            continue
        render_fix(outcome, console)
        rows.append(FixRow(t.label, outcome))
        progress.finished(t.label, rows[-1].exit_code)
    progress.close()
    console.rule("Summary")
    render_fix_summary(rows, console)
    if sarif_out is not None:
        payloads = []
        for r in rows:
            report = r.outcome.report if r.outcome else None
            if r.outcome is None or report is None or r.outcome.scan is None:
                continue
            every = {f.key: f for f in [*report.findings_after, *report.findings_before]}
            still_open = remaining(list(every.values()), report.results)
            lock = r.outcome.scan.project.lockfile
            statuses = {x.finding_key: x for x in report.results}
            payloads.append(build_sarif(still_open, lock, lockfile_uri(lock), statuses))
        write_sarif(merge_sarif(payloads), sarif_out)
        console.print(f"SARIF report: {sarif_out}")
    _fix_reports(rows, html_out, summary_out, json_out, send_to)
    raise typer.Exit(overall_exit_code([r.exit_code for r in rows]))


@app.command(
    "scan",
    epilog=(
        "Examples:\n\n"
        "  patchloop scan                       HIGH and CRITICAL findings in this folder\n\n"
        "  patchloop scan --min-severity LOW    every finding\n\n"
        "  patchloop scan apps/web --json r.json\n\n"
        "  patchloop scan --html report.html    a page to read in a browser or share\n\n"
        "  patchloop scan --image myapp:latest  also scan a container image\n\n"
        "  patchloop scan                       in a folder of repos: every project in it\n\n"
        "  patchloop scan server client         just these project folders\n\n"
        "Exit code: 0 nothing found, 1 findings, 2 error."
    ),
)
def scan_cmd(
    paths: PathsArg = None,
    all_projects: AllOpt = False,
    skip: SkipOpt = None,
    imports: ImportOpt = None,
    image: ImageOpt = None,
    scanner: ScannerOpt = None,
    platform: PlatformOpt = None,
    build: BuildOpt = False,
    dockerfile: DockerfileOpt = None,
    build_arg: BuildArgOpt = None,
    severity: SeverityOpt = None,
    min_severity: MinSeverityOpt = None,
    config: ConfigOpt = None,
    json_out: JsonOpt = None,
    sarif_out: Annotated[Path | None, typer.Option("--sarif", help="Write a SARIF report.")] = None,
    html_out: HtmlOpt = None,
    summary_out: SummaryOpt = None,
    send_results_to: SendResultsOpt = None,
) -> None:
    """Show which dependencies are vulnerable. Changes nothing."""
    _check_send_results(send_results_to)
    targets = _targets(paths, all_projects, skip, expand=True)
    if len(targets) > 1:
        if imports or image or build or dockerfile or build_arg:
            _fail("--import, --image and --build work on one project at a time")
        _scan_many(
            targets, severity, min_severity, config, json_out, sarif_out, html_out, summary_out,
            send_results_to,
        )  # fmt: skip
    path = targets[0].path
    cfg = with_images(
        with_min_severity(_load_config_or_exit(path, config), min_severity),
        image,
        scanner,
        platform,
    )
    cfg = with_build(cfg, build, dockerfile)
    build_args = _build_args(cfg, build_arg)
    only = parse_severity_option(severity)
    label = targets[0].label
    progress = _Progress("scan", send_results_to, many=False)
    progress.started(1)
    progress.emit(None, "scanning", f"Scanning {label}", {})
    try:
        result = run_scan(
            path, cfg, only, imports=resolve_imports(path, cfg, imports), build_args=build_args
        )
    except (DetectError, SourceError, ImageScanError, BuildError) as exc:
        progress.finished(None, ExitCode.ERROR, str(exc))
        progress.close()
        _scan_reports(
            [ScanRow(label, error=str(exc))], None, None, json_out, send_results_to
        )  # fmt: skip
        _fail(exc)
    progress.finished(None, ExitCode.FINDINGS_REMAIN if result.shown else ExitCode.OK)
    progress.close()
    render_scan(result, console)
    if sarif_out is not None:
        lock = result.project.lockfile
        write_sarif(build_sarif(result.shown, lock, lockfile_uri(lock)), sarif_out)
        console.print(f"SARIF report: {sarif_out}")
    _scan_reports(
        [ScanRow(result.project.root.name, result)], html_out, summary_out, json_out,
        send_results_to,
    )  # fmt: skip
    if result.shown:
        raise typer.Exit(ExitCode.FINDINGS_REMAIN)


@app.command(
    "fix",
    epilog=(
        "Examples:\n\n"
        "  patchloop fix --dry-run   show the planned upgrades; change nothing\n\n"
        "  patchloop fix --no-push   upgrade, test, rescan; commit to a local branch only\n\n"
        "  patchloop fix             the same, then open or update the pull request\n\n"
        "  patchloop fix --pick      choose which vulnerable packages to fix\n\n"
        "  patchloop fix backend     a project in a subfolder (each folder gets its own PR)\n\n"
        "  patchloop fix --all       every project in the folder, one PR each\n\n"
        "  patchloop fix --all --skip legacy   all but some\n\n"
        "Your own checkout is never touched: the work happens in a temporary copy. "
        "Exit code: 0 nothing left to fix, 1 findings remain, 2 error."
    ),
)
def fix_cmd(
    paths: PathsArg = None,
    all_projects: AllOpt = False,
    skip: SkipOpt = None,
    imports: ImportOpt = None,
    image: ImageOpt = None,
    scanner: ScannerOpt = None,
    platform: PlatformOpt = None,
    build: BuildOpt = False,
    dockerfile: DockerfileOpt = None,
    build_arg: BuildArgOpt = None,
    severity: SeverityOpt = None,
    min_severity: MinSeverityOpt = None,
    config: ConfigOpt = None,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Show planned upgrades; change nothing.")
    ] = False,
    no_push: Annotated[
        bool,
        typer.Option("--no-push", help="Commit locally and write the PR body to a file only."),
    ] = False,
    keep_worktree: Annotated[
        bool, typer.Option("--keep-worktree", help="Keep the temporary worktree for inspection.")
    ] = False,
    json_out: JsonOpt = None,
    sarif_out: Annotated[
        Path | None, typer.Option("--sarif", help="Write the findings still open as SARIF.")
    ] = None,
    html_out: HtmlOpt = None,
    summary_out: SummaryOpt = None,
    pick: Annotated[
        bool,
        typer.Option("--pick", "-i", help="Choose in the terminal which packages to fix."),
    ] = False,
    only_packages: Annotated[
        str | None,
        typer.Option(
            "--only",
            metavar="PACKAGES",
            help="Fix only these packages (comma-separated), at any severity unless "
            "--min-severity says otherwise. Like --pick, without asking.",
        ),
    ] = None,
    send_results_to: SendResultsOpt = None,
) -> None:
    """Upgrade vulnerable dependencies, run your tests, rescan, and open one PR."""
    _check_send_results(send_results_to)
    targets = _targets(paths, all_projects, skip, expand=False)
    picker = _picker(pick, only_packages)
    if only_packages is not None and min_severity is None:
        min_severity = "LOW"  # the packages were named: fix them whatever their severity
    if len(targets) > 1:
        if imports or image or build or dockerfile or build_arg:
            _fail("--import, --image and --build work on one project at a time")
        _fix_many(
            targets, severity, min_severity, config, json_out, sarif_out, html_out, summary_out,
            dry_run=dry_run, no_push=no_push, keep_worktree=keep_worktree, pick=picker,
            send_to=send_results_to,
        )  # fmt: skip
    path = targets[0].path
    cfg = with_images(
        with_min_severity(_load_config_or_exit(path, config), min_severity),
        image,
        scanner,
        platform,
    )
    cfg = with_build(cfg, build, dockerfile)
    build_args = _build_args(cfg, build_arg)
    only = parse_severity_option(severity)
    label = targets[0].label
    progress = _Progress("fix", send_results_to, many=False)
    progress.started(1)
    try:
        outcome = run_fix(
            path,
            cfg,
            only,
            dry_run=dry_run,
            push_pr=not no_push,
            keep_worktree=keep_worktree,
            imports=resolve_imports(path, cfg, imports),
            build_args=build_args,
            pick=picker,
            progress=progress.reporter(None),
        )
    except (
        DetectError,
        SourceError,
        ImageScanError,
        BuildError,
        WorktreeError,
        FixError,
        LockError,
        GitError,
        GitHubError,
    ) as exc:
        progress.finished(None, ExitCode.ERROR, str(exc))
        progress.close()
        _fix_reports([FixRow(label, error=str(exc))], None, None, json_out, send_results_to)
        _fail(exc)
    progress.finished(None, int(outcome.exit_code))
    progress.close()
    render_fix(outcome, console)
    report = outcome.report
    if report is not None and sarif_out is not None and outcome.scan is not None:
        every = {f.key: f for f in [*report.findings_after, *report.findings_before]}
        still_open = remaining(list(every.values()), report.results)
        lock = path / outcome.scan.project.lockfile.name
        statuses = {r.finding_key: r for r in report.results}
        write_sarif(build_sarif(still_open, lock, lockfile_uri(lock), statuses), sarif_out)
        console.print(f"SARIF report: {sarif_out}")
    _fix_reports(
        [FixRow(outcome.display_name or path.name, outcome)], html_out, summary_out, json_out,
        send_results_to,
    )  # fmt: skip
    raise typer.Exit(outcome.exit_code)


@app.command(
    "schedule",
    epilog=(
        "Examples:\n\n"
        "  patchloop schedule                         every Monday at 06:00 UTC\n\n"
        "  patchloop schedule --every day --at 22:00\n\n"
        '  patchloop schedule apps/web --cron "0 6 * * 1-5"\n\n'
        "  patchloop schedule --manual                no schedule: only when started by hand\n\n"
        "It only writes the workflow file; commit and push it to start the schedule. Started "
        "by hand, the workflow asks fix or scan, and the lowest severity."
    ),
)
def schedule_cmd(
    path: PathArg = Path(),
    every: Annotated[
        str, typer.Option("--every", help="How often: day, week or month (the 1st).")
    ] = "week",
    day: Annotated[str, typer.Option("--day", help="Weekday for --every week.")] = "mon",
    at: Annotated[str, typer.Option("--at", help="Time of day, HH:MM in UTC.")] = "06:00",
    cron: Annotated[
        str | None, typer.Option("--cron", help="A cron line instead, e.g. '0 6 * * 1' (UTC).")
    ] = None,
    min_severity: MinSeverityOpt = None,
    results_url: Annotated[
        str | None,
        typer.Option(
            "--results-url",
            metavar="URL",
            help="Also send each run's results (and live progress) to this https URL.",
        ),
    ] = None,
    force: Annotated[bool, typer.Option("--force", help="Replace an existing workflow.")] = False,
    manual: Annotated[
        bool,
        typer.Option(
            "--manual",
            help="No schedule: run only when started by hand (Actions tab or the dashboard).",
        ),
    ] = False,
) -> None:
    """Run PatchLoop on a schedule on GitHub's servers (writes a workflow file)."""
    if manual and cron:
        _fail("--manual and --cron don't go together: --manual means no schedule")
    if results_url is not None:
        try:
            audience_for(results_url)
        except UploadError as exc:
            _fail(exc)
    if min_severity is not None:
        try:
            Severity(min_severity.upper())
        except ValueError:
            _fail(f"--min-severity must be LOW, MEDIUM, HIGH or CRITICAL, not '{min_severity}'")
    try:
        line = None if manual else check_cron(cron) if cron else cron_for(every, day, at)
        target = find_target(path)
        written = write_workflow(
            target, workflow_text(line, target.project_rel, min_severity, results_url), force
        )
    except ScheduleError as exc:
        _fail(exc)
    rel = written.relative_to(target.repo_root).as_posix()
    try:
        slug = repo_slug(target.repo_root)
    except GitError:
        slug = "OWNER/REPO"
    when = describe(line) if line else "only when started by hand"
    console.print(f"Wrote {rel}: PatchLoop will run {when}.", highlight=False)
    console.print("\nNext steps:", highlight=False)
    console.print(
        f"1. Commit and push it: git add {rel} && git commit -m 'Run PatchLoop on a schedule'"
        " && git push",
        highlight=False,
    )
    console.print(
        "2. Once per repo, let GitHub Actions open pull requests: Settings > Actions > General"
        " > Workflow permissions > 'Allow GitHub Actions to create and approve pull requests'"
        f"\n   (or: gh api -X PUT repos/{slug}/actions/permissions/workflow"
        " -F can_approve_pull_request_reviews=true)",
        highlight=False,
    )
    console.print(
        f"3. To run it now: gh workflow run {written.name}  (or the Actions tab;"
        " add -f command=scan to only scan, -f severity=MEDIUM for more)",
        highlight=False,
    )
    console.print(
        "Optional: PRs opened with the default token don't start your CI; see the README"
        " ('Run it on a schedule') to pass a token that does.",
        highlight=False,
    )
