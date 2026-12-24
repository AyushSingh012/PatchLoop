"""The `fix` pipeline.

detect -> worktree -> PR-branch check -> scan -> plan -> resolve -> baseline test ->
apply + test + isolate breakers -> changed-files check -> rescan -> classify ->
commit -> push -> open or update the PR (or, with --no-push, a local branch + body file).
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path

from patchloop import pipreqs
from patchloop.build import BuildSpec, ImageCheck, build_image, compare, remove_image
from patchloop.classify import classify, exit_code
from patchloop.config import BuildConfig, Config
from patchloop.detect import detect_project
from patchloop.files import remove_tree
from patchloop.fixers.base import LockError
from patchloop.fixers.js_fix import JsFixer
from patchloop.fixers.pip_fix import PipFixer
from patchloop.fixers.poetry_fix import PoetryFixer
from patchloop.fixers.uv_fix import UvFixer
from patchloop.git_ops import (
    TRAILER,
    BranchState,
    GitError,
    branch_state,
    commit,
    foreign_error,
    has_remote,
    push,
    repo_slug,
    same_change,
    set_local_branch,
)
from patchloop.github import GhCli, GitHubError, PRHost, PullRequest
from patchloop.images import Scanner, leak_warning, scan_images
from patchloop.isolate import isolate_breakers
from patchloop.js import manifest as js_manifest
from patchloop.js.lockfiles import read_lock
from patchloop.js.registry import NpmIndex
from patchloop.lockgraph import load_graph, project_version_sets
from patchloop.models import (
    JS_MANAGERS,
    MANIFEST,
    ExitCode,
    Finding,
    FixResult,
    FixStatus,
    RunReport,
    Severity,
    Upgrade,
    ValidationResult,
    normalize_package,
)
from patchloop.pick import Picker
from patchloop.plan import Plan, build_plan
from patchloop.pr_body import BodyInput, render
from patchloop.progress import Reporter, count, silent
from patchloop.pypi import PyPIIndex, ReleaseIndex
from patchloop.scanner import (
    ScanResult,
    cache_dir,
    image_reports,
    new_run_id,
    prune_runs,
    scan_project,
)
from patchloop.specifiers import allows as pyproject_allows
from patchloop.validate import INSTALL_FAILED, Validator, tool_env
from patchloop.worktree import Worktree, allowed_files, changed_files, worktree


class FixError(Exception):
    """The run cannot continue; nothing is changed (exit code 2)."""


@dataclass
class ImageBuilder:
    """Builds the project's image and scans it; removes every image it built."""

    cfg: BuildConfig
    args: dict[str, str]
    run_id: str
    run_dir: Path
    scanners: list[Scanner]
    platform: str | None = None
    tags: list[str] = field(default_factory=list)
    leaked: set[str] = field(default_factory=set)

    def tag(self, label: str) -> str:
        return f"patchloop-{self.run_id.lower()}:{label}"

    def build_and_scan(self, project_dir: Path, label: str) -> list[Path]:
        tag = self.tag(label)
        spec = BuildSpec(
            project_dir / self.cfg.dockerfile, project_dir / self.cfg.context, self.args
        )
        build_image(spec, tag, self.run_dir / "logs" / f"build-{label}.log")
        self.tags.append(tag)
        scans = scan_images(
            [tag], self.scanners, self.run_dir / "images" / label, self.platform, self.args
        )
        for s in scans:
            self.leaked.update(s.leaked)
        return [s.report for s in scans]

    def image_findings(self, findings: list[Finding], label: str) -> list[Finding]:
        target = f"image:{self.tag(label)}"
        return [f for f in findings if any(h.target == target for h in f.sources)]

    def cleanup(self) -> None:
        for tag in self.tags:
            remove_image(tag)


@dataclass
class FixOutcome:
    exit_code: ExitCode
    report: RunReport | None = None
    plan: Plan | None = None
    resolvable: list[Upgrade] = field(default_factory=list)
    blocked: dict[str, str] = field(default_factory=dict)
    kept: list[Upgrade] = field(default_factory=list)
    scan: ScanResult | None = None
    changed: list[str] = field(default_factory=list)
    manifest_changes: dict[str, list[tuple[str, str, str]]] = field(default_factory=dict)
    """package -> (file, old, new) edits to package.json / pyproject.toml."""
    manifest: str = "pyproject.toml"
    worktree_path: Path | None = None
    ref: str = ""
    run_dir: Path | None = None
    test_runs: int = 0
    dry_run: bool = False
    display_name: str = ""
    branch: str = ""
    pr_action: str = "none"
    """created | updated | unchanged | local | none"""
    pr: PullRequest | None = None
    pr_note: str = ""
    commit_sha: str | None = None
    pr_title: str = ""
    body_path: Path | None = None
    warnings: list[str] = field(default_factory=list)
    image_check: ImageCheck | None = None


def _priority(scan: ScanResult) -> dict[str, int]:
    """Most severe package first, so bisection keeps the important upgrades in context."""
    best: dict[str, int] = {}
    for f in scan.shown:
        name = normalize_package(f.package, f.ecosystem)
        best[name] = max(best.get(name, 0), f.severity.rank)
    return best


def pr_branch(cfg: Config, project_rel: str) -> str:
    """The configured branch; by default one per project folder, so a repo holding several
    projects gets one PR for each."""
    if "branch" in cfg.pr.model_fields_set or not project_rel:
        return cfg.pr.branch
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", project_rel).strip("-.").lower()
    return f"{cfg.pr.branch}-{slug}" if slug else cfg.pr.branch


def run_fix(
    path: Path,
    cfg: Config,
    only: set[Severity] | None = None,
    *,
    dry_run: bool = False,
    push_pr: bool = True,
    keep_worktree: bool = False,
    host: PRHost | None = None,
    index: ReleaseIndex | None = None,
    today: date | None = None,
    imports: list[Path] | None = None,
    build_args: dict[str, str] | None = None,
    pick: Picker | None = None,
    progress: Reporter | None = None,
) -> FixOutcome:
    """Run the loop; then commit and open or update the PR (``push_pr``) or a local branch.

    ``host`` is where the PR lives; by default gh on the repo behind ``origin``. ``pick``
    chooses, after the first scan, which findings this run fixes. ``progress`` hears about
    each step as it starts.
    """
    report = progress or silent
    origin = detect_project(path, base_branch=cfg.pr.base_branch)
    prune_runs()
    run_id = new_run_id()
    run_dir = cache_dir() / "runs" / run_id
    env = tool_env(run_dir)
    started = datetime.now(UTC)

    with worktree(origin.root, cfg.pr.base_branch, run_dir / "worktree", keep_worktree) as wt:
        state: BranchState | None = None
        if not dry_run:
            host, state = _preflight(wt, cfg, push_pr, host)
        # Images are scanned once; the rescan maps the same reports onto the fixed lockfile.
        all_imports = [*(imports or []), *image_reports(cfg, run_dir / "images")]
        builder = None
        if cfg.build is not None:
            builder = ImageBuilder(
                cfg.build, build_args or {}, run_id, run_dir,
                list(cfg.image_scanners), cfg.image_platform,
            )  # fmt: skip
        try:
            outcome = _fix_in_worktree(
                wt, cfg, only, run_id, run_dir, env, started, dry_run, index, today,
                all_imports, builder, pick, report,
            )  # fmt: skip
        finally:
            if builder is not None:
                builder.cleanup()
            for venv in ("venv", "poetry-venvs"):  # the bulk of a run folder; logs stay
                remove_tree(run_dir / venv)
        if builder is not None and builder.leaked:
            outcome.warnings.append(leak_warning(builder.leaked))
        outcome.worktree_path = wt.path if keep_worktree else None
        outcome.ref = wt.ref
        outcome.run_dir = run_dir
        outcome.display_name = wt.project_rel or origin.root.name
        outcome.branch = pr_branch(cfg, wt.project_rel)
        if state is not None:
            _publish(outcome, wt, cfg, state, host if push_pr else None, report)
        return outcome


def _preflight(
    wt: Worktree, cfg: Config, push_pr: bool, host: PRHost | None
) -> tuple[PRHost | None, BranchState]:
    """Before any slow work: can we push, and is the PR branch ours to rebuild?"""
    branch = pr_branch(cfg, wt.project_rel)
    if not push_pr:
        state = branch_state(wt.repo_root, branch, wt.commit_sha, remote=False)
        if state.foreign:
            raise foreign_error(state, "local")
        return None, state
    if not has_remote(wt.repo_root):
        raise GitError("the repo has no 'origin' remote to push to; use --no-push")
    if host is None:
        gh = GhCli(cfg.pr.repo or repo_slug(wt.repo_root), cfg.pr.gh_user)
        gh.check_access()
        host = gh
    state = branch_state(wt.repo_root, branch, wt.commit_sha, remote=True, env=host.push_env())
    if state.foreign:
        raise foreign_error(state, "origin")
    return host, state


def _change_line(u: Upgrade) -> str:
    return f"{u.package} {u.from_version} -> {u.to_version}"


def _commit_message(outcome: FixOutcome, report: RunReport, title: str) -> str:
    by_key = {f.key: f for f in report.findings_before}
    # The kept upgrades first, in order, then the packages they moved along with them.
    fixed: dict[str, list[str]] = {_change_line(u): [] for u in outcome.kept}
    for r in report.results:
        if r.status.counts_as_fixed:
            f = by_key[r.finding_key]
            change = _change_line(r.upgrade) if r.upgrade else f"{f.package.lower()} removed"
            fixed.setdefault(change, []).append(f.advisory_id)
    lines = [title, ""]
    lines += [f"- {change}: {', '.join(ids)}" for change, ids in fixed.items() if ids]
    return "\n".join([*lines, "", f"{TRAILER}: {report.run_id}"])


def _publish(
    outcome: FixOutcome,
    wt: Worktree,
    cfg: Config,
    state: BranchState,
    host: PRHost | None,
    progress: Reporter = silent,
) -> None:
    """Commit the kept upgrades, then push and open / update the PR (or a local branch)."""
    report = outcome.report
    if report is None or outcome.run_dir is None:
        return
    introduced = [r for r in report.results if r.status is FixStatus.INTRODUCED]
    if introduced:
        outcome.pr_note = (
            f"No PR: the upgrades bring in {len(introduced)} new finding(s); see INTRODUCED above."
        )
        return
    if not any(r.status.counts_as_fixed for r in report.results) or not outcome.changed:
        outcome.pr_note = "No PR: nothing was fixed, so there is nothing to commit."
        if host is not None and (pr := host.find_open(state.name)) is not None:
            outcome.pr = pr
            outcome.pr_note += f" The open PatchLoop PR #{pr.number} was left as is."
        return

    where = "and opening the pull request" if host is not None else "to a local branch"
    progress("publishing", f"Committing {where}", {})
    title, text = render(
        BodyInput(
            report=report,
            base_ref=wt.ref,
            manifest_changes=outcome.manifest_changes,
            manifest=outcome.manifest,
            project_rel=wt.project_rel,
            image_check=outcome.image_check,
        )
    )
    body_path = outcome.run_dir / "pr-body.md"
    body_path.write_text(text, "utf-8")
    outcome.body_path = body_path
    outcome.pr_title = title
    sha = commit(wt.path, sorted(outcome.changed), _commit_message(outcome, report, title))
    outcome.commit_sha = sha

    if host is None:
        set_local_branch(wt.repo_root, state.name, sha)
        outcome.pr_action = "local"
        return

    if state.sha and same_change(wt.repo_root, state.sha, sha):
        outcome.pr_action = "unchanged"
        outcome.commit_sha = state.sha
    else:
        push(wt.repo_root, sha, state.name, state.sha, host.push_env())
    pushed = "" if outcome.pr_action == "unchanged" else f"'{state.name}' was pushed, but "
    try:
        pr = host.find_open(state.name)
        if pr is not None:
            host.update(pr, title, body_path)
            if outcome.pr_action != "unchanged":
                outcome.pr_action = "updated"
        else:
            pr = host.create(cfg.pr.base_branch, state.name, title, body_path)
            outcome.pr_action = "created"
            outcome.warnings += host.decorate(pr, cfg.pr.labels, cfg.pr.reviewers)
    except GitHubError as exc:
        raise GitHubError(pushed + str(exc)) from exc
    outcome.pr = pr
    report.pr_url = pr.url
    (outcome.run_dir / "report.json").write_text(report.model_dump_json(indent=2), "utf-8")


AnyFixer = UvFixer | PoetryFixer | JsFixer | PipFixer


def _avoid_introduced(
    results: list[FixResult], after: list[Finding], kept: list[Upgrade]
) -> list[Finding]:
    """New advisories on packages PatchLoop itself upgraded, recast as findings on the old
    version, so the next plan picks a target that avoids them too."""
    by_key = {f.key: f for f in after}
    from_version = {normalize_package(u.package): u.from_version for u in kept}
    out = []
    for r in results:
        f = by_key.get(r.finding_key)
        if r.status is not FixStatus.INTRODUCED or f is None:
            continue
        old = from_version.get(normalize_package(f.package, f.ecosystem))
        if old is not None:
            out.append(
                f.model_copy(
                    update={"installed_version": old, "in_lockfile": True, "fixed_in_source": False}
                )
            )
    return out


def _fix_in_worktree(
    wt: Worktree,
    cfg: Config,
    only: set[Severity] | None,
    run_id: str,
    run_dir: Path,
    env: dict[str, str],
    started: datetime,
    dry_run: bool,
    index: ReleaseIndex | None,
    today: date | None,
    imports: list[Path],
    builder: ImageBuilder | None = None,
    pick: Picker | None = None,
    report: Reporter = silent,
) -> FixOutcome:
    project = detect_project(wt.project_dir, base_branch=cfg.pr.base_branch)
    project.commit_sha = wt.commit_sha
    if builder is not None:
        report("scanning", "Building and scanning the image", {})
    built_before = builder.build_and_scan(wt.project_dir, "before") if builder else []
    report("scanning", f"Scanning {project.lockfile.name}", {})
    before = scan_project(
        project, cfg, run_id, run_dir / "raw-before", only, today=today,
        imports=[*imports, *built_before],
    )  # fmt: skip
    if pick is not None and before.shown:
        chosen = {f.key for f in pick(list(before.shown))}
        before.not_picked = [f for f in before.shown if f.key not in chosen]
        before.shown = [f for f in before.shown if f.key in chosen]
    report(
        "scanned",
        f"{count(len(before.shown), 'finding')} to fix",
        {"findings": len(before.shown), "below_threshold": len(before.below_threshold),
         "ignored": len(before.ignored)},
    )  # fmt: skip
    graph = load_graph(project)
    pip = project.manager == "pip"
    manifests = pipreqs.files(project.root) if pip else project.manifests()
    manifest_texts = [m.read_text(encoding="utf-8") for m in manifests]
    js = project.manager in JS_MANAGERS
    js_lock = read_lock(project.manager, project.lockfile) if js else None
    versions_before = project_version_sets(project)
    allows_one = js_manifest.manifest_allows if js else pipreqs.allows if pip else pyproject_allows
    registry = js_lock.registry if js_lock else None
    if pip:  # everything the resolver installs from the index, not URL / git / path lines
        installed = set(pipreqs.resolve(project.root, manifests).versions)
        registry = installed - pipreqs.not_from_index(manifests)

    def allows_all(_text: str, package: str, version: str) -> bool:
        """Every manifest (the root and each workspace member) allows ``version``."""
        return all(allows_one(text, package, version) for text in manifest_texts)

    validator = Validator(
        project.root, cfg.validation, project.manager, env, run_dir / "logs", project.members
    )
    baseline: ValidationResult | None = None
    baseline_done = False
    counter = 0
    extra: list[Finding] = []
    """Advisories the first round's upgrades ran into; the second round plans around them."""
    notes: list[str] = []
    for round_no in (1, 2):
        plan = build_plan(
            [*before.shown, *extra],
            graph,
            manifest_texts[0],
            project.lockfile,
            index or (NpmIndex(names=js_lock.names) if js_lock else PyPIIndex()),
            cfg.allow_major_upgrades,
            extras=[*before.below_threshold, *before.not_picked],
            registry=registry,
            manifest_allows=allows_all,
        )
        rank = _priority(before)
        plan.upgrades.sort(key=lambda u: (-rank.get(u.package, 0), u.package))

        fixer: AnyFixer
        if pip:
            fixer = PipFixer(project.root, graph, env, cfg.allow_major_upgrades)
        elif js:
            fixer = JsFixer(
                project.root, project.manager, project.lockfile, graph, env, project.members
            )
        elif project.manager == "poetry":
            fixer = PoetryFixer(project.root, graph, env)
        else:
            fixer = UvFixer(project.root, graph, env, project.members)
        resolvable, blocked = fixer.resolve_each(plan.upgrades)
        planned = f"{count(len(resolvable), 'upgrade')} to try"
        report(
            "planned",
            planned + (f", {len(blocked)} blocked" if blocked else ""),
            {"upgrades": len(resolvable), "blocked": len(blocked), "round": round_no},
        )
        if fixer.resolver_errors:
            (run_dir / "logs").mkdir(parents=True, exist_ok=True)
            with (run_dir / "logs" / "resolver.log").open("a", encoding="utf-8") as fh:
                fh.write("".join(f"{pkg}: {msg}\n" for pkg, msg in fixer.resolver_errors.items()))
        outcome = FixOutcome(
            exit_code=ExitCode.OK, plan=plan, resolvable=resolvable, blocked=blocked, scan=before
        )
        if dry_run:
            outcome.dry_run = True
            return outcome

        fixer.restore()
        if not baseline_done:
            # Nothing to try: skip the install and test run (and don't fail on tests already
            # broken).
            if resolvable:
                report("testing", "Running the tests before any change", {"attempt": 0})
            baseline = validator.run("baseline") if resolvable else None
            baseline_done = True
            if baseline is not None and not baseline.passed:
                if baseline.failed_tests == [INSTALL_FAILED]:
                    raise FixError(
                        f"installing the project failed on {wt.ref} before any change "
                        f"(`{shlex.join(validator.install_cmd)}`). Log: {baseline.log_path}"
                    )
                what = ", ".join(baseline.failed_tests) or "tests failed"
                raise FixError(
                    f"tests already fail on {wt.ref} before any change ({what}); "
                    f"fix them first. Log: {baseline.log_path}"
                )

        def test(upgrades: list[Upgrade], fixer: AnyFixer = fixer) -> ValidationResult:
            nonlocal counter
            counter += 1
            report(
                "testing",
                f"Test run {counter}, with {count(len(upgrades), 'upgrade')}",
                {"attempt": counter, "upgrades": len(upgrades)},
            )
            try:
                fixer.apply(upgrades)
            except LockError:
                return ValidationResult(
                    ran=False, passed=False, failed_tests=["<resolution failed>"]
                )
            return validator.run(f"try-{counter:02d}")

        if validator.tests_enabled and cfg.validation.isolate_breakers:
            iso = isolate_breakers(resolvable, test)
            kept, breakers, final = iso.kept, iso.breakers, iso.final
        else:
            final = test(resolvable) if resolvable else None
            if final is not None and not final.passed:
                kept, breakers = [], {u.package: final for u in resolvable}
            else:
                kept, breakers = resolvable, {}
        outcome.test_runs = counter

        fixer.apply(kept)  # leave exactly the kept upgrades in place
        outcome.kept = kept
        outcome.manifest = MANIFEST[project.manager]
        outcome.manifest_changes = {
            k: v for k, v in fixer.manifest_changes.items() if k in {u.package for u in kept}
        }
        changed = changed_files(wt)
        expected = [project.lockfile.name, *(project.manifest_label(m) for m in manifests)]
        unexpected = sorted(set(changed) - allowed_files(wt, expected))
        if unexpected:
            fixer.restore()
            raise FixError(
                f"files other than {MANIFEST[project.manager]} and the lockfile changed: "
                f"{unexpected}"
            )
        outcome.changed = changed

        # Rebuild from the fixed files and scan again: the rebuilt image decides what is gone.
        after_label = "after" if round_no == 1 else f"after{round_no}"
        built_after = built_before
        if builder is not None and kept:
            report("rescanning", "Rebuilding and scanning the image", {"round": round_no})
            built_after = builder.build_and_scan(wt.project_dir, after_label)
        report("rescanning", "Scanning again to confirm the fixes", {"round": round_no})
        after = scan_project(
            project, cfg, run_id, run_dir / f"raw-after{'' if round_no == 1 else round_no}",
            only, today=today, imports=[*imports, *built_after],
        )  # fmt: skip
        if builder is not None:
            outcome.image_check = compare(
                builder.image_findings(before.findings, "before"),
                builder.image_findings(after.findings, after_label if kept else "before"),
                list(cfg.image_scanners),
            )
        # An import finding whose lockfile version is now fixed is gone, as far as the PR
        # goes.
        present = [f for f in after.findings if not f.fixed_in_source]
        present_keys = {f.key for f in present}
        results = classify(
            before.shown,
            before.ignored,
            before.below_threshold,
            plan,
            kept,
            breakers,
            blocked,
            before.findings,
            [f for f in after.shown if f.key in present_keys],
            tests_ran=validator.tests_enabled,
            after_all=present,
            not_picked=before.not_picked,
            versions_before=versions_before,
            versions_after=project_version_sets(project),
        )
        more = _avoid_introduced(results, after.findings, kept) if round_no == 1 else []
        if not more:
            break
        # The first choice of version brought in an advisory the old version didn't have
        # (it was too old to be affected): plan again, aiming above that one too.
        extra = more
        names = sorted({f.package for f in more})
        notes.append(
            f"Raised the target for {', '.join(names)}: the first choice was affected by "
            f"{', '.join(sorted({f.advisory_id for f in more}))}, which the old version wasn't."
        )
        fixer.restore()
    outcome.warnings += notes
    outcome.report = RunReport(
        run_id=run_id,
        repo=wt.repo_root.name,
        commit_sha=wt.commit_sha,
        started_at=started,
        tool_versions=before.tool_versions,
        findings_before=before.findings,
        findings_after=after.findings,
        results=results,
        baseline=baseline,
        final=final,
    )
    outcome.exit_code = exit_code(results)
    left_for_later = {f.key for f in before.not_picked}
    if any(r.status is FixStatus.SKIPPED and r.finding_key in left_for_later for r in results):
        outcome.exit_code = ExitCode.FINDINGS_REMAIN  # not picked, so still open
    (run_dir / "report.json").write_text(outcome.report.model_dump_json(indent=2), "utf-8")
    return outcome
