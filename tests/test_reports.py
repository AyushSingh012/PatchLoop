"""--summary (GitHub job summary, Markdown) and --html (a page to read or share)."""

import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest
from typer.testing import CliRunner

from patchloop.cli import app
from patchloop.github import PullRequest
from patchloop.models import ExitCode, Finding, FixStatus, Project, Severity, Upgrade
from patchloop.plan import Plan
from patchloop.report.console import FixRow, ScanRow
from patchloop.report.html import fix_html, scan_html
from patchloop.report.summary import (
    append_summary,
    fix_counts,
    fix_summary,
    report_label,
    scan_summary,
)
from patchloop.runner import FixOutcome
from patchloop.scanner import ScanResult
from tests.conftest import FIXTURES
from tests.test_pr_body import RPT, f


def scan_result(shown: list[Finding], name: str = "demo") -> ScanResult:
    project = Project(root=Path("/work") / name, manager="uv", lockfile=Path("/work/uv.lock"))
    project.commit_sha = "0123456789abcdef"
    return ScanResult(
        project=project,
        run_id="r1",
        raw_dir=Path("/work/raw"),
        findings=shown,
        shown=shown,
        below_threshold=[f("idna", "CVE-9", Severity.LOW)],
    )


def fix_outcome(pr_action: str = "created") -> FixOutcome:
    outcome = FixOutcome(exit_code=ExitCode.FINDINGS_REMAIN, report=RPT.model_copy(deep=True))
    outcome.scan = scan_result([])
    outcome.ref = "origin/main"
    outcome.display_name = "demo"
    outcome.test_runs = 3
    outcome.pr_action = pr_action
    if pr_action in ("created", "updated"):
        outcome.pr = PullRequest(number=7, url="https://github.com/o/r/pull/7")
    outcome.manifest_changes = {"requests": [("pyproject.toml", "requests<2.32", "requests<2.34")]}
    return outcome


def dry_outcome() -> FixOutcome:
    up = Upgrade(package="jinja2", from_version="3.1.2", to_version="3.1.6",
                 method="lock-upgrade", finding_keys=["k"])  # fmt: skip
    blocked = Upgrade(package="idna", from_version="2.0", to_version="3.7",
                      method="raise-bound", finding_keys=["k2"])  # fmt: skip
    return FixOutcome(
        exit_code=ExitCode.OK,
        dry_run=True,
        plan=Plan(upgrades=[up, blocked]),
        resolvable=[up],
        blocked={"idna": "conflicts with foo"},
    )


class _Checker(HTMLParser):
    """Collects tags, so a test can see that no script or outside resource slipped in."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.srcs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        self.srcs += [v or "" for k, v in attrs if k in ("src", "srcset")]


def _parse(page: str) -> _Checker:
    checker = _Checker()
    checker.feed(page)
    return checker


# --- job summary ---------------------------------------------------------------------------


def test_scan_summary_one_project() -> None:
    text = scan_summary([ScanRow("demo", scan_result([f("requests", "CVE-1"), f("a|b", "CVE-2")]))])
    assert text.startswith("## PatchLoop scan: demo")
    assert "**2 findings** in 2 packages (2 high)" in text
    assert "1 below the threshold" in text
    assert "[CVE-1](https://osv.dev/vulnerability/CVE-1)" in text
    assert "`a\\|b`" in text  # a pipe in a value doesn't break the table


def test_scan_summary_clean_and_several_projects() -> None:
    rows = [
        ScanRow("api", scan_result([f("requests", "CVE-1", Severity.CRITICAL)])),
        ScanRow("web", scan_result([])),
        ScanRow("/Users/someone/old", error="lockfile is broken"),
    ]
    text = scan_summary(rows)
    assert "## PatchLoop scan: 3 projects" in text
    assert "| `api` | uv | 1 | 1 |" in text and "clean" in text
    assert "`old`" in text and "/Users/someone" not in text
    assert "<details><summary>api</summary>" in text
    assert "<details><summary>web</summary>" not in text  # nothing to show for a clean one


def test_fix_summary_opened_pr() -> None:
    text = fix_summary([FixRow("demo", fix_outcome())])
    assert text.startswith("## PatchLoop fix: demo")
    assert "Opened PR [#7](https://github.com/o/r/pull/7)." in text
    c = fix_counts(RPT)
    assert f"Fixed **{c['fixed']}** · still open **{c['open']}**" in text
    assert "Tests: passed before and after the change (3 test runs)." in text
    assert "## Fixed" in text and "Needs code changes" in text
    assert "This PR" not in text and "<!-- patchloop:pr -->" not in text
    assert "This branch is rebuilt" not in text


@pytest.mark.parametrize(
    ("action", "words"),
    [
        ("local", "Committed to the local branch `patchloop/x`"),
        ("none", "No PR: nothing was fixed"),
    ],
)
def test_fix_summary_without_a_pr(action: str, words: str) -> None:
    outcome = fix_outcome(action)
    outcome.branch = "patchloop/x"
    outcome.pr_note = "No PR: nothing was fixed, so there is nothing to commit."
    assert words in fix_summary([FixRow("demo", outcome)])


def test_fix_summary_dry_run_and_errors() -> None:
    rows = [FixRow("api", dry_outcome()), FixRow("web", error="tests already fail | before")]
    text = fix_summary(rows)
    assert "## PatchLoop fix: 2 projects" in text
    assert "Dry run: 1 upgrade planned; nothing changed." in text
    assert "| `jinja2` | 3.1.2 → 3.1.6 | lock-upgrade | 1 | yes |" in text
    assert "no: conflicts with foo" in text
    assert "failed: tests already fail \\| before" in text


def test_append_summary_keeps_what_is_there(tmp_path: Path) -> None:
    out = tmp_path / "summary.md"
    out.write_text("earlier step\n", "utf-8")
    append_summary("## one", out)
    append_summary("## two\n", out)
    assert out.read_text("utf-8") == "earlier step\n## one\n## two\n"


def test_report_label_hides_local_paths() -> None:
    assert report_label("/Users/someone/repos/api") == "api"
    assert report_label("C:\\Users\\someone\\api") == "api"
    assert report_label("~/repos/api") == "api"
    assert report_label("apps/web") == "apps/web"
    assert report_label("apps\\web") == "apps\\web"


# --- HTML ----------------------------------------------------------------------------------


def test_scan_html_escapes_everything() -> None:
    nasty = f("<script>alert(1)</script>", 'CVE-"1', Severity.CRITICAL)
    page = scan_html([ScanRow("demo", scan_result([nasty, f("requests", "CVE-2")]))])
    assert page.startswith("<!DOCTYPE html>")
    assert "<script" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert 'href="https://osv.dev/vulnerability/CVE-%221"' in page
    checker = _parse(page)
    assert "script" not in checker.tags and checker.srcs == []
    assert "<title>PatchLoop scan: demo</title>" in page
    assert '<b class="CRITICAL">1</b><span>critical</span>' in page
    assert "1 below the threshold" in page


def test_scan_html_several_projects_has_an_overview() -> None:
    rows = [
        ScanRow("api", scan_result([f("requests", "CVE-1")])),
        ScanRow("web", scan_result([])),
        ScanRow("/home/me/x", error="broken <lock>"),
    ]
    page = scan_html(rows)
    assert "<h2>Overview</h2>" in page
    assert '<a href="#p0">api</a>' in page and '<h2 id="p1">web</h2>' in page
    assert "/home/me" not in page and "broken &lt;lock&gt;" in page


def test_fix_html_shows_every_finding_and_the_pr() -> None:
    page = fix_html([FixRow("demo", fix_outcome())])
    assert '<a href="https://github.com/o/r/pull/7">PR #7</a>' in page
    for status_text in ("Fixed, tested", "Breaks tests", "No safe fix"):
        assert status_text in page
    assert len(RPT.results) == page.count("<tr>") - 1  # one row per finding, plus the header
    assert "Tests passed before and after the change (3 test runs)." in page
    assert "<code>requests&lt;2.32</code> → <code>requests&lt;2.34</code>" in page
    assert "script" not in _parse(page).tags


def test_fix_html_never_links_a_pr_url_that_is_not_https() -> None:
    outcome = fix_outcome()
    outcome.pr = PullRequest(number=7, url="javascript:alert(1)")
    page = fix_html([FixRow("demo", outcome)])
    assert "javascript:" not in page and "PR #7" in page


def test_fix_html_dry_run_and_several_projects() -> None:
    page = fix_html([FixRow("api", dry_outcome()), FixRow("web", error="boom")])
    assert "<title>PatchLoop fix (dry run)</title>" in page
    assert "Planned upgrades" in page and "conflicts with foo" in page
    assert "<h2>Overview</h2>" in page and "boom" in page


def test_fix_html_skipped_not_picked() -> None:
    outcome = fix_outcome()
    assert outcome.report is not None
    outcome.report.results[0].status = FixStatus.SKIPPED
    outcome.report.results[0].note = "not picked this run (--pick)"
    page = fix_html([FixRow("demo", outcome)])
    assert "Skipped" in page and "not picked this run" in page


# --- through the CLI -----------------------------------------------------------------------


def test_cli_scan_writes_html_and_summary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import patchloop.scanner as scanner
    from tests.conftest import fake_osv_runner

    project = tmp_path / "direct-in-range"
    subprocess.run(["cp", "-R", str(FIXTURES / "uv" / "direct-in-range"), str(project)], check=True)
    original = scanner.run_scan

    def offline(path: Path, cfg, only=None, **kw):  # type: ignore[no-untyped-def]
        return original(path, cfg, only, run=fake_osv_runner(path.name), **kw)

    monkeypatch.setattr("patchloop.cli.run_scan", offline)
    html_out, md_out = tmp_path / "r.html", tmp_path / "summary.md"
    args = ["scan", str(project), "--min-severity", "low", "--html", str(html_out)]
    result = CliRunner().invoke(app, [*args, "--summary", str(md_out)])
    assert result.exit_code == ExitCode.FINDINGS_REMAIN, result.output
    assert f"HTML report: {html_out}" in result.output.replace("\n", "")
    page = html_out.read_text("utf-8")
    assert "jinja2" in page and "CVE-2024-22195" in page and str(tmp_path) not in page
    summary = md_out.read_text("utf-8")
    assert summary.startswith("## PatchLoop scan: direct-in-range") and "jinja2" in summary


def test_cli_fix_writes_html_and_summary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "package.json").write_text('{"name": "x"}', "utf-8")
    (tmp_path / "package-lock.json").write_text("{}", "utf-8")
    monkeypatch.setattr("patchloop.cli.run_fix", lambda *a, **k: fix_outcome())
    html_out, md_out = tmp_path / "r.html", tmp_path / "summary.md"
    result = CliRunner().invoke(
        app, ["fix", str(tmp_path), "--html", str(html_out), "--summary", str(md_out)]
    )
    assert result.exit_code == ExitCode.FINDINGS_REMAIN, result.output
    assert "PR #7" in html_out.read_text("utf-8")
    assert md_out.read_text("utf-8").startswith("## PatchLoop fix: demo")
