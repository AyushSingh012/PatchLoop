"""The results document (``--json``): one versioned envelope for scan and fix, any count."""

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from patchloop import __version__
from patchloop.cli import app
from patchloop.models import ExitCode, Severity, ValidationResult
from patchloop.report.console import FixRow, ScanRow
from patchloop.results import (
    SCHEMA_FILE,
    Results,
    fix_results,
    github_context,
    scan_results,
    schema_text,
    to_json,
)
from tests.conftest import FIXTURES, TESTS, fake_osv_runner
from tests.test_pr_body import f
from tests.test_reports import dry_outcome, fix_outcome, scan_result

NO_ENV: dict[str, str] = {}


def roundtrip(doc: Results) -> Any:
    text = to_json(doc)
    Results.model_validate_json(text)  # what we write, we can read back
    return json.loads(text)


def test_schema_file_is_current() -> None:
    committed = (TESTS.parent / "schema" / SCHEMA_FILE).read_text("utf-8")
    assert committed == schema_text(), "the results format changed: run `make schema`"


def test_scan_envelope() -> None:
    shown = [f("jinja2", "CVE-1", Severity.HIGH)]
    doc = roundtrip(scan_results([ScanRow("demo", scan_result(shown))], env=NO_ENV))
    assert doc["schema_version"] == 1
    assert doc["kind"] == "scan"
    assert doc["patchloop_version"] == __version__
    assert doc["exit_code"] == ExitCode.FINDINGS_REMAIN
    assert doc["github"] is None
    (project,) = doc["projects"]
    assert project["label"] == "demo"
    assert project["manager"] == "uv"
    assert project["lockfile"] == "uv.lock"
    assert project["commit_sha"] == "0123456789abcdef"
    assert project["fix"] is None
    assert [x["package"] for x in project["scan"]["findings"]] == ["jinja2"]
    assert [x["package"] for x in project["scan"]["below_threshold"]] == ["idna"]


def test_many_projects_and_a_failed_one() -> None:
    rows = [ScanRow("api", scan_result([])), ScanRow("web", error="no lockfile in web")]
    doc = roundtrip(scan_results(rows, env=NO_ENV))
    assert doc["exit_code"] == ExitCode.ERROR
    api, web = doc["projects"]
    assert (api["label"], api["exit_code"], api["error"]) == ("api", 0, None)
    assert (web["label"], web["exit_code"], web["error"]) == ("web", 2, "no lockfile in web")
    assert web["scan"] is None and web["manager"] is None


def test_fix_envelope_with_pr() -> None:
    doc = roundtrip(fix_results([FixRow("demo", fix_outcome("created"))], env=NO_ENV))
    assert doc["kind"] == "fix"
    (project,) = doc["projects"]
    fix = project["fix"]
    assert fix["dry_run"] is False
    assert fix["pull_request"] == {
        "action": "created",
        "url": "https://github.com/o/r/pull/7",
        "number": 7,
        "branch": "",
        "title": "",
        "commit_sha": None,
    }
    assert fix["report"]["results"]
    assert fix["test_runs"] == 3
    assert project["scan"] is not None  # the scan before any change


def test_dry_run_has_the_plan_and_no_report() -> None:
    doc = roundtrip(fix_results([FixRow("demo", dry_outcome())], env=NO_ENV))
    fix = doc["projects"][0]["fix"]
    assert fix["dry_run"] is True
    assert fix["report"] is None
    assert [u["package"] for u in fix["plan"]["upgrades"]] == ["jinja2"]
    assert fix["plan"]["blocked"] == {"idna": "conflicts with foo"}
    assert fix["pull_request"] is None


def test_log_paths_are_relative_to_the_run_folder(tmp_path: Path) -> None:
    outcome = fix_outcome()
    outcome.run_dir = tmp_path / "run"
    assert outcome.report is not None
    outcome.report.baseline = ValidationResult(
        ran=True, passed=True, log_path=str(tmp_path / "run" / "logs" / "baseline.log")
    )
    outcome.report.final = ValidationResult(ran=True, passed=True, log_path="/elsewhere/x.log")
    doc = roundtrip(fix_results([FixRow("demo", outcome)], env=NO_ENV))
    report = doc["projects"][0]["fix"]["report"]
    assert report["baseline"]["log_path"] == "logs/baseline.log"
    assert report["final"]["log_path"] == "x.log"
    assert outcome.report.baseline.log_path is not None
    assert outcome.report.baseline.log_path.endswith("baseline.log")  # original untouched


@pytest.mark.parametrize(
    ("home", "written"),
    [
        ("/home/alice", "/home/alice/repo/uv.lock"),
        ("C:\\Users\\alice", "C:\\Users\\alice\\repo"),
        ("C:\\Users\\alice", "C:/Users/alice/repo"),
    ],
)
def test_home_folder_is_written_as_tilde(home: str, written: str) -> None:
    from pathlib import PurePosixPath, PureWindowsPath

    result = scan_result([])
    result.warnings = [f"could not read {written}"]
    home_path = PureWindowsPath(home) if ":" in home else PurePosixPath(home)
    text = to_json(scan_results([ScanRow("demo", result)], env=NO_ENV), home=home_path)
    assert "alice" not in text
    assert "could not read ~" in text


def test_github_context_only_in_actions() -> None:
    assert github_context({"GITHUB_REPOSITORY": "o/r"}) is None
    ctx = github_context(
        {
            "GITHUB_ACTIONS": "true",
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_REPOSITORY": "o/r",
            "GITHUB_REPOSITORY_ID": "42",
            "GITHUB_RUN_ID": "1001",
            "GITHUB_RUN_ATTEMPT": "2",
            "GITHUB_WORKFLOW": "PatchLoop",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_SHA": "abc",
        }
    )
    assert ctx is not None
    assert (ctx.repository, ctx.repository_id, ctx.run_id, ctx.run_attempt) == (
        "o/r",
        "42",
        "1001",
        "2",
    )


def test_cli_scan_json_is_the_envelope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import patchloop.scanner as scanner

    original = scanner.run_scan

    def offline(path: Path, cfg, only=None, **kw):  # type: ignore[no-untyped-def]
        return original(path, cfg, only, run=fake_osv_runner("direct-in-range"), **kw)

    monkeypatch.setattr("patchloop.cli.run_scan", offline)
    out = tmp_path / "r.json"
    project = FIXTURES / "uv" / "direct-in-range"
    result = CliRunner().invoke(
        app, ["scan", str(project), "--min-severity", "low", "--json", str(out)]
    )
    assert result.exit_code == ExitCode.FINDINGS_REMAIN, result.output
    doc = json.loads(out.read_text("utf-8"))
    Results.model_validate(doc)
    assert doc["schema_version"] == 1 and doc["kind"] == "scan"
    assert doc["projects"][0]["label"] == "direct-in-range"
    assert doc["projects"][0]["scan"]["findings"]
