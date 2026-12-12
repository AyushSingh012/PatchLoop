"""Live progress: the runner reports each step; the CLI prints it and sends progress events."""

import json
import shutil
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from patchloop.cli import app
from patchloop.models import ExitCode
from patchloop.results import PROGRESS_SCHEMA_FILE, ProgressEvent, progress_schema_text
from patchloop.runner import FixError
from patchloop.schedule import workflow_text
from patchloop.upload import ProgressSender
from tests.conftest import FIXTURES, TESTS, fake_osv_runner
from tests.test_reports import fix_outcome
from tests.test_upload import ACTIONS, Receiver

PROJECT = FIXTURES / "uv" / "direct-in-range"
URL = "https://dash.example/api/results"


def test_progress_schema_file_is_current() -> None:
    committed = (TESTS.parent / "schema" / PROGRESS_SCHEMA_FILE).read_text("utf-8")
    assert committed == progress_schema_text(), "the progress format changed: run `make schema`"


# --- ProgressSender --------------------------------------------------------------------


def test_each_event_gets_a_fresh_token_and_plain_json() -> None:
    rx = Receiver([202, 202])
    sender = ProgressSender(URL, env=ACTIONS, http=rx.client())
    sender.send('{"n": 1}')
    sender.send('{"n": 2}')
    assert sender.sent == 2 and sender.error is None
    assert len(rx.token_requests) == 2  # a receiver may refuse a token it has seen
    assert [p.content for p in rx.posts] == [b'{"n": 1}', b'{"n": 2}']
    assert "Content-Encoding" not in rx.posts[0].headers
    assert rx.posts[0].headers["Authorization"] == "Bearer signed.jwt.value"


def test_stops_after_the_first_failure_without_raising() -> None:
    rx = Receiver([503, 202])
    sender = ProgressSender(URL, env=ACTIONS, http=rx.client())
    sender.send("{}")
    sender.send("{}")
    assert len(rx.posts) == 1  # no retry, nothing more after a failure
    assert sender.error == "https://dash.example refused a progress event (503): nope"
    assert sender.sent == 0


def test_connection_error_is_kept_not_raised() -> None:
    rx = Receiver([httpx.ConnectError("down")])
    sender = ProgressSender(URL, env=ACTIONS, http=rx.client())
    sender.send("{}")
    assert sender.error == "down"


# --- CLI -------------------------------------------------------------------------------


class Recorder:
    """Stands in for ProgressSender and send_results; keeps what would have been sent."""

    events: list[dict[str, Any]]
    results: list[dict[str, Any]]
    error: str | None = None

    def __init__(self) -> None:
        self.events, self.results = [], []

    def sender(self, url: str) -> "Recorder":
        return self

    def send(self, document: str) -> None:
        ProgressEvent.model_validate_json(document)
        self.events.append(json.loads(document))

    def send_results(self, document: str, url: str) -> int:
        self.results.append(json.loads(document))
        return 202

    @property
    def sent(self) -> int:
        return len(self.events)

    def close(self) -> None:
        pass

    def stages(self) -> list[tuple[str | None, str]]:
        return [(e["project"], e["stage"]) for e in self.events]


@pytest.fixture
def recorder(monkeypatch: pytest.MonkeyPatch) -> Recorder:
    for name, value in ACTIONS.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("GITHUB_RUN_ID", "77")
    rec = Recorder()
    monkeypatch.setattr("patchloop.cli.ProgressSender", rec.sender)
    monkeypatch.setattr("patchloop.cli.send_results", rec.send_results)
    return rec


@pytest.fixture
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    import patchloop.scanner as scanner

    original = scanner.run_scan

    def scan(path: Path, cfg, only=None, **kw):  # type: ignore[no-untyped-def]
        return original(path, cfg, only, run=fake_osv_runner(path.name), **kw)

    monkeypatch.setattr("patchloop.cli.run_scan", scan)


def test_scan_sends_started_scanning_finished(recorder: Recorder, offline: None) -> None:
    result = CliRunner().invoke(app, ["scan", str(PROJECT), "--send-results", URL])
    assert result.exit_code == ExitCode.FINDINGS_REMAIN, result.output
    assert recorder.stages() == [(None, "started"), (None, "scanning"), (None, "finished")]
    assert [e["sequence"] for e in recorder.events] == [1, 2, 3]
    first = recorder.events[0]
    assert first["command"] == "scan" and first["detail"] == {"projects": 1}
    assert first["github"]["repository"] == "o/r" and first["github"]["run_id"] == "77"
    assert recorder.events[-1]["detail"] == {"exit_code": 1}
    assert "Scanning" in result.output  # the same step, printed
    assert len(recorder.results) == 1  # and the results document, last


def test_many_projects_use_the_results_labels(
    recorder: Recorder, offline: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("transitive", "direct-in-range"):
        shutil.copytree(FIXTURES / "uv" / name, tmp_path / name)
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["scan", "--send-results", URL])
    assert result.exit_code == ExitCode.FINDINGS_REMAIN, result.output
    labels = [p["label"] for p in recorder.results[0]["projects"]]
    assert labels == ["direct-in-range", "transitive"]
    assert recorder.stages() == [
        (None, "started"),
        ("direct-in-range", "scanning"),
        ("direct-in-range", "finished"),
        ("transitive", "scanning"),
        ("transitive", "finished"),
    ]


def test_fix_passes_the_runner_a_reporter(
    recorder: Recorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_run_fix(path: Path, cfg, only=None, **kw):  # type: ignore[no-untyped-def]
        kw["progress"]("testing", "Test run 1, with 2 upgrades", {"attempt": 1, "upgrades": 2})
        return fix_outcome("local")

    monkeypatch.setattr("patchloop.cli.run_fix", fake_run_fix)
    result = CliRunner().invoke(app, ["fix", str(PROJECT), "--no-push", "--send-results", URL])
    assert result.exit_code == ExitCode.FINDINGS_REMAIN, result.output
    assert recorder.stages() == [(None, "started"), (None, "testing"), (None, "finished")]
    assert recorder.events[1]["detail"] == {"attempt": 1, "upgrades": 2}
    assert "Test run 1, with 2 upgrades…" in result.output


def test_a_failed_fix_still_sends_results_and_a_failed_event(
    recorder: Recorder, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def broken(path: Path, cfg, only=None, **kw):  # type: ignore[no-untyped-def]
        raise FixError(f"tests already fail on origin/main; Log: {Path.home()}/x.log")

    monkeypatch.setattr("patchloop.cli.run_fix", broken)
    out = tmp_path / "r.json"
    result = CliRunner().invoke(
        app, ["fix", str(PROJECT), "--json", str(out), "--send-results", URL]
    )
    assert result.exit_code == ExitCode.ERROR
    assert recorder.stages()[-1] == (None, "failed")
    assert recorder.events[-1]["message"].endswith("Log: ~/x.log")  # no user name
    (doc,) = recorder.results
    assert doc["exit_code"] == ExitCode.ERROR
    assert doc["projects"][0]["error"].startswith("tests already fail")
    assert json.loads(out.read_text("utf-8"))["projects"][0]["error"]


def test_a_failed_scan_still_sends_results(
    recorder: Recorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    from patchloop.detect import DetectError

    def broken(path: Path, cfg, only=None, **kw):  # type: ignore[no-untyped-def]
        raise DetectError("no lockfile here")

    monkeypatch.setattr("patchloop.cli.run_scan", broken)
    result = CliRunner().invoke(app, ["scan", str(PROJECT), "--send-results", URL])
    assert result.exit_code == ExitCode.ERROR
    assert recorder.stages()[-1] == (None, "failed")
    assert recorder.results[0]["projects"][0]["error"] == "no lockfile here"


def test_progress_failure_warns_once(
    recorder: Recorder, offline: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorder.error = "https://dash.example refused a progress event (401): bad token"
    result = CliRunner().invoke(app, ["scan", str(PROJECT), "--send-results", URL])
    assert result.exit_code == ExitCode.FINDINGS_REMAIN
    assert result.output.count("live progress not sent") == 2  # the warning + its annotation
    assert "::warning title=PatchLoop::live progress not sent" in result.output


# --- schedule --results-url ------------------------------------------------------------


def test_schedule_with_results_url() -> None:
    text = workflow_text("0 6 * * 1", results_url=URL)
    assert "  id-token: write" in text
    assert f'          results-url: "{URL}"' in text
    plain = workflow_text("0 6 * * 1")
    assert "id-token" not in plain and "results-url" not in plain


def test_schedule_refuses_a_plain_http_url() -> None:
    result = CliRunner().invoke(app, ["schedule", "--results-url", "http://dash.example/r"])
    assert result.exit_code == ExitCode.ERROR
    assert "https://" in result.output


# --- the real runner -------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("osv-scanner") is None, reason="osv-scanner not installed")
def test_runner_reports_each_step(tmp_path: Path) -> None:
    """Real uv, osv-scanner and pytest on a project where one upgrade breaks the tests."""
    from patchloop.config import Config
    from patchloop.runner import run_fix
    from tests.test_fix_integration import _fixture_repo_module

    repo = _fixture_repo_module().make_fixture_repo("tests-break", tmp_path / "repo")
    steps: list[tuple[str, str, dict[str, Any]]] = []
    run_fix(
        repo,
        Config(severity_threshold="LOW"),
        push_pr=False,
        progress=lambda stage, message, detail: steps.append((stage, message, detail)),
    )
    stages = [s for s, _, _ in steps]
    assert stages[:3] == ["scanning", "scanned", "planned"]
    assert steps[3][2] == {"attempt": 0}  # the tests before any change
    attempts = [d["attempt"] for s, _, d in steps if s == "testing"]
    assert attempts == list(range(len(attempts))) and len(attempts) >= 3  # isolating
    assert "rescanning" in stages
    assert stages.index("rescanning") > max(i for i, s in enumerate(stages) if s == "testing")
    if "publishing" in stages:
        assert stages[-1] == "publishing"
