"""--send-results: POST the results document with the job's GitHub OIDC token."""

import gzip
import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from patchloop.cli import app
from patchloop.models import ExitCode
from patchloop.upload import UploadError, audience_for, send_results
from tests.conftest import FIXTURES, fake_osv_runner

TOKEN_URL = "https://token.actions.example/x?api-version=2.0"  # noqa: S105 - a fake URL
ACTIONS = {
    "GITHUB_ACTIONS": "true",
    "ACTIONS_ID_TOKEN_REQUEST_URL": TOKEN_URL,
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-token",
}
DOC = '{"schema_version": 1, "kind": "scan", "projects": []}\n'


class Receiver:
    """Plays GitHub's token endpoint and the receiving site."""

    def __init__(self, answers: list[int | Exception] | None = None) -> None:
        self.answers = list(answers or [202])
        self.posts: list[httpx.Request] = []
        self.token_requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == "token.actions.example":
            self.token_requests.append(request)
            return httpx.Response(200, json={"value": "signed.jwt.value"})
        self.posts.append(request)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return httpx.Response(answer, text="nope" if answer >= 400 else "")

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self))


@pytest.mark.parametrize(
    ("url", "audience"),
    [
        ("https://app.example.com/api/results", "https://app.example.com"),
        ("https://app.example.com:8443/r?x=1", "https://app.example.com:8443"),
        ("http://localhost:8000/api/results", "http://localhost:8000"),
        ("http://127.0.0.1/api", "http://127.0.0.1"),
    ],
)
def test_audience_is_the_origin(url: str, audience: str) -> None:
    assert audience_for(url) == audience


@pytest.mark.parametrize(
    "url", ["http://app.example.com/api", "ftp://x/y", "app.example.com", "https://u:p@x.com/"]
)
def test_unsafe_urls_are_refused(url: str) -> None:
    with pytest.raises(UploadError):
        audience_for(url)


def test_sends_gzipped_document_with_oidc_token() -> None:
    rx = Receiver()
    status = send_results(DOC, "https://app.example.com/api/results", env=ACTIONS, http=rx.client())
    assert status == 202
    (token_req,) = rx.token_requests
    assert token_req.url.params["audience"] == "https://app.example.com"
    assert token_req.url.params["api-version"] == "2.0"  # the runner's own query is kept
    assert token_req.headers["Authorization"] == "bearer request-token"
    (post,) = rx.posts
    assert post.headers["Authorization"] == "Bearer signed.jwt.value"
    assert post.headers["Content-Encoding"] == "gzip"
    assert post.headers["Content-Type"] == "application/json"
    assert post.headers["X-PatchLoop-Schema-Version"] == "1"
    assert gzip.decompress(post.content).decode("utf-8") == DOC


def test_retries_once_on_server_error() -> None:
    rx = Receiver([503, 200])
    assert send_results(DOC, "https://a.example/r", env=ACTIONS, http=rx.client()) == 200
    assert len(rx.posts) == 2


def test_gives_up_after_two_failures() -> None:
    rx = Receiver([httpx.ConnectError("down"), httpx.ConnectError("down")])
    with pytest.raises(UploadError, match=r"couldn't reach https://a\.example"):
        send_results(DOC, "https://a.example/r", env=ACTIONS, http=rx.client())


def test_client_error_is_not_retried() -> None:
    rx = Receiver([403])
    with pytest.raises(UploadError, match=r"refused the results \(403\): nope"):
        send_results(DOC, "https://a.example/r", env=ACTIONS, http=rx.client())
    assert len(rx.posts) == 1


def test_needs_id_token_permission_in_actions() -> None:
    with pytest.raises(UploadError, match="id-token: write"):
        send_results(DOC, "https://a.example/r", env={"GITHUB_ACTIONS": "true"})


def test_only_in_github_actions() -> None:
    with pytest.raises(UploadError, match="only works in GitHub Actions"):
        send_results(DOC, "https://a.example/r", env={})


def test_too_large(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("patchloop.upload.MAX_BODY_BYTES", 10)
    with pytest.raises(UploadError, match="over the"):
        send_results(DOC * 50, "https://a.example/r", env=ACTIONS, http=Receiver().client())


# --- CLI -------------------------------------------------------------------------------


@pytest.fixture
def offline_scan(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Scans the direct-in-range fixture offline; returns the list of scans made."""
    import patchloop.scanner as scanner

    original = scanner.run_scan
    made: list[str] = []

    def offline(path: Path, cfg, only=None, **kw):  # type: ignore[no-untyped-def]
        made.append(path.name)
        return original(path, cfg, only, run=fake_osv_runner("direct-in-range"), **kw)

    monkeypatch.setattr("patchloop.cli.run_scan", offline)
    return made


PROJECT = str(FIXTURES / "uv" / "direct-in-range")


def test_cli_refuses_before_scanning_outside_actions(
    offline_scan: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ACTIONS:
        monkeypatch.delenv(name, raising=False)
    result = CliRunner().invoke(app, ["scan", PROJECT, "--send-results", "https://a.example/r"])
    assert result.exit_code == ExitCode.ERROR
    assert "only works in GitHub Actions" in result.output
    assert offline_scan == []


def test_cli_refuses_a_bad_url(offline_scan: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in ACTIONS.items():
        monkeypatch.setenv(name, value)
    result = CliRunner().invoke(app, ["scan", PROJECT, "--send-results", "http://a.example/r"])
    assert result.exit_code == ExitCode.ERROR
    assert "https://" in result.output
    assert offline_scan == []


def test_cli_sends_the_same_document_as_json(
    offline_scan: list[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for name, value in ACTIONS.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")  # CI sets its own; use a known one
    sent: list[tuple[str, str]] = []

    def fake_send(doc: str, url: str) -> int:
        sent.append((doc, url))
        return 202

    monkeypatch.setattr("patchloop.cli.send_results", fake_send)
    out = tmp_path / "r.json"
    result = CliRunner().invoke(
        app,
        ["scan", PROJECT, "--min-severity", "low", "--json", str(out),
         "--send-results", "https://a.example/r"],
    )  # fmt: skip
    assert result.exit_code == ExitCode.FINDINGS_REMAIN, result.output
    assert "Results sent to https://a.example" in result.output
    ((doc, url),) = sent
    assert url == "https://a.example/r"
    assert json.loads(doc) == json.loads(out.read_text("utf-8"))
    assert json.loads(doc)["github"]["repository"] == "o/r"


def test_cli_send_failure_warns_and_keeps_exit_code(
    offline_scan: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, value in ACTIONS.items():
        monkeypatch.setenv(name, value)

    def fail(doc: str, url: str) -> int:
        raise UploadError("https://a.example refused the results (401): bad token")

    monkeypatch.setattr("patchloop.cli.send_results", fail)
    result = CliRunner().invoke(
        app, ["scan", PROJECT, "--min-severity", "low", "--send-results", "https://a.example/r"]
    )
    assert result.exit_code == ExitCode.FINDINGS_REMAIN
    assert "results not sent" in result.output
    assert "::warning title=PatchLoop::results not sent" in result.output
