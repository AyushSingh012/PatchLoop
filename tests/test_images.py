import json
import shutil
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest
from typer.testing import CliRunner

from patchloop import proc
from patchloop.cli import app
from patchloop.config import Config
from patchloop.images import ImageScanError, parse_scanners, scan_image
from patchloop.models import ExitCode
from patchloop.proc import ProcResult
from patchloop.scanner import run_scan
from tests.conftest import TESTS, fixture_dir

IMPORTS = TESTS / "data" / "imports"
IMAGE = "patchloop-sample:local"
REAL_RUN = proc.run


class FakeTools:
    """Plays trivy / wizcli / docker by copying the sample reports to --output paths."""

    def __init__(self, *, trivy_export_fails: bool = False, wiz_exit: int = 4) -> None:
        self.calls: list[list[str]] = []
        self.trivy_export_fails = trivy_export_fails
        self.wiz_exit = wiz_exit

    def __call__(
        self,
        cmd: Sequence[str],
        *,
        cwd: Path | None = None,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ProcResult:
        args = list(cmd)
        self.calls.append(args)
        if args[0] == "trivy":
            if self.trivy_export_fails and "--input" not in args:
                return ProcResult(1, "", "unable to export the image: content digest x: not found")
            out = Path(args[args.index("--output") + 1])
            shutil.copy(IMPORTS / "trivy-image.json", out)
            return ProcResult(0, "", "")
        if args[0] == "docker":
            Path(args[args.index("-o") + 1]).write_bytes(b"tar")
            return ProcResult(0, "", "")
        if args[0] == "wizcli":
            out = Path(args[args.index("--json-output-file") + 1])
            data = json.loads((IMPORTS / "wiz-image.json").read_text("utf-8"))
            data["result"]["secrets"] = [{"path": "x", "snippet": "FAKE-SECRET-NOT-REAL"}]
            out.write_text(json.dumps(data), "utf-8")
            return ProcResult(self.wiz_exit, "", "")
        return REAL_RUN(cmd, cwd=cwd, timeout=timeout, env=env)


@pytest.fixture
def tools(monkeypatch: pytest.MonkeyPatch) -> FakeTools:
    fake = FakeTools()
    monkeypatch.setattr(proc, "run", fake)
    return fake


def test_parse_scanners() -> None:
    assert parse_scanners("trivy") == ["trivy"]
    assert parse_scanners("Trivy, wiz,trivy") == ["trivy", "wiz"]
    with pytest.raises(ValueError, match="unknown scanner"):
        parse_scanners("grype")


def test_trivy_scan_writes_a_report(tools: FakeTools, tmp_path: Path) -> None:
    scan = scan_image(IMAGE, "trivy", tmp_path)
    assert scan.report.is_file()
    assert tools.calls[0][:4] == ["trivy", "image", "--scanners", "vuln"]


def test_trivy_falls_back_to_saving_the_local_platform(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake = FakeTools(trivy_export_fails=True)
    monkeypatch.setattr(proc, "run", fake)
    scan = scan_image(IMAGE, "trivy", tmp_path, platform_="linux/amd64")
    docker = next(c for c in fake.calls if c[0] == "docker")
    assert docker[:4] == ["docker", "save", "--platform", "linux/amd64"]
    data = json.loads(scan.report.read_text("utf-8"))
    assert data["ArtifactName"] == IMAGE
    assert not list(tmp_path.glob("*.tar"))  # the temporary image file is removed


def test_wiz_policy_failure_is_still_a_report_and_secrets_are_dropped(
    tools: FakeTools, tmp_path: Path
) -> None:
    scan = scan_image(IMAGE, "wiz", tmp_path)
    text = scan.report.read_text("utf-8")
    assert "FAKE-SECRET-NOT-REAL" not in text
    assert json.loads(text)["result"]["secrets"] == []


def test_wiz_bad_credentials_are_explained(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def fail(cmd: Sequence[str], **_: object) -> ProcResult:
        return ProcResult(1, "", "Error: 401 invalid_client")

    monkeypatch.setattr(proc, "run", fail)
    with pytest.raises(ImageScanError, match="wizcli auth"):
        scan_image(IMAGE, "wiz", tmp_path)


def test_scan_with_both_scanners_merges_into_one_finding(tools: FakeTools) -> None:
    from tests.conftest import fake_osv_runner

    cfg = Config(severity_threshold="LOW", images=[IMAGE], image_scanners=["trivy", "wiz"])
    result = run_scan(fixture_dir("tests-break"), cfg, run=fake_osv_runner("tests-break"))
    [hit] = [f for f in result.findings if "CVE-2024-35195" in f.aliases]
    assert {h.tool for h in hit.sources} == {"osv-scanner", "trivy", "wiz"}
    assert all(h.target == f"image:{IMAGE}" for h in hit.sources if h.tool != "osv-scanner")


def test_cli_rejects_an_unknown_scanner() -> None:
    result = CliRunner().invoke(
        app, ["scan", str(fixture_dir("tests-break")), "--image", IMAGE, "--scanner", "grype"]
    )
    assert result.exit_code == ExitCode.ERROR and "unknown scanner" in result.output


def test_reports_are_scrubbed_of_build_arg_values(tools: FakeTools, tmp_path: Path) -> None:
    # The sample image's history mentions "pip install", standing in for a baked-in value.
    scan = scan_image(IMAGE, "trivy", tmp_path, secrets={"TOKEN": "pip install"})
    text = scan.report.read_text("utf-8")
    assert scan.leaked == ("TOKEN",)
    assert "pip install" not in text and "ImageConfig" not in text


def test_ordinary_build_args_do_not_break_the_report(tmp_path: Path) -> None:
    """Masking works on text values only, so a value like "true" can't turn JSON booleans
    into "***" and break the report. A non-ASCII secret is masked, not left escaped."""
    from patchloop.images import _scrub

    secret = "pässwörd-0123"  # noqa: S105 - test marker
    report = tmp_path / "wiz.json"
    report.write_text(
        json.dumps({"ok": True, "path": "/usr/lib/python3.12", "cmd": f"echo {secret}"}), "utf-8"
    )
    leaked = _scrub(report, "wiz", {"DEV": "true", "S": secret})
    data = json.loads(report.read_text("utf-8"))
    assert data == {"ok": True, "path": "/usr/lib/python3.12", "cmd": "echo ***"}
    assert leaked == ("S",)


def test_tool_output_that_is_not_utf8_does_not_crash() -> None:
    result = REAL_RUN(["printf", "\\377abc"])
    assert result.ok and result.stdout.endswith("abc")
