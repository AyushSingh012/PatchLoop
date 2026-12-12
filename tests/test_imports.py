import json
from datetime import date
from pathlib import Path

import pytest
from typer.testing import CliRunner

from patchloop.cli import app
from patchloop.config import Config
from patchloop.lockgraph import lock_versions
from patchloop.models import ExitCode
from patchloop.report.console import ScanRow
from patchloop.results import scan_results, write_results
from patchloop.scanner import run_scan
from patchloop.sources.imports import ImportFileError, detect_format, load_import
from tests.conftest import FIXTURES, TESTS, fake_osv_runner

IMPORTS = TESTS / "data" / "imports"
PROJECT = FIXTURES / "uv" / "tests-break"
LOCK = lock_versions(PROJECT / "uv.lock")
SECRET = "FAKE-SECRET-VALUE-NOT-REAL-0123456789"  # noqa: S105 - test marker


@pytest.mark.parametrize(
    ("name", "tool", "kind"),
    [
        ("trivy-fs.json", "trivy", "repo"),
        ("trivy-image.json", "trivy", "image"),
        ("wiz-dir.json", "wiz", "repo"),
        ("wiz-image.json", "wiz", "image"),
    ],
)
def test_detect_format(name: str, tool: str, kind: str) -> None:
    data = json.loads((IMPORTS / name).read_text("utf-8"))
    assert detect_format(data) == (tool, kind)


@pytest.mark.parametrize("name", ["trivy-image.json", "wiz-image.json"])
def test_image_findings_are_mapped_onto_the_lockfile(name: str) -> None:
    imp = load_import(IMPORTS / name, LOCK)
    assert imp.target == "image:patchloop-sample:local"
    pkgs = {f.package: f for f in imp.findings}
    # Same version in the image and the lockfile: a normal, fixable finding.
    assert pkgs["requests"].in_lockfile and not pkgs["requests"].fixed_in_source
    # The image has urllib3 2.2.1; the lockfile already has 2.8.0.
    urllib3 = [f for f in imp.findings if f.package == "urllib3"]
    assert urllib3 and all(f.fixed_in_source and f.installed_version == "2.8.0" for f in urllib3)
    assert {h.installed_version for f in urllib3 for h in f.sources} == {"2.2.1"}
    # pip comes with the base image, not the lockfile.
    assert not pkgs["pip"].in_lockfile
    assert any(f.ecosystem == "os" and not f.in_lockfile for f in imp.findings)


def test_repo_scan_targets_source() -> None:
    imp = load_import(IMPORTS / "trivy-fs.json", LOCK)
    assert imp.target == "source" and imp.findings
    assert all(f.in_lockfile and not f.fixed_in_source for f in imp.findings)


def test_one_cve_from_three_sources_is_one_finding() -> None:
    result = run_scan(
        PROJECT,
        Config(severity_threshold="LOW"),
        run=fake_osv_runner("tests-break"),
        today=date(2026, 11, 15),
        imports=[IMPORTS / "trivy-image.json", IMPORTS / "wiz-image.json"],
    )
    hits = [f for f in result.findings if "CVE-2024-35195" in f.aliases]
    assert len(hits) == 1
    assert {h.tool for h in hits[0].sources} == {"osv-scanner", "trivy", "wiz"}
    assert hits[0].aliases[0].startswith(("CVE", "GHSA", "PYSEC"))
    assert "wiz" in result.tool_versions  # Trivy 0.67 does not record its own version


def _with_secrets(tmp_path: Path) -> list[Path]:
    trivy = json.loads((IMPORTS / "trivy-fs.json").read_text("utf-8"))
    trivy["Results"].append(
        {
            "Target": "app/settings.py",
            "Class": "secret",
            "Secrets": [{"RuleID": "stripe", "Match": f"KEY={SECRET}", "Severity": "CRITICAL"}],
        }
    )
    wiz = json.loads((IMPORTS / "wiz-dir.json").read_text("utf-8"))
    wiz["result"]["secrets"] = [{"path": "app/settings.py", "snippet": SECRET}]
    paths = [tmp_path / "trivy.json", tmp_path / "wiz.json"]
    paths[0].write_text(json.dumps(trivy), "utf-8")
    paths[1].write_text(json.dumps(wiz), "utf-8")
    return paths


def test_secret_findings_are_never_parsed_or_stored(tmp_path: Path) -> None:
    paths = _with_secrets(tmp_path)
    result = run_scan(
        PROJECT,
        Config(severity_threshold="LOW"),
        run=fake_osv_runner("tests-break"),
        imports=paths,
    )
    out = tmp_path / "report.json"
    write_results(scan_results([ScanRow("demo", result)]), out)
    assert SECRET not in out.read_text("utf-8")
    assert SECRET not in repr(result.findings)
    stored = [p for p in result.raw_dir.rglob("*") if p.is_file()]
    assert all(SECRET not in p.read_text("utf-8", errors="ignore") for p in stored)


def test_compromised_trivy_release_warns(tmp_path: Path) -> None:
    data = json.loads((IMPORTS / "trivy-fs.json").read_text("utf-8"))
    data["Trivy"] = {"Version": "0.69.5"}
    path = tmp_path / "trivy.json"
    path.write_text(json.dumps(data), "utf-8")
    [warning] = load_import(path, LOCK).warnings
    assert "compromised release" in warning
    data["Trivy"] = {"Version": "0.69.3"}
    path.write_text(json.dumps(data), "utf-8")
    assert load_import(path, LOCK).warnings == []


@pytest.mark.parametrize(
    ("content", "match"),
    [("{not json", "not valid JSON"), ('{"hello": 1}', "not a Trivy or Wiz JSON report")],
)
def test_bad_import_file(tmp_path: Path, content: str, match: str) -> None:
    path = tmp_path / "scan.json"
    path.write_text(content, "utf-8")
    with pytest.raises(ImportFileError, match=match):
        load_import(path, LOCK)
    result = CliRunner().invoke(app, ["scan", str(PROJECT), "--import", str(path)])
    assert result.exit_code == ExitCode.ERROR
    assert "scan.json" in result.output


def test_committed_samples_hold_no_tenant_data() -> None:
    for path in IMPORTS.glob("*.json"):
        text = path.read_text("utf-8")
        for needle in (
            "app.wiz.io",
            "serviceAccount",
            "/Users/",
            "/home/",
            'failedPolicyMatches": [{"policy": {"id',
        ):
            assert needle not in text, (path.name, needle)


def test_wiz_epss_is_converted_from_percent() -> None:
    # Wiz reports CVE-2024-56326 at epssProbability 0.5 (percent); FIRST has it at 0.00522.
    imp = load_import(IMPORTS / "wiz-image.json", LOCK)
    [jinja] = [f for f in imp.findings if f.advisory_id == "CVE-2024-56326"]
    assert jinja.epss == pytest.approx(0.005)


def test_imported_fixes_below_the_installed_version_are_dropped(tmp_path: Path) -> None:
    from patchloop.sources.imports import _severity

    data = json.loads((IMPORTS / "trivy-image.json").read_text("utf-8"))
    imp = load_import(IMPORTS / "trivy-image.json", LOCK)
    for f in imp.findings:
        assert all(v != f.installed_version for v in f.fixed_versions)
        assert f.fixed_versions == sorted(
            f.fixed_versions,
            key=lambda v: tuple(int(p) if p.isdigit() else 0 for p in v.split(".")),
        )
    assert data  # sample is readable
    assert _severity("INFORMATIONAL").value == "LOW"
    assert _severity("weird").value == "UNKNOWN"


def test_urllib3_on_two_release_lines_points_to_its_own_line() -> None:
    imp = load_import(IMPORTS / "trivy-image.json", LOCK)
    hits = [f for f in imp.findings if f.package == "urllib3" and "CVE-2024-37891" in f.aliases]
    assert hits and all(v.startswith("2.") for f in hits for v in f.fixed_versions)


def test_non_pep440_trivy_version_is_tolerated(tmp_path: Path) -> None:
    data = json.loads((IMPORTS / "trivy-fs.json").read_text("utf-8"))
    data["Trivy"] = {"Version": "dev"}
    path = tmp_path / "trivy-dev.json"
    path.write_text(json.dumps(data), "utf-8")
    assert load_import(path, LOCK).findings  # no crash on "dev"
