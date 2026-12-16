"""Stage 8 done-when, live: scanning an image with --image gives the same merged findings
as importing that scanner's JSON report. Runs real Docker and Trivy on the sample image
built from tests/data/imports/Dockerfile. (Wiz is covered with saved output in
test_images.py; a live Wiz scan needs a Wiz login and is not run here.)
"""

import json
import shutil
import subprocess
from datetime import date
from pathlib import Path

import pytest

from patchloop.config import Config
from patchloop.images import scan_image
from patchloop.scanner import run_scan
from tests.conftest import TESTS, docker_runs_linux, fixture_dir

pytestmark = [pytest.mark.integration]
needs_docker = pytest.mark.skipif(
    not (docker_runs_linux() and shutil.which("trivy") and shutil.which("osv-scanner")),
    reason="needs docker (Linux containers), trivy and osv-scanner",
)
IMAGE = "patchloop-sample:local"


@pytest.fixture(scope="module")
def sample_image() -> str:
    subprocess.run(
        ["docker", "build", "-q", "-t", IMAGE, str(TESTS / "data" / "imports")],
        check=True,
        capture_output=True,
    )
    return IMAGE


@needs_docker
def test_image_scan_equals_importing_the_report(sample_image: str, tmp_path: Path) -> None:
    project = fixture_dir("tests-break")
    cfg = Config(severity_threshold="LOW")
    report = scan_image(sample_image, "trivy", tmp_path / "manual").report

    imported = run_scan(project, cfg, today=date.today(), imports=[report])
    scanned = run_scan(
        project, cfg.model_copy(update={"images": [sample_image]}), today=date.today()
    )

    def keys(findings: list) -> set[tuple[str, str, bool, bool]]:  # type: ignore[type-arg]
        return {(f.package, f.advisory_id, f.in_lockfile, f.fixed_in_source) for f in findings}

    assert keys(scanned.findings) == keys(imported.findings)
    statuses = {(f.package, f.in_lockfile, f.fixed_in_source) for f in scanned.findings}
    assert ("urllib3", True, True) in statuses  # image older than the lockfile
    assert ("pip", False, False) in statuses  # only in the image
    assert any(f.ecosystem == "os" for f in scanned.findings)


# Old on purpose: it has known OS advisories. From the official image's public mirror, as
# Docker Hub refuses or limits pulls from CI runners.
REMOTE_IMAGE = "public.ecr.aws/docker/library/alpine:3.12.2"


@pytest.mark.skipif(not shutil.which("trivy"), reason="needs trivy")
def test_trivy_scans_a_registry_image_without_docker(tmp_path: Path) -> None:
    """--image with Trivy pulls from the registry itself; runs on Windows CI (no Linux
    containers there), so the scanner call, paths and report handling are covered."""
    scanned = scan_image(REMOTE_IMAGE, "trivy", tmp_path / "out")
    data = json.loads(scanned.report.read_text("utf-8"))
    assert data["ArtifactName"] == REMOTE_IMAGE
    assert any(r.get("Vulnerabilities") for r in data.get("Results") or [])
