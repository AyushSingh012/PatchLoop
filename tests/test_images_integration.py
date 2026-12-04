"""Stage 8 done-when, live: scanning an image with --image gives the same merged findings
as importing that scanner's JSON report. Runs real Docker and Trivy on the sample image
built from tests/data/imports/Dockerfile. (Wiz is covered with saved output in
test_images.py; a live Wiz scan needs a Wiz login and is not run here.)
"""

import shutil
import subprocess
from datetime import date
from pathlib import Path

import pytest

from tests.conftest import TESTS, fixture_dir
from vulnpilot.config import Config
from vulnpilot.images import scan_image
from vulnpilot.scanner import run_scan

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (shutil.which("docker") and shutil.which("trivy") and shutil.which("osv-scanner")),
        reason="needs docker, trivy and osv-scanner",
    ),
]
IMAGE = "vulnpilot-sample:local"


@pytest.fixture(scope="module")
def sample_image() -> str:
    subprocess.run(
        ["docker", "build", "-q", "-t", IMAGE, str(TESTS / "data" / "imports")],
        check=True,
        capture_output=True,
    )
    return IMAGE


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
