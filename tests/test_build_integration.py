"""Stage 9 done-when, live: `fix --build` builds the image, scans it, fixes the lockfile,
rebuilds, rescans, and shows the fixed findings gone from the rebuilt image. The build arg
value never reaches a log, the report or the PR body, and every built image is removed.
"""

import importlib.util
import shutil
import subprocess
from pathlib import Path
from types import ModuleType

import pytest

from vulnpilot.config import BuildConfig, Config
from vulnpilot.runner import run_fix

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (shutil.which("docker") and shutil.which("trivy") and shutil.which("osv-scanner")),
        reason="needs docker, trivy and osv-scanner",
    ),
]
SECRET = "fake-build-secret-0123456789"  # noqa: S105 - test marker, not a credential


def _fixture_repo_module() -> ModuleType:
    path = Path(__file__).parent.parent / "scripts" / "fixture_repo.py"
    spec = importlib.util.spec_from_file_location("fixture_repo", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_build_fix_rebuild_rescan(tmp_path: Path) -> None:
    repo: Path = _fixture_repo_module().make_fixture_repo("image-build", tmp_path / "repo")
    cfg = Config(severity_threshold="LOW", build=BuildConfig(args=["FAKE_TOKEN"]))
    outcome = run_fix(repo, cfg, push_pr=False, build_args={"FAKE_TOKEN": SECRET})

    check = outcome.image_check
    assert check is not None and check.scanners == ["trivy"]
    assert check.total_after < check.total_before
    gone_packages = {g.split()[0] for g in check.gone}
    assert {"requests", "jinja2"} <= gone_packages
    assert outcome.changed == ["uv.lock"]
    # Docker keeps ARG values used by RUN steps in the image history: VulnPilot says so.
    assert any("FAKE_TOKEN" in w and "BuildKit secrets" in w for w in outcome.warnings)

    run_dir = outcome.run_dir
    assert run_dir is not None and outcome.body_path is not None
    assert "## Image check" in outcome.body_path.read_text("utf-8")
    logs = sorted((run_dir / "logs").glob("build-*.log"))
    assert [p.name for p in logs] == ["build-after.log", "build-before.log"]
    for p in run_dir.rglob("*"):
        if p.is_file() and p.suffix in {".log", ".json", ".md"}:
            assert SECRET not in p.read_text("utf-8", errors="ignore"), p
    assert "***" in logs[1].read_text("utf-8")  # the echoed value was redacted

    left = subprocess.run(
        ["docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}"],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    assert f"vulnpilot-{outcome.report.run_id.lower()}" not in left  # type: ignore[union-attr]
