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

from patchloop.config import BuildConfig, Config
from patchloop.runner import run_fix
from tests.conftest import docker_runs_linux

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (docker_runs_linux() and shutil.which("trivy") and shutil.which("osv-scanner")),
        reason="needs docker (Linux containers), trivy and osv-scanner",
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
    # Docker keeps ARG values used by RUN steps in the image history: PatchLoop says so.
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
    assert f"patchloop-{outcome.report.run_id.lower()}" not in left  # type: ignore[union-attr]


NODE_DOCKERFILE = """FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts
"""


def test_node_image_build_fix_rebuild_rescan(tmp_path: Path) -> None:
    """A Node app image (the Next.js / React / Node case): node packages found in the image
    map to package-lock.json, and the rebuilt image no longer has the fixed ones."""
    repo: Path = _fixture_repo_module().make_fixture_repo("npm-direct-in-range", tmp_path / "web")
    (repo / "Dockerfile").write_text(NODE_DOCKERFILE, "utf-8")
    (repo / ".dockerignore").write_text("node_modules\ntest\n", "utf-8")
    for args in (["add", "-A"], ["commit", "-q", "-m", "add Dockerfile"]):
        subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)

    outcome = run_fix(repo, Config(severity_threshold="LOW", build=BuildConfig()), push_pr=False)

    check = outcome.image_check
    assert check is not None and check.total_after < check.total_before
    assert {"lodash", "minimist"} <= {g.split()[0] for g in check.gone}
    assert outcome.changed == ["package-lock.json"]
    assert outcome.report is not None
    node_hits = [
        f for f in outcome.report.findings_before
        if f.package == "lodash" and any(h.tool == "trivy" for h in f.sources)
    ]  # fmt: skip
    assert node_hits and all(f.ecosystem == "npm" and f.in_lockfile for f in node_hits)
