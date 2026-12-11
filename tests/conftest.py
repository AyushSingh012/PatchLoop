import functools
import json
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
import yaml

from patchloop.proc import ProcResult, Runner

TESTS = Path(__file__).parent
FIXTURES = TESTS / "fixtures"
OSV_DATA = TESTS / "data" / "osv"
UV_FIXTURES = sorted(p.parent for p in FIXTURES.glob("uv/*/fixture.yaml"))
POETRY_FIXTURES = sorted(p.parent for p in FIXTURES.glob("poetry/*/fixture.yaml"))
JS_FIXTURES = sorted(
    p.parent for m in ("npm", "pnpm", "yarn") for p in FIXTURES.glob(f"{m}/*/fixture.yaml")
)
PIP_FIXTURES = sorted(p.parent for p in FIXTURES.glob("pip/*/fixture.yaml"))
ALL_FIXTURES = UV_FIXTURES + POETRY_FIXTURES + JS_FIXTURES + PIP_FIXTURES
PIP_DATA = TESTS / "data" / "pip"


@functools.cache
def docker_runs_linux() -> bool:
    """Docker is installed and runs Linux containers (Windows CI runners only run
    Windows containers, so building the Linux test images can't work there)."""
    if not shutil.which("docker"):
        return False
    try:
        info = subprocess.run(
            ["docker", "info", "--format", "{{.OSType}}"],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return info.returncode == 0 and info.stdout.strip() == "linux"


def fixture_dir(name: str) -> Path:
    [match] = [d for d in ALL_FIXTURES if d.name == name]
    return match


def fixture_spec(d: Path) -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load((d / "fixture.yaml").read_text("utf-8"))
    return data


def osv_data(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((OSV_DATA / f"{name}.json").read_text("utf-8"))
    return data


def fake_osv_runner(name: str, *, version: str = "2.7.1") -> Runner:
    """Answers osv-scanner calls from saved output; no network, no scanner needed."""
    payload = (OSV_DATA / f"{name}.json").read_text("utf-8")

    def run(cmd: Sequence[str]) -> ProcResult:
        if list(cmd[1:]) == ["--version"]:
            return ProcResult(0, f"osv-scanner version: {version}\n", "")
        has_vulns = bool(json.loads(payload).get("results"))
        return ProcResult(1 if has_vulns else 0, payload, "")

    return run


@pytest.fixture(scope="session")
def shared_osv_db(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """One local OSV database for the whole test run (36 MB; downloaded once)."""
    return tmp_path_factory.mktemp("osv-db")


@pytest.fixture(autouse=True)
def saved_pip_resolution(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Offline tests replay each pip fixture's saved `uv pip compile` output (live tests,
    marked integration, resolve for real)."""
    if request.node.get_closest_marker("integration"):
        return
    from patchloop import pipreqs

    real = pipreqs.resolve

    def resolve(
        project_dir: Path, paths: list[Path], env: object = None, **kw: object
    ) -> pipreqs.Resolved:
        saved = PIP_DATA / f"{project_dir.name}.txt"
        if saved.is_file() and not kw:
            return pipreqs.parse_compiled(saved.read_text("utf-8"))
        return real(project_dir, paths, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(pipreqs, "resolve", resolve)


@pytest.fixture(autouse=True)
def isolated_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shared_osv_db: Path) -> Path:
    """Keep raw scanner output out of the real ~/.cache during tests."""
    cache = tmp_path / "cache"
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache))
    monkeypatch.setenv("PATCHLOOP_OFFLINE", "1")  # no KEV / EPSS lookups unless a test asks
    monkeypatch.setenv("PATCHLOOP_OSV_DB", str(shared_osv_db))
    # The same console width on every machine and in CI (the CLI's consoles read the
    # terminal width once, at import).
    monkeypatch.setenv("COLUMNS", "200")
    from patchloop import cli

    monkeypatch.setattr(cli.console, "width", 200)
    monkeypatch.setattr(cli.err_console, "width", 200)
    return cache
