"""Every fixture is complete, its spec parses, and its lockfile holds the seeded versions."""

import tomllib
from pathlib import Path
from typing import Literal

import pytest
import yaml
from pydantic import BaseModel, ConfigDict

from patchloop.detect import detect_project
from patchloop.js.lockfiles import read_lock
from patchloop.models import JS_MANAGERS, FixStatus, UpgradeMethod

FIXTURES = Path(__file__).parent / "fixtures"
FIXTURE_DIRS = sorted(p.parent for p in FIXTURES.glob("*/*/fixture.yaml"))


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ScanExpect(_Strict):
    package: str
    installed: str
    advisory: str
    direct: bool | None = None
    path: list[str] | None = None


class ResultExpect(_Strict):
    package: str
    status: FixStatus
    method: UpgradeMethod | None = None
    min_to_version: str | None = None
    note_contains: str | None = None


class FixExpect(_Strict):
    exit_code: Literal[0, 1, 2]
    changed_files: list[str]
    results: list[ResultExpect]
    error_contains: str | None = None


class Expected(_Strict):
    scan: list[ScanExpect]
    fix: FixExpect


class FixtureSpec(_Strict):
    description: str
    manager: Literal["uv", "poetry", "pip", "npm", "pnpm", "yarn"]
    seed: dict[str, str]
    expected: Expected


def load(d: Path) -> FixtureSpec:
    return FixtureSpec.model_validate(yaml.safe_load((d / "fixture.yaml").read_text("utf-8")))


def lockfile(d: Path) -> Path:
    return detect_project(d).lockfile


def locked_versions(d: Path) -> dict[str, str]:
    project = detect_project(d)
    if project.manager == "pip":
        from patchloop import pipreqs

        return pipreqs.resolve(d, pipreqs.files(d)).versions
    if project.manager in JS_MANAGERS:
        versions = read_lock(project.manager, project.lockfile).versions
        return {name: min(vs) for name, vs in versions.items()}
    lock = tomllib.loads(project.lockfile.read_text("utf-8"))
    return {p["name"]: p["version"] for p in lock["package"] if "version" in p}


def test_fixtures_exist() -> None:
    assert len(FIXTURE_DIRS) >= 7


@pytest.mark.parametrize("d", FIXTURE_DIRS, ids=lambda d: d.name)
def test_fixture_is_complete(d: Path) -> None:
    spec = load(d)
    if spec.manager in JS_MANAGERS:
        assert (d / "package.json").is_file()
        tests = [p for p in d.rglob("*.test.mjs") if "node_modules" not in p.parts]
        assert tests, "fixture needs its own tests"
    else:
        manifest = "requirements.txt" if spec.manager == "pip" else "pyproject.toml"
        assert (d / manifest).is_file()
        assert list(d.glob("**/tests/test_*.py")), "fixture needs its own tests"
    assert lockfile(d).is_file(), "run scripts/regen_fixtures.py"


@pytest.mark.parametrize("d", FIXTURE_DIRS, ids=lambda d: d.name)
def test_lockfile_holds_the_vulnerable_versions(d: Path) -> None:
    spec = load(d)
    locked = locked_versions(d)
    for pkg, version in spec.seed.items():
        assert locked.get(pkg) == version, f"{pkg} should be locked at {version}"
    for finding in spec.expected.scan:
        assert locked.get(finding.package) == finding.installed


@pytest.mark.parametrize("d", FIXTURE_DIRS, ids=lambda d: d.name)
def test_expected_results_are_consistent(d: Path) -> None:
    fix = load(d).expected.fix
    fixed = [r for r in fix.results if r.status.counts_as_fixed]
    for r in fixed:
        assert r.method is not None and r.min_to_version is not None
    if fix.exit_code == 2:
        assert fix.changed_files == [] and fix.error_contains
    if not fixed:
        assert fix.changed_files == []
