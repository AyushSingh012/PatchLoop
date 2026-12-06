"""Several projects in one run: which folders, --all, --skip, and the summary."""

import json
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from patchloop.cli import app
from patchloop.models import ExitCode
from patchloop.report.console import overall_exit_code
from patchloop.targets import TargetError, select
from tests.conftest import FIXTURES


def _npm(d: Path) -> None:
    d.mkdir(parents=True, exist_ok=True)
    (d / "package.json").write_text('{"name": "x"}', "utf-8")
    (d / "package-lock.json").write_text("{}", "utf-8")


def _tree(root: Path) -> Path:
    """repos/ holding: app (root project + client/ + server/), solo, notes (no project)."""
    _npm(root / "app")
    _npm(root / "app" / "client")
    _npm(root / "app" / "server")
    _npm(root / "app" / "node_modules" / "dep")  # never a project
    _npm(root / "solo")
    (root / "notes").mkdir()
    return root


def _labels(targets: list) -> list[str]:  # type: ignore[type-arg]
    return [t.label for t in targets]


def test_scan_expands_a_folder_that_is_not_a_project(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    got = select([root], all_projects=False, expand=True, cwd=root)
    assert _labels(got) == ["app", "app/client", "app/server", "solo"]


def test_a_project_folder_is_just_itself_unless_all(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    assert _labels(select([root / "app"], all_projects=False, expand=True, cwd=root)) == ["app"]
    everything = select([root / "app"], all_projects=True, expand=False, cwd=root)
    assert _labels(everything) == ["app", "app/client", "app/server"]


def test_fix_without_all_keeps_the_folder_so_detection_explains(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    assert _labels(select([root], all_projects=False, expand=False, cwd=root)) == [root.name]


def test_several_folders_dedupe_and_skip(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    got = select(
        [root / "solo", root / "app", root / "solo"],
        all_projects=True,
        expand=False,
        skip=["app/client", "server"],
        cwd=root,
    )
    assert _labels(got) == ["solo", "app"]
    with pytest.raises(TargetError):
        select([root / "solo"], all_projects=False, expand=True, skip=["solo"], cwd=root)


def test_overall_exit_code() -> None:
    assert overall_exit_code([0, 1, 0]) == 1
    assert overall_exit_code([0, 1, 2]) == 2
    assert overall_exit_code([0, 0]) == 0


def test_cli_scans_every_project_with_a_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two real fixtures side by side, scanned offline from saved osv-scanner output."""
    import patchloop.scanner as scanner
    from tests.conftest import fake_osv_runner

    for name in ("transitive", "direct-in-range"):
        subprocess.run(["cp", "-R", str(FIXTURES / "uv" / name), str(tmp_path / name)], check=True)
    original = scanner.run_scan

    def offline(path: Path, cfg, only=None, **kw):  # type: ignore[no-untyped-def]
        return original(path, cfg, only, run=fake_osv_runner(path.name), **kw)

    monkeypatch.setattr("patchloop.cli.run_scan", offline)
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "all.json"
    result = CliRunner().invoke(app, ["scan", "--min-severity", "low", "--json", str(out)])
    assert result.exit_code == ExitCode.FINDINGS_REMAIN, result.output
    assert "2 projects" in result.output and "transitive" in result.output
    payload = json.loads(out.read_text("utf-8"))
    assert [p["project"] for p in payload["projects"]] == ["direct-in-range", "transitive"]
    skipped = CliRunner().invoke(app, ["scan", "--skip", "direct-in-range"])
    assert "2 projects" not in skipped.output  # one project left: the usual single report


def test_cli_rejects_image_flags_with_several_projects(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    result = CliRunner().invoke(app, ["scan", str(root), "--image", "x:1"])
    assert result.exit_code == ExitCode.ERROR and "one project at a time" in result.output


def test_cli_fix_all_keeps_going_after_a_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from patchloop.detect import DetectError, detect_project
    from patchloop.runner import FixOutcome

    root = _tree(tmp_path)
    seen: list[str] = []

    def fake_fix(path: Path, cfg, only=None, **kw):  # type: ignore[no-untyped-def]
        detect_project(path)  # the real check: a folder of projects is refused here
        seen.append(path.name)
        if path.name == "client":
            raise DetectError("client is broken")
        return FixOutcome(exit_code=ExitCode.OK, dry_run=True)

    monkeypatch.setattr("patchloop.cli.run_fix", fake_fix)
    monkeypatch.chdir(root)
    plain = CliRunner().invoke(app, ["fix", "--dry-run"])
    assert plain.exit_code == ExitCode.ERROR and "--all" in plain.output and seen == []
    result = CliRunner().invoke(app, ["fix", "--all", "--dry-run", "--skip", "solo"])
    assert seen == ["app", "client", "server"]
    assert result.exit_code == ExitCode.ERROR
    assert "3 projects" in result.output and "client is broken" in result.output
    assert "dry run" in result.output
