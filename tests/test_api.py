from datetime import date
from pathlib import Path

import pytest

import patchloop
from patchloop import scanner
from patchloop.config import Config
from patchloop.scanner import ScanResult
from tests.conftest import fake_osv_runner, fixture_dir


def test_package_exposes_scan_and_fix() -> None:
    from patchloop import fix, scan

    assert callable(scan) and callable(fix)
    with pytest.raises(AttributeError):
        patchloop.nothing_here  # noqa: B018


def test_scan_from_python(monkeypatch: pytest.MonkeyPatch) -> None:
    original = scanner.run_scan

    def offline(
        path: Path,
        cfg: Config,
        imports: list[Path] | None = None,
        build_args: dict[str, str] | None = None,
    ) -> ScanResult:
        return original(
            path,
            cfg,
            run=fake_osv_runner("tests-break"),
            today=date(2026, 12, 5),
            imports=imports,
            build_args=build_args,
        )

    monkeypatch.setattr("patchloop.api.run_scan", offline)
    result = patchloop.scan(fixture_dir("tests-break"), min_severity="low")
    assert {f.package for f in result.shown} == {"requests", "jinja2"}
    only_high = patchloop.scan(fixture_dir("tests-break"), config={"severity_threshold": "HIGH"})
    assert {f.package for f in only_high.shown} == {"jinja2"}
