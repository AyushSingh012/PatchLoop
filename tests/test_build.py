from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vulnpilot import proc
from vulnpilot.build import (
    BuildError,
    BuildSpec,
    ImageCheck,
    build_image,
    compare,
    resolve_build_args,
)
from vulnpilot.models import Finding, FixResult, FixStatus, RunReport, Severity, finding_key
from vulnpilot.pr_body import BodyInput, body
from vulnpilot.proc import ProcResult

SECRET = "fake-build-secret-0123456789"  # noqa: S105 - test marker, not a credential


def test_build_args_from_config_env_and_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FEED_URL", "from-env")
    assert resolve_build_args(["FEED_URL"], ["OTHER=x"]) == {"FEED_URL": "from-env", "OTHER": "x"}
    monkeypatch.delenv("FEED_URL")
    with pytest.raises(BuildError, match="FEED_URL has no value"):
        resolve_build_args(["FEED_URL"], [])


def test_values_reach_docker_only_through_the_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: dict[str, object] = {}

    def fake(
        cmd: Sequence[str], *, env: Mapping[str, str] | None = None, **_: object
    ) -> ProcResult:
        seen["cmd"], seen["env"] = list(cmd), dict(env or {})
        return ProcResult(0, f"#5 build arg seen: {SECRET}\n", "")

    monkeypatch.setattr(proc, "run", fake)
    (tmp_path / "Dockerfile").write_text("FROM scratch\n")
    log = tmp_path / "build.log"
    build_image(BuildSpec(tmp_path / "Dockerfile", tmp_path, {"TOKEN": SECRET}), "t:1", log)
    cmd = seen["cmd"]
    assert isinstance(cmd, list) and "--build-arg" in cmd and "TOKEN" in cmd
    assert not any(SECRET in part for part in cmd)
    assert seen["env"]["TOKEN"] == SECRET  # type: ignore[index]
    assert SECRET not in log.read_text() and "***" in log.read_text()


def test_missing_dockerfile(tmp_path: Path) -> None:
    with pytest.raises(BuildError, match="no Dockerfile"):
        build_image(BuildSpec(tmp_path / "Dockerfile", tmp_path), "t:1", tmp_path / "l")


def f(pkg: str, cve: str, sev: Severity = Severity.HIGH) -> Finding:
    return Finding(
        key=finding_key("PyPI", pkg, [cve]),
        advisory_id=cve,
        aliases=[cve],
        ecosystem="PyPI",
        package=pkg,
        installed_version="1",
        severity=sev,
    )


def test_compare_counts_and_lists_what_is_gone() -> None:
    before = [f("requests", "CVE-1"), f("jinja2", "CVE-2", Severity.MEDIUM), f("zlib", "CVE-3")]
    after = [f("zlib", "CVE-3")]
    check = compare(before, after, ["trivy"])
    assert (check.total_before, check.total_after) == (3, 1)
    assert sorted(check.gone) == ["jinja2 CVE-2", "requests CVE-1"]


def test_pr_body_image_check_section() -> None:
    check = ImageCheck(scanners=["trivy", "wiz"])
    check.before.update({Severity.HIGH: 3, Severity.MEDIUM: 2})
    check.after.update({Severity.HIGH: 1})
    check.gone = ["requests CVE-1"]
    report = RunReport(
        run_id="r",
        repo="demo",
        commit_sha="0" * 40,
        started_at=datetime(2026, 12, 5, tzinfo=UTC),
        findings_before=[f("requests", "CVE-1")],
        results=[
            FixResult(finding_key=f("requests", "CVE-1").key, status=FixStatus.FIXED_AND_VALIDATED)
        ],
    )
    text = body(BodyInput(report, "origin/main", image_check=check))
    assert "## Image check" in text and "Trivy and Wiz" in text
    assert "**5 → 1 findings**" in text and "| high | 3 | 1 |" in text
    assert "- requests CVE-1" in text
