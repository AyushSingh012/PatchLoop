"""`fix --pick`: choosing which packages to fix."""

import shutil
from pathlib import Path

import pytest
from rich.console import Console
from typer.testing import CliRunner

from patchloop import cli
from patchloop.classify import NOT_PICKED, classify
from patchloop.cli import app
from patchloop.models import ExitCode, Finding, FixStatus, Severity, Upgrade, finding_key
from patchloop.pick import (
    PickError,
    group,
    package_picker,
    parse_packages,
    parse_selection,
    terminal_picker,
)
from patchloop.plan import Plan


def f(
    pkg: str,
    cve: str,
    sev: Severity = Severity.HIGH,
    version: str = "1.0",
    fixed: list[str] | None = None,
) -> Finding:
    return Finding(
        key=finding_key("PyPI", pkg, [cve]),
        advisory_id=cve,
        aliases=[cve],
        ecosystem="PyPI",
        package=pkg,
        installed_version=version,
        severity=sev,
        fixed_versions=fixed if fixed is not None else ["1.1"],
    )


@pytest.mark.parametrize(
    ("text", "picked"),
    [
        ("", [0, 1, 2, 3, 4]),
        ("all", [0, 1, 2, 3, 4]),
        ("none", []),
        ("2", [1]),
        ("1,3-4", [0, 2, 3]),
        ("4-2", [1, 2, 3]),
        (" 5 , 1 ", [0, 4]),
        ("1 2", [0, 1]),
        ("2,2,1-2", [0, 1]),
    ],
)
def test_parse_selection(text: str, picked: list[int]) -> None:
    assert parse_selection(text, 5) == picked


@pytest.mark.parametrize("text", ["0", "6", "1-9", "x", "2-a", "-"])
def test_parse_selection_rejects(text: str) -> None:
    with pytest.raises(PickError):
        parse_selection(text, 5)


def test_group_by_package_most_severe_first() -> None:
    findings = [
        f("requests", "CVE-1", Severity.MEDIUM, fixed=["2.32.0"]),
        f("Jinja2", "CVE-2", Severity.HIGH, fixed=["3.1.5"]),
        f("jinja2", "CVE-3", Severity.CRITICAL, fixed=["3.1.6"]),
        f("idna", "CVE-4", Severity.HIGH, fixed=[]),
        f("urllib3", "CVE-5", Severity.LOW, fixed=["2.0.7"]),
        f("urllib3", "CVE-6", Severity.LOW, fixed=[]),
    ]
    choices = group(findings)
    assert [c.package for c in choices] == ["Jinja2", "idna", "requests", "urllib3"]
    jinja = choices[0]
    assert jinja.severity is Severity.CRITICAL and len(jinja.findings) == 2
    assert jinja.fix_to == "3.1.6"  # the version that fixes both
    assert choices[1].fix_to == "none"
    assert choices[3].fix_to == "2.0.7 (partial)"


def test_terminal_picker_asks_again_after_a_bad_answer() -> None:
    findings = [f("a", "CVE-1", Severity.LOW), f("b", "CVE-2", Severity.CRITICAL)]
    answers = iter(["9", "1"])
    console = Console(record=True, width=120)
    picked = terminal_picker(console, ask=lambda _p: next(answers))(findings)
    assert [x.package for x in picked] == ["b"]  # #1 is the critical one
    text = console.export_text()
    assert "out of range" in text and "Fixing: b" in text


def test_terminal_picker_none_and_all() -> None:
    findings = [f("a", "CVE-1"), f("b", "CVE-2")]
    console = Console(record=True, width=120)
    assert terminal_picker(console, ask=lambda _p: "none")(findings) == []
    assert "Nothing picked" in console.export_text()
    assert len(terminal_picker(console, ask=lambda _p: "")(findings)) == 2


def test_classify_not_picked_is_skipped_unless_fixed_on_the_way() -> None:
    a, b, c = f("a", "CVE-1"), f("b", "CVE-2"), f("c", "CVE-3")
    ua = Upgrade(package="a", from_version="1.0", to_version="1.1", method="lock-upgrade",
                 finding_keys=[a.key])  # fmt: skip
    # c is upgraded as a parent of a, and its own advisory rides along
    uc = Upgrade(package="c", from_version="1.0", to_version="1.1", method="parent-upgrade",
                 finding_keys=[c.key])  # fmt: skip
    plan = Plan(upgrades=[ua, uc])
    results = classify(
        [a], [], [], plan, [ua, uc], {}, {}, [a, b, c], [], tests_ran=True, not_picked=[b, c]
    )
    by = {r.finding_key: r for r in results}
    assert by[a.key].status is FixStatus.FIXED_AND_VALIDATED
    assert by[b.key].status is FixStatus.SKIPPED and by[b.key].note == NOT_PICKED
    assert by[c.key].status is FixStatus.FIXED_AND_VALIDATED
    assert "not picked" in by[c.key].note


def test_cli_pick_needs_a_terminal(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"name": "x"}', "utf-8")
    (tmp_path / "package-lock.json").write_text("{}", "utf-8")
    result = CliRunner().invoke(app, ["fix", str(tmp_path), "--pick", "--dry-run"])
    assert result.exit_code == ExitCode.ERROR
    assert "--pick asks in the terminal" in result.output


def test_cli_pick_passes_a_picker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from patchloop.runner import FixOutcome

    (tmp_path / "package.json").write_text('{"name": "x"}', "utf-8")
    (tmp_path / "package-lock.json").write_text("{}", "utf-8")
    seen: dict[str, object] = {}

    def fake_fix(path: Path, cfg, only=None, **kw):  # type: ignore[no-untyped-def]
        seen.update(kw)
        return FixOutcome(exit_code=ExitCode.OK, dry_run=True)

    monkeypatch.setattr(cli, "run_fix", fake_fix)
    monkeypatch.setattr(cli, "_can_prompt", lambda: True)
    result = CliRunner().invoke(app, ["fix", str(tmp_path), "-i", "--dry-run"])
    assert result.exit_code == ExitCode.OK, result.output
    assert callable(seen["pick"])
    CliRunner().invoke(app, ["fix", str(tmp_path), "--dry-run"])
    assert seen["pick"] is None


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("osv-scanner") is None, reason="osv-scanner not installed")
def test_fix_only_the_picked_package(tmp_path: Path) -> None:
    """Real uv, osv-scanner and pytest: pick jinja2 only; requests stays as it was."""
    from patchloop.config import Config
    from patchloop.runner import run_fix
    from tests.test_fix_integration import _fixture_repo_module

    repo = _fixture_repo_module().make_fixture_repo("direct-in-range", tmp_path / "repo")
    offered: list[str] = []

    def only_jinja2(findings: list[Finding]) -> list[Finding]:
        offered.extend(x.package.lower() for x in findings)
        return [x for x in findings if x.package.lower() == "jinja2"]

    outcome = run_fix(repo, Config(severity_threshold="LOW"), push_pr=False, pick=only_jinja2)
    assert {"jinja2", "requests"} <= set(offered)
    assert outcome.report is not None
    by_key = {x.key: x for x in outcome.report.findings_before}
    status = {(by_key[r.finding_key].package.lower(), r.status) for r in outcome.report.results}
    assert ("jinja2", FixStatus.FIXED_AND_VALIDATED) in status
    assert ("requests", FixStatus.SKIPPED) in status
    assert not any(p == "requests" and s.counts_as_fixed for p, s in status)
    assert outcome.kept and {u.package for u in outcome.kept} == {"jinja2"}
    assert outcome.exit_code == ExitCode.FINDINGS_REMAIN  # requests is still open
    assert outcome.changed == ["uv.lock"]


# --- fix --only: the choice by name, without a terminal ----------------------------------


@pytest.mark.parametrize(
    ("text", "names"),
    [
        ("requests", ["requests"]),
        ("requests, Jinja2", ["requests", "Jinja2"]),
        ("a,,b a", ["a", "b"]),
        ("@scope/pkg,lodash.merge", ["@scope/pkg", "lodash.merge"]),
    ],
)
def test_parse_packages(text: str, names: list[str]) -> None:
    assert parse_packages(text) == names


@pytest.mark.parametrize("text", ["", " , ", "requests;rm", "$(id)", "-rf", "a" * 215])
def test_parse_packages_refuses(text: str) -> None:
    with pytest.raises(PickError):
        parse_packages(text)


def test_package_picker_matches_like_the_package_manager() -> None:
    a, b, c = f("Jinja2", "CVE-1"), f("jinja2", "CVE-2"), f("requests", "CVE-3")
    console = Console(record=True, width=200)
    picked = package_picker(["jinja2", "nope"], console)([a, b, c])
    assert picked == [a, b]  # every advisory of the package; PyPI ignores case
    out = console.export_text()
    assert "Fixing only: Jinja2" in out and "Not vulnerable here (or ignored): nope" in out
    assert package_picker(["JINJA_2"], Console(record=True))([f("jinja-2", "CVE-4")])
    assert package_picker(["nope"], Console(record=True))([a]) == []


def test_cli_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from patchloop.runner import FixOutcome

    (tmp_path / "package.json").write_text('{"name": "x"}', "utf-8")
    (tmp_path / "package-lock.json").write_text("{}", "utf-8")
    seen: dict[str, object] = {}

    def fake_fix(path: Path, cfg, only=None, **kw):  # type: ignore[no-untyped-def]
        seen.update(kw, threshold=cfg.severity_threshold)
        return FixOutcome(exit_code=ExitCode.OK, dry_run=True)

    monkeypatch.setattr(cli, "run_fix", fake_fix)
    run = CliRunner().invoke
    result = run(app, ["fix", str(tmp_path), "--only", "lodash,axios", "--dry-run"])
    assert result.exit_code == ExitCode.OK, result.output
    assert callable(seen["pick"])  # no terminal needed
    assert str(seen["threshold"]).upper().endswith("LOW")  # named packages: any severity
    run(app, ["fix", str(tmp_path), "--only", "lodash", "--min-severity", "HIGH", "--dry-run"])
    assert str(seen["threshold"]).upper().endswith("HIGH")
    result = run(app, ["fix", str(tmp_path), "--only", "a;b", "--dry-run"])
    assert result.exit_code == ExitCode.ERROR and "not a package name" in result.output
    result = run(app, ["fix", str(tmp_path), "--only", "a", "--pick", "--dry-run"])
    assert result.exit_code == ExitCode.ERROR and "use one of them" in result.output
