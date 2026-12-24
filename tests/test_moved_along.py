"""A package can be fixed by another package's upgrade, although its own was left out.

The case that showed it: mongoose 9.12.2 was planned (the lowest fixed version) next to
mongodb 7.9.0, but mongoose 9.12.2 only takes mongodb 7.8. Upgrading mongodb had already
moved mongoose to 9.13.6, and it was still reported as not fixed.
"""

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from patchloop.classify import classify, exit_code
from patchloop.config import Config
from patchloop.fixers.js_fix import JsFixer
from patchloop.models import (
    ExitCode,
    Finding,
    FixResult,
    FixStatus,
    Project,
    Severity,
    Upgrade,
    UpgradeMethod,
    ValidationResult,
    VersionRange,
    finding_key,
)
from patchloop.plan import Plan
from patchloop.pr_body import BodyInput, body
from patchloop.runner import FixOutcome, _commit_message, run_fix
from patchloop.scanner import ScanResult, apply_filters
from tests.test_pr_body import report


def f(pkg: str, cve: str, version: str, sev: Severity = Severity.HIGH) -> Finding:
    return Finding(
        key=finding_key("npm", pkg, [cve]), advisory_id=cve, aliases=[cve], ecosystem="npm",
        package=pkg, installed_version=version, severity=sev,
    )  # fmt: skip


def up(pkg: str, old: str, new: str, *findings: Finding, parents: tuple[str, ...] = ()) -> Upgrade:
    method: UpgradeMethod = "parent-upgrade" if parents else "lock-upgrade"
    return Upgrade(
        package=pkg, from_version=old, to_version=new, method=method,
        finding_keys=[x.key for x in findings], parents=list(parents),
    )  # fmt: skip


GOOSE = f("mongoose", "CVE-1", "9.6.1")
GOOSE_LOW = f("mongoose", "CVE-2", "9.6.1", Severity.MEDIUM)
DB = f("mongodb", "CVE-3", "7.2.0")
GOOSE_UP = up("mongoose", "9.6.1", "9.12.2", GOOSE)
DB_UP = up("mongodb", "7.2.0", "7.9.0", DB, parents=("mongoose",))
BEFORE = {"mongoose": {"9.6.1"}, "mongodb": {"7.2.0"}}
AFTER = {"mongoose": {"9.13.6"}, "mongodb": {"7.9.0"}}
BLOCKED = {"mongoose": "npm could not move mongoose to 9.12.2"}


def run(
    shown: list[Finding],
    *,
    after: list[Finding] | None = None,
    was: dict[str, set[str]] = BEFORE,
    now: dict[str, set[str]] = AFTER,
    plan: Plan | None = None,
    kept: list[Upgrade] | None = None,
    blocked: dict[str, str] = BLOCKED,
    breakers: dict[str, ValidationResult] | None = None,
    below: list[Finding] | None = None,
    not_picked: list[Finding] | None = None,
    tests_ran: bool = False,
) -> list[FixResult]:
    after = after or []
    return classify(
        shown, [], below or [], plan or Plan(upgrades=[DB_UP, GOOSE_UP]),
        [DB_UP] if kept is None else kept, breakers or {}, blocked,
        [*shown, *(below or []), *(not_picked or [])], after, tests_ran=tests_ran,
        after_all=after, not_picked=not_picked, versions_before=was, versions_after=now,
    )  # fmt: skip


def test_blocked_package_that_moved_along_is_fixed() -> None:
    results = run([DB, GOOSE])
    db, goose = results
    assert db.status is FixStatus.FIXED_NOT_TESTED and db.upgrade == DB_UP
    assert goose.status is FixStatus.FIXED_NOT_TESTED
    assert goose.upgrade is not None
    assert (goose.upgrade.from_version, goose.upgrade.to_version) == ("9.6.1", "9.13.6")
    assert goose.note == "moved along with the mongodb upgrade"
    assert exit_code(results) is ExitCode.OK
    assert run([GOOSE], tests_ran=True)[0].status is FixStatus.FIXED_AND_VALIDATED


def test_blocked_and_still_reported_stays_still_present() -> None:
    # At the new version, or because it never moved: the planned reason is kept.
    for now, version in ((AFTER, "9.13.6"), (BEFORE, "9.6.1")):
        [r] = run([GOOSE], after=[f("mongoose", "CVE-1", version)], now=now)
        assert r.status is FixStatus.STILL_PRESENT
        assert r.note == BLOCKED["mongoose"] and r.upgrade == GOOSE_UP


def test_only_missing_from_the_rescan_is_not_called_fixed() -> None:
    """Same version still installed: the scan lost it (say, a withdrawn advisory)."""
    [r] = run([GOOSE], now={**AFTER, "mongoose": {"9.6.1"}})
    assert r.status is FixStatus.STILL_PRESENT
    [r] = run([GOOSE], was={}, now={})  # nothing known about what is installed
    assert r.status is FixStatus.STILL_PRESENT


def test_one_of_two_copies_moved_along() -> None:
    old = f("mongoose", "CVE-1", "8.0.0")  # the same CVE, so the same key
    was = {**BEFORE, "mongoose": {"9.6.1", "8.0.0"}}
    now = {**AFTER, "mongoose": {"9.13.6", "8.0.0"}}
    moved, stayed = run([GOOSE, old], after=[old], was=was, now=now)
    assert moved.status is FixStatus.FIXED_NOT_TESTED
    assert moved.upgrade is not None and moved.upgrade.to_version == "9.13.6"
    assert stayed.status is FixStatus.STILL_PRESENT


def test_a_copy_merged_into_a_vulnerable_one_is_not_fixed() -> None:
    other = f("mongoose", "CVE-1", "9.7.0")
    was = {**BEFORE, "mongoose": {"9.6.1", "9.7.0"}}
    results = run([GOOSE, other], after=[other], was=was, now={"mongoose": {"9.7.0"}})
    assert {r.status for r in results} == {FixStatus.STILL_PRESENT}


def test_the_other_copys_target_is_not_shown_as_where_it_went() -> None:
    old = f("mongoose", "CVE-9", "8.0.0")
    old_up = up("mongoose", "8.0.0", "9.9.0", old)
    was = {**BEFORE, "mongoose": {"9.6.1", "8.0.0"}}
    now = {**AFTER, "mongoose": {"9.13.6", "9.9.0"}}
    moved, kept = run(
        [GOOSE, old], was=was, now=now, kept=[DB_UP, old_up],
        plan=Plan(upgrades=[DB_UP, old_up, GOOSE_UP]),
    )  # fmt: skip
    assert moved.upgrade is not None and moved.upgrade.to_version == "9.13.6"
    assert kept.upgrade == old_up and kept.status is FixStatus.FIXED_NOT_TESTED


def test_package_that_is_no_longer_installed() -> None:
    [r] = run([GOOSE], now={"mongodb": {"7.9.0"}})
    assert r.status is FixStatus.FIXED_NOT_TESTED and r.upgrade is None
    assert r.note == "moved along with the mongodb upgrade: no longer installed"


def test_findings_with_no_plan_or_a_dropped_upgrade_move_along_too() -> None:
    major = Plan(upgrades=[DB_UP], no_fix={GOOSE.key: "needs a major upgrade"})
    [r] = run([GOOSE], plan=major, blocked={})
    assert r.status is FixStatus.FIXED_NOT_TESTED
    [r] = run([GOOSE], plan=major, blocked={}, after=[f("mongoose", "CVE-1", "9.13.6")])
    assert r.status is FixStatus.NO_SAFE_FIX

    failed = {"mongoose": ValidationResult(ran=True, passed=False, failed_tests=["t"])}
    [r] = run([GOOSE], blocked={}, breakers=failed, tests_ran=True)
    assert r.status is FixStatus.FIXED_AND_VALIDATED
    [r] = run([GOOSE], blocked={}, breakers=failed, tests_ran=True, now=BEFORE, after=[GOOSE])
    assert r.status is FixStatus.FIXED_BUT_TESTS_FAILED


def test_an_upgrade_that_fixed_more_than_planned() -> None:
    more = f("mongodb", "CVE-4", "7.2.0")
    plan = Plan(upgrades=[DB_UP], no_fix={more.key: "needs a major upgrade"})
    [r] = run([more], plan=plan, blocked={})
    assert r.status is FixStatus.FIXED_NOT_TESTED and r.upgrade == DB_UP
    assert r.note == "fixed by the same upgrade"


def test_left_out_findings_move_along() -> None:
    [below] = run([], below=[GOOSE_LOW])
    assert below.status is FixStatus.FIXED_NOT_TESTED
    assert below.note == "below the threshold; moved along with the mongodb upgrade"
    [skipped] = run([], not_picked=[GOOSE])
    assert skipped.note == "not picked; moved along with the mongodb upgrade"
    [skipped] = run([], not_picked=[GOOSE], after=[f("mongoose", "CVE-1", "9.13.6")])
    assert skipped.status is FixStatus.SKIPPED


def test_the_note_names_what_moved_it() -> None:
    bson = up("bson", "6.0.0", "6.1.0", parents=("mongoose",))
    kerberos = up("kerberos", "2.0.0", "2.1.0")
    [r] = run([GOOSE], kept=[DB_UP, bson, kerberos])
    assert r.note == "moved along with the bson and mongodb upgrades"
    [r] = run([GOOSE], kept=[kerberos])
    assert r.note == "moved along with the kerberos upgrade"  # the only one there was
    [r] = run([GOOSE], kept=[kerberos, up("ms", "1.0.0", "2.0.0")])
    assert r.note == "moved along with the other upgrades"


def test_nothing_kept_means_nothing_moved() -> None:
    [r] = run([GOOSE], kept=[], now=BEFORE, after=[GOOSE])
    assert r.status is FixStatus.STILL_PRESENT


def test_pr_and_commit_show_the_real_version() -> None:
    results = run([DB, GOOSE], below=[GOOSE_LOW])
    rpt = report([])
    rpt.findings_before, rpt.results = [DB, GOOSE, GOOSE_LOW], results
    text = body(BodyInput(report=rpt, base_ref="main"))
    assert "fixes **3 vulnerabilities** in 2 packages" in text
    [row] = [ln for ln in text.splitlines() if ln.startswith("| `mongoose`")]
    assert "9.6.1 → 9.13.6" in row and "CVE-1" in row and "CVE-2" in row
    assert row.endswith("| moved along with the mongodb upgrade |")
    assert "9.12.2" not in text and "Not fixed" not in text

    outcome = FixOutcome(exit_code=ExitCode.OK, report=rpt, kept=[DB_UP])
    lines = _commit_message(outcome, rpt, "title").splitlines()
    assert lines[2:4] == [
        "- mongodb 7.2.0 -> 7.9.0: CVE-3",
        "- mongoose 9.6.1 -> 9.13.6: CVE-2, CVE-1",
    ]

    results = run([GOOSE], now={"mongodb": {"7.9.0"}})
    rpt.findings_before, rpt.results = [GOOSE], results
    assert "| `mongoose` | removed |" in body(BodyInput(report=rpt, base_ref="main"))
    assert "- mongoose removed: CVE-1" in _commit_message(outcome, rpt, "title")


def test_two_copies_get_a_row_each() -> None:
    old = f("mongoose", "CVE-9", "8.0.0")
    rpt = report(
        [
            (GOOSE, FixStatus.FIXED_AND_VALIDATED, GOOSE_UP, ""),
            (old, FixStatus.FIXED_AND_VALIDATED, up("mongoose", "8.0.0", "8.0.1"), ""),
        ]
    )
    text = body(BodyInput(report=rpt, base_ref="main"))
    assert "| `mongoose` | 9.6.1 → 9.12.2 | [CVE-1]" in text
    assert "| `mongoose` | 8.0.0 → 8.0.1 | [CVE-9]" in text


# --- a whole run, with npm and the scanner played by the functions below ----------------------

FIXED_IN = {"mongoose": "9.12.2", "mongodb": "7.9.0"}
NEEDS = {"9.6.1": "7.2.0", "9.12.2": "7.8.0", "9.13.6": "7.9.0"}  # mongoose -> its mongodb


def write_lock(folder: Path, goose: str) -> None:
    entries: dict[str, Any] = {"": {"name": "app", "dependencies": {"mongoose": "^9.6.1"}}}
    for name, version in (("mongoose", goose), ("mongodb", NEEDS[goose])):
        entries[f"node_modules/{name}"] = {
            "version": version,
            "resolved": f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz",
        }
    entries["node_modules/mongoose"]["dependencies"] = {"mongodb": NEEDS[goose]}
    lock = {"name": "app", "lockfileVersion": 3, "requires": True, "packages": entries}
    (folder / "package-lock.json").write_text(json.dumps(lock, indent=2), "utf-8")


def test_whole_run_reports_what_the_rescan_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "app"
    repo.mkdir()
    manifest = {"name": "app", "version": "1.0.0", "dependencies": {"mongoose": "^9.6.1"}}
    (repo / "package.json").write_text(json.dumps(manifest, indent=2) + "\n", "utf-8")
    write_lock(repo, "9.6.1")
    for args in (
        ["init", "-q", "-b", "main"], ["config", "user.name", "t"],
        ["config", "user.email", "t@example.invalid"], ["add", "-A"], ["commit", "-qm", "x"],
    ):  # fmt: skip
        subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)

    def npm(self: JsFixer, cmd: list[str]) -> None:
        if cmd[:2] == ["npm", "update"]:
            pinned = "9.12.2" in self.lockfile.read_text("utf-8")
            write_lock(self.project_dir, "9.12.2" if pinned else "9.13.6")
        elif json.loads(self.manifest_path.read_text("utf-8"))["dependencies"]["mongoose"] == (
            "9.12.2"
        ):
            write_lock(self.project_dir, "9.12.2")

    def scan(project: Project, cfg: Config, run_id: str, raw: Path, only: Any = None,
             **_: Any) -> ScanResult:  # fmt: skip
        packages = json.loads(project.lockfile.read_text("utf-8"))["packages"]
        found = []
        for i, (name, fixed) in enumerate(FIXED_IN.items()):
            version = packages[f"node_modules/{name}"]["version"]
            if tuple(map(int, version.split("."))) < tuple(map(int, fixed.split("."))):
                item = f(name, f"CVE-{i}", version)
                item.fixed_versions = [fixed]
                item.affected_ranges = [VersionRange(introduced="0", fixed=fixed)]
                found.append(item)
        result = ScanResult(project=project, run_id=run_id, raw_dir=raw, findings=found)
        apply_filters(result, cfg, only)
        return result

    class Index:
        def releases(self, package: str) -> list[str]:
            return {"mongoose": list(NEEDS), "mongodb": list(NEEDS.values())}[package]

    monkeypatch.setattr(JsFixer, "_run", npm)
    monkeypatch.setattr("patchloop.runner.scan_project", scan)
    cfg = Config.model_validate({"validate": {"test": "none"}})
    outcome = run_fix(repo, cfg, push_pr=False, index=Index())

    assert outcome.report is not None and outcome.exit_code is ExitCode.OK
    assert outcome.blocked == {"mongoose": "npm could not move mongoose to 9.12.2"}
    got = {r.finding_key.split("|")[1]: r for r in outcome.report.results}
    assert {r.status for r in got.values()} == {FixStatus.FIXED_NOT_TESTED}
    goose = got["mongoose"].upgrade
    assert goose is not None and goose.to_version == "9.13.6"
    assert outcome.pr_title == "PatchLoop: fix 2 vulnerabilities (mongodb, mongoose)"
