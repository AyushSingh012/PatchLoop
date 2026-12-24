"""Give every finding exactly one result state.

The rescan decides what is fixed, not whether an upgrade landed as planned: a package whose
own upgrade was left out can still have moved off its vulnerable version, because another
upgrade pulled it along (see :func:`_moved_along`).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from patchloop.config import IgnoreRule
from patchloop.models import (
    ExitCode,
    Finding,
    FixResult,
    FixStatus,
    Upgrade,
    ValidationResult,
    normalize_package,
)
from patchloop.plan import Plan
from patchloop.versions import parse, sort_versions

NOT_PICKED = "not picked this run (--pick)"
SAME_UPGRADE = "fixed by the same upgrade"
MOVED_ALONG = "moved along with"
"""Starts the note of a package fixed by another package's upgrade; the PR body looks for it."""

Versions = dict[str, set[str]]
"""Normalized package name -> every version installed."""


def same_issue(a: Finding, b: Finding) -> bool:
    """Same package and overlapping advisory IDs. The version is deliberately ignored."""
    return (
        a.ecosystem == b.ecosystem
        and normalize_package(a.package, a.ecosystem) == normalize_package(b.package, b.ecosystem)
        and bool(set(a.aliases) & set(b.aliases))
    )


def _tests_note(result: ValidationResult) -> str:
    names = ", ".join(result.failed_tests) or "tests failed"
    return f"breaks tests: {names}"


@dataclass
class _Moved:
    """How a vulnerable copy went away without an upgrade planned for that finding."""

    upgrade: Upgrade | None
    """To the version it is at now; None when the package is no longer installed."""
    note: str


def _arrived_at(old: str, versions: set[str]) -> str:
    """Which of ``versions`` the copy at ``old`` became: the lowest one above it, if any."""
    ordered = sort_versions(versions) or sorted(versions)
    was = parse(old)
    above = [v for v in ordered if was and (p := parse(v)) and p > was]
    return above[0] if above else ordered[-1]


def _moved_along(
    findings: list[Finding],
    kept: list[Upgrade],
    after: list[Finding],
    was: Versions,
    now: Versions,
) -> dict[tuple[str, str, str], _Moved]:
    """(package, version, finding key) -> how it got fixed without being planned.

    Both must hold: the vulnerable version is no longer installed, and the rescan no longer
    reports the issue. A finding that only dropped out of the scan is not called fixed.
    """
    gone: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in findings:
        pkg = normalize_package(f.package, f.ecosystem)
        before, current = was.get(pkg, set()), now.get(pkg, set())
        if not f.in_lockfile or f.fixed_in_source:
            continue
        if f.installed_version not in before or f.installed_version in current:
            continue
        # npm can hold several copies: one that was there before is another finding's. If
        # no new version came in, this copy was merged into one of those, so they count.
        others = before if current - before else set()
        if not any(same_issue(f, a) and a.installed_version not in others for a in after):
            gone[(pkg, f.installed_version)].append(f)

    out: dict[tuple[str, str, str], _Moved] = {}
    own_upgrade = {(u.package, u.from_version): u for u in kept}
    for (pkg, version), items in gone.items():
        if up := own_upgrade.get((pkg, version)):  # it fixed more than planned
            out.update({(pkg, version, f.key): _Moved(up, SAME_UPGRADE) for f in items})
            continue
        current = now.get(pkg, set())
        by = sorted({u.package for u in kept if pkg in u.parents and u.package != pkg})
        if not by and len(kept) == 1 and kept[0].package != pkg:
            by = [kept[0].package]
        cause = (
            f"the {' and '.join(by)} {'upgrades' if len(by) > 1 else 'upgrade'}"
            if by
            else "the other upgrades"
        )
        if current:
            own = {u.to_version for u in kept if u.package == pkg}
            arrived = (current - was[pkg] - own) or (current - was[pkg]) or current
            upgrade = Upgrade(
                package=pkg,
                from_version=version,
                to_version=_arrived_at(version, arrived),
                method="lock-upgrade",
                finding_keys=[f.key for f in items],
            )
            moved = _Moved(upgrade, f"{MOVED_ALONG} {cause}")
        else:
            moved = _Moved(None, f"{MOVED_ALONG} {cause}: no longer installed")
        for f in items:
            out[(pkg, version, f.key)] = moved
    return out


def classify(
    shown: list[Finding],
    ignored: list[tuple[Finding, IgnoreRule]],
    below_threshold: list[Finding],
    plan: Plan,
    kept: list[Upgrade],
    breakers: dict[str, ValidationResult],
    blocked: dict[str, str],
    before_all: list[Finding],
    after_shown: list[Finding],
    tests_ran: bool,
    *,
    after_all: list[Finding] | None = None,
    not_picked: list[Finding] | None = None,
    versions_before: Versions | None = None,
    versions_after: Versions | None = None,
) -> list[FixResult]:
    """``after_*`` must already exclude findings the lockfile now fixes (fixed_in_source).

    ``versions_*``: what was installed before any change, and with exactly ``kept`` applied.
    """
    results: list[FixResult] = []
    planned = {u.package: u for u in plan.upgrades}
    applied = {u.package: u for u in kept}
    # npm can install one package at several versions: match the upgrade for this version.
    planned_at = {(u.package, u.from_version): u for u in plan.upgrades}
    applied_at = {(u.package, u.from_version): u for u in kept}
    fixed_status = FixStatus.FIXED_AND_VALIDATED if tests_ran else FixStatus.FIXED_NOT_TESTED
    after_everything = after_all if after_all is not None else after_shown
    for f, rule in ignored:
        results.append(
            FixResult(
                finding_key=f.key,
                status=FixStatus.SKIPPED,
                note=f"ignored in config until {rule.expires}: {rule.reason}",
            )
        )
    moved = _moved_along(
        [*shown, *below_threshold, *(not_picked or [])],
        kept,
        after_everything,
        versions_before or {},
        versions_after or {},
    )
    left_out = [(f, "below the threshold", "below severity threshold") for f in below_threshold]
    left_out += [(f, "not picked", NOT_PICKED) for f in not_picked or []]
    for f, why, skip_note in left_out:
        pkg = normalize_package(f.package, f.ecosystem)
        up = applied_at.get((pkg, f.installed_version)) or applied.get(pkg)
        along = moved.get((pkg, f.installed_version, f.key))
        rode = up is not None and f.key in up.finding_keys
        if rode and not any(same_issue(f, a) for a in after_everything):
            results.append(
                FixResult(
                    finding_key=f.key,
                    status=fixed_status,
                    upgrade=up,
                    note=f"{why}; {SAME_UPGRADE}",
                )
            )
        elif along is not None:
            results.append(
                FixResult(
                    finding_key=f.key,
                    status=fixed_status,
                    upgrade=along.upgrade,
                    note=f"{why}; {along.note}",
                )
            )
        else:
            results.append(FixResult(finding_key=f.key, status=FixStatus.SKIPPED, note=skip_note))

    for f in shown:
        pkg = normalize_package(f.package, f.ecosystem)
        at = (pkg, f.installed_version)
        upgrade = applied_at.get(at) or planned_at.get(at) or applied.get(pkg) or planned.get(pkg)
        along = moved.get((*at, f.key))
        if f.fixed_in_source:
            status, note = (
                FixStatus.FIXED_IN_SOURCE,
                f"the lockfile already has {f.installed_version}; rebuild the image",
            )
        elif not f.in_lockfile:
            status, note = FixStatus.OUT_OF_SCOPE, "needs a base-image or Dockerfile change"
        elif along is not None and (at not in applied_at or f.key in plan.no_fix):
            status, upgrade, note = fixed_status, along.upgrade, along.note
        elif f.key in plan.no_fix:
            status, note = FixStatus.NO_SAFE_FIX, plan.no_fix[f.key]
        elif upgrade is None:
            status, note = FixStatus.NO_SAFE_FIX, "no upgrade was planned"
        elif at not in applied_at and pkg in breakers:
            status, note = FixStatus.FIXED_BUT_TESTS_FAILED, _tests_note(breakers[pkg])
        elif at not in applied_at and pkg in blocked:
            status, note = FixStatus.STILL_PRESENT, blocked[pkg]
        elif pkg in applied:
            # Other copies of the package (npm: several versions) may still be vulnerable;
            # only a copy at a version this upgrade did not replace counts against it.
            others = {u.from_version for u in plan.upgrades if u.package == pkg} - {
                upgrade.from_version
            }
            if any(same_issue(f, a) and a.installed_version not in others for a in after_shown):
                status, note = (
                    FixStatus.STILL_PRESENT,
                    f"still reported after upgrading to {upgrade.to_version}",
                )
            else:
                status, note = fixed_status, ""
                if upgrade.method == "parent-upgrade":
                    note = f"upgraded together with {', '.join(upgrade.parents)}"
        else:
            status, note = FixStatus.STILL_PRESENT, "upgrade was not applied"
        results.append(FixResult(finding_key=f.key, status=status, upgrade=upgrade, note=note))

    for a in after_shown:
        if not any(same_issue(a, b) for b in before_all):
            results.append(
                FixResult(
                    finding_key=a.key,
                    status=FixStatus.INTRODUCED,
                    note=f"{a.package} {a.installed_version} is affected by {a.advisory_id} "
                    "after the upgrades",
                )
            )
    return results


def exit_code(results: list[FixResult]) -> ExitCode:
    remaining = [
        r for r in results if r.status not in (FixStatus.SKIPPED,) and not r.status.counts_as_fixed
    ]
    return ExitCode.FINDINGS_REMAIN if remaining else ExitCode.OK
