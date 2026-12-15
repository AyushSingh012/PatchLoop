"""Choosing which vulnerable packages a fix works on: `fix --pick` (in the terminal) and
`fix --only` (by name, e.g. from a dashboard)."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from rich.console import Console
from rich.table import Table

from patchloop.models import Finding, Severity, normalize_package
from patchloop.versions import sort_versions

Picker = Callable[[list[Finding]], list[Finding]]
"""Gets the findings a run would fix; returns the ones to fix."""


class PickError(ValueError):
    pass


@dataclass
class PackageChoice:
    package: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def severity(self) -> Severity:
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    @property
    def installed(self) -> str:
        return ", ".join(dict.fromkeys(f.installed_version for f in self.findings))

    @property
    def fix_to(self) -> str:
        """The lowest version that fixes every advisory of the package, if each has a fix."""
        lowest = [f.fixed_versions[0] for f in self.findings if f.fixed_versions]
        if not lowest:
            return "none"
        top = (sort_versions(lowest) or lowest)[-1]
        return top if len(lowest) == len(self.findings) else f"{top} (partial)"

    @property
    def advisories(self) -> list[str]:
        return list(dict.fromkeys(f.advisory_id for f in self.findings))


def group(findings: list[Finding]) -> list[PackageChoice]:
    """One choice per package, the most severe first."""
    by_name: dict[str, PackageChoice] = {}
    for f in findings:
        name = normalize_package(f.package, f.ecosystem)
        by_name.setdefault(name, PackageChoice(f.package)).findings.append(f)
    return sorted(by_name.values(), key=lambda c: (-c.severity.rank, c.package.lower()))


def parse_selection(text: str, count: int) -> list[int]:
    """'1,3-5' -> [0, 2, 3, 4]; 'all' or nothing -> every item; 'none' -> none."""
    text = text.strip().lower()
    if text in ("", "all", "a"):
        return list(range(count))
    if text in ("none", "n", "q"):
        return []
    picked: set[int] = set()
    for part in text.replace(" ", ",").split(","):
        if not part:
            continue
        lo_text, dash, hi_text = part.partition("-")
        try:
            lo = int(lo_text)
            hi = int(hi_text) if dash else lo
        except ValueError:
            raise PickError(f"'{part}' is not a number or a range like 2-4") from None
        if lo > hi:
            lo, hi = hi, lo
        if lo < 1 or hi > count:
            raise PickError(f"'{part}' is out of range; choose from 1 to {count}")
        picked.update(range(lo - 1, hi))
    return sorted(picked)


_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.UNKNOWN: "dim",
}


def show(choices: list[PackageChoice], console: Console) -> None:
    table = Table(title="Vulnerable packages", title_justify="left", header_style="bold")
    for col in ("#", "Severity", "Package", "Installed", "Fix to", "Advisories"):
        table.add_column(col, no_wrap=col != "Advisories", overflow="fold")
    for i, c in enumerate(choices, 1):
        ids = c.advisories
        shown = ", ".join(ids[:3]) + (f" +{len(ids) - 3} more" if len(ids) > 3 else "")
        table.add_row(
            str(i),
            f"[{_STYLE[c.severity]}]{c.severity.value}[/]",
            c.package,
            c.installed,
            c.fix_to,
            shown,
        )
    console.print(table)


MAX_PACKAGES = 100
_NAME = re.compile(r"[A-Za-z0-9@][A-Za-z0-9._/@-]{0,213}")
"""A PyPI or npm package name (npm's scoped names included); nothing a shell could misread."""


def parse_packages(text: str) -> list[str]:
    """'requests, jinja2' -> ['requests', 'jinja2']: the names for `fix --only`."""
    names = list(dict.fromkeys(n for n in text.replace(" ", ",").split(",") if n))
    if not names:
        raise PickError("--only needs package names, e.g. --only requests,jinja2")
    bad = [n for n in names if not _NAME.fullmatch(n)]
    if bad:
        raise PickError(f"not a package name: {', '.join(repr(n) for n in bad[:3])}")
    if len(names) > MAX_PACKAGES:
        raise PickError(f"--only takes at most {MAX_PACKAGES} packages")
    return names


def package_picker(names: list[str], console: Console) -> Picker:
    """Fix only the packages named (``fix --only``): the choice of `--pick`, made without a
    terminal. Names match as the package manager does (PyPI ignores case, ``-`` and ``_``)."""

    def pick(findings: list[Finding]) -> list[Finding]:
        def named(f: Finding) -> bool:
            return normalize_package(f.package, f.ecosystem) in {
                normalize_package(n, f.ecosystem) for n in names
            }

        chosen = [f for f in findings if named(f)]
        missing = [
            n
            for n in names
            if not any(
                normalize_package(n, f.ecosystem) == normalize_package(f.package, f.ecosystem)
                for f in findings
            )
        ]
        if missing:
            console.print(
                f"[yellow]Not vulnerable here (or ignored): {', '.join(missing)}[/yellow]",
                highlight=False,
            )
        if chosen:
            fixing = ", ".join(dict.fromkeys(f.package for f in chosen))
            console.print(f"Fixing only: {fixing}", highlight=False)
        else:
            console.print("None of those packages is vulnerable here; nothing will change.")
        return chosen

    return pick


def terminal_picker(console: Console, ask: Callable[[str], str] | None = None) -> Picker:
    """Show the packages and read the choice from the terminal (``ask`` for tests)."""
    read = ask or (lambda prompt: console.input(prompt))

    def pick(findings: list[Finding]) -> list[Finding]:
        choices = group(findings)
        if not choices:
            return findings
        show(choices, console)
        while True:
            answer = read("Fix which? (e.g. 1,3-5; Enter = all; none = stop): ")
            try:
                indexes = parse_selection(answer, len(choices))
            except PickError as exc:
                console.print(f"[yellow]{exc}[/yellow]", highlight=False)
                continue
            break
        names = [choices[i].package for i in indexes]
        if not names:
            console.print("Nothing picked; nothing will change.")
        elif len(names) < len(choices):
            console.print(f"Fixing: {', '.join(names)}", highlight=False)
        return [f for i in indexes for f in choices[i].findings]

    return pick
