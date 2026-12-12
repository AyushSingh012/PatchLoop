"""`fix --pick`: choose in the terminal which vulnerable packages to fix this run."""

from __future__ import annotations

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
