"""``patchloop schedule``: write a GitHub Actions workflow that runs PatchLoop on a timer.

GitHub runs it on its own servers, so the schedule keeps working whether or not anyone's
computer is on. The command only writes the file; committing it is up to the user.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from patchloop import proc

ACTION = "AyushSingh012/PatchLoop@v0"
DAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")
EVERY = ("day", "week", "month")


class ScheduleError(Exception):
    """The schedule or the place to write the workflow is not usable."""


def cron_for(every: str, day: str, at: str) -> str:
    """A cron line (UTC) for ``every`` day / week (on ``day``) / month (on the 1st) ``at``."""
    m = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", at.strip())
    if not m:
        raise ScheduleError(f"--at must be HH:MM in 24-hour UTC time, not '{at}'")
    hour, minute = int(m.group(1)), int(m.group(2))
    if every == "day":
        return f"{minute} {hour} * * *"
    if every == "week":
        key = day.strip().lower()[:3]
        if key not in DAYS:
            raise ScheduleError(f"--day must be a weekday (mon … sun), not '{day}'")
        return f"{minute} {hour} * * {DAYS.index(key)}"
    if every == "month":
        return f"{minute} {hour} 1 * *"
    raise ScheduleError(f"--every must be day, week or month, not '{every}'")


def check_cron(cron: str) -> str:
    """A five-field cron line, as GitHub accepts it."""
    fields = cron.split()
    if len(fields) != 5 or not all(re.fullmatch(r"[\d*/,\-]+", f) for f in fields):
        raise ScheduleError(f"--cron must have 5 fields like '0 6 * * 1', not '{cron}'")
    return " ".join(fields)


def describe(cron: str) -> str:
    minute, hour, dom, _, dow = cron.split()
    if not (minute.isdigit() and hour.isdigit()):
        return f"on the cron schedule '{cron}' (UTC)"
    at = f"{int(hour):02d}:{int(minute):02d} UTC"
    if dom == "*" and dow == "*":
        return f"every day at {at}"
    if dom == "*" and dow.isdigit() and int(dow) < 7:
        names = ("Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday")
        return f"every {names[int(dow)]} at {at}"
    if dom == "1" and dow == "*":
        return f"on the 1st of every month at {at}"
    return f"on the cron schedule '{cron}' (UTC)"


@dataclass(frozen=True)
class Target:
    repo_root: Path
    project_rel: str
    """The project folder relative to the repo root ('' for the root)."""

    @property
    def workflow(self) -> Path:
        slug = re.sub(r"[^A-Za-z0-9]+", "-", self.project_rel).strip("-").lower()
        name = f"patchloop-{slug}.yml" if slug else "patchloop.yml"
        return self.repo_root / ".github" / "workflows" / name


def find_target(project: Path) -> Target:
    top = proc.run(["git", "rev-parse", "--show-toplevel"], cwd=project, timeout=10)
    if not top.ok:
        raise ScheduleError(f"{project} is not inside a git repository")
    root = Path(top.stdout.strip()).resolve()
    rel = project.resolve().relative_to(root)
    return Target(root, "" if rel == Path() else rel.as_posix())


def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


SEVERITY_CHOICES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def workflow_text(
    cron: str | None,
    project_rel: str = "",
    min_severity: str | None = None,
    results_url: str | None = None,
) -> str:
    """The workflow file. ``cron`` None: no schedule, it runs only when started by hand.

    Started by hand (the Actions tab, or a dashboard through the API), it asks which
    command to run and the lowest severity; scheduled runs fix, at ``min_severity`` (or
    patchloop.yml's threshold, else HIGH). One run at a time: another one waits.
    """
    name = f"PatchLoop ({project_rel})" if project_rel else "PatchLoop"
    level = min_severity.upper() if min_severity else None
    inputs = [
        "          command: ${{ inputs.command || 'fix' }}",
        "          min-severity: ${{ inputs.severity" + (f" || '{level}'" if level else "") + " }}",
        "          packages: ${{ inputs.packages }}",
    ]
    if project_rel:
        inputs.append(f"          path: {_quote(project_rel)}")
    if results_url:
        inputs.append(f"          results-url: {_quote(results_url)}")
    id_token = (
        "\n  id-token: write  # proves to the results URL which repo and run the results are from"
        if results_url
        else ""
    )
    if cron:
        header = (
            "# Written by `patchloop schedule`. Runs PatchLoop on GitHub's servers "
            f"{describe(cron)},\n"
            "# and when started by hand (Actions tab > Run workflow, or the PatchLoop dashboard)."
        )
        schedule = f'  schedule:\n    - cron: "{cron}"\n'
    else:
        header = (
            "# Written by `patchloop schedule --manual`. Runs PatchLoop on GitHub's servers when\n"
            "# started by hand (Actions tab > Run workflow, or the PatchLoop dashboard)."
        )
        schedule = ""
    return (
        f"""{header}
# A fix upgrades, tests and opens one PR (or updates the open one); a scan only reports.
name: {_quote(name)}

on:
{schedule}  workflow_dispatch:
    inputs:
      command:
        description: "fix: upgrade, test and open or update one PR. scan: only report."
        type: choice
        options: [fix, scan]
        default: fix
      severity:
        description: "Lowest severity to include (HIGH means critical and high)"
        type: choice
        options: [{", ".join(SEVERITY_CHOICES)}]
        default: {level or "HIGH"}
      packages:
        description: "fix only these packages (comma-separated), at any severity; empty: all"
        type: string
        default: ""

permissions:
  contents: write
  pull-requests: write{id_token}

concurrency:  # one PatchLoop run at a time; a new one waits for the running one
  group: ${{{{ github.workflow }}}}
  cancel-in-progress: false

jobs:
  fix:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: {ACTION}
        with:
"""
        + "\n".join(inputs)
        + "\n"
    )


def write_workflow(target: Target, text: str, force: bool = False) -> Path:
    path = target.workflow
    if path.exists() and not force:
        raise ScheduleError(f"{path} already exists; use --force to replace it")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path
