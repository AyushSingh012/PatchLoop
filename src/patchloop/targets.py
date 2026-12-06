"""Which project folders a command runs on: the folders given, ``--all`` projects below
them, minus ``--skip``.

``scan`` on a folder that is not itself a project covers every project inside it (scanning
changes nothing). ``fix`` does that only with ``--all``, because it can open many PRs.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from patchloop.workspaces import find_projects, is_project


class TargetError(Exception):
    """The folders and flags given select no project to run on."""


@dataclass(frozen=True)
class Target:
    path: Path
    label: str
    """How the project is shown: its path relative to the current folder."""


def label_for(path: Path, cwd: Path | None = None) -> str:
    cwd = (cwd or Path.cwd()).resolve()
    path = path.resolve()
    if path == cwd:
        return path.name or str(path)
    try:
        return path.relative_to(cwd).as_posix()
    except ValueError:
        return str(path)


def _skipped(label: str, skip: list[str]) -> bool:
    """``--skip a/b`` leaves out that folder and everything below it; ``--skip name`` (no
    slash) also matches a project folder of that name anywhere."""
    for s in skip:
        s = s.strip().strip("/").removeprefix("./")
        if not s:
            continue
        if label == s or label.startswith(f"{s}/"):
            return True
        if "/" not in s and label.rsplit("/", 1)[-1] == s:
            return True
    return False


def select(
    paths: list[Path],
    *,
    all_projects: bool,
    expand: bool,
    skip: list[str] | None = None,
    cwd: Path | None = None,
) -> list[Target]:
    """The projects to run on, in order, without duplicates.

    ``expand``: a folder that is not a project stands for the projects inside it (``scan``).
    Otherwise it is kept as is, and detection explains what is there (``fix`` without --all).
    """
    found: list[Path] = []
    for p in paths or [Path()]:
        p = p.resolve()
        inside = [p / rel for rel in find_projects(p)] if (all_projects or expand) else []
        if all_projects:
            found += ([p] if is_project(p) else []) + inside
            if not is_project(p) and not inside:
                found.append(p)  # nothing here: let detection say why
        elif is_project(p) or not inside:
            found.append(p)
        else:
            found += inside
    unique = list(dict.fromkeys(found))
    targets = [Target(p, label_for(p, cwd)) for p in unique]
    kept = [t for t in targets if not _skipped(t.label, skip or [])]
    if targets and not kept:
        raise TargetError("--skip left no project to run on")
    return kept
