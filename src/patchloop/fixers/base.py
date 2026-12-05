"""What the uv, Poetry and JavaScript fixers share."""

from __future__ import annotations

from patchloop.lockgraph import LockGraph


class LockError(Exception):
    """The resolver could not satisfy the requested upgrades."""


def last_lines(text: str, n: int = 4) -> str:
    """The end of a tool's output, for a one-line error."""
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    return " ".join(lines[-n:]) if lines else "no output"


def direct_parents(graph: LockGraph, package: str) -> list[str]:
    """The project's direct dependencies that pull ``package`` in."""
    return sorted({path[1] for path in graph.paths_to(package) if len(path) > 2})
