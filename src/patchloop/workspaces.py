"""Workspaces (several projects sharing one lockfile at the root) and finding projects.

npm and yarn list members under ``workspaces`` in package.json, pnpm in
pnpm-workspace.yaml, uv under ``[tool.uv.workspace]`` in pyproject.toml. Each entry is a
glob of folders; ``!`` (JavaScript) or ``exclude`` (uv) leaves folders out.
"""

from __future__ import annotations

import fnmatch
import json
import re
import tomllib
from pathlib import Path
from typing import Any

import yaml

SKIP_DIRS = {
    "node_modules", ".git", ".venv", "venv", "__pycache__", ".tox", ".yarn", ".next",
    "dist", "build", ".turbo", ".pnpm-store",
}  # fmt: skip
JS_LOCKFILES = ("pnpm-lock.yaml", "yarn.lock", "package-lock.json")
PY_LOCKFILES = ("uv.lock", "poetry.lock")


def _clean(pattern: str) -> str:
    return pattern.strip().removeprefix("./").rstrip("/")


def _braces(pattern: str) -> list[str]:
    """``packages/{a,b}`` -> ``packages/a``, ``packages/b`` (Python's glob has no braces)."""
    m = re.search(r"\{([^{}]*)\}", pattern)
    if not m:
        return [pattern]
    head, tail = pattern[: m.start()], pattern[m.end() :]
    return [p for alt in m.group(1).split(",") for p in _braces(head + alt + tail)]


def expand(
    root: Path, patterns: list[str], manifest: str, exclude: list[str] | None = None
) -> list[str]:
    """Member folders (relative, posix) matching ``patterns`` that hold ``manifest``."""
    include = [_clean(x) for p in patterns if not p.strip().startswith("!") for x in _braces(p)]
    skip = [_clean(x) for p in patterns if p.strip().startswith("!") for x in _braces(p[1:])]
    skip += [_clean(x) for p in exclude or [] for x in _braces(p)]
    found: set[str] = set()
    for pattern in include:
        if pattern in ("", ".") or pattern.startswith(("/", "..")):
            continue  # "." is the root itself, which is always included
        for d in root.glob(pattern):
            rel = d.relative_to(root)
            if not d.is_dir() or not (d / manifest).is_file() or not rel.parts:
                continue
            if any(p in SKIP_DIRS for p in rel.parts):
                continue
            found.add(rel.as_posix())
    return sorted(r for r in found if not any(fnmatch.fnmatch(r, s) for s in skip))


def js_patterns(root: Path, manifest: dict[str, Any]) -> list[str] | None:
    """Member globs of a JavaScript workspace, or None when ``root`` is not one."""
    workspaces = manifest.get("workspaces")
    if isinstance(workspaces, dict):
        workspaces = workspaces.get("packages")
    if isinstance(workspaces, list) and workspaces:
        return [str(p) for p in workspaces]
    pnpm = root / "pnpm-workspace.yaml"
    if pnpm.is_file():
        data = yaml.safe_load(pnpm.read_text("utf-8")) or {}
        packages = data.get("packages") if isinstance(data, dict) else None
        if isinstance(packages, list) and packages:
            return [str(p) for p in packages]
    return None


def uv_patterns(pyproject: dict[str, Any]) -> tuple[list[str], list[str]] | None:
    """(members, exclude) of a uv workspace, or None."""
    ws = pyproject.get("tool", {}).get("uv", {}).get("workspace")
    if not isinstance(ws, dict):
        return None
    return [str(m) for m in ws.get("members") or []], [str(e) for e in ws.get("exclude") or []]


def is_project(d: Path) -> bool:
    if (d / "pyproject.toml").is_file() and any((d / f).is_file() for f in PY_LOCKFILES):
        return True
    if (d / "requirements.txt").is_file():
        return True
    return (d / "package.json").is_file() and any((d / f).is_file() for f in JS_LOCKFILES)


def find_projects(root: Path, max_depth: int = 4) -> list[str]:
    """Folders under ``root`` (relative, not ``root`` itself) that hold a project with its
    lockfile. Projects inside projects count too (a repo with one at its root and more in
    client/ and server/); workspace members have no lockfile of their own, so they don't."""
    out: list[str] = []

    def walk(d: Path, depth: int) -> None:
        if depth > max_depth:
            return
        try:
            children = sorted(c for c in d.iterdir() if c.is_dir())
        except OSError:
            return
        for c in children:
            if c.name in SKIP_DIRS or c.name.startswith(".") or c.is_symlink():
                continue
            if is_project(c):
                out.append(c.relative_to(root).as_posix())
            walk(c, depth + 1)

    walk(root, 1)
    return out


def enclosing_workspace(d: Path) -> Path | None:
    """The workspace root above ``d`` whose members include ``d``, if any."""
    d = d.resolve()
    for parent in d.parents:
        if (parent / "package.json").is_file() and any(
            (parent / f).is_file() for f in JS_LOCKFILES
        ):
            try:
                manifest = json.loads((parent / "package.json").read_text("utf-8"))
            except json.JSONDecodeError:
                return None
            patterns = js_patterns(parent, manifest)
            if patterns and d.relative_to(parent).as_posix() in expand(
                parent, patterns, "package.json"
            ):
                return parent
        if (parent / "pyproject.toml").is_file() and (parent / "uv.lock").is_file():
            try:
                pyproject = tomllib.loads((parent / "pyproject.toml").read_text("utf-8"))
            except tomllib.TOMLDecodeError:
                return None
            uv = uv_patterns(pyproject)
            if uv and d.relative_to(parent).as_posix() in expand(
                parent, uv[0], "pyproject.toml", uv[1]
            ):
                return parent
        if (parent / ".git").exists():
            return None
    return None
