"""Find the project, its package manager and lockfile."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

from patchloop import proc
from patchloop.models import Manager, Project
from patchloop.proc import ToolNotFoundError
from patchloop.workspaces import (
    enclosing_workspace,
    expand,
    find_projects,
    js_patterns,
    uv_patterns,
)


class DetectError(Exception):
    """The path is not a project PatchLoop can work on."""


def _read_toml(path: Path) -> dict[str, Any]:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise DetectError(f"{path} is not valid TOML: {exc}") from exc


def project_name(pyproject: dict[str, Any]) -> str | None:
    name = pyproject.get("project", {}).get("name")
    if name is None:
        name = pyproject.get("tool", {}).get("poetry", {}).get("name")
    return str(name) if name else None


def _commit_sha(root: Path) -> str | None:
    try:
        result = proc.run(["git", "rev-parse", "HEAD"], cwd=root, timeout=10)
    except ToolNotFoundError:
        return None
    return result.stdout.strip() if result.ok else None


_JS_LOCKS = (("pnpm", "pnpm-lock.yaml"), ("yarn", "yarn.lock"), ("npm", "package-lock.json"))


def _not_a_project(root: Path, what: str) -> DetectError:
    """No project here: point at the workspace above, or at the projects below."""
    above = enclosing_workspace(root)
    if above is not None:
        return DetectError(
            f"{root} is a member of the workspace at {above}; run PatchLoop on {above} "
            "(the lockfile there covers every member)"
        )
    below = find_projects(root)
    if below:
        listed = ", ".join(below[:10]) + (f" and {len(below) - 10} more" if len(below) > 10 else "")
        return DetectError(
            f"{what} in {root}; it holds separate projects: {listed}. "
            "Name one (each gets its own PR), or use --all for every one"
        )
    return DetectError(f"{what} in {root}")


def _detect_js(root: Path) -> tuple[Manager, Path, list[str]] | None:
    if not (root / "package.json").is_file():
        return None
    try:
        manifest = json.loads((root / "package.json").read_text("utf-8"))
    except json.JSONDecodeError as exc:
        raise DetectError(f"{root / 'package.json'} is not valid JSON: {exc}") from exc
    patterns = js_patterns(root, manifest)
    members = expand(root, patterns, "package.json") if patterns else []
    for manager, name in _JS_LOCKS:
        if (root / name).is_file():
            return manager, root / name, members  # type: ignore[return-value]
    above = enclosing_workspace(root)
    if above is not None:
        raise _not_a_project(root, "")
    raise DetectError(
        f"no package-lock.json, pnpm-lock.yaml or yarn.lock in {root}; "
        "run `npm install`, `pnpm install` or `yarn install` and commit the lockfile first"
    )


def detect_project(path: Path, base_branch: str = "main") -> Project:
    root = path.resolve()
    pyproject_path = root / "pyproject.toml"
    python_lock = (root / "uv.lock").is_file() or (root / "poetry.lock").is_file()
    requirements = root / "requirements.txt"
    if not pyproject_path.is_file() or not python_lock:
        try:
            js = _detect_js(root)
        except DetectError:
            if not requirements.is_file():
                raise
            js = None  # package.json without a lockfile: the Python side is the project
        if js is not None:
            return Project(
                root=root,
                manager=js[0],
                lockfile=js[1],
                commit_sha=_commit_sha(root),
                base_branch=base_branch,
                members=js[2],
            )
    if not python_lock and requirements.is_file():
        return Project(
            root=root,
            manager="pip",
            lockfile=requirements,
            commit_sha=_commit_sha(root),
            base_branch=base_branch,
        )
    if not pyproject_path.is_file():
        raise _not_a_project(root, "no pyproject.toml, requirements.txt or package.json")
    pyproject = _read_toml(pyproject_path)

    uv_lock = root / "uv.lock"
    poetry_lock = root / "poetry.lock"
    members: list[str] = []
    if uv_lock.is_file():
        manager, lockfile = "uv", uv_lock
        ws = uv_patterns(pyproject)
        if ws is not None:
            members = expand(root, ws[0], "pyproject.toml", ws[1])
    elif poetry_lock.is_file():
        manager, lockfile = "poetry", poetry_lock
    else:
        if enclosing_workspace(root) is not None:
            raise _not_a_project(root, "")
        raise DetectError(
            f"no uv.lock, poetry.lock or requirements.txt in {root}; "
            "run `uv lock` or `poetry lock` first"
        )

    return Project(
        root=root,
        manager=manager,
        lockfile=lockfile,
        commit_sha=_commit_sha(root),
        base_branch=base_branch,
        members=members,
    )
