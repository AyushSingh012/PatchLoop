"""Find the project, its package manager and lockfile."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

from patchloop import proc
from patchloop.models import Manager, Project
from patchloop.proc import ToolNotFoundError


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


def _is_uv_workspace(pyproject: dict[str, Any], lockfile: Path) -> bool:
    if "workspace" in pyproject.get("tool", {}).get("uv", {}):
        return True
    members = _read_toml(lockfile).get("manifest", {}).get("members", [])
    return len(members) > 1


def _commit_sha(root: Path) -> str | None:
    try:
        result = proc.run(["git", "rev-parse", "HEAD"], cwd=root, timeout=10)
    except ToolNotFoundError:
        return None
    return result.stdout.strip() if result.ok else None


_JS_LOCKS = (("pnpm", "pnpm-lock.yaml"), ("yarn", "yarn.lock"), ("npm", "package-lock.json"))


def _detect_js(root: Path) -> tuple[Manager, Path] | None:
    if not (root / "package.json").is_file():
        return None
    try:
        manifest = json.loads((root / "package.json").read_text("utf-8"))
    except json.JSONDecodeError as exc:
        raise DetectError(f"{root / 'package.json'} is not valid JSON: {exc}") from exc
    if manifest.get("workspaces") or (root / "pnpm-workspace.yaml").is_file():
        raise DetectError(
            f"{root} is a JavaScript workspace (monorepo); workspaces are not supported yet"
        )
    for manager, name in _JS_LOCKS:
        if (root / name).is_file():
            return manager, root / name  # type: ignore[return-value]
    raise DetectError(
        f"no package-lock.json, pnpm-lock.yaml or yarn.lock in {root}; "
        "run `npm install`, `pnpm install` or `yarn install` and commit the lockfile first"
    )


def detect_project(path: Path, base_branch: str = "main") -> Project:
    root = path.resolve()
    pyproject_path = root / "pyproject.toml"
    python_lock = (root / "uv.lock").is_file() or (root / "poetry.lock").is_file()
    if not pyproject_path.is_file() or not python_lock:
        js = _detect_js(root)
        if js is not None:
            return Project(
                root=root,
                manager=js[0],
                lockfile=js[1],
                commit_sha=_commit_sha(root),
                base_branch=base_branch,
            )
    if not pyproject_path.is_file():
        raise DetectError(f"no pyproject.toml or package.json in {root}")
    pyproject = _read_toml(pyproject_path)

    uv_lock = root / "uv.lock"
    poetry_lock = root / "poetry.lock"
    if uv_lock.is_file():
        if _is_uv_workspace(pyproject, uv_lock):
            raise DetectError(
                f"{root} is a uv workspace (several projects, one uv.lock); "
                "workspaces are not supported in v1"
            )
        manager, lockfile = "uv", uv_lock
    elif poetry_lock.is_file():
        manager, lockfile = "poetry", poetry_lock
    else:
        raise DetectError(
            f"no uv.lock or poetry.lock in {root}; run `uv lock` or `poetry lock` first"
        )

    return Project(
        root=root,
        manager=manager,
        lockfile=lockfile,
        commit_sha=_commit_sha(root),
        base_branch=base_branch,
    )
