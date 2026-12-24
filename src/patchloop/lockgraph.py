"""Dependency graph of a project: which packages are direct, and how others are pulled in."""

from __future__ import annotations

import tomllib
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement

from patchloop.detect import project_name
from patchloop.models import JS_MANAGERS, Project, normalize_package

MAX_PATHS = 5


@dataclass
class LockGraph:
    root: str
    edges: dict[str, set[str]] = field(default_factory=dict)
    """package -> packages it depends on (normalized names)."""
    direct: set[str] = field(default_factory=set)
    """Runtime direct dependencies of the project (incl. optional extras)."""
    direct_dev: set[str] = field(default_factory=set)
    """Direct dependencies that come only from dependency groups (dev)."""
    ecosystem: str = "PyPI"

    def is_direct(self, package: str) -> bool:
        name = normalize_package(package, self.ecosystem)
        return name in self.direct or name in self.direct_dev

    def _reachable(self, starts: set[str]) -> set[str]:
        seen: set[str] = set()
        queue = deque(starts)
        while queue:
            node = queue.popleft()
            if node in seen:
                continue
            seen.add(node)
            queue.extend(self.edges.get(node, ()))
        return seen

    def is_dev_only(self, package: str) -> bool:
        name = normalize_package(package, self.ecosystem)
        return name not in self._reachable(self.direct) and name in self._reachable(self.direct_dev)

    def paths_to(self, package: str) -> list[list[str]]:
        """Shortest path from the project to ``package`` through each direct dependency."""
        target = normalize_package(package, self.ecosystem)
        paths: list[list[str]] = []
        for first in sorted(self.direct | self.direct_dev):
            path = self._shortest(first, target)
            if path is not None:
                paths.append([self.root, *path])
        paths.sort(key=len)
        return paths[:MAX_PATHS]

    def _shortest(self, start: str, target: str) -> list[str] | None:
        queue: deque[list[str]] = deque([[start]])
        seen = {start}
        while queue:
            path = queue.popleft()
            node = path[-1]
            if node == target:
                return path
            for nxt in sorted(self.edges.get(node, ())):
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append([*path, nxt])
        return None


def _names(entries: list[dict[str, Any]]) -> set[str]:
    return {normalize_package(e["name"]) for e in entries}


def load_uv_graph(lockfile: Path, root_name: str) -> LockGraph:
    """In a workspace, every member's dependencies are direct (uv.lock lists the members)."""
    data = tomllib.loads(lockfile.read_text(encoding="utf-8"))
    root = normalize_package(root_name)
    graph = LockGraph(root=root)
    manifest = data.get("manifest", {})
    own = {root} | {normalize_package(m) for m in manifest.get("members", [])}
    for group in (manifest.get("dependency-groups") or {}).values():  # a virtual root's groups
        graph.direct_dev |= _names(group)
    for pkg in data.get("package", []):
        name = normalize_package(pkg["name"])
        deps = _names(pkg.get("dependencies", []))
        for extra in pkg.get("optional-dependencies", {}).values():
            deps |= _names(extra)
        if name in own:
            graph.direct |= deps
            for group in pkg.get("dev-dependencies", {}).values():
                graph.direct_dev |= _names(group)
        graph.edges.setdefault(name, set()).update(deps)
    graph.direct -= own
    graph.direct_dev -= graph.direct | own
    graph.edges[root] = graph.direct | graph.direct_dev
    return graph


def _requirement_names(specs: list[str]) -> set[str]:
    names: set[str] = set()
    for spec in specs:
        try:
            names.add(normalize_package(Requirement(spec).name))
        except InvalidRequirement:
            continue
    return names


def load_poetry_graph(
    pyproject: dict[str, Any], root_name: str, lockfile: Path | None = None
) -> LockGraph:
    """Direct packages from pyproject.toml; edges from poetry.lock's per-package dependencies."""
    graph = LockGraph(root=normalize_package(root_name))
    if lockfile is not None and lockfile.is_file():
        data = tomllib.loads(lockfile.read_text(encoding="utf-8"))
        for pkg in data.get("package", []):
            deps = {normalize_package(n) for n in (pkg.get("dependencies") or {})}
            graph.edges.setdefault(normalize_package(pkg["name"]), set()).update(deps)
    project = pyproject.get("project", {})
    graph.direct |= _requirement_names(project.get("dependencies", []))
    for extra in (project.get("optional-dependencies") or {}).values():
        graph.direct |= _requirement_names(extra)
    poetry = pyproject.get("tool", {}).get("poetry", {})
    graph.direct |= {normalize_package(n) for n in poetry.get("dependencies", {}) if n != "python"}
    graph.direct_dev |= {normalize_package(n) for n in poetry.get("dev-dependencies", {})}
    for group in poetry.get("group", {}).values():
        graph.direct_dev |= {normalize_package(n) for n in group.get("dependencies", {})}
    groups = (pyproject.get("dependency-groups") or {}).values()
    graph.direct_dev |= {
        n for g in groups for n in _requirement_names([s for s in g if isinstance(s, str)])
    }
    graph.direct_dev -= graph.direct
    graph.edges[graph.root] = graph.direct | graph.direct_dev
    return graph


def load_pip_graph(project_dir: Path) -> LockGraph:
    """Direct packages are the ones the requirements files name; edges come from the
    resolver's ``# via`` notes."""
    from patchloop import pipreqs

    paths = pipreqs.files(project_dir)
    resolved = pipreqs.resolve(project_dir, paths)
    graph = LockGraph(root=normalize_package(project_dir.name))
    graph.direct = pipreqs.names(paths)
    graph.direct_dev = pipreqs.names(pipreqs.dev_files(project_dir)) - graph.direct
    for child, parents in resolved.parents.items():
        for parent in parents:
            graph.edges.setdefault(parent, set()).add(child)
    graph.edges[graph.root] = graph.direct | graph.direct_dev
    return graph


def load_graph(project: Project) -> LockGraph:
    if project.manager == "pip":
        return load_pip_graph(project.root)
    if project.manager in JS_MANAGERS:
        from patchloop.js.lockfiles import load_js_graph

        return load_js_graph(project.root, project.manager, project.lockfile, project.members)
    pyproject = tomllib.loads((project.root / "pyproject.toml").read_text(encoding="utf-8"))
    name = project_name(pyproject) or project.root.name
    if project.manager == "uv":
        return load_uv_graph(project.lockfile, name)
    return load_poetry_graph(pyproject, name, project.lockfile)


def project_lock_versions(project: Project) -> dict[str, str]:
    """name -> locked version, for mapping image findings onto the lockfile."""
    if project.manager in JS_MANAGERS:
        from patchloop.js.lockfiles import lock_versions_js

        return lock_versions_js(project.manager, project.lockfile)
    if project.manager == "pip":
        from patchloop import pipreqs

        return pipreqs.resolve(project.root, pipreqs.files(project.root)).versions
    return lock_versions(project.lockfile)


def project_version_sets(project: Project) -> dict[str, set[str]]:
    """Normalized name -> every version the project installs now, for any package manager."""
    if project.manager in JS_MANAGERS:
        from patchloop.js.lockfiles import read_lock

        return {k: set(v) for k, v in read_lock(project.manager, project.lockfile).versions.items()}
    if project.manager == "pip":
        return {name: {v} for name, v in project_lock_versions(project).items()}
    return lock_version_sets(project.lockfile)


def lock_version_sets(lockfile: Path) -> dict[str, set[str]]:
    """Normalized name -> every locked version (a package can be locked once per Python
    version range: uv and Poetry "forks")."""
    data = tomllib.loads(lockfile.read_text(encoding="utf-8"))
    out: dict[str, set[str]] = {}
    for p in data.get("package", []):
        if "name" in p and "version" in p:
            out.setdefault(normalize_package(p["name"]), set()).add(str(p["version"]))
    return out


def lock_versions(lockfile: Path) -> dict[str, str]:
    """Normalized package name -> locked version (uv.lock and poetry.lock share the shape)."""
    data = tomllib.loads(lockfile.read_text(encoding="utf-8"))
    return {
        normalize_package(p["name"]): str(p["version"])
        for p in data.get("package", [])
        if "name" in p and "version" in p
    }
