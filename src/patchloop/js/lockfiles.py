"""Read JavaScript lockfiles: npm (package-lock.json), pnpm (pnpm-lock.yaml) and yarn
(yarn.lock, classic v1 and Berry).

Each reader returns a :class:`JsLock`: every installed version of every package (npm can
install one package at several versions), dependency edges between package names, and
which packages come from a registry (not git, a local path or a URL).
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from patchloop.js.ranges import allows, is_range
from patchloop.lockgraph import LockGraph


@dataclass
class JsLock:
    versions: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    """package name -> every version installed."""
    edges: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    registry: set[str] = field(default_factory=set)
    """Packages installed from a registry (npm or a private one)."""
    names: dict[str, str] = field(default_factory=dict)
    """lower-cased name -> the name as written (the npm registry is case-sensitive)."""

    def add(self, name: str, version: str, deps: list[str], from_registry: bool) -> None:
        self.names.setdefault(name.lower(), name)
        name = name.lower()
        self.versions[name].add(version)
        self.edges[name].update(d.lower() for d in deps)
        if from_registry:
            self.registry.add(name)


def read_manifest(project_dir: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((project_dir / "package.json").read_text("utf-8"))
    return data


def manifest_deps(manifest: dict[str, Any]) -> tuple[set[str], set[str]]:
    """(runtime direct, dev-only direct) package names from package.json."""
    runtime = {
        n.lower() for s in ("dependencies", "optionalDependencies") for n in manifest.get(s) or {}
    }
    dev = {n.lower() for n in manifest.get("devDependencies") or {}} - runtime
    return runtime, dev


# --- npm -------------------------------------------------------------------------------


def _npm_name(path: str, entry: dict[str, Any]) -> str:
    if entry.get("name"):
        return str(entry["name"])
    return path.rsplit("node_modules/", 1)[-1]


def read_npm(lockfile: Path) -> JsLock:
    data = json.loads(lockfile.read_text("utf-8"))
    lock = JsLock()
    for path, entry in (data.get("packages") or {}).items():
        if not path or entry.get("link") or "version" not in entry:
            continue  # the project itself, or a workspace link
        resolved = str(entry.get("resolved", ""))
        from_registry = resolved.startswith(("http://", "https://")) and resolved.endswith(".tgz")
        deps = [*(entry.get("dependencies") or {}), *(entry.get("optionalDependencies") or {})]
        lock.add(_npm_name(path, entry), str(entry["version"]), deps, from_registry)
    return lock


def npm_requested_ranges(lock_text: str, name: str, version: str) -> list[str]:
    """The version ranges other packages ask for ``name`` with, that ``version`` satisfies.

    npm 10 matches an override key against the range a parent asks for (``^1.2.5``), not
    against the installed version (``1.2.5``), so these are keys it will apply.
    Wildcards (``*``) and non-registry specs (``file:``, git, aliases) are left out.
    """
    data = json.loads(lock_text)
    found: set[str] = set()
    for path, entry in (data.get("packages") or {}).items():
        if "node_modules/" not in path:
            continue  # the project itself or a workspace member: its own ranges
        for section in ("dependencies", "optionalDependencies"):
            for dep, spec in (entry.get(section) or {}).items():
                spec = str(spec).strip()
                if dep.lower() != name.lower() or not is_range(spec):
                    continue
                if re.search(r"\d", spec) and allows(spec, version):
                    found.add(spec)
    return sorted(found)


def npm_top_level(lockfile: Path) -> dict[str, str]:
    """name -> the version installed at the top of node_modules (what `require` finds)."""
    data = json.loads(lockfile.read_text("utf-8"))
    out = {}
    for path, entry in (data.get("packages") or {}).items():
        top = path.startswith("node_modules/") and path.count("node_modules/") == 1
        if top and "version" in entry:  # not packages/a/node_modules/x in a workspace
            out[_npm_name(path, entry).lower()] = str(entry["version"])
    return out


# --- pnpm ------------------------------------------------------------------------------

_PEERS = re.compile(r"\(.*\)$")


def split_name_version(key: str) -> tuple[str, str]:
    """'@scope/name@1.2.3(peer@1)' or '/name@1.2.3' -> (name, version)."""
    key = _PEERS.sub("", key.lstrip("/"))
    at = key.rfind("@")
    if at <= 0:
        raise ValueError(key)
    return key[:at], key[at + 1 :]


def read_pnpm(lockfile: Path) -> JsLock:
    data = yaml.safe_load(lockfile.read_text("utf-8")) or {}
    lock = JsLock()
    packages = data.get("packages") or {}
    snapshots = data.get("snapshots") or {}  # lockfile v9; v6 keeps deps in packages
    for key, entry in packages.items():
        try:
            name, version = split_name_version(str(key))
        except ValueError:
            continue
        resolution = (entry or {}).get("resolution") or {}
        from_registry = "integrity" in resolution and "type" not in resolution
        deps = list(((entry or {}).get("dependencies") or {}).keys())
        lock.add(name, version, deps, from_registry)
    for key, entry in snapshots.items():
        try:
            name, version = split_name_version(str(key))
        except ValueError:
            continue
        lock.edges[name.lower()].update(
            d.lower()
            for section in ("dependencies", "optionalDependencies")
            for d in ((entry or {}).get(section) or {})
        )
        lock.versions[name.lower()].add(version)
    return lock


# --- yarn ------------------------------------------------------------------------------


def _descriptor_name(descriptor: str) -> str:
    descriptor = descriptor.strip().strip('"')
    at = descriptor.find("@", 1)  # skip the leading @ of a scope
    return descriptor[:at] if at > 0 else descriptor


def is_berry(lockfile: Path) -> bool:
    return "__metadata:" in lockfile.read_text("utf-8")[:2000]


def read_yarn(lockfile: Path) -> JsLock:
    return _read_yarn_berry(lockfile) if is_berry(lockfile) else _read_yarn_classic(lockfile)


def _read_yarn_berry(lockfile: Path) -> JsLock:
    data = yaml.safe_load(lockfile.read_text("utf-8")) or {}
    lock = JsLock()
    for key, entry in data.items():
        if key == "__metadata" or not isinstance(entry, dict):
            continue
        resolution = str(entry.get("resolution", ""))
        if "@workspace:" in resolution:
            continue  # the project itself
        name = _descriptor_name(str(key).split(",")[0])
        deps = list((entry.get("dependencies") or {}).keys())
        lock.add(name, str(entry.get("version", "")), deps, "@npm:" in resolution)
    return lock


def _read_yarn_classic(lockfile: Path) -> JsLock:
    lock = JsLock()
    current: dict[str, Any] | None = None
    names: list[str] = []
    in_deps = False

    def flush() -> None:
        if current is not None and "version" in current:
            resolved = str(current.get("resolved", ""))
            from_registry = resolved.startswith(("http://", "https://")) and ".tgz" in resolved
            for n in dict.fromkeys(names):
                lock.add(n, current["version"], current["deps"], from_registry)

    for raw in lockfile.read_text("utf-8").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        line = raw.strip()
        if indent == 0 and line.endswith(":"):
            flush()
            names = [_descriptor_name(d) for d in line[:-1].split(",")]
            current, in_deps = {"deps": []}, False
        elif current is not None and indent == 2:
            in_deps = line in ("dependencies:", "optionalDependencies:")
            if not line.endswith(":"):
                key, _, value = line.partition(" ")
                current[key] = value.strip().strip('"')
        elif current is not None and indent >= 4 and in_deps:
            current["deps"].append(line.split(" ")[0].strip('"'))
    flush()
    return lock


# --- shared ----------------------------------------------------------------------------

READERS = {"npm": read_npm, "pnpm": read_pnpm, "yarn": read_yarn}


def read_lock(manager: str, lockfile: Path) -> JsLock:
    return READERS[manager](lockfile)


def load_js_graph(
    project_dir: Path, manager: str, lockfile: Path, members: list[str] | None = None
) -> LockGraph:
    """Direct dependencies of the project, or of every workspace member together."""
    manifest = read_manifest(project_dir)
    lock = read_lock(manager, lockfile)
    runtime, dev = manifest_deps(manifest)
    own = {str(manifest.get("name") or "").lower()}
    for member in members or []:
        m = read_manifest(project_dir / member)
        own.add(str(m.get("name") or "").lower())
        r, d = manifest_deps(m)
        runtime |= r
        dev |= d
    runtime -= own  # members depend on each other through workspace links
    dev = dev - runtime - own
    root = str(manifest.get("name") or project_dir.name).lower()
    graph = LockGraph(root=root, ecosystem="npm", direct=runtime, direct_dev=dev)
    graph.edges = {k: set(v) for k, v in lock.edges.items()}
    graph.edges[root] = runtime | dev
    return graph


def lock_versions_js(manager: str, lockfile: Path) -> dict[str, str]:
    """name -> one version per package (npm: the top-level one), for mapping image scans."""
    if manager == "npm":
        return npm_top_level(lockfile)
    lock = read_lock(manager, lockfile)
    return {name: max(vs, key=_version_key) for name, vs in lock.versions.items() if vs}


def _version_key(v: str) -> tuple[int, ...]:
    return tuple(int(p) if p.isdigit() else 0 for p in re.split(r"[.+-]", v)[:3])
