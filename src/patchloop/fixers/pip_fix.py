"""Apply upgrades to a pip project: edit requirements files, then re-resolve to check.

A package a requirements file names gets that line raised (in its own style). A package
none names (it comes in through another one) gets a ``name>=fixed`` line at the end of
requirements.txt. ``uv pip compile`` then confirms the fresh install gets a fixed version.

When a parent package caps the vulnerable one (``fastapi==0.110.0`` only allows an old
``starlette``), the parent is upgraded instead: to the lowest release that allows the fix
(``uv pip compile --resolution lowest-direct``), and never across a major version unless
``allow_major_upgrades`` is set.
"""

from __future__ import annotations

from pathlib import Path

from patchloop import pipreqs
from patchloop.fixers.base import LockError, direct_parents
from patchloop.lockgraph import LockGraph
from patchloop.models import Upgrade, normalize_package
from patchloop.specifiers import SpecifierEditError
from patchloop.versions import is_major_upgrade


class PipFixer:
    def __init__(
        self, project_dir: Path, graph: LockGraph, env: dict[str, str], allow_major: bool = False
    ) -> None:
        self.project_dir = project_dir
        self.allow_major = allow_major
        self._parent_pins: dict[tuple[str, str], dict[str, str]] = {}
        """(package, vulnerable version) -> {parent: version to move it to}."""
        self.graph = graph
        self.env = env
        self.files = pipreqs.files(project_dir)
        self.main = project_dir / pipreqs.MAIN
        # Exact bytes: Windows line endings (CRLF) must survive an edit and a restore.
        self._orig = {p: pipreqs.read(p) for p in self.files}
        self.manifest_changes: dict[str, list[tuple[str, str, str]]] = {}
        """package -> (file, old, new) requirement lines."""
        self.resolver_errors: dict[str, str] = {}

    def restore(self) -> None:
        for path, text in self._orig.items():
            pipreqs.write(path, text)

    def _listed(self) -> set[str]:
        return pipreqs.names(self.files)

    def apply(self, upgrades: list[Upgrade]) -> None:
        self.restore()
        if not upgrades:
            return
        texts = dict(self._orig)
        listed = self._listed()
        floors: dict[str, str] = {}
        try:
            for u in upgrades:
                name = normalize_package(u.package)
                if u.method == "parent-upgrade":
                    edits: list[tuple[str, str, str]] = []
                    for parent, version in self._parent_pins[(u.package, u.from_version)].items():
                        texts, changes = pipreqs.raise_in_files(texts, parent, version)
                        edits += [(self._label(f), old, new) for f, old, new in changes]
                    if name in listed:
                        texts, changes = pipreqs.raise_in_files(texts, u.package, u.to_version)
                        edits += [(self._label(f), old, new) for f, old, new in changes]
                    self.manifest_changes[u.package] = edits
                elif name in listed:
                    texts, changes = pipreqs.raise_in_files(texts, u.package, u.to_version)
                    self.manifest_changes[u.package] = [
                        (self._label(f), old, new) for f, old, new in changes
                    ]
                else:
                    floors[u.package] = u.to_version
            if floors:
                texts[self.main] = pipreqs.with_floors(texts[self.main], floors)
                for pkg, version in floors.items():
                    self.manifest_changes[pkg] = [
                        (pipreqs.MAIN, "(not listed)", f"{pkg}>={version}")
                    ]
            for path, text in texts.items():
                if text != self._orig[path]:
                    pipreqs.write(path, text)
            resolved = pipreqs.resolve(self.project_dir, self.files, self.env)
        except (SpecifierEditError, pipreqs.ResolveError) as exc:
            self.restore()
            raise LockError(str(exc)) from exc
        for u in upgrades:
            if not pipreqs.installed_ok(resolved, u.package, u.to_version, u.from_version):
                self.restore()
                got = resolved.versions.get(normalize_package(u.package), "nothing")
                raise LockError(f"{u.package} resolves to {got}, not {u.to_version} or newer")

    def _label(self, name: str) -> str:
        path = next((p for p in self.files if p.name == name), None)
        return path.relative_to(self.project_dir).as_posix() if path else name

    def _parent_versions(self, u: Upgrade, parents: list[str]) -> dict[str, str]:
        """The lowest release of each parent that lets ``u`` reach its target."""
        current = pipreqs.resolve(self.project_dir, self.files, self.env).versions
        texts = {p: pipreqs.read(p) for p in self.files}
        for parent in parents:
            texts = pipreqs.loosen(texts, parent)
        try:
            for path, text in texts.items():
                pipreqs.write(path, text)
            found = pipreqs.resolve(
                self.project_dir,
                self.files,
                self.env,
                constraints=[f"{u.package}>={u.to_version}"],
                lowest_direct=True,
            ).versions
        except pipreqs.ResolveError as exc:
            raise LockError(str(exc)) from exc
        out = {}
        for parent in parents:
            old, new = current.get(parent), found.get(parent)
            if old is None or new is None:
                raise LockError(f"could not work out a new version of {parent}")
            if new == old:
                continue  # this parent was not the one in the way
            if is_major_upgrade(old, new) and not self.allow_major:
                raise LockError(
                    f"needs a major upgrade of {parent} ({old} -> {new}); "
                    "set allow_major_upgrades to allow it"
                )
            out[parent] = new
        if not out:
            raise LockError(f"no parent of {u.package} is holding it back")
        return out

    def resolve_each(self, upgrades: list[Upgrade]) -> tuple[list[Upgrade], dict[str, str]]:
        accepted: list[Upgrade] = []
        blocked: dict[str, str] = {}
        for u in upgrades:
            try:
                self.apply([*accepted, u])
                accepted.append(u)
                continue
            except LockError as exc:
                first_error = str(exc)
            parents = [p for p in direct_parents(self.graph, u.package) if p != u.package]
            if parents:
                try:
                    self.apply(accepted)  # find the parent versions on top of what is kept
                    pins = self._parent_versions(u, parents)
                    self._parent_pins[(u.package, u.from_version)] = pins
                    lifted = u.model_copy(
                        update={"method": "parent-upgrade", "parents": sorted(pins)}
                    )
                    self.apply([*accepted, lifted])
                    accepted.append(lifted)
                    continue
                except LockError as exc:
                    first_error += f" | upgrading {', '.join(parents)}: {exc}"
            self.resolver_errors[u.package] = first_error
            blocked[u.package] = (
                f"{', '.join(parents)} does not allow {u.package} {u.to_version}, "
                "even at a newer version"
                if parents
                else f"pip could not install {u.package} {u.to_version} "
                "together with the other requirements"
            )
        self.restore()
        return accepted, blocked
