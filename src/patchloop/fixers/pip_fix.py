"""Apply upgrades to a pip project: edit requirements files, then re-resolve to check.

A package a requirements file names gets that line raised (in its own style). A package
none names (it comes in through another one) gets a ``name>=fixed`` line at the end of
requirements.txt. ``uv pip compile`` then confirms the fresh install gets a fixed version.
"""

from __future__ import annotations

from pathlib import Path

from patchloop import pipreqs
from patchloop.fixers.base import LockError, direct_parents
from patchloop.lockgraph import LockGraph
from patchloop.models import Upgrade, normalize_package
from patchloop.specifiers import SpecifierEditError


class PipFixer:
    def __init__(self, project_dir: Path, graph: LockGraph, env: dict[str, str]) -> None:
        self.project_dir = project_dir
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
                if name in listed:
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

    def resolve_each(self, upgrades: list[Upgrade]) -> tuple[list[Upgrade], dict[str, str]]:
        accepted: list[Upgrade] = []
        blocked: dict[str, str] = {}
        for u in upgrades:
            try:
                self.apply([*accepted, u])
            except LockError as exc:
                self.resolver_errors[u.package] = str(exc)
                parents = direct_parents(self.graph, u.package)
                blocked[u.package] = (
                    f"{', '.join(parents)} does not allow {u.package} {u.to_version}"
                    if parents
                    else f"pip could not install {u.package} {u.to_version} "
                    "together with the other requirements"
                )
                continue
            accepted.append(u)
        self.restore()
        return accepted, blocked
