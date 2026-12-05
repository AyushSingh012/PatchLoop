"""Apply upgrades to a uv project: pyproject.toml specifier edits + `uv lock -P pkg==ver`."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from patchloop import proc
from patchloop.fixers.base import LockError, direct_parents, last_lines
from patchloop.lockgraph import LockGraph
from patchloop.models import Upgrade
from patchloop.proc import ToolTimeoutError
from patchloop.specifiers import SpecifierEditError, raise_to

LOCK_TIMEOUT_S = 300


class UvFixer:
    def __init__(
        self,
        project_dir: Path,
        graph: LockGraph,
        env: dict[str, str],
        members: list[str] | None = None,
    ) -> None:
        self.project_dir = project_dir
        self.pyproject = project_dir / "pyproject.toml"
        self.manifests = [
            self.pyproject,
            *(project_dir / m / "pyproject.toml" for m in members or []),
        ]
        self.lockfile = project_dir / "uv.lock"
        self.graph = graph
        self.env = env
        self._orig = {p: p.read_bytes() for p in self.manifests}
        self._orig_lock = self.lockfile.read_bytes()
        self.manifest_changes: dict[str, list[tuple[str, str, str]]] = {}
        """package -> (file, old, new) requirement edits."""
        self.resolver_errors: dict[str, str] = {}
        """package -> uv's full message, written to the run log."""

    def restore(self) -> None:
        for path, data in self._orig.items():
            path.write_bytes(data)
        self.lockfile.write_bytes(self._orig_lock)

    def _lock(self, upgrades: list[Upgrade]) -> None:
        cmd = ["uv", "lock"]
        counts = Counter(u.package for u in upgrades)
        for u in upgrades:
            # uv.lock can hold a package once per Python-version range ("forks"); `==` would
            # force one version on every fork, so let uv pick the newest allowed for each.
            pin = u.package if counts[u.package] > 1 else f"{u.package}=={u.to_version}"
            cmd += ["--upgrade-package", pin]
            for parent in u.parents:
                cmd += ["--upgrade-package", parent]
        try:
            result = proc.run(cmd, cwd=self.project_dir, timeout=LOCK_TIMEOUT_S, env=self.env)
        except ToolTimeoutError as exc:
            raise LockError(f"uv lock timed out after {LOCK_TIMEOUT_S}s") from exc
        if not result.ok:
            raise LockError(last_lines(result.stderr or result.stdout))

    def apply(self, upgrades: list[Upgrade]) -> None:
        self.restore()
        if not upgrades:
            return
        texts = {p: data.decode("utf-8") for p, data in self._orig.items()}
        for u in upgrades:
            if u.method != "raise-bound":
                continue
            edits: list[tuple[str, str, str]] = []
            for path, text in texts.items():
                try:
                    texts[path], changes = raise_to(text, u.package, u.to_version)
                except SpecifierEditError as exc:
                    raise LockError(str(exc)) from exc
                label = path.relative_to(self.project_dir).as_posix()
                edits += [(label, old, new) for old, new in changes]
            self.manifest_changes[u.package] = edits
        for path, text in texts.items():
            if text != self._orig[path].decode("utf-8"):
                path.write_text(text, encoding="utf-8")
        try:
            self._lock(upgrades)
        except LockError:
            self.restore()
            raise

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
            parents = direct_parents(self.graph, u.package)
            if not self.graph.is_direct(u.package) and parents:
                lifted = u.model_copy(update={"method": "parent-upgrade", "parents": parents})
                try:
                    self.apply([*accepted, lifted])
                    accepted.append(lifted)
                    continue
                except LockError:
                    pass
            self.resolver_errors[u.package] = first_error
            if parents:
                blocked[u.package] = (
                    f"{', '.join(parents)} does not allow {u.package} {u.to_version}, "
                    "even at its newest version"
                )
            else:
                blocked[u.package] = f"uv could not resolve {u.package} {u.to_version}"
        self.restore()
        return accepted, blocked
