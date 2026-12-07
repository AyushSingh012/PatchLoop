"""Apply upgrades to an npm, pnpm or yarn project, to the exact target version.

Same idea as the Poetry fixer: pin each target, lock, remove the pins, lock again. A direct
dependency is pinned in its own package.json entry; a transitive one through the manager's
override mechanism (npm ``overrides``, pnpm ``pnpm.overrides``, yarn ``resolutions``).
The managers keep locked versions that still satisfy every range, so the targets stay
and package.json ends up with only the range edits a direct dependency needed.

When a parent's range caps a transitive package, the pin is lost on the second lock.
PatchLoop then upgrades that parent (npm and pnpm) and tries again; if the parent still
caps it, the override is kept: the upgrade's method becomes ``override`` and the PR says
the version was forced.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from patchloop import proc
from patchloop.fixers.base import LockError, direct_parents, last_lines
from patchloop.js import manifest, yarn
from patchloop.js.lockfiles import is_berry, npm_requested_ranges, read_lock
from patchloop.lockgraph import LockGraph
from patchloop.models import Upgrade
from patchloop.proc import ToolNotFoundError, ToolTimeoutError
from patchloop.specifiers import SpecifierEditError

LOCK_TIMEOUT_S = 900


def yarn_cmd() -> list[str]:
    """yarn itself if installed, else through corepack (which reads packageManager)."""
    return ["yarn"] if shutil.which("yarn") else ["corepack", "yarn"]


def lock_command(manager: str, berry: bool = False) -> list[str]:
    """Re-resolve the lockfile from package.json without running install scripts."""
    if manager == "npm":
        return ["npm", "install", "--package-lock-only", "--ignore-scripts"]
    if manager == "pnpm":
        return ["pnpm", "install", "--lockfile-only", "--ignore-scripts", "--no-frozen-lockfile"]
    if berry:
        return [*yarn_cmd(), "install", "--mode=update-lockfile"]
    return [*yarn_cmd(), "install", "--ignore-scripts", "--non-interactive", "--no-frozen-lockfile"]


class JsFixer:
    def __init__(
        self,
        project_dir: Path,
        manager: str,
        lockfile: Path,
        graph: LockGraph,
        env: dict[str, str],
        members: list[str] | None = None,
    ) -> None:
        self.project_dir = project_dir
        self.manager = manager
        self.manifest_path = project_dir / "package.json"
        self.manifests = [
            self.manifest_path,
            *(project_dir / m / "package.json" for m in members or []),
        ]
        self.workspace = bool(members)
        self.lockfile = lockfile
        self.graph = graph
        self.env = {
            **env,
            "COREPACK_ENABLE_DOWNLOAD_PROMPT": "0",
            "npm_config_audit": "false",
            "npm_config_fund": "false",
            "CI": "true",
        }
        self.berry = manager == "yarn" and is_berry(lockfile)
        self._orig = {p: p.read_bytes() for p in self.manifests}
        self._orig_lock = lockfile.read_bytes()
        locked = read_lock(manager, lockfile)
        self.names = locked.names
        """lower-cased name -> name as written (override keys must match it)."""
        self._copies = {name: len(vs) for name, vs in locked.versions.items()}
        self.manifest_changes: dict[str, list[tuple[str, str, str]]] = {}
        """package -> (file, old, new) package.json entries."""
        self.resolver_errors: dict[str, str] = {}

    @property
    def overrides_work(self) -> bool:
        """npm ignores new overrides for packages under workspace members once locked."""
        return not (self.manager == "npm" and self.workspace)

    # --- commands --------------------------------------------------------------------

    def _lock_cmd(self) -> list[str]:
        return lock_command(self.manager, self.berry)

    def _update_cmd(self, parents: list[str]) -> list[str] | None:
        if self.manager == "npm":
            every = ["--workspaces", "--include-workspace-root"] if self.workspace else []
            return ["npm", "update", *parents, *every, "--package-lock-only", "--ignore-scripts"]
        if self.manager == "pnpm":
            every = ["--recursive"] if self.workspace else []
            return ["pnpm", "update", *parents, *every, "--lockfile-only", "--ignore-scripts"]
        return None  # yarn: straight to resolutions

    def _run(self, cmd: list[str]) -> None:
        try:
            result = proc.run(cmd, cwd=self.project_dir, timeout=LOCK_TIMEOUT_S, env=self.env)
        except ToolNotFoundError as exc:
            raise LockError(f"{cmd[0]} is not installed; it is needed for {self.manager}") from exc
        except ToolTimeoutError as exc:
            raise LockError(f"{' '.join(cmd[:2])} timed out after {LOCK_TIMEOUT_S}s") from exc
        if not result.ok:
            raise LockError(last_lines(result.stderr or result.stdout))

    # --- applying ----------------------------------------------------------------------

    def restore(self) -> None:
        for path, data in self._orig.items():
            path.write_bytes(data)
        self.lockfile.write_bytes(self._orig_lock)

    def _originals(self) -> dict[Path, str]:
        return {p: data.decode("utf-8") for p, data in self._orig.items()}

    def _raise(self, texts: dict[Path, str], upgrades: list[Upgrade]) -> None:
        """Widen every package.json range that excludes a raise-bound target."""
        for u in upgrades:
            if u.method != "raise-bound":
                continue
            edits: list[tuple[str, str, str]] = []
            for path, text in texts.items():
                texts[path], changes = manifest.raise_in_manifest(text, u.package, u.to_version)
                label = path.relative_to(self.project_dir).as_posix()
                edits += [(label, old, new) for old, new in changes]
            self.manifest_changes[u.package] = edits

    def _write(self, texts: dict[Path, str]) -> None:
        for path, text in texts.items():
            data = text.encode("utf-8")
            if data != (path.read_bytes() if path.is_file() else b""):
                path.write_bytes(data)

    def _pinned(
        self,
        texts: dict[Path, str],
        direct: dict[str, str],
        overrides: list[tuple[str, str, str]],
    ) -> dict[Path, str]:
        """Direct pins in every manifest that lists the package; forced versions at the root."""
        out = {}
        for path, text in texts.items():
            root = path == self.manifest_path
            if root and overrides and not self.overrides_work:
                text = manifest.with_root_deps(text, {n: new for n, _, new in overrides})
                out[path] = manifest.with_pins(text, self.manager, direct, [], self.berry)
                continue
            out[path] = manifest.with_pins(
                text,
                self.manager,
                direct,
                overrides if root else [],
                self.berry,
                npm_ranges=self._npm_ranges(overrides) if root else None,
            )
        return out

    def _npm_ranges(self, overrides: list[tuple[str, str, str]]) -> dict[str, list[str]]:
        """Ranges parents ask for each overridden package with (npm only; see with_pins)."""
        if self.manager != "npm" or not overrides:
            return {}
        lock = self._orig_lock.decode("utf-8")
        return {name: npm_requested_ranges(lock, name, old) for name, old, _ in overrides}

    def _is_direct(self, u: Upgrade) -> bool:
        """The copy package.json asks for (npm can also hold older copies under parents)."""
        return self.graph.is_direct(u.package) and all(
            manifest.manifest_allows(text, u.package, u.from_version)
            for text in self._originals().values()
        )

    def _forced(self, u: Upgrade) -> tuple[str, str, str]:
        return self.names.get(u.package, u.package), u.from_version, u.to_version

    def _pins(self, upgrades: list[Upgrade]) -> tuple[dict[str, str], list[tuple[str, str, str]]]:
        direct: dict[str, str] = {}
        overrides: list[tuple[str, str, str]] = []
        for u in upgrades:
            if self._is_direct(u):
                direct[u.package] = u.to_version
            else:
                overrides.append(self._forced(u))
        return direct, overrides

    def _landed(self, u: Upgrade) -> bool:
        """No copy of the package is left at the vulnerable version, and the target is in."""
        versions = read_lock(self.manager, self.lockfile).versions.get(u.package.lower(), set())
        return u.to_version in versions and u.from_version not in versions

    def _apply_yarn(self, upgrades: list[Upgrade]) -> None:
        """yarn keys its lockfile by range: pin each target in yarn.lock itself."""
        texts = self._originals()
        self._raise(texts, upgrades)
        forced = [self._forced(u) for u in upgrades if u.method == "override"]
        texts[self.manifest_path] = manifest.with_pins(
            texts[self.manifest_path], "yarn", {}, forced, self.berry
        )
        if texts != self._originals():
            self._write(texts)
            self._run(self._lock_cmd())
        run = yarn.run_in(self.project_dir, self.env)
        for u in upgrades:
            if u.method == "override":
                continue
            only_from = None if u.method == "raise-bound" else u.from_version
            try:
                if self.berry:
                    pinned = yarn.berry_pin(
                        run, yarn_cmd(), self.lockfile, u.package, u.to_version, only_from
                    )
                else:
                    pinned = yarn.classic_pin(self.lockfile, u.package, u.to_version, only_from)
            except yarn.YarnPinError as exc:
                raise LockError(str(exc)) from exc
            if not pinned:
                raise LockError(f"no range of {u.package} allows {u.to_version}")
        self._run(self._lock_cmd())
        for u in upgrades:
            if not self._landed(u):
                raise LockError(f"{u.package} did not stay at {u.to_version}")

    def apply(self, upgrades: list[Upgrade]) -> None:
        self.restore()
        if not upgrades:
            return
        if self.manager == "yarn":
            try:
                self._apply_yarn(upgrades)
            except (LockError, SpecifierEditError) as exc:
                self.restore()
                raise LockError(str(exc)) from exc
            except BaseException:
                self.restore()  # never leave half-edited files behind
                raise
            return
        try:
            texts = self._originals()
            self._raise(texts, upgrades)
            direct, overrides = self._pins(upgrades)
            self._write(self._pinned(texts, direct, overrides))
            self._run(self._lock_cmd())
            # Keep only the overrides that had to be forced; drop every other pin.
            kept = [self._forced(u) for u in upgrades if u.method == "override"]
            self._write(self._pinned(texts, {}, kept))
            parents = sorted(
                {p for u in upgrades if u.method == "parent-upgrade" for p in u.parents}
            )
            update = self._update_cmd(parents) if parents else None
            if update:
                self._run(update)
            self._run(self._lock_cmd())
            for u in upgrades:
                if not self._landed(u):
                    raise LockError(f"{u.package} did not stay at {u.to_version}")
        except (LockError, SpecifierEditError) as exc:
            self.restore()
            raise LockError(str(exc)) from exc
        except BaseException:
            self.restore()  # never leave half-edited files behind
            raise

    def resolve_each(self, upgrades: list[Upgrade]) -> tuple[list[Upgrade], dict[str, str]]:
        accepted: list[Upgrade] = []
        blocked: dict[str, str] = {}
        for u in upgrades:
            tries = [u]
            parents = direct_parents(self.graph, u.package)
            transitive = not self._is_direct(u)
            if transitive and parents and self._update_cmd(parents):
                tries.append(u.model_copy(update={"method": "parent-upgrade", "parents": parents}))
            # yarn resolutions force every copy of a package, so only when there is one.
            one_copy = self.manager != "yarn" or self._copies.get(u.package, 0) <= 1
            if transitive and self.overrides_work and one_copy:
                tries.append(u.model_copy(update={"method": "override", "parents": parents}))
            errors = []
            for attempt in tries:
                try:
                    self.apply([*accepted, attempt])
                except LockError as exc:
                    errors.append(str(exc))
                    continue
                accepted.append(attempt)
                break
            else:
                self.resolver_errors[u.package] = " | ".join(errors)
                blocked[u.package] = f"{self.manager} could not move {u.package} to {u.to_version}"
                if transitive and not self.overrides_work:
                    blocked[u.package] += (
                        " (npm does not apply overrides inside an existing workspace lockfile)"
                    )
        self.restore()
        return accepted, blocked
