"""Apply upgrades to an npm, pnpm or yarn project, to the exact target version.

Same idea as the Poetry fixer: pin each target, lock, remove the pins, lock again. A direct
dependency is pinned in its own package.json entry; a transitive one through the manager's
override mechanism (npm ``overrides``, pnpm ``pnpm.overrides``, yarn ``resolutions``).
The managers keep locked versions that still satisfy every range, so the targets stay
and package.json ends up with only the range edits a direct dependency needed.

When a parent's range caps a transitive package, the pin is lost on the second lock.
VulnPilot then upgrades that parent (npm and pnpm) and tries again; if the parent still
caps it, the override is kept: the upgrade's method becomes ``override`` and the PR says
the version was forced.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from vulnpilot import proc
from vulnpilot.fixers.base import LockError
from vulnpilot.js import manifest, yarn
from vulnpilot.js.lockfiles import is_berry, read_lock
from vulnpilot.lockgraph import LockGraph
from vulnpilot.models import Upgrade
from vulnpilot.proc import ToolNotFoundError, ToolTimeoutError
from vulnpilot.specifiers import SpecifierEditError

LOCK_TIMEOUT_S = 900


def _last_lines(text: str, n: int = 4) -> str:
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    return " ".join(lines[-n:]) if lines else "no output"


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
        self, project_dir: Path, manager: str, lockfile: Path, graph: LockGraph, env: dict[str, str]
    ) -> None:
        self.project_dir = project_dir
        self.manager = manager
        self.manifest_path = project_dir / "package.json"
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
        self._orig_manifest = self.manifest_path.read_bytes()
        self._orig_lock = lockfile.read_bytes()
        self._orig_versions = read_lock(manager, lockfile).versions
        self.pyproject_changes: dict[str, list[tuple[str, str]]] = {}
        """package -> (old, new) package.json entries (named for the Python fixers' API)."""
        self.resolver_errors: dict[str, str] = {}

    # --- commands --------------------------------------------------------------------

    def _lock_cmd(self) -> list[str]:
        return lock_command(self.manager, self.berry)

    def _update_cmd(self, parents: list[str]) -> list[str] | None:
        if self.manager == "npm":
            return ["npm", "update", *parents, "--package-lock-only", "--ignore-scripts"]
        if self.manager == "pnpm":
            return ["pnpm", "update", *parents, "--lockfile-only", "--ignore-scripts"]
        return None  # yarn: straight to resolutions

    def _run(self, cmd: list[str]) -> None:
        try:
            result = proc.run(cmd, cwd=self.project_dir, timeout=LOCK_TIMEOUT_S, env=self.env)
        except ToolNotFoundError as exc:
            raise LockError(f"{cmd[0]} is not installed; it is needed for {self.manager}") from exc
        except ToolTimeoutError as exc:
            raise LockError(f"{' '.join(cmd[:2])} timed out after {LOCK_TIMEOUT_S}s") from exc
        if not result.ok:
            raise LockError(_last_lines(result.stderr or result.stdout))

    # --- applying ----------------------------------------------------------------------

    def restore(self) -> None:
        self.manifest_path.write_bytes(self._orig_manifest)
        self.lockfile.write_bytes(self._orig_lock)

    def _pins(self, upgrades: list[Upgrade]) -> tuple[dict[str, str], dict[str, tuple[str, str]]]:
        direct, overrides = {}, {}
        for u in upgrades:
            if self.graph.is_direct(u.package):
                direct[u.package] = u.to_version
            else:
                overrides[u.package] = (u.from_version, u.to_version)
        return direct, overrides

    def _landed(self, u: Upgrade) -> bool:
        """No copy of the package is left at the vulnerable version, and the target is in."""
        versions = read_lock(self.manager, self.lockfile).versions.get(u.package.lower(), set())
        return u.to_version in versions and u.from_version not in versions

    def _apply_yarn(self, upgrades: list[Upgrade]) -> None:
        """yarn keys its lockfile by range: pin each target in yarn.lock itself."""
        text = self._orig_manifest.decode("utf-8")
        for u in upgrades:
            if u.method == "raise-bound":
                text, changes = manifest.raise_in_manifest(text, u.package, u.to_version)
                self.pyproject_changes[u.package] = changes
        forced = {
            u.package: (u.from_version, u.to_version) for u in upgrades if u.method == "override"
        }
        new_text = manifest.with_pins(text, "yarn", {}, forced, self.berry)
        if new_text != self._orig_manifest.decode("utf-8"):
            self.manifest_path.write_text(new_text, "utf-8")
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
            return
        text = self._orig_manifest.decode("utf-8")
        try:
            for u in upgrades:
                if u.method == "raise-bound":
                    text, changes = manifest.raise_in_manifest(text, u.package, u.to_version)
                    self.pyproject_changes[u.package] = changes
            direct, overrides = self._pins(upgrades)
            self.manifest_path.write_text(
                manifest.with_pins(text, self.manager, direct, overrides, self.berry), "utf-8"
            )
            self._run(self._lock_cmd())
            # Keep only the overrides that had to be forced; drop every other pin.
            kept = {
                u.package: (u.from_version, u.to_version)
                for u in upgrades
                if u.method == "override"
            }
            self.manifest_path.write_text(
                manifest.with_pins(text, self.manager, {}, kept, self.berry), "utf-8"
            )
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

    def _direct_parents(self, package: str) -> list[str]:
        return sorted({path[1] for path in self.graph.paths_to(package) if len(path) > 2})

    def resolve_each(self, upgrades: list[Upgrade]) -> tuple[list[Upgrade], dict[str, str]]:
        accepted: list[Upgrade] = []
        blocked: dict[str, str] = {}
        for u in upgrades:
            tries = [u]
            parents = self._direct_parents(u.package)
            transitive = not self.graph.is_direct(u.package)
            if transitive and parents and self._update_cmd(parents):
                tries.append(u.model_copy(update={"method": "parent-upgrade", "parents": parents}))
            if transitive:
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
        self.restore()
        return accepted, blocked

    def locked_version(self, package: str) -> str | None:
        versions = read_lock(self.manager, self.lockfile).versions.get(package.lower())
        return max(versions) if versions else None
