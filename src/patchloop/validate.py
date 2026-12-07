"""Install the project and run its tests (commands come only from local config)."""

from __future__ import annotations

import os
import re
import shlex
import shutil
from pathlib import Path

from patchloop import pipreqs, proc
from patchloop.config import NO_TESTS, ValidateConfig
from patchloop.fixers.poetry_fix import poetry_major
from patchloop.js.lockfiles import is_berry, read_manifest
from patchloop.models import JS_MANAGERS, Manager, ValidationResult
from patchloop.proc import ToolNotFoundError, ToolTimeoutError

# One pattern per test runner; each captures the failing test's name, never its output.
_FAILED_PATTERNS = [
    re.compile(r"^(?:FAILED|ERROR) (\S+)", re.MULTILINE),  # pytest
    re.compile(r"^\s*not ok \d+ - (.+?)\s*(?:#.*)?$", re.MULTILINE),  # TAP (node --test)
    re.compile(r"^\s*✖ (.+?)(?: \([\d.]+m?s\))?$", re.MULTILINE),  # node --test spec reporter
    re.compile(r"^\s*● (.+?)$", re.MULTILINE),  # Jest
    re.compile("^\\s*(?:\u00d7|\u2717) (.+?)(?: \\d+m?s)?$", re.MULTILINE),  # Vitest
    re.compile(r"^\s*\d+\) (.+)$", re.MULTILINE),  # Mocha
]
_NOISE = re.compile(r"^(failing tests:|tests? failed|\d+ failing)$", re.IGNORECASE)
MAX_FAILED_NAMES = 20
INSTALL_FAILED = "<install failed>"


def tool_env(run_dir: Path) -> dict[str, str]:
    """Environment for uv / Poetry / test runs: keep venvs and bytecode out of the worktree."""
    env = {k: v for k, v in os.environ.items() if k != "VIRTUAL_ENV"}
    env["UV_PROJECT_ENVIRONMENT"] = str(run_dir / "venv")
    env["POETRY_VIRTUALENVS_PATH"] = str(run_dir / "poetry-venvs")
    env["POETRY_VIRTUALENVS_IN_PROJECT"] = "false"
    env["POETRY_VIRTUALENVS_CREATE"] = "true"
    env["POETRY_NO_INTERACTION"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


_NPM_PLACEHOLDER = "no test specified"


def _js_runner(manager: str) -> str:
    if manager != "yarn":
        return manager
    return "yarn" if shutil.which("yarn") else "corepack yarn"


def install_command(
    cfg: ValidateConfig,
    manager: Manager,
    env: dict[str, str],
    project_dir: Path | None = None,
    workspace: bool = False,
) -> str:
    """The configured install command, else the manager's default for its version."""
    if cfg.install:
        return cfg.install
    if manager == "uv" and workspace:
        return "uv sync --frozen --all-packages"
    if manager == "npm":
        return "npm ci"
    if manager == "pnpm":
        return "pnpm install --frozen-lockfile"
    if manager == "yarn":
        lock = (project_dir or Path()) / "yarn.lock"
        berry = lock.is_file() and is_berry(lock)
        return f"{_js_runner('yarn')} install {'--immutable' if berry else '--frozen-lockfile'}"
    if manager == "poetry":
        return "poetry sync" if poetry_major(env) >= 2 else "poetry install --sync"
    if manager == "pip":
        root = project_dir or Path()
        reqs = [pipreqs.MAIN, *(p.name for p in pipreqs.dev_files(root))]
        return "uv pip install " + " ".join(f"-r {shlex.quote(r)}" for r in reqs)
    return cfg.install_command(manager)


def _pip_uses_pytest(project_dir: Path) -> bool:
    paths = [*pipreqs.files(project_dir), *pipreqs.dev_files(project_dir)]
    return "pytest" in pipreqs.names(paths)


def _has_js_tests(project_dir: Path) -> bool:
    if not (project_dir / "package.json").is_file():
        return False
    test = str((read_manifest(project_dir).get("scripts") or {}).get("test", ""))
    return bool(test.strip()) and _NPM_PLACEHOLDER not in test


def test_command(
    cfg: ValidateConfig, manager: Manager, project_dir: Path, workspace: bool = False
) -> str | None:
    """The configured test command, else the manager's default; None = no tests."""
    if manager == "pip":
        if cfg.test is not None:
            return None if cfg.test.strip().lower() == NO_TESTS else cfg.test
        return "python -m pytest -q" if _pip_uses_pytest(project_dir) else None
    if manager not in JS_MANAGERS:
        if manager == "uv" and workspace and cfg.test is None:
            return "uv run --all-packages pytest -q"
        return cfg.test_command(manager)
    if cfg.test is not None:
        return None if cfg.test.strip().lower() == NO_TESTS else cfg.test
    if not _has_js_tests(project_dir):
        return None  # the project has no tests to run
    return f"{_js_runner(manager)} test"


def test_commands(
    cfg: ValidateConfig, manager: Manager, project_dir: Path, members: list[str] | None = None
) -> list[tuple[str, str]]:
    """(folder relative to the project, command) for each test run.

    A workspace runs the root's ``test`` script when it has one; otherwise each member's.
    """
    root = test_command(cfg, manager, project_dir, workspace=bool(members))
    if root is not None or manager not in JS_MANAGERS or cfg.test is not None or not members:
        return [("", root)] if root else []
    runner = f"{_js_runner(manager)} test"
    return [(m, runner) for m in members if _has_js_tests(project_dir / m)]


def failed_test_names(output: str) -> list[str]:
    """Failing test names from pytest, node --test, Jest, Vitest or Mocha output.

    Only names are returned, never test output (it can hold secrets).
    """
    clean = re.sub(r"\x1b\[[0-9;]*m", "", output)  # colour codes
    names: list[str] = []
    for pattern in _FAILED_PATTERNS:
        names += [n.strip() for n in pattern.findall(clean) if not _NOISE.match(n.strip())]
    return list(dict.fromkeys(names))[:MAX_FAILED_NAMES]


class Validator:
    def __init__(
        self,
        project_dir: Path,
        cfg: ValidateConfig,
        manager: Manager,
        env: dict[str, str],
        logs_dir: Path,
        members: list[str] | None = None,
    ) -> None:
        self.project_dir = project_dir
        self.install_cmd = proc.split_command(
            install_command(cfg, manager, env, project_dir, workspace=bool(members))
        )
        self.tests = [
            (where, proc.split_command(cmd))
            for where, cmd in test_commands(cfg, manager, project_dir, members)
        ]
        self.timeout = cfg.timeout_minutes * 60
        self.retries = cfg.retries
        self.env = env
        self.logs_dir = logs_dir
        self.setup_cmd: list[str] | None = None
        if manager == "pip":
            # A virtualenv of its own for the run; uv pip, python and pytest all use it.
            venv = env.get("UV_PROJECT_ENVIRONMENT") or str(logs_dir.parent / "venv")
            self.setup_cmd = ["uv", "venv", "--allow-existing", "--quiet", venv]
            bin_dir = str(Path(venv) / ("Scripts" if proc.WINDOWS else "bin"))
            self.env = {
                **env,
                "VIRTUAL_ENV": venv,
                "PATH": os.pathsep.join([bin_dir, env.get("PATH", os.environ.get("PATH", ""))]),
            }

    @property
    def tests_enabled(self) -> bool:
        return bool(self.tests)

    def _exec(self, cmd: list[str], log: Path, where: str = "") -> tuple[bool, str]:
        cwd = self.project_dir / where if where else self.project_dir
        with log.open("a", encoding="utf-8") as fh:
            fh.write(f"$ {f'(cd {where}) ' if where else ''}{shlex.join(cmd)}\n")
            try:
                result = proc.run(cmd, cwd=cwd, timeout=self.timeout, env=self.env)
            except ToolNotFoundError:
                fh.write(f"{cmd[0]}: not found\n")
                return False, f"{cmd[0]}: not found"
            except ToolTimeoutError:
                fh.write(f"timed out after {self.timeout}s\n")
                return False, f"timed out after {self.timeout // 60} min"
            output = result.stdout + result.stderr
            fh.write(output + f"\n[exit {result.returncode}]\n\n")
        return result.ok, output

    def _run_tests(self, where: str, cmd: list[str], log: Path) -> list[str]:
        """Failing test names (empty when the tests pass), retrying flaky runs."""
        failed: list[str] = []
        for _ in range(self.retries + 1):
            ok, output = self._exec(cmd, log, where)
            if ok:
                return []
            failed = failed_test_names(output) or ["<tests failed; see log>"]
        return [f"{where}: {name}" for name in failed] if where else failed

    def run(self, label: str) -> ValidationResult:
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        log = self.logs_dir / f"{label}.log"
        log.unlink(missing_ok=True)
        ok = True
        if self.setup_cmd is not None:
            ok, _ = self._exec(self.setup_cmd, log)
        if ok:
            ok, _ = self._exec(self.install_cmd, log)
        if not ok:
            return ValidationResult(
                ran=self.tests_enabled,
                passed=False,
                failed_tests=[INSTALL_FAILED],
                log_path=str(log),
            )
        if not self.tests:
            return ValidationResult(ran=False, passed=True, log_path=str(log))
        failed: list[str] = []
        for where, cmd in self.tests:
            failed += self._run_tests(where, cmd, log)
        return ValidationResult(
            ran=True, passed=not failed, failed_tests=failed[:MAX_FAILED_NAMES], log_path=str(log)
        )
