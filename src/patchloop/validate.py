"""Install the project and run its tests (commands come only from local config)."""

from __future__ import annotations

import os
import re
import shlex
import shutil
from pathlib import Path

from patchloop import proc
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
    cfg: ValidateConfig, manager: Manager, env: dict[str, str], project_dir: Path | None = None
) -> str:
    """The configured install command, else the manager's default for its version."""
    if cfg.install:
        return cfg.install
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
    return cfg.install_command(manager)


def test_command(cfg: ValidateConfig, manager: Manager, project_dir: Path) -> str | None:
    """The configured test command, else the manager's default; None = no tests."""
    if manager not in JS_MANAGERS:
        return cfg.test_command(manager)
    if cfg.test is not None:
        return None if cfg.test.strip().lower() == NO_TESTS else cfg.test
    scripts = (read_manifest(project_dir).get("scripts") or {}) if project_dir.is_dir() else {}
    test = str(scripts.get("test", ""))
    if not test.strip() or _NPM_PLACEHOLDER in test:
        return None  # the project has no tests to run
    return f"{_js_runner(manager)} test"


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
    ) -> None:
        self.project_dir = project_dir
        self.install_cmd = shlex.split(install_command(cfg, manager, env, project_dir))
        test = test_command(cfg, manager, project_dir)
        self.test_cmd = shlex.split(test) if test else None
        self.timeout = cfg.timeout_minutes * 60
        self.retries = cfg.retries
        self.env = env
        self.logs_dir = logs_dir

    @property
    def tests_enabled(self) -> bool:
        return self.test_cmd is not None

    def _exec(self, cmd: list[str], log: Path) -> tuple[bool, str]:
        with log.open("a", encoding="utf-8") as fh:
            fh.write(f"$ {shlex.join(cmd)}\n")
            try:
                result = proc.run(cmd, cwd=self.project_dir, timeout=self.timeout, env=self.env)
            except ToolNotFoundError:
                fh.write(f"{cmd[0]}: not found\n")
                return False, f"{cmd[0]}: not found"
            except ToolTimeoutError:
                fh.write(f"timed out after {self.timeout}s\n")
                return False, f"timed out after {self.timeout // 60} min"
            output = result.stdout + result.stderr
            fh.write(output + f"\n[exit {result.returncode}]\n\n")
        return result.ok, output

    def run(self, label: str) -> ValidationResult:
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        log = self.logs_dir / f"{label}.log"
        log.unlink(missing_ok=True)
        ok, output = self._exec(self.install_cmd, log)
        if not ok:
            return ValidationResult(
                ran=self.tests_enabled,
                passed=False,
                failed_tests=[INSTALL_FAILED],
                log_path=str(log),
            )
        if self.test_cmd is None:
            return ValidationResult(ran=False, passed=True, log_path=str(log))
        failed: list[str] = []
        for _ in range(self.retries + 1):
            ok, output = self._exec(self.test_cmd, log)
            if ok:
                return ValidationResult(ran=True, passed=True, log_path=str(log))
            failed = failed_test_names(output) or ["<tests failed; see log>"]
        return ValidationResult(ran=True, passed=False, failed_tests=failed, log_path=str(log))
