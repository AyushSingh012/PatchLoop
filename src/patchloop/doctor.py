"""``patchloop doctor``: check the external tools PatchLoop drives.

Only exit codes and version strings are read. The output of ``gh auth status`` is never
printed or stored, so no account details or token fragments leak into logs.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass

from patchloop import proc
from patchloop.proc import ProcResult, Runner, ToolNotFoundError, ToolTimeoutError

_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


@dataclass(frozen=True)
class ToolSpec:
    name: str
    version_cmd: tuple[str, ...]
    required: bool
    purpose: str
    required_major: int | None = None
    install_hint: str = ""
    """How to install it on macOS (and on Linux unless ``linux_hint`` is set)."""
    linux_hint: str = ""
    windows_hint: str = ""

    def hint(self, platform: str | None = None) -> str:
        platform = platform or sys.platform
        if platform == "win32" and self.windows_hint:
            return self.windows_hint
        on_linux = platform.startswith("linux")
        return self.linux_hint if on_linux and self.linux_hint else self.install_hint


TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        "osv-scanner",
        ("osv-scanner", "--version"),
        required=True,
        purpose="finds vulnerable packages in the lockfile",
        required_major=2,
        install_hint="brew install osv-scanner",
        linux_hint="download the v2 release: https://github.com/google/osv-scanner/releases",
        windows_hint="download osv-scanner_windows_amd64.exe from "
        "https://github.com/google/osv-scanner/releases, rename it osv-scanner.exe "
        "and put it in a folder on PATH",
    ),
    ToolSpec(
        "uv",
        ("uv", "--version"),
        required=True,
        purpose="uv projects, and resolving / installing requirements.txt projects",
        install_hint="brew install uv",
        linux_hint="https://docs.astral.sh/uv/getting-started/installation/",
        windows_hint="winget install astral-sh.uv",
    ),
    ToolSpec(
        "poetry",
        ("poetry", "--version"),
        required=False,
        purpose="needed only for Poetry projects",
        install_hint="pipx install poetry",
    ),
    ToolSpec(
        "node",
        ("node", "--version"),
        required=False,
        purpose="JavaScript projects (yarn comes through corepack)",
        install_hint="brew install node",
        linux_hint="https://nodejs.org/en/download",
        windows_hint="winget install OpenJS.NodeJS.LTS",
    ),
    ToolSpec(
        "npm",
        ("npm", "--version"),
        required=False,
        purpose="npm projects",
        install_hint="comes with Node: brew install node",
        linux_hint="comes with Node: https://nodejs.org/en/download",
        windows_hint="comes with Node: winget install OpenJS.NodeJS.LTS",
    ),
    ToolSpec(
        "pnpm",
        ("pnpm", "--version"),
        required=False,
        purpose="pnpm projects",
        install_hint="corepack enable pnpm",
    ),
    ToolSpec(
        "trivy",
        ("trivy", "--version"),
        required=False,
        purpose="scans container images (--scanner trivy)",
        install_hint="brew install trivy",
        linux_hint="apt / rpm repositories: https://trivy.dev/latest/getting-started/installation/",
        windows_hint="https://trivy.dev/latest/getting-started/installation/",
    ),
    ToolSpec(
        "wizcli",
        ("wizcli", "version"),
        required=False,
        purpose="scans container images (--scanner wiz); needs `wizcli auth`",
        install_hint="ask your Wiz admin for wizcli and credentials, then run: wizcli auth",
    ),
    ToolSpec(
        "docker",
        ("docker", "--version"),
        required=False,
        purpose="saves multi-platform images for scanning; builds images (--build)",
        install_hint="brew install --cask docker (or Docker Desktop: https://docs.docker.com/get-docker/)",
        linux_hint="https://docs.docker.com/engine/install/",
        windows_hint="Docker Desktop: https://docs.docker.com/get-docker/",
    ),
    ToolSpec(
        "git",
        ("git", "--version"),
        required=True,
        purpose="worktree, branch and commit",
        install_hint="xcode-select --install (or brew install git)",
        linux_hint="your distribution's package, e.g. sudo apt install git",
        windows_hint="winget install Git.Git",
    ),
    ToolSpec(
        "gh",
        ("gh", "--version"),
        required=True,
        purpose="opens and updates the PR",
        install_hint="brew install gh, then: gh auth login",
        linux_hint="https://github.com/cli/cli#installation, then: gh auth login",
        windows_hint="winget install GitHub.cli, then: gh auth login",
    ),
)


@dataclass(frozen=True)
class CheckResult:
    name: str
    ok: bool
    required: bool
    version: str | None
    detail: str


def _default_runner(cmd: Sequence[str]) -> ProcResult:
    return proc.run(cmd, timeout=30)


def parse_version(text: str) -> str | None:
    match = _VERSION_RE.search(text)
    return ".".join(match.groups()) if match else None


def check_tool(spec: ToolSpec, run: Runner = _default_runner) -> CheckResult:
    def missing(detail: str) -> CheckResult:
        hint = f". Install: {spec.hint()}" if spec.hint() else ""
        return CheckResult(spec.name, False, spec.required, None, f"{detail}{hint}")

    try:
        result = run(spec.version_cmd)
    except ToolNotFoundError:
        return missing("not found on PATH")
    except ToolTimeoutError:
        return missing("did not answer --version")
    if not result.ok:
        return missing(f"'{' '.join(spec.version_cmd)}' exited with {result.returncode}")

    version = parse_version(result.stdout + result.stderr)
    if version is None:
        return CheckResult(spec.name, False, spec.required, None, "could not read its version")
    if spec.required_major is not None and int(version.split(".")[0]) != spec.required_major:
        return CheckResult(
            spec.name,
            False,
            spec.required,
            version,
            f"version {spec.required_major}.x is required",
        )
    return CheckResult(spec.name, True, spec.required, version, spec.purpose)


def check_gh_login(run: Runner = _default_runner) -> CheckResult:
    try:
        result = run(("gh", "auth", "status"))
    except (ToolNotFoundError, ToolTimeoutError):
        return CheckResult("gh login", False, True, None, "gh is not available")
    if result.ok:
        return CheckResult("gh login", True, True, None, "logged in")
    return CheckResult("gh login", False, True, None, "not logged in; run: gh auth login")


def check_gh_user(user: str, run: Runner = _default_runner) -> CheckResult:
    """``pr.gh_user`` has a gh login. Only the exit code is read; the token is discarded."""
    name = f"gh login ({user})"
    try:
        result = run(("gh", "auth", "token", "--user", user))
    except (ToolNotFoundError, ToolTimeoutError):
        return CheckResult(name, False, True, None, "gh is not available")
    if result.ok:
        return CheckResult(name, True, True, None, "pr.gh_user can be used")
    return CheckResult(
        name, False, True, None, f"no login for {user}; run: gh auth login, then gh auth switch"
    )


def run_checks(run: Runner = _default_runner, gh_user: str | None = None) -> list[CheckResult]:
    results = [check_tool(spec, run) for spec in TOOLS]
    gh = next(r for r in results if r.name == "gh")
    if gh.ok:
        results.append(check_gh_login(run))
        if gh_user:
            results.append(check_gh_user(gh_user, run))
    return results


def all_required_ok(results: list[CheckResult]) -> bool:
    return all(r.ok for r in results if r.required)
