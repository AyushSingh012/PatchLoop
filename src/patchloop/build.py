"""Build the project's container image with Docker, so it can be scanned before and after a fix.

Build-arg values never reach a command line, a log or a report: each value is put in the
build process's environment and Docker is given only ``--build-arg NAME``, which makes it
read the value from there. The build log is kept in the run folder with any value that
still shows up replaced by ``***``.
"""

from __future__ import annotations

import contextlib
import os
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from patchloop import proc
from patchloop.images import MIN_SECRET_LEN
from patchloop.models import Finding, Severity
from patchloop.proc import ToolNotFoundError, ToolTimeoutError

BUILD_TIMEOUT_S = 3600


class BuildError(Exception):
    """docker build failed; the message names the log."""


@dataclass(frozen=True)
class BuildSpec:
    dockerfile: Path
    context: Path
    args: dict[str, str] = field(default_factory=dict)
    """NAME -> value. Values are secrets until proven otherwise."""


def resolve_build_args(names: list[str], cli: list[str]) -> dict[str, str]:
    """Config names (values from the environment) plus ``NAME=VALUE`` / ``NAME`` from the CLI."""
    out: dict[str, str] = {}
    for item in [*names, *cli]:
        name, sep, value = item.partition("=")
        name = name.strip()
        if not name:
            continue
        if sep:
            out[name] = value
        elif name in os.environ:
            out[name] = os.environ[name]
        else:
            raise BuildError(f"build arg {name} has no value: set it in the environment")
    return out


def _redact(text: str, values: list[str]) -> str:
    for v in sorted((v for v in values if len(v) >= MIN_SECRET_LEN), key=len, reverse=True):
        text = text.replace(v, "***")
    return text


def build_image(spec: BuildSpec, tag: str, log: Path) -> None:
    if not spec.dockerfile.is_file():
        raise BuildError(f"no Dockerfile at {spec.dockerfile}")
    cmd = ["docker", "build", "--progress", "plain", "-f", str(spec.dockerfile), "-t", tag]
    for name in spec.args:
        cmd += ["--build-arg", name]
    cmd.append(str(spec.context))
    env = {**os.environ, **spec.args, "DOCKER_BUILDKIT": "1"}
    try:
        result = proc.run(cmd, timeout=BUILD_TIMEOUT_S, env=env)
    except ToolNotFoundError as exc:
        raise BuildError("docker is not installed; it is needed for --build") from exc
    except ToolTimeoutError as exc:
        raise BuildError(f"docker build timed out after {BUILD_TIMEOUT_S // 60} min") from exc
    log.parent.mkdir(parents=True, exist_ok=True)
    secrets = list(spec.args.values())
    log.write_text(_redact(result.stdout + result.stderr, secrets), "utf-8")
    if not result.ok:
        raise BuildError(f"docker build failed (exit {result.returncode}); log: {log}")


def remove_image(tag: str) -> None:
    with contextlib.suppress(ToolNotFoundError, ToolTimeoutError):
        proc.run(["docker", "image", "rm", "--force", tag], timeout=120)


@dataclass
class ImageCheck:
    """Findings in the built image before and after the fix."""

    scanners: list[str]
    before: Counter[Severity] = field(default_factory=Counter)
    after: Counter[Severity] = field(default_factory=Counter)
    gone: list[str] = field(default_factory=list)
    """'package advisory' of findings in the first image and not in the rebuilt one."""

    @property
    def total_before(self) -> int:
        return sum(self.before.values())

    @property
    def total_after(self) -> int:
        return sum(self.after.values())


def _issues(findings: list[Finding]) -> dict[tuple[str, str], Severity]:
    return {(f.package, f.advisory_id): f.severity for f in findings}


def compare(before: list[Finding], after: list[Finding], scanners: list[str]) -> ImageCheck:
    b, a = _issues(before), _issues(after)
    after_ids = {(pkg, alias) for f in after for alias in f.aliases for pkg in [f.package]}
    check = ImageCheck(scanners=scanners)
    check.before.update(b.values())
    check.after.update(a.values())
    for f in before:
        if not any((f.package, alias) in after_ids for alias in f.aliases):
            check.gone.append(f"{f.package} {f.advisory_id}")
    return check
