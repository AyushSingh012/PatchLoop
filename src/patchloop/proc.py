"""The one place PatchLoop runs external tools.

Commands are always argv lists (never ``shell=True``), so nothing from a repo or a
scanner file is ever interpreted by a shell.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path


class ToolNotFoundError(Exception):
    """The executable is not on PATH."""

    def __init__(self, tool: str) -> None:
        super().__init__(f"'{tool}' was not found on PATH")
        self.tool = tool


class ToolTimeoutError(Exception):
    """The command ran longer than its timeout."""

    def __init__(self, cmd: Sequence[str], timeout: float) -> None:
        super().__init__(f"'{' '.join(cmd)}' timed out after {timeout:g}s")
        self.cmd = list(cmd)
        self.timeout = timeout


@dataclass(frozen=True)
class ProcResult:
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


Runner = Callable[[Sequence[str]], ProcResult]
"""Signature used wherever a command runner can be swapped out in tests."""

WINDOWS = sys.platform == "win32"

# Inside double quotes cmd.exe still expands %VAR%, and a quote would end the quoting, so
# these can't be passed to a .cmd / .bat file (npm, pnpm, yarn on Windows) safely.
_BATCH_UNSAFE = set('"%\r\n\0')


class UnsafeArgumentError(Exception):
    """An argument can't be passed safely to a Windows batch file."""

    def __init__(self, tool: str, arg: str) -> None:
        super().__init__(
            f"refusing to pass {arg!r} to {tool}: on Windows it runs through cmd.exe, "
            "which would read the special characters in it"
        )


def resolve(cmd: Sequence[str], env: Mapping[str, str] | None = None) -> list[str]:
    """``cmd`` with its executable looked up on PATH.

    On Windows this finds ``npm.cmd``, ``uv.exe`` and the like, on the PATH the command
    will run with (CreateProcess only finds ``.exe`` files by bare name, on the parent's
    PATH, after the current folder). Elsewhere the command is left alone.
    """
    argv = list(cmd)
    if not WINDOWS or not argv:
        return argv
    path = (env if env is not None else os.environ).get("PATH")
    found = shutil.which(argv[0], path=path)
    if found is None:
        raise ToolNotFoundError(argv[0])
    return [found, *argv[1:]]


def _is_batch(exe: str) -> bool:
    return exe.lower().endswith((".cmd", ".bat"))


def batch_command_line(argv: Sequence[str], comspec: str | None = None) -> str:
    """The command line that runs a .cmd / .bat file through cmd.exe safely.

    Every argument goes in double quotes, where cmd.exe treats ``^ & | < >`` as plain
    text (a range like ``^4.17.0`` survives); characters it would still read are
    refused. The whole line is wrapped in one more pair of quotes, which ``cmd /c``
    strips, and delayed expansion (``!VAR!``) and AutoRun scripts are turned off.
    """
    for arg in argv[1:]:
        if _BATCH_UNSAFE & set(arg):
            raise UnsafeArgumentError(Path(argv[0]).stem, arg)

    def quote(arg: str) -> str:
        return '"' + arg + "\\" * (len(arg) - len(arg.rstrip("\\"))) + '"'

    cmd_exe = comspec or os.environ.get("COMSPEC") or "cmd.exe"
    inner = " ".join(quote(a) for a in argv)
    return f'"{cmd_exe}" /d /e:ON /v:OFF /c "{inner}"'


def split_command(command: str) -> list[str]:
    """Split a configured command into argv.

    On Windows a backslash is a path separator, not an escape (``pytest tests\\unit``).
    """
    lexer = shlex.shlex(command, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""  # as shlex.split: "#" is ordinary text
    if WINDOWS:
        lexer.escape = ""
    return list(lexer)


def run(
    cmd: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout: float | None = None,
    env: Mapping[str, str] | None = None,
) -> ProcResult:
    """Run ``cmd`` and capture its output. Never raises on a non-zero exit code."""
    argv: list[str] | str = resolve(cmd, env)
    if WINDOWS and argv and _is_batch(argv[0]):
        argv = batch_command_line(argv)
    try:
        completed = subprocess.run(
            argv,
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",  # a tool printing other bytes must not crash the run
            timeout=timeout,
            env=dict(env) if env is not None else None,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ToolNotFoundError(cmd[0]) from exc
    except subprocess.TimeoutExpired as exc:
        raise ToolTimeoutError(cmd, timeout or 0) from exc
    return ProcResult(completed.returncode, completed.stdout, completed.stderr)
