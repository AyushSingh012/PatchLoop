"""Pin a package to an exact version in yarn.lock without touching package.json.

yarn keys its lockfile by range (``lodash@^4.17.0``), so the pin-and-unpin trick used for
npm and pnpm does not work: dropping the pin makes yarn resolve the range afresh. Instead:

- Berry: ``yarn set resolution <descriptor> npm:<version>``, yarn's own command for this.
- Classic (v1), which has no such command: the entry for each matching range is rewritten
  with the target's version, tarball URL, integrity and dependencies from the npm registry;
  the next ``yarn install`` then adds the new version's own dependencies and checks it.

Only ranges that allow the target are pinned; a range that excludes it is a cap, handled
by the caller with ``resolutions``.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import yaml
from packaging.version import InvalidVersion, Version

from patchloop import __version__, proc
from patchloop.js.ranges import allows
from patchloop.js.registry import REGISTRY
from patchloop.proc import ToolNotFoundError, ToolTimeoutError


class YarnPinError(Exception):
    """yarn.lock could not be pinned."""


def version_doc(package: str, version: str) -> dict[str, Any]:
    url = f"{REGISTRY}/{quote(package, safe='@')}/{version}"
    try:
        response = httpx.get(url, timeout=20, headers={"User-Agent": f"patchloop/{__version__}"})
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        return data
    except (httpx.HTTPError, ValueError) as exc:
        raise YarnPinError(f"could not read {package}@{version} from the npm registry") from exc


def _range_of(descriptor: str) -> str:
    descriptor = descriptor.strip().strip('"')
    at = descriptor.find("@", 1)
    spec = descriptor[at + 1 :] if at > 0 else ""
    return spec.removeprefix("npm:")


def _name_of(descriptor: str) -> str:
    descriptor = descriptor.strip().strip('"')
    at = descriptor.find("@", 1)
    return descriptor[:at] if at > 0 else descriptor


def _below(current: str | None, target: str) -> bool:
    """``current`` is older than ``target`` (unknown versions count as older)."""
    try:
        return current is None or Version(current) < Version(target)
    except InvalidVersion:
        return True


# --- Berry -----------------------------------------------------------------------------


def berry_descriptors(
    lockfile: Path, package: str, only_from: str | None, skip_version: str | None = None
) -> list[str]:
    """Descriptors of ``package`` (optionally only those locked at ``only_from``, and never
    those already locked at ``skip_version``)."""
    data = yaml.safe_load(lockfile.read_text("utf-8")) or {}
    out = []
    for key, entry in data.items():
        if key == "__metadata" or not isinstance(entry, dict):
            continue
        if only_from is not None and str(entry.get("version")) != only_from:
            continue
        if skip_version is not None and not _below(str(entry.get("version")), skip_version):
            continue  # already there (yarn fails on that) or newer: never pin it down
        for descriptor in str(key).split(","):
            descriptor = descriptor.strip()
            if _name_of(descriptor).lower() == package.lower() and "@npm:" in descriptor:
                out.append(descriptor)
    return out


def berry_pin(
    run: Callable[[list[str]], None],
    yarn: list[str],
    lockfile: Path,
    package: str,
    version: str,
    only_from: str | None = None,
) -> int:
    """Pin every matching range of ``package`` to ``version``; return how many are at it.

    Ranges already locked at ``version`` count as pinned without a yarn call."""
    already = len(berry_descriptors(lockfile, package, version))
    pinned = 0
    for descriptor in berry_descriptors(lockfile, package, only_from, skip_version=version):
        if allows(_range_of(descriptor), version):
            run([*yarn, "set", "resolution", descriptor, f"npm:{version}"])
            pinned += 1
    return pinned + already


# --- Classic ---------------------------------------------------------------------------

_BLOCK_HEAD = re.compile(r"^(\S.*):\s*$")


def _quote(name: str) -> str:
    return f'"{name}"' if re.search(r"[@/:]", name) else name


def classic_pin(lockfile: Path, package: str, version: str, only_from: str | None = None) -> int:
    """Rewrite the yarn.lock entries of ``package`` whose ranges allow ``version``."""
    raw = lockfile.read_bytes().decode("utf-8")
    newline = "\r\n" if "\r\n" in raw else "\n"
    lines = raw.splitlines()
    doc: dict[str, Any] | None = None
    out: list[str] = []
    pinned = 0
    i = 0
    while i < len(lines):
        line = lines[i]
        head = _BLOCK_HEAD.match(line)
        if not head:
            out.append(line)
            i += 1
            continue
        descriptors = [d.strip() for d in head.group(1).split(",")]
        j = i + 1
        while j < len(lines) and (lines[j].startswith(" ") or not lines[j].strip()):
            j += 1
        block = lines[i:j]
        current = next((b.split('"')[1] for b in block if b.strip().startswith("version ")), None)
        matches = [d for d in descriptors if _name_of(d).lower() == package.lower()]
        if matches and current == version:
            pinned += 1  # already at the target: nothing to rewrite
            out.extend(block)
            i = j
            continue
        wanted = (
            matches
            and (only_from is None or current == only_from)
            and _below(current, version)  # never pin a newer copy down
            and all(allows(_range_of(d), version) for d in matches)
        )
        if not wanted:
            out.extend(block)
            i = j
            continue
        if doc is None:
            doc = version_doc(_name_of(matches[0]), version)  # the registry is case-sensitive
        dist = doc.get("dist") or {}
        out.append(line)
        out.append(f'  version "{version}"')
        out.append(f'  resolved "{dist.get("tarball")}#{dist.get("shasum")}"')
        if dist.get("integrity"):
            out.append(f"  integrity {dist['integrity']}")
        for section in ("dependencies", "optionalDependencies"):
            deps = doc.get(section) or {}
            if deps:
                out.append(f"  {section}:")
                out.extend(f'    {_quote(n)} "{r}"' for n, r in sorted(deps.items()))
        trailing = [b for b in block[1:] if not b.strip()]
        out.extend(trailing or [""])
        pinned += 1
        i = j
    lockfile.write_bytes((newline.join(out).rstrip("\r\n") + newline).encode("utf-8"))
    return pinned


def run_in(project_dir: Path, env: dict[str, str]) -> Callable[[list[str]], None]:
    def run(cmd: list[str]) -> None:
        try:
            result = proc.run(cmd, cwd=project_dir, timeout=600, env=env)
        except (ToolNotFoundError, ToolTimeoutError) as exc:
            raise YarnPinError(f"{' '.join(cmd[:4])} failed: {exc}") from exc
        if not result.ok:
            detail = (result.stderr or result.stdout).strip().splitlines()[-1:] or ["no output"]
            raise YarnPinError(f"{' '.join(cmd[:4])} failed: {detail[0]}")

    return run
