"""Read and minimally edit package.json: version ranges, temporary pins, and overrides.

The file is rewritten with its own indentation and key order, so a diff shows only the
values that changed.
"""

from __future__ import annotations

import json
import re
from typing import Any

from patchloop.js.ranges import allows, is_range, raise_range
from patchloop.specifiers import SpecifierEditError

SECTIONS = ("dependencies", "optionalDependencies", "devDependencies")


def _indent(text: str) -> int | str:
    m = re.search(r"^([ \t]+)\S", text, re.MULTILINE)
    if not m:
        return 2
    ws = m.group(1)
    return "\t" if ws.startswith("\t") else len(ws)


def load(text: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(text)
    return data


def dump(data: dict[str, Any], like: str) -> str:
    out = json.dumps(data, indent=_indent(like), ensure_ascii=False)
    return out + ("\n" if like.endswith("\n") else "")


def _entries(data: dict[str, Any], package: str) -> list[tuple[str, str]]:
    name = package.lower()
    return [
        (section, key)
        for section in SECTIONS
        for key in (data.get(section) or {})
        if key.lower() == name
    ]


def manifest_allows(text: str, package: str, version: str) -> bool:
    data = load(text)
    return all(allows(str(data[s][k]), version) for s, k in _entries(data, package))


def is_registry_spec(text: str, package: str) -> bool:
    data = load(text)
    return all(is_range(str(data[s][k])) for s, k in _entries(data, package))


def raise_in_manifest(text: str, package: str, target: str) -> tuple[str, list[tuple[str, str]]]:
    """Rewrite every range on ``package`` that excludes ``target``; return (text, changes)."""
    data = load(text)
    changes = []
    for section, key in _entries(data, package):
        spec = str(data[section][key])
        if allows(spec, target):
            continue
        new = raise_range(spec, target)
        data[section][key] = new
        changes.append((f'"{key}": "{spec}"', f'"{key}": "{new}"'))
    return (dump(data, text) if changes else text), changes


def with_pins(
    text: str,
    manager: str,
    direct: dict[str, str],
    overrides: dict[str, tuple[str, str]],
    yarn_berry: bool = False,
) -> str:
    """Pin ``direct`` packages to exact versions in their own entries, and transitive ones
    through the manager's override mechanism. ``overrides``: name -> (from, to)."""
    data = load(text)
    for package, version in direct.items():
        for section, key in _entries(data, package):
            data[section][key] = version
    if overrides:
        if manager == "npm":
            table = data.setdefault("overrides", {})
            for name, (old, new) in overrides.items():
                table[f"{name}@{old}"] = new
        elif manager == "pnpm":
            table = data.setdefault("pnpm", {}).setdefault("overrides", {})
            for name, (old, new) in overrides.items():
                table[f"{name}@{old}"] = new
        elif manager == "yarn":
            table = data.setdefault("resolutions", {})
            for name, (_, new) in overrides.items():
                table[name if yarn_berry else f"**/{name}"] = new
        else:  # pragma: no cover - only JS managers reach here
            raise SpecifierEditError(f"no override mechanism for {manager}")
    return text if data == load(text) else dump(data, text)  # untouched files keep their bytes


def with_root_deps(text: str, pins: dict[str, str]) -> str:
    """Add exact ``dependencies`` entries, so the root resolves each package to that version
    (npm workspaces: overrides are not applied to an existing lockfile)."""
    data = load(text)
    deps = data.setdefault("dependencies", {})
    for name, version in pins.items():
        deps[name] = version
    return dump(data, text)
