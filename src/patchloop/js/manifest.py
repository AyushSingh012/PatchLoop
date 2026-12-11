"""Read and minimally edit package.json: version ranges, temporary pins, and overrides.

The file is rewritten with its own indentation and key order, so a diff shows only the
values that changed.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

from patchloop.js.ranges import allows, raise_range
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
    out += "\n" if like.endswith("\n") else ""
    return out.replace("\n", "\r\n") if "\r\n" in like else out


def _replace_values(text: str, edits: list[tuple[str, str, str]]) -> str | None:
    """Swap each ``"key": "old"`` for ``"key": "new"`` in place, keeping the file's own
    formatting; None when a pair is not found exactly once."""
    for key, old, new in edits:
        pattern = re.compile(rf'("{re.escape(key)}"\s*:\s*)"{re.escape(old)}"')
        if len(pattern.findall(text)) != 1:
            return None
        text = pattern.sub(lambda m: f'{m.group(1)}"{new}"', text)  # noqa: B023
    return text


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


def raise_in_manifest(text: str, package: str, target: str) -> tuple[str, list[tuple[str, str]]]:
    """Rewrite every range on ``package`` that excludes ``target``; return (text, changes)."""
    data = load(text)
    changes, edits = [], []
    for section, key in _entries(data, package):
        spec = str(data[section][key])
        if allows(spec, target):
            continue
        new = raise_range(spec, target)
        data[section][key] = new
        edits.append((key, spec, new))
        changes.append((f'"{key}": "{spec}"', f'"{key}": "{new}"'))
    if not changes:
        return text, changes
    in_place = _replace_values(text, edits)
    return (in_place if in_place is not None else dump(data, text)), changes


def with_pins(
    text: str,
    manager: str,
    direct: dict[str, str],
    overrides: list[tuple[str, str, str]],
    yarn_berry: bool = False,
    npm_ranges: Mapping[str, Sequence[str]] | None = None,
) -> str:
    """Pin ``direct`` packages to exact versions in their own entries, and transitive ones
    through the manager's override mechanism. ``overrides``: (name, from, to); npm and
    pnpm key each by the version it replaces, so other copies of the package are kept.

    ``npm_ranges``: name -> ranges parents ask for it with; npm also gets a key for each
    (npm 10 only applies an override whose key matches the parent's range)."""
    data = load(text)
    for package, version in direct.items():
        for section, key in _entries(data, package):
            data[section][key] = version
    if overrides:
        if manager == "npm":
            table = data.setdefault("overrides", {})
            for name, old, new in overrides:
                table[f"{name}@{old}"] = new
                for spec in (npm_ranges or {}).get(name, ()):
                    table[f"{name}@{spec}"] = new
        elif manager == "pnpm":
            table = data.setdefault("pnpm", {}).setdefault("overrides", {})
            for name, old, new in overrides:
                table[f"{name}@{old}"] = new
        elif manager == "yarn":
            table = data.setdefault("resolutions", {})
            for name, _, new in overrides:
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
