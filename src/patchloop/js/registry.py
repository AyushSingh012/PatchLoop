"""Released versions of an npm package, from the public npm registry.

Pre-releases and deprecated versions are skipped (the npm counterpart of PyPI's yanked).
A package the registry does not know (e.g. on a private registry) returns None, and the
planner falls back to the advisories' fixed versions.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx
from packaging.version import InvalidVersion, Version

from patchloop import __version__

REGISTRY = "https://registry.npmjs.org"
TIMEOUT_S = 20.0
# The abbreviated document lists versions and deprecation without READMEs.
_ACCEPT = "application/vnd.npm.install-v1+json"


def usable_versions(doc: dict[str, Any]) -> list[str]:
    out = []
    for version, meta in (doc.get("versions") or {}).items():
        if (meta or {}).get("deprecated"):
            continue
        try:
            if Version(version).is_prerelease:
                continue
        except InvalidVersion:
            continue
        out.append(version)
    return out


class NpmIndex:
    def __init__(self, client: httpx.Client | None = None) -> None:
        self._client = client or httpx.Client(
            timeout=TIMEOUT_S,
            headers={"User-Agent": f"patchloop/{__version__}", "Accept": _ACCEPT},
            follow_redirects=True,
        )
        self._cache: dict[str, list[str] | None] = {}

    def releases(self, package: str) -> list[str] | None:
        if package not in self._cache:
            try:
                response = self._client.get(f"{REGISTRY}/{quote(package, safe='@')}")
                if response.status_code == 404:
                    self._cache[package] = None
                else:
                    response.raise_for_status()
                    self._cache[package] = usable_versions(response.json())
            except (httpx.HTTPError, ValueError):
                self._cache[package] = None
        return self._cache[package]
