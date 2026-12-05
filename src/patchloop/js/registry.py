"""Released versions of an npm package, from the public npm registry.

Pre-releases are skipped, and so are deprecated versions (the npm counterpart of PyPI's
yanked) unless a whole major line is deprecated: npm still installs those, and the fix may
only exist there.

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
    releases: list[tuple[Version, str, bool]] = []
    for version, meta in (doc.get("versions") or {}).items():
        try:
            v = Version(version)
        except InvalidVersion:
            continue
        if not v.is_prerelease:
            releases.append((v, version, bool((meta or {}).get("deprecated"))))
    live_majors = {v.major for v, _, deprecated in releases if not deprecated}
    return [
        text for v, text, deprecated in releases if not deprecated or v.major not in live_majors
    ]


class NpmIndex:
    def __init__(
        self, client: httpx.Client | None = None, names: dict[str, str] | None = None
    ) -> None:
        self._names = names or {}
        """lower-cased name -> name as written, from the lockfile."""
        self._client = client or httpx.Client(
            timeout=TIMEOUT_S,
            headers={"User-Agent": f"patchloop/{__version__}", "Accept": _ACCEPT},
            follow_redirects=True,
        )
        self._cache: dict[str, list[str] | None] = {}

    def releases(self, package: str) -> list[str] | None:
        if package not in self._cache:
            try:
                name = self._names.get(package, package)
                response = self._client.get(f"{REGISTRY}/{quote(name, safe='@')}")
                if response.status_code == 404:
                    self._cache[package] = None
                else:
                    response.raise_for_status()
                    self._cache[package] = usable_versions(response.json())
            except (httpx.HTTPError, ValueError):
                self._cache[package] = None
        return self._cache[package]
