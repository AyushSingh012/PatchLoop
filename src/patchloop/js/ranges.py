"""npm semver ranges in package.json: does a range allow a version, and the smallest edit
that makes it allow a fixed one, kept in the range's own style.

Covers ``^`` ``~`` exact, comparators (``>=1.2 <2``), x-ranges (``1.x``, ``1.2``, ``*``),
hyphen ranges (``1.2 - 2.3``) and ``||``. A spec that is not a range (a git URL, a path,
``workspace:``, ``npm:`` aliases, a dist-tag such as ``latest``) is not from the registry
by version: :func:`is_range` says so and PatchLoop leaves it alone.
"""

from __future__ import annotations

import re

from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

from patchloop.specifiers import SpecifierEditError, adjust_specifier, poetry_specifier

_NOT_A_RANGE = re.compile(
    r"^(git|git\+|https?:|file:|link:|workspace:|npm:|github:|[\w.-]+/[\w.-]+$)"
)
_PARTIAL = re.compile(r"^[vV]?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?$")
_HYPHEN = re.compile(r"^\s*(\S+)\s+-\s+(\S+)\s*$")


def is_range(spec: str) -> bool:
    s = spec.strip()
    if _NOT_A_RANGE.match(s):
        return False
    return s in ("", "*", "x", "X") or bool(re.search(r"\d", s))


def _partial_bounds(text: str) -> tuple[str, str | None] | None:
    """'1' -> ('1', '2'), '1.2' / '1.2.x' -> ('1.2', '1.3'), '1.2.3' -> None (exact)."""
    m = _PARTIAL.match(text)
    if not m:
        return None
    parts = [p for p in m.groups() if p is not None and p not in ("x", "X", "*")]
    given = [p for p in m.groups() if p is not None]
    if len(parts) == 3:
        return None
    if not parts:
        return "0", None
    major = int(parts[0])
    if len(parts) == 1:
        return f"{major}", f"{major + 1}"
    minor = int(parts[1])
    del given
    return f"{major}.{minor}", f"{major}.{minor + 1}"


def _alternative(alt: str) -> SpecifierSet:
    alt = alt.strip()
    if alt in ("", "*", "x", "X", "latest"):
        return SpecifierSet()
    hyphen = _HYPHEN.match(alt)
    if hyphen:
        low, high = hyphen.groups()
        upper = _partial_bounds(high)
        high_spec = f"<{upper[1]}" if upper and upper[1] else f"<={high}"
        return SpecifierSet(f">={low.rstrip('.xX*')},{high_spec}")
    specs: list[str] = []
    for token in alt.split():
        bare = token.lstrip("=v")
        bounds = _partial_bounds(bare) if token[:1].isdigit() or token[:1] in "vVxX*=" else None
        if bounds is not None:
            low, high = bounds
            specs.append(f">={low}")
            if high:
                specs.append(f"<{high}")
        else:
            specs.append(str(poetry_specifier(token.replace("=v", "=").lstrip("v"))))
    return SpecifierSet(",".join(s for s in specs if s))


def allows(spec: str, version: str) -> bool:
    if not is_range(spec):
        return True  # not a version range; PatchLoop does not plan around it
    try:
        v = Version(version)
    except InvalidVersion:
        return False
    return any(_alternative(a).contains(v, prereleases=True) for a in spec.split("||"))


def raise_range(spec: str, target: str) -> str:
    """Smallest rewrite of ``spec`` that allows ``target``, in the same style."""
    s = spec.strip()
    if "||" in s:
        raise SpecifierEditError(f"cannot safely rewrite the range '{s}'")
    if re.fullmatch(r"\^\s*v?\d+(\.\d+){0,2}", s):
        return f"^{target}"
    if re.fullmatch(r"~\s*v?\d+(\.\d+){0,2}", s):
        return f"~{target}"
    if re.fullmatch(r"=?v?\d+\.\d+\.\d+", s):
        return target  # exact pin stays exact
    if _PARTIAL.match(s.lstrip("=v")):
        return f"~{target}"  # '1.2.x' that excludes the target -> the target's patch line
    new = adjust_specifier(_alternative(s), target)
    parts = sorted((str(x) for x in new), key=lambda x: (not x.startswith(">"), x))
    return " ".join(p.replace("==", "") if p.startswith("==") else p for p in parts)
