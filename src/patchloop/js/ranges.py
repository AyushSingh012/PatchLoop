"""npm semver ranges in package.json: does a range allow a version, and the smallest edit
that makes it allow a fixed one, kept in the range's own style.

Covers ``^`` ``~`` exact, comparators (``>=1.2 <2``), x-ranges (``1.x``, ``1.2``, ``*``),
hyphen ranges (``1.2 - 2.3``) and ``||``. A spec that is not a range (a git URL, a path,
``workspace:``, ``npm:`` aliases, ``patch:``, pnpm ``catalog:``, a dist-tag such as
``latest``) is not from the registry by version: :func:`is_range` says so and PatchLoop
leaves it alone.
"""

from __future__ import annotations

import re

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from patchloop.specifiers import SpecifierEditError, adjust_specifier, poetry_specifier

_NOT_A_RANGE = re.compile(
    r"^(git|git\+|https?:|file:|link:|workspace:|npm:|github:|patch:|portal:|exec:|catalog:"
    r"|[\w.-]+/[\w.-]+$)"
)
_OP_GAP = re.compile(r"(<=|>=|<|>|=|\^|~)\s*v?")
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
    if len(parts) == 3:
        return None
    if not parts:
        return "0", None
    major = int(parts[0])
    if len(parts) == 1:
        return f"{major}", f"{major + 1}"
    minor = int(parts[1])
    return f"{major}.{minor}", f"{major}.{minor + 1}"


def _tidy(alt: str) -> str:
    """'>= 1.2.3' / '^v1.2' -> '>=1.2.3' / '^1.2': npm allows a space or a 'v' after an
    operator."""
    return _OP_GAP.sub(r"\1", alt.strip())


def _comparator(token: str) -> str | None:
    """A comparator on a partial version, the way npm reads it ('<=1.2' is '<1.3')."""
    m = re.fullmatch(r"(<=|>=|<|>)(\d+(?:\.\d+)?)", token)
    if not m:
        return None
    op, ver = m.groups()
    bounds = _partial_bounds(ver)
    if bounds is None or bounds[1] is None:
        return None
    low, high = bounds
    return {"<=": f"<{high}", ">": f">={high}", "<": f"<{low}", ">=": f">={low}"}[op]


def _alternative(alt: str) -> SpecifierSet:
    alt = _tidy(alt)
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
        if (partial := _comparator(token)) is not None:
            specs.append(partial)
            continue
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
    try:
        return any(_alternative(a).contains(v, prereleases=True) for a in spec.split("||"))
    except (InvalidSpecifier, InvalidVersion, ValueError):
        return True  # a range PatchLoop can't read (e.g. '^1.2.3-next.0'): leave it to npm


def raise_range(spec: str, target: str) -> str:
    """Smallest rewrite of ``spec`` that allows ``target``, in the same style."""
    s = _tidy(spec)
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
    try:
        new = adjust_specifier(_alternative(s), target)
    except (InvalidSpecifier, InvalidVersion, ValueError) as exc:
        raise SpecifierEditError(f"cannot read the range '{s}'") from exc
    parts = sorted((str(x) for x in new), key=lambda x: (not x.startswith(">"), x))
    return " ".join(p.replace("==", "") if p.startswith("==") else p for p in parts)
