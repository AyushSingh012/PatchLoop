"""pip projects: ``requirements.txt`` (and the files it includes with ``-r``).

There is no lockfile, so the installed set is worked out with ``uv pip compile``: the same
versions a fresh ``pip install -r requirements.txt`` would get, plus which package pulls
in each one (its ``# via`` notes). Nothing is installed to do that.

Fixes edit the requirement lines themselves, in their own style (``==2.31.0`` stays an
exact pin). A vulnerable package that no file lists (it comes in through another one) gets
a ``name>=fixed`` line, under a comment, at the end of ``requirements.txt``.
"""

from __future__ import annotations

import hashlib
import re
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

from patchloop import proc
from patchloop.models import normalize_package
from patchloop.proc import ToolNotFoundError, ToolTimeoutError
from patchloop.sources.base import SourceError
from patchloop.specifiers import adjust_specifier

MAIN = "requirements.txt"
FLOOR_HEADER = "# Added by PatchLoop: minimum safe versions of indirect dependencies"
RESOLVE_TIMEOUT_S = 300
_INCLUDE = re.compile(r"^\s*(-r|--requirement|-c|--constraint)\s*=?\s*(\S+)")
_NOT_A_PACKAGE = re.compile(r"^\s*(-|#|$)")
_URL = re.compile(r"(@\s*\S+://|^\S+://|^git\+|^\.{0,2}/)")


def read(path: Path) -> str:
    """The file as it is, line endings included (``read_text`` turns CRLF into LF)."""
    return path.read_bytes().decode("utf-8")


def write(path: Path, text: str) -> None:
    path.write_bytes(text.encode("utf-8"))


def _newline(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


class ResolveError(SourceError):
    """The requirements could not be resolved (conflicting versions, unknown package…)."""


@dataclass
class ReqLine:
    file: Path
    index: int
    """0-based line number in ``file``."""
    req: Requirement
    raw: str


def files(project_dir: Path, main: str = MAIN) -> list[Path]:
    """``requirements.txt`` and every file it includes (``-r`` / ``-c``), in order. Files
    outside the project folder are left out: PatchLoop only edits inside the project."""
    out: list[Path] = []
    root = project_dir.resolve()

    def visit(path: Path) -> None:
        path = path.resolve()
        if path in out or not path.is_file() or not path.is_relative_to(root):
            return
        out.append(path)
        for line in path.read_text("utf-8").splitlines():
            m = _INCLUDE.match(line)
            if m:
                visit(path.parent / m.group(2))

    visit(project_dir / main)
    return out


def dev_files(project_dir: Path) -> list[Path]:
    """Extra files with test tools (requirements-dev.txt, requirements-test.txt, …)."""
    names = sorted(project_dir.glob("requirements[-_]*.txt"))
    return [p for p in names if re.search(r"dev|test", p.name)]


def _requirement(raw: str) -> Requirement | None:
    line = raw.split(" #", 1)[0].strip()
    if _NOT_A_PACKAGE.match(line) or _URL.search(line):
        return None
    try:
        return Requirement(line)
    except InvalidRequirement:
        return None


def lines(paths: list[Path]) -> list[ReqLine]:
    out = []
    for path in paths:
        for i, raw in enumerate(path.read_text("utf-8").splitlines()):
            req = _requirement(raw)
            if req is not None:
                out.append(ReqLine(path, i, req, raw))
    return out


def names(paths: list[Path]) -> set[str]:
    return {normalize_package(r.req.name) for r in lines(paths)}


def not_from_index(paths: list[Path]) -> set[str]:
    """Packages installed from a URL, git or a path (``pkg @ https://…``, ``-e ./lib``)."""
    out = set()
    for path in paths:
        for raw in path.read_text("utf-8").splitlines():
            line = raw.split(" #", 1)[0].strip()
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*@", line)
            if m:
                out.add(normalize_package(m.group(1)))
    return out


def allows(text: str, package: str, version: str) -> bool:
    """Every line of this requirements text that names ``package`` allows ``version``."""
    name = normalize_package(package)
    v = Version(version)
    for raw in text.splitlines():
        req = _requirement(raw)
        matches = req is not None and normalize_package(req.name) == name
        if matches and req is not None and not req.specifier.contains(v, prereleases=True):
            return False
    return True


# --- resolution ----------------------------------------------------------------------


@dataclass
class Resolved:
    versions: dict[str, str] = field(default_factory=dict)
    """normalized name -> version a fresh install gets."""
    parents: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    """normalized name -> the packages that pull it in ("-r file" entries are dropped)."""
    text: str = ""


def parse_compiled(text: str) -> Resolved:
    """Read ``uv pip compile`` output: ``name==version`` lines with ``# via`` notes."""
    out = Resolved(text=text)
    current: str | None = None
    in_via = False
    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?==([^\s;]+)", line)
        if m:
            current = normalize_package(m.group(1))
            out.versions[current] = m.group(3)
            in_via = False
            continue
        if current is None or not line.startswith("#"):
            continue
        note = line.lstrip("#").strip()
        if note.startswith("via"):
            rest = note[3:].strip()
            in_via = not rest
            parents = [rest] if rest else []
        elif in_via:
            parents = [note]
        else:
            continue
        for p in parents:
            if p and not p.startswith(("-r", "-c")):
                out.parents[current].add(normalize_package(p.split()[0]))
    return out


_CACHE: dict[str, Resolved] = {}


def resolve(
    project_dir: Path,
    paths: list[Path],
    env: dict[str, str] | None = None,
    *,
    constraints: list[str] | None = None,
    lowest_direct: bool = False,
) -> Resolved:
    """What ``pip install -r`` would install now, via ``uv pip compile`` (installs nothing).

    ``constraints``: extra requirement lines that must hold (e.g. ``starlette>=0.47.2``).
    ``lowest_direct``: pick the lowest allowed version of each listed package, to find the
    smallest parent upgrade that makes room for a fix.
    """
    extra = sorted(constraints or [])
    key = hashlib.sha256(
        b"\0".join(p.as_posix().encode() + b"\0" + p.read_bytes() for p in paths)
        + repr((extra, lowest_direct)).encode()
    ).hexdigest()
    if key in _CACHE:
        return _CACHE[key]
    cmd = ["uv", "pip", "compile", "--quiet", "--no-header", *(str(p) for p in paths)]
    if lowest_direct:
        cmd += ["--resolution", "lowest-direct"]
    with tempfile.TemporaryDirectory(prefix="patchloop-") as tmp:
        if extra:
            extra_file = Path(tmp) / "constraints.txt"  # outside the project: never committed
            extra_file.write_text("\n".join(extra) + "\n", encoding="utf-8")
            cmd += ["--constraint", str(extra_file)]
        try:
            result = proc.run(cmd, cwd=project_dir, timeout=RESOLVE_TIMEOUT_S, env=env)
        except ToolNotFoundError as exc:
            raise ResolveError("uv is not installed; it is needed for requirements.txt") from exc
        except ToolTimeoutError as exc:
            raise ResolveError(f"uv pip compile timed out after {RESOLVE_TIMEOUT_S}s") from exc
    if not result.ok:
        tail = [ln for ln in result.stderr.strip().splitlines() if ln.strip()][-3:]
        raise ResolveError(" ".join(tail) or f"uv pip compile failed ({result.returncode})")
    resolved = parse_compiled(result.stdout)
    _CACHE[key] = resolved
    return resolved


def loosen(texts: dict[Path, str], package: str) -> dict[Path, str]:
    """Let ``package`` move up freely: each of its lines becomes ``>=`` its current lowest
    allowed version (pins and upper bounds dropped), so a resolver can pick a newer one."""
    name = normalize_package(package)
    out = {}
    for path, text in texts.items():
        src = text.splitlines()
        for i, raw in enumerate(src):
            req = _requirement(raw)
            if req is None or normalize_package(req.name) != name:
                continue
            floors = [s.version for s in req.specifier if s.operator in ("==", ">=", "~=", "===")]
            src[i] = _line(f">={floors[0]}" if floors else "", raw)
        nl = _newline(text)
        out[path] = nl.join(src) + (nl if text.endswith("\n") else "")
    return out


# --- editing -------------------------------------------------------------------------


_PARTS = re.compile(
    r"^(?P<name>\s*[A-Za-z0-9][A-Za-z0-9._-]*\s*(\[[^\]]*\])?\s*)"
    r"(?P<spec>[^;]*?)(?P<rest>\s*(;.*)?)$"
)


def _line(rendered: str, raw: str) -> str:
    """``raw`` with only its version part replaced: name, extras, marker, spacing and
    comment stay exactly as written."""
    body, sep, comment = raw.partition(" #")
    m = _PARTS.match(body)
    if not m:
        return raw
    return f"{m.group('name')}{rendered}{m.group('rest')}{sep}{comment}"


def raise_in_files(
    texts: dict[Path, str], package: str, target: str
) -> tuple[dict[Path, str], list[tuple[str, str, str]]]:
    """Make every line on ``package`` require at least ``target``, in the line's style.

    ``==2.31.0`` becomes ``==2.32.4``; ``>=2.25,<2.32`` becomes ``>=2.32.4,<2.33``; a line
    that already allows the target only gets its floor raised (``requests`` becomes
    ``requests>=2.32.4``). Returns the new texts and (file, old line, new line) changes.
    """
    name = normalize_package(package)
    t = Version(target)
    out: dict[Path, str] = {}
    changes: list[tuple[str, str, str]] = []
    for path, text in texts.items():
        src = text.splitlines()
        for i, raw in enumerate(src):
            req = _requirement(raw)
            if req is None or normalize_package(req.name) != name:
                continue
            spec = req.specifier
            has_floor = any(s.operator in (">=", ">", "==", "===", "~=") for s in spec)
            if spec.contains(t, prereleases=True) and not has_floor:
                spec = SpecifierSet(",".join([*(str(s) for s in spec), f">={target}"]))
            new_spec = adjust_specifier(spec, target)
            rendered = ",".join(sorted((str(s) for s in new_spec), key=_spec_order))
            new = _line(rendered, raw)
            if new.strip() != raw.strip():
                src[i] = new
                changes.append((path.name, raw.strip(), new.strip()))
        nl = _newline(text)
        out[path] = nl.join(src) + (nl if text.endswith("\n") else "")
    return out, changes


def _spec_order(spec: str) -> tuple[int, str]:
    """``==`` / ``>=`` first, then upper bounds, so ``>=2.32.4,<3`` reads naturally."""
    return (0 if spec.startswith(("==", ">", "~=")) else 1, spec)


def with_floors(text: str, floors: dict[str, str]) -> str:
    """Add ``name>=version`` lines for indirect dependencies under one comment block."""
    if not floors:
        return text
    nl = _newline(text)
    body = text.replace("\r\n", "\n").rstrip("\n")
    existing = body.split(FLOOR_HEADER, 1)
    head = existing[0].rstrip("\n")
    old_lines = existing[1].strip().splitlines() if len(existing) > 1 else []
    kept: dict[str, str] = {}
    for ln in old_lines:
        req = _requirement(ln)
        if req is not None:
            kept[normalize_package(req.name)] = ln
    for name, version in floors.items():
        kept[normalize_package(name)] = f"{name}>={version}"
    block = "\n".join(kept[k] for k in sorted(kept))
    return f"{head}\n\n{FLOOR_HEADER}\n{block}\n".replace("\n", nl)


def installed_ok(resolved: Resolved, package: str, target: str, vulnerable: str) -> bool:
    """The resolved set holds ``package`` at ``target`` or newer, and not the old version."""
    got = resolved.versions.get(normalize_package(package))
    if got is None or got == vulnerable:
        return False
    try:
        return Version(got) >= Version(target)
    except InvalidVersion:
        return False
