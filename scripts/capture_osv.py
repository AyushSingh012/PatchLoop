"""Save real osv-scanner output for each fixture, for offline unit tests.

Usage:  uv run python scripts/capture_osv.py [fixture-name ...]   (default: every fixture)

Writes tests/data/osv/<fixture>.json. The absolute lockfile path is replaced with a
path relative to the repo, so no local directory names end up in the repository.
Re-run when fixtures change or to pick up newly published advisories.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "tests" / "fixtures"
OUT = REPO / "tests" / "data" / "osv"


PIP_OUT = REPO / "tests" / "data" / "pip"


def _resolve_pip(fixture_dir: Path) -> Path:
    """pip projects have no lockfile: save what `uv pip compile` resolves, and scan that."""
    sys.path.insert(0, str(REPO / "src"))
    from patchloop import pipreqs

    resolved = pipreqs.resolve(fixture_dir, pipreqs.files(fixture_dir))
    PIP_OUT.mkdir(parents=True, exist_ok=True)
    out = PIP_OUT / f"{fixture_dir.name}.txt"
    out.write_text(resolved.text, "utf-8")
    return out


def capture(fixture_dir: Path) -> None:
    names = ("uv.lock", "poetry.lock", "pnpm-lock.yaml", "yarn.lock", "package-lock.json")
    if (fixture_dir / "requirements.txt").is_file() and not any(
        (fixture_dir / n).is_file() for n in names
    ):
        lock = fixture_dir / "requirements.txt"
        target = f"requirements.txt:{_resolve_pip(fixture_dir)}"
    else:
        lock = next(fixture_dir / n for n in names if (fixture_dir / n).is_file())
        target = str(lock)
    result = subprocess.run(
        ["osv-scanner", "scan", "source", "-L", target, "--format", "json"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode not in (0, 1):
        raise SystemExit(f"osv-scanner failed on {fixture_dir.name}: {result.stderr[-500:]}")
    data = json.loads(result.stdout)
    for res in data.get("results", []):
        res["source"]["path"] = str(lock.relative_to(REPO))
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{fixture_dir.name}.json").write_text(json.dumps(data, indent=1) + "\n", "utf-8")
    print(f"ok   {fixture_dir.name}")


def main(names: list[str]) -> int:
    for spec in sorted(FIXTURES.glob("*/*/fixture.yaml")):
        if not names or spec.parent.name in names:
            capture(spec.parent)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
