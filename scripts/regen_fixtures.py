"""Regenerate every fixture lockfile at its seeded (vulnerable) versions.

Usage:  uv run python scripts/regen_fixtures.py [fixture-name ...]

Each fixture directory has a ``fixture.yaml`` whose ``seed`` maps package -> version.
The lockfile is resolved normally, then each seeded package is moved to its seed
version: ``uv lock --upgrade-package <pkg>==<version>`` for uv; for Poetry, a temporary
pin group, ``poetry lock``, then the group removed and ``poetry lock`` again (Poetry keeps
locked versions). Either way the seed sticks because it still satisfies pyproject.toml.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

from patchloop.fixers.js_fix import lock_command, yarn_cmd
from patchloop.fixers.poetry_fix import with_pins
from patchloop.js import yarn

FIXTURES = Path(__file__).resolve().parent.parent / "tests" / "fixtures"


def regen_poetry(fixture_dir: Path, seed: dict[str, str]) -> None:
    env = {**os.environ, "POETRY_NO_INTERACTION": "1"}
    (fixture_dir / "poetry.lock").unlink(missing_ok=True)
    pyproject = fixture_dir / "pyproject.toml"
    original = pyproject.read_text(encoding="utf-8")
    try:
        if seed:
            pyproject.write_text(with_pins(original, seed), encoding="utf-8")
            subprocess.run(["poetry", "lock", "-q"], cwd=fixture_dir, check=True, env=env)
            pyproject.write_text(original, encoding="utf-8")
        subprocess.run(["poetry", "lock", "-q"], cwd=fixture_dir, check=True, env=env)
    finally:
        pyproject.write_text(original, encoding="utf-8")


JS_LOCKFILES = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock")


def regen_js(fixture_dir: Path, manager: str, seed: dict[str, str]) -> None:
    """Lock with the seed versions pinned (direct: exact entry; transitive: override), then
    restore package.json and lock again: the seeds stay because their ranges allow them."""
    env = {**os.environ, "COREPACK_ENABLE_DOWNLOAD_PROMPT": "0", "CI": "true"}
    for name in JS_LOCKFILES:
        (fixture_dir / name).unlink(missing_ok=True)
    shutil.rmtree(fixture_dir / "node_modules", ignore_errors=True)
    manifest = fixture_dir / "package.json"
    original = manifest.read_text(encoding="utf-8")
    berry = manager == "yarn" and "yarn@4" in original
    if berry:
        (fixture_dir / "yarn.lock").write_text("", encoding="utf-8")  # mark the project root
    cmd = lock_command(manager, berry)
    try:
        if seed and manager == "yarn":
            # yarn keys its lockfile by range: lock, then pin each seed in yarn.lock itself.
            subprocess.run(cmd, cwd=fixture_dir, check=True, env=env, capture_output=True)
            lockfile = fixture_dir / "yarn.lock"
            run = yarn.run_in(fixture_dir, env)
            for name, version in seed.items():
                if berry:
                    yarn.berry_pin(run, yarn_cmd(), lockfile, name, version)
                else:
                    yarn.classic_pin(lockfile, name, version)
        elif seed:
            data = json.loads(original)
            direct = data.get("dependencies") or {}
            transitive = {k: v for k, v in seed.items() if k not in direct}
            for name, version in seed.items():
                if name in direct:
                    direct[name] = version
            if transitive:
                if manager == "npm":
                    data["overrides"] = transitive
                else:
                    data.setdefault("pnpm", {})["overrides"] = transitive
            manifest.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            subprocess.run(cmd, cwd=fixture_dir, check=True, env=env, capture_output=True)
            manifest.write_text(original, encoding="utf-8")
        subprocess.run(cmd, cwd=fixture_dir, check=True, env=env, capture_output=True)
    finally:
        manifest.write_text(original, encoding="utf-8")
        for modules in sorted(fixture_dir.rglob("node_modules"), reverse=True):
            shutil.rmtree(modules, ignore_errors=True)  # workspace members get their own
        for leftover in (".yarn", ".pnp.cjs", ".pnp.loader.mjs"):
            path = fixture_dir / leftover
            if path.is_dir():
                shutil.rmtree(path, ignore_errors=True)
            else:
                path.unlink(missing_ok=True)


def regen(fixture_dir: Path) -> None:
    spec = yaml.safe_load((fixture_dir / "fixture.yaml").read_text(encoding="utf-8"))
    if spec["manager"] in ("npm", "pnpm", "yarn"):
        regen_js(fixture_dir, spec["manager"], spec.get("seed") or {})
        print(f"ok   {fixture_dir.relative_to(FIXTURES)}")
        return
    if spec["manager"] == "pip":
        print(f"ok   {fixture_dir.relative_to(FIXTURES)} (requirements files are written by hand)")
        return
    if spec["manager"] == "poetry":
        regen_poetry(fixture_dir, spec.get("seed") or {})
        print(f"ok   {fixture_dir.relative_to(FIXTURES)}")
        return
    lock = fixture_dir / "uv.lock"
    lock.unlink(missing_ok=True)
    subprocess.run(["uv", "lock", "-q"], cwd=fixture_dir, check=True)
    seed: dict[str, str] = spec.get("seed") or {}
    if seed:
        args = ["uv", "lock", "-q"]
        for pkg, ver in seed.items():
            args += ["--upgrade-package", f"{pkg}=={ver}"]
        subprocess.run(args, cwd=fixture_dir, check=True)
    print(f"ok   {fixture_dir.relative_to(FIXTURES)}")


def main(names: list[str]) -> int:
    dirs = sorted(p.parent for p in FIXTURES.glob("*/*/fixture.yaml"))
    if names:
        dirs = [d for d in dirs if d.name in names]
    for d in dirs:
        regen(d)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
