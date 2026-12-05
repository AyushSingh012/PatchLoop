"""Write the JavaScript fixtures (package.json, tests, fixture.yaml) for npm, pnpm and yarn.

Usage:  uv run python scripts/make_js_fixtures.py   (then: make fixtures, make osv-data)

Small dependency-free packages with well-known advisories keep the fixtures fast:
lodash 4.17.20 (fixed in 4.17.21), minimist 1.2.5 (fixed in 1.2.6), lodash 3.x (fixed
only in 4.x). Tests use Node's built-in runner (`node --test`), so no test framework is
installed.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
MANAGERS: dict[str, dict[str, str | None]] = {
    "npm": {"dir": "npm", "packageManager": None},
    "pnpm": {"dir": "pnpm", "packageManager": None},
    "yarn": {"dir": "yarn", "packageManager": "yarn@1.22.22"},
    "berry": {"dir": "yarn", "packageManager": "yarn@4.5.3"},
}
LOCKFILE = {
    "npm": "package-lock.json",
    "pnpm": "pnpm-lock.yaml",
    "yarn": "yarn.lock",
    "berry": "yarn.lock",
}

SMOKE = """import { test } from "node:test";
import assert from "node:assert";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);

test("dependencies load", () => {
%s
});
"""
PINNED_MINIMIST = """
test("needs minimist 1.2.5 exactly", () => {
  // Stands in for code that breaks on a newer minimist.
  assert.strictEqual(require("minimist/package.json").version, "1.2.5");
});
"""
ALWAYS_FAILS = """
test("already broken", () => {
  assert.strictEqual(1 + 1, 3);
});
"""

LODASH = {"package": "lodash", "installed": "4.17.20", "advisory": "CVE-2021-23337"}
MINIMIST = {"package": "minimist", "installed": "1.2.5", "advisory": "CVE-2021-44906"}

CASES: dict[str, dict[str, Any]] = {
    "direct-in-range": {
        "description": "Direct dependencies whose ranges already allow the fix.",
        "deps": {"lodash": "^4.17.0", "minimist": "^1.2.0"},
        "seed": {"lodash": "4.17.20", "minimist": "1.2.5"},
        "loads": ["lodash", "minimist"],
        "scan": [LODASH, MINIMIST],
        "fix": {
            "exit_code": 0,
            "changed": ["lock"],
            "results": [
                {
                    "package": "lodash",
                    "status": "FIXED_AND_VALIDATED",
                    "method": "lock-upgrade",
                    "min_to_version": "4.17.21",
                },
                {
                    "package": "minimist",
                    "status": "FIXED_AND_VALIDATED",
                    "method": "lock-upgrade",
                    "min_to_version": "1.2.6",
                },
            ],
        },
    },
    "direct-pinned": {
        "description": "A direct dependency pinned exactly; the fix needs a package.json change.",
        "deps": {"lodash": "4.17.20"},
        "seed": {},
        "loads": ["lodash"],
        "scan": [LODASH],
        "fix": {
            "exit_code": 0,
            "changed": ["manifest", "lock"],
            "results": [
                {
                    "package": "lodash",
                    "status": "FIXED_AND_VALIDATED",
                    "method": "raise-bound",
                    "min_to_version": "4.17.21",
                },
            ],
        },
    },
    "transitive": {
        "description": "A vulnerable transitive package whose parent's range allows the fix.",
        "deps": {"mkdirp": "0.5.5"},
        "seed": {"minimist": "1.2.5"},
        "loads": ["mkdirp"],
        "scan": [{**MINIMIST, "direct": False}],
        "fix": {
            "exit_code": 0,
            "changed": ["lock"],
            "results": [
                {
                    "package": "minimist",
                    "status": "FIXED_AND_VALIDATED",
                    "method": "lock-upgrade",
                    "min_to_version": "1.2.6",
                },
            ],
        },
    },
    "capped": {
        "description": "A local parent pins the vulnerable version exactly: fixed by override.",
        "deps": {"capped-parent": "file:./capped_parent"},
        "seed": {},
        "loads": ["capped-parent"],
        "scan": [{**MINIMIST, "direct": False}],
        "fix": {
            "exit_code": 0,
            "changed": ["manifest", "lock"],
            "results": [
                {
                    "package": "minimist",
                    "status": "FIXED_AND_VALIDATED",
                    "method": "override",
                    "min_to_version": "1.2.6",
                },
            ],
        },
    },
    "major-only": {
        "description": "Only a new major version fixes it: no safe fix with majors off.",
        "deps": {"lodash": "^3.10.1"},
        "seed": {"lodash": "3.10.1"},
        "loads": ["lodash"],
        "scan": [{"package": "lodash", "installed": "3.10.1", "advisory": "CVE-2019-10744"}],
        "fix": {
            "exit_code": 1,
            "changed": [],
            "results": [{"package": "lodash", "status": "NO_SAFE_FIX"}],
        },
    },
    "tests-break": {
        "description": "Two upgrades; the minimist one breaks a test and must be dropped.",
        "deps": {"lodash": "^4.17.0", "minimist": "^1.2.0"},
        "seed": {"lodash": "4.17.20", "minimist": "1.2.5"},
        "loads": ["lodash", "minimist"],
        "extra_test": PINNED_MINIMIST,
        "scan": [LODASH, MINIMIST],
        "fix": {
            "exit_code": 1,
            "changed": ["lock"],
            "results": [
                {
                    "package": "lodash",
                    "status": "FIXED_AND_VALIDATED",
                    "method": "lock-upgrade",
                    "min_to_version": "4.17.21",
                },
                {
                    "package": "minimist",
                    "status": "FIXED_BUT_TESTS_FAILED",
                    "note_contains": "needs minimist 1.2.5",
                },
            ],
        },
    },
    "tests-already-failing": {
        "description": "Tests fail before any change: the run stops.",
        "deps": {"lodash": "^4.17.0"},
        "seed": {"lodash": "4.17.20"},
        "loads": ["lodash"],
        "extra_test": ALWAYS_FAILS,
        "scan": [LODASH],
        "fix": {"exit_code": 2, "changed": [], "error_contains": "already fail", "results": []},
    },
}
PER_MANAGER = {
    "npm": list(CASES),
    "pnpm": ["direct-in-range", "direct-pinned", "transitive", "capped", "tests-break"],
    "yarn": ["direct-in-range", "direct-pinned", "transitive", "capped", "tests-break"],
    "berry": ["direct-in-range", "direct-pinned", "transitive", "capped"],
}


def write(flavor: str, case: str) -> Path:
    spec = CASES[case]
    meta = MANAGERS[flavor]
    d = ROOT / str(meta["dir"]) / f"{flavor}-{case}"
    if d.exists():
        shutil.rmtree(d)
    (d / "test").mkdir(parents=True)
    pkg: dict[str, Any] = {
        "name": f"fx-{flavor}-{case}",
        "version": "1.0.0",
        "private": True,
        "scripts": {"test": "node --test"},
        "dependencies": spec["deps"],
    }
    if meta["packageManager"]:
        pkg["packageManager"] = meta["packageManager"]
    (d / "package.json").write_text(json.dumps(pkg, indent=2) + "\n", "utf-8")
    loads = "\n".join(f'  assert.ok(require("{m}"));' for m in spec["loads"])
    (d / "test" / "smoke.test.mjs").write_text(SMOKE % loads + spec.get("extra_test", ""), "utf-8")
    if case == "capped":
        parent = d / "capped_parent"
        parent.mkdir()
        parent_pkg = {"name": "capped-parent", "version": "1.0.0", "main": "index.js",
                      "dependencies": {"minimist": "1.2.5"}}  # fmt: skip
        (parent / "package.json").write_text(json.dumps(parent_pkg, indent=2) + "\n", "utf-8")
        (parent / "index.js").write_text('module.exports = require("minimist");\n', "utf-8")
        if flavor == "npm":
            # npm does not apply overrides inside a linked folder (file:./dir); a packed
            # tarball installs like a registry package, which is the real-world case.
            import subprocess

            subprocess.run(["npm", "pack", "--silent", "--pack-destination", str(d)], cwd=parent,
                           check=True, capture_output=True)  # fmt: skip
            shutil.rmtree(parent)
            pkg["dependencies"] = {"capped-parent": "file:capped-parent-1.0.0.tgz"}
            (d / "package.json").write_text(json.dumps(pkg, indent=2) + "\n", "utf-8")
    if flavor == "berry":
        (d / ".yarnrc.yml").write_text(
            "nodeLinker: node-modules\nenableTelemetry: false\n", "utf-8"
        )
    manager = "yarn" if flavor == "berry" else flavor

    def resolve(names: list[str]) -> list[str]:
        out = []
        for n in names:
            out.append("package.json" if n == "manifest" else LOCKFILE[flavor])
        return out

    fix = {k: v for k, v in spec["fix"].items() if k != "changed"}
    fix["changed_files"] = resolve(spec["fix"]["changed"])
    fixture = {
        "description": spec["description"],
        "manager": manager,
        "seed": spec["seed"],
        "expected": {"scan": spec["scan"], "fix": fix},
    }
    (d / "fixture.yaml").write_text(yaml.safe_dump(fixture, sort_keys=False, width=120), "utf-8")
    return d


WORKSPACE_MEMBERS: dict[str, dict[str, Any]] = {
    # Pins lodash exactly: the fix needs this member's package.json.
    "packages/web": {"deps": {"lodash": "4.17.20"}, "loads": ["lodash"]},
    # Gets minimist through mkdirp: a lockfile-only fix, shared through the root lockfile.
    "packages/cli": {"deps": {"mkdirp": "0.5.5", "fx-web": "*"}, "loads": ["mkdirp"]},
}


def write_workspace(flavor: str) -> Path:
    """One lockfile at the root, two members with their own tests, no root test script."""
    meta = MANAGERS[flavor]
    d = ROOT / str(meta["dir"]) / f"{flavor}-workspace"
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    root: dict[str, Any] = {"name": f"fx-{flavor}-workspace", "version": "1.0.0", "private": True}
    if flavor == "pnpm":
        (d / "pnpm-workspace.yaml").write_text("packages:\n  - 'packages/*'\n", "utf-8")
    else:
        root["workspaces"] = ["packages/*"]
    if meta["packageManager"]:
        root["packageManager"] = meta["packageManager"]
    (d / "package.json").write_text(json.dumps(root, indent=2) + "\n", "utf-8")
    for rel, spec in WORKSPACE_MEMBERS.items():
        m = d / rel
        (m / "test").mkdir(parents=True)
        deps = dict(spec["deps"])
        if "fx-web" in deps:  # a link to the other member
            deps["fx-web"] = "workspace:*" if flavor in ("pnpm", "berry") else "*"
        pkg = {
            "name": f"fx-{rel.rsplit('/', 1)[-1]}",
            "version": "1.0.0",
            "private": True,
            "main": "index.js",
            "scripts": {"test": "node --test"},
            "dependencies": deps,
        }
        (m / "package.json").write_text(json.dumps(pkg, indent=2) + "\n", "utf-8")
        (m / "index.js").write_text("module.exports = {};\n", "utf-8")
        loads = "\n".join(f'  assert.ok(require("{x}"));' for x in spec["loads"])
        (m / "test" / "smoke.test.mjs").write_text(SMOKE % loads, "utf-8")
    if flavor == "berry":
        (d / ".yarnrc.yml").write_text(
            "nodeLinker: node-modules\nenableTelemetry: false\n", "utf-8"
        )
    fixture = {
        "description": "A workspace: two members share the root lockfile; tests run per member.",
        "manager": "yarn" if flavor == "berry" else flavor,
        "seed": {"minimist": "1.2.5"},
        "expected": {
            "scan": [LODASH, {**MINIMIST, "direct": False}],
            "fix": {
                "exit_code": 0,
                "results": [
                    {
                        "package": "lodash",
                        "status": "FIXED_AND_VALIDATED",
                        "method": "raise-bound",
                        "min_to_version": "4.17.21",
                    },
                    {
                        "package": "minimist",
                        "status": "FIXED_AND_VALIDATED",
                        "method": "lock-upgrade",
                        "min_to_version": "1.2.6",
                    },
                ],
                "changed_files": [LOCKFILE[flavor], "packages/web/package.json"],
            },
        },
    }
    (d / "fixture.yaml").write_text(yaml.safe_dump(fixture, sort_keys=False, width=120), "utf-8")
    return d


def main() -> None:
    for flavor, cases in PER_MANAGER.items():
        for case in cases:
            print("wrote", write(flavor, case).relative_to(ROOT))
        print("wrote", write_workspace(flavor).relative_to(ROOT))


if __name__ == "__main__":
    main()
