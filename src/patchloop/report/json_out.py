"""Machine-readable `scan` output (`fix` writes its RunReport to the run folder)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from patchloop.scanner import ScanResult


def write_scan_json(result: ScanResult, path: Path) -> None:
    path.write_text(json.dumps(scan_payload(result), indent=2) + "\n", encoding="utf-8")


def scan_payload(result: ScanResult) -> dict[str, Any]:
    return {
        "run_id": result.run_id,
        "project": result.project.root.name,
        "manager": result.project.manager,
        "commit_sha": result.project.commit_sha,
        "tool_versions": result.tool_versions,
        "findings": [f.model_dump(mode="json") for f in result.shown],
        "ignored": [
            {"finding_key": f.key, "rule": r.id, "reason": r.reason} for f, r in result.ignored
        ],
        "below_threshold": [f.key for f in result.below_threshold],
        "expired_ignore_rules": [r.id for r in result.expired_rules],
        "warnings": result.warnings,
    }
