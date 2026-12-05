import json
from pathlib import Path

from patchloop.detect import detect_project
from patchloop.lockgraph import project_lock_versions
from patchloop.sources.imports import load_import
from tests.conftest import fixture_dir


def trivy_node_image(tmp_path: Path) -> Path:
    """A Trivy report of a Node image: app packages, npm's own packages, and Alpine."""
    report = {
        "SchemaVersion": 2,
        "ArtifactName": "web:latest",
        "ArtifactType": "container_image",
        "Results": [
            {
                "Target": "alpine",
                "Class": "os-pkgs",
                "Type": "alpine",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2026-1", "PkgName": "zlib", "InstalledVersion": "1.3",
                     "FixedVersion": "1.3.1", "Severity": "HIGH"},
                ],
            },
            {
                "Target": "Node.js",
                "Class": "lang-pkgs",
                "Type": "node-pkg",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2021-23337", "PkgName": "lodash",
                     "InstalledVersion": "4.17.20", "FixedVersion": "4.17.21", "Severity": "HIGH"},
                    {"VulnerabilityID": "CVE-2024-0001", "PkgName": "cross-spawn",
                     "InstalledVersion": "7.0.3", "FixedVersion": "7.0.5", "Severity": "HIGH"},
                ],
            },
        ],
    }  # fmt: skip
    path = tmp_path / "trivy.json"
    path.write_text(json.dumps(report), "utf-8")
    return path


def test_node_image_findings_map_onto_the_npm_lockfile(tmp_path: Path) -> None:
    project = detect_project(fixture_dir("npm-direct-in-range"))
    imp = load_import(trivy_node_image(tmp_path), project_lock_versions(project), "npm")
    by_pkg = {f.package: f for f in imp.findings}
    assert by_pkg["lodash"].ecosystem == "npm" and by_pkg["lodash"].in_lockfile
    assert not by_pkg["lodash"].fixed_in_source  # same version in the image and the lockfile
    assert not by_pkg["cross-spawn"].in_lockfile  # npm's own copy inside the image
    assert by_pkg["zlib"].ecosystem == "os" and not by_pkg["zlib"].in_lockfile


def test_wiz_node_modules_path_is_npm(tmp_path: Path) -> None:
    report = {
        "status": {"verdict": "WARN_BY_POLICY"},
        "scanOriginResource": {"__typename": "CICDScanOriginContainerImage", "name": "web"},
        "result": {
            "libraries": [
                {"name": "lodash", "version": "4.17.20",
                 "path": "/app/node_modules/lodash/package.json",
                 "vulnerabilities": [{"name": "CVE-2021-23337", "severity": "HIGH",
                                      "fixedVersion": "4.17.21"}]},
            ],
        },
    }  # fmt: skip
    path = tmp_path / "wiz.json"
    path.write_text(json.dumps(report), "utf-8")
    project = detect_project(fixture_dir("npm-direct-in-range"))
    [finding] = load_import(path, project_lock_versions(project), "npm").findings
    assert finding.ecosystem == "npm" and finding.in_lockfile
