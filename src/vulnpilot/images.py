"""Scan a container image with Trivy or Wiz, then hand the report to the import path.

The image must already exist (pulled or built locally, or reachable by the scanner).
Each scan writes one JSON report into the run folder; ``sources.imports`` reads it like a
file passed with ``--import``. Secret findings are removed before the report is saved.
"""

from __future__ import annotations

import json
import os
import platform
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from vulnpilot import proc
from vulnpilot.proc import ProcResult, ToolNotFoundError, ToolTimeoutError

Scanner = Literal["trivy", "wiz"]
SCANNERS: tuple[Scanner, ...] = ("trivy", "wiz")
SCAN_TIMEOUT_S = 1800
WIZ_POLICY_FAILED = 4
"""wizcli exits 4 when a policy fails; the report is still complete."""

# Docker cannot export a multi-platform image whose other platforms were never pulled.
_EXPORT_FAILED = re.compile(
    r"unable to export|content digest .* not found|unable to create manifests"
)


class ImageScanError(Exception):
    """The scanner could not scan the image."""


@dataclass(frozen=True)
class ImageScan:
    image: str
    scanner: Scanner
    report: Path


def _slug(image: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", image)[-80:]


def _last_line(result: ProcResult) -> str:
    lines = [ln for ln in (result.stderr or result.stdout).splitlines() if ln.strip()]
    return lines[-1].strip() if lines else f"exit code {result.returncode}"


def local_platform() -> str:
    arch = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(
        platform.machine(), "amd64"
    )
    return f"linux/{arch}"


def _run(cmd: list[str], what: str) -> ProcResult:
    try:
        return proc.run(cmd, timeout=SCAN_TIMEOUT_S, env=dict(os.environ))
    except ToolNotFoundError as exc:
        raise ImageScanError(f"{cmd[0]} is not installed; it is needed for {what}") from exc
    except ToolTimeoutError as exc:
        raise ImageScanError(f"{what} timed out after {SCAN_TIMEOUT_S // 60} min") from exc


def _trivy(image: str, out: Path, platform_: str | None) -> None:
    base = ["trivy", "image", "--scanners", "vuln", "--format", "json", "--quiet"]
    result = _run([*base, "--output", str(out), image], f"scanning {image} with Trivy")
    if result.ok:
        return
    if not _EXPORT_FAILED.search(result.stderr):
        raise ImageScanError(f"Trivy could not scan {image}: {_last_line(result)}")
    # Save only the platform that is present locally, then scan the saved file.
    tar = out.with_suffix(".tar")
    plat = platform_ or local_platform()
    saved = _run(["docker", "save", "--platform", plat, "-o", str(tar), image], f"saving {image}")
    if not saved.ok:
        raise ImageScanError(f"could not save {image} for {plat}: {_last_line(saved)}")
    try:
        result = _run([*base, "--output", str(out), "--input", str(tar)], f"scanning {image}")
        if not result.ok:
            raise ImageScanError(f"Trivy could not scan {image}: {_last_line(result)}")
        data = json.loads(out.read_text("utf-8"))
        data["ArtifactName"] = image  # not the temporary tar path
        for res in data.get("Results") or []:
            res["Target"] = str(res.get("Target", "")).replace(str(tar), image)
        out.write_text(json.dumps(data), "utf-8")
    finally:
        tar.unlink(missing_ok=True)


def _wiz(image: str, out: Path) -> None:
    cmd = [
        "wizcli", "scan", "container-image", image,
        "--by-policy-hits", "DISABLED", "--json-output-file", str(out),
    ]  # fmt: skip
    result = _run(cmd, f"scanning {image} with Wiz")
    if result.returncode not in (0, WIZ_POLICY_FAILED) or not out.is_file():
        detail = _last_line(result)
        if re.search(r"401|invalid_client|not authenticated|unauthori", detail, re.I):
            raise ImageScanError(
                "Wiz rejected the credentials; run `wizcli auth` or set WIZ_CLIENT_ID / "
                "WIZ_CLIENT_SECRET"
            )
        raise ImageScanError(f"Wiz could not scan {image}: {detail}")
    data = json.loads(out.read_text("utf-8"))
    result_part = data.get("result") or {}
    if result_part.get("secrets") is not None:
        result_part["secrets"] = []  # never keep secret findings, even redacted
    out.write_text(json.dumps(data), "utf-8")


def scan_image(
    image: str, scanner: Scanner, out_dir: Path, platform_: str | None = None
) -> ImageScan:
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{scanner}-{_slug(image)}.json"
    if scanner == "trivy":
        _trivy(image, out, platform_)
    else:
        _wiz(image, out)
    return ImageScan(image, scanner, out)


def scan_images(
    images: list[str], scanners: list[Scanner], out_dir: Path, platform_: str | None = None
) -> list[ImageScan]:
    return [scan_image(i, s, out_dir, platform_) for i in images for s in scanners]


def parse_scanners(value: str) -> list[Scanner]:
    """``"trivy"``, ``"wiz"`` or ``"trivy,wiz"``."""
    names = [v.strip().lower() for v in value.split(",") if v.strip()]
    bad = [n for n in names if n not in SCANNERS]
    if bad or not names:
        raise ValueError(f"unknown scanner {', '.join(bad) or value!r}; use trivy, wiz or both")
    return list(dict.fromkeys(names))  # type: ignore[arg-type]
