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
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from patchloop import proc
from patchloop.proc import ProcResult, ToolNotFoundError, ToolTimeoutError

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
    leaked: tuple[str, ...] = ()
    """Names of build args whose values were found inside the image (e.g. its history)."""


MIN_SECRET_LEN = 4
"""Shorter build-arg values are not masked (masking "1" or "on" would garble the report)."""


def _mask(node: Any, values: list[str]) -> Any:
    """Mask ``values`` inside every string of a parsed report (keys and numbers untouched)."""
    if isinstance(node, str):
        for value in values:
            node = node.replace(value, "***")
        return node
    if isinstance(node, list):
        return [_mask(item, values) for item in node]
    if isinstance(node, dict):
        return {key: _mask(item, values) for key, item in node.items()}
    return node


def _strings(node: Any) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, list):
        for item in node:
            yield from _strings(item)
    elif isinstance(node, dict):
        for item in node.values():
            yield from _strings(item)


def _scrub(out: Path, scanner: Scanner, secrets: dict[str, str]) -> tuple[str, ...]:
    """Drop the parts PatchLoop never uses that can hold secrets, and mask build-arg values.

    Returns the names of build args whose values the scanner found in the image itself
    (Trivy: the image config and history; Wiz: anywhere in its report).
    """
    data = json.loads(out.read_text("utf-8"))
    kept = {k: v for k, v in secrets.items() if len(v) >= MIN_SECRET_LEN}
    if scanner == "trivy":
        inside: Any = (data.get("Metadata") or {}).pop("ImageConfig", None)
    else:
        inside = data
    found = list(_strings(inside))
    leaked = tuple(name for name, value in kept.items() if any(value in s for s in found))
    values = sorted(kept.values(), key=len, reverse=True)
    out.write_text(json.dumps(_mask(data, values), ensure_ascii=False), "utf-8")
    return leaked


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
    image: str,
    scanner: Scanner,
    out_dir: Path,
    platform_: str | None = None,
    secrets: dict[str, str] | None = None,
) -> ImageScan:
    """``secrets``: build-arg name -> value, masked in the saved report."""
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{scanner}-{_slug(image)}.json"
    if scanner == "trivy":
        _trivy(image, out, platform_)
    else:
        _wiz(image, out)
    leaked = _scrub(out, scanner, secrets or {})
    return ImageScan(image, scanner, out, leaked)


def scan_images(
    images: list[str],
    scanners: list[Scanner],
    out_dir: Path,
    platform_: str | None = None,
    secrets: dict[str, str] | None = None,
) -> list[ImageScan]:
    return [scan_image(i, s, out_dir, platform_, secrets) for i in images for s in scanners]


def leak_warning(names: set[str]) -> str:
    return (
        f"build arg(s) {', '.join(sorted(names))} are stored inside the built image (its "
        "history), where anyone who can pull it can read them; pass them as BuildKit "
        "secrets (RUN --mount=type=secret) instead of ARG"
    )


def parse_scanners(value: str) -> list[Scanner]:
    """``"trivy"``, ``"wiz"`` or ``"trivy,wiz"``."""
    names = [v.strip().lower() for v in value.split(",") if v.strip()]
    bad = [n for n in names if n not in SCANNERS]
    if bad or not names:
        raise ValueError(f"unknown scanner {', '.join(bad) or value!r}; use trivy, wiz or both")
    return list(dict.fromkeys(names))  # type: ignore[arg-type]
