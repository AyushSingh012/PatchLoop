"""A throwaway receiver for `--send-results`, used by CI to test the upload end to end.

Usage:  python scripts/results_receiver.py PORT OUT_FILE EXPECTED_REPOSITORY

Accepts one POST, checks it the way a real receiver would (except the signature: it uses
only the standard library, so it reads the token's claims without verifying them), writes
a short report to OUT_FILE, answers 202 and exits. A real receiver must also verify the
token's signature against GitHub's keys; see docs/results.md.
"""

from __future__ import annotations

import base64
import gzip
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

ISSUER = "https://token.actions.githubusercontent.com"


def claims(token: str) -> dict[str, Any]:
    payload = token.split(".")[1]
    data: dict[str, Any] = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    return data


def main() -> None:
    port, out_file, repository = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    audience = f"http://127.0.0.1:{port}"

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            problems: list[str] = []
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                problems.append("no bearer token")
                token: dict[str, Any] = {}
            else:
                token = claims(auth.removeprefix("Bearer "))
            if token.get("iss") != ISSUER:
                problems.append(f"issuer {token.get('iss')!r}")
            if token.get("aud") != audience:
                problems.append(f"audience {token.get('aud')!r}, expected {audience!r}")
            if token.get("repository") != repository:
                problems.append(f"repository {token.get('repository')!r}")
            if self.headers.get("Content-Encoding") != "gzip":
                problems.append("body not gzip")
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            doc = json.loads(gzip.decompress(body))
            if doc.get("schema_version") != 1:
                problems.append(f"schema_version {doc.get('schema_version')!r}")
            if (doc.get("github") or {}).get("run_id") != token.get("run_id"):
                problems.append("run_id in the document doesn't match the token")
            report = {
                "ok": not problems,
                "problems": problems,
                "kind": doc.get("kind"),
                "projects": [p.get("label") for p in doc.get("projects", [])],
                "findings": sum(
                    len((p.get("scan") or {}).get("findings", [])) for p in doc.get("projects", [])
                ),
            }
            Path(out_file).write_text(json.dumps(report, indent=2), encoding="utf-8")
            self.send_response(202 if not problems else 400)
            self.end_headers()
            self.wfile.write(b"ok" if not problems else "; ".join(problems).encode())

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", port), Handler)
    server.handle_request()  # exactly one request, then exit


if __name__ == "__main__":
    main()
