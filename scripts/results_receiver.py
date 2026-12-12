"""A throwaway receiver for `--send-results`, used by CI to test the upload end to end.

Usage:  python scripts/results_receiver.py PORT OUT_FILE EXPECTED_REPOSITORY

Accepts progress events and then the results document, checking each request the way a
real receiver would, except the signature: it uses only the standard library, so it reads
the token's claims without verifying them. Once the results arrive it writes a short report
to OUT_FILE and exits. A real receiver must also verify the token's signature against
GitHub's keys; see docs/results.md.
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
    state: dict[str, Any] = {"done": False, "progress": [], "problems": [], "jti": set()}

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
            if token.get("jti") in state["jti"]:
                problems.append("token used twice")
            state["jti"].add(token.get("jti"))
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            gzipped = self.headers.get("Content-Encoding") == "gzip"
            doc = json.loads(gzip.decompress(body) if gzipped else body)
            if doc.get("schema_version") != 1:
                problems.append(f"schema_version {doc.get('schema_version')!r}")
            if (doc.get("github") or {}).get("run_id") != token.get("run_id"):
                problems.append("run_id in the document doesn't match the token")
            if doc.get("kind") == "progress":
                state["progress"].append([doc.get("sequence"), doc.get("stage")])
            else:
                if not gzipped:
                    problems.append("results body not gzip")
                state["done"] = True
                state["kind"] = doc.get("kind")
                state["projects"] = [p.get("label") for p in doc.get("projects", [])]
                state["findings"] = sum(
                    len((p.get("scan") or {}).get("findings", [])) for p in doc.get("projects", [])
                )
            state["problems"] += problems
            self.send_response(202 if not problems else 400)
            self.end_headers()
            self.wfile.write(b"ok" if not problems else "; ".join(problems).encode())

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", port), Handler)
    while not state["done"]:  # progress events, then the results document
        server.handle_request()
    report = {k: v for k, v in state.items() if k not in ("done", "jti")}
    report["ok"] = not state["problems"]
    Path(out_file).write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
