"""Send a results document to a web service, from GitHub Actions, with proof of origin.

No shared secret is needed. The job asks GitHub for an OIDC token (a JWT signed by GitHub)
whose audience is the receiving site, and sends it as ``Authorization: Bearer``. The
receiver checks the signature against GitHub's public keys and reads the repository, run
and commit from the token's claims, so a document can't claim to come from a repository it
didn't. The workflow needs ``permissions: id-token: write``. Protocol: docs/results.md.
"""

from __future__ import annotations

import gzip
import os
from collections.abc import Mapping
from urllib.parse import urlsplit

import httpx

from patchloop import net
from patchloop.results import SCHEMA_VERSION

TIMEOUT_S = 30.0
PROGRESS_TIMEOUT_S = 5.0
"""Progress events are optional: a slow receiver mustn't slow the run."""
MAX_BODY_BYTES = 4_000_000
"""Compressed. Serverless hosts cap request bodies (Vercel: 4.5 MB)."""

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class UploadError(Exception):
    pass


def audience_for(url: str) -> str:
    """The OIDC audience for a results URL: its origin, e.g. ``https://example.com``."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme == "http" and host in _LOCAL_HOSTS:
        pass  # a receiver running on this machine, for testing
    elif parts.scheme != "https" or not host:
        raise UploadError(f"results URL must start with https:// (got {url!r})")
    if parts.username or parts.password:
        raise UploadError("results URL must not contain a user name or password")
    return f"{parts.scheme}://{parts.netloc}"


def oidc_token(audience: str, http: httpx.Client, env: Mapping[str, str]) -> str:
    request_url = env.get("ACTIONS_ID_TOKEN_REQUEST_URL")
    request_token = env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not request_url or not request_token:
        if env.get("GITHUB_ACTIONS") == "true":
            raise UploadError(
                "GitHub didn't offer an OIDC token: add `permissions: id-token: write` "
                "to the workflow (or the job)"
            )
        raise UploadError(
            "sending results only works in GitHub Actions: it proves where the results "
            "come from with the job's OIDC token"
        )
    try:
        # Merge, not replace: the runner's URL already carries `?api-version=...`.
        url = httpx.URL(request_url).copy_merge_params({"audience": audience})
        resp = http.get(url, headers={"Authorization": f"bearer {request_token}"})
        resp.raise_for_status()
        value = resp.json().get("value")
    except (httpx.HTTPError, ValueError, AttributeError) as exc:
        raise UploadError(f"couldn't get an OIDC token from GitHub: {exc}") from exc
    if not isinstance(value, str) or not value:
        raise UploadError("GitHub's OIDC token response had no token")
    return value


def send_results(
    document: str,
    url: str,
    *,
    env: Mapping[str, str] | None = None,
    http: httpx.Client | None = None,
) -> int:
    """POST the document (gzip-compressed) to ``url``; return the HTTP status.

    Retries once on a connection error or a 5xx answer. Raises :class:`UploadError` with a
    plain reason otherwise.
    """
    env = os.environ if env is None else env
    audience = audience_for(url)
    body = gzip.compress(document.encode("utf-8"), mtime=0)
    if len(body) > MAX_BODY_BYTES:
        raise UploadError(
            f"results are {len(body) // 1_000_000} MB compressed, over the "
            f"{MAX_BODY_BYTES // 1_000_000} MB limit; send fewer projects per run"
        )
    own = http is None
    client = net.client(TIMEOUT_S) if http is None else http
    try:
        token = oidc_token(audience, client, env)
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
            "X-PatchLoop-Schema-Version": str(SCHEMA_VERSION),
        }
        last = ""
        for _ in range(2):
            try:
                resp = client.post(url, content=body, headers=headers)
            except httpx.HTTPError as exc:
                last = f"couldn't reach {audience}: {exc}"
                continue
            if resp.status_code >= 500:
                last = f"{audience} answered {resp.status_code}"
                continue
            if resp.status_code >= 400:
                raise UploadError(
                    f"{audience} refused the results ({resp.status_code}): {_reason(resp)}"
                )
            return resp.status_code
        raise UploadError(last)
    finally:
        if own:
            client.close()


def _reason(resp: httpx.Response) -> str:
    text = resp.text.strip().replace("\n", " ")
    return text[:200] or resp.reason_phrase


class ProgressSender:
    """Sends progress events one by one, each with a fresh OIDC token (a receiver may refuse
    a token it has seen before). Never raises: after the first failure it stops, and
    :attr:`error` says why, so the run carries on and the CLI warns once."""

    def __init__(
        self, url: str, *, env: Mapping[str, str] | None = None, http: httpx.Client | None = None
    ) -> None:
        self.url = url
        self.audience = audience_for(url)
        self.env = os.environ if env is None else env
        self._own = http is None
        self._http = http
        self.sent = 0
        self.error: str | None = None

    def send(self, document: str) -> None:
        if self.error is not None:
            return
        if self._http is None:
            self._http = net.client(PROGRESS_TIMEOUT_S)
        try:
            token = oidc_token(self.audience, self._http, self.env)
            resp = self._http.post(
                self.url,
                content=document.encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "X-PatchLoop-Schema-Version": str(SCHEMA_VERSION),
                },
                timeout=PROGRESS_TIMEOUT_S,
            )
        except (UploadError, httpx.HTTPError) as exc:
            self.error = str(exc) or type(exc).__name__
            return
        if resp.status_code >= 400:
            self.error = (
                f"{self.audience} refused a progress event ({resp.status_code}): {_reason(resp)}"
            )
            return
        self.sent += 1

    def close(self) -> None:
        if self._own and self._http is not None:
            self._http.close()
