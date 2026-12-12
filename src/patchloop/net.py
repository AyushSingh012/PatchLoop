"""HTTP clients that don't stall when the network's IPv6 is broken.

httpx tries a host's addresses one after another and waits the whole connect timeout on each.
On a network whose IPv6 is broken (it happens on home and office Wi-Fi), every new connection
to a host with both IPv6 and IPv4 addresses, such as registry.npmjs.org, first hangs on IPv6.
Browsers, curl, uv, Node and Go race the two instead ("Happy Eyeballs", RFC 8305).

So before the first request to a host, PatchLoop races one plain TCP connection per family,
giving IPv6 a 250 ms head start. If IPv4 connects first, requests to that host go over IPv4
for the rest of the run. Requests through a proxy are left alone (httpx sends them to the
proxy's own transport).
"""

from __future__ import annotations

import queue
import socket
import threading
from collections.abc import Callable
from typing import Any

import httpx

from patchloop import __version__

HEAD_START_S = 0.25
"""RFC 8305's connection attempt delay."""
PROBE_TIMEOUT_S = 3.0
USER_AGENT = f"patchloop/{__version__}"

_ipv4_only: dict[tuple[str, int], bool] = {}
_lock = threading.Lock()


Connect = Callable[[tuple[Any, ...], int, float], bool]


def can_connect(addr: tuple[Any, ...], family: int, timeout: float) -> bool:
    """One TCP connection, closed at once."""
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(addr)
        return True
    except OSError:
        return False
    finally:
        sock.close()


def race(
    host: str, port: int, timeout: float = PROBE_TIMEOUT_S, connect: Connect = can_connect
) -> bool:
    """True if IPv4 should be used for ``host``: it has both kinds of address and IPv4
    connected first. False when there is nothing to choose, or when neither connects (then
    the real request reports the error)."""

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return False
    v6 = next((i[4] for i in infos if i[0] == socket.AF_INET6), None)
    v4 = next((i[4] for i in infos if i[0] == socket.AF_INET), None)
    if v6 is None or v4 is None:
        return False
    done: queue.Queue[tuple[int, bool]] = queue.Queue()

    def attempt(addr: tuple[Any, ...], family: int) -> None:
        done.put((family, connect(addr, family, timeout)))

    def start(addr: tuple[Any, ...], family: int) -> None:
        threading.Thread(target=attempt, args=(addr, family), daemon=True).start()

    start(v6, socket.AF_INET6)
    pending = 1
    try:
        family, ok = done.get(timeout=HEAD_START_S)
        pending = 0
        if ok:
            return False  # IPv6 works
    except queue.Empty:
        pass
    start(v4, socket.AF_INET)
    pending += 1
    while pending:
        try:
            family, ok = done.get(timeout=timeout)
        except queue.Empty:
            return False
        pending -= 1
        if ok:
            return family == socket.AF_INET
    return False


def prefers_ipv4(host: str, port: int) -> bool:
    """:func:`race`, once per host and port for the whole run."""
    key = (host, port)
    with _lock:
        if key in _ipv4_only:
            return _ipv4_only[key]
    answer = race(host, port)
    with _lock:
        return _ipv4_only.setdefault(key, answer)


class FallbackTransport(httpx.BaseTransport):
    """The usual transport, or an IPv4-only one for hosts whose IPv6 doesn't answer."""

    def __init__(self) -> None:
        self._default: httpx.BaseTransport = httpx.HTTPTransport()
        # The source address of outgoing connections (nothing listens): an IPv4 source makes
        # every IPv6 address fail at once, so only IPv4 is tried.
        self._ipv4: httpx.BaseTransport = httpx.HTTPTransport(local_address="0.0.0.0")  # noqa: S104

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        port = url.port or (443 if url.scheme == "https" else 80)
        use_ipv4 = bool(url.host) and prefers_ipv4(url.host, port)
        return (self._ipv4 if use_ipv4 else self._default).handle_request(request)

    def close(self) -> None:
        self._default.close()
        self._ipv4.close()


def client(timeout: float, headers: dict[str, str] | None = None, **kwargs: Any) -> httpx.Client:
    """An httpx client with PatchLoop's User-Agent and the IPv6 fallback."""
    return httpx.Client(
        transport=FallbackTransport(),
        timeout=timeout,
        headers={"User-Agent": USER_AGENT, **(headers or {})},
        **kwargs,
    )


def get(url: str, timeout: float) -> httpx.Response:
    with client(timeout) as http:
        return http.get(url)
