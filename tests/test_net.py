"""The IPv6 fallback: a host whose IPv6 doesn't answer is reached over IPv4, fast."""

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx
import pytest

from patchloop import net

V6 = (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 443, 0, 0))
V4 = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))


@pytest.fixture(autouse=True)
def fresh_cache() -> None:
    net._ipv4_only.clear()


def addresses(monkeypatch: pytest.MonkeyPatch, *infos: tuple[Any, ...]) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: list(infos))


def connector(v6: tuple[float, bool], v4: tuple[float, bool]) -> net.Connect:
    """Each family: (seconds it takes, whether it connects)."""

    def connect(addr: tuple[Any, ...], family: int, timeout: float) -> bool:
        delay, ok = v6 if family == socket.AF_INET6 else v4
        time.sleep(min(delay, timeout))
        return ok and delay <= timeout

    return connect


@pytest.mark.parametrize(
    ("v6", "v4", "use_ipv4"),
    [
        ((0.0, True), (0.0, True), False),  # IPv6 works: keep it
        ((0.1, True), (0.0, True), False),  # IPv6 answers within its head start
        ((9.0, True), (0.0, True), True),  # IPv6 hangs: IPv4
        ((0.0, False), (0.0, True), True),  # IPv6 refused at once: IPv4
        ((0.5, True), (0.0, False), False),  # IPv4 broken, slow IPv6 still wins
        ((0.0, False), (0.0, False), False),  # nothing connects: let the request say why
    ],
)
def test_race(
    monkeypatch: pytest.MonkeyPatch, v6: tuple[float, bool], v4: tuple[float, bool], use_ipv4: bool
) -> None:
    addresses(monkeypatch, V6, V4)
    assert net.race("h", 443, timeout=2, connect=connector(v6, v4)) is use_ipv4


def test_a_hanging_ipv6_costs_only_the_head_start(monkeypatch: pytest.MonkeyPatch) -> None:
    addresses(monkeypatch, V6, V4)
    start = time.monotonic()
    assert net.race("h", 443, timeout=3, connect=connector((9.0, True), (0.0, True)))
    assert time.monotonic() - start < 1.0


@pytest.mark.parametrize("infos", [(V4,), (V6,), ()])
def test_nothing_to_choose(monkeypatch: pytest.MonkeyPatch, infos: tuple[Any, ...]) -> None:
    addresses(monkeypatch, *infos)

    def never(*_: object) -> bool:
        raise AssertionError("no probe needed")

    assert net.race("h", 443, connect=never) is False


def test_unresolvable_host(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_: object, **__: object) -> list[Any]:
        raise socket.gaierror("no such host")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    assert net.race("nowhere.invalid", 443) is False


def test_one_race_per_host(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, int]] = []

    def fake_race(host: str, port: int) -> bool:
        calls.append((host, port))
        return host == "npm"

    monkeypatch.setattr(net, "race", fake_race)
    assert [net.prefers_ipv4("npm", 443) for _ in range(3)] == [True] * 3
    assert net.prefers_ipv4("pypi", 443) is False
    assert calls == [("npm", 443), ("pypi", 443)]


def test_transport_routes_by_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(net, "prefers_ipv4", lambda host, port: host == "v4.test")
    transport = net.FallbackTransport()
    transport._default = httpx.MockTransport(lambda r: httpx.Response(200, text="default"))
    transport._ipv4 = httpx.MockTransport(lambda r: httpx.Response(200, text="ipv4"))
    with httpx.Client(transport=transport) as http:
        assert http.get("https://v4.test/x").text == "ipv4"
        assert http.get("https://other.test/x").text == "default"


def test_client_headers_and_timeout() -> None:
    http = net.client(7, {"Accept": "x"}, follow_redirects=True)
    assert http.headers["User-Agent"].startswith("patchloop/")
    assert http.headers["Accept"] == "x"
    assert http.timeout.connect == 7 and http.follow_redirects
    http.close()


class _Hello(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, *_: object) -> None:
        pass


def test_real_request_reaches_an_ipv4_only_server(monkeypatch: pytest.MonkeyPatch) -> None:
    """A name with an IPv6 address where nothing listens, and an IPv4 address that works:
    the race picks IPv4 and the IPv4-only transport really connects over it."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Hello)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    real = socket.getaddrinfo

    def resolve(host: str, *args: Any, **kwargs: Any) -> list[Any]:
        if host != "dual.test":
            return real(host, *args, **kwargs)
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    try:
        with net.client(5) as http:
            assert http.get(f"http://dual.test:{port}/").text == "hello"
        assert net._ipv4_only[("dual.test", port)] is True
    finally:
        server.shutdown()
