"""Real network client for verification — stdlib only, SSRF-hardened.

Egress is locked down so the safety promise actually holds:

* **Scheme allowlist** — only ``http``/``https``; ``file://``/``ftp://``/``data://`` are refused.
* **Resolve-once, pin to a vetted IP** — the host is resolved and validated by the ScopeGuard,
  then the connection is made to that exact IP (the kernel never re-resolves), defeating DNS
  rebinding / TOCTOU. TLS SNI + certificate validation still use the real hostname.
* **No auto-redirects** — 3xx responses are not followed blindly; each hop's target is
  re-validated against the ScopeGuard before the next request, so a redirect to
  ``169.254.169.254`` / ``127.0.0.1`` / an internal host is refused.
* **Per-host rate limiting**.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import time
from urllib.parse import urljoin, urlparse

from adjudge.errors import OutOfScopeError
from adjudge.verify.base import HttpResponse
from adjudge.verify.safety import ScopeGuard, host_of

_USER_AGENT = "adjudge-verifier/0.1 (+https://github.com/Kasumiki/adjudge)"
_MAX_BODY = 200_000
_MAX_REDIRECTS = 5
_REDIRECT_CODES = {301, 302, 303, 307, 308}


class _RateLimiter:
    def __init__(self, rps: float) -> None:
        self._min_interval = 1.0 / rps if rps > 0 else 0.0
        self._last: dict[str, float] = {}

    def wait(self, host: str) -> None:
        if self._min_interval <= 0:
            return
        elapsed = time.monotonic() - self._last.get(host, 0.0)
        if elapsed < self._min_interval:
            time.sleep(self._min_interval - elapsed)
        self._last[host] = time.monotonic()


class RealFetcher:
    def __init__(self, guard: ScopeGuard, rate_limit_rps: float = 2.0) -> None:
        self._guard = guard
        self._rate = _RateLimiter(rate_limit_rps)

    def _vet(self, target: str, *, schemes: tuple[str, ...] = ("http", "https")) -> tuple[str, str]:
        """Return (host, vetted_ip) or raise OutOfScopeError. Resolution happens once here."""
        scheme = urlparse(target).scheme if "://" in target else ""
        if scheme and scheme.lower() not in schemes:
            raise OutOfScopeError(f"scheme not allowed: {scheme}")
        decision = self._guard.check(target)
        if not decision.allowed or not decision.ips:
            raise OutOfScopeError(f"egress refused: {decision.reason}")
        return host_of(target), decision.ips[0]

    def get(
        self, url: str, headers: dict[str, str] | None = None, timeout: float = 10.0
    ) -> HttpResponse:
        for _hop in range(_MAX_REDIRECTS + 1):
            host, ip = self._vet(url)  # re-validated on every hop (incl. after a redirect)
            self._rate.wait(host)
            resp = self._request_once(url, host, ip, headers or {}, timeout)
            if resp.status in _REDIRECT_CODES and resp.headers.get("location"):
                url = urljoin(url, resp.headers["location"])
                continue
            return resp
        raise OutOfScopeError(f"too many redirects (> {_MAX_REDIRECTS})")

    def _request_once(
        self, url: str, host: str, ip: str, headers: dict[str, str], timeout: float
    ) -> HttpResponse:
        """One request, pinned to ``ip``. Overridable in tests to exercise redirect handling."""
        parsed = urlparse(url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        conn = _pinned_connection(parsed.scheme, host, ip, port, timeout)
        try:
            conn.request("GET", path, headers={"User-Agent": _USER_AGENT, "Host": host, **headers})
            resp = conn.getresponse()
            body = resp.read(_MAX_BODY)
            norm = {k.lower(): v for k, v in resp.getheaders()}
            return HttpResponse(
                status=resp.status, headers=norm, body=body.decode("utf-8", "replace")
            )
        finally:
            conn.close()

    def tcp_connect(self, host: str, port: int, timeout: float = 5.0) -> bool:
        _h, ip = self._vet(host, schemes=())  # bare host:port → no scheme to check
        self._rate.wait(host)
        try:
            with socket.create_connection((ip, port), timeout=timeout):  # connect to the vetted IP
                return True
        except OSError:
            return False


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection whose socket is pinned to a pre-vetted IP (no re-resolution)."""

    def __init__(self, host: str, ip: str, port: int, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to a vetted IP; SNI + cert still validate the real hostname."""

    def __init__(self, host: str, ip: str, port: int, timeout: float, context: ssl.SSLContext):
        super().__init__(host, port, timeout=timeout, context=context)
        self._ip = ip
        self._ssl_context = context

    def connect(self) -> None:
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._ssl_context.wrap_socket(sock, server_hostname=self.host)


def _pinned_connection(scheme: str, host: str, ip: str, port: int, timeout: float):
    if scheme == "https":
        return _PinnedHTTPSConnection(host, ip, port, timeout, ssl.create_default_context())
    return _PinnedHTTPConnection(host, ip, port, timeout)
