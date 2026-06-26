"""Scope enforcement for active verification.

No packet leaves until ``ScopeGuard`` approves the target. A target is in scope only if:

* it falls inside an explicitly authorized CIDR, **or**
* its host matches the domain allowlist **and** every resolved IP is public.

The resolved-IP check defeats DNS rebinding: a target like ``acme.com`` that resolves to an
internal/loopback/link-local address (incl. ``169.254.169.254`` cloud metadata) is refused
unless that range was explicitly scoped. Resolution is injectable so it is fully testable.
"""

from __future__ import annotations

import socket
from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from urllib.parse import urlparse

Resolver = Callable[[str], list[str]]


def _default_resolver(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    return sorted({str(info[4][0]) for info in infos})


def host_of(target: str) -> str:
    """Extract the network host from a URL, host:port, or bare host."""
    t = (target or "").strip()
    if "://" in t:
        return (urlparse(t).hostname or "").lower()
    t = t.split("/")[0]
    if t.count(":") == 1:  # host:port (not an IPv6 literal)
        h, p = t.rsplit(":", 1)
        if p.isdigit():
            t = h
    return t.lower()


def _is_blocked_ip(ip: str) -> bool:
    try:
        addr = ip_address(ip)
    except ValueError:
        return True  # unparseable → refuse
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local  # includes 169.254.0.0/16 (cloud metadata)
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


@dataclass
class ScopeDecision:
    allowed: bool
    reason: str
    ips: tuple[str, ...] = ()  # the resolved, vetted IPs (pin egress to one of these)


class ScopeGuard:
    def __init__(
        self,
        scope: list[str] | tuple[str, ...],
        *,
        resolver: Resolver | None = None,
        allow_private: bool = False,
    ) -> None:
        self.domains = [s.strip().lower() for s in scope if s and "/" not in s]
        self.cidrs = [ip_network(s.strip(), strict=False) for s in scope if "/" in s]
        self._resolve_fn = resolver or _default_resolver
        self.allow_private = allow_private

    def _resolve(self, host: str) -> list[str]:
        try:
            ip_address(host)
            return [host]  # already an IP literal
        except ValueError:
            return self._resolve_fn(host)

    def _matches_domain(self, host: str) -> bool:
        return any(host == d or host.endswith("." + d) for d in self.domains)

    def check(self, target: str) -> ScopeDecision:
        if not self.domains and not self.cidrs:
            return ScopeDecision(False, "no scope configured")
        host = host_of(target)
        if not host:
            return ScopeDecision(False, "no host in target")
        ips = self._resolve(host)
        if not ips:
            return ScopeDecision(False, f"could not resolve {host}")

        approved: list[str] = []
        for ip in ips:
            if any(ip_address(ip) in net for net in self.cidrs):
                approved.append(ip)  # explicitly authorized, even if private
                continue
            if not self._matches_domain(host):
                if not self.domains:
                    return ScopeDecision(False, f"{host} resolves to {ip} outside scoped CIDRs")
                return ScopeDecision(False, f"{host} not in scope allowlist")
            if not self.allow_private and _is_blocked_ip(ip):
                return ScopeDecision(False, f"{host} resolves to blocked address {ip}")
            approved.append(ip)
        if not approved:
            return ScopeDecision(False, "no scope match")
        return ScopeDecision(True, "in scope", tuple(approved))

    def is_in_scope(self, target: str) -> bool:
        return self.check(target).allowed
