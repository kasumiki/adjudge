"""Per-class verifiers with safe, minimal confirming requests (deterministic, no LLM).

Each verifier performs the *smallest* interaction that distinguishes a real finding from a
false positive. Destructive classes are permanently hard-blocked — Adjudge confirms or
declines, it never exploits.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from adjudge.models import Finding, VerificationStatus
from adjudge.triage.correlate import canonical_class
from adjudge.verify.base import Fetcher, VerificationOutcome, Verifier
from adjudge.verify.safety import host_of

# Classes that must never be auto-verified (verifying would require sending an attack).
_DESTRUCTIVE_CLASSES = {"injection.sqli"}
_DESTRUCTIVE_CWES = {
    "CWE-78", "CWE-77", "CWE-94", "CWE-89", "CWE-502", "CWE-918", "CWE-611",
    "CWE-22", "CWE-434", "CWE-829", "CWE-1336", "CWE-90", "CWE-643",
}
_DESTRUCTIVE_MARKERS = re.compile(
    r"\b(rce|remote code execution|command injection|os command|ssrf|"
    r"server-side request forgery|deserializ|account takeover|sql injection|sqli|"
    r"template injection|ssti|code injection|ldap injection|xpath injection|"
    r"file inclusion|lfi|rfi|directory traversal|path traversal|open redirect|"
    r"auth(?:entication)? bypass|privilege escalation|xxe|xml external entity|"
    r"jndi|log4shell|log4j|spring4shell|arbitrary file (?:write|delete|upload|read)|"
    r"denial of service|dos attack)\b",
    re.IGNORECASE,
)

_HEADER_FOR_CLASS = {
    "header.hsts": "strict-transport-security",
    "header.x-frame-options": "x-frame-options",
    "header.csp": "content-security-policy",
    "header.x-content-type": "x-content-type-options",
}

_XSS_SENTINEL = "advjg7zq1xss"  # inert, unique, non-executing marker


def is_destructive(finding: Finding) -> bool:
    if canonical_class(finding) in _DESTRUCTIVE_CLASSES:
        return True
    vc = (finding.vuln_class or "").strip().upper()
    if vc.startswith("CWE-") and vc in _DESTRUCTIVE_CWES:
        return True
    return bool(_DESTRUCTIVE_MARKERS.search(f"{finding.vuln_class or ''} {finding.title}"))


def _url_of(finding: Finding) -> str | None:
    for ref in (finding.location, finding.target):
        if ref and "://" in ref:
            return ref
    host = host_of(finding.target or finding.location or "")
    return f"https://{host}/" if host else None


class HeaderVerifier:
    """Confirm a missing security header by re-issuing a single GET."""

    name = "header"

    def handles(self, finding: Finding) -> bool:
        return canonical_class(finding) in _HEADER_FOR_CLASS

    def verify(self, finding: Finding, fetcher: Fetcher) -> VerificationOutcome:
        url = _url_of(finding)
        if not url:
            return VerificationOutcome.unsupported("no URL to request")
        header = _HEADER_FOR_CLASS[canonical_class(finding)]
        try:
            resp = fetcher.get(url)
        except Exception as exc:  # network failure
            return VerificationOutcome.error(f"request failed: {exc}")
        value = next((v for k, v in resp.headers.items() if k.lower() == header), None)
        # A present-but-empty protective header is effectively missing.
        if value is not None and value.strip():
            return VerificationOutcome(
                VerificationStatus.REFUTED,
                note=f"{header} is present — not missing",
                evidence=f"GET {url} → {resp.status}; {header}: {value}",
            )
        return VerificationOutcome(
            VerificationStatus.VERIFIED,
            note=f"{header} absent (or empty) in the live response",
            evidence=f"GET {url} → {resp.status}; '{header}' not set",
        )


class PortVerifier:
    """Confirm an exposed port with a single TCP connect."""

    name = "port"

    def handles(self, finding: Finding) -> bool:
        return canonical_class(finding) == "port.exposed"

    def verify(self, finding: Finding, fetcher: Fetcher) -> VerificationOutcome:
        host, port = _host_port(finding)
        if not host or port is None:
            return VerificationOutcome.unsupported("no host:port to probe")
        try:
            open_ = fetcher.tcp_connect(host, port)
        except Exception as exc:
            return VerificationOutcome.error(f"connect failed: {exc}")
        if open_:
            return VerificationOutcome(
                VerificationStatus.VERIFIED, note=f"{host}:{port} accepts connections",
                evidence=f"TCP connect {host}:{port} succeeded",
            )
        return VerificationOutcome(
            VerificationStatus.REFUTED, note=f"{host}:{port} refused",
            evidence=f"TCP connect {host}:{port} failed",
        )


class ReflectedXssVerifier:
    """Confirm reflection (only) by echoing an inert sentinel — never executes a payload."""

    name = "reflected-xss"

    def handles(self, finding: Finding) -> bool:
        return canonical_class(finding) == "xss"

    def verify(self, finding: Finding, fetcher: Fetcher) -> VerificationOutcome:
        url = _url_of(finding)
        if not url:
            return VerificationOutcome.unsupported("no URL")
        parsed = urlparse(url)
        params = parse_qsl(parsed.query)
        if not params:
            return VerificationOutcome.unsupported("no query parameter to probe (stored/DOM XSS)")
        # An inert marker wrapped in context-breaking characters. Reflecting the RAW form
        # (with angle brackets) proves missing output encoding; an encoded echo proves the
        # opposite. The marker never forms an executing payload.
        marker = f"<{_XSS_SENTINEL}>"
        probed = [(k, marker if i == 0 else v) for i, (k, v) in enumerate(params)]
        probe_url = urlunparse(parsed._replace(query=urlencode(probed)))
        try:
            resp = fetcher.get(probe_url)
        except Exception as exc:
            return VerificationOutcome.error(f"request failed: {exc}")
        if marker in resp.body:  # raw "<sentinel>" present → unescaped reflection
            return VerificationOutcome(
                VerificationStatus.VERIFIED,
                note="context-breaking characters reflected unescaped (missing output encoding)",
                evidence=f"GET {probe_url} → '{marker}' reflected unescaped",
            )
        if _XSS_SENTINEL in resp.body:  # token echoed but the angle brackets were encoded
            return VerificationOutcome.unsupported(
                "reflected but HTML-encoded — output appears escaped here"
            )
        return VerificationOutcome.unsupported("sentinel not reflected on this probe")


def _host_port(finding: Finding) -> tuple[str, int | None]:
    ref = finding.location or finding.target or ""
    if "://" in ref:
        u = urlparse(ref)
        port = u.port or {"http": 80, "https": 443}.get((u.scheme or "").lower())
        return (u.hostname or "").lower(), port
    host = host_of(ref)
    port = None
    tail = ref.split("/")[0]
    if tail.count(":") == 1:
        _, p = tail.rsplit(":", 1)
        if p.isdigit():
            port = int(p)
    return host, port


VERIFIERS: list[Verifier] = [HeaderVerifier(), PortVerifier(), ReflectedXssVerifier()]


def select_verifier(finding: Finding) -> Verifier | None:
    """Return the verifier for a finding, or None if no class-specific recipe applies."""
    for v in VERIFIERS:
        if v.handles(finding):
            return v
    return None
