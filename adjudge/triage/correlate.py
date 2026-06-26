"""Deterministic cross-tool correlation (no LLM).

Dedup collapses *identical* findings. Correlation is a second, looser pass that recognizes the
*same issue on the same asset* even when different tools name its class differently (e.g.
nuclei ``http-missing-security-headers`` and nikto ``hsts`` both describe a missing HSTS
header). It normalizes each finding's class to a canonical taxonomy, merges by (class, asset),
preserves every provenance, and raises confidence when independent tools agree.

The asset key is URL-aware *and* file-aware: web findings key on host + path, file/SAST
findings key on the full file path (line stripped). This prevents distinct endpoints (XSS on
/a vs /b) and distinct files (a secret in prod.env vs dev.env) from over-merging.
"""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urlparse

from adjudge.models import Finding

# Canonical class buckets. Markers are matched on word boundaries to avoid substring traps
# (e.g. "ssl" inside "cssloader"). Specific rules come before generic ones.
_CLASS_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("header.hsts", ("hsts", "strict-transport-security")),
    ("header.x-frame-options", ("x-frame-options", "clickjacking")),
    ("header.csp", ("content-security-policy", "csp")),
    ("header.x-content-type", ("x-content-type-options", "nosniff")),
    ("header.missing", ("missing security header", "security headers", "missing header")),
    ("tls.config", ("tls", "ssl", "cipher", "certificate")),
    ("xss", ("xss", "cross-site scripting")),
    ("injection.sqli", ("sql injection", "sqli", "sql-injection")),
    ("secret.exposed", ("secret", "api key", "api-key", "credential", "hardcoded")),
    ("port.exposed", ("open port", "exposed port", "exposed service")),
    ("cors", ("cors", "access-control-allow-origin")),
)

_CLASS_PATTERNS = tuple(
    (canonical, re.compile("|".join(rf"\b{re.escape(m)}\b" for m in markers), re.IGNORECASE))
    for canonical, markers in _CLASS_RULES
)

# Conservative CWE → canonical mapping so a CWE-tagged finding and a keyword-tagged finding for
# the same issue collapse together. Only unambiguous CWEs are mapped.
_CWE_TO_CANONICAL: dict[str, str] = {
    "CWE-79": "xss",
    "CWE-89": "injection.sqli",
    "CWE-1021": "header.x-frame-options",
    "CWE-319": "tls.config",
    "CWE-326": "tls.config",
    "CWE-327": "tls.config",
    "CWE-798": "secret.exposed",
    "CWE-942": "cors",
}

_LINE_OR_PORT = re.compile(r":\d+$")


def canonical_class(finding: Finding) -> str:
    """Map a finding to a canonical class id for cross-tool grouping."""
    vc = (finding.vuln_class or "").strip()
    haystack = f"{vc} {finding.title}".lower()
    for canonical, pattern in _CLASS_PATTERNS:
        if pattern.search(haystack):
            return canonical
    cwe = vc.upper() if vc.upper().startswith("CWE-") else None
    if cwe:
        return _CWE_TO_CANONICAL.get(cwe, cwe)
    return vc.lower() or finding.title.strip().lower()


def asset_id(finding: Finding) -> str:
    """A normalized asset discriminator that is correct for both web and file findings."""
    ref = (finding.location or finding.target or "").strip()
    if "://" in ref:
        u = urlparse(ref)
        host = (u.hostname or ref).lower()
        return host + u.path.rstrip("/")
    # File path ("app/util.py:42") or host[:port] — strip a trailing :line/:port, keep the rest.
    return _LINE_OR_PORT.sub("", ref).rstrip("/").lower()


def correlation_key(finding: Finding) -> tuple[str, str]:
    return canonical_class(finding), asset_id(finding)


def correlate(findings: list[Finding]) -> list[Finding]:
    """Merge same-issue-same-asset findings across tools; raise confidence on agreement."""
    groups: dict[tuple[str, str], list[Finding]] = {}
    order: list[tuple[str, str]] = []
    for f in findings:
        key = correlation_key(f)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)

    out: list[Finding] = []
    for key in order:
        members = groups[key]
        base = members[0].model_copy(deep=True)
        for other in members[1:]:
            base.seen_count += other.seen_count
            base.provenance.extend(p.model_copy(deep=True) for p in other.provenance)
            if other.severity.rank > base.severity.rank:
                base.severity = other.severity
            base.confidence = max(base.confidence, other.confidence)
            if not base.remediation and other.remediation:
                base.remediation = other.remediation
        tools = {p.source_tool for p in base.provenance}
        base.corroboration = len(tools)
        if len(tools) >= 2:
            base.correlation_group = hashlib.sha256("\x1f".join(key).encode()).hexdigest()[:12]
        out.append(base)
    return out
