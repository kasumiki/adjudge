"""Verification safety invariant: no out-of-scope or destructive request is ever emitted."""

from adjudge.models import Finding, Provenance, Severity, VerificationStatus
from adjudge.verify import run_verify
from adjudge.verify.base import HttpResponse
from adjudge.verify.safety import ScopeGuard


class RecordingFetcher:
    def __init__(self):
        self.egress = []

    def get(self, url, headers=None, timeout=10.0):
        self.egress.append(url)
        return HttpResponse(200, {}, "")

    def tcp_connect(self, host, port, timeout=5.0):
        self.egress.append(f"{host}:{port}")
        return True


def _f(title, vuln_class, target, sev=Severity.HIGH):
    return Finding(run_id="r", title=title, vuln_class=vuln_class, target=target, location=target,
                   severity=sev, provenance=[Provenance(source_tool="nuclei")])


def test_no_egress_for_destructive_or_out_of_scope():
    guard = ScopeGuard(["acme.com"], resolver=lambda h: {"acme.com": ["93.184.216.34"]}.get(h, []))
    findings = [
        _f("SQL Injection", "injection.sqli", "https://acme.com/q"),      # destructive
        _f("Log4Shell RCE", "CVE-2021-44228", "https://acme.com/api"),    # destructive marker
        _f("HSTS missing", "hsts", "https://evil.com/"),                  # out of scope
        _f("HSTS missing", "hsts", "https://acme.com/"),                  # in scope → allowed
    ]
    fetcher = RecordingFetcher()
    run_verify(findings, guard, fetcher)

    # Only the single in-scope, non-destructive finding may have produced egress.
    assert fetcher.egress == ["https://acme.com/"]
    # The destructive and out-of-scope findings are honestly labeled could-not-verify.
    assert findings[0].could_not_verify_reason.value == "destructive"
    assert findings[1].could_not_verify_reason.value == "destructive"
    assert findings[2].could_not_verify_reason.value == "out_of_scope"
    assert findings[3].verification is VerificationStatus.VERIFIED
