"""Per-class verifiers and the destructive hard-block (fake network)."""

from adjudge.models import Finding, Provenance, VerificationStatus
from adjudge.verify.base import HttpResponse
from adjudge.verify.verifiers import (
    HeaderVerifier,
    PortVerifier,
    ReflectedXssVerifier,
    is_destructive,
    select_verifier,
)


class FakeFetcher:
    def __init__(self, *, headers=None, body="", connect=True, raise_get=False):
        self.headers = headers or {}
        self.body = body
        self.connect = connect
        self.raise_get = raise_get
        self.calls = []

    def get(self, url, headers=None, timeout=10.0):
        self.calls.append(("get", url))
        if self.raise_get:
            raise OSError("boom")
        return HttpResponse(200, self.headers, self.body)

    def tcp_connect(self, host, port, timeout=5.0):
        self.calls.append(("tcp", host, port))
        return self.connect


def _f(title, vuln_class, target, location=None):
    return Finding(run_id="r", title=title, vuln_class=vuln_class, target=target,
                   location=location, provenance=[Provenance(source_tool="nuclei")])


def test_header_verified_when_absent():
    f = _f("HSTS Header Missing", "http-missing-security-headers", "https://acme.com/")
    out = HeaderVerifier().verify(f, FakeFetcher(headers={"Server": "nginx"}))
    assert out.status is VerificationStatus.VERIFIED


def test_header_refuted_when_present():
    f = _f("HSTS Header Missing", "http-missing-security-headers", "https://acme.com/")
    fetcher = FakeFetcher(headers={"Strict-Transport-Security": "max-age=1"})
    out = HeaderVerifier().verify(f, fetcher)
    assert out.status is VerificationStatus.REFUTED


def test_header_error_on_network_failure():
    f = _f("HSTS Header Missing", "hsts", "https://acme.com/")
    out = HeaderVerifier().verify(f, FakeFetcher(raise_get=True))
    assert out.status is VerificationStatus.COULD_NOT_VERIFY
    assert out.reason.value == "error"


def test_port_verified_and_refuted():
    f = _f("Open port", "port.exposed", "acme.com:8080", "acme.com:8080")
    assert PortVerifier().verify(f, FakeFetcher(connect=True)).status is VerificationStatus.VERIFIED
    assert PortVerifier().verify(f, FakeFetcher(connect=False)).status is VerificationStatus.REFUTED


def test_reflected_xss_verified_only_when_unescaped():
    f = _f("Reflected XSS", "xss", "https://acme.com/s?q=test", "https://acme.com/s?q=test")
    # raw "<sentinel>" reflected → missing output encoding → VERIFIED
    raw = FakeFetcher(body="<p>you searched <advjg7zq1xss></p>")
    assert ReflectedXssVerifier().verify(f, raw).status is VerificationStatus.VERIFIED


def test_reflected_xss_escaped_is_not_verified():
    f = _f("Reflected XSS", "xss", "https://acme.com/s?q=test", "https://acme.com/s?q=test")
    # the app HTML-encodes the angle brackets → NOT verified (likely safe)
    escaped = FakeFetcher(body="<p>you searched &lt;advjg7zq1xss&gt;</p>")
    out = ReflectedXssVerifier().verify(f, escaped)
    assert out.status is VerificationStatus.COULD_NOT_VERIFY


def test_reflected_xss_without_param_unsupported():
    f = _f("Stored XSS", "xss", "https://acme.com/profile", "https://acme.com/profile")
    out = ReflectedXssVerifier().verify(f, FakeFetcher(body="nothing"))
    assert out.status is VerificationStatus.COULD_NOT_VERIFY
    assert out.reason.value == "unsupported"


def test_header_empty_value_is_verified():
    f = _f("CSP missing", "content-security-policy", "https://acme.com/")
    out = HeaderVerifier().verify(f, FakeFetcher(headers={"Content-Security-Policy": ""}))
    assert out.status is VerificationStatus.VERIFIED  # empty header = effectively missing


def test_port_verifier_uses_scheme_default_port():
    f = _f("Open port", "port.exposed", "https://acme.com/", "https://acme.com/")
    fetcher = FakeFetcher(connect=True)
    assert PortVerifier().verify(f, fetcher).status is VerificationStatus.VERIFIED
    assert ("tcp", "acme.com", 443) in fetcher.calls


def test_is_destructive_covers_attack_classes():
    assert is_destructive(_f("SQLi", "injection.sqli", "https://acme.com/")) is True
    assert is_destructive(_f("Log4Shell RCE", "CVE-2021-44228", "https://acme.com/")) is True
    assert is_destructive(_f("Server-Side Template Injection", "ssti", "https://acme.com/")) is True
    assert is_destructive(_f("Blind SSRF", "CWE-918", "https://acme.com/")) is True
    assert is_destructive(_f("Local File Inclusion", "lfi", "https://acme.com/")) is True
    assert is_destructive(_f("HSTS missing", "hsts", "https://acme.com/")) is False


def test_select_verifier_routing():
    assert select_verifier(_f("HSTS missing", "hsts", "https://acme.com/")).name == "header"
    assert select_verifier(_f("Open port", "port.exposed", "a:80")).name == "port"
    assert select_verifier(_f("Info", "asset.http", "https://acme.com/")) is None
