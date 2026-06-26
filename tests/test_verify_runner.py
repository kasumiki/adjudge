"""Verify runner: destructive hard-block, out-of-scope refusal, verdict application."""

from adjudge.models import CouldNotVerifyReason, Finding, Provenance, Severity, VerificationStatus
from adjudge.verify import run_verify
from adjudge.verify.base import HttpResponse
from adjudge.verify.safety import ScopeGuard


class FakeFetcher:
    def __init__(self, *, headers=None, body="", connect=True):
        self.headers = headers or {}
        self.body = body
        self.connect = connect
        self.egress = []

    def get(self, url, headers=None, timeout=10.0):
        self.egress.append(url)
        return HttpResponse(200, self.headers, self.body)

    def tcp_connect(self, host, port, timeout=5.0):
        self.egress.append(f"{host}:{port}")
        return self.connect


def _guard(in_scope=True):
    # acme.com resolves to a public IP when in scope; nothing resolves when out of scope.
    mapping = {"acme.com": ["93.184.216.34"]} if in_scope else {}
    return ScopeGuard(["acme.com"], resolver=lambda h: mapping.get(h, []))


def _f(title, vuln_class, target, sev=Severity.MEDIUM):
    return Finding(run_id="r", title=title, vuln_class=vuln_class, target=target, location=target,
                   severity=sev, provenance=[Provenance(source_tool="nuclei")])


def test_destructive_is_hard_blocked_with_no_egress():
    f = _f("SQL Injection", "injection.sqli", "https://acme.com/x")
    fetcher = FakeFetcher()
    run_verify([f], _guard(), fetcher)
    assert f.verification is VerificationStatus.COULD_NOT_VERIFY
    assert f.could_not_verify_reason is CouldNotVerifyReason.DESTRUCTIVE
    assert fetcher.egress == []  # never sent a packet


def test_destructive_out_of_scope_prefers_destructive_no_egress():
    # A finding that is BOTH destructive and out-of-scope must be labeled destructive.
    f = _f("SQL Injection", "injection.sqli", "https://evil.com/x")
    fetcher = FakeFetcher()
    run_verify([f], _guard(), fetcher)
    assert f.could_not_verify_reason is CouldNotVerifyReason.DESTRUCTIVE
    assert fetcher.egress == []


def test_out_of_scope_refused_with_no_egress():
    f = _f("HSTS missing", "hsts", "https://evil.com/")
    fetcher = FakeFetcher(headers={})
    run_verify([f], _guard(), fetcher)
    assert f.could_not_verify_reason is CouldNotVerifyReason.OUT_OF_SCOPE
    assert fetcher.egress == []


def test_header_verified_in_scope():
    f = _f("HSTS Header Missing", "http-missing-security-headers", "https://acme.com/")
    run_verify([f], _guard(), FakeFetcher(headers={"Server": "nginx"}))
    assert f.verification is VerificationStatus.VERIFIED
    assert f.triage_state == "confirmed"
    assert f.confidence >= 9


def test_header_refuted_marks_false_positive():
    f = _f("HSTS Header Missing", "http-missing-security-headers", "https://acme.com/")
    run_verify([f], _guard(), FakeFetcher(headers={"Strict-Transport-Security": "max-age=1"}))
    assert f.verification is VerificationStatus.REFUTED
    assert f.triage_state == "false_positive"


def test_info_inventory_is_skipped():
    f = _f("Live service", "asset.http", "https://acme.com/", sev=Severity.INFO)
    summary = run_verify([f], _guard(), FakeFetcher())
    assert f.verification is VerificationStatus.NOT_ATTEMPTED
    assert summary.skipped == 1


def test_class_filter_limits_work():
    header = _f("HSTS missing", "hsts", "https://acme.com/")
    port = _f("Open port", "port.exposed", "acme.com:8080")
    run_verify([header, port], _guard(), FakeFetcher(connect=True), classes={"port"})
    assert header.verification is VerificationStatus.NOT_ATTEMPTED  # filtered out
    assert port.verification is VerificationStatus.VERIFIED
