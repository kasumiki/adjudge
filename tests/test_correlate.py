"""Deterministic cross-tool correlation."""

from adjudge.models import Finding, Provenance, Severity
from adjudge.triage import canonical_class, correlate


def _f(title, target, location, vuln_class, tool, sev=Severity.LOW, conf=5):
    return Finding(
        run_id="r1", title=title, target=target, location=location, vuln_class=vuln_class,
        severity=sev, confidence=conf, provenance=[Provenance(source_tool=tool)],
    )


def test_canonical_class_maps_known_cwe_to_bucket():
    # CWE-89 (SQLi) and a keyword-tagged SQLi should land in the same bucket so they merge.
    assert canonical_class(_f("Issue", "a", "/", "CWE-89", "codeql")) == "injection.sqli"
    assert canonical_class(_f("SQL Injection", "a", "/", "sqli", "nuclei")) == "injection.sqli"


def test_canonical_class_unmapped_cwe_falls_back_to_cwe():
    assert canonical_class(_f("Dangerous Exec", "a", "/", "CWE-78", "semgrep")) == "CWE-78"


def test_canonical_class_word_boundary_avoids_substring_traps():
    # "ssl" must not match inside "cssloader"; this is a JS bundler finding, not TLS.
    f = _f("cssloader misconfig", "a", "/", "webpack-cssloader", "x")
    assert canonical_class(f) != "tls.config"


def test_canonical_class_unifies_hsts_variants_across_tools():
    a = _f("HSTS Header Missing", "acme.com", "/", "http-missing-security-headers", "nuclei")
    b = _f("Strict-Transport-Security missing", "acme.com", "/", "hsts-detect", "nikto")
    assert canonical_class(a) == canonical_class(b) == "header.hsts"


def test_cwe_and_keyword_findings_merge_across_tools():
    a = _f("XSS", "https://acme.com/p", "https://acme.com/p", "CWE-79", "codeql")
    b = _f("Reflected XSS", "https://acme.com/p", "https://acme.com/p", "xss", "nuclei")
    out = correlate([a, b])
    assert len(out) == 1
    assert out[0].corroboration == 2


def test_no_over_merge_on_distinct_files():
    a = _f("Exec", "app/util.py", "app/util.py:42", "CWE-78", "semgrep")
    b = _f("Exec", "app/other.py", "app/other.py:99", "CWE-78", "semgrep")
    assert len(correlate([a, b])) == 2


def test_no_over_merge_on_distinct_secret_files():
    a = _f("AWS key", "config/prod.env", "config/prod.env:3", "secret-aws", "gitleaks")
    b = _f("AWS key", "config/dev.env", "config/dev.env:7", "secret-aws", "gitleaks")
    assert len(correlate([a, b])) == 2


def test_cross_tool_merge_corroboration_and_severity():
    a = _f("HSTS missing", "https://acme.com/", "https://acme.com/",
           "http-missing-security-headers", "nuclei", sev=Severity.LOW)
    b = _f("STS header absent", "https://acme.com/", "https://acme.com/",
           "hsts", "nikto", sev=Severity.MEDIUM)
    out = correlate([a, b])
    assert len(out) == 1
    assert out[0].corroboration == 2
    assert {p.source_tool for p in out[0].provenance} == {"nuclei", "nikto"}
    assert out[0].severity is Severity.MEDIUM  # highest wins
    assert out[0].correlation_group is not None


def test_no_over_merge_on_distinct_paths():
    a = _f("XSS", "https://acme.com/a", "https://acme.com/a", "CWE-79", "nuclei")
    b = _f("XSS", "https://acme.com/b", "https://acme.com/b", "CWE-79", "nuclei")
    assert len(correlate([a, b])) == 2


def test_singleton_is_not_marked_correlated():
    out = correlate([_f("HSTS", "acme.com", "/", "hsts", "nuclei")])
    assert out[0].corroboration == 1
    assert out[0].correlation_group is None


def test_correlate_does_not_mutate_input():
    a = _f("HSTS missing", "acme.com", "/", "hsts", "nuclei")
    b = _f("STS absent", "acme.com", "/", "hsts", "nikto")
    correlate([a, b])
    assert len(a.provenance) == 1 and a.corroboration == 1
