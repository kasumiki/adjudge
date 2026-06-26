"""Finding model + severity normalization."""

from adjudge.models import Finding, Provenance, Severity, VerificationStatus


def test_severity_normalize_known_and_unknown():
    assert Severity.normalize("CRITICAL") is Severity.CRITICAL
    assert Severity.normalize("moderate") is Severity.MEDIUM
    assert Severity.normalize(None) is Severity.INFO
    # unknown maps down to INFO, never invented upward
    assert Severity.normalize("spicy") is Severity.INFO


def test_severity_rank_order():
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.INFO.rank


def test_finding_defaults_to_not_attempted():
    f = Finding(run_id="r1", title="Missing HSTS", target="https://x")
    assert f.verification is VerificationStatus.NOT_ATTEMPTED
    assert f.severity is Severity.INFO
    assert f.seen_count == 1


def test_finding_identity_is_stable_and_collapses_equivalent():
    a = Finding(
        run_id="r1", title="X", vuln_class="header.missing", target="https://x", location="/"
    )
    b = Finding(
        run_id="r2", title="different title", vuln_class="header.missing",
        target="HTTPS://X", location="/",
    )
    # same class+target+location (case-insensitive) → same identity across runs
    assert a.identity == b.identity


def test_finding_identity_differs_on_location():
    a = Finding(run_id="r1", vuln_class="xss", target="https://x", title="t", location="/a")
    b = Finding(run_id="r1", vuln_class="xss", target="https://x", title="t", location="/b")
    assert a.identity != b.identity


def test_confidence_bounds_enforced():
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Finding(run_id="r1", title="t", confidence=11)


def test_provenance_attaches():
    f = Finding(
        run_id="r1", title="t",
        provenance=[Provenance(source_tool="nuclei", tool_version="3.2.0")],
    )
    assert f.provenance[0].source_tool == "nuclei"
