"""Human review: attribution, the verification invariant, and fail-loud selectors."""

from datetime import UTC, datetime

import pytest

from adjudge.models import Finding, Provenance, RunManifest, VerificationStatus
from adjudge.review import ReviewAction, ReviewError, apply_reviews, find_target


def _f(title, vc="c", verification=VerificationStatus.NOT_ATTEMPTED):
    return Finding(run_id="r", title=title, target="acme.com", vuln_class=vc,
                   verification=verification, provenance=[Provenance(source_tool="nuclei")])


def _manifest():
    return RunManifest(run_id="r", engine_version="0.1.0")


def test_apply_sets_state_attribution_and_manifest_record():
    findings = [_f("A")]
    m = _manifest()
    apply_reviews(findings, m, [ReviewAction(findings[0].identity, state="false_positive")],
                  now=datetime.now(UTC))
    assert findings[0].triage_state == "false_positive"
    assert findings[0].reviewed_by == "human"
    assert len(m.reviews) == 1 and m.reviews[0].by == "human"


def test_review_cannot_fabricate_verification():
    # A finding the verifier marked VERIFIED keeps that verdict; review only changes triage.
    f = _f("A", verification=VerificationStatus.VERIFIED)
    apply_reviews([f], _manifest(), [ReviewAction(f.identity, state="false_positive")])
    assert f.verification is VerificationStatus.VERIFIED  # untouched by review
    assert f.triage_state == "false_positive"


def test_note_sets_review_note():
    f = _f("A")
    apply_reviews([f], _manifest(), [ReviewAction(f.identity, note="confirmed manually")])
    assert f.review_note == "confirmed manually"
    assert f.reviewed_by == "human"


def test_find_target_by_index_and_prefix():
    findings = [_f("A", vc="c1"), _f("B", vc="c2")]
    assert find_target(findings, "#1") is findings[0]  # explicit index syntax
    assert find_target(findings, findings[1].identity[:8]) is findings[1]
    assert find_target(findings, "#999") is None


def test_ambiguous_identity_prefix_raises():
    a, b = _f("A"), _f("A")  # identical content → identical identity
    with pytest.raises(ReviewError):
        apply_reviews([a, b], _manifest(), [ReviewAction(a.identity[:4], state="confirmed")])


def test_invalid_state_raises():
    f = _f("A")
    with pytest.raises(ReviewError):
        apply_reviews([f], _manifest(), [ReviewAction(f.identity, state="bogus")])


def test_unknown_selector_raises():
    f = _f("A")
    with pytest.raises(ReviewError):
        apply_reviews([f], _manifest(), [ReviewAction("nope", state="confirmed")])
