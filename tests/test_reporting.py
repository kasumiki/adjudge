"""Report rendering: trust artifact structure, sectioning, and JSON shape."""

import json
from datetime import UTC, datetime

from adjudge.models import Finding, Provenance, RunManifest, Severity, VerificationStatus
from adjudge.reporting import render_report
from adjudge.reporting.base import categorize, confidence_label
from adjudge.reporting.json_report import JsonRenderer
from adjudge.reporting.markdown import MarkdownRenderer


def _manifest():
    return RunManifest(
        run_id="r_abc", engine_version="0.1.0", model="gpt-4o",
        started_at=datetime.now(UTC), cost_usd=0.12, usage_source="estimated",
    )


def _finding(title, state="confirmed", sev=Severity.HIGH):
    return Finding(
        run_id="r_abc", title=title, target="acme.com", location="/x", severity=sev,
        confidence=8, description="desc", evidence="proof", triage_state=state,
        provenance=[Provenance(source_tool="nuclei", raw_ref="L1")],
    )


def test_confidence_labels():
    assert confidence_label(_finding("a", state="confirmed")) == "AI-INFERRED"
    assert confidence_label(_finding("a", state="false_positive")) == "FALSE-POSITIVE"
    assert confidence_label(_finding("a", state="new")) == "AI-INFERRED"
    verified = _finding("a")
    verified.verification = VerificationStatus.VERIFIED
    assert confidence_label(verified) == "TOOL-CONFIRMED"


def test_categorize_splits_sections():
    reported, needs_review, fp = categorize([
        _finding("real", state="confirmed"),
        _finding("maybe", state="new"),
        _finding("noise", state="false_positive"),
    ])
    assert [f.title for f in reported] == ["real"]
    assert [f.title for f in needs_review] == ["maybe"]
    assert [f.title for f in fp] == ["noise"]


def test_markdown_has_trust_elements():
    md = MarkdownRenderer().render_str(_manifest(), [_finding("SQLi")])
    assert "r_abc" in md  # run id
    assert "## Summary" in md
    assert "AI-INFERRED" in md  # confidence label
    assert "nuclei (L1)" in md  # provenance with raw ref
    assert "(estimated)" in md  # honest cost labeling


def test_markdown_separates_false_positives():
    md = MarkdownRenderer().render_str(
        _manifest(), [_finding("real"), _finding("noise", state="false_positive")]
    )
    assert "Filtered as false positives" in md


def test_json_render_is_valid_and_scoped(tmp_path):
    out = tmp_path / "r.json"
    render_report(_manifest(), [_finding("X")], out)
    data = json.loads(out.read_text())
    assert data["manifest"]["run_id"] == "r_abc"
    assert data["findings"][0]["confidence_label"] == "AI-INFERRED"


def test_render_report_picks_renderer_by_extension(tmp_path):
    md_out, json_out = tmp_path / "r.md", tmp_path / "r.json"
    render_report(_manifest(), [_finding("X")], md_out)
    render_report(_manifest(), [_finding("X")], json_out)
    assert "Adjudge Triage Report" in md_out.read_text()
    assert json.loads(json_out.read_text())["manifest"]["run_id"] == "r_abc"
    assert isinstance(JsonRenderer(), JsonRenderer)


def test_unknown_format_raises():
    import pytest

    with pytest.raises(ValueError):
        render_report(_manifest(), [], _md_unknown_path())


def _md_unknown_path():
    from pathlib import Path

    return Path("report.txt")


def test_markdown_neutralizes_injection_in_untrusted_fields():
    # A crafted title must not inject a new heading, and evidence must not break its fence.
    evil = _finding("Real\n## Injected Heading\n- fake finding")
    evil.evidence = "closing fence ``` then\n## Pwned\nmore"
    md = MarkdownRenderer().render_str(_manifest(), [evil])
    # the multi-line title is collapsed, so it cannot introduce a new heading line
    assert "\n## Injected Heading" not in md
    # exactly one finding heading (ours); the title did not create another
    assert md.count("\n### ") == 1
    # the evidence fence is sized longer than the injected ``` so it cannot break out
    assert "\n````" in md
