"""Deterministic deduplication and merge."""

from adjudge.models import Finding, Provenance, Severity
from adjudge.triage import deduplicate


def _f(title, target, location, sev=Severity.LOW, tool="nuclei", vuln_class="c", confidence=5):
    return Finding(
        run_id="r1", title=title, target=target, location=location,
        severity=sev, vuln_class=vuln_class, confidence=confidence,
        provenance=[Provenance(source_tool=tool)],
    )


def test_identical_findings_collapse_with_seen_count():
    out = deduplicate([_f("HSTS", "acme.com", "/"), _f("HSTS", "acme.com", "/")])
    assert len(out) == 1
    assert out[0].seen_count == 2
    assert out[0].dedup_group == out[0].identity


def test_merge_keeps_all_provenance():
    out = deduplicate([
        _f("HSTS", "acme.com", "/", tool="nuclei"),
        _f("HSTS", "acme.com", "/", tool="nikto"),
    ])
    tools = {p.source_tool for p in out[0].provenance}
    assert tools == {"nuclei", "nikto"}


def test_merge_keeps_highest_severity():
    out = deduplicate([
        _f("X", "a", "/", sev=Severity.LOW),
        _f("X", "a", "/", sev=Severity.CRITICAL),
    ])
    assert out[0].severity is Severity.CRITICAL


def test_distinct_findings_preserved_in_order():
    out = deduplicate([
        _f("A", "a", "/1", vuln_class="c1"),
        _f("B", "b", "/2", vuln_class="c2"),
    ])
    assert [f.title for f in out] == ["A", "B"]


def test_merge_keeps_highest_confidence():
    out = deduplicate([
        _f("X", "a", "/", confidence=3),
        _f("X", "a", "/", confidence=9),
    ])
    assert out[0].confidence == 9


def test_input_not_mutated():
    src = _f("HSTS", "acme.com", "/")
    deduplicate([src, _f("HSTS", "acme.com", "/")])
    assert src.seen_count == 1  # original untouched (we copy the survivor)
    assert len(src.provenance) == 1  # source provenance not extended in place
