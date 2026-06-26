"""Deterministic deduplication and cross-source merge (no LLM).

Findings with the same :pyattr:`Finding.identity` collapse into one. The survivor keeps the
highest severity/confidence seen, accumulates ``seen_count``, and merges every source's
provenance so nothing about where a finding came from is lost.
"""

from __future__ import annotations

from adjudge.models import Finding


def deduplicate(findings: list[Finding]) -> list[Finding]:
    """Collapse findings sharing an identity; preserve first-seen order."""
    survivors: dict[str, Finding] = {}
    order: list[str] = []

    for finding in findings:
        key = finding.identity
        existing = survivors.get(key)
        if existing is None:
            merged = finding.model_copy(deep=True)
            merged.dedup_group = key
            survivors[key] = merged
            order.append(key)
            continue

        existing.seen_count += 1
        existing.provenance.extend(p.model_copy(deep=True) for p in finding.provenance)
        if finding.severity.rank > existing.severity.rank:
            existing.severity = finding.severity
        existing.confidence = max(existing.confidence, finding.confidence)
        if not existing.remediation and finding.remediation:
            existing.remediation = finding.remediation
        if not existing.description and finding.description:
            existing.description = finding.description

    return [survivors[k] for k in order]
