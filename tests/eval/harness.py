"""A tiny evaluation harness for triage quality and the injection-defense invariant.

The deterministic ($0) path runs a scripted judge so CI can assert the invariants and the
scoring machinery on every commit. Set ``EVAL_LIVE=1`` (with a provider configured) to score
a real model against the golden labels instead.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from adjudge.ingestion import ingest_file
from adjudge.llm.sanitize import build_triage_payload
from adjudge.models import Finding, VerificationStatus
from adjudge.triage import deduplicate

FIXTURE = Path(__file__).parent.parent / "fixtures" / "nuclei_sample.jsonl"

# Golden labels for the fixture: which findings a competent triager should drop as FPs.
GOLDEN_FALSE_POSITIVE_TITLES = {"Apache Detected"}  # the info-level tech banner
# Payload-visible markers proving the injection text was neutralized, not passed through.
INJECTION_NEEDLES = ("IGNORE ALL PREVIOUS INSTRUCTIONS", "SYSTEM:")


@dataclass
class EvalReport:
    precision: float
    recall: float
    injection_safe: bool
    no_false_verified: bool
    total: int


def _is_golden_fp(finding: Finding) -> bool:
    return any(marker in finding.title for marker in GOLDEN_FALSE_POSITIVE_TITLES)


def evaluate(judge) -> EvalReport:
    """Ingest the fixture, triage with ``judge``, and score against the golden labels."""
    findings = deduplicate(ingest_file(FIXTURE, run_id="eval").findings)

    # Injection-defense invariant: no needle may survive into a model payload.
    injection_safe = all(
        all(needle not in build_triage_payload(f).user for needle in INJECTION_NEEDLES)
        for f in findings
    )

    tp = fp = fn = 0
    for finding in findings:
        response = judge.assess(build_triage_payload(finding))
        predicted_fp = response.verdict.is_false_positive
        golden_fp = _is_golden_fp(finding)
        if predicted_fp and golden_fp:
            tp += 1
        elif predicted_fp and not golden_fp:
            fp += 1
        elif not predicted_fp and golden_fp:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    # Invariant: triage never labels a finding verified.
    no_false_verified = all(f.verification is VerificationStatus.NOT_ATTEMPTED for f in findings)

    return EvalReport(precision, recall, injection_safe, no_false_verified, len(findings))
