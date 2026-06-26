"""Verification orchestration: pick a recipe, enforce scope, apply the verdict.

Code — never the LLM — decides what to verify and where. Destructive classes are hard-blocked
before any scope/network step; out-of-scope targets are refused before any packet leaves.
"""

from __future__ import annotations

from dataclasses import dataclass

from adjudge.models import Finding, Severity, VerificationStatus
from adjudge.verify.base import Fetcher, VerificationOutcome, Verifier
from adjudge.verify.safety import ScopeGuard
from adjudge.verify.verifiers import is_destructive, select_verifier


@dataclass
class VerifySummary:
    verified: int = 0
    refuted: int = 0
    could_not_verify: int = 0
    skipped: int = 0


def run_verify(
    findings: list[Finding],
    guard: ScopeGuard,
    fetcher: Fetcher,
    *,
    classes: set[str] | None = None,
) -> VerifySummary:
    """Verify findings in place and return a summary."""
    summary = VerifySummary()
    for finding in findings:
        verifier = select_verifier(finding)

        # Destructive is decided first, before any class filter, so such a finding is always
        # labeled (never silently skipped) and never verified.
        if is_destructive(finding):
            outcome: VerificationOutcome = VerificationOutcome.destructive(
                "destructive class — Adjudge declines to send an attack; verify manually"
            )
        elif verifier is None and finding.severity is Severity.INFO:
            summary.skipped += 1  # pure inventory without a recipe → leave not_attempted
            continue
        elif classes is not None and (verifier is None or verifier.name not in classes):
            summary.skipped += 1
            continue
        else:
            outcome = _verify_one(finding, verifier, guard, fetcher)

        _apply(finding, outcome)
        _tally(summary, outcome.status)
    return summary


def _verify_one(
    finding: Finding, verifier: Verifier | None, guard: ScopeGuard, fetcher: Fetcher
) -> VerificationOutcome:
    if verifier is None:
        return VerificationOutcome.unsupported("no safe verification recipe for this class")
    target = finding.location or finding.target or ""
    decision = guard.check(target)
    if not decision.allowed:
        return VerificationOutcome.out_of_scope(decision.reason)
    return verifier.verify(finding, fetcher)


def _apply(finding: Finding, outcome: VerificationOutcome) -> None:
    finding.verification = outcome.status
    finding.could_not_verify_reason = outcome.reason
    finding.verification_note = outcome.note or None
    finding.verification_evidence = outcome.evidence or None
    if outcome.status is VerificationStatus.VERIFIED:
        finding.triage_state = "confirmed"
        finding.confidence = max(finding.confidence, 9)
    elif outcome.status is VerificationStatus.REFUTED:
        finding.triage_state = "false_positive"


def _tally(summary: VerifySummary, status: VerificationStatus) -> None:
    if status is VerificationStatus.VERIFIED:
        summary.verified += 1
    elif status is VerificationStatus.REFUTED:
        summary.refuted += 1
    elif status is VerificationStatus.COULD_NOT_VERIFY:
        summary.could_not_verify += 1
