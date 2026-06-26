"""Human review of findings, with machine-vs-human attribution.

A reviewer can re-state a finding's triage status and annotate it. Crucially, review can
**never** fabricate a verification verdict — it only touches ``triage_state``/``review_note``
and records who/what/when in the manifest. The verification status set by the verifier is
immutable here.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from adjudge.errors import AdjudgeError
from adjudge.models import Finding, ReviewRecord, RunManifest

VALID_STATES = {"confirmed", "false_positive", "accepted_risk", "wont_fix", "needs_review"}


class ReviewError(AdjudgeError):
    exit_code = 2


@dataclass
class ReviewAction:
    selector: str  # a finding identity (full or prefix) or a 1-based index
    state: str | None = None
    note: str | None = None


def find_target(findings: list[Finding], selector: str) -> Finding | None:
    """Resolve a finding by ``#<index>`` (store order) or by identity prefix (ambiguous → error)."""
    if selector.startswith("#") and selector[1:].isdigit():
        idx = int(selector[1:]) - 1
        return findings[idx] if 0 <= idx < len(findings) else None
    matches = [f for f in findings if f.identity.startswith(selector)]
    if len(matches) > 1:
        raise ReviewError(
            f"selector '{selector}' is ambiguous ({len(matches)} findings) — use a longer prefix"
        )
    return matches[0] if matches else None


def apply_reviews(
    findings: list[Finding],
    manifest: RunManifest,
    actions: list[ReviewAction],
    *,
    now: datetime | None = None,
    by: str = "human",
) -> list[str]:
    """Apply review actions in place; return the affected finding ids. Fail loud on bad input."""
    affected: list[str] = []
    for action in actions:
        target = find_target(findings, action.selector)
        if target is None:
            raise ReviewError(f"no finding matches '{action.selector}'")
        if action.state is not None:
            if action.state not in VALID_STATES:
                allowed = ", ".join(sorted(VALID_STATES))
                raise ReviewError(f"invalid state '{action.state}'. Choose one of: {allowed}")
            # Review changes triage state only — it never alters the verification verdict.
            target.triage_state = action.state
            target.reviewed_by = by
        if action.note is not None:
            target.review_note = action.note
            target.reviewed_by = by
        manifest.reviews.append(
            ReviewRecord(
                finding_id=target.identity, action=action.state or "note",
                by=by, note=action.note, at=now,
            )
        )
        affected.append(target.identity)
    return affected
