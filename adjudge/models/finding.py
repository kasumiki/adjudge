"""The normalized Finding model — a flat record (no asset graph).

Every adapter parses a tool's native output into one of these. It is a strict superset of
the original tool's title/severity/description/evidence shape, adding the trust core:
provenance (back to the exact source bytes), an explicit verification verdict, and
calibrated confidence.
"""

from __future__ import annotations

import hashlib

from pydantic import BaseModel, Field

from adjudge.models.enums import CouldNotVerifyReason, Severity, VerificationStatus


class Provenance(BaseModel):
    """Where a finding came from — auditable back to a single raw record."""

    source_tool: str  # e.g. "nuclei"
    source_file: str | None = None  # input path
    raw_ref: str | None = None  # pointer into the evidence store (record id / offset)
    tool_version: str | None = None


class Finding(BaseModel):
    """One normalized, deduplicated finding scoped to a single run."""

    run_id: str
    title: str
    severity: Severity = Severity.INFO
    confidence: int = Field(default=5, ge=1, le=10)
    vuln_class: str | None = None  # CWE / normalized class used for correlation
    target: str = ""
    location: str | None = None  # url / path / param / file:line
    description: str = ""
    evidence: str = ""  # the proving snippet (untrusted → sanitized before any LLM/report use)
    reproduction: str | None = None
    remediation: str | None = None

    provenance: list[Provenance] = Field(default_factory=list)
    verification: VerificationStatus = VerificationStatus.NOT_ATTEMPTED
    could_not_verify_reason: CouldNotVerifyReason | None = None
    verification_note: str | None = None  # honest "why we could not verify"
    verification_evidence: str | None = None  # the confirming request/response, when present

    dedup_group: str | None = None
    seen_count: int = 1  # how many raw records collapsed into this one
    correlation_group: str | None = None  # links the same issue reported across tools
    corroboration: int = 1  # number of distinct tools that reported this issue

    triage_state: str = "new"  # new | confirmed | false_positive | accepted_risk | wont_fix
    triage_rationale: str | None = None  # the triager's reasoning + impact note
    reviewed_by: str | None = None  # "human" once a person overrides the machine verdict
    review_note: str | None = None  # a reviewer's annotation

    @property
    def identity(self) -> str:
        """Stable content hash used as the dedup key: (vuln_class|title, target, location).

        Deterministic and run-independent so the same issue collapses across tools and runs.
        """
        basis = "\x1f".join(
            [
                (self.vuln_class or self.title).strip().lower(),
                self.target.strip().lower(),
                (self.location or "").strip().lower(),
            ]
        )
        return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]
