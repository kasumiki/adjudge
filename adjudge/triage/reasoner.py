"""LLM-assisted triage: false-positive filtering and impact assessment.

The LLM is reached only through the :class:`Judge` seam and only ever sees a sanitized,
delimited payload (see ``adjudge.llm.sanitize``). It classifies — it never selects actions
and never produces a verification verdict. The deterministic ``triage`` driver applies the
judge's calls, accounts for cost, and stops cleanly when the budget is exhausted.
"""

from __future__ import annotations

import math
from typing import Protocol, runtime_checkable

from pydantic import BaseModel, Field

from adjudge.llm.accounting import CostAccountant
from adjudge.llm.sanitize import SanitizedPayload, build_triage_payload
from adjudge.models import Finding


class TriageVerdict(BaseModel):
    """The triager's structured judgment on one finding (classification only)."""

    is_false_positive: bool = Field(description="True if this is not a real/exploitable issue.")
    confidence: int = Field(ge=1, le=10, default=5, description="Confidence in this judgment.")
    impact: str = Field(default="", description="Concise real-world impact if it is real.")
    rationale: str = Field(default="", description="Brief reasoning for the judgment.")


class JudgeResponse(BaseModel):
    verdict: TriageVerdict
    in_tokens: int = 0
    out_tokens: int = 0
    estimated: bool = False


@runtime_checkable
class Judge(Protocol):
    """Assesses one sanitized finding payload. Implementations must not run actions."""

    def assess(self, payload: SanitizedPayload) -> JudgeResponse: ...


def triage(findings: list[Finding], judge: Judge, accountant: CostAccountant) -> list[Finding]:
    """Triage each finding in place. Stops cleanly (BudgetExceeded) when the ceiling is hit.

    Findings not reached before the budget is exhausted keep ``triage_state == "new"`` and are
    surfaced as needs-review; the exception propagates so the caller can mark the run partial.
    """
    for finding in findings:
        accountant.guard()  # raise before spending if the ceiling is already reached
        payload = build_triage_payload(finding)
        response = judge.assess(payload)
        accountant.record(response.in_tokens, response.out_tokens, estimated=response.estimated)
        _apply(finding, response.verdict)
    return findings


CORROBORATION_BONUS = 2  # confidence boost when ≥2 independent tools agree


def _apply(finding: Finding, verdict: TriageVerdict) -> None:
    finding.triage_state = "false_positive" if verdict.is_false_positive else "confirmed"
    confidence = verdict.confidence
    if not verdict.is_false_positive and finding.corroboration >= 2:
        confidence = min(10, confidence + CORROBORATION_BONUS)
    finding.confidence = confidence
    note = verdict.impact.strip()
    if verdict.rationale.strip():
        note = f"{note}\n\nWhy: {verdict.rationale.strip()}" if note else verdict.rationale.strip()
    finding.triage_rationale = note or None


class LLMJudge:
    """A judge backed by a LangChain chat model with structured output.

    Token usage is read from the provider response when available, otherwise estimated
    (and labeled as such). LangChain is imported lazily so the base package stays light.
    """

    def __init__(self, llm: object) -> None:
        self._llm = llm

    def assess(self, payload: SanitizedPayload) -> JudgeResponse:
        from langchain_core.messages import HumanMessage, SystemMessage

        messages = [SystemMessage(content=payload.system), HumanMessage(content=payload.user)]
        structured = self._llm.with_structured_output(  # type: ignore[attr-defined]
            TriageVerdict, include_raw=True
        )
        out = structured.invoke(messages)
        verdict = out["parsed"] if isinstance(out, dict) else out

        # Prefer real provider-reported usage; fall back to an estimate and label it.
        usage = getattr(out.get("raw"), "usage_metadata", None) if isinstance(out, dict) else None
        if usage:
            return JudgeResponse(
                verdict=verdict,
                in_tokens=int(usage.get("input_tokens", 0)),
                out_tokens=int(usage.get("output_tokens", 0)),
                estimated=False,
            )
        in_tok = _estimate_tokens(payload.system) + _estimate_tokens(payload.user)
        out_tok = _estimate_tokens(verdict.model_dump_json())
        return JudgeResponse(verdict=verdict, in_tokens=in_tok, out_tokens=out_tok, estimated=True)


def _estimate_tokens(text: str) -> int:
    """Rough token estimate (~4 chars/token) used when a provider does not report usage."""
    return max(1, math.ceil(len(text) / 4))
