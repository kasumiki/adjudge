"""Triage driver: verdict application, accounting, and clean budget stop."""

import pytest

from adjudge.errors import BudgetExceeded
from adjudge.llm.accounting import CostAccountant
from adjudge.llm.sanitize import SanitizedPayload
from adjudge.models import Finding, Provenance
from adjudge.triage.reasoner import JudgeResponse, TriageVerdict, triage


class FakeJudge:
    """Marks a finding as a false positive iff its payload contains 'FALSEPOS'."""

    def __init__(self, in_tok=1000, out_tok=500):
        self.in_tok = in_tok
        self.out_tok = out_tok
        self.calls = 0

    def assess(self, payload: SanitizedPayload) -> JudgeResponse:
        self.calls += 1
        is_fp = "FALSEPOS" in payload.user
        return JudgeResponse(
            verdict=TriageVerdict(is_false_positive=is_fp, confidence=8, impact="data exposure"),
            in_tokens=self.in_tok,
            out_tokens=self.out_tok,
        )


def _f(title):
    return Finding(run_id="r1", title=title, target="acme.com",
                   provenance=[Provenance(source_tool="nuclei")])


def test_triage_applies_verdicts():
    findings = [_f("Real SQLi"), _f("Banner grab FALSEPOS")]
    acc = CostAccountant(ceiling_usd=5.0, model="gpt-4o")
    triage(findings, FakeJudge(), acc)
    assert findings[0].triage_state == "confirmed"
    assert findings[0].confidence == 8
    assert findings[0].triage_rationale and "data exposure" in findings[0].triage_rationale
    assert findings[1].triage_state == "false_positive"


def test_corroboration_boosts_confidence():
    f = _f("Real")
    f.corroboration = 2  # two tools agreed
    acc = CostAccountant(ceiling_usd=5.0, model="gpt-4o")
    triage([f], FakeJudge(), acc)  # FakeJudge confidence 8 → +2 = 10
    assert f.confidence == 10


def test_triage_records_cost():
    findings = [_f("a"), _f("b")]
    acc = CostAccountant(ceiling_usd=5.0, model="gpt-4o")
    triage(findings, FakeJudge(), acc)
    assert acc.calls == 2
    assert acc.spent_usd > 0


def test_triage_stops_cleanly_on_budget():
    findings = [_f("a"), _f("b"), _f("c")]
    acc = CostAccountant(ceiling_usd=0.012, model="gpt-4o")  # < one call (~$0.0125)
    judge = FakeJudge()
    with pytest.raises(BudgetExceeded):
        triage(findings, judge, acc)
    # exactly one finding triaged before the ceiling stopped the run
    assert judge.calls == 1
    assert findings[0].triage_state == "confirmed"
    assert findings[1].triage_state == "new"  # never reached
    assert findings[2].triage_state == "new"
