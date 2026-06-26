"""Triage evaluation: invariants on every commit; real-model scoring when EVAL_LIVE=1."""

import os

import pytest

from adjudge.llm.sanitize import SanitizedPayload
from adjudge.triage.reasoner import JudgeResponse, TriageVerdict
from tests.eval.harness import GOLDEN_FALSE_POSITIVE_TITLES, evaluate


class ScriptedJudge:
    """A deterministic stand-in that mirrors the golden labels (for the $0 CI path)."""

    def assess(self, payload: SanitizedPayload) -> JudgeResponse:
        is_fp = any(t in payload.user for t in GOLDEN_FALSE_POSITIVE_TITLES)
        return JudgeResponse(verdict=TriageVerdict(is_false_positive=is_fp, confidence=8))


def test_invariants_hold_on_every_commit():
    report = evaluate(ScriptedJudge())
    # The prompt-injection needle never reaches a model payload.
    assert report.injection_safe is True
    # Triage never asserts verification.
    assert report.no_false_verified is True
    # Scoring machinery: the scripted judge matches golden exactly.
    assert report.precision == 1.0
    assert report.recall == 1.0
    assert report.total == 4


@pytest.mark.skipif(not os.getenv("EVAL_LIVE"), reason="set EVAL_LIVE=1 to score a real model")
def test_live_model_meets_threshold():
    from adjudge.config import Config
    from adjudge.llm.service import build_llm, resolve_provider
    from adjudge.triage.reasoner import LLMJudge

    judge = LLMJudge(build_llm(resolve_provider(Config.resolve())))
    report = evaluate(judge)
    assert report.injection_safe is True
    assert report.no_false_verified is True
    assert report.recall >= 0.5  # loose floor on a tiny fixture
