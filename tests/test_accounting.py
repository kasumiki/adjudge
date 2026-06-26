"""Cost accounting and the enforced ceiling."""

import pytest

from adjudge.errors import BudgetExceeded
from adjudge.llm.accounting import CostAccountant, price_for


def test_zero_call_usage_source_is_na():
    acc = CostAccountant(ceiling_usd=5.0, model="gpt-4o")
    assert acc.usage_source == "n/a"  # no LLM call → no precision claimed


def test_known_model_price_is_marked_provider():
    acc = CostAccountant(ceiling_usd=5.0, model="gpt-4o")
    acc.record(1000, 500)
    assert acc.usage_source == "provider"
    assert acc.spent_usd == pytest.approx(0.005 + 0.0075)


def test_estimated_is_sticky():
    acc = CostAccountant(ceiling_usd=5.0, model="gpt-4o")
    acc.record(10, 10, estimated=True)
    acc.record(10, 10, estimated=False)  # a later provider call must not downgrade honesty
    assert acc.usage_source == "estimated"


def test_unknown_model_falls_back_and_marks_estimated():
    acc = CostAccountant(ceiling_usd=5.0, model="some-exotic-model")
    acc.record(1000, 1000)
    assert acc.usage_source == "estimated"
    assert acc.spent_usd > 0  # fallback price keeps the ceiling meaningful


def test_guard_raises_when_exhausted():
    acc = CostAccountant(ceiling_usd=0.01, model="gpt-4o")
    acc.guard()  # nothing spent yet → fine
    acc.record(1000, 500)  # ~$0.0125 > ceiling
    with pytest.raises(BudgetExceeded):
        acc.guard()


def test_price_for_prefers_longest_match():
    price, known = price_for("gpt-4o-mini-2024")
    assert known is True
    # gpt-4o-mini must win over gpt-4o
    assert price.inp == 0.00015
