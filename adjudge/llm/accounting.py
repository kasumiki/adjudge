"""Token/cost accounting with a hard, enforced ceiling.

Cost is checked *before* each LLM call (``guard``) so a run stops cleanly the moment the
configured ceiling would be crossed, rather than overrunning silently. When a provider does
not report real token usage we fall back to an estimate and label the run accordingly
(``usage_source = "estimated"``) so the cost figure never implies false precision.
"""

from __future__ import annotations

from dataclasses import dataclass

from adjudge.errors import BudgetExceeded


@dataclass(frozen=True)
class ModelPrice:
    """USD per 1K tokens."""

    inp: float
    out: float


# Approximate public prices (USD / 1K tokens). Substring-matched against the model id.
_PRICES: dict[str, ModelPrice] = {
    "gpt-4o-mini": ModelPrice(0.00015, 0.0006),
    "gpt-4o": ModelPrice(0.005, 0.015),
    "gpt-4": ModelPrice(0.03, 0.06),
    "claude-3-5-haiku": ModelPrice(0.001, 0.005),
    "claude-3-5-sonnet": ModelPrice(0.003, 0.015),
    "claude-3-opus": ModelPrice(0.015, 0.075),
    "gemini-1.5-flash": ModelPrice(0.000075, 0.0003),
    "gemini-1.5-pro": ModelPrice(0.00125, 0.005),
}
# Conservative fallback when the model is unknown — keeps the ceiling meaningful.
_DEFAULT_PRICE = ModelPrice(0.005, 0.015)


def price_for(model: str | None) -> tuple[ModelPrice, bool]:
    """Return (price, is_known) for a model id, matching the longest known substring."""
    if model:
        best: tuple[int, ModelPrice] | None = None
        for key, price in _PRICES.items():
            if key in model and (best is None or len(key) > best[0]):
                best = (len(key), price)
        if best is not None:
            return best[1], True
    return _DEFAULT_PRICE, False


class CostAccountant:
    """Tracks token spend against a per-run USD ceiling."""

    def __init__(self, ceiling_usd: float, model: str | None) -> None:
        self.ceiling_usd = ceiling_usd
        self.model = model
        self._price, self._known_price = price_for(model)
        self.spent_usd = 0.0
        self.in_tokens = 0
        self.out_tokens = 0
        self.calls = 0
        self.usage_source = "n/a"  # until the first call — never claim precision for $0 runs

    def record(self, in_tokens: int, out_tokens: int, *, estimated: bool = False) -> None:
        self.in_tokens += in_tokens
        self.out_tokens += out_tokens
        self.calls += 1
        if estimated or not self._known_price:
            self.usage_source = "estimated"
        elif self.usage_source != "estimated":  # sticky: never downgrade from estimated
            self.usage_source = "provider"
        self.spent_usd += in_tokens / 1000 * self._price.inp + out_tokens / 1000 * self._price.out

    def remaining_usd(self) -> float:
        return max(0.0, self.ceiling_usd - self.spent_usd)

    def exhausted(self) -> bool:
        return self.spent_usd >= self.ceiling_usd

    def guard(self) -> None:
        """Raise BudgetExceeded if the ceiling has been reached (call before each LLM call)."""
        if self.exhausted():
            raise BudgetExceeded(
                f"Cost ceiling ${self.ceiling_usd:.2f} reached "
                f"(spent ~${self.spent_usd:.2f}, {self.usage_source}). Run stopped; "
                "partial results are saved and labeled incomplete."
            )
