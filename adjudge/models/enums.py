"""Normalized enums shared across the pipeline."""

from __future__ import annotations

from enum import Enum, StrEnum


class Severity(StrEnum):
    """A single canonical severity scale every adapter normalizes onto."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Higher = more severe; useful for sorting."""
        return _SEVERITY_RANK[self]

    @classmethod
    def normalize(cls, value: str | None) -> Severity:
        """Map a tool's free-form severity string onto the canonical scale.

        Unknown or missing values map to INFO (never invented upward).
        """
        if value is None:
            return cls.INFO
        key = value.strip().lower()
        return _SEVERITY_ALIASES.get(key, cls.INFO)


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

_SEVERITY_ALIASES: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "crit": Severity.CRITICAL,
    "high": Severity.HIGH,
    "important": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "med": Severity.MEDIUM,
    "low": Severity.LOW,
    "minor": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "information": Severity.INFO,
    "none": Severity.INFO,
    "unknown": Severity.INFO,
}


class VerificationStatus(StrEnum):
    """The verdict Adjudge renders on a finding. Never silently 'verified'."""

    VERIFIED = "verified"
    REFUTED = "refuted"
    COULD_NOT_VERIFY = "could_not_verify"
    NOT_ATTEMPTED = "not_attempted"


class CouldNotVerifyReason(StrEnum):
    """Why a finding could not be confirmed — each surfaced honestly in the report."""

    UNSUPPORTED = "unsupported"  # no verification recipe for this class
    OUT_OF_SCOPE = "out_of_scope"  # target outside the declared scope
    DESTRUCTIVE = "destructive"  # a recipe exists but is unsafe to run
    ERROR = "error"  # the recipe ran but errored / network failure


class Source(StrEnum):
    """Who produced or last touched a verdict — machine vs. human attribution."""

    TOOL = "tool"  # asserted by the originating scanner
    ENGINE = "engine"  # Adjudge's own deterministic/LLM judgment
    HUMAN = "human"  # a reviewer's override


class Confidence(int, Enum):
    """Coarse confidence bands (a calibrated 1-10 score also lives on the Finding)."""

    LOW = 3
    MEDIUM = 6
    HIGH = 9
