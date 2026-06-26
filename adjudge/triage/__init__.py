"""Triage: deterministic dedup/correlation and LLM-assisted false-positive assessment."""

from adjudge.triage.correlate import canonical_class, correlate
from adjudge.triage.dedup import deduplicate

__all__ = ["deduplicate", "correlate", "canonical_class"]
