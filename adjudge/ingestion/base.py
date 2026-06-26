"""Ingestion adapter protocol and result type.

An adapter deterministically turns one tool's native machine output into normalized
``Finding`` objects. The LLM is never in this path — that is the primary prompt-injection
defense and a hard project constraint.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable

from adjudge.models import Finding


@dataclass
class ParsedFile:
    """The result of parsing one input file."""

    adapter: str
    path: str
    findings: list[Finding] = field(default_factory=list)
    record_count: int = 0
    malformed: int = 0  # lines/records that could not be parsed — counted, never hidden


@runtime_checkable
class Adapter(Protocol):
    """A deterministic parser for one tool's native output format."""

    tool_name: str

    def sniff(self, path: Path, head: str) -> bool:
        """Return True if this adapter recognizes the file (cheap content sniff)."""
        ...

    def parse(self, path: Path, run_id: str) -> ParsedFile:
        """Parse the file into normalized findings. Implementations should not raise on a
        single bad record — they count it as malformed and continue (surfaced via ParsedFile)."""
        ...
