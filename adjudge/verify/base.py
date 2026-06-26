"""Verifier protocol and the network-client (Fetcher) seam.

The Fetcher is injected so verification is fully testable without real network access, and so
all egress can be wrapped with scope/rate controls in one place.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from adjudge.models import CouldNotVerifyReason, Finding, VerificationStatus


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str] = field(default_factory=dict)  # lower-cased keys
    body: str = ""


@runtime_checkable
class Fetcher(Protocol):
    """Minimal, scope-checked network client used by verifiers."""

    def get(
        self, url: str, headers: dict[str, str] | None = None, timeout: float = 10.0
    ) -> HttpResponse: ...

    def tcp_connect(self, host: str, port: int, timeout: float = 5.0) -> bool: ...


@dataclass
class VerificationOutcome:
    status: VerificationStatus
    reason: CouldNotVerifyReason | None = None
    note: str = ""
    evidence: str = ""

    @classmethod
    def unsupported(cls, note: str) -> VerificationOutcome:
        return cls(VerificationStatus.COULD_NOT_VERIFY, CouldNotVerifyReason.UNSUPPORTED, note)

    @classmethod
    def destructive(cls, note: str) -> VerificationOutcome:
        return cls(VerificationStatus.COULD_NOT_VERIFY, CouldNotVerifyReason.DESTRUCTIVE, note)

    @classmethod
    def out_of_scope(cls, note: str) -> VerificationOutcome:
        return cls(VerificationStatus.COULD_NOT_VERIFY, CouldNotVerifyReason.OUT_OF_SCOPE, note)

    @classmethod
    def error(cls, note: str) -> VerificationOutcome:
        return cls(VerificationStatus.COULD_NOT_VERIFY, CouldNotVerifyReason.ERROR, note)


@runtime_checkable
class Verifier(Protocol):
    name: str

    def handles(self, finding: Finding) -> bool: ...

    def verify(self, finding: Finding, fetcher: Fetcher) -> VerificationOutcome: ...
