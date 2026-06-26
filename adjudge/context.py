"""Result object returned by the triage pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field

from adjudge.models import Finding, RunManifest


@dataclass
class RunResult:
    """The outcome of one triage run."""

    run_id: str
    manifest: RunManifest
    findings: list[Finding] = field(default_factory=list)
    dry_run: bool = False
    incomplete: bool = False  # True if the run stopped early (e.g. budget exhausted)
    malformed_total: int = 0
    estimate_usd: float | None = None  # populated for --dry-run
