"""The run manifest — the reproducibility and provenance record for one run.

Every run emits a manifest alongside its report so any finding can be traced to its
inputs, the model that judged it, and what it cost. This is what makes a report a trust
artifact rather than a prettier scan dump, and it fixes the original tool's bug of
reporting findings aggregated across *all* historical runs.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class InputFile(BaseModel):
    """One ingested scanner-output file, pinned by content hash."""

    path: str
    sha256: str
    adapter: str  # which adapter parsed it
    record_count: int = 0


class StageRecord(BaseModel):
    """A pipeline stage's execution record (used for audit/provenance)."""

    name: str
    status: str = "pending"  # pending | running | done | failed | skipped
    started_at: datetime | None = None
    ended_at: datetime | None = None
    note: str | None = None


class ReviewRecord(BaseModel):
    """A human override of a finding's triage state — machine-vs-human attribution."""

    finding_id: str
    action: str  # the new triage_state (or "note")
    by: str = "human"
    note: str | None = None
    at: datetime | None = None


class RunManifest(BaseModel):
    """The complete, regenerable record of a single run."""

    run_id: str
    engine_version: str
    started_at: datetime | None = None
    finished_at: datetime | None = None

    inputs: list[InputFile] = Field(default_factory=list)
    tool_versions: dict[str, str] = Field(default_factory=dict)

    model: str | None = None
    prompt_hashes: dict[str, str] = Field(default_factory=dict)  # stage -> sha256(template)
    config_snapshot: dict = Field(default_factory=dict)

    cost_usd: float = 0.0
    # "provider" when the LLM reported real token usage, "estimated" when we fell back to
    # a tiktoken approximation — surfaced so the report never implies false precision.
    usage_source: str = "provider"

    stages: list[StageRecord] = Field(default_factory=list)
    reviews: list[ReviewRecord] = Field(default_factory=list)
    finding_count: int = 0
