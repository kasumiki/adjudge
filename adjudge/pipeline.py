"""The triage pipeline: ingest → normalize → dedup → triage → persist.

A deterministic, linear runner. The LLM is reached only in the triage stage and only via the
injected :class:`~adjudge.triage.reasoner.Judge`. Stages are recorded in the run manifest for
audit/provenance (resume across runs is planned for a later phase).
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from adjudge.config import Config
from adjudge.context import RunResult
from adjudge.errors import BudgetExceeded, EmptyResult
from adjudge.ingestion import ingest_file
from adjudge.llm.accounting import CostAccountant, price_for
from adjudge.llm.sanitize import TRIAGE_SYSTEM, build_triage_payload
from adjudge.models import InputFile, RunManifest, StageRecord
from adjudge.models.finding import Finding
from adjudge.triage import correlate, deduplicate
from adjudge.triage.reasoner import Judge, _estimate_tokens, triage

Progress = Callable[[str, str], None]

ESTIMATED_OUTPUT_TOKENS = 120  # rough per-finding output for the dry-run cost estimate


def _file_sha256(path: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def run_triage(
    config: Config,
    inputs: list[Path],
    *,
    judge: Judge | None = None,
    model: str | None = None,
    dry_run: bool = False,
    now: datetime | None = None,
    progress: Progress | None = None,
) -> RunResult:
    """Run ingestion → dedup → (triage) for the given input files.

    ``dry_run`` performs ingestion + dedup only (no LLM, no spend, no persistence) and fills
    in a cost estimate. A real run requires a ``judge`` and persists to the configured store.
    """
    from adjudge import __version__

    run_id = f"r_{uuid.uuid4().hex[:12]}"
    emit = progress or (lambda _stage, _detail: None)
    manifest = RunManifest(run_id=run_id, engine_version=__version__, started_at=now, model=model)
    # Provenance: pin the triage prompt and a non-secret config snapshot up front.
    manifest.prompt_hashes["triage"] = hashlib.sha256(TRIAGE_SYSTEM.encode()).hexdigest()
    manifest.config_snapshot = {
        "cost_ceiling_usd": config.cost_ceiling_usd,
        "verify_mode": config.verify_mode,
        "model": model,
    }

    # ── Ingest ──────────────────────────────────────────────────────────────
    emit("ingest", f"{len(inputs)} file(s)")
    raw: list[Finding] = []
    malformed_total = 0
    for path in inputs:
        parsed = ingest_file(path, run_id)
        raw.extend(parsed.findings)
        malformed_total += parsed.malformed
        manifest.inputs.append(
            InputFile(
                path=str(path),
                sha256=_file_sha256(path),
                adapter=parsed.adapter,
                record_count=parsed.record_count,
            )
        )
        if parsed.malformed:
            emit("ingest", f"{path.name}: {parsed.malformed} malformed line(s) skipped")
    manifest.stages.append(StageRecord(name="ingest", status="done", note=f"{len(raw)} findings"))

    # Record the tool versions seen, for reproducibility.
    for f in raw:
        for p in f.provenance:
            if p.tool_version:
                manifest.tool_versions[p.source_tool] = p.tool_version

    # Fail loud: zero findings means an empty/unparseable input, not a clean success.
    if not raw:
        raise EmptyResult(
            f"No findings parsed from {len(inputs)} input(s) "
            f"({malformed_total} malformed line(s)). Check the file is non-empty scanner output."
        )

    # ── Dedup ───────────────────────────────────────────────────────────────
    deduped = deduplicate(raw)
    emit("dedup", f"{len(raw)} → {len(deduped)} unique")
    manifest.stages.append(
        StageRecord(name="dedup", status="done", note=f"{len(raw)}→{len(deduped)}")
    )

    # ── Correlate (cross-tool) ──────────────────────────────────────────────
    findings = correlate(deduped)
    corroborated = sum(1 for f in findings if f.corroboration >= 2)
    emit("correlate", f"{len(deduped)} → {len(findings)} ({corroborated} corroborated)")
    manifest.stages.append(
        StageRecord(name="correlate", status="done", note=f"{corroborated} corroborated")
    )

    result = RunResult(
        run_id=run_id, manifest=manifest, findings=findings, malformed_total=malformed_total
    )

    if dry_run:
        result.dry_run = True
        result.estimate_usd = _estimate_cost(findings, model)
        manifest.stages.append(StageRecord(name="triage", status="skipped", note="dry-run"))
        manifest.finding_count = len(findings)
        emit("done", f"dry-run · est ~${result.estimate_usd:.4f}")
        return result

    if judge is None:
        raise ValueError("A judge is required for a non-dry-run triage.")

    # ── Triage ──────────────────────────────────────────────────────────────
    emit("triage", f"{len(findings)} findings")
    accountant = CostAccountant(ceiling_usd=config.cost_ceiling_usd, model=model)
    try:
        triage(findings, judge, accountant)
        manifest.stages.append(StageRecord(name="triage", status="done"))
    except BudgetExceeded as exc:
        result.incomplete = True
        manifest.stages.append(StageRecord(name="triage", status="failed", note=str(exc)))
        emit("triage", "budget reached — stopping, partial results kept")

    manifest.cost_usd = accountant.spent_usd
    manifest.usage_source = accountant.usage_source
    manifest.finding_count = len(findings)
    manifest.finished_at = datetime.now(UTC)

    # ── Persist ─────────────────────────────────────────────────────────────
    from adjudge.store import Store

    Store(config.db_path).save_run(manifest, findings)
    emit("done", f"run {run_id} · ~${accountant.spent_usd:.4f}")
    return result


def _estimate_cost(findings: list[Finding], model: str | None) -> float:
    price, _known = price_for(model)
    in_tokens = 0
    for finding in findings:
        payload = build_triage_payload(finding)
        in_tokens += _estimate_tokens(payload.system) + _estimate_tokens(payload.user)
    out_tokens = ESTIMATED_OUTPUT_TOKENS * len(findings)
    return in_tokens / 1000 * price.inp + out_tokens / 1000 * price.out
