"""End-to-end triage pipeline: ingest → dedup → triage → persist."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

import adjudge.pipeline as pipeline_mod
from adjudge.config import Config
from adjudge.errors import EmptyResult
from adjudge.ingestion.base import ParsedFile
from adjudge.llm.sanitize import SanitizedPayload
from adjudge.models import VerificationStatus
from adjudge.pipeline import run_triage
from adjudge.store import Store
from adjudge.triage.reasoner import JudgeResponse, TriageVerdict

FIX = Path(__file__).parent / "fixtures" / "nuclei_sample.jsonl"


class KeepJudge:
    """Keeps real vulns, marks the info-level banner as a false positive."""

    def assess(self, payload: SanitizedPayload) -> JudgeResponse:
        is_fp = "Apache Detected" in payload.user
        return JudgeResponse(
            verdict=TriageVerdict(is_false_positive=is_fp, confidence=7),
            in_tokens=10, out_tokens=5,
        )


def _config(tmp_path, **over):
    cli = {"db_path": str(tmp_path / "a.db"), **over}
    return Config.resolve(cli=cli, env={}, load_dotenv=False)


def test_pipeline_end_to_end(tmp_path):
    res = run_triage(
        _config(tmp_path), [FIX], judge=KeepJudge(), model="gpt-4o", now=datetime.now(UTC)
    )
    assert not res.dry_run and not res.incomplete
    assert res.malformed_total == 1
    assert len(res.findings) == 4  # 5 valid records → 4 after dedup (HSTS collapsed)

    store = Store(tmp_path / "a.db")
    assert {f.title for f in store.get_findings(res.run_id)} == {f.title for f in res.findings}
    # Triage never asserts verification.
    assert all(f.verification is VerificationStatus.NOT_ATTEMPTED for f in res.findings)
    assert res.manifest.cost_usd > 0
    assert res.manifest.finished_at is not None


def test_pipeline_multi_format_inputs(tmp_path):
    httpx = FIX.parent / "httpx_sample.jsonl"
    res = run_triage(
        _config(tmp_path), [FIX, httpx], judge=KeepJudge(), model="gpt-4o", now=datetime.now(UTC)
    )
    assert {i.adapter for i in res.manifest.inputs} == {"nuclei", "httpx"}
    assert any(f.vuln_class == "asset.http" for f in res.findings)  # httpx inventory included


def test_pipeline_dry_run_does_not_persist(tmp_path):
    res = run_triage(_config(tmp_path), [FIX], model="gpt-4o", dry_run=True, now=datetime.now(UTC))
    assert res.dry_run and res.estimate_usd is not None
    assert not (tmp_path / "a.db").exists()  # dry-run is side-effect free


def test_pipeline_records_provenance_in_manifest(tmp_path):
    res = run_triage(
        _config(tmp_path), [FIX], judge=KeepJudge(), model="gpt-4o", now=datetime.now(UTC)
    )
    m = res.manifest
    assert len(m.prompt_hashes.get("triage", "")) == 64  # sha256 of the triage prompt
    assert m.config_snapshot.get("model") == "gpt-4o"
    assert m.inputs and m.inputs[0].sha256  # input pinned by hash


def test_pipeline_empty_findings_fails_loud(tmp_path, monkeypatch):
    (tmp_path / "x.jsonl").write_text("garbage")

    def _all_malformed(path, run_id):
        return ParsedFile(adapter="nuclei", path=str(path), record_count=3, malformed=3)

    monkeypatch.setattr(pipeline_mod, "ingest_file", _all_malformed)
    with pytest.raises(EmptyResult):
        run_triage(
            _config(tmp_path), [tmp_path / "x.jsonl"], judge=KeepJudge(),
            model="gpt-4o", now=datetime.now(UTC),
        )


def test_pipeline_budget_stop_marks_incomplete(tmp_path):
    res = run_triage(
        _config(tmp_path, cost_ceiling_usd=0.0), [FIX], judge=KeepJudge(),
        model="gpt-4o", now=datetime.now(UTC),
    )
    assert res.incomplete is True  # ceiling 0 → stops before any spend
    assert all(f.triage_state == "new" for f in res.findings)
