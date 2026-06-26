"""Deterministic nuclei ingestion."""

from pathlib import Path

import pytest

from adjudge.errors import IngestError
from adjudge.ingestion import detect, ingest_file
from adjudge.ingestion.nuclei import NucleiAdapter
from adjudge.models import Severity, VerificationStatus

FIXTURE = Path(__file__).parent / "fixtures" / "nuclei_sample.jsonl"


def test_detect_picks_nuclei():
    adapter = detect(FIXTURE)
    assert adapter is not None
    assert adapter.tool_name == "nuclei"


def test_parse_counts_records_and_malformed():
    result = ingest_file(FIXTURE, run_id="r1")
    # 6 non-empty records, 1 malformed → 5 valid findings
    assert result.record_count == 6
    assert result.malformed == 1
    assert len(result.findings) == 5


def test_findings_carry_provenance_and_unverified_status():
    result = ingest_file(FIXTURE, run_id="r1")
    f = result.findings[0]
    assert f.run_id == "r1"
    assert f.provenance[0].source_tool == "nuclei"
    assert f.provenance[0].raw_ref.startswith("L")
    # Nothing is verified at ingest time.
    assert f.verification is VerificationStatus.NOT_ATTEMPTED


def test_severity_is_normalized():
    findings = ingest_file(FIXTURE, run_id="r1").findings
    sev = {f.title: f.severity for f in findings}
    assert sev["Apache Log4j RCE"] is Severity.CRITICAL
    assert sev["TLS 1.0 Enabled"] is Severity.MEDIUM


def test_classification_maps_to_vuln_class():
    findings = ingest_file(FIXTURE, run_id="r1").findings
    log4j = next(f for f in findings if f.title == "Apache Log4j RCE")
    assert log4j.vuln_class == "CWE-502"  # cwe preferred over cve/template-id


def test_missing_file_raises():
    with pytest.raises(IngestError):
        ingest_file(Path("/no/such/file.jsonl"), run_id="r1")


def test_unknown_adapter_raises():
    with pytest.raises(IngestError):
        ingest_file(FIXTURE, run_id="r1", adapter_name="does-not-exist")


def test_sniff_rejects_non_json():
    adapter = NucleiAdapter()
    assert adapter.sniff(FIXTURE, "this is not json\n") is False
