"""Each ingestion adapter: detection + deterministic field mapping."""

from pathlib import Path

from adjudge.ingestion import detect, ingest_file
from adjudge.models import Severity

FIX = Path(__file__).parent / "fixtures"


def test_detect_routes_each_format():
    assert detect(FIX / "sarif_sample.sarif").tool_name == "sarif"
    assert detect(FIX / "trivy_sample.json").tool_name == "trivy"
    assert detect(FIX / "gitleaks_sample.json").tool_name == "gitleaks"
    assert detect(FIX / "httpx_sample.jsonl").tool_name == "httpx"
    assert detect(FIX / "nuclei_sample.jsonl").tool_name == "nuclei"


def test_sarif_maps_severity_cwe_and_location():
    findings = ingest_file(FIX / "sarif_sample.sarif", "r1").findings
    assert len(findings) == 2
    exec_finding = next(f for f in findings if "Exec" in f.title)
    assert exec_finding.severity is Severity.HIGH  # security-severity 8.5
    assert exec_finding.vuln_class == "CWE-78"
    assert exec_finding.location == "app/util.py:42"
    assert exec_finding.provenance[0].source_tool == "semgrep"


def test_sarif_codeql_rule_by_index_and_default_level():
    # CodeQL: result references its rule by ruleIndex and omits per-result level.
    findings = ingest_file(FIX / "sarif_codeql.sarif", "r1").findings
    assert len(findings) == 1
    f = findings[0]
    assert f.title == "SQL Injection"  # resolved via ruleIndex, not "unknown-rule"
    assert f.severity is Severity.HIGH  # defaultConfiguration.level "error" → HIGH
    assert f.vuln_class == "CWE-89"  # CWE from rule tags


def test_trivy_vuln_and_secret():
    findings = ingest_file(FIX / "trivy_sample.json", "r1").findings
    assert len(findings) == 2
    vuln = next(f for f in findings if f.vuln_class == "CWE-200")
    assert vuln.severity is Severity.HIGH
    assert vuln.remediation and "3.0.2" in vuln.remediation
    secret = next(f for f in findings if f.vuln_class == "secret.exposed")
    assert secret.severity is Severity.CRITICAL


def test_gitleaks_never_leaks_the_secret():
    findings = ingest_file(FIX / "gitleaks_sample.json", "r1").findings
    assert len(findings) == 1
    f = findings[0]
    assert f.vuln_class == "secret.exposed"
    assert f.severity is Severity.HIGH
    # the live secret value must never appear in the normalized finding
    blob = f.model_dump_json()
    assert "AKIAIOSFODNN7EXAMPLE" not in blob


def test_httpx_inventory_is_info():
    findings = ingest_file(FIX / "httpx_sample.jsonl", "r1").findings
    assert len(findings) == 2
    assert all(f.severity is Severity.INFO for f in findings)
    assert all(f.vuln_class == "asset.http" for f in findings)
