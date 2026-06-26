"""SARIF, HackerOne, and PDF report formats."""

import json
from datetime import UTC, datetime

from adjudge.ingestion import detect
from adjudge.models import Finding, Provenance, RunManifest, Severity
from adjudge.reporting import render_report
from adjudge.reporting.h1 import HackerOneRenderer
from adjudge.reporting.sarif_out import SarifRenderer


def _manifest():
    return RunManifest(run_id="r_z", engine_version="0.1.0", model="gpt-4o",
                       started_at=datetime.now(UTC))


def _finding(title, sev=Severity.HIGH, vc="CWE-79"):
    url = "https://acme.com/p"
    return Finding(
        run_id="r_z", title=title, target=url, location=url, vuln_class=vc, severity=sev,
        confidence=8, description="desc", triage_state="confirmed",
        reproduction="curl https://acme.com/p", remediation="encode output",
        provenance=[Provenance(source_tool="nuclei", raw_ref="L1")],
    )


def test_sarif_is_valid_and_detected(tmp_path):
    out = tmp_path / "r.sarif"
    render_report(_manifest(), [_finding("Reflected XSS")], out)
    doc = json.loads(out.read_text())
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["tool"]["driver"]["name"] == "adjudge"
    assert detect(out).tool_name == "sarif"


def test_sarif_roundtrips_severity_and_target(tmp_path):
    from adjudge.ingestion import ingest_file

    for sev in (Severity.CRITICAL, Severity.INFO, Severity.MEDIUM):
        out = tmp_path / f"r_{sev.value}.sarif"
        f = _finding("XSS", sev=sev)
        render_report(_manifest(), [f], out)
        back = ingest_file(out, "r2").findings
        assert len(back) == 1
        assert back[0].severity is sev  # severity survives the round-trip
        assert back[0].target == f.target  # distinct target preserved


def test_hackerone_escapes_link_injection():
    md = HackerOneRenderer().render_str(_manifest(), [_finding("[click](http://evil.example)")])
    assert "[click](http://evil.example)" not in md  # brackets escaped, no clickable link


def test_sarif_levels_map_from_severity():
    s = SarifRenderer().render_str(_manifest(), [_finding("X", sev=Severity.LOW)])
    assert json.loads(s)["runs"][0]["results"][0]["level"] == "note"


def test_hackerone_block_has_required_sections():
    md = HackerOneRenderer().render_str(_manifest(), [_finding("SSRF")])
    for section in ("## 1.", "**Severity:**", "**Asset:**", "Steps to Reproduce", "Impact"):
        assert section in md


def test_pdf_writes_a_nonempty_file(tmp_path):
    import pytest

    pytest.importorskip("fpdf")  # the [report] extra
    out = tmp_path / "r.pdf"
    render_report(_manifest(), [_finding("XSS")], out)
    data = out.read_bytes()
    assert data.startswith(b"%PDF") and len(data) > 800
