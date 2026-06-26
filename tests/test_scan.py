"""Active-scan orchestration (injectable runner — no real scanners/network)."""

import shutil
from pathlib import Path

import pytest

from adjudge.scan import CURATED_TOOLS, ScanError, run_scans
from adjudge.scan.runner import ScanTool

FIXTURE = Path(__file__).parent / "fixtures" / "nuclei_sample.jsonl"


class FakeScanRunner:
    """Pretends to run a scanner by copying a canned output file into place."""

    def __init__(self, *, produce=True):
        self.produce = produce
        self.invocations = []

    def run(self, tool: ScanTool, target: str, outfile: Path, timeout: float = 600.0) -> Path:
        self.invocations.append((tool.name, target, tool.build(target, outfile)))
        if self.produce:
            outfile.write_text(FIXTURE.read_text())
        return outfile


def test_run_scans_produces_ingestable_files(tmp_path):
    runner = FakeScanRunner()
    files = run_scans("https://acme.com", ["nuclei"], runner, tmp_path / "wd")
    assert len(files) == 1 and files[0].exists()
    # the command is an argument list (no shell) and targets the URL
    assert runner.invocations[0][2][:3] == ["nuclei", "-u", "https://acme.com"]


def test_unknown_tool_raises(tmp_path):
    with pytest.raises(ScanError):
        run_scans("https://acme.com", ["not-a-tool"], FakeScanRunner(), tmp_path / "wd")


def test_empty_output_is_skipped(tmp_path):
    runner = FakeScanRunner(produce=False)
    files = run_scans("https://acme.com", ["nuclei"], runner, tmp_path / "wd")
    assert files == []


def test_scanned_output_flows_into_ingestion(tmp_path):
    from adjudge.ingestion import ingest_file

    files = run_scans("https://acme.com", ["nuclei"], FakeScanRunner(), tmp_path / "wd")
    findings = ingest_file(files[0], "r1").findings
    assert findings  # the curated scanner output parses through the JSON-first adapter


def test_curated_tools_emit_json_flags():
    # every curated tool must request machine-readable output (no LLM text parsing)
    cmds = [t.build("https://x", Path("/tmp/o")) for t in CURATED_TOOLS.values()]
    assert all(any(flag in c for flag in ("-jsonl", "-json")) for c in cmds)


def test_real_runner_missing_binary_raises(tmp_path, monkeypatch):
    from adjudge.scan.runner import RealScanRunner

    monkeypatch.setattr(shutil, "which", lambda _b: None)
    with pytest.raises(ScanError):
        RealScanRunner().run(CURATED_TOOLS["nuclei"], "https://x", tmp_path / "o.jsonl")
