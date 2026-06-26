"""Opt-in active scanning: run a curated scanner, feed its JSON straight into ingestion.

This is the only mode that runs external scanners. The human (never the LLM) chooses the
tools; their output flows through the same JSON-first ingest → triage pipeline with the same
provenance/verification contract. Scope + consent are enforced by the CLI before anything runs.

Caveat (honest): unlike ``adjudge verify`` (whose RealFetcher pins to a scope-vetted IP), the
external scanners re-resolve the target themselves, so the DNS-rebinding/TOCTOU window is not
closed here. The target is scope-checked before scanning; pinning a third-party scanner's
egress is out of Adjudge's control.
"""

from adjudge.scan.runner import CURATED_TOOLS, RealScanRunner, ScanError, ScanTool, run_scans

__all__ = ["CURATED_TOOLS", "RealScanRunner", "ScanError", "ScanTool", "run_scans"]
