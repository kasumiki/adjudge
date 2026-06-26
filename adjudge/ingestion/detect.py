"""Format auto-detection and the ingestion entry point."""

from __future__ import annotations

from pathlib import Path

from adjudge.errors import IngestError
from adjudge.ingestion.base import Adapter, ParsedFile
from adjudge.ingestion.gitleaks import GitleaksAdapter
from adjudge.ingestion.httpx import HttpxAdapter
from adjudge.ingestion.nuclei import NucleiAdapter
from adjudge.ingestion.sarif import SarifAdapter
from adjudge.ingestion.trivy import TrivyAdapter

# Registered adapters, in detection order (most specific content sniff first).
ADAPTERS: list[Adapter] = [
    NucleiAdapter(),
    HttpxAdapter(),
    SarifAdapter(),
    TrivyAdapter(),
    GitleaksAdapter(),
]

_SNIFF_BYTES = 8192


def detect(path: Path) -> Adapter | None:
    """Return the first adapter that recognizes the file, or None."""
    head = _read_head(path)
    for adapter in ADAPTERS:
        if adapter.sniff(path, head):
            return adapter
    return None


def get_adapter(name: str) -> Adapter | None:
    return next((a for a in ADAPTERS if a.tool_name == name), None)


def ingest_file(path: Path, run_id: str, adapter_name: str | None = None) -> ParsedFile:
    """Parse a single input file with the named adapter, or auto-detected one."""
    if not path.exists():
        raise IngestError(f"Input file not found: {path}")

    adapter = get_adapter(adapter_name) if adapter_name else detect(path)
    if adapter is None:
        if adapter_name:
            raise IngestError(f"Unknown adapter '{adapter_name}'.")
        raise IngestError(
            f"Could not detect the format of {path}. Supported: "
            f"{', '.join(a.tool_name for a in ADAPTERS)}. "
            "If the tool emits prose, re-run it with its JSON output flag."
        )
    return adapter.parse(path, run_id)


def _read_head(path: Path) -> str:
    try:
        with path.open("rb") as fh:
            return fh.read(_SNIFF_BYTES).decode("utf-8", errors="replace")
    except OSError as exc:
        raise IngestError(f"Cannot read {path}: {exc}") from exc
