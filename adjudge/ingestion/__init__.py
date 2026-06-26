"""Deterministic, JSON-first ingestion adapters (no LLM in this path)."""

from adjudge.ingestion.base import Adapter, ParsedFile
from adjudge.ingestion.detect import ADAPTERS, detect, get_adapter, ingest_file

__all__ = ["Adapter", "ParsedFile", "ADAPTERS", "detect", "get_adapter", "ingest_file"]
