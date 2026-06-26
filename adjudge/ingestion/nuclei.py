"""Adapter for ProjectDiscovery ``nuclei`` JSONL output (``nuclei -jsonl``).

Each line is one JSON object. Parsing is deterministic; a malformed line is counted and
surfaced, never silently dropped and never sent to an LLM.
"""

from __future__ import annotations

import json
from pathlib import Path

from adjudge.ingestion.base import ParsedFile
from adjudge.models import Finding, Provenance, Severity


class NucleiAdapter:
    tool_name = "nuclei"

    def sniff(self, path: Path, head: str) -> bool:
        for line in head.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue  # a malformed leading line must not defeat detection
            if isinstance(obj, dict) and (
                "template-id" in obj or "template_id" in obj or "matched-at" in obj
            ):
                return True
        return False

    def parse(self, path: Path, run_id: str) -> ParsedFile:
        result = ParsedFile(adapter=self.tool_name, path=str(path))
        with path.open(encoding="utf-8", errors="replace") as fh:
            for lineno, raw in enumerate(fh, start=1):
                raw = raw.strip()
                if not raw:
                    continue
                result.record_count += 1
                try:
                    obj = json.loads(raw)
                    if not isinstance(obj, dict):
                        raise ValueError("not a JSON object")
                except (json.JSONDecodeError, ValueError):
                    result.malformed += 1
                    continue
                result.findings.append(self._to_finding(obj, run_id, path, lineno))
        return result

    def _to_finding(self, obj: dict, run_id: str, path: Path, lineno: int) -> Finding:
        info = obj.get("info") or {}
        classification = info.get("classification") or {}

        template_id = obj.get("template-id") or obj.get("template_id") or "unknown-template"
        title = info.get("name") or template_id
        target = obj.get("host") or obj.get("matched-at") or obj.get("url") or obj.get("ip") or ""
        location = obj.get("matched-at") or obj.get("url") or None

        cwe = _first(classification.get("cwe-id"))
        cve = _first(classification.get("cve-id"))
        vuln_class = cwe or cve or template_id

        return Finding(
            run_id=run_id,
            title=str(title),
            severity=Severity.normalize(info.get("severity")),
            vuln_class=str(vuln_class),
            target=str(target),
            location=str(location) if location else None,
            description=str(info.get("description") or ""),
            evidence=_evidence(obj),
            remediation=_opt(info.get("remediation")),
            provenance=[
                Provenance(
                    source_tool=self.tool_name,
                    source_file=str(path),
                    raw_ref=f"L{lineno}",
                    tool_version=_opt(obj.get("template-version")),
                )
            ],
        )


def _first(value: object) -> str | None:
    """Return the first element of a list, or the value itself, as a string (or None)."""
    if isinstance(value, list):
        return str(value[0]) if value else None
    return str(value) if value else None


def _opt(value: object) -> str | None:
    return str(value) if value else None


def _evidence(obj: dict) -> str:
    """Assemble a compact, deterministic evidence string from the raw record."""
    parts: list[str] = []
    if obj.get("matched-at"):
        parts.append(f"matched-at: {obj['matched-at']}")
    if obj.get("matcher-name"):
        parts.append(f"matcher: {obj['matcher-name']}")
    extracted = obj.get("extracted-results")
    if extracted:
        parts.append(f"extracted: {', '.join(str(x) for x in extracted)}")
    if obj.get("curl-command"):
        parts.append(f"curl: {obj['curl-command']}")
    return "\n".join(parts)
