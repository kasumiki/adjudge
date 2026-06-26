"""Adapter for gitleaks JSON output (a top-level array of secret findings).

The raw secret value is never propagated into a Finding — secrets are referenced by rule and
location only, so reports and the LLM never carry live credentials.
"""

from __future__ import annotations

import json
from pathlib import Path

from adjudge.ingestion.base import ParsedFile
from adjudge.models import Finding, Provenance, Severity


class GitleaksAdapter:
    tool_name = "gitleaks"

    def sniff(self, path: Path, head: str) -> bool:
        stripped = head.lstrip()
        return stripped.startswith("[") and '"RuleID"' in head and (
            '"Secret"' in head or '"Match"' in head
        )

    def parse(self, path: Path, run_id: str) -> ParsedFile:
        result = ParsedFile(adapter=self.tool_name, path=str(path))
        try:
            doc = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (json.JSONDecodeError, ValueError):
            result.malformed += 1
            return result
        if not isinstance(doc, list):
            result.malformed += 1
            return result

        for idx, item in enumerate(doc):
            result.record_count += 1
            if not isinstance(item, dict):
                result.malformed += 1
                continue
            result.findings.append(self._to_finding(item, run_id, path, idx))
        return result

    def _to_finding(self, item: dict, run_id: str, path: Path, idx: int) -> Finding:
        rule = item.get("RuleID", "secret")
        file = item.get("File", "")
        start = item.get("StartLine")
        location = f"{file}:{start}" if file and start is not None else (file or None)
        return Finding(
            run_id=run_id,
            title=f"Exposed secret: {rule}",
            severity=Severity.HIGH,
            vuln_class="secret.exposed",
            target=str(file),
            location=str(location) if location else None,
            description=str(item.get("Description") or "A hardcoded secret was detected."),
            # Reference only — never include item['Secret'] / item['Match'] (the live value).
            evidence=f"rule={rule} file={location or file}",
            provenance=[
                Provenance(source_tool=self.tool_name, source_file=str(path), raw_ref=f"[{idx}]")
            ],
        )
