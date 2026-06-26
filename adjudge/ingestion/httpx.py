"""Adapter for httpx JSONL output — a live-service/tech inventory (informational).

httpx does not report vulnerabilities; its findings are Info-level asset records that give the
report a technology/exposure inventory and context for correlation.
"""

from __future__ import annotations

import json
from pathlib import Path

from adjudge.ingestion.base import ParsedFile
from adjudge.models import Finding, Provenance, Severity


class HttpxAdapter:
    tool_name = "httpx"

    def sniff(self, path: Path, head: str) -> bool:
        for line in head.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue  # a malformed leading line must not defeat detection
            # httpx records carry url + status/webserver and are not nuclei records.
            if (
                isinstance(obj, dict)
                and "url" in obj
                and ("status_code" in obj or "status-code" in obj or "webserver" in obj)
                and "template-id" not in obj
                and "matched-at" not in obj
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
                        raise ValueError
                except (json.JSONDecodeError, ValueError):
                    result.malformed += 1
                    continue
                result.findings.append(self._to_finding(obj, run_id, path, lineno))
        return result

    def _to_finding(self, obj: dict, run_id: str, path: Path, lineno: int) -> Finding:
        url = obj.get("url", "")
        host = obj.get("host") or obj.get("input") or url
        webserver = obj.get("webserver") or "HTTP service"
        tech = obj.get("tech") or obj.get("technologies") or []
        status = obj.get("status_code") or obj.get("status-code")
        return Finding(
            run_id=run_id,
            title=f"Live service: {webserver}",
            severity=Severity.INFO,
            vuln_class="asset.http",
            target=str(host),
            location=str(url) if url else None,
            description=f"Reachable HTTP service (status {status}).",
            evidence="\n".join(
                p for p in [
                    f"url: {url}",
                    f"status: {status}" if status is not None else "",
                    f"webserver: {obj.get('webserver')}" if obj.get("webserver") else "",
                    f"tech: {', '.join(str(t) for t in tech)}" if tech else "",
                    f"title: {obj.get('title')}" if obj.get("title") else "",
                ] if p
            ),
            provenance=[
                Provenance(source_tool=self.tool_name, source_file=str(path), raw_ref=f"L{lineno}")
            ],
        )
