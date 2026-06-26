"""Adapter for SARIF 2.1.0 — one schema that covers semgrep, CodeQL, and many SAST/IaC tools.

Deterministic, JSON-only. A malformed result is counted and surfaced, never sent to an LLM.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from adjudge.ingestion.base import ParsedFile
from adjudge.models import Finding, Provenance, Severity, VerificationStatus

_CWE = re.compile(r"CWE[-_]?(\d+)", re.IGNORECASE)
_LEVEL_TO_SEVERITY = {"error": Severity.HIGH, "warning": Severity.MEDIUM, "note": Severity.LOW}


class SarifAdapter:
    tool_name = "sarif"

    def sniff(self, path: Path, head: str) -> bool:
        if "sarif" not in head.lower() and '"runs"' not in head:
            return False
        try:
            obj = json.loads(head)
        except json.JSONDecodeError:
            # Head may be truncated; fall back to a schema/keyword signal.
            return "sarif-schema" in head.lower() or '"version": "2.1.0"' in head
        return isinstance(obj, dict) and "runs" in obj

    def parse(self, path: Path, run_id: str) -> ParsedFile:
        result = ParsedFile(adapter=self.tool_name, path=str(path))
        try:
            doc = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            runs = doc.get("runs", []) if isinstance(doc, dict) else []
        except (json.JSONDecodeError, ValueError):
            result.malformed += 1
            return result

        for ri, run in enumerate(runs):
            driver = (run.get("tool") or {}).get("driver") or {}
            tool_name = driver.get("name") or "sarif"
            tool_version = driver.get("version")
            rule_list = [r for r in driver.get("rules", []) if isinstance(r, dict)]
            rules = {r.get("id"): r for r in rule_list}
            for i, res in enumerate(run.get("results", [])):
                result.record_count += 1
                try:
                    result.findings.append(
                        self._to_finding(
                            res, rules, rule_list, tool_name, tool_version, run_id, path, ri, i
                        )
                    )
                except (KeyError, TypeError, AttributeError):
                    result.malformed += 1
        return result

    def _to_finding(self, res, rules, rule_list, tool, version, run_id, path, ri, i) -> Finding:
        rule_id = res.get("ruleId") or res.get("rule", {}).get("id") or "unknown-rule"
        rule = _resolve_rule(res, rules, rule_list, rule_id)
        message = (res.get("message") or {}).get("text") or rule.get("name") or rule_id
        uri, line = _first_location(res)
        location = f"{uri}:{line}" if uri and line else uri
        props = res.get("properties") or {}

        finding = Finding(
            run_id=run_id,
            title=str(rule.get("name") or rule_id),
            severity=_severity(res, rule),
            vuln_class=_cwe(res, rule) or str(rule_id),
            target=str(props.get("target") or uri or ""),  # distinct target survives round-trip
            location=str(location) if location else None,
            description=str(message),
            evidence=_evidence(res, uri, line),
            provenance=[
                Provenance(
                    source_tool=str(tool),
                    source_file=str(path),
                    raw_ref=f"runs[{ri}].results[{i}]",
                    tool_version=str(version) if version else None,
                )
            ],
        )
        # Restore Adjudge-specific fields when re-ingesting our own SARIF (lossless round-trip).
        if isinstance(props.get("confidence"), int):
            finding.confidence = props["confidence"]
        try:
            if props.get("verification_status"):
                finding.verification = VerificationStatus(props["verification_status"])
        except ValueError:
            pass
        if props.get("triage_state"):
            finding.triage_state = props["triage_state"]
        if isinstance(props.get("corroboration"), int):
            finding.corroboration = props["corroboration"]
        return finding


def _resolve_rule(res, rules, rule_list, rule_id) -> dict:
    """Resolve a result's rule by ruleIndex/rule.index first (CodeQL), then by string id."""
    idx = res.get("ruleIndex")
    if idx is None:
        idx = (res.get("rule") or {}).get("index")
    if isinstance(idx, int) and 0 <= idx < len(rule_list):
        return rule_list[idx]
    return rules.get(rule_id, {})


def _first_location(res) -> tuple[str | None, int | None]:
    locs = res.get("locations") or []
    if not locs:
        return None, None
    phys = (locs[0] or {}).get("physicalLocation") or {}
    uri = (phys.get("artifactLocation") or {}).get("uri")
    line = (phys.get("region") or {}).get("startLine")
    return uri, line


def _severity(res, rule) -> Severity:
    # Prefer a numeric security-severity (0-10) when present, else the effective SARIF level.
    res_score = (res.get("properties") or {}).get("security-severity")
    rule_score = (rule.get("properties") or {}).get("security-severity")
    score = res_score if res_score is not None else rule_score
    if score is not None:
        try:
            s = float(score)
        except (TypeError, ValueError):
            s = -1.0
        if s >= 9.0:
            return Severity.CRITICAL
        if s >= 7.0:
            return Severity.HIGH
        if s >= 4.0:
            return Severity.MEDIUM
        if s >= 0:  # an explicit 0 (or any value below medium) is informational
            return Severity.LOW if s > 0 else Severity.INFO
    # Effective level precedence (SARIF §3.27.10): result.level → rule default → "warning".
    level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
    return _LEVEL_TO_SEVERITY.get(level, Severity.INFO)


def _cwe(res, rule) -> str | None:
    tags = (rule.get("properties") or {}).get("tags") or []
    result_cwe = (res.get("properties") or {}).get("cwe") or ""
    blob = " ".join(str(t) for t in tags) + " " + str(result_cwe)
    m = _CWE.search(blob)
    return f"CWE-{m.group(1)}" if m else None


def _evidence(res, uri, line) -> str:
    parts = []
    if uri:
        parts.append(f"location: {uri}" + (f":{line}" if line else ""))
    snippet = _first_snippet(res)
    if snippet:
        parts.append(f"snippet: {snippet}")
    return "\n".join(parts)


def _first_snippet(res) -> str | None:
    locs = res.get("locations") or []
    if not locs:
        return None
    region = ((locs[0] or {}).get("physicalLocation") or {}).get("region") or {}
    return (region.get("snippet") or {}).get("text")
