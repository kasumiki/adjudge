"""SARIF 2.1.0 export — machine-readable output for CI and re-import.

The emitted SARIF round-trips through Adjudge's own SARIF adapter, so a triaged result set can
feed another pipeline stage.
"""

from __future__ import annotations

import json
from pathlib import Path

from adjudge import __version__
from adjudge.models import Finding, RunManifest, Severity
from adjudge.reporting.base import confidence_label

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# Numeric security-severity so severity survives re-ingest (SARIF level alone is lossy).
_SCORE = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.0",
    Severity.INFO: "0.0",
}


class SarifRenderer:
    ext = "sarif"

    def render(self, manifest: RunManifest, findings: list[Finding], out: Path) -> None:
        out.write_text(self.render_str(manifest, findings), encoding="utf-8")

    def render_str(self, manifest: RunManifest, findings: list[Finding]) -> str:
        rules: dict[str, dict] = {}
        results = []
        for f in findings:
            rule_id = f.vuln_class or f.title
            rules.setdefault(rule_id, {"id": rule_id, "name": f.title})
            results.append(_result(f, rule_id))
        doc = {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "adjudge",
                            "version": __version__,
                            "informationUri": "https://github.com/Kasumiki/adjudge",
                            "rules": list(rules.values()),
                        }
                    },
                    "properties": {"run_id": manifest.run_id, "model": manifest.model},
                    "results": results,
                }
            ],
        }
        return json.dumps(doc, indent=2, ensure_ascii=False)


def _result(f: Finding, rule_id: str) -> dict:
    result: dict = {
        "ruleId": rule_id,
        "level": _LEVEL[f.severity],
        "message": {"text": f.description or f.title},
        "properties": {
            "security-severity": _SCORE[f.severity],
            "severity": f.severity.value,
            "target": f.target,
            "confidence": f.confidence,
            "confidence_label": confidence_label(f),
            "verification_status": f.verification.value,
            "triage_state": f.triage_state,
            "corroboration": f.corroboration,
        },
    }
    if f.target or f.location:
        result["locations"] = [
            {"physicalLocation": {"artifactLocation": {"uri": f.location or f.target}}}
        ]
    return result
