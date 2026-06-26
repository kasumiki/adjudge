"""JSON report renderer — machine-readable output for pipelines and re-import."""

from __future__ import annotations

import json
from pathlib import Path

from adjudge.models import Finding, RunManifest
from adjudge.reporting.base import confidence_label


class JsonRenderer:
    ext = "json"

    def render(self, manifest: RunManifest, findings: list[Finding], out: Path) -> None:
        out.write_text(self.render_str(manifest, findings), encoding="utf-8")

    def render_str(self, manifest: RunManifest, findings: list[Finding]) -> str:
        payload = {
            "manifest": manifest.model_dump(mode="json"),
            "findings": [
                {**f.model_dump(mode="json"), "confidence_label": confidence_label(f)}
                for f in findings
            ],
        }
        return json.dumps(payload, indent=2, ensure_ascii=False)
