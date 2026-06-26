"""HackerOne-ready submission blocks — one copy-pasteable report per reportable finding."""

from __future__ import annotations

from pathlib import Path

from adjudge.models import Finding, RunManifest
from adjudge.reporting.base import categorize, confidence_label, fenced, md_inline


class HackerOneRenderer:
    ext = "h1"

    def render(self, manifest: RunManifest, findings: list[Finding], out: Path) -> None:
        out.write_text(self.render_str(manifest, findings), encoding="utf-8")

    def render_str(self, manifest: RunManifest, findings: list[Finding]) -> str:
        reported, _needs, _fp = categorize(findings)
        lines = [f"# HackerOne submissions — run {manifest.run_id}", ""]
        if not reported:
            lines.append("_No reportable findings._")
        for i, f in enumerate(reported, 1):
            lines += self._block(i, f)
        return "\n".join(lines) + "\n"

    def _block(self, num: int, f: Finding) -> list[str]:
        steps = f.reproduction or f.verification_evidence or f.evidence or "See evidence."
        lines = [
            f"## {num}. {md_inline(f.title)}",
            "",
            f"**Severity:** {f.severity.value.capitalize()} "
            f"(confidence {f.confidence}/10, {confidence_label(f)})",
            f"**Asset:** {md_inline(f.target)}"
            + (f" · `{md_inline(f.location)}`" if f.location else ""),
            "",
            "### Summary",
            md_inline(f.description) if f.description else md_inline(f.title),
            "",
            "### Steps to Reproduce",
            fenced(steps),
            "",
            "### Impact",
            md_inline(f.triage_rationale) if f.triage_rationale else "See summary.",
        ]
        if f.remediation:
            lines += ["", "### Remediation", md_inline(f.remediation)]
        lines += ["", "---", ""]
        return lines
