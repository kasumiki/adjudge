"""Markdown report renderer — the primary, diffable trust artifact.

Every finding carries provenance (which tool, which raw line), an explicit confidence label,
and its verification status. Honest uncertainty is surfaced in a dedicated section rather than
buried. Untrusted evidence is rendered inside fenced blocks so injected markup cannot break
the document.
"""

from __future__ import annotations

from pathlib import Path

from adjudge.models import Finding, RunManifest, VerificationStatus
from adjudge.reporting.base import (
    categorize,
    confidence_label,
    fenced,
    md_inline,
    severity_counts,
)


class MarkdownRenderer:
    ext = "md"

    def render(self, manifest: RunManifest, findings: list[Finding], out: Path) -> None:
        out.write_text(self.render_str(manifest, findings), encoding="utf-8")

    def render_str(self, manifest: RunManifest, findings: list[Finding]) -> str:
        reported, needs_review, false_pos = categorize(findings)
        lines: list[str] = []
        lines.append("# Adjudge Triage Report")
        lines.append("")
        lines += self._manifest_header(manifest)
        lines += self._summary_table(findings)

        lines.append("")
        lines.append(f"## Findings ({len(reported)})")
        if not reported:
            lines.append("\n_No findings to report after triage._")
        for i, f in enumerate(reported, 1):
            lines += self._finding_block(i, f)

        if needs_review:
            lines.append("")
            lines.append(f"## Could not verify / needs review ({len(needs_review)})")
            lines.append("")
            lines.append(
                "_These were not auto-confirmed. Adjudge does not assert findings it has not "
                "verified — review them manually._"
            )
            for i, f in enumerate(needs_review, 1):
                lines += self._finding_block(i, f)

        if false_pos:
            lines.append("")
            lines.append(f"## Filtered as false positives ({len(false_pos)})")
            lines.append("")
            for f in false_pos:
                why = f.triage_rationale or "flagged as a false positive"
                lines.append(
                    f"- **{md_inline(f.title)}** — {md_inline(f.target)} · {md_inline(why)}"
                )

        lines.append("")
        return "\n".join(lines)

    def _manifest_header(self, m: RunManifest) -> list[str]:
        when = m.finished_at or m.started_at
        rows = [
            f"- **Run:** `{m.run_id}`",
            f"- **Generated:** {when.isoformat() if when else 'n/a'}",
            f"- **Engine:** adjudge {m.engine_version}",
            f"- **Model:** {m.model or 'n/a'}",
            f"- **Cost:** ~${m.cost_usd:.4f} ({m.usage_source})",
        ]
        if m.inputs:
            srcs = ", ".join(
                f"{md_inline(i.path)} ({i.adapter}, {i.record_count} records)" for i in m.inputs
            )
            rows.append(f"- **Inputs:** {srcs}")
        return rows

    def _summary_table(self, findings: list[Finding]) -> list[str]:
        counts = severity_counts(findings)
        lines = ["", "## Summary (all findings)", "", "| Severity | Count |", "| --- | --- |"]
        for sev, n in counts.items():
            lines.append(f"| {sev.value.capitalize()} | {n} |")
        lines.append(f"| **Total** | **{len(findings)}** |")
        return lines

    def _finding_block(self, num: int, f: Finding) -> list[str]:
        tools = ", ".join(
            f"{md_inline(p.source_tool)}{f' {md_inline(p.tool_version)}' if p.tool_version else ''}"
            f"{f' ({md_inline(p.raw_ref)})' if p.raw_ref else ''}"
            for p in f.provenance
        ) or "unknown"
        lines = [
            "",
            f"### {num}. [`{f.identity[:10]}`] {md_inline(f.title)}",
            "",
            f"- **Severity:** {f.severity.value.capitalize()} · "
            f"**Confidence:** {f.confidence}/10 · **{confidence_label(f)}**",
            f"- **Target:** {md_inline(f.target)}"
            + (f" · `{md_inline(f.location)}`" if f.location else ""),
            f"- **Source:** {tools}"
            + (f" · seen {f.seen_count}×" if f.seen_count > 1 else "")
            + (f" · corroborated by {f.corroboration} tools" if f.corroboration > 1 else ""),
        ]
        lines += self._verification_lines(f)
        if f.description:
            lines += ["", md_inline(f.description)]
        if f.triage_rationale:
            lines += ["", f"**Impact:** {md_inline(f.triage_rationale)}"]
        if f.evidence:
            lines += ["", "**Evidence:**", "", fenced(f.evidence)]
        if f.reproduction:
            lines += ["", "**Reproduction:**", "", fenced(f.reproduction)]
        if f.remediation:
            lines += ["", f"**Remediation:** {md_inline(f.remediation)}"]
        return lines

    def _verification_lines(self, f: Finding) -> list[str]:
        if f.verification is VerificationStatus.NOT_ATTEMPTED:
            return []
        if f.verification is VerificationStatus.VERIFIED:
            label = "✓ Verified"
        elif f.verification is VerificationStatus.REFUTED:
            label = "✗ Refuted (false positive)"
        else:
            reason = f.could_not_verify_reason.value if f.could_not_verify_reason else "unknown"
            label = f"Could not verify ({reason})"
        note = f" — {md_inline(f.verification_note)}" if f.verification_note else ""
        out = ["", f"- **Verification:** {label}{note}"]
        if f.verification_evidence:
            out += ["", "**Confirming request:**", "", fenced(f.verification_evidence)]
        return out
