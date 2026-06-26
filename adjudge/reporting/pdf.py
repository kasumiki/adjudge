"""PDF report renderer (client-grade). Lazily imports the optional ``[report]`` extra."""

from __future__ import annotations

from pathlib import Path

from adjudge.models import Finding, RunManifest
from adjudge.reporting.base import categorize, confidence_label, severity_counts

_SEVERITY_COLOR = {
    "critical": (192, 0, 0),
    "high": (224, 96, 0),
    "medium": (200, 150, 0),
    "low": (0, 130, 160),
    "info": (110, 110, 110),
}


class PdfRenderer:
    ext = "pdf"

    def render(self, manifest: RunManifest, findings: list[Finding], out: Path) -> None:
        try:
            from fpdf import FPDF
        except ImportError as exc:  # pragma: no cover
            raise ImportError(
                "PDF output needs the report extra: `pip install 'adjudge[report]'`."
            ) from exc

        reported, needs_review, _fp = categorize(findings)
        pdf = FPDF()
        pdf.set_auto_page_break(auto=True, margin=15)
        pdf.add_page()

        pdf.set_font("helvetica", "B", 16)
        pdf.cell(0, 10, "Adjudge Triage Report", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("helvetica", "", 9)
        when = manifest.finished_at or manifest.started_at
        meta = (
            f"Run {manifest.run_id}  |  {when.isoformat() if when else 'n/a'}  |  "
            f"model {manifest.model or 'n/a'}  |  ~${manifest.cost_usd:.4f} "
            f"({manifest.usage_source})"
        )
        pdf.multi_cell(0, 5, _ascii(meta), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2)

        pdf.set_font("helvetica", "B", 11)
        pdf.cell(0, 7, "Summary (all findings)", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("helvetica", "", 10)
        counts = severity_counts(findings)
        pdf.multi_cell(
            0, 5, _ascii(" | ".join(f"{s.value}: {n}" for s, n in counts.items())),
            new_x="LMARGIN", new_y="NEXT",
        )
        pdf.ln(2)

        self._section(pdf, f"Findings ({len(reported)})", reported)
        if needs_review:
            self._section(pdf, f"Needs review ({len(needs_review)})", needs_review)

        pdf.output(str(out))

    def _section(self, pdf, title: str, findings: list[Finding]) -> None:
        pdf.set_font("helvetica", "B", 13)
        pdf.ln(2)
        pdf.cell(0, 8, _ascii(title), new_x="LMARGIN", new_y="NEXT")
        for i, f in enumerate(findings, 1):
            pdf.set_font("helvetica", "B", 11)
            pdf.multi_cell(0, 6, _ascii(f"{i}. {f.title}"), new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("helvetica", "B", 9)
            pdf.set_text_color(*_SEVERITY_COLOR.get(f.severity.value, (0, 0, 0)))
            badge = f"{f.severity.value} | conf {f.confidence}/10 | {confidence_label(f)}"
            pdf.cell(0, 5, _ascii(badge), new_x="LMARGIN", new_y="NEXT")
            pdf.set_text_color(0, 0, 0)
            pdf.set_font("helvetica", "", 9)
            target = f"Target: {f.target}" + (f"  {f.location}" if f.location else "")
            pdf.multi_cell(0, 5, _ascii(target), new_x="LMARGIN", new_y="NEXT")
            if f.description:
                pdf.multi_cell(0, 5, _ascii(f.description), new_x="LMARGIN", new_y="NEXT")
            if f.verification_evidence:
                pdf.set_font("courier", "", 8)
                pdf.multi_cell(0, 4, _ascii(f.verification_evidence), new_x="LMARGIN", new_y="NEXT")
                pdf.set_font("helvetica", "", 9)
            pdf.ln(2)


def _ascii(text: str) -> str:
    """fpdf core fonts are latin-1; drop characters they cannot encode."""
    return text.encode("latin-1", "replace").decode("latin-1")
