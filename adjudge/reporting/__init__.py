"""Report renderers. Each builds strictly from one run's manifest + findings."""

from pathlib import Path

from adjudge.models import Finding, RunManifest
from adjudge.reporting.base import Renderer, confidence_label
from adjudge.reporting.h1 import HackerOneRenderer
from adjudge.reporting.json_report import JsonRenderer
from adjudge.reporting.markdown import MarkdownRenderer
from adjudge.reporting.pdf import PdfRenderer
from adjudge.reporting.sarif_out import SarifRenderer

RENDERERS: dict[str, Renderer] = {
    "md": MarkdownRenderer(),
    "json": JsonRenderer(),
    "sarif": SarifRenderer(),
    "h1": HackerOneRenderer(),
    "pdf": PdfRenderer(),
}

__all__ = [
    "Renderer",
    "MarkdownRenderer",
    "JsonRenderer",
    "SarifRenderer",
    "HackerOneRenderer",
    "PdfRenderer",
    "RENDERERS",
    "confidence_label",
    "render_report",
]


def render_report(
    manifest: RunManifest, findings: list[Finding], out: Path, fmt: str | None = None
) -> None:
    """Render to ``out``, choosing the renderer by ``fmt`` or the file extension."""
    fmt = (fmt or out.suffix.lstrip(".")).lower()
    renderer = RENDERERS.get(fmt)
    if renderer is None:
        raise ValueError(f"Unknown report format '{fmt}'. Known: {', '.join(RENDERERS)}.")
    renderer.render(manifest, findings, out)
