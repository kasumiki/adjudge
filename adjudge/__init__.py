"""Adjudge — a verified-findings triage & report engine.

Point Adjudge at security-scanner output; get back a report you can actually send —
every finding deduplicated, correlated across tools, triaged, optionally verified, and
labeled TOOL-CONFIRMED / AI-INFERRED / COULD-NOT-VERIFY, traceable to the exact source line.

See the project README for the full command surface and roadmap.
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
