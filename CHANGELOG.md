# Changelog

All notable changes to this project are documented here, following
[Keep a Changelog](https://keepachangelog.com/) and [Semantic Versioning](https://semver.org/).

## [0.1.0] — Initial release

Adjudge is a verified-findings triage & report engine: point it at security-scanner output and
get back a deduplicated, correlated, triaged report where every finding is labeled
`TOOL-CONFIRMED`, `AI-INFERRED`, or `COULD-NOT-VERIFY` and traced to its source line.

### Added

- **Triage pipeline** (`adjudge triage`) — JSON-first ingestion (nuclei, SARIF/semgrep/CodeQL,
  Trivy, gitleaks, httpx) → deterministic dedup → cross-tool correlation → LLM false-positive
  triage → report. The core is analyze-first and sends no packets.
- **Verification** (`adjudge verify`) — opt-in, scope-gated, IP-pinned confirming requests
  (missing header → GET, open port → TCP connect, reflected-XSS → inert sentinel). Destructive
  classes (SQLi/RCE/SSRF/…) are permanently hard-blocked; four honest could-not-verify reasons.
- **Human review** (`adjudge review`) — override triage with machine-vs-human attribution;
  review can never fabricate a verification verdict.
- **Q&A** (`adjudge ask`) — natural-language questions over a run, grounded in the findings,
  prompt-injection-defended and budget-metered.
- **Active scan** (`adjudge scan`) — opt-in, consent + scope gated; the user picks the tools,
  never the LLM; output flows through the same ingest → triage pipeline.
- **Reports** — Markdown, JSON, SARIF, PDF, and HackerOne submission blocks, each backed by a
  reproducibility manifest (input sha256, model, cost).
- **Trust engineering** — enforced per-run cost ceiling, prompt-injection defense, a provenance
  manifest, an eval harness, and fail-loud behavior throughout (never fakes success).
- LLM-agnostic provider resolution — OpenAI, Anthropic, Gemini, OpenRouter, or any
  OpenAI-compatible endpoint; secrets referenced by env-var name, never stored in argv/config.
- `adjudge doctor` / `init` / `runs`; single config precedence chain (CLI > env > .env > default).
- Fully typed (ships `py.typed`); 152 tests; ruff + mypy clean.
