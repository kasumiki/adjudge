# Contributing to Adjudge

Thanks for your interest! Adjudge is a verified-findings triage & report engine — see the
[README](README.md) for what it is and where it's going.

## Development setup

```bash
git clone https://github.com/Kasumiki/adjudge.git
cd adjudge
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,llm,report]"
```

Before opening a PR:

```bash
make lint        # ruff
make typecheck   # mypy
make test        # pytest
```

CI runs the same checks on Python 3.11 and 3.12; they must pass.

## Project conventions

- **Fail loud, never fake success.** Errors raise typed `AdjudgeError`s with actionable
  messages, never silent empty results. See `adjudge/errors.py`.
- **Deterministic by default.** The LLM is confined to triage, correlation, and prose; it is
  never in a control path and never sees raw tool output (only sanitized structured fields).
- **JSON-first ingestion.** Parse a tool's native machine format; do not LLM-parse prose.
- **Everything is run-scoped.** Findings, reports, and manifests are keyed by `run_id`.
- Line length 100; `ruff` enforces style and import order.

## Adding an ingestion adapter (the most common contribution)

Adapters live in `adjudge/ingestion/`. An adapter deterministically turns one tool's native
output into `Finding` objects — no LLM involved.

1. Implement the `Adapter` protocol (`sniff(path, head) -> bool`, `parse(path) -> Iterator[Finding]`).
2. Register it so `detect.py` can auto-route files to it.
3. Add a fixture under `tests/fixtures/` (a small real sample of the tool's output) and a test
   asserting the parse result. No adapter is merged without fixture coverage.

See `adjudge/ingestion/` — the `Adapter` protocol in `base.py` and the existing adapters
(`nuclei.py`, `sarif.py`, …) — for the interface and the ingestion priority order.

## Reporting security issues

Please follow [SECURITY.md](SECURITY.md) — do not open public issues for vulnerabilities.
