# Security Policy

## Supported versions

Adjudge is in early alpha. Security fixes are applied to the `main` branch and the latest
release only.

## Reporting a vulnerability

Please report vulnerabilities **privately** — do not open a public GitHub issue.

- Use [GitHub Security Advisories](https://github.com/Kasumiki/adjudge/security/advisories/new)
  (preferred), or open a minimal private channel with the maintainer.
- Include a description, affected version/commit, and reproduction steps.

We aim to acknowledge within 48 hours and to ship a fix as soon as a verified patch is ready.

## Threat model (what is in scope)

Adjudge ingests **attacker-controlled data**: scanner output and, in active modes, target
responses. Treating that input as hostile is core to the design. In-scope concerns include:

- **Secret handling (implemented now)** — the only guarantee shipped in v0.x is
  secret-by-name resolution: config and the CLI carry the *name* of the env var holding an
  API key, never the key itself, and the key is resolved late from the environment. Any path
  that leaks an API key or ingested credential into logs, reports, or the manifest is in scope.
- **Prompt injection (v1.0 design)** — once the triage pipeline lands, the defense is
  structural: JSON-first ingestion, the LLM only ever sees sanitized structured fields, it
  classifies but never selects actions, and outputs are schema-validated. A bypass of those
  controls will be a security issue; today the pipeline is not yet built.
- **Scope escape (v1.0 active modes)** — when opt-in verification/scanning ships, a request
  sent outside the declared allowlist, or to RFC1918/loopback/link-local/cloud metadata, is a
  security issue. These modes do not exist yet.
- **Cost-control bypass (v1.0 accounting path)** — once cost accounting ships, a path that
  spends beyond the configured ceiling without accounting is in scope.

## Out of scope

- Bugs in the upstream scanners Adjudge ingests (report those to their maintainers).
- LLM hallucination/inaccuracy in general — Adjudge's verification and confidence labels are
  the *mitigation* for this; a finding labeled `could_not_verify` is working as intended, not a
  vulnerability. (A case where Adjudge asserts `verified`/`confirmed` without having actually
  confirmed it **is** in scope.)

## Responsible use

Adjudge is for authorized security work only. The analyze-first core only reads output you
already have; any active verification or scanning must target systems you own or are explicitly
authorized to test.
