"""Typed errors for Adjudge.

A core product law is *never fake success*. Every failure raises a typed error with a
clear, actionable message and a process exit code, rather than degrading into a silent
empty result. The CLI maps these to exit codes via ``error.exit_code``.
"""

from __future__ import annotations


class AdjudgeError(Exception):
    """Base class for all Adjudge errors. Carries a process exit code."""

    exit_code: int = 1


class ConfigError(AdjudgeError):
    """Configuration was invalid or could not be resolved."""

    exit_code = 2


class NoProviderConfigured(ConfigError):
    """No LLM provider/API key is configured.

    Absence of a provider is an *error*, not an empty success — the previous tool's
    silent ``MockLLM`` fallback (which returned zero findings as if the run succeeded)
    is exactly the failure mode this replaces.
    """

    exit_code = 2

    def __init__(self, message: str | None = None) -> None:
        super().__init__(
            message
            or (
                "No LLM provider is configured. Set one of OPENAI_API_KEY, "
                "ANTHROPIC_API_KEY, GEMINI_API_KEY, or OPENROUTER_API_KEY (or pass "
                "--provider/--model/--api-key-env). Run `adjudge doctor` to check your "
                "environment, or `adjudge init` to create a .env file."
            )
        )


class ProviderError(AdjudgeError):
    """An LLM provider call failed (network, auth, unsupported feature)."""

    exit_code = 3


class BudgetExceeded(AdjudgeError):
    """The per-run cost ceiling was reached; the run stops with a partial, labeled result."""

    exit_code = 4


class IngestError(AdjudgeError):
    """A scanner-output file could not be parsed by any adapter."""

    exit_code = 5


class EmptyResult(AdjudgeError):
    """Ingestion produced zero findings — surfaced loudly rather than as a clean empty report."""

    exit_code = 7


class OutOfScopeError(AdjudgeError):
    """A target fell outside the authorized scope allowlist (active modes only)."""

    exit_code = 6
