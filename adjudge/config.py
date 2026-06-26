"""Configuration with a single, documented precedence chain.

Precedence (highest wins): explicit CLI args > process environment > ``.env`` file >
built-in defaults. This replaces the original tool's tangle of scattered ``os.getenv``
calls plus a ``--apikey`` flag that confusingly took an env-var *name*; here the chain is
resolved in exactly one place.

Adjudge's own settings use the ``ADJUDGE_`` prefix. Provider API keys keep their
conventional names (``OPENAI_API_KEY`` etc.) so users don't have to relearn them.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Recognized provider keys, in detection priority order: (env var, provider id, default model).
PROVIDER_KEYS: tuple[tuple[str, str, str], ...] = (
    ("OPENROUTER_API_KEY", "openrouter", "anthropic/claude-3.5-sonnet"),
    ("ANTHROPIC_API_KEY", "anthropic", "claude-3-5-sonnet-latest"),
    ("OPENAI_API_KEY", "openai", "gpt-4o"),
    ("GEMINI_API_KEY", "gemini", "gemini-1.5-pro"),
)

DEFAULT_DB_PATH = Path("adjudge.db")
DEFAULT_COST_CEILING_USD = 5.0


@dataclass(frozen=True)
class Config:
    """Resolved, immutable run configuration."""

    provider: str | None = None
    model: str | None = None
    # Name of the env var holding the API key (the secret never lives in argv/config).
    api_key_env: str | None = None
    base_url: str | None = None
    cost_ceiling_usd: float = DEFAULT_COST_CEILING_USD
    db_path: Path = DEFAULT_DB_PATH
    verify_mode: str = "off"  # off | passive | active
    scope: tuple[str, ...] = field(default_factory=tuple)
    rate_limit_rps: float = 2.0

    @classmethod
    def resolve(
        cls,
        cli: Mapping[str, Any] | None = None,
        env: Mapping[str, str] | None = None,
        *,
        load_dotenv: bool = True,
    ) -> Config:
        """Resolve config from CLI args, environment, and ``.env`` (CLI > env > .env > default)."""
        cli = {k: v for k, v in (cli or {}).items() if v is not None}
        if env is None:
            if load_dotenv:
                _load_dotenv()
            env = os.environ

        def pick(cli_key: str, env_key: str, default: Any = None) -> Any:
            if cli_key in cli:
                return cli[cli_key]
            if env.get(env_key):
                return env[env_key]
            return default

        provider = pick("provider", "ADJUDGE_PROVIDER")
        model = pick("model", "ADJUDGE_MODEL")
        api_key_env = pick("api_key_env", "ADJUDGE_API_KEY_ENV")
        base_url = pick("base_url", "ADJUDGE_BASE_URL")

        ceiling = pick("cost_ceiling_usd", "ADJUDGE_COST_CEILING_USD", DEFAULT_COST_CEILING_USD)
        db_path = pick("db_path", "ADJUDGE_DB_PATH", DEFAULT_DB_PATH)
        verify_mode = pick("verify_mode", "ADJUDGE_VERIFY_MODE", "off")
        rate = pick("rate_limit_rps", "ADJUDGE_RATE_LIMIT_RPS", 2.0)

        scope_raw = pick("scope", "ADJUDGE_SCOPE", ())
        scope = _as_tuple(scope_raw)

        return cls(
            provider=provider,
            model=model,
            api_key_env=api_key_env,
            base_url=base_url,
            cost_ceiling_usd=float(ceiling),
            db_path=Path(db_path),
            verify_mode=str(verify_mode),
            scope=scope,
            rate_limit_rps=float(rate),
        )


def _as_tuple(value: Any) -> tuple[str, ...]:
    if not value:
        return ()
    if isinstance(value, str):
        return tuple(s.strip() for s in value.split(",") if s.strip())
    return tuple(str(v) for v in value)


def _load_dotenv() -> None:
    """Best-effort: load a .env from the current working directory (upward) into os.environ.

    Uses ``usecwd=True`` so discovery is relative to where the user runs the CLI, not to this
    module's install location; never overrides already-set process env vars.
    """
    try:
        from dotenv import find_dotenv, load_dotenv
    except ImportError:  # python-dotenv is a base dependency, but stay resilient.
        return
    load_dotenv(find_dotenv(usecwd=True), override=False)
