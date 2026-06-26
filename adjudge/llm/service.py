"""LLM provider resolution and client construction.

Two responsibilities, deliberately separated:

* ``resolve_provider`` — pure, dependency-free, *fail-loud*. It decides which provider and
  model to use from config + environment and raises :class:`NoProviderConfigured` when
  nothing is set. This is the fix for the original tool's silent ``MockLLM`` default, which
  turned a missing API key into a fake empty-but-successful run.
* ``build_llm`` — lazily imports LangChain and constructs the chat client for a resolved
  spec. The heavy ``langchain*`` packages are an optional ``[llm]`` extra, imported only
  when an LLM call is actually needed, so the base install stays light.

A mock client exists only behind an explicit ``provider="mock"`` and prints a loud warning —
it is never the default.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from adjudge.config import PROVIDER_KEYS, Config
from adjudge.errors import NoProviderConfigured, ProviderError

logger = logging.getLogger("adjudge.llm")

_DEFAULT_MODELS = {prov: model for _key, prov, model in PROVIDER_KEYS}
_CONVENTIONAL_KEY = {prov: env_key for env_key, prov, _model in PROVIDER_KEYS}

# Providers that must have an API key to work (a custom http endpoint or mock may not).
_KEY_REQUIRED = frozenset({"openai", "anthropic", "openrouter", "gemini", "litellm"})


@dataclass(frozen=True)
class ProviderSpec:
    """A fully resolved provider/model selection.

    ``api_key`` is marked ``repr=False`` so the secret never renders in tracebacks, logs,
    or debugger/cache introspection. It still participates in equality/hashing so distinct
    keys do not collide in the ``build_llm`` cache.
    """

    provider: str  # openai | anthropic | gemini | openrouter | litellm | http | mock
    model: str
    api_key: str | None = field(default=None, repr=False)
    base_url: str | None = None


def resolve_provider(config: Config, env: Mapping[str, str] | None = None) -> ProviderSpec:
    """Resolve the provider/model to use, or raise NoProviderConfigured (fail-loud).

    Resolution order:
      1. An explicit ``config.provider`` (a name like ``openai``/``anthropic``, or a full
         ``http(s)://`` base URL treated as an OpenAI-compatible endpoint).
      2. Auto-detection from the first recognized provider API key present in the env.
      3. Otherwise: raise — a missing provider is an error, not an empty success.
    """
    env = env if env is not None else os.environ

    if config.provider:
        return _resolve_explicit(config, env)

    for env_key, provider, default_model in PROVIDER_KEYS:
        if env.get(env_key):
            return ProviderSpec(
                provider=provider,
                model=config.model or default_model,
                api_key=env[env_key],
                base_url=config.base_url,
            )

    raise NoProviderConfigured()


def _resolve_explicit(config: Config, env: Mapping[str, str]) -> ProviderSpec:
    raw = str(config.provider).strip()
    provider = raw.lower()
    # An env var that is set but empty counts as unset (truthy check, not "is None").
    api_key = (env.get(config.api_key_env) or None) if config.api_key_env else None

    if provider == "mock":
        return ProviderSpec(provider="mock", model=config.model or "mock", api_key=None)

    if provider.startswith("http://") or provider.startswith("https://"):
        # A bare URL is an OpenAI-compatible endpoint (a key may be optional for local servers).
        if not config.model:
            raise NoProviderConfigured(
                "A custom --provider URL also requires --model (the model string to send)."
            )
        return ProviderSpec(provider="http", model=config.model, api_key=api_key, base_url=raw)

    # Named provider: fall back to its conventional env var if no explicit key was found.
    if not api_key:
        conventional = _CONVENTIONAL_KEY.get(provider)
        if conventional and env.get(conventional):
            api_key = env[conventional]

    model = config.model or _DEFAULT_MODELS.get(provider)
    if not model:
        raise NoProviderConfigured(
            f"Provider '{provider}' needs an explicit --model (no built-in default)."
        )

    # Fail loud: a key-requiring provider with no usable key is an error, not a half-ready
    # state that makes `doctor` report READY while the client would later fail.
    if provider in _KEY_REQUIRED and not api_key:
        expected = _CONVENTIONAL_KEY.get(provider, "the provider API key")
        raise NoProviderConfigured(
            f"Provider '{provider}' has no API key. Set {expected} (or --api-key-env)."
        )

    return ProviderSpec(provider=provider, model=model, api_key=api_key, base_url=config.base_url)


@lru_cache(maxsize=8)
def build_llm(spec: ProviderSpec) -> Any:
    """Construct (and cache) a LangChain chat client for a resolved spec.

    Lazily imports the optional ``[llm]`` dependencies; raises ProviderError with an
    install hint if they are missing.
    """
    if spec.provider == "mock":
        logger.warning("Using the MOCK LLM provider — responses are canned, not real.")
        return _MockChatModel()

    try:
        return _construct(spec)
    except ImportError as exc:  # missing optional extra
        raise ProviderError(
            "LLM provider libraries are not installed. Install the extra: "
            "`pip install 'adjudge[llm]'`."
        ) from exc


def get_llm(config: Config, env: Mapping[str, str] | None = None) -> Any:
    """Convenience: resolve the provider from config/env and build the (cached) client."""
    return build_llm(resolve_provider(config, env))


def _construct(spec: ProviderSpec) -> Any:
    temperature = 0
    if spec.provider in ("openai", "http", "openrouter"):
        from langchain_openai import ChatOpenAI

        base_url = spec.base_url
        if spec.provider == "openrouter":
            base_url = "https://openrouter.ai/api/v1"
        return ChatOpenAI(
            model=spec.model, temperature=temperature, api_key=spec.api_key, base_url=base_url
        )
    if spec.provider == "anthropic":
        from langchain_anthropic import ChatAnthropic

        return ChatAnthropic(model_name=spec.model, temperature=temperature, api_key=spec.api_key)
    if spec.provider == "gemini":
        from langchain_google_genai import ChatGoogleGenerativeAI

        return ChatGoogleGenerativeAI(
            model=spec.model, temperature=temperature, google_api_key=spec.api_key
        )
    if spec.provider == "litellm":
        from langchain_community.chat_models import ChatLiteLLM

        return ChatLiteLLM(model=spec.model, temperature=temperature, api_key=spec.api_key)

    # Any other provider id: defer to LangChain's generic initializer.
    from langchain.chat_models import init_chat_model

    return init_chat_model(spec.model, model_provider=spec.provider, temperature=temperature)


class _MockChatModel:
    """A deliberately inert chat model, available only via provider='mock'."""

    def invoke(self, *_args: Any, **_kwargs: Any) -> Any:  # pragma: no cover - trivial
        raise ProviderError(
            "The mock provider cannot answer real prompts. Configure a real provider."
        )
