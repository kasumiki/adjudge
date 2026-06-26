"""Provider resolution must be fail-loud — a missing provider is an error, not a mock."""

import sys
import types

import pytest

from adjudge.config import Config
from adjudge.errors import NoProviderConfigured
from adjudge.llm.service import ProviderSpec, build_llm, resolve_provider


def test_no_provider_raises():
    cfg = Config.resolve(cli={}, env={}, load_dotenv=False)
    with pytest.raises(NoProviderConfigured):
        resolve_provider(cfg, env={})


def test_autodetect_from_env_key():
    cfg = Config.resolve(cli={}, env={}, load_dotenv=False)
    spec = resolve_provider(cfg, env={"OPENAI_API_KEY": "sk-test"})
    assert spec.provider == "openai"
    assert spec.api_key == "sk-test"
    assert spec.model  # a default model was chosen


def test_openrouter_has_priority_over_openai():
    cfg = Config.resolve(cli={}, env={}, load_dotenv=False)
    spec = resolve_provider(cfg, env={"OPENROUTER_API_KEY": "k1", "OPENAI_API_KEY": "k2"})
    assert spec.provider == "openrouter"


def test_explicit_http_provider_requires_model():
    cfg = Config.resolve(cli={"provider": "https://api.example.com/v1"}, env={}, load_dotenv=False)
    with pytest.raises(NoProviderConfigured):
        resolve_provider(cfg, env={})


def test_explicit_http_provider_with_model():
    cfg = Config.resolve(
        cli={"provider": "https://api.example.com/v1", "model": "x/y", "api_key_env": "MY_KEY"},
        env={},
        load_dotenv=False,
    )
    spec = resolve_provider(cfg, env={"MY_KEY": "secret"})
    assert spec.provider == "http"
    assert spec.base_url == "https://api.example.com/v1"
    assert spec.api_key == "secret"


def test_mock_provider_is_explicit_only():
    cfg = Config.resolve(cli={"provider": "mock"}, env={}, load_dotenv=False)
    spec = resolve_provider(cfg, env={})
    assert spec.provider == "mock"


def test_empty_api_key_env_falls_back_to_conventional_key():
    # An explicitly named env var that exists but is empty must not defeat the fallback.
    cfg = Config.resolve(
        cli={"provider": "openai", "api_key_env": "EMPTY_VAR"}, env={}, load_dotenv=False
    )
    spec = resolve_provider(cfg, env={"EMPTY_VAR": "", "OPENAI_API_KEY": "sk-conv"})
    assert spec.api_key == "sk-conv"


def test_named_provider_without_key_raises():
    cfg = Config.resolve(cli={"provider": "anthropic"}, env={}, load_dotenv=False)
    with pytest.raises(NoProviderConfigured):
        resolve_provider(cfg, env={})


def test_gemini_autodetect_carries_key():
    cfg = Config.resolve(cli={}, env={}, load_dotenv=False)
    spec = resolve_provider(cfg, env={"GEMINI_API_KEY": "g-key"})
    assert spec.provider == "gemini"
    assert spec.api_key == "g-key"


def test_provider_spec_repr_masks_key():
    spec = ProviderSpec(provider="openai", model="gpt-4o", api_key="sk-secret")
    assert "sk-secret" not in repr(spec)


def test_construct_gemini_forwards_key(monkeypatch):
    captured: dict = {}

    fake = types.ModuleType("langchain_google_genai")

    class ChatGoogleGenerativeAI:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    fake.ChatGoogleGenerativeAI = ChatGoogleGenerativeAI
    monkeypatch.setitem(sys.modules, "langchain_google_genai", fake)

    build_llm.cache_clear()
    build_llm(ProviderSpec(provider="gemini", model="gemini-1.5-pro", api_key="g-key"))
    build_llm.cache_clear()
    assert captured.get("google_api_key") == "g-key"
