"""LLM access: fail-loud provider resolution and a cached, lazy-loaded client factory."""

from adjudge.llm.service import ProviderSpec, build_llm, get_llm, resolve_provider

__all__ = ["ProviderSpec", "resolve_provider", "build_llm", "get_llm"]
