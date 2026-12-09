"""AI provider interface. Swapping mock -> Claude must not touch any caller."""

from __future__ import annotations

from typing import Protocol

from ..schemas import SecurityGraph, StaticAnalysis, ThreatModel


class AIProvider(Protocol):
    name: str
    is_mock: bool

    def threat_model(
        self, sa: StaticAnalysis, graph: SecurityGraph, source: str = ""
    ) -> ThreatModel:
        """Interpret existing analysis.

        `source` is the program source, passed only while the checkout exists. A provider may
        ignore it; one that reads it must anchor every claim in a verbatim quote, because
        `validate.py` drops the rest.
        """
        ...


def get_provider(name: str | None = None) -> AIProvider:
    """Returns the Claude provider when an API key is configured, otherwise the mock.

    No key is ever read from code or committed files — only the environment.
    """
    import os

    from .mock import MockProvider

    if (name or os.environ.get("TF_AI_PROVIDER", "mock")) == "claude" and os.environ.get(
        "ANTHROPIC_API_KEY"
    ):
        from .claude import ClaudeProvider  # imported lazily: optional dependency

        return ClaudeProvider()
    return MockProvider()
