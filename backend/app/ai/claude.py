"""Claude API provider.

Only the *interpretation* layer. The findings, the graph and every node id come from the Rust
analyzer; Claude classifies and explains them and may not add code of its own. The structural
guarantee is in `validate.py`, not in the prompt (CLAUDE.md Critical Rule 5).

The API key is read from the environment by the SDK. Nothing here holds a credential, and
nothing here is written to disk or logged.
"""

from __future__ import annotations

import json
import logging
import os

from ..schemas import SecurityGraph, StaticAnalysis, ThreatModel

log = logging.getLogger(__name__)

MODEL = os.environ.get("TF_CLAUDE_MODEL", "claude-opus-5-5")
EFFORT = os.environ.get("TF_CLAUDE_EFFORT", "high")
# The discover node reads whole files and reports what it can quote — high volume, bounded
# judgement. Measured on this corpus it matches Opus on the control pair at 1/30th the cost
# (82K-token repo: $0.0145 against ~$0.40), so it gets its own, cheaper model.
DISCOVER_MODEL = os.environ.get("TF_CLAUDE_DISCOVER_MODEL", "claude-haiku-5-5")
DISCOVER_EFFORT = os.environ.get("TF_CLAUDE_DISCOVER_EFFORT", "medium")
# A declined request stops instead of returning nothing: security analysis of deliberately
# vulnerable code is exactly the shape a `cyber` classifier may refuse.
FALLBACK_BETA = "server-side-fallback-2026-07-01"


class ClaudeError(RuntimeError):
    pass


class ClaudeClient:
    """One structured-output call. `system` is cached: the workflow reuses it across nodes."""

    def __init__(self, model: str = MODEL, effort: str = EFFORT) -> None:
        import anthropic  # imported lazily: optional dependency

        self._anthropic = anthropic
        self._client = anthropic.Anthropic()
        self.model = model
        self.effort = effort
        self.calls = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self.cache_write = 0
        self.cache_read = 0

    def ask(
        self,
        system: str,
        user: str,
        schema: dict,
        max_tokens: int = 8000,
        model: str | None = None,
        effort: str | None = None,
    ) -> dict:
        try:
            # Streamed unconditionally: the discover node sends ~95K tokens of source and asks
            # for up to 24K back, which the SDK refuses to run non-streaming.
            with self._client.beta.messages.stream(
                model=model or self.model,
                max_tokens=max_tokens,
                betas=[FALLBACK_BETA],
                fallbacks="default",
                thinking={"type": "adaptive"},
                output_config={
                    "effort": effort or self.effort,
                    "format": {"type": "json_schema", "schema": schema},
                },
                # No cache_control: measured, the output schema sits in the cache prefix, so two
                # calls that share a system prompt but ask for different JSON never hit each
                # other's cache — they only pay the 1.25x write premium. Hence the workflow is
                # two calls rather than four.
                system=system,
                messages=[{"role": "user", "content": user}],
            ) as stream:
                r = stream.get_final_message()
        except self._anthropic.APIStatusError as e:
            raise ClaudeError(f"Claude API error {e.status_code}: {e.message}") from e
        except self._anthropic.APIConnectionError as e:
            raise ClaudeError(f"Claude API unreachable: {e}") from e

        self.calls += 1
        self.input_tokens += r.usage.input_tokens
        self.output_tokens += r.usage.output_tokens
        self.cache_write += r.usage.cache_creation_input_tokens or 0
        self.cache_read += r.usage.cache_read_input_tokens or 0

        if r.stop_reason == "refusal":
            cat = getattr(r.stop_details, "category", None)
            raise ClaudeError(f"Claude declined the request (category={cat})")
        if r.stop_reason == "max_tokens":
            raise ClaudeError("Claude response hit max_tokens; output would be truncated JSON")

        text = next((b.text for b in r.content if b.type == "text"), "")
        try:
            return json.loads(text)
        except json.JSONDecodeError as e:  # structured outputs make this near-impossible
            raise ClaudeError(f"Claude returned non-JSON: {e}") from e


class ClaudeProvider:
    name = "claude"
    is_mock = False

    def threat_model(
        self, sa: StaticAnalysis, graph: SecurityGraph, source: str = ""
    ) -> ThreatModel:
        from .workflow import build_threat_model

        client = ClaudeClient()
        tm = build_threat_model(client, sa, graph, source)
        log.info(
            "claude threat model: %d calls, tokens in=%d out=%d cache_write=%d cache_read=%d",
            client.calls,
            client.input_tokens,
            client.output_tokens,
            client.cache_write,
            client.cache_read,
        )
        return tm
