"""Tests for token budget estimator."""

from __future__ import annotations

from mcp_audit.tokens import (
    context_window_percent,
    estimate_text_tokens,
    estimate_tool_schema_tokens,
)


def test_estimate_text_tokens_basic() -> None:
    assert estimate_text_tokens("") == 0
    short = estimate_text_tokens("hello world")
    long = estimate_text_tokens("hello world " * 50)
    assert 1 <= short <= 5
    assert long > short * 20


def test_estimate_tool_schema_tokens_scales_with_complexity() -> None:
    small = estimate_tool_schema_tokens("ping", "Health check", {"type": "object", "properties": {}})
    large = estimate_tool_schema_tokens(
        "run_sql_query",
        "Execute a parameterized SQL query against the analytics warehouse with pagination.",
        {
            "type": "object",
            "properties": {
                "sql": {"type": "string", "description": "SQL query text"},
                "params": {"type": "array", "items": {"type": "string"}},
                "timeout_ms": {"type": "integer", "default": 5000},
            },
            "required": ["sql"],
        },
    )
    assert large > small * 2


def test_context_window_percent() -> None:
    assert round(context_window_percent(12_800, 128_000), 2) == 10.0
    assert context_window_percent(100, 0) == 0.0
