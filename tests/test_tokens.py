"""Tests for token budget estimator."""

from __future__ import annotations

from pathlib import Path

from mcp_audit.models import ProbeResult, ToolInfo
from mcp_audit.tokens import (
    build_token_profile,
    context_window_percent,
    estimate_text_tokens,
    estimate_tool_schema_tokens,
    render_share_bar,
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


def test_build_token_profile_and_share_bar() -> None:
    probes = [
        ProbeResult(
            server_name="small",
            source_file=Path(".mcp.json"),
            transport="stdio",
            ok=True,
            latency_ms=100.0,
            tools=[ToolInfo(name="ping", description="Ping", estimated_tokens=500)],
            total_schema_tokens=500,
        ),
        ProbeResult(
            server_name="heavy",
            source_file=Path(".mcp.json"),
            transport="stdio",
            ok=True,
            latency_ms=200.0,
            tools=[ToolInfo(name="search", description="Search", estimated_tokens=4500)],
            total_schema_tokens=4500,
        ),
        ProbeResult(
            server_name="broken",
            source_file=Path(".mcp.json"),
            transport="stdio",
            ok=False,
            latency_ms=50.0,
            error="crashed",
        ),
    ]
    profile = build_token_profile(probes, context_window=100_000)
    assert profile["total_schema_tokens"] == 5000
    assert profile["probed_ok_servers"] == 2
    assert profile["total_context_pct"] == 5.0
    assert [s["server_name"] for s in profile["servers"]] == ["heavy", "small"]
    assert profile["servers"][0]["mcp_share_pct"] == 90.0
    assert profile["servers"][0]["savings_if_disabled"] == {
        "tokens": 4500,
        "mcp_overhead_reduction_pct": 90.0,
        "context_window_freed_pct": 4.5,
        "remaining_mcp_tokens": 500,
    }
    assert render_share_bar(90.0, width=20) == "[##################--]"
    assert render_share_bar(0.5, width=20) == "[#-------------------]"
    assert render_share_bar(0.0, width=20) == "[--------------------]"
