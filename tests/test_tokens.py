"""Tests for token budget estimator."""

from __future__ import annotations

from pathlib import Path

from mcp_audit.models import ProbeResult, ToolInfo
from mcp_audit.tokens import (
    build_token_profile,
    context_window_percent,
    count_anthropic_tool_tokens,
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


def test_estimator_calibration_against_tiktoken_reference_schemas() -> None:
    """Verify zero-dependency estimator stays within +/-15% of verified cl100k_base/o200k_base counts."""
    # Reference schemas with ground-truth token counts measured via tiktoken (o200k_base + 12 framing)
    samples = [
        (
            "get_current_time",
            "Get current time in a specific timezone.",
            {
                "type": "object",
                "properties": {
                    "timezone": {
                        "type": "string",
                        "description": "IANA timezone name (e.g., 'America/New_York', 'Europe/London').",
                    }
                },
                "required": ["timezone"],
            },
            68,
        ),
        (
            "search_documentation",
            "Search official cloud documentation with optional service filter, topic tags, and maximum result limit.",
            {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Search query keywords or phrase."},
                    "service": {"type": "string", "description": "Optional service identifier (e.g., s3, lambda)."},
                    "limit": {"type": "integer", "default": 10, "minimum": 1, "maximum": 50},
                },
                "required": ["query"],
            },
            106,
        ),
    ]
    for name, desc, schema, ref_o200k in samples:
        est = estimate_tool_schema_tokens(name, desc, schema)
        rel_err = abs(est - ref_o200k) / ref_o200k
        assert rel_err <= 0.15, f"{name}: est={est} vs ref={ref_o200k} ({rel_err:.1%})"


def test_count_anthropic_tool_tokens_marginal_math(monkeypatch) -> None:
    """Verify --exact helper subtracts base message tokens cleanly without external network calls."""
    calls: list[dict] = []

    def _fake_post(payload: dict, *, api_key: str, timeout: float = 10.0) -> int:
        assert api_key == "sk-ant-test-key"
        calls.append(payload)
        return 10 if "tools" not in payload else 540

    monkeypatch.setattr("mcp_audit.tokens._post_anthropic_count_tokens", _fake_post)
    tools = [ToolInfo(name="fetch", description="Fetch URL", input_schema={"type": "object"})]
    marginal, base = count_anthropic_tool_tokens(tools, api_key="sk-ant-test-key")
    assert base == 10
    assert marginal == 530
    assert len(calls) == 2

    # Reusing base_input_tokens avoids a redundant baseline API call
    marginal2, base2 = count_anthropic_tool_tokens(tools, api_key="sk-ant-test-key", base_input_tokens=base)
    assert base2 == 10
    assert marginal2 == 530
    assert len(calls) == 3
