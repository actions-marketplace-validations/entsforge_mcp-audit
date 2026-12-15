"""Zero-dependency token budget estimator for MCP tool schemas."""

from __future__ import annotations

import json
import re
from typing import Any

# Regex splitting text into BPE-like chunks: words, numbers, CJK chars, punctuation runs
_TOKEN_CHUNK_RE = re.compile(
    r"[\u3000-\u9fff\uac00-\ud7af]|"  # CJK / Hangul characters
    r"[A-Za-z_][A-Za-z0-9_]*|"  # Identifiers / words
    r"[0-9]+|"  # Numbers
    r"\s+|"  # Whitespace
    r"[^\sA-Za-z0-9_\u3000-\u9fff\uac00-\ud7af]"  # Punctuation / symbols
)


def estimate_text_tokens(text: str) -> int:
    """Estimate BPE token count for arbitrary text without external tokenizers.

    Calibrated against cl100k_base / o200k_base on JSON tool schemas and English/CJK prose.
    """
    if not text:
        return 0

    tokens = 0.0
    for match in _TOKEN_CHUNK_RE.finditer(text):
        chunk = match.group(0)
        if chunk.isspace():
            # Whitespace usually merges into adjacent tokens unless long/newlines
            tokens += 0.25 if len(chunk) <= 2 else len(chunk) / 4.0
        elif len(chunk) == 1 and ord(chunk) >= 0x3000:
            # CJK / Hangul characters average ~1.3 tokens in English-centric BPE
            tokens += 1.3
        elif chunk.isdigit():
            # Digits pack ~2-3 per token
            tokens += max(1.0, len(chunk) / 2.5)
        elif chunk[0].isalpha() or chunk[0] == "_":
            # Common short words are 1 token; snake_case / camelCase / long words split
            if len(chunk) <= 5:
                tokens += 1.0
            else:
                parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z]|$)|[0-9]+", chunk)
                if len(parts) > 1:
                    tokens += sum(max(1.0, len(p) / 5.5) for p in parts)
                else:
                    tokens += max(1.0, len(chunk) / 4.8)
        else:
            # JSON syntax punctuation: ~0.65 tokens on average after BPE merges (e.g. `": "`, `",`)
            tokens += 0.65

    return max(1, round(tokens))


def estimate_tool_schema_tokens(
    name: str,
    description: str,
    input_schema: dict[str, Any] | None = None,
) -> int:
    """Estimate the prompt token footprint of a single MCP tool definition."""
    payload = {
        "name": name,
        "description": description or "",
        "inputSchema": input_schema or {"type": "object", "properties": {}},
    }
    serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    # Add small wrapper overhead for function-calling schema framing
    return estimate_text_tokens(serialized) + 12


def context_window_percent(tokens: int, context_window: int = 128_000) -> float:
    """Return percentage of a context window consumed by `tokens`."""
    if context_window <= 0:
        return 0.0
    return (tokens / context_window) * 100.0


def render_share_bar(share_pct: float, *, width: int = 20) -> str:
    """Render an ASCII proportion bar safe across all terminal encodings."""
    clamped = max(0.0, min(100.0, share_pct))
    filled = round((clamped / 100.0) * width)
    if clamped > 0.0 and filled == 0:
        filled = 1
    return "[" + ("#" * filled) + ("-" * (width - filled)) + "]"


def build_token_profile(
    probes: list[Any],
    *,
    context_window: int = 128_000,
) -> dict[str, Any]:
    """Compute per-server MCP token share and exact savings if each server is disabled."""
    ok_probes = [p for p in probes if getattr(p, "ok", False)]
    total_tokens = sum(int(getattr(p, "total_schema_tokens", 0)) for p in ok_probes)
    total_ctx_pct = round(context_window_percent(total_tokens, context_window), 2)

    ranked = sorted(
        ok_probes,
        key=lambda p: (-int(getattr(p, "total_schema_tokens", 0)), str(getattr(p, "server_name", "")).lower()),
    )
    servers: list[dict[str, Any]] = []
    for p in ranked:
        tokens = int(getattr(p, "total_schema_tokens", 0))
        share = (tokens / total_tokens * 100.0) if total_tokens > 0 else 0.0
        ctx_pct = context_window_percent(tokens, context_window)
        servers.append(
            {
                "server_name": str(getattr(p, "server_name", "")),
                "tool_count": len(getattr(p, "tools", [])),
                "tokens": tokens,
                "mcp_share_pct": round(share, 1),
                "context_pct": round(ctx_pct, 2),
                "savings_if_disabled": {
                    "tokens": tokens,
                    "mcp_overhead_reduction_pct": round(share, 1),
                    "context_window_freed_pct": round(ctx_pct, 2),
                    "remaining_mcp_tokens": max(0, total_tokens - tokens),
                },
            }
        )

    return {
        "context_window": context_window,
        "probed_ok_servers": len(ok_probes),
        "total_schema_tokens": total_tokens,
        "total_context_pct": total_ctx_pct,
        "servers": servers,
    }
