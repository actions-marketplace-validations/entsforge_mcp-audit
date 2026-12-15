"""Zero-dependency token budget estimator for MCP tool schemas."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Any

ANTHROPIC_COUNT_TOKENS_URL = "https://api.anthropic.com/v1/messages/count_tokens"
DEFAULT_EXACT_MODEL = "claude-sonnet-4-20250514"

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

    Calibrated against cl100k_base and o200k_base across 114 real MCP tool schemas
    (see `tests/test_tokens.py` and `docs/BENCHMARK.md` for measured error rates).
    """
    if not text:
        return 0

    tokens = 0.0
    for match in _TOKEN_CHUNK_RE.finditer(text):
        chunk = match.group(0)
        if chunk.isspace():
            # Single spaces merge into the following BPE token; newlines/indentation add tokens
            if chunk == " ":
                tokens += 0.05
            elif "\n" in chunk:
                tokens += chunk.count("\n") * 0.75 + max(0.0, (len(chunk) - chunk.count("\n")) / 4.0)
            else:
                tokens += len(chunk) / 4.0
        elif len(chunk) == 1 and ord(chunk) >= 0x3000:
            # CJK / Hangul characters average ~0.85 tokens in o200k_base and ~1.15 in cl100k_base
            tokens += 0.95
        elif chunk.isdigit():
            # Digits pack ~2.5-3 per token
            tokens += max(1.0, len(chunk) / 2.8)
        elif chunk[0].isalpha() or chunk[0] == "_":
            # Common JSON/English words (<= 9 chars like `description`, `properties`) are ~1 token
            if len(chunk) <= 9 and "_" not in chunk and not re.search(r"[a-z][A-Z]", chunk):
                tokens += 1.0
            else:
                parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z]|$)|[0-9]+", chunk)
                if len(parts) > 1:
                    # Underscore/camelCase pieces average ~0.85-1.0 tokens per subword
                    tokens += sum(max(0.85, len(p) / 6.5) for p in parts)
                else:
                    tokens += max(1.0, len(chunk) / 6.2)
        else:
            # JSON syntax punctuation (`":"`, `","`, `{"`, `"}`) merges heavily in BPE
            tokens += 0.42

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


def render_share_bar(share_pct: float, *, width: int = 20, unicode: bool = False) -> str:
    """Render a proportion bar (Unicode block gauge or ASCII fallback)."""
    clamped = max(0.0, min(100.0, share_pct))
    filled = round((clamped / 100.0) * width)
    if clamped > 0.0 and filled == 0:
        filled = 1
    if unicode:
        return ("█" * filled) + ("░" * (width - filled))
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


def _post_anthropic_count_tokens(
    payload: dict[str, Any],
    *,
    api_key: str,
    timeout: float = 10.0,
) -> int:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        ANTHROPIC_COUNT_TOKENS_URL,
        data=body,
        headers={
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:200]
        raise RuntimeError(f"Anthropic count_tokens HTTP {exc.code}: {detail}") from exc
    except Exception as exc:
        raise RuntimeError(f"Anthropic count_tokens request failed: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("input_tokens"), int):
        raise RuntimeError(f"Unexpected count_tokens response: {data!r}")
    return int(data["input_tokens"])


def count_anthropic_tool_tokens(
    tools: list[Any],
    *,
    api_key: str,
    model: str = DEFAULT_EXACT_MODEL,
    timeout: float = 10.0,
    base_input_tokens: int | None = None,
) -> tuple[int, int]:
    """Measure exact marginal Claude input tokens for `tools` via Anthropic's count_tokens API.

    Note: Opt-in only (`--exact`). Sends serialized tool definitions to `api.anthropic.com`.
    Returns `(tool_schema_tokens, base_input_tokens)` so callers can reuse `base_input_tokens`.
    """
    if not tools:
        return 0, base_input_tokens or 0

    base_payload: dict[str, Any] = {
        "model": model,
        "messages": [{"role": "user", "content": "."}],
    }
    if base_input_tokens is None:
        base_input_tokens = _post_anthropic_count_tokens(base_payload, api_key=api_key, timeout=timeout)

    anthropic_tools = [
        {
            "name": str(getattr(t, "name", "")),
            "description": str(getattr(t, "description", "") or ""),
            "input_schema": getattr(t, "input_schema", None) or {"type": "object", "properties": {}},
        }
        for t in tools
    ]
    with_tools_payload = {**base_payload, "tools": anthropic_tools}
    total_with_tools = _post_anthropic_count_tokens(with_tools_payload, api_key=api_key, timeout=timeout)
    return max(0, total_with_tools - base_input_tokens), base_input_tokens


def load_tiktoken_encoding(encoding_name: str = "o200k_base") -> Any:
    """Import optional `tiktoken` dependency and return the requested encoding."""
    try:
        import tiktoken  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            f"--tokenizer {encoding_name} requires the optional `tiktoken` package. "
            "Install it with `pip install 'mcp-audit-kit[tiktoken]'` or run via "
            "`uvx --with tiktoken mcp-audit-kit probe --tokenizer o200k_base`."
        ) from exc
    try:
        return tiktoken.get_encoding(encoding_name)
    except Exception as exc:
        raise RuntimeError(f"Unknown tiktoken encoding `{encoding_name}`: {exc}") from exc


def count_tiktoken_tool_tokens(
    tools: list[Any],
    *,
    encoding_obj: Any,
) -> tuple[int, list[int]]:
    """Measure exact offline BPE token counts for each tool using a loaded tiktoken encoding."""
    per_tool: list[int] = []
    for t in tools:
        payload = {
            "name": str(getattr(t, "name", "")),
            "description": str(getattr(t, "description", "") or ""),
            "inputSchema": getattr(t, "input_schema", None) or {"type": "object", "properties": {}},
        }
        serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        per_tool.append(len(encoding_obj.encode(serialized)) + 12)
    return sum(per_tool), per_tool
