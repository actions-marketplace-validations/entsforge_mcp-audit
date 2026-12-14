# Changelog

All notable changes to `mcp-audit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-15

### Added
- Multi-client MCP configuration discovery supporting Claude Code, Claude Desktop, Cursor, VS Code (JSONC), OpenAI Codex CLI (`config.toml`), Windsurf, Gemini CLI, and Antigravity.
- Static security and hygiene audit rules (`MA001`–`MA010`) with automatic secret redaction.
- Live JSON-RPC 2.0 MCP prober (`probe` and `scan --probe`) supporting stdio (NDJSON and `Content-Length` framing) and Streamable HTTP/SSE transports.
- Runtime rules (`MA101`–`MA105`) for tool-poisoning prompt-injection detection, per-server and total schema token-budget estimation, excessive tool counts, and startup latency.
- Terminal table, JSON, GitHub-flavored Markdown, and SARIF 2.1.0 output formatters.
- Policy configuration via `.mcp-audit.toml` and CI exit-code controls (`--fail-on`).
