# Changelog

All notable changes to `mcp-audit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.2] - 2026-12-15

### Added
- `probe --dry-run` (and `scan --probe --dry-run`) to preview exact stdio commands and HTTP endpoints before executing any MCP server process.
- Expanded `MA101` tool-poisoning detection for covert invisible Unicode / tag-character smuggling (`U+200B–U+200D`, bidi overrides, `U+E0000–U+E007F`), suspicious HTML comment directives, and cross-tool hijacking phrases.
- Dedicated false-positive regression test suite (`tests/test_false_positives.py`) covering benign MCP configs and tool descriptions.

### Changed
- Added explicit `probe` execution security warning and **Scope & Limitations** section in `README.md` and `README.ko.md` clarifying static vs. runtime trade-offs, heuristic boundaries, and configurable defaults.

## [0.2.1] - 2026-12-15

### Added
- Compact summary-only table output via `-q` / `--quiet` on `scan` and `probe` (#6, #9 by @Furox-Art).

### Changed
- Updated `README.md` and `README.ko.md` with hero banner, horizontal architecture blueprint, plain-language overview, and PyPI-compatible absolute image URLs.

## [0.2.0] - 2026-12-15

### Added
- **Rule `MA011`**: Detect risky Docker and Podman MCP server flags (`--privileged`, `--network=host`, `--pid=host`, `--ipc=host`, `--cap-add=ALL/SYS_ADMIN`, `/var/run/docker.sock` mounts, and host root bind mounts). Closes #2.
- **Additional client discovery**: Support **Zed** (`context_servers` including nested `command.path` objects), **Continue.dev** (list-based `mcpServers` and `experimental.modelContextProtocolServers`), and **Cline / Roo Code**. Closes #3.
- **Live probe sorting (`--sort`)**: Sort live probe tables by `tokens`, `latency`, `tools`, or `name`. Closes #4.
- **Tool-schema baseline & rug-pull detection (`MA106`)**: Save deterministic SHA-256 fingerprints of live MCP tool descriptions and input schemas (`--save-baseline`) and diff future runs against them (`--baseline`) to detect silent tool mutations or unexpected tool additions.
- Korean README (`README.ko.md`) with language switcher.

## [0.1.0] - 2026-12-15

### Added
- Multi-client MCP configuration discovery supporting Claude Code, Claude Desktop, Cursor, VS Code (JSONC), OpenAI Codex CLI (`config.toml`), Windsurf, Gemini CLI, and Antigravity.
- Static security and hygiene audit rules (`MA001`–`MA010`) with automatic secret redaction.
- Live JSON-RPC 2.0 MCP prober (`probe` and `scan --probe`) supporting stdio (NDJSON and `Content-Length` framing) and Streamable HTTP/SSE transports.
- Runtime rules (`MA101`–`MA105`) for tool-poisoning prompt-injection detection, per-server and total schema token-budget estimation, excessive tool counts, and startup latency.
- Terminal table, JSON, GitHub-flavored Markdown, and SARIF 2.1.0 output formatters.
- Policy configuration via `.mcp-audit.toml` and CI exit-code controls (`--fail-on`).
