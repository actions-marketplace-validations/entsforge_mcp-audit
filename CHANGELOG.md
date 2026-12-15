# Changelog

All notable changes to `mcp-audit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.1] - 2026-12-15

### Security & CI Hardening
- **Reusable GitHub Action (`action.yml`)**: Drop-in CI step (`uses: entsforge/mcp-audit@v0.3.1`) with 40-char commit SHA pinning for upstream actions, `--no-config` enabled by default, shell-injection-safe `env:` input handling, one-line `upload-sarif: true`, and an explicit `allow-probe: true` safety gate to prevent untrusted PR command execution.
- **Expanded `MA101` detection & public labeled evaluation corpus**: Added detection for cross-tool shadowing (e.g. BCC hijacking), markdown image exfiltration, base64/hex encoded exfiltration, fabricated user consent, and high-precision Korean override phrases, backed by `tests/corpus/ma101_corpus.json` (**15/15** malicious recall, **0/10** benign corpus FPs, **0/114** real MCP server tool FPs).
- **Cross-OS CI matrix**: Expanded `.github/workflows/ci.yml` to `ubuntu-latest`, `macos-latest`, and `windows-latest` with SHA-pinned actions.

### Token Profiler & Calibration
- **Calibrated zero-dependency token estimator**: Re-calibrated `estimate_text_tokens()` against `tiktoken` (`o200k_base` & `cl100k_base`) across 114 real MCP tool schemas, reducing aggregate error from +40% to **+2.0% (`o200k_base`, 5.2% per-tool MAPE)** and **+4.7% (`cl100k_base`, 7.4% per-tool MAPE)** with ground-truth regression tests.
- **Opt-in `--exact` Claude token counting**: Added `probe --exact` (uses Python stdlib `urllib` to call Anthropic's `/v1/messages/count_tokens` API when `ANTHROPIC_API_KEY` is set; explicitly opt-in because tool schemas are sent to `api.anthropic.com`).
- **Token Budget Savings profiler & 10-server benchmark (`docs/BENCHMARK.md`)**: Shows per-server `MCP %` share, ASCII proportion bar, and exact savings when disabling top servers across Terminal, Markdown, and JSON (`token_profile`), plus a reproducible 10-server eager-loading benchmark.
- **Real-world fixes**: Fixed `uvx`/`npx` value-flag parsing (`--prerelease allow`), rolling 40-line `stderr` capture with thread join for crashed stdio servers, and consistent 1-decimal rounding in savings output.

## [0.2.0] - 2026-12-15

### Added
- **Expanded client auto-discovery (10 clients)**: Added Zed (`context_servers`), Continue.dev (list & dict), Cline, Roo Code, Windsurf, Gemini CLI, Antigravity, and Codex CLI (`config.toml`) alongside Claude Code/Desktop, Cursor, and VS Code (with string-aware JSONC stripping).
- **Security rules & live probing**: Added `MA011` (risky Docker/Podman flags & unpinned `:latest` images), `MA106` (SHA-256 rug-pull schema drift detection with readable diffs), `MA107` (cross-server tool name collision), parallel probing (`-j`/`--jobs`), `probe --dry-run`, `--no-config`, policy suppression visibility, and `-q`/`--quiet` (contributed in PR #9).
- **Defense-in-depth hardening**: Minimal isolated stdio environment by default (`--inherit-env` opt-in), 4 MiB response caps, HTTP 3xx redirect blocking, HTTP `tools/list` `nextCursor` pagination, cross-platform process-tree termination, real line numbers in SARIF 2.1.0, and centralized best-effort secret redaction across all outputs.

## [0.1.0] - 2026-12-14

### Added
- Initial release of `mcp-audit` (`mcp-audit-kit` on PyPI): zero-dependency Python 3.11+ CLI for static MCP config auditing (`MA001`–`MA010`), live JSON-RPC 2.0 probing (`MA101`–`MA105`), Terminal/JSON/Markdown/SARIF outputs, and `.mcp-audit.toml` policy files.
