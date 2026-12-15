# Changelog

All notable changes to `mcp-audit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-15

### Added
- **Reusable GitHub Action (`action.yml`)**: Drop-in CI step (`uses: entsforge/mcp-audit@v0.3.0`) with pinned PyPI version, `--no-config` enabled by default, shell-injection-safe `env:` input handling, and one-line `upload-sarif: true` integration for GitHub Code Scanning.
- **10-server real-world Context-Token Benchmark (`docs/BENCHMARK.md`)**: Live-measured schema token footprints across 10 popular MCP servers (114 tools, ~41.4k total tokens / 32.3% of 128k context, 0 `MA101` false positives) with a reproducible config.

### Fixed
- **Consistent 1-decimal rounding in Token Budget Savings**: Eliminated a minor double-rounding discrepancy (`15.1%` vs `15.2%`) between the live probe table and the savings summary block.

## [0.2.7] - 2026-12-15

### Added
- **Token Budget Savings profiler (`probe`)**: Shows each server's `MCP %` share of total tool-schema tokens, an ASCII proportion bar, and exact per-server savings when disabled (e.g. `Disabling aws-docs cuts MCP schema tokens by 78.7% (-4,659t, freeing 3.6% of 128k context)`) across Terminal, Markdown, and JSON (`token_profile`) outputs.
- **Real-world validation & false-positive log (`docs/FALSE_POSITIVES.md`)**: Tracks official MCP servers tested live (`mcp-server-time`, `mcp-server-fetch`, `markitdown-mcp`, `awslabs.aws-documentation-mcp-server`, `mcp-server-git`), fixed false positives, and intentional heuristic boundaries.

### Bug Fixes
- **Fixed `MA002` false positive on `uvx` / `npx` value flags**: Expanded space-separated value flags (`--prerelease`, `--resolution`, `--extra-index-url`, `--registry`, `--directory`, etc.) so commands like `uvx --prerelease allow markitdown-mcp==0.0.1a9` no longer flag `allow` as an unpinned package.
- **Fixed truncated stdio crash `stderr` in `probe.py`**: Switched stderr buffering from first-20-lines to a rolling 40-line tail, joined the stderr reader thread on stdout EOF, and prioritized exception/error lines so long Python tracebacks always report the root cause.

## [0.2.6] - 2026-12-15

### Security & Bug Fixes
- **URL path & fragment token redaction/detection**: `redact_url()` and `MA001` now scrub and flag known provider tokens embedded in URL paths and fragments (e.g. `https://example.com/mcp/sk-proj-...`).
- **CamelCase & `-key` flag detection (`--dbPassword`, `--openai-key`)**: Identifier word splitting detects camelCase, snake_case, and kebab-case credential flags while excluding path/metadata suffixes like `--token-file` and `--password-path` (fixes `--token-file /tmp/token.txt` false positive).
- **Multi-scheme Authorization & default header masking**: Detect and redact `Basic`, `Token`, `Digest`, and `ApiKey` credentials in addition to `Bearer`, and mask non-allowlisted `-H`/`--header` values by default in `discover` and `probe --dry-run`.
- **Inline JSON secret args**: Detect and redact secret fields inside JSON string arguments such as `'{"password":"..."}'`.

### Docs
- Clarified in `README.md` and `README.ko.md` that secret redaction covers known formats on a best-effort basis and logs should still be reviewed before sharing publicly.

## [0.2.5] - 2026-12-15

### Security & Bug Fixes
- **Central finding sanitization**: All `Finding.message` and `Finding.detail` strings are now scrubbed centrally at both creation (`_make_finding`) and formatting (`formatters.py`) time, preventing non-`MA001` rules (such as `MA002` on `npx git+https://ghp_...@github.com/o/r`) from ever printing raw tokens.
- **Dynamic sensitive CLI flag matching**: Replaced hardcoded flag allowlist with `SENSITIVE_KEY_RE` matching for long flags (`--db-password`, `--github-token`, etc.) in both `MA001` and `redact_args()`, while removing short `-p` so `docker run -p 8080:8080` is never mis-redacted.
- **Detect `https://<token>@host` userinfo**: URL userinfo without `:password` now triggers `MA001` in both `server.url` and URL CLI arguments.
- **Fixed Docker `--gpus all` false positive**: Expanded `_DOCKER_VALUE_FLAGS` with `--gpus`, `--device`, `--add-host`, `--shm-size`, `--security-opt`, `--ulimit`, `--runtime`, and related Docker run flags.
- **Hardened CI defaults**: Added `--no-config` to `.pre-commit-hooks.yaml` and GitHub Actions examples so untrusted repo `.mcp-audit.toml` files cannot suppress CI findings.

### Added
- **Parallel live probing (`-j` / `--jobs`, default `4`)**: Probes multiple MCP servers concurrently via `concurrent.futures.ThreadPoolExecutor` for 3–5× faster multi-server runs.

### Docs
- Aligned README redaction examples (`ghp_***`), `mcp-audit rules` help text (`MA001-MA011, MA101-MA107`), and `pre-commit` revision (`v0.2.5`).

## [0.2.4] - 2026-12-15

### Security & Hardening
- **Minimal stdio environment isolation by default**: `probe` now passes only essential OS variables plus variables explicitly declared in `server.env`, preventing ambient host secrets (`AWS_*`, `OPENAI_API_KEY`, `GITHUB_TOKEN`) from leaking to probed child processes (opt into full inheritance via `--inherit-env`).
- **Response size caps & SSRF redirect blocking**: Enforced a 4 MiB cap on stdio `readline()` / `Content-Length` / HTTP responses to prevent hostile OOM crashes, blocked HTTP 3xx redirects during probing, and added cross-platform process-tree cleanup.
- **Additional redaction & detection fixes**: Mask and detect `Header-Name: value` CLI args (`-H "X-Api-Key: ..."`), URL `?key=...` query secrets, and `..` path-traversal arguments (`/Users/alice/projects/../..`).
- **String-aware JSONC trailing-comma stripping**: Fixed `strip_jsonc()` so `, ]` and `, }` inside JSON string literals are never corrupted.
- **Explicit policy errors & target-dir loading**: Malformed `.mcp-audit.toml` now fails loudly with exit code 2 instead of silently falling back to defaults, and single-target scans load policy from the target directory.
- **Accurate SARIF line numbers**: Map SARIF `region.startLine` to the actual line where each server entry is defined in JSON/TOML.
- **Reproducible `demo.gif`**: Updated Scene 2 to display the exact command producing the shown output.

## [0.2.3] - 2026-12-15

### Security & Bug Fixes
- **Unified secret redaction across ALL output paths (`redaction.py`)**: `discover`, `probe --dry-run`, `table`, `json`, `markdown`, `sarif`, and probe error messages now consistently mask URL userinfo passwords, sensitive query params, `--password value`, `--api-key=value`, and bearer tokens.
- **Tighter `redact_secret()`**: Never reveals suffix entropy on passwords/generic secrets (`****`); structured provider tokens keep only their type prefix (`ghp_***`, `sk-proj-***`).
- **Prevent silent policy suppression**: Added `--no-config` flag to ignore repo-local `.mcp-audit.toml`, and surfaced active policy & suppressed finding counts prominently in terminal, Markdown, and JSON reports.
- **Fixed 5 false negatives**: Detect URL userinfo/query secrets, space-separated `--password <val>` args, shell fallback secrets (`${API_KEY:-sk-...}`), full user home dirs (`/Users/alice`, `/home/alice`, `C:\Users\alice`), `pnpm dlx` / `yarn dlx`, and Docker `:latest`/untagged images.
- **Fixed 2 false positives**: Properly recognize `uvx --from pkg==1.0.0 pkg-cli` as pinned (`MA002`), and stop flagging benign API-key documentation sentences (`MA101`).
- **Fixed invisible Unicode bypass in JSON schemas**: Recursively inspect raw string values inside `inputSchema`, `outputSchema`, `annotations`, and `initialize` server `instructions` instead of scanning escaped `dict.__str__()`.

### Added
- **Rule `MA107`**: Detect cross-server MCP tool name collisions / shadowing when multiple probed servers expose the same tool name.
- **HTTP `tools/list` cursor pagination**: Follow `nextCursor` over Streamable HTTP just like stdio.
- **Human-readable baseline diffs**: `MA106` now reports before/after description previews and added/removed input schema fields alongside SHA-256 hashes.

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
