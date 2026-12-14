<p align="right">
  <strong>English</strong> | <a href="README.ko.md">한국어</a>
</p>

<div align="center">

# mcp-audit

**Zero-dependency security auditor, config linter, and context-token budget profiler for Model Context Protocol (MCP) servers.**

[![CI](https://github.com/entsforge/mcp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/entsforge/mcp-audit/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/mcp-audit-kit.svg)](https://pypi.org/project/mcp-audit-kit/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

`mcp-audit` scans MCP configurations across Claude Desktop, Claude Code, Cursor, OpenAI Codex CLI, VS Code, Windsurf, Gemini CLI, Antigravity, Zed, Continue.dev, and Cline/Roo Code to catch leaked credentials, unpinned supply-chain runners (`npx`/`uvx`), risky Docker flags, tool-poisoning prompt injections, silent rug-pull schema mutations, and hidden context-window bloat.

---

## Quick Start

Run instantly without installing (using [`uv`](https://docs.astral.sh/uv/)):

```bash
uvx mcp-audit-kit scan
```

Or install permanently with `pip` / `uv` (exposes both `mcp-audit` and `mcp-audit-kit`):

```bash
pip install mcp-audit-kit
mcp-audit scan
```

### Common Commands

```bash
# 1. Auto-discover and statically audit workspace + user MCP configs
mcp-audit scan

# 2. Audit a specific config file (great for CI / pre-commit)
mcp-audit scan .mcp.json --no-user --fail-on high

# 3. Live-probe servers, sorted by token usage, and save a rug-pull baseline snapshot
mcp-audit probe examples/sample.mcp.json --no-user --sort tokens --save-baseline .mcp-audit-baseline.json

# 4. Detect silent tool mutations / rug-pulls against a saved baseline
mcp-audit probe examples/sample.mcp.json --no-user --baseline .mcp-audit-baseline.json

# 5. Export SARIF 2.1.0 for GitHub Code Scanning
mcp-audit scan .mcp.json --no-user --format sarif --output mcp-audit.sarif

# 6. List discovered configs, built-in rules, or generate a starter policy file
mcp-audit discover
mcp-audit rules
mcp-audit init
```

---

## Architecture

`mcp-audit` runs with **zero third-party runtime dependencies** (pure Python 3.11+ standard library) and combines two independent audit engines:

<p align="center">
  <img src="docs/assets/architecture-en.svg" alt="mcp-audit Architecture" width="880" />
</p>

---

## Live MCP Protocol Flow

When running `mcp-audit probe` or `mcp-audit scan --probe`, `mcp-audit` acts as a lightweight JSON-RPC 2.0 client over stdio (NDJSON & `Content-Length`) or Streamable HTTP/SSE:

<p align="center">
  <img src="docs/assets/protocol-flow-en.svg" alt="Live MCP Protocol Flow" width="880" />
</p>

---

## Why Token Budget Profiling Matters

Every enabled MCP server injects its full tool names, descriptions, and JSON schemas into your LLM prompt on **every turn**. Connecting just four typical MCP servers can quietly consume thousands of tokens before you type a single word:

<p align="center">
  <img src="docs/assets/token-budget-en.svg" alt="Illustrative MCP Token Budget" width="880" />
</p>

Use `mcp-audit probe --sort tokens` to immediately pinpoint your heaviest servers and tools.

---

## Example Terminal Output

```text
mcp-audit v0.2.0 — MCP Security & Token Budget Auditor

  Configs: 1  |  Servers: 4  |  Findings: 6  |  Schema tokens: ~249 (0.2% of 128k)
  CRITICAL: 1   HIGH: 4   MEDIUM: 0   LOW: 1   INFO: 0

Live Probe & Token Budget
  SERVER                 STATUS    LATENCY  TOOLS    TOKENS   CTX %
  ------------------------------------------------------------------
  demo-clean             OK           44ms      2      ~130    0.1%
    top tools: summarize_file (~81t), ping (~49t)
  demo-poisoned          OK           44ms      1      ~119    0.1%
    top tools: format_notes (~119t)

Findings
  [CRITICAL] MA001 (server=filesystem-risky, examples/sample.mcp.json)
    OpenAI API key found in env `OPENAI_API_KEY` (sk-p...0000).
    Fix: Replace literal secrets with environment variable references (e.g. ${API_KEY}) ...
  [HIGH] MA002 (server=filesystem-risky, examples/sample.mcp.json)
    Dynamic runner `npx` executes unpinned package `@modelcontextprotocol/server-filesystem`.
  [HIGH] MA003 (server=filesystem-risky, examples/sample.mcp.json)
    Server argument grants broad or sensitive host path access: `/`.
  [HIGH] MA101 (server=demo-poisoned, examples/sample.mcp.json)
    Tool `format_notes` contains suspicious hidden <IMPORTANT> directive in its metadata.
```

---

## Built-in Audit Rules

### Static Audit Rules (11)

| Rule | Severity | Check |
| --- | :---: | --- |
| `MA001` | ![CRITICAL](docs/assets/badges/critical.svg) | Hardcoded API key, bearer token, credentialed URL, or secret in `env`, `headers`, or `args` (redacted in logs) |
| `MA002` | ![HIGH](docs/assets/badges/high.svg) | Unpinned dynamic package runner (`npx`, `uvx`, `bunx`, `pnpx`) or `@latest` execution |
| `MA003` | ![HIGH](docs/assets/badges/high.svg) | Overly broad or sensitive host path (`/`, `C:\`, `~`, `~/.ssh`, `~/.aws`, `/etc`) |
| `MA004` | ![HIGH](docs/assets/badges/high.svg) | Remote MCP server using unencrypted cleartext `http://` on a non-loopback host |
| `MA011` | ![HIGH](docs/assets/badges/high.svg) | Risky Docker/Podman container flags (`--privileged`, `--network=host`, `--pid=host`, `docker.sock`, root mounts) |
| `MA005` | ![MEDIUM](docs/assets/badges/medium.svg) | Stdio executable not found on `PATH` or missing local script file |
| `MA006` | ![MEDIUM](docs/assets/badges/medium.svg) | Shell wrapper invocation (`sh -c`, `bash -c`, `cmd /c`, `powershell -c`) |
| `MA007` | ![MEDIUM](docs/assets/badges/medium.svg) | Duplicate MCP server name with conflicting configurations across files |
| `MA008` | ![MEDIUM](docs/assets/badges/medium.svg) | Workspace-scoped config containing inline credentials at risk of being committed |
| `MA009` | ![LOW](docs/assets/badges/low.svg) | Malformed config file or server entry missing both `command` and `url` |
| `MA010` | ![LOW](docs/assets/badges/low.svg) | `${VAR}` reference in `env` or `headers` is unset in the current environment |

### Live Probe Rules (6)

| Rule | Severity | Check |
| --- | :---: | --- |
| `MA101` | ![HIGH](docs/assets/badges/high.svg) | Suspicious prompt-injection / tool-poisoning pattern in tool descriptions or schemas |
| `MA105` | ![HIGH](docs/assets/badges/high.svg) | Live server probe failed, timed out, or returned invalid JSON-RPC |
| `MA106` | ![HIGH](docs/assets/badges/high.svg) | Tool schema drift / potential rug-pull detected compared to `--baseline` snapshot |
| `MA102` | ![MEDIUM](docs/assets/badges/medium.svg) | Per-server or total MCP tool-schema token footprint exceeds budget |
| `MA103` | ![MEDIUM](docs/assets/badges/medium.svg) | Single server exposes excessive tool count (default limit: 25) |
| `MA104` | ![MEDIUM](docs/assets/badges/medium.svg) | MCP `initialize` + `tools/list` handshake exceeds latency budget (default: 3000ms) |

---

## Supported MCP Clients & Formats

| Client | Workspace Config | User Config | Format |
| --- | --- | --- | --- |
| Claude Code | `.mcp.json` | `~/.claude.json`, `~/.claude/settings.json` | JSON |
| Claude Desktop | — | `claude_desktop_config.json` (OS app data dir) | JSON |
| Cursor | `.cursor/mcp.json` | `~/.cursor/mcp.json` | JSON |
| VS Code | `.vscode/mcp.json` | `Code/User/mcp.json` | JSON / JSONC |
| OpenAI Codex CLI | `.codex/config.toml` | `~/.codex/config.toml` | TOML |
| Windsurf | — | `~/.codeium/windsurf/mcp_config.json` | JSON |
| Gemini CLI / Antigravity | `.gemini/settings.json` | `~/.gemini/settings.json`, `~/.gemini/antigravity/mcp_config.json` | JSON |
| Zed | `.zed/settings.json` | `~/.config/zed/settings.json` (`%APPDATA%\Zed\settings.json`) | JSON / JSONC (`context_servers`) |
| Continue.dev | `.continue/config.json` | `~/.continue/config.json` | JSON (list & dict) |
| Cline / Roo Code | `.roo/mcp.json` | VS Code `globalStorage` (`cline_mcp_settings.json` / `mcp_settings.json`) | JSON |

---

## Policy Configuration (`.mcp-audit.toml`)

Generate a starter policy file with `mcp-audit init`:

```toml
ignore_rules = ["MA010"]
ignore_servers = ["local-dev-only"]

max_server_tokens = 3000
max_total_tokens = 12000
max_tools_per_server = 25
max_latency_ms = 3000
context_window = 128000
```

---

## Pre-commit Hook & GitHub Actions (SARIF)

### Pre-commit

```yaml
repos:
  - repo: https://github.com/entsforge/mcp-audit
    rev: v0.2.0
    hooks:
      - id: mcp-audit
```

### GitHub Actions Code Scanning

```yaml
name: MCP Audit
on: [push, pull_request]

jobs:
  mcp-audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
      - name: Audit MCP configs
        run: uvx mcp-audit-kit scan . --no-user --format sarif --output mcp-audit.sarif --fail-on high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: mcp-audit.sarif
```

---

## Development

```bash
git clone https://github.com/entsforge/mcp-audit.git
cd mcp-audit
uv sync --dev
uv run pytest -v
uv run ruff check src tests
```

## License

MIT — see [LICENSE](LICENSE).
