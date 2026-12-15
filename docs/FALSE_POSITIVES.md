# Real-World Validation & False-Positive Log

Security linters get turned off the moment they produce noisy false alerts. This document tracks real official MCP servers tested with `mcp-audit`, every false positive discovered and fixed, and intentional heuristic boundaries.

## Real Official MCP Servers Tested (`v0.2.7`)

Tested live on Windows via `uvx` against trusted upstream packages:

| Server Package | Publisher | Tools | Est. Tokens | Static (`scan`) | Live (`probe`) | Notes |
| --- | --- | ---: | ---: | --- | --- | --- |
| `mcp-server-time==2026.12.5` | `modelcontextprotocol/servers` | 3 | ~717 | 0 findings | 0 false positives | Clean handshake (~1.1s warm) |
| `mcp-server-fetch==2026.12.11` | `modelcontextprotocol/servers` | 1 | ~440 | 0 findings | 0 false positives | Clean handshake (~1.4s warm) |
| `markitdown-mcp==0.0.1a9` | `microsoft/markitdown` | 1 | ~103 | 0 findings (fixed in v0.2.7) | 0 false positives | Required `--prerelease allow`; caught & fixed `MA002` flag parsing bug |
| `awslabs.aws-documentation-mcp-server==1.2.8` | `awslabs/mcp` | 5 | ~4,659 | 0 findings | `MA102` (expected: >3,000t), 0 `MA101` false positives | Accounts for 78.7% of 4-server MCP token overhead |
| `mcp-server-git==2026.12.11` | `modelcontextprotocol/servers` | — | — | 0 findings | `MA105` (expected when `git` binary is absent) | Caught & fixed stderr truncation/race in `probe.py` |

## False Positives Fixed

| Version | Rule | Real Input That Triggered a False Positive | Fix |
| --- | --- | --- | --- |
| `v0.2.7` | `MA002` | `uvx --prerelease allow markitdown-mcp==0.0.1a9` flagged `allow` as an unpinned package | Expanded `uvx` / `npx` / `pnpx` / `bunx` value-flag lists (`--prerelease`, `--resolution`, `--extra-index-url`, `--registry`, etc.) |
| `v0.2.6` | `MA001` | `--token-file /tmp/token.txt`, `--password-path ./secret.txt` flagged as CRITICAL secrets | Excluded path/config/metadata suffix words (`-file`, `-path`, `-dir`, `-limit`, `-type`, etc.) in `is_sensitive_key_name()` |
| `v0.2.5` | `MA002` | `docker run --gpus all ghcr.io/org/mcp:1.2.3` flagged `all` as an unpinned image | Expanded `_DOCKER_VALUE_FLAGS` (`--gpus`, `--device`, `--add-host`, `--shm-size`, `--security-opt`, etc.) |
| `v0.2.5` | Redaction | `docker run -p 8080:8080` masked port mapping as `-p ****` | Removed ambiguous short `-p` from sensitive flag matching |
| `v0.2.3` | `MA002` | `uvx --from pkg==1.0.0 pkg-cli` flagged `pkg-cli` as unpinned | Prioritize explicit `--from` / `--package` / `-p` specifier over positional command name |
| `v0.2.3` | `MA101` | Benign tool description `"Set your API key in settings, then..."` | Tightened exfiltration regex to require an exfiltration verb (`send`, `post`, `upload`, `leak`, etc.) |

## Intentional Boundaries (Not Flagged by Design)

To keep signal-to-noise high, `mcp-audit` intentionally avoids flagging ambiguous constructs unless a known token format is present:

- **Bare `--key <value>`**: Often refers to a TLS private key file path, object key, or cache key rather than an inline secret. Provider-prefixed tokens (e.g. `sk-proj-...`, `ghp_...`) passed to `--key` are still detected.
- **Structural `*_key` names**: `--sort-key`, `--primary-key`, `--foreign-key`, `--cache-key`, `--partition-key`, etc.
- **Metadata / config options**: `--auth-type`, `--token-limit`, `--token-file`, `--password-path`, `--secret-name`, etc.
- **Placeholder strings**: `"your-api-key"`, `"REPLACE_ME"`, `"${ENV_VAR}"`.

## Reporting a False Positive

If `mcp-audit` flags a benign MCP configuration or tool schema, please open an issue with the **redacted** command/schema snippet (never include real secrets) and the rule ID (e.g. `MA002` or `MA101`).
