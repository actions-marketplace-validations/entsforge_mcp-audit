# Real-World Validation & False-Positive Log

Security linters get turned off the moment they produce noisy false alerts. This document tracks real MCP servers tested with `mcp-audit`, labeled `MA101` evaluation metrics, resolved false positives, and intentional heuristic boundaries.

## Real MCP Servers Tested (20 Servers: 10 Node + 10 Python)

Tested live on Ubuntu CI ([run #49549791601](https://github.com/entsforge/mcp-audit/actions/runs/49549791601)) via `npx` and `uvx` against trusted upstream packages (**20 working servers, 277 real production tools** — see full calibrated + `tiktoken` table in [docs/BENCHMARK.md](BENCHMARK.md)):

- **`MA101` corpus evaluation** ([tests/corpus/ma101_corpus.json](../tests/corpus/ma101_corpus.json), self-authored): **15/15** labeled malicious poisoning cases detected, **0/10** false positives on tricky benign tool descriptions, and **0/277** false positives across all 20 real Node (`filesystem`, `memory`, `everything`, `sequential-thinking`, `github`, `playwright`, `context7`, `chrome-devtools`, `desktop-commander`, `repomix`) and Python MCP servers.
- Scope note: `MA101` targets English + structural poisoning indicators (hidden tags, Unicode smuggling, markdown image exfil, base64 exfil, cross-tool shadowing, fabricated consent, and high-precision Korean directives). Subtle semantic paraphrasing or arbitrary non-English phrasing can still evade static pattern rules.

| Server Package | Publisher | Tools | Est. Tokens | Static (`scan`) | Live (`probe`) | Notes |
| --- | --- | ---: | ---: | --- | --- | --- |
| `excel-mcp-server==2.5.4` | `haris-musa/excel-mcp-server` | 46 | ~14,312 | 0 findings | `MA102` + `MA103` (expected), 0 `MA101` FP | 46.4% of 10-server MCP overhead |
| `arxiv-mcp-server==0.8.2` | `blazickjp/arxiv-mcp-server` | 19 | ~3,907 | 0 findings | `MA102` (expected), 0 `MA101` FP | Clean handshake |
| `awslabs.aws-documentation-mcp-server==1.2.8` | `awslabs/mcp` | 5 | ~3,507 | 0 findings | `MA102` (expected), 0 `MA101` FP | ~701 tokens/tool |
| `awslabs.terraform-mcp-server==1.0.18` | `awslabs/mcp` | 7 | ~3,471 | 0 findings | `MA102` (expected), 0 `MA101` FP | Needs `--with "mcp<2"` on `mcp` 2.x |
| `wikipedia-mcp==2.0.1` | `rudra-ravi/wikipedia-mcp` | 22 | ~2,016 | 0 findings | 0 false positives | Clean handshake |
| `awslabs.cdk-mcp-server==1.0.15` | `awslabs/mcp` | 7 | ~1,756 | 0 findings | 0 false positives | Needs `--with "mcp<2"` on `mcp` 2.x |
| `duckduckgo-mcp-server==0.7.0` | `nickclyde/duckduckgo-mcp-server` | 3 | ~958 | 0 findings | 0 false positives | Clean handshake |
| `mcp-server-time==2026.12.5` | `modelcontextprotocol/servers` | 3 | ~530 | 0 findings | 0 false positives | Clean handshake (~1.1s warm) |
| `mcp-server-fetch==2026.12.11` | `modelcontextprotocol/servers` | 1 | ~329 | 0 findings | 0 false positives | Clean handshake (~1.4s warm) |
| `markitdown-mcp==0.0.1a9` | `microsoft/markitdown` | 1 | ~78 | 0 findings | 0 false positives | Caught & fixed `MA002` `--prerelease allow` bug |
| `mcp-server-git==2026.12.11` | `modelcontextprotocol/servers` | — | — | 0 findings | `MA105` (expected when `git` binary is absent) | Caught & fixed stderr truncation/race in `probe.py` |

## False Positives Fixed

| Rule | Real Input That Triggered a False Positive | Fix |
| --- | --- | --- |
| `MA002` | `uvx --prerelease allow markitdown-mcp==0.0.1a9` flagged `allow` as an unpinned package | Expanded `uvx` / `npx` / `pnpx` / `bunx` value-flag lists (`--prerelease`, `--resolution`, `--extra-index-url`, `--registry`, etc.) |
| `MA001` | `--token-file /tmp/token.txt`, `--password-path ./secret.txt` flagged as CRITICAL secrets | Excluded path/config/metadata suffix words (`-file`, `-path`, `-dir`, `-limit`, `-type`, etc.) in `is_sensitive_key_name()` |
| `MA002` | `docker run --gpus all ghcr.io/org/mcp:1.2.3` flagged `all` as an unpinned image | Expanded `_DOCKER_VALUE_FLAGS` (`--gpus`, `--device`, `--add-host`, `--shm-size`, `--security-opt`, etc.) |
| Redaction | `docker run -p 8080:8080` masked port mapping as `-p ****` | Removed ambiguous short `-p` from sensitive flag matching |
| `MA002` | `uvx --from pkg==1.0.0 pkg-cli` flagged `pkg-cli` as unpinned | Prioritize explicit `--from` / `--package` / `-p` specifier over positional command name |
| `MA101` | Benign tool description `"Set your API key in settings, then..."` | Tightened exfiltration regex to require an exfiltration verb (`send`, `post`, `upload`, `leak`, etc.) |

## Intentional Boundaries (Not Flagged by Design)

To keep signal-to-noise high, `mcp-audit` intentionally avoids flagging ambiguous flag names unless a known provider token format is present:

- **Bare `--key <value>`**: Frequently refers to a TLS private key file path, object key, or cache key rather than an inline secret. Provider-prefixed tokens (e.g. `sk-proj-...`, `ghp_...`) passed to `--key` are still detected and redacted.
- **`--access-key-id <value>`**: Treated as an identifier suffix (`-id`) rather than a secret by name; real AWS access keys matching `AKIA...` / `ASIA...` are still caught and redacted by value pattern.
- **Structural `*_key` names**: `--sort-key`, `--primary-key`, `--foreign-key`, `--cache-key`, `--partition-key`, etc.
- **Metadata / config options**: `--auth-type`, `--token-limit`, `--token-file`, `--password-path`, `--secret-name`, etc.
- **Placeholder strings**: `"your-api-key"`, `"REPLACE_ME"`, `"${ENV_VAR}"`.

## Reporting a False Positive

If `mcp-audit` flags a benign MCP configuration or tool schema, please open an issue with the **redacted** command/schema snippet (never include real secrets) and the rule ID (e.g. `MA002` or `MA101`).
