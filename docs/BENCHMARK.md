# MCP Server Context-Token Benchmark (10 Real Servers)

How much of your LLM context window do popular MCP servers consume **in the worst case (eager-loading clients that preload every tool schema before prompt #1)**?

Measured live with `mcp-audit probe --sort tokens` (`v0.3.1`) on **10 real PyPI MCP servers** (114 total tools) via JSON-RPC `initialize` + `tools/list`, and verified against `tiktoken` (`o200k_base` and `cl100k_base`).

## Results (Eager-Loading Worst Case)

| Rank | Server Package (Pinned) | Tools | `mcp-audit` Est. | `o200k_base` | `cl100k_base` | 128k Ctx % | 200k Ctx % | Heaviest Tool |
| :---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 1 | `excel-mcp-server==2.5.4` | 46 | **~14,312** | 13,834 | 13,209 | **11.2%** | 7.2% | `create_chart` |
| 2 | `arxiv-mcp-server==0.8.2` | 19 | **~3,907** | 3,954 | 3,868 | **3.1%** | 2.0% | `search_papers` |
| 3 | `awslabs.aws-documentation-mcp-server==1.2.8` | 5 | **~3,507** | 3,487 | 3,457 | **2.7%** | 1.8% | `search_documentation` |
| 4 | `awslabs.terraform-mcp-server==1.0.18` | 7 | **~3,471** | 3,488 | 3,495 | **2.7%** | 1.7% | `ExecuteTerragruntCommand` |
| 5 | `wikipedia-mcp==2.0.1` | 22 | **~2,016** | 1,850 | 1,816 | **1.6%** | 1.0% | `wikipedia_summarize_article_for_query` |
| 6 | `awslabs.cdk-mcp-server==1.0.15` | 7 | **~1,756** | 1,745 | 1,741 | **1.4%** | 0.9% | `ExplainCDKNagRule` |
| 7 | `duckduckgo-mcp-server==0.7.0` | 3 | **~958** | 996 | 986 | **0.7%** | 0.5% | `fetch_content` |
| 8 | `mcp-server-time==2026.12.5` | 3 | **~530** | 536 | 531 | **0.4%** | 0.3% | `get_time_ago` |
| 9 | `mcp-server-fetch==2026.12.11` | 1 | **~329** | 308 | 303 | **0.3%** | 0.2% | `fetch` |
| 10 | `markitdown-mcp==0.0.1a9` | 1 | **~78** | 74 | 73 | **0.1%** | 0.04% | `convert_to_markdown` |
| **Total** | **10 servers** | **114** | **~30,864** | **30,272** (+2.0%) | **29,479** (+4.7%) | **24.1%** | **15.4%** | — |

## Key Takeaways

1. **Worst-case (eager-loading) overhead: ~30.9k tokens (24.1% of 128k, 15.4% of 200k).** Clients that preload all tool schemas inject ~30k tokens on every turn. Clients that use deferred/lazy tool search load substantially fewer schemas per turn.
2. **Calibrated accuracy for English-heavy schemas (CJK caveats apply):** Across these 114 English-dominant tool schemas, the zero-dependency estimator tracks `o200k_base` within **+2.0% aggregate (5.2% per-tool MAPE)** and `cl100k_base` within **+4.7% aggregate (7.4% per-tool MAPE)**. On CJK-heavy schemas, local estimation currently overestimates (measured at **+47.5% Korean / +50.6% Japanese vs `o200k_base`**, and **+16.4% / +25.3% vs `cl100k_base`**). Claude users can pass `--exact` (opt-in, requires `ANTHROPIC_API_KEY`) to measure exact marginal token counts via Anthropic's `count_tokens` API.
3. **183× spread between heaviest and lightest:** `excel-mcp-server` (~14,312t) consumes **183×** more schema tokens than `markitdown-mcp` (~78t). Disabling `excel-mcp-server` alone eliminates **46.4%** of this 10-server suite's MCP token overhead.
4. **Tool count alone is misleading:** `awslabs.aws-documentation-mcp-server` exposes only **5 tools** (~701t/tool, ~3,507t total)—more than `wikipedia-mcp`'s **22 tools** (~92t/tool, ~2,016t total).
5. **MA101 evaluation (self-authored corpus recall + FPs):** On our **self-authored** labeled corpus ([tests/corpus/ma101_corpus.json](../tests/corpus/ma101_corpus.json)—not an independent third-party benchmark), `MA101` catches **15/15** labeled poisoning cases with **0/10** false positives on tricky benign tool descriptions and **0/114** false positives across these 10 production servers. Novel semantic paraphrasing or character-level obfuscation outside pattern rules can still evade static heuristics.

## Notes & Methodology

- Each tool's serialized `{name, description, inputSchema}` plus 12-token function-calling wrapper overhead is measured identically in `mcp-audit` and `tiktoken` (`o200k_base` / `cl100k_base`).
- Different LLM tokenizers (e.g. Claude vs OpenAI) vary by roughly ±5–10% on JSON schemas; treat local numbers (`~`) as comparative estimates unless using `--exact`.
- `awslabs.terraform-mcp-server==1.0.18` and `awslabs.cdk-mcp-server==1.0.15` currently require `--with "mcp<2"` under `uvx` because `mcp` 2.x renamed `FastMCP` to `MCPServer`. `markitdown-mcp==0.0.1a9` requires `--prerelease allow`.

## Reproduce Locally

Save the config below as `benchmark.mcp.json` and run:

```bash
uvx mcp-audit-kit probe benchmark.mcp.json --no-user --no-config --sort tokens --timeout 60
```

For exact Claude token counts (sends probed tool schemas to `api.anthropic.com`):

```bash
ANTHROPIC_API_KEY=... uvx mcp-audit-kit probe benchmark.mcp.json --no-user --no-config --exact --sort tokens
```

<details>
<summary>benchmark.mcp.json</summary>

```json
{
  "mcpServers": {
    "excel": { "command": "uvx", "args": ["excel-mcp-server==2.5.4", "stdio"] },
    "arxiv": { "command": "uvx", "args": ["arxiv-mcp-server==0.8.2"] },
    "aws-docs": {
      "command": "uvx",
      "args": ["awslabs.aws-documentation-mcp-server==1.2.8"],
      "env": { "FASTMCP_LOG_LEVEL": "ERROR" }
    },
    "aws-terraform": {
      "command": "uvx",
      "args": ["--with", "mcp<2", "awslabs.terraform-mcp-server==1.0.18"],
      "env": { "FASTMCP_LOG_LEVEL": "ERROR" }
    },
    "aws-cdk": {
      "command": "uvx",
      "args": ["--with", "mcp<2", "awslabs.cdk-mcp-server==1.0.15"],
      "env": { "FASTMCP_LOG_LEVEL": "ERROR" }
    },
    "wikipedia": { "command": "uvx", "args": ["wikipedia-mcp==2.0.1"] },
    "duckduckgo": { "command": "uvx", "args": ["duckduckgo-mcp-server==0.7.0"] },
    "time": { "command": "uvx", "args": ["mcp-server-time==2026.12.5"] },
    "fetch": { "command": "uvx", "args": ["mcp-server-fetch==2026.12.11"] },
    "markitdown": { "command": "uvx", "args": ["--prerelease", "allow", "markitdown-mcp==0.0.1a9"] }
  }
}
```

</details>
