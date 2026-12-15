# MCP Server Context-Token Benchmark (10 Real Servers)

How much of your LLM context window do popular MCP servers consume **before you even type your first prompt**?

Measured live with `mcp-audit probe --sort tokens` (`v0.2.7`) on **10 real PyPI MCP servers** (114 total tools) via JSON-RPC `initialize` + `tools/list`.

## Results

| Rank | Server Package (Pinned) | Publisher | Tools | Est. Tokens | Tokens / Tool | 128k Ctx % | 200k Ctx % | Heaviest Tool |
| :---: | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| 1 | `excel-mcp-server==2.5.4` | haris-musa | 46 | **~19,388** | ~421 | **15.1%** | 9.7% | `create_chart` (~2,648t) |
| 2 | `arxiv-mcp-server==0.8.2` | blazickjp | 19 | **~5,208** | ~274 | **4.1%** | 2.6% | `search_papers` (~642t) |
| 3 | `awslabs.aws-documentation-mcp-server==1.2.8` | AWS Labs | 5 | **~4,659** | **~932** | **3.6%** | 2.3% | `search_documentation` (~1,258t) |
| 4 | `awslabs.terraform-mcp-server==1.0.18` | AWS Labs | 7 | **~4,647** | ~664 | **3.6%** | 2.3% | `ExecuteTerragruntCommand` (~876t) |
| 5 | `wikipedia-mcp==2.0.1` | rudra-ravi | 22 | **~2,655** | ~121 | **2.1%** | 1.3% | `wikipedia_summarize_article_for_query` (~160t) |
| 6 | `awslabs.cdk-mcp-server==1.0.15` | AWS Labs | 7 | **~2,298** | ~328 | **1.8%** | 1.1% | `ExplainCDKNagRule` (~520t) |
| 7 | `duckduckgo-mcp-server==0.7.0` | nickclyde | 3 | **~1,281** | ~427 | **1.0%** | 0.6% | `fetch_content` (~666t) |
| 8 | `mcp-server-time==2026.12.5` | MCP Official | 3 | **~717** | ~239 | **0.6%** | 0.4% | `get_time_ago` (~316t) |
| 9 | `mcp-server-fetch==2026.12.11` | MCP Official | 1 | **~440** | ~440 | **0.3%** | 0.2% | `fetch` (~440t) |
| 10 | `markitdown-mcp==0.0.1a9` | Microsoft | 1 | **~103** | ~103 | **0.1%** | 0.1% | `convert_to_markdown` (~103t) |
| **Total** | **10 servers** | — | **114** | **~41,396** | ~363 avg | **32.3%** | **20.7%** | — |

## Key Takeaways

1. **10 servers = ~41.4k tokens (32.3% of a 128k window, 20.7% of 200k).** Enabling even a handful of broad MCP servers consumes a third of your prompt budget on every turn in clients that preload all tool schemas.
2. **188× spread between heaviest and lightest.** `excel-mcp-server` (~19,388t) costs **188×** more schema tokens than `markitdown-mcp` (~103t). Disabling just `excel-mcp-server` cuts this 10-server suite's MCP token overhead by **46.8%**.
3. **Tool count alone is misleading.** `awslabs.aws-documentation-mcp-server` exposes only **5 tools** yet consumes **~4,659 tokens (~932t/tool)**—nearly 2× more than `wikipedia-mcp`'s **22 tools** (~2,655t, ~121t/tool). And a single tool (`create_chart` at ~2,648t) matches all 22 Wikipedia tools combined.
4. **Zero `MA101` false positives across 114 production tools.** Every one of the 114 real tool schemas passed static + live prompt-injection heuristics with 0 false alerts.

## Notes & Methodology

- Token counts are BPE-calibrated estimates (`mcp_audit.tokens.estimate_tool_schema_tokens`) of each tool's serialized `{name, description, inputSchema}` plus framing overhead—intended for relative comparison across servers.
- Clients that use dynamic tool search / lazy loading inject fewer schemas per turn than clients that load all tools upfront.
- `awslabs.terraform-mcp-server==1.0.18` and `awslabs.cdk-mcp-server==1.0.15` currently require `--with "mcp<2"` under `uvx` because `mcp` 2.x renamed `FastMCP` to `MCPServer`. `markitdown-mcp==0.0.1a9` requires `--prerelease allow`.

## Reproduce Locally

Save the config below as `benchmark.mcp.json` and run:

```bash
uvx mcp-audit-kit probe benchmark.mcp.json --no-user --no-config --sort tokens --timeout 60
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
