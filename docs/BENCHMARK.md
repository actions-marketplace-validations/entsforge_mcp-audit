# MCP Server Context-Token Benchmark (20 Real Servers: 10 Node + 10 Python)

How much of your LLM context window do popular MCP servers consume **in the worst case (eager-loading clients that preload every tool schema before prompt #1)**?

Measured live on GitHub Actions (`ubuntu-latest`, [reproducible CI run #50451451542](https://github.com/entsforge/mcp-audit/actions/runs/50451451542)) via JSON-RPC `initialize` + `tools/list` across **20 real npm & PyPI MCP servers (277 total tools)**, cross-checked against exact `tiktoken` (`o200k_base` and `cl100k_base`) and classified for MCP `ToolAnnotations` adoption and capabilities.

![20 Popular MCP Servers Context-Token Benchmark](assets/benchmark-20-servers.png)

## Results (Eager-Loading Worst Case, Ranked by `o200k_base`)

| Rank | Server Package (Pinned) | Runner | Tools | `o200k_base` | `mcp-audit` Est. | `cl100k_base` | 128k Ctx % | 200k Ctx % | Heaviest Tool |
| :---: | --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 1 | `excel-mcp-server==2.5.4` | `uvx` | 46 | **13,834** | ~14,312 | 13,209 | **10.8%** | 6.9% | `create_chart` |
| 2 | `@wonderwhy-er/desktop-commander@0.3.6` | `npx` | 25 | **9,546** | ~11,903 | 9,436 | **7.5%** | 4.8% | `start_search` |
| 3 | `chrome-devtools-mcp@1.16.0` | `npx` | 37 | **8,031** | ~8,372 | 7,918 | **6.3%** | 4.0% | `emulate` |
| 4 | `@playwright/mcp@0.0.87` | `npx` | 25 | **4,366** | ~4,670 | 4,286 | **3.4%** | 2.2% | `browser_take_screenshot` |
| 5 | `arxiv-mcp-server==0.8.2` | `uvx` | 19 | **3,954** | ~3,907 | 3,868 | **3.1%** | 2.0% | `search_papers` |
| 6 | `@modelcontextprotocol/server-github@2025.4.8` | `npx` | 26 | **3,858** | ~4,246 | 3,705 | **3.0%** | 1.9% | `create_pull_request_review` |
| 7 | `awslabs.aws-documentation-mcp-server==1.2.8` | `uvx` | 5 | **3,635** | ~3,740 | 3,606 | **2.8%** | 1.8% | `search_documentation` |
| 8 | `awslabs.terraform-mcp-server==1.0.18` | `uvx` | 7 | **3,554** | ~3,649 | 3,558 | **2.8%** | 1.8% | `ExecuteTerragruntCommand` |
| 9 | `@modelcontextprotocol/server-filesystem@2.4.3` | `npx` | 16 | **3,178** | ~3,312 | 3,172 | **2.5%** | 1.6% | `edit_file` |
| 10 | `repomix@1.19.0` (`--mcp`) | `npx` | 6 | **2,589** | ~2,632 | 2,553 | **2.0%** | 1.3% | `pack_remote_repository` |
| 11 | `@modelcontextprotocol/server-everything@2.4.1` | `npx` | 16 | **1,913** | ~1,957 | 1,894 | **1.5%** | 1.0% | `gzip-file-as-resource` |
| 12 | `@modelcontextprotocol/server-memory@2.2.3` | `npx` | 9 | **1,877** | ~1,969 | 1,844 | **1.5%** | 0.9% | `search_nodes` |
| 13 | `wikipedia-mcp==2.0.1` | `uvx` | 22 | **1,850** | ~2,016 | 1,816 | **1.4%** | 0.9% | `wikipedia_summarize_article_for_query` |
| 14 | `awslabs.cdk-mcp-server==1.0.15` | `uvx` | 7 | **1,834** | ~1,890 | 1,830 | **1.4%** | 0.9% | `ExplainCDKNagRule` |
| 15 | `@upstash/context7-mcp@4.9.9` | `npx` | 2 | **1,233** | ~1,230 | 1,241 | **1.0%** | 0.6% | `query-docs` |
| 16 | `duckduckgo-mcp-server==0.7.0` | `uvx` | 3 | **1,005** | ~980 | 995 | **0.8%** | 0.5% | `fetch_content` |
| 17 | `mcp-server-time==2026.12.5` | `uvx` | 3 | **536** | ~530 | 531 | **0.4%** | 0.3% | `get_time_ago` |
| 18 | `@modelcontextprotocol/server-sequential-thinking@2.2.1` | `npx` | 1 | **501** | ~507 | 496 | **0.4%** | 0.3% | `sequentialthinking` |
| 19 | `mcp-server-fetch==2026.12.11` | `uvx` | 1 | **308** | ~329 | 303 | **0.2%** | 0.2% | `fetch` |
| 20 | `markitdown-mcp==0.0.1a9` | `uvx` | 1 | **74** | ~78 | 73 | **0.1%** | 0.04% | `convert_to_markdown` |
| **Total** | **20 servers (10 `npx` + 10 `uvx`)** | — | **277** | **67,676** | **~72,229** (+6.7%) | **66,334** (+8.9%) | **52.9%** | **33.8%** | — |

## Key Takeaways

1. **Worst-case (eager-loading) overhead: 67,676 exact `o200k_base` tokens (52.9% of 128k, 33.8% of 200k).** Even a common 5-server dev stack (`desktop-commander` + `chrome-devtools` + `playwright` + `github` + `filesystem`) injects **28,979 tokens (~22.6% of 128k)** before your first message in eager-loading clients. Clients with deferred/lazy tool search inject fewer schemas per turn.
2. **187× spread between heaviest and lightest:** `excel-mcp-server` (13,834t) and `desktop-commander` (9,546t) consume **187×** and **129×** more tokens than `markitdown-mcp` (74t).
3. **Tool count alone is misleading:** `aws-documentation` (5 tools, ~727t/tool) costs nearly **2×** more than `wikipedia-mcp` (22 tools, ~84t/tool), and `context7` (2 tools, 1,233t) costs more than `time` + `sequential-thinking` + `fetch` + `markitdown` combined (6 tools, 1,419t).
4. **Zero-dependency estimator vs offline `[tiktoken]` vs `--exact`:**
   - Default zero-dep estimator tracks `o200k_base` within **+6.7% aggregate (7.6% per-tool MAPE)** across all 277 English-dominant tool schemas (note: CJK-heavy schemas are calibrated at `0.95` tokens/char, roughly within ±15% across `o200k_base`/`cl100k_base`).
   - Need offline exact BPE counts without an API key? Install the optional extra (`pip install 'mcp-audit-kit[tiktoken]'`) and pass `--tokenizer o200k_base` or `cl100k_base`.
   - Need exact Claude counts? Pass opt-in `--exact` with `ANTHROPIC_API_KEY` (sends probed tool schemas to `api.anthropic.com`).
5. **`MA101` evaluation (self-authored corpus recall + 277 real tools):** On our **self-authored** labeled corpus ([tests/corpus/ma101_corpus.json](../tests/corpus/ma101_corpus.json)—not an independent third-party benchmark), `MA101` catches **15/15** labeled poisoning cases with **0/10** false positives on tricky benign tool descriptions and **0/277** false positives across all 20 real Node & Python servers above.

## `ToolAnnotations` Adoption & Capability Breakdown (20 Servers / 277 Tools)

Measured in the same live run ([CI run #50451451542](https://github.com/entsforge/mcp-audit/actions/runs/50451451542)) using `mcp-audit`'s `capabilities.py` classifier (official MCP `ToolAnnotations` first, word-boundary heuristics second):

- **All-or-nothing `ToolAnnotations` adoption:** **14 / 20 servers (70.0%)** publish `ToolAnnotations` on **100%** of their tools (**228 / 277 tools, 82.3%**); the remaining **6 / 20 servers (30.0%)** publish none (`github`, `aws-terraform`, `aws-docs`, `aws-cdk`, `duckduckgo`, `markitdown`).
- **Risk distribution across 277 tools:** **63 high-risk (22.7%)**, **81 medium-risk (29.2%)**, **133 low-risk (48.0%)** — with **6 `shell_exec`** tools (`desktop-commander` 3, `aws-terraform` 2, `playwright` 1), **59 `destructive`**, **20 `file_write`**, **92 `network`**, and **135 `read_only`** tags (a tool can carry multiple tags, e.g., `network` + `read_only`).
- **Author annotation consistency caveat:** Even when two servers do similar work, annotation strictness varies sharply—`@playwright/mcp` sets `destructiveHint: true` on 18/25 tools, while `chrome-devtools-mcp` sets `destructiveHint` on 0/37 tools. Treat `ToolAnnotations` as a helpful signal, not a security guarantee.

| Server | Runner | Tools | `ToolAnnotations` | High / Med / Low | `shell_exec` | `destructive` | `file_write` | `network` | `read_only` |
| --- | :---: | ---: | :---: | :---: | ---: | ---: | ---: | ---: | ---: |
| `excel` | `uvx` | 46 | **46/46** | 25 / 5 / 16 | 0 | 25 | 8 | 0 | 8 |
| `desktop-commander` | `npx` | 25 | **25/25** | 11 / 2 / 12 | 3 | 9 | 5 | 4 | 11 |
| `chrome-devtools` | `npx` | 37 | **37/37** | 0 / 7 / 30 | 0 | 0 | 0 | 7 | 11 |
| `playwright` | `npx` | 25 | **25/25** | 18 / 7 / 0 | 1 | 18 | 0 | 25 | 7 |
| `arxiv` | `uvx` | 19 | **19/19** | 1 / 9 / 9 | 0 | 1 | 0 | 9 | 11 |
| `github` | `npx` | 26 | 0/26 | 0 / 15 / 11 | 0 | 0 | 1 | 14 | 14 |
| `aws-docs` | `uvx` | 5 | 0/5 | 0 / 4 / 1 | 0 | 0 | 0 | 4 | 4 |
| `aws-terraform` | `uvx` | 7 | 0/7 | 2 / 1 / 4 | 2 | 0 | 0 | 1 | 4 |
| `filesystem` | `npx` | 16 | **16/16** | 3 / 3 / 10 | 0 | 3 | 6 | 0 | 10 |
| `repomix` | `npx` | 6 | **6/6** | 0 / 1 / 5 | 0 | 0 | 0 | 1 | 5 |
| `everything` | `npx` | 16 | **16/16** | 0 / 1 / 15 | 0 | 0 | 0 | 1 | 13 |
| `memory` | `npx` | 9 | **9/9** | 3 / 0 / 6 | 0 | 3 | 0 | 0 | 3 |
| `wikipedia` | `uvx` | 22 | **22/22** | 0 / 22 / 0 | 0 | 0 | 0 | 22 | 22 |
| `aws-cdk` | `uvx` | 7 | 0/7 | 0 / 0 / 7 | 0 | 0 | 0 | 0 | 4 |
| `context7` | `npx` | 2 | **2/2** | 0 / 2 / 0 | 0 | 0 | 0 | 2 | 2 |
| `duckduckgo` | `uvx` | 3 | 0/3 | 0 / 1 / 2 | 0 | 0 | 0 | 1 | 2 |
| `time` | `uvx` | 3 | **3/3** | 0 / 0 / 3 | 0 | 0 | 0 | 0 | 3 |
| `sequential-thinking` | `npx` | 1 | **1/1** | 0 / 0 / 1 | 0 | 0 | 0 | 0 | 0 |
| `fetch` | `uvx` | 1 | **1/1** | 0 / 1 / 0 | 0 | 0 | 0 | 1 | 1 |
| `markitdown` | `uvx` | 1 | 0/1 | 0 / 0 / 1 | 0 | 0 | 0 | 0 | 0 |
| **Total** | — | **277** | **228/277 (82.3%)** | **63 / 81 / 133** | **6** | **59** | **20** | **92** | **135** |

## Reproduce Locally

The exact pinned 20-server config is checked into the repo at [examples/benchmark_20.mcp.json](../examples/benchmark_20.mcp.json) and can also be re-run on GitHub Actions via `.github/workflows/benchmark.yml`:

```bash
# Built-in zero-dependency estimator
uvx mcp-audit-kit probe examples/benchmark_20.mcp.json --no-user --no-config --sort tokens --timeout 60

# Exact offline o200k_base via optional tiktoken extra (no API key)
uvx --with tiktoken mcp-audit-kit probe examples/benchmark_20.mcp.json --no-user --no-config --tokenizer o200k_base --sort tokens --timeout 60
```

> Note: `awslabs.terraform-mcp-server==1.0.18` and `awslabs.cdk-mcp-server==1.0.15` currently require `--with "mcp<2"` under `uvx` due to the `mcp` 2.x `FastMCP` rename; `markitdown-mcp==0.0.1a9` requires `--prerelease allow`.
