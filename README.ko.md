<p align="right">
  <a href="README.md">English</a> | <strong>한국어</strong>
</p>

<div align="center">

# mcp-audit

**외부 의존성 0개 — Model Context Protocol (MCP) 서버용 보안 감사·설정 린터·컨텍스트 토큰 예산 분석 CLI**

[![CI](https://github.com/entsforge/mcp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/entsforge/mcp-audit/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/mcp-audit-kit.svg)](https://pypi.org/project/mcp-audit-kit/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

`mcp-audit`은 Claude Desktop, Claude Code, Cursor, OpenAI Codex CLI, VS Code, Windsurf, Gemini CLI, Antigravity, Zed, Continue.dev, Cline/Roo Code 등에 흩어진 MCP 설정을 자동 스캔합니다. 평문 API 키 유출, 미고정 `npx`/`uvx` 공급망 위험, 위험한 Docker 플래그, 툴 설명 속 프롬프트 인젝션(tool poisoning), 몰래 변조되는 러그풀(rug-pull) 스키마, 그리고 매 턴 컨텍스트 창을 잠식하는 숨겨진 토큰 낭비를 한 번에 진단합니다.

---

## 빠른 시작 (Quick Start)

[`uv`](https://docs.astral.sh/uv/)로 설치 없이 한 줄로 바로 실행하세요:

```bash
uvx mcp-audit-kit scan
```

또는 `pip`으로 설치해 상시 사용할 수 있습니다 (`mcp-audit`, `mcp-audit-kit` 커맨드 모두 제공):

```bash
pip install mcp-audit-kit
mcp-audit scan
```

### 자주 쓰는 명령어

```bash
# 1. 현재 워크스페이스 + 내 PC에 설치된 모든 AI 클라이언트의 MCP 설정 자동 스캔
mcp-audit scan

# 2. 특정 설정 파일만 스캔 (CI / pre-commit에 추천)
mcp-audit scan .mcp.json --no-user --fail-on high

# 3. 실제 MCP 서버를 띄워 토큰 소모순으로 정렬하고 러그풀 감시용 베이스라인 저장
mcp-audit probe examples/sample.mcp.json --no-user --sort tokens --save-baseline .mcp-audit-baseline.json

# 4. 저장된 베이스라인과 비교해 툴 설명/스키마 몰래 변조(러그풀) 탐지
mcp-audit probe examples/sample.mcp.json --no-user --baseline .mcp-audit-baseline.json

# 5. GitHub Code Scanning용 SARIF 2.1.0 리포트 출력
mcp-audit scan .mcp.json --no-user --format sarif --output mcp-audit.sarif

# 6. 발견된 설정 목록 / 내장 규칙 / 정책 파일(.mcp-audit.toml) 생성
mcp-audit discover
mcp-audit rules
mcp-audit init
```

---

## 아키텍처

`mcp-audit`은 **외부 런타임 의존성 0개**(순수 Python 3.11+ 표준 라이브러리)로 동작하며, 정적 검사 엔진과 라이브 프로브 엔진을 결합해 통합 리포트를 생성합니다:

<p align="center">
  <img src="docs/assets/architecture-ko.svg" alt="mcp-audit 아키텍처" width="880" />
</p>

---

## 실제 MCP 통신 흐름

`mcp-audit probe` 또는 `mcp-audit scan --probe`를 실행하면 stdio(NDJSON · `Content-Length`) 또는 Streamable HTTP/SSE로 실제 JSON-RPC 2.0 핸드셰이크를 수행합니다:

<p align="center">
  <img src="docs/assets/protocol-flow-ko.svg" alt="실제 MCP 통신 흐름" width="880" />
</p>

---

## 왜 토큰 예산 분석이 필요한가요?

활성화된 모든 MCP 서버는 도구 이름·설명·JSON 입력 스키마 전체를 **매 프롬프트 턴마다** 컨텍스트 창에 주입합니다. 흔히 쓰는 MCP 서버 4개만 연결해도 질문을 입력하기 전부터 수천 토큰이 조용히 소비됩니다:

<p align="center">
  <img src="docs/assets/token-budget-ko.svg" alt="가상의 MCP 환경 토큰 사용량" width="880" />
</p>

`mcp-audit probe --sort tokens`를 실행하면 가장 무거운 서버와 도구를 즉시 찾아낼 수 있습니다.

---

## 터미널 실행 예시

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

## 내장 감사 규칙

### 정적 검사 규칙 11개

| 규칙 | 심각도 | 검사 내용 |
| --- | :---: | --- |
| `MA001` | ![CRITICAL](docs/assets/badges/critical.svg) | API Key 및 인증정보 평문 노출 (로그 출력 시 자동 마스킹) |
| `MA002` | ![HIGH](docs/assets/badges/high.svg) | 버전 미고정 패키지 실행 (`npx`, `uvx`, `bunx`, `@latest`) |
| `MA003` | ![HIGH](docs/assets/badges/high.svg) | 과도한 호스트 파일시스템 접근 권한 (`/`, `C:\`, `~`, `~/.ssh`, `~/.aws`) |
| `MA004` | ![HIGH](docs/assets/badges/high.svg) | 암호화되지 않은 원격 `http://` 엔드포인트 |
| `MA011` | ![HIGH](docs/assets/badges/high.svg) | 위험한 Docker/Podman 플래그 (`--privileged`, `--network=host`, `docker.sock`, 루트 마운트) |
| `MA005` | ![MEDIUM](docs/assets/badges/medium.svg) | 실행 파일(`PATH`) 및 로컬 스크립트 누락 |
| `MA006` | ![MEDIUM](docs/assets/badges/medium.svg) | Shell Wrapper 실행 (`sh -c`, `bash -c`, `cmd /c`, `powershell -c`) |
| `MA007` | ![MEDIUM](docs/assets/badges/medium.svg) | 여러 설정 파일 간 서버 이름 및 설정 충돌 |
| `MA008` | ![MEDIUM](docs/assets/badges/medium.svg) | Workspace 설정 파일 내 인증정보 Git 커밋 위험 |
| `MA009` | ![LOW](docs/assets/badges/low.svg) | 잘못된 설정 파일 문법 및 미구성 서버 항목 |
| `MA010` | ![LOW](docs/assets/badges/low.svg) | 현재 셸에 존재하지 않는 `${VAR}` 환경변수 참조 |

### 라이브 프로브 규칙 6개

| 규칙 | 심각도 | 검사 내용 |
| --- | :---: | --- |
| `MA101` | ![HIGH](docs/assets/badges/high.svg) | 도구 설명/스키마 속 프롬프트 인젝션 · 툴 포이즈닝 패턴 탐지 |
| `MA105` | ![HIGH](docs/assets/badges/high.svg) | 라이브 서버 실행 실패, 타임아웃 또는 잘못된 JSON-RPC 응답 |
| `MA106` | ![HIGH](docs/assets/badges/high.svg) | `--baseline` 스냅샷 대비 도구 추가 또는 설명·스키마 변조 (러그풀 탐지) |
| `MA102` | ![MEDIUM](docs/assets/badges/medium.svg) | 단일 서버 또는 전체 MCP 스위트 툴 스키마 토큰 예산 초과 |
| `MA103` | ![MEDIUM](docs/assets/badges/medium.svg) | 단일 서버의 과도한 도구 개수 노출 (기본 한도: 25개) |
| `MA104` | ![MEDIUM](docs/assets/badges/medium.svg) | MCP `initialize` + `tools/list` 핸드셰이크 지연 시간 초과 (기본: 3000ms) |

---

## 지원하는 MCP 클라이언트 및 설정 포맷

| 클라이언트 | 워크스페이스 설정 | 사용자 전역 설정 | 포맷 |
| --- | --- | --- | --- |
| Claude Code | `.mcp.json` | `~/.claude.json`, `~/.claude/settings.json` | JSON |
| Claude Desktop | — | `claude_desktop_config.json` (OS별 앱 데이터 폴더) | JSON |
| Cursor | `.cursor/mcp.json` | `~/.cursor/mcp.json` | JSON |
| VS Code | `.vscode/mcp.json` | `Code/User/mcp.json` | JSON / JSONC |
| OpenAI Codex CLI | `.codex/config.toml` | `~/.codex/config.toml` | TOML |
| Windsurf | — | `~/.codeium/windsurf/mcp_config.json` | JSON |
| Gemini CLI / Antigravity | `.gemini/settings.json` | `~/.gemini/settings.json`, `~/.gemini/antigravity/mcp_config.json` | JSON |
| Zed | `.zed/settings.json` | `~/.config/zed/settings.json` (`%APPDATA%\Zed\settings.json`) | JSON / JSONC (`context_servers`) |
| Continue.dev | `.continue/config.json` | `~/.continue/config.json` | JSON (리스트·딕셔너리) |
| Cline / Roo Code | `.roo/mcp.json` | VS Code `globalStorage` (`cline_mcp_settings.json` / `mcp_settings.json`) | JSON |

---

## 정책 설정 (`.mcp-audit.toml`)

`mcp-audit init`으로 기본 정책 파일을 생성할 수 있습니다:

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

## Pre-commit 훅 & GitHub Actions (SARIF)

### Pre-commit

```yaml
repos:
  - repo: https://github.com/entsforge/mcp-audit
    rev: v0.2.0
    hooks:
      - id: mcp-audit
```

### GitHub Actions 코드 스캐닝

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

## 로컬 개발 & 테스트

```bash
git clone https://github.com/entsforge/mcp-audit.git
cd mcp-audit
uv sync --dev
uv run pytest -v
uv run ruff check src tests
```

## 라이선스

MIT — 자세한 내용은 [LICENSE](LICENSE)를 참고하세요.
