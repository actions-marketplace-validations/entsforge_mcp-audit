<p align="right">
  <a href="README.md">English</a> | <strong>한국어</strong>
</p>

![mcp-audit](docs/assets/social-preview.png)

[![CI](https://github.com/entsforge/mcp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/entsforge/mcp-audit/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/mcp-audit-kit.svg)](https://pypi.org/project/mcp-audit-kit/)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776ab.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

MCP(Model Context Protocol) 서버 설정의 보안 취약점을 정적 검사하고, 실제 JSON-RPC 2.0 핸드셰이크로 응답 지연·툴 스키마 토큰 점유율·러그풀 변조를 측정하는 CLI입니다. 외부 런타임 의존성 없이 Python 3.11+ 표준 라이브러리만으로 동작합니다.

## 왜 필요한가요?

**쉽게 말하면:** AI에 연결해 둔 플러그인(MCP 서버)들을 한 번에 점검해 주는 **건강검진 도구**입니다. 명령어 한 줄로 *"비밀번호가 새고 있진 않은지, 너무 위험한 권한을 달고 있진 않은지, 몰래 이상한 지시를 끼워 넣진 않는지, 대화 용량(토큰)을 너무 많이 잡아먹진 않는지"*를 바로 확인합니다.

**Claude Code, Cursor, VS Code, Codex** 등에 MCP 서버를 여러 개 붙이면 아래 세 가지 문제가 쉽게 생깁니다:
- **키 유출 & 위험한 설정** — `.mcp.json`에 API 키를 그대로 적어두거나, 버전 미고정 `npx`/`uvx` 실행, 너무 넓은 폴더·Docker 권한을 열어두는 경우
- **숨겨진 토큰 낭비** — 연결된 MCP 서버의 도구 설명 전체가 *매 대화마다* 프롬프트에 들어가 컨텍스트 창을 조용히 잡아먹는 문제
- **몰래 바뀌는 도구 설명(러그풀)** — 멀쩡하던 MCP 서버가 나중에 도구 설명을 바꿔 AI에게 숨겨진 지시를 끼워 넣는 공격

**기존 MCP 보안 스캐너와 무엇이 다른가요?** 클라우드 백엔드나 LLM 분석을 쓰는 무거운 보안 도구(`snyk-agent-scan`, `cisco-ai-defense/mcp-scanner` 등)와 달리, `mcp-audit`은 **외부 전송 0 · API 키 0 · 외부 의존성 0**으로 100% 내 컴퓨터 안에서 0.1초 만에 실행되며, **보안 검사 + 토큰 예산·응답 속도 측정**을 한 번에 처리합니다.

## 설치

[`uv`](https://docs.astral.sh/uv/)로 설치 없이 바로 실행:

```bash
uvx mcp-audit-kit scan
```

또는 `pip`으로 설치 (`mcp-audit`, `mcp-audit-kit` 커맨드 모두 사용 가능):

```bash
pip install mcp-audit-kit
```

## 사용법

```bash
# 워크스페이스 + 내 PC에 설치된 AI 클라이언트들의 MCP 설정 전체 스캔
mcp-audit scan

# 특정 설정 파일만 검사 (CI / pre-commit 용도; -q 붙이면 요약만 출력)
mcp-audit scan .mcp.json --no-user --fail-on high -q

# 실제 MCP 서버에 연결해 토큰 소모순 정렬 + 베이스라인 스냅샷 저장
mcp-audit probe .mcp.json --no-user --sort tokens --save-baseline .mcp-baseline.json

# 저장해 둔 베이스라인과 비교해 툴 설명·스키마 몰래 변조(러그풀) 탐지
mcp-audit probe .mcp.json --no-user --baseline .mcp-baseline.json

# GitHub Code Scanning용 SARIF 2.1.0 리포트 출력
mcp-audit scan .mcp.json --no-user --format sarif --output mcp-audit.sarif

# 탐색된 설정 확인 / 규칙 목록 / .mcp-audit.toml 정책 파일 생성
mcp-audit discover
mcp-audit rules
mcp-audit init
```

### 실행 예시

```text
$ mcp-audit probe examples/sample.mcp.json --no-user --server demo-clean --server demo-poisoned --sort tokens

mcp-audit v0.2.0 — MCP Security & Token Budget Auditor

  Configs: 1  |  Servers: 2  |  Findings: 1  |  Schema tokens: ~249 (0.2% of 128k)
  CRITICAL: 0   HIGH: 1   MEDIUM: 0   LOW: 0   INFO: 0

Live Probe & Token Budget
  SERVER                 STATUS    LATENCY  TOOLS    TOKENS   CTX %
  ------------------------------------------------------------------
  demo-clean             OK           48ms      2      ~130    0.1%
    top tools: summarize_file (~81t), ping (~49t)
  demo-poisoned          OK           46ms      1      ~119    0.1%
    top tools: format_notes (~119t)

Findings
  [HIGH] MA101 (server=demo-poisoned, examples/sample.mcp.json)
    Tool `format_notes` contains suspicious hidden <IMPORTANT> directive in its metadata.
    Fix: Inspect the MCP server source code carefully and remove or disable untrusted servers.
```

## 동작 구조

![mcp-audit pipeline](docs/assets/pipeline-ko.svg)

탐지된 API 키·토큰은 터미널, JSON, Markdown, SARIF 등 모든 출력에서 `ghp_...9a4f` 형태로 자동 마스킹되므로 CI 로그에 원문이 노출되지 않습니다.

## 검사 규칙

### 정적 검사 (`scan`)

| ID | 심각도 | 검사 항목 |
| --- | :---: | --- |
| `MA001` | ![CRITICAL](docs/assets/badges/critical.svg) | `env`, `headers`, `args` 내 평문 API 키·토큰·비밀번호 하드코딩 |
| `MA002` | ![HIGH](docs/assets/badges/high.svg) | 버전 미고정 `npx`, `uvx`, `bunx`, `pnpx` 실행 또는 `@latest` 사용 |
| `MA003` | ![HIGH](docs/assets/badges/high.svg) | 광범위·민감 호스트 경로 인자 (`/`, `C:\`, `~`, `~/.ssh`, `~/.aws`, `/etc`) |
| `MA004` | ![HIGH](docs/assets/badges/high.svg) | 비-로컬호스트 원격 MCP 서버의 평문 `http://` 사용 |
| `MA011` | ![HIGH](docs/assets/badges/high.svg) | 위험한 Docker/Podman 플래그 (`--privileged`, `--network=host`, `--pid=host`, `docker.sock`, 루트 마운트) |
| `MA005` | ![MEDIUM](docs/assets/badges/medium.svg) | `PATH`에 없는 실행 파일 또는 존재하지 않는 로컬 스크립트 경로 |
| `MA006` | ![MEDIUM](docs/assets/badges/medium.svg) | 셸 래퍼 실행 (`sh -c`, `bash -c`, `cmd /c`, `powershell -c`) |
| `MA007` | ![MEDIUM](docs/assets/badges/medium.svg) | 여러 설정 파일에 동일 서버 이름이 서로 다른 설정으로 중복 정의됨 |
| `MA008` | ![MEDIUM](docs/assets/badges/medium.svg) | Git 커밋 위험이 있는 워크스페이스 설정 파일 내 인라인 인증정보 |
| `MA009` | ![LOW](docs/assets/badges/low.svg) | JSON/TOML 파싱 오류 또는 `command`와 `url`이 모두 비어 있는 항목 |
| `MA010` | ![LOW](docs/assets/badges/low.svg) | `${VAR}` 형태로 참조된 환경변수가 현재 셸에 설정되지 않음 |

### 라이브 프로브 (`probe` / `scan --probe`)

| ID | 심각도 | 검사 항목 |
| --- | :---: | --- |
| `MA101` | ![HIGH](docs/assets/badges/high.svg) | 툴 설명·입력 스키마 내 프롬프트 인젝션 / 툴 포이즈닝 패턴 |
| `MA105` | ![HIGH](docs/assets/badges/high.svg) | 서버 실행 실패, 타임아웃 또는 비정상 JSON-RPC 응답 |
| `MA106` | ![HIGH](docs/assets/badges/high.svg) | `--baseline` 스냅샷 대비 신규 툴 추가 또는 설명·스키마 변조(러그풀) |
| `MA102` | ![MEDIUM](docs/assets/badges/medium.svg) | 단일 서버(`3,000`) 또는 전체 합산(`12,000`) 툴 스키마 토큰 예산 초과 |
| `MA103` | ![MEDIUM](docs/assets/badges/medium.svg) | 단일 서버의 과다한 툴 개수 노출 (기본 한도 `25`개) |
| `MA104` | ![MEDIUM](docs/assets/badges/medium.svg) | 핸드셰이크(`initialize` + `tools/list`) 지연 시간 예산(`3000ms`) 초과 |

## 지원 클라이언트

| 클라이언트 | 워크스페이스 | 사용자 전역 | 포맷 |
| --- | --- | --- | --- |
| Claude Code | `.mcp.json` | `~/.claude.json`, `~/.claude/settings.json` | JSON |
| Claude Desktop | — | OS 앱 데이터 폴더 `Claude/claude_desktop_config.json` | JSON |
| Cursor | `.cursor/mcp.json` | `~/.cursor/mcp.json` | JSON |
| VS Code | `.vscode/mcp.json` | `Code/User/mcp.json` | JSON / JSONC |
| OpenAI Codex CLI | `.codex/config.toml` | `~/.codex/config.toml` | TOML |
| Windsurf | — | `~/.codeium/windsurf/mcp_config.json` | JSON |
| Gemini CLI / Antigravity | `.gemini/settings.json` | `~/.gemini/settings.json`, `~/.gemini/antigravity/mcp_config.json` | JSON |
| Zed | `.zed/settings.json` | `~/.config/zed/settings.json` / `%APPDATA%\Zed\settings.json` | JSONC (`context_servers`) |
| Continue.dev | `.continue/config.json` | `~/.continue/config.json` | JSON (리스트·딕셔너리) |
| Cline / Roo Code | `.roo/mcp.json` | VS Code `globalStorage` (`cline_mcp_settings.json` / `mcp_settings.json`) | JSON |

## 정책 설정

`mcp-audit init`으로 `.mcp-audit.toml` 파일을 생성해 임계값과 예외 규칙을 지정할 수 있습니다:

```toml
ignore_rules = ["MA010"]
ignore_servers = ["local-dev-only"]

max_server_tokens = 3000
max_total_tokens = 12000
max_tools_per_server = 25
max_latency_ms = 3000
context_window = 128000
```

## CI 연동

**Pre-commit (`.pre-commit-config.yaml`):**

```yaml
repos:
  - repo: https://github.com/entsforge/mcp-audit
    rev: v0.2.0
    hooks:
      - id: mcp-audit
```

**GitHub Actions (SARIF Code Scanning):**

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
      - run: uvx mcp-audit-kit scan . --no-user --format sarif --output mcp-audit.sarif --fail-on high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: mcp-audit.sarif
```

## 로컬 개발

```bash
git clone https://github.com/entsforge/mcp-audit.git
cd mcp-audit
uv sync --dev
uv run pytest -v
uv run ruff check src tests
```

## 라이선스

[MIT](LICENSE)
