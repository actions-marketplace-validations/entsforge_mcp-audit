# Changelog

[English](#031---2026-12-15) | [한국어](#한국어-변경-이력)

All notable changes to `mcp-audit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security & Fixes
- **`action.yml` & `publish.yml` hardening**: Blocked `--probe`, `--save-baseline`, and `--baseline` passed via `extra-args` unless `allow-probe: true` is set; pinned all `.github/workflows/publish.yml` actions to 40-char commit SHAs; added an `action-smoke` job in `ci.yml`.
- **`probe --exact` precheck & formatting**: Validate `ANTHROPIC_API_KEY` before spawning MCP servers, omit `~` from exact server token counts, and mark per-tool estimates as `(est)`.
- **`MA101` & `MA002` edge cases**: Strip `Cf`/`Mn` obfuscation before NFC Hangul restoration in `_fold_homoglyphs()`, catch reverse-order `~/.ssh` reads, `disregard`/`forget`/`new system prompt:` overrides, and Korean BCC/secret directives; added `uv tool run` and `npm exec` to `MA002`.
- **Docs**: Clarified offline-by-default vs opt-in `--exact`, eager-loading scope, English vs CJK estimator accuracy, self-authored corpus label, and updated README example outputs.

## [0.3.1] - 2026-12-15

### Security & CI Hardening
- **Reusable GitHub Action (`action.yml`)**: Drop-in CI step (`uses: entsforge/mcp-audit@v0.3.1`) with 40-char commit SHA pinning for upstream actions, `--no-config` enabled by default, shell-injection-safe `env:` input handling, one-line `upload-sarif: true`, and an explicit `allow-probe: true` safety gate to prevent untrusted PR command execution.
- **Expanded `MA101` detection & public labeled evaluation corpus**: Added detection for cross-tool shadowing (e.g. BCC hijacking), markdown image exfiltration, base64/hex encoded exfiltration, fabricated user consent, Cyrillic/Greek homoglyph folding, and high-precision Korean override phrases, backed by `tests/corpus/ma101_corpus.json` (**15/15** malicious recall, **0/10** benign corpus FPs, **0/114** real MCP server tool FPs).
- **Cross-OS CI matrix**: Expanded `.github/workflows/ci.yml` to `ubuntu-latest`, `macos-latest`, and `windows-latest` on Python 3.11–3.13 with SHA-pinned actions.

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

---

## 한국어 변경 이력

### [Unreleased]

#### 보안 및 수정
- **`action.yml` · `publish.yml` 보안 강화**: `allow-probe: true` 없이 `extra-args`로 `--probe`, `--save-baseline`, `--baseline`을 우회 전달하는 경로를 차단하고, `.github/workflows/publish.yml`의 모든 액션을 40자리 커밋 SHA로 고정했으며 `ci.yml`에 `action-smoke` 검증 잡을 추가했습니다.
- **`probe --exact` 사전 검증 및 출력 정리**: MCP 서버를 띄우기 전에 `ANTHROPIC_API_KEY`를 먼저 검증하고, `--exact` 모드에서 서버 합계에는 `~`를 제거하고 도구별 추정치에는 `(est)`를 표기했습니다.
- **`MA101` · `MA002` 엣지 케이스 보완**: `Cf`/`Mn` 난독화 문자 제거 후 NFC 한글 복원을 적용하고 역순 `~/.ssh` 읽기, `disregard`/`forget`/`new system prompt:`, 한국어 BCC·비밀 지시문 탐지를 추가했으며 `uv tool run`과 `npm exec`를 `MA002`에 포함했습니다.
- **문서 정직화**: 기본 오프라인 동작 vs `--exact` opt-in, 선로딩 기준, 영문 대비 한/일 CJK 추정 오차 한계, 자체 코퍼스 명시 및 README 예시 출력을 최신화했습니다.

### [0.3.1] - 2026-12-15

#### 보안 및 CI 강화
- **재사용 가능한 GitHub Action (`action.yml`)**: `uses: entsforge/mcp-audit@v0.3.1` 한 줄로 CI에 연동할 수 있습니다. 외부 액션을 40자리 커밋 SHA로 고정하고, 기본 `--no-config` 적용, `env:` 기반 셸 인젝션 방지, `upload-sarif: true` 원라인 연동, 신뢰할 수 없는 PR에서 명령 실행을 막는 `allow-probe: true` 안전 게이트를 포함했습니다.
- **`MA101` 탐지 규칙 보강 및 공개 라벨링 평가 코퍼스**: 크로스툴 섀도잉(BCC 가로채기 등), 마크다운 이미지 유출, base64/hex 인코딩 유출, 사회공학형 사전 승인 위조, 키릴/그리스어 호모글리프 폴딩, 고신뢰 한국어 우회 패턴을 추가했습니다. `tests/corpus/ma101_corpus.json` 기준 **악성 15/15 탐지**, **까다로운 정상 0/10 오탐**, **실제 MCP 서버 10종(114개 도구) 0/114 오탐**을 검증했습니다.
- **3개 OS CI 매트릭스**: `.github/workflows/ci.yml`을 `ubuntu-latest`, `macos-latest`, `windows-latest` × Python 3.11–3.13으로 확장하고 액션 버전을 커밋 SHA로 고정했습니다.

#### 토큰 프로파일러 및 정확도 보정
- **제로-의존성 토큰 추정기 실측 보정**: 114개 실제 MCP 도구 스키마를 `tiktoken`과 대조해 `estimate_text_tokens()`를 보정했습니다. 합계 오차를 +40%에서 **`o200k_base` 대비 +2.0%(도구당 MAPE 5.2%)**, **`cl100k_base` 대비 +4.7%(MAPE 7.4%)**로 줄이고 정답 대조 회귀 테스트를 추가했습니다.
- **선택형 `--exact` Claude 실측 모드**: `probe --exact` 실행 시 Python 표준 라이브러리 `urllib`로 Anthropic `/v1/messages/count_tokens` API를 호출해 정확한 Claude 토큰 수를 측정합니다 (`ANTHROPIC_API_KEY` 필요, 도구 스키마가 `api.anthropic.com`으로 전송되므로 명시적 opt-in).
- **토큰 절감 프로파일러 & 10개 서버 벤치마크 (`docs/BENCHMARK.md`)**: Terminal, Markdown, JSON(`token_profile`) 출력에 서버별 `MCP %` 점유율, ASCII 비중 막대, 상위 서버 비활성화 시 절감량 요약을 추가하고 재현 가능한 10개 서버 선로딩 벤치마크를 공개했습니다.
- **실전 버그 수정**: `uvx`/`npx` 값 플래그(`--prerelease allow` 등) `MA002` 오탐 수정, 크래시된 stdio 서버의 `stderr` 40줄 꼬리 버퍼 + 스레드 `join` 적용, 절감량 소수점 1자리 반올림 일관성 수정.

### [0.2.0] - 2026-12-15

#### 추가 및 개선
- **지원 클라이언트 10종으로 확장**: 기존 Claude Code/Desktop, Cursor, VS Code(문자열 안전 JSONC 파싱)에 더해 Zed(`context_servers`), Continue.dev(리스트/딕셔너리), Cline, Roo Code, Windsurf, Gemini CLI, Antigravity, Codex CLI(`config.toml`) 자동 탐지를 추가했습니다.
- **보안 규칙 및 라이브 프로브 확장**: `MA011`(위험한 Docker/Podman 플래그 및 `:latest` 미고정 이미지), `MA106`(SHA-256 러그풀 스키마 변조 탐지 및 읽기 쉬운 diff), `MA107`(서버 간 툴 이름 충돌), 병렬 프로브(`-j`/`--jobs`), `probe --dry-run`, `--no-config`, 정책 무시 건수 알림, `-q`/`--quiet`(PR #9 기여)을 추가했습니다.
- **심층 방어 강화**: 기본 최소 격리 stdio 환경(`--inherit-env` 선택), 4 MiB 응답 크기 상한, HTTP 3xx 리다이렉트 차단, HTTP `tools/list` `nextCursor` 페이지네이션, 크로스 플랫폼 프로세스 트리 종료, SARIF 2.1.0 실제 줄 번호 매핑, 모든 출력 경로에 대한 중앙 시크릿 마스킹(best-effort)을 적용했습니다.

### [0.1.0] - 2026-12-14

#### 초기 릴리스
- `mcp-audit`(PyPI 패키지명 `mcp-audit-kit`) 최초 공개: 의존성 0개 Python 3.11+ CLI로 정적 MCP 설정 감사(`MA001`–`MA010`), 라이브 JSON-RPC 2.0 프로브(`MA101`–`MA105`), Terminal/JSON/Markdown/SARIF 출력, `.mcp-audit.toml` 정책 파일을 지원합니다.
