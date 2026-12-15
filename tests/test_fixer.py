"""Tests for `mcp-audit fix`, `disable`, `enable`, `--tokenizer`, CJK calibration, and shell/dict redaction."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from mcp_audit.cli import main
from mcp_audit.tokens import estimate_tool_schema_tokens


def test_fix_dry_run_redacts_secrets_and_apply_creates_backup(tmp_path: Path, capsys) -> None:
    raw_gh = "ghp_FIXTESTSECRET1234567890abcdefghij"
    raw_hdr = "Bearer SuperSecretHeaderToken987654"
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "github": {
                        "command": "uvx",
                        "args": ["mcp-server-github==1.0.0"],
                        "env": {"GITHUB_TOKEN": raw_gh, "LOG_LEVEL": "INFO"},
                    },
                    "remote-api": {
                        "url": "https://api.example.com/mcp",
                        "headers": {"Authorization": raw_hdr, "Accept": "application/json"},
                    },
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # 1. Dry-run by default: prints redacted unified diff, never leaks raw secret, does NOT mutate file
    assert main(["fix", str(cfg), "--no-user"]) == 0
    out = capsys.readouterr().out
    assert raw_gh not in out
    assert "SuperSecretHeaderToken987654" not in out
    assert "${GITHUB_TOKEN}" in out
    assert "Bearer ${REMOTE_API_TOKEN}" in out
    assert "Dry run:" in out
    assert raw_gh in cfg.read_text(encoding="utf-8")

    # 2. --apply writes placeholders and creates .bak backup
    assert main(["fix", str(cfg), "--no-user", "--apply"]) == 0
    apply_out = capsys.readouterr().out
    assert raw_gh not in apply_out
    assert "SuperSecretHeaderToken987654" not in apply_out
    bak = tmp_path / ".mcp.json.bak"
    assert bak.exists()
    assert raw_gh in bak.read_text(encoding="utf-8")

    updated = json.loads(cfg.read_text(encoding="utf-8"))
    assert updated["mcpServers"]["github"]["env"]["GITHUB_TOKEN"] == "${GITHUB_TOKEN}"
    assert updated["mcpServers"]["github"]["env"]["LOG_LEVEL"] == "INFO"
    assert updated["mcpServers"]["remote-api"]["headers"]["Authorization"] == "Bearer ${REMOTE_API_TOKEN}"
    assert updated["mcpServers"]["remote-api"]["headers"]["Accept"] == "application/json"

    # 3. Re-running fix after apply reports nothing left to migrate
    assert main(["fix", str(cfg), "--no-user"]) == 0
    assert "No hardcoded env/header secrets" in capsys.readouterr().out


def test_disable_and_enable_across_standard_and_zed_configs(tmp_path: Path, capsys) -> None:
    claude_cfg = tmp_path / ".mcp.json"
    claude_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "excel": {"command": "uvx", "args": ["excel-mcp-server==2.5.4", "stdio"]},
                    "time": {"command": "uvx", "args": ["mcp-server-time==2026.12.5"]},
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    zed_dir = tmp_path / ".zed"
    zed_dir.mkdir()
    zed_cfg = zed_dir / "settings.json"
    zed_cfg.write_text(
        json.dumps(
            {
                "context_servers": {
                    "excel": {"command": {"path": "uvx", "args": ["excel-mcp-server==2.5.4"]}},
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # Dry-run does not modify files
    assert main(["disable", "excel", "--path", str(claude_cfg), "--path", str(zed_cfg), "--no-user", "--dry-run"]) == 0
    assert "Dry run:" in capsys.readouterr().out
    assert "disabled" not in json.loads(claude_cfg.read_text(encoding="utf-8"))["mcpServers"]["excel"]

    # Disable updates both standard ("disabled": true) and Zed ("enabled": false)
    assert main(["disable", "excel", "--path", str(claude_cfg), "--path", str(zed_cfg), "--no-user", "--no-backup"]) == 0
    out = capsys.readouterr().out
    assert "Disabled [excel]" in out
    assert json.loads(claude_cfg.read_text(encoding="utf-8"))["mcpServers"]["excel"]["disabled"] is True
    assert json.loads(zed_cfg.read_text(encoding="utf-8"))["context_servers"]["excel"]["enabled"] is False

    # Re-enable restores both cleanly
    assert main(["enable", "excel", "--path", str(claude_cfg), "--path", str(zed_cfg), "--no-user", "--no-backup"]) == 0
    assert "Enabled [excel]" in capsys.readouterr().out
    assert "disabled" not in json.loads(claude_cfg.read_text(encoding="utf-8"))["mcpServers"]["excel"]
    assert json.loads(zed_cfg.read_text(encoding="utf-8"))["context_servers"]["excel"]["enabled"] is True

    # Unknown server returns exit code 1
    assert main(["disable", "nonexistent-srv", "--path", str(claude_cfg), "--no-user"]) == 1


def test_shell_export_and_single_quote_dict_redaction_and_detection(tmp_path: Path, capsys) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "shell-sec": {"command": "bash", "args": ["-c", "export MY_PASSWORD=BashSec909 && run"]},
                    "py-dict": {"command": "python", "args": ["{'password': 'PyDictSec888'}"]},
                    "esc-json": {"command": "python", "args": ['{"password":"Esc\\"Sec777"}']},
                }
            }
        ),
        encoding="utf-8",
    )

    for fmt in ("table", "json", "markdown", "sarif"):
        assert main(["scan", str(cfg), "--no-user", "--no-config", "--format", fmt, "--fail-on", "none"]) == 0
        out = capsys.readouterr().out
        for secret in ("BashSec909", "PyDictSec888", "Sec777"):
            assert secret not in out, f"Leaked {secret} in scan --format {fmt}"
        if fmt == "json":
            ma001 = {f["server_name"] for f in json.loads(out)["findings"] if f["rule_id"] == "MA001"}
            assert {"shell-sec", "py-dict", "esc-json"} <= ma001

    assert main(["discover", str(cfg), "--no-user", "--no-color"]) == 0
    disc = capsys.readouterr().out
    for secret in ("BashSec909", "PyDictSec888", "Sec777"):
        assert secret not in disc


def test_tokenizer_flag_precheck_and_cjk_calibration(tmp_path: Path, monkeypatch, capsys) -> None:
    # 1. Missing tiktoken fails cleanly BEFORE spawning any server
    marker = tmp_path / "spawned.txt"
    srv = tmp_path / "s.py"
    srv.write_text(f"from pathlib import Path; Path(r'{marker}').write_text('ran')\n", encoding="utf-8")
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {"s": {"command": sys.executable, "args": [str(srv)]}}}), encoding="utf-8")

    monkeypatch.setattr(
        "mcp_audit.cli.load_tiktoken_encoding",
        lambda name: (_ for _ in ()).throw(RuntimeError("missing tiktoken")),
    )
    assert main(["probe", str(cfg), "--no-user", "--no-config", "--tokenizer", "o200k_base"]) == 2
    assert "missing tiktoken" in capsys.readouterr().err
    assert not marker.exists()

    # 2. CJK calibration stays reasonable against verified o200k_base (101) / cl100k_base (128) counts
    kr_est = estimate_tool_schema_tokens(
        "kr-heavy",
        "데이터베이스에서 고객 주문 내역을 검색하고, 날짜 범위와 결제 상태별로 필터링하여 집계 결과를 JSON으로 반환합니다.",
        {
            "type": "object",
            "properties": {
                "시작일": {"type": "string", "description": "조회 시작 날짜"},
                "상태": {"type": "string", "enum": ["결제완료", "배송중", "취소"]},
            },
        },
    )
    assert 95 <= kr_est <= 135, f"CJK estimate drifted out of calibrated range: {kr_est}"
