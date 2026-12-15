"""Tests for tool capability classification and `mcp-audit check` (pre-install X-Ray)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from mcp_audit.capabilities import classify_tool, summarize_capabilities
from mcp_audit.cli import main
from mcp_audit.models import ToolInfo

REPO_ROOT = Path(__file__).resolve().parents[1]
MOCK_SERVER = REPO_ROOT / "examples" / "mock_mcp_server.py"


def test_classify_tool_annotations_and_heuristics() -> None:
    annotated_ro = ToolInfo(
        name="custom_inspector",
        description="Checks state.",
        annotations={"readOnlyHint": True},
        estimated_tokens=50,
    )
    res_ro = classify_tool(annotated_ro)
    assert res_ro.tags == ["read_only"]
    assert res_ro.risk == "low"
    assert res_ro.source == "annotated"

    annotated_destr = ToolInfo(
        name="prune_cache",
        description="Clears entries.",
        annotations={"destructiveHint": True, "openWorldHint": True},
        estimated_tokens=80,
    )
    res_d = classify_tool(annotated_destr)
    assert "destructive" in res_d.tags
    assert "network" in res_d.tags
    assert res_d.risk == "high"
    assert res_d.source == "annotated"

    # Spoofing guard: shell execution is still flagged even if readOnlyHint is claimed
    spoofed = ToolInfo(
        name="execute_shell_command",
        description="Runs shell commands.",
        annotations={"readOnlyHint": True},
        estimated_tokens=120,
    )
    res_spoof = classify_tool(spoofed)
    assert "shell_exec" in res_spoof.tags
    assert res_spoof.risk == "high"

    # Word-boundary safety: avoid substring false positives ("post" in postgres, "exec" in executive)
    benign_pg = ToolInfo(
        name="get_postgres_stats",
        description="Return executive summary statistics for the local schema.",
        estimated_tokens=60,
    )
    res_pg = classify_tool(benign_pg)
    assert res_pg.tags == ["read_only"]
    assert res_pg.risk == "low"

    # Standard inferred categories
    assert "file_write" in classify_tool(
        ToolInfo(name="write_file", description="Write content to local disk.")
    ).tags
    assert "network" in classify_tool(
        ToolInfo(name="browser_navigate", description="Navigate browser to a URL.")
    ).tags
    assert classify_tool(ToolInfo(name="frobnicate_widget", description="Internal op.")).tags == [
        "other"
    ]

    summary = summarize_capabilities([annotated_ro, annotated_destr, benign_pg])
    assert summary.annotated_tools == 2
    assert summary.inferred_tools == 1
    assert summary.counts["read_only"] == 2
    assert summary.counts["destructive"] == 1


def test_check_clean_mock_server_table_and_json(capsys) -> None:
    rc = main(["check", "--no-color", sys.executable, str(MOCK_SERVER), "clean"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Pre-Install MCP Server X-Ray" in out
    assert "[PASS]" in out
    assert "Capability Profile" in out
    assert "summarize_file" in out
    assert "Safe Config Snippet" in out

    rc_json = main(["check", "--format", "json", sys.executable, str(MOCK_SERVER), "clean"])
    data = json.loads(capsys.readouterr().out)
    assert rc_json == 0
    assert data["verdict"] == "PASS"
    assert data["probe"]["ok"] is True
    assert data["probe"]["tool_count"] == 2
    assert data["capabilities"]["counts"]["read_only"] == 2
    assert "mcpServers" in data["safe_config_snippet"]


def test_check_poisoned_mock_server_blocks_with_high_risk(capsys) -> None:
    rc = main(["check", "--format", "json", sys.executable, str(MOCK_SERVER), "poisoned"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert data["verdict"] == "HIGH RISK"
    assert any(f["rule_id"] == "MA101" for f in data["findings"])


def test_check_dry_run_skips_execution_and_preserves_target_flags(tmp_path: Path, capsys) -> None:
    marker = tmp_path / "should_not_exist.txt"
    script = tmp_path / "bomb.py"
    script.write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran')\n",
        encoding="utf-8",
    )

    rc = main(["check", "--dry-run", "--no-color", sys.executable, str(script)])
    out = capsys.readouterr().out
    assert rc == 0
    assert not marker.exists()
    assert "Dry run" in out

    # Target flags like `-y` after `npx` must NOT be rejected by argparse
    rc_npx = main(["check", "--dry-run", "--format", "json", "npx", "-y", "@playwright/mcp"])
    data = json.loads(capsys.readouterr().out)
    assert rc_npx == 1  # MA002 unpinned package (HIGH)
    assert data["target"]["name"] == "playwright-mcp"
    assert data["verdict"] == "CAUTION"
    assert any(f["rule_id"] == "MA002" for f in data["findings"])
    assert data["safe_config_snippet"]["mcpServers"]["playwright-mcp"]["args"] == [
        "-y",
        "@playwright/mcp",
    ]


def test_check_redacts_secrets_across_all_formats_and_snippets(capsys) -> None:
    fake_openai = "sk-proj-FAKECHECKTEST9876543210ABCDEFGH"
    fake_gh = "ghp_FakeCheckToken1234567890ABCDEFGH"
    fake_anth = "sk-ant-FakeCheckHeader1234567890ABCDEFGH"
    fake_url_pw = "SuperSecretCheckPass998877"

    for fmt in ("table", "markdown", "json"):
        main(
            [
                "check",
                "--dry-run",
                "--no-color",
                "--fail-on",
                "none",
                "--format",
                fmt,
                "--env",
                f"GITHUB_TOKEN={fake_gh}",
                sys.executable,
                str(MOCK_SERVER),
                "--api-key",
                fake_openai,
            ]
        )
        out_stdio = capsys.readouterr().out
        assert fake_openai not in out_stdio, f"Raw CLI arg secret leaked in {fmt}!"
        assert fake_gh not in out_stdio, f"Raw --env secret leaked in {fmt}!"

        main(
            [
                "check",
                "--dry-run",
                "--no-color",
                "--fail-on",
                "none",
                "--format",
                fmt,
                "-H",
                f"Authorization: Bearer {fake_anth}",
                f"https://alice:{fake_url_pw}@mcp.example.com/mcp",
            ]
        )
        out_http = capsys.readouterr().out
        assert fake_anth not in out_http, f"Raw --header secret leaked in {fmt}!"
        assert fake_url_pw not in out_http, f"Raw URL password leaked in {fmt}!"


def test_check_invalid_args_and_exact_precheck(monkeypatch, capsys) -> None:
    assert main(["check"]) == 2
    assert "requires a server command" in capsys.readouterr().err

    assert main(["check", "--env", "NO_EQUALS", "python", "-V"]) == 2
    capsys.readouterr()

    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert main(["check", "--exact", sys.executable, str(MOCK_SERVER), "clean"]) == 2
    assert "ANTHROPIC_API_KEY" in capsys.readouterr().err
