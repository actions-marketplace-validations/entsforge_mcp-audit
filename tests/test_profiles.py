"""Tests for `mcp-audit profile` presets and token-budget shrink planner."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from mcp_audit.cli import main
from mcp_audit.models import ProbeResult
from mcp_audit.profiles import compute_budget_shrink

REPO_ROOT = Path(__file__).resolve().parents[1]
MOCK_SERVER = REPO_ROOT / "examples" / "mock_mcp_server.py"


def test_profile_save_list_use_delete_and_zed_support(tmp_path: Path, capsys) -> None:
    store = tmp_path / "profiles.json"
    std_cfg = tmp_path / ".mcp.json"
    zed_cfg = tmp_path / "settings.json"

    std_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "heavy-excel": {"command": "uvx", "args": ["excel-mcp-server==0.1.7"]},
                    "light-fetch": {"command": "uvx", "args": ["mcp-server-fetch==2026.12.11"]},
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    zed_cfg.write_text(
        json.dumps(
            {
                "context_servers": {
                    "heavy-excel": {"command": {"path": "uvx", "args": ["excel-mcp-server==0.1.7"]}, "enabled": True},
                    "light-fetch": {"command": {"path": "uvx", "args": ["mcp-server-fetch==2026.12.11"]}, "enabled": True},
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # Save "full" profile when both servers are enabled
    assert (
        main(
            [
                "profile",
                "save",
                "full",
                "-d",
                "All servers active",
                "--file",
                str(store),
                "--path",
                str(std_cfg),
                "--path",
                str(zed_cfg),
                "--no-user",
            ]
        )
        == 0
    )
    assert "Saved profile `full`" in capsys.readouterr().out

    # Disable heavy-excel, then save "minimal" profile
    assert main(["disable", "heavy-excel", "--path", str(std_cfg), "--path", str(zed_cfg), "--no-user"]) == 0
    capsys.readouterr()

    assert (
        main(
            [
                "profile",
                "save",
                "minimal",
                "--file",
                str(store),
                "--path",
                str(std_cfg),
                "--path",
                str(zed_cfg),
                "--no-user",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # List profiles (JSON)
    assert main(["profile", "list", "--file", str(store), "--format", "json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert set(listed["profiles"].keys()) == {"full", "minimal"}
    assert listed["profiles"]["minimal"]["enabled"] == ["light-fetch"]
    assert listed["profiles"]["minimal"]["disabled"] == ["heavy-excel"]

    # Dry-run switching back to "full" must NOT modify files
    before_std = std_cfg.read_text(encoding="utf-8")
    assert (
        main(
            [
                "profile",
                "use",
                "full",
                "--dry-run",
                "--file",
                str(store),
                "--path",
                str(std_cfg),
                "--path",
                str(zed_cfg),
                "--no-user",
            ]
        )
        == 0
    )
    dry_out = capsys.readouterr().out
    assert "Dry run:" in dry_out
    assert std_cfg.read_text(encoding="utf-8") == before_std

    # Apply "full" profile -> re-enables heavy-excel in both standard JSON and Zed context_servers
    assert (
        main(
            [
                "profile",
                "use",
                "full",
                "--file",
                str(store),
                "--path",
                str(std_cfg),
                "--path",
                str(zed_cfg),
                "--no-user",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert "disabled" not in json.loads(std_cfg.read_text(encoding="utf-8"))["mcpServers"]["heavy-excel"]
    assert json.loads(zed_cfg.read_text(encoding="utf-8"))["context_servers"]["heavy-excel"]["enabled"] is True

    # Apply "minimal" profile -> disables heavy-excel across both configs
    assert (
        main(
            [
                "profile",
                "use",
                "minimal",
                "--file",
                str(store),
                "--path",
                str(std_cfg),
                "--path",
                str(zed_cfg),
                "--no-user",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert json.loads(std_cfg.read_text(encoding="utf-8"))["mcpServers"]["heavy-excel"]["disabled"] is True
    assert json.loads(zed_cfg.read_text(encoding="utf-8"))["context_servers"]["heavy-excel"]["enabled"] is False

    # Delete profile
    assert main(["profile", "delete", "minimal", "--file", str(store)]) == 0
    assert "Deleted profile `minimal`" in capsys.readouterr().out
    assert main(["profile", "delete", "minimal", "--file", str(store)]) == 1
    capsys.readouterr()


def test_profile_use_dry_run_redacts_hardcoded_secrets(tmp_path: Path, capsys) -> None:
    fake_secret = "ghp_ProfileSecretLeakTest1234567890ABCD"
    store = tmp_path / "profiles.json"
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "gh": {
                        "command": "uvx",
                        "args": ["mcp-server-github==1.0.0"],
                        "env": {"GITHUB_TOKEN": fake_secret},
                    }
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    store.write_text(
        json.dumps({"schema_version": 1, "profiles": {"off": {"enabled": [], "disabled": ["gh"]}}}),
        encoding="utf-8",
    )

    rc = main(["profile", "use", "off", "--dry-run", "--file", str(store), "--path", str(cfg), "--no-user"])
    out = capsys.readouterr().out
    assert rc == 0
    assert fake_secret not in out


def test_compute_budget_shrink_respects_keep_servers() -> None:
    probes = [
        ProbeResult(server_name="excel", source_file=Path(".mcp.json"), transport="stdio", ok=True, latency_ms=10, total_schema_tokens=10000),
        ProbeResult(server_name="playwright", source_file=Path(".mcp.json"), transport="stdio", ok=True, latency_ms=10, total_schema_tokens=4000),
        ProbeResult(server_name="fetch", source_file=Path(".mcp.json"), transport="stdio", ok=True, latency_ms=10, total_schema_tokens=300),
    ]
    plan = compute_budget_shrink(probes, budget_tokens=5000)
    assert plan.budget_met is True
    assert [n for n, _ in plan.to_disable] == ["excel"]
    assert plan.projected_tokens == 4300

    # Pinning excel forces disabling playwright, but still cannot meet 5000t budget
    pinned_plan = compute_budget_shrink(probes, budget_tokens=5000, keep_servers={"excel"})
    assert pinned_plan.budget_met is False
    assert [n for n, _ in pinned_plan.to_disable] == ["playwright", "fetch"]
    assert pinned_plan.pinned_kept == ["excel"]


def test_profile_shrink_e2e_dry_run_and_apply_with_save_as(tmp_path: Path, capsys) -> None:
    cfg = tmp_path / ".mcp.json"
    store = tmp_path / "profiles.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "bloated": {"command": sys.executable, "args": [str(MOCK_SERVER), "bloated"]},
                    "clean": {"command": sys.executable, "args": [str(MOCK_SERVER), "clean"]},
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # Dry-run first: recommends disabling `bloated` to fit <= 500 tokens without editing file
    rc_dry = main(
        [
            "profile",
            "shrink",
            "--budget",
            "500",
            "--path",
            str(cfg),
            "--no-user",
            "--format",
            "json",
        ]
    )
    data_dry = json.loads(capsys.readouterr().out)
    assert rc_dry == 0
    assert data_dry["budget_met"] is True
    assert data_dry["applied"] is False
    assert [x["server"] for x in data_dry["to_disable"]] == ["bloated"]
    assert "disabled" not in json.loads(cfg.read_text(encoding="utf-8"))["mcpServers"]["bloated"]

    # Apply + --save-as slim
    rc_apply = main(
        [
            "profile",
            "shrink",
            "--budget",
            "500",
            "--apply",
            "--save-as",
            "slim",
            "--file",
            str(store),
            "--path",
            str(cfg),
            "--no-user",
        ]
    )
    out_apply = capsys.readouterr().out
    assert rc_apply == 0
    assert "Saved shrunk profile `slim`" in out_apply
    updated = json.loads(cfg.read_text(encoding="utf-8"))
    assert updated["mcpServers"]["bloated"]["disabled"] is True
    assert "disabled" not in updated["mcpServers"]["clean"]
    assert (tmp_path / ".mcp.json.bak").exists()
    saved = json.loads(store.read_text(encoding="utf-8"))["profiles"]["slim"]
    assert saved["enabled"] == ["clean"]
    assert saved["disabled"] == ["bloated"]
