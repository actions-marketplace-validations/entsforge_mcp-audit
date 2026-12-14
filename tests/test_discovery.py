"""Tests for MCP config discovery and parsing."""

from __future__ import annotations

import json
from pathlib import Path

from mcp_audit.discovery import discover_configs, parse_config_file, strip_jsonc


def test_strip_jsonc_handles_comments_and_trailing_commas() -> None:
    raw = """
    {
      // single-line comment with "https://example.com"
      "url": "https://example.com/path", /* inline block */
      "args": ["a", "b",],
    }
    """
    cleaned = strip_jsonc(raw)
    assert "single-line comment" not in cleaned
    assert "inline block" not in cleaned
    parsed = json.loads(cleaned)
    assert parsed["url"] == "https://example.com/path"
    assert parsed["args"] == ["a", "b"]


def test_parse_vscode_jsonc_servers(tmp_path: Path) -> None:
    cfg_path = tmp_path / ".vscode" / "mcp.json"
    cfg_path.parent.mkdir(parents=True)
    cfg_path.write_text(
        """{
          // VS Code MCP config
          "servers": {
            "docs": {
              "type": "http",
              "url": "https://docs.example.com/mcp",
            }
          }
        }""",
        encoding="utf-8",
    )
    cfg = parse_config_file(cfg_path, scope="workspace")
    assert cfg.parse_error is None
    assert cfg.client == "vscode"
    assert len(cfg.servers) == 1
    assert cfg.servers[0].name == "docs"
    assert cfg.servers[0].transport == "http"
    assert cfg.servers[0].url == "https://docs.example.com/mcp"


def test_parse_codex_toml(tmp_path: Path) -> None:
    cfg_path = tmp_path / ".codex" / "config.toml"
    cfg_path.parent.mkdir(parents=True)
    cfg_path.write_text(
        """
[mcp_servers.github]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github@0.6.2"]

[mcp_servers.github.env]
GITHUB_TOKEN = "${GITHUB_TOKEN}"
""",
        encoding="utf-8",
    )
    cfg = parse_config_file(cfg_path, scope="workspace")
    assert cfg.parse_error is None
    assert cfg.client == "codex"
    assert len(cfg.servers) == 1
    srv = cfg.servers[0]
    assert srv.name == "github"
    assert srv.transport == "stdio"
    assert srv.command == "npx"
    assert srv.env["GITHUB_TOKEN"] == "${GITHUB_TOKEN}"


def test_discover_workspace_directory(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text(
        '{"mcpServers": {"a": {"command": "python", "args": ["-V"]}}}',
        encoding="utf-8",
    )
    configs = discover_configs(paths=[tmp_path], include_user=False)
    assert len(configs) == 1
    assert configs[0].servers[0].name == "a"


def test_parse_error_is_captured(tmp_path: Path) -> None:
    bad = tmp_path / "broken.json"
    bad.write_text("{not valid json", encoding="utf-8")
    cfg = parse_config_file(bad)
    assert cfg.parse_error is not None
    assert cfg.servers == []
