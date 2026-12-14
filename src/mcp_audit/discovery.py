"""Discover and parse MCP configuration files across popular AI clients."""

from __future__ import annotations

import json
import os
import platform
import re
import tomllib
from pathlib import Path
from typing import Any

from mcp_audit.models import ConfigFile, ServerConfig

# Known workspace-relative MCP config paths
WORKSPACE_CANDIDATES: list[tuple[str, str]] = [
    (".mcp.json", "claude-code"),
    (".cursor/mcp.json", "cursor"),
    (".vscode/mcp.json", "vscode"),
    (".codex/config.toml", "codex"),
    (".gemini/settings.json", "gemini-cli"),
    ("mcp.json", "generic"),
]


def strip_jsonc(text: str) -> str:
    """Strip // comments, /* */ block comments, and trailing commas from JSONC."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    escape = False

    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue

        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                i += 2
                while i < n and text[i] not in ("\n", "\r"):
                    i += 1
                continue
            if nxt == "*":
                i += 2
                while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                    i += 1
                i += 2
                continue

        out.append(ch)
        i += 1

    cleaned = "".join(out)
    # Remove trailing commas before } or ] outside strings
    return re.sub(r",(\s*[}\]])", r"\1", cleaned)


def user_config_candidates(home: Path | None = None) -> list[tuple[Path, str]]:
    """Return platform-aware candidate user-level MCP configuration files."""
    home_dir = home or Path.home()
    system = platform.system()
    candidates: list[tuple[Path, str]] = []

    if system == "Windows":
        appdata = Path(os.environ.get("APPDATA", home_dir / "AppData" / "Roaming"))
        candidates.extend(
            [
                (appdata / "Claude" / "claude_desktop_config.json", "claude-desktop"),
                (appdata / "Code" / "User" / "mcp.json", "vscode"),
            ]
        )
    elif system == "Darwin":
        app_support = home_dir / "Library" / "Application Support"
        candidates.extend(
            [
                (app_support / "Claude" / "claude_desktop_config.json", "claude-desktop"),
                (app_support / "Code" / "User" / "mcp.json", "vscode"),
            ]
        )
    else:
        xdg = Path(os.environ.get("XDG_CONFIG_HOME", home_dir / ".config"))
        candidates.extend(
            [
                (xdg / "Claude" / "claude_desktop_config.json", "claude-desktop"),
                (xdg / "Code" / "User" / "mcp.json", "vscode"),
            ]
        )

    candidates.extend(
        [
            (home_dir / ".claude.json", "claude-code"),
            (home_dir / ".claude" / "settings.json", "claude-code"),
            (home_dir / ".cursor" / "mcp.json", "cursor"),
            (home_dir / ".codeium" / "windsurf" / "mcp_config.json", "windsurf"),
            (home_dir / ".codex" / "config.toml", "codex"),
            (home_dir / ".gemini" / "settings.json", "gemini-cli"),
            (home_dir / ".gemini" / "antigravity" / "mcp_config.json", "antigravity"),
        ]
    )
    return candidates


def infer_client_from_path(path: Path) -> str:
    """Infer AI client name from a config file path."""
    lower = str(path).replace("\\", "/").lower()
    if "claude_desktop_config" in lower:
        return "claude-desktop"
    if ".claude" in lower or lower.endswith("/.mcp.json") or path.name == ".mcp.json":
        return "claude-code"
    if ".cursor" in lower:
        return "cursor"
    if ".vscode" in lower or "/code/user/mcp.json" in lower:
        return "vscode"
    if "windsurf" in lower:
        return "windsurf"
    if ".codex" in lower or path.suffix.lower() == ".toml":
        return "codex"
    if "antigravity" in lower:
        return "antigravity"
    if ".gemini" in lower:
        return "gemini-cli"
    return "generic"


def _normalize_str_dict(obj: Any) -> dict[str, str]:
    if not isinstance(obj, dict):
        return {}
    return {str(k): str(v) for k, v in obj.items() if v is not None}


def _normalize_server(
    name: str,
    entry: Any,
    source_file: Path,
    client: str,
    scope: str,
) -> ServerConfig:
    if not isinstance(entry, dict):
        return ServerConfig(
            name=name,
            source_file=source_file,
            client=client,
            scope=scope,
            transport="unknown",
            raw={"_invalid_entry": entry},
        )

    command = entry.get("command")
    if command is not None:
        command = str(command)

    raw_args = entry.get("args", [])
    args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []

    url = entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl")
    if url is not None:
        url = str(url)

    env = _normalize_str_dict(entry.get("env"))
    headers = _normalize_str_dict(entry.get("headers") or entry.get("httpHeaders"))

    disabled = bool(entry.get("disabled", False))
    if "enabled" in entry and entry["enabled"] is False:
        disabled = True

    cwd = entry.get("cwd")
    if cwd is not None:
        cwd = str(cwd)

    explicit_type = str(entry.get("type") or entry.get("transport") or "").lower()
    if command:
        transport = "stdio"
    elif url or explicit_type in ("http", "sse", "streamable-http", "streamablehttp"):
        transport = "http"
    elif explicit_type == "stdio":
        transport = "stdio"
    else:
        transport = "unknown"

    return ServerConfig(
        name=name,
        source_file=source_file,
        client=client,
        scope=scope,
        transport=transport,
        command=command,
        args=args,
        env=env,
        url=url,
        headers=headers,
        disabled=disabled,
        cwd=cwd,
        raw=entry,
    )


def _extract_servers_from_mapping(
    data: dict[str, Any],
    source_file: Path,
    client: str,
    scope: str,
) -> list[ServerConfig]:
    servers: list[ServerConfig] = []

    # Primary top-level containers used across MCP clients
    for key in ("mcpServers", "mcp_servers", "servers"):
        block = data.get(key)
        if isinstance(block, dict):
            for name, entry in block.items():
                servers.append(_normalize_server(str(name), entry, source_file, client, scope))

    # Nested `mcp: { servers: { ... } }` (e.g. VS Code settings.json)
    mcp_block = data.get("mcp")
    if isinstance(mcp_block, dict):
        nested = mcp_block.get("servers") or mcp_block.get("mcpServers")
        if isinstance(nested, dict):
            for name, entry in nested.items():
                servers.append(_normalize_server(str(name), entry, source_file, client, scope))

    # Claude Code ~/.claude.json per-project `projects.<path>.mcpServers`
    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj_path, proj_cfg in projects.items():
            if not isinstance(proj_cfg, dict):
                continue
            proj_servers = proj_cfg.get("mcpServers")
            if isinstance(proj_servers, dict):
                for name, entry in proj_servers.items():
                    srv = _normalize_server(
                        f"{name} ({Path(str(proj_path)).name})",
                        entry,
                        source_file,
                        client,
                        scope,
                    )
                    servers.append(srv)

    return servers


def parse_config_file(
    path: Path,
    *,
    client: str | None = None,
    scope: str = "explicit",
) -> ConfigFile:
    """Parse a JSON, JSONC, or TOML MCP configuration file."""
    resolved = path.expanduser().resolve()
    detected_client = client or infer_client_from_path(resolved)

    try:
        raw_text = resolved.read_text(encoding="utf-8-sig")
    except OSError as exc:
        return ConfigFile(
            path=resolved,
            client=detected_client,
            scope=scope,
            parse_error=f"Could not read file: {exc}",
        )

    suffix = resolved.suffix.lower()
    try:
        data = tomllib.loads(raw_text) if suffix == ".toml" else json.loads(strip_jsonc(raw_text))
    except Exception as exc:
        return ConfigFile(
            path=resolved,
            client=detected_client,
            scope=scope,
            parse_error=f"Parse error: {exc}",
        )

    if not isinstance(data, dict):
        return ConfigFile(
            path=resolved,
            client=detected_client,
            scope=scope,
            parse_error="Root configuration must be a JSON object or TOML table.",
        )

    servers = _extract_servers_from_mapping(data, resolved, detected_client, scope)
    return ConfigFile(
        path=resolved,
        client=detected_client,
        scope=scope,
        servers=servers,
    )


def discover_configs(
    *,
    paths: list[Path] | None = None,
    workspace: Path | None = None,
    include_user: bool = True,
    home: Path | None = None,
) -> list[ConfigFile]:
    """Discover and parse MCP configuration files.

    If `paths` is non-empty, only those files (or directories searched for known
    workspace configs) are parsed. Otherwise, both workspace and user configs are
    auto-discovered.
    """
    seen: set[Path] = set()
    results: list[ConfigFile] = []

    def _add(file_path: Path, client: str | None, scope: str) -> None:
        try:
            resolved = file_path.expanduser().resolve()
        except OSError:
            resolved = file_path
        if resolved in seen:
            return
        seen.add(resolved)
        results.append(parse_config_file(resolved, client=client, scope=scope))

    if paths:
        for item in paths:
            p = item.expanduser()
            if p.is_dir():
                for rel, client in WORKSPACE_CANDIDATES:
                    candidate = p / rel
                    if candidate.is_file():
                        _add(candidate, client, "workspace")
            else:
                scope = "workspace" if p.name in (".mcp.json", "mcp.json") else "explicit"
                _add(p, None, scope)
        return results

    ws = (workspace or Path.cwd()).expanduser().resolve()
    for rel, client in WORKSPACE_CANDIDATES:
        candidate = ws / rel
        if candidate.is_file():
            _add(candidate, client, "workspace")

    if include_user:
        for candidate, client in user_config_candidates(home=home):
            if candidate.is_file():
                cfg = parse_config_file(candidate, client=client, scope="user")
                # Skip unrelated global settings.json files that contain no MCP servers
                if cfg.servers or cfg.parse_error:
                    resolved = cfg.path
                    if resolved not in seen:
                        seen.add(resolved)
                        results.append(cfg)

    return results
