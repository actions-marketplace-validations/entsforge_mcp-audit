"""Safe config remediation helpers (`mcp-audit fix`, `disable`, `enable`)."""

from __future__ import annotations

import copy
import difflib
import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp_audit.discovery import strip_jsonc
from mcp_audit.models import ConfigFile
from mcp_audit.redaction import (
    SECRET_VALUE_PATTERNS,
    is_sensitive_key_name,
    redact_secret,
    redact_text,
)
from mcp_audit.rules import _is_env_reference, _is_placeholder

_AUTH_SCHEME_PREFIX_RE = re.compile(r"^(Bearer|Basic|Token|Digest|ApiKey)(\s+)(.+)$", re.IGNORECASE)
_TOP_LEVEL_CONTAINERS = ("mcpServers", "mcp_servers", "servers", "context_servers")


@dataclass
class FixChange:
    """Single secret migration or server toggle planned for a config file."""

    server_name: str
    location: str  # "env" | "header" | "toggle"
    key: str
    old_display: str  # Always redacted! Never store/render raw secrets here.
    new_value: str
    env_var: str | None = None


@dataclass
class FilePatch:
    """Planned modification for a single MCP configuration file."""

    path: Path
    client: str
    changes: list[FixChange] = field(default_factory=list)
    redacted_before: str = ""
    after_text: str = ""
    had_comments: bool = False
    skipped_reason: str | None = None

    def unified_diff(self) -> str:
        """Return a secret-safe unified diff (raw secrets are redacted in diff preview)."""
        if not self.changes or self.skipped_reason:
            return ""
        diff_lines = difflib.unified_diff(
            redact_text(self.redacted_before).splitlines(),
            redact_text(self.after_text).splitlines(),
            fromfile=f"a/{self.path}",
            tofile=f"b/{self.path}",
            lineterm="",
        )
        return "\n".join(diff_lines)


def _to_env_var_name(*parts: str) -> str:
    tokens: list[str] = []
    for part in parts:
        # Split camelCase then non-alnum
        spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", part)
        cleaned = re.sub(r"[^A-Za-z0-9]+", "_", spaced).strip("_").upper()
        if cleaned:
            tokens.append(cleaned)
    name = "_".join(tokens) or "MCP_SECRET"
    if name[0].isdigit():
        name = f"MCP_{name}"
    return name


def _iter_mutable_server_entries(data: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    """Return `(container_kind, server_name, entry_dict)` references inside parsed JSON."""
    found: list[tuple[str, str, dict[str, Any]]] = []

    def _collect(container_kind: str, block: Any, suffix: str = "") -> None:
        if isinstance(block, dict):
            for name, entry in block.items():
                if isinstance(entry, dict):
                    label = f"{name}{suffix}"
                    found.append((container_kind, label, entry))
        elif isinstance(block, list):
            for idx, entry in enumerate(block):
                if isinstance(entry, dict):
                    name = str(entry.get("name") or f"server-{idx + 1}")
                    found.append((container_kind, f"{name}{suffix}", entry))

    for key in _TOP_LEVEL_CONTAINERS:
        if key in data:
            _collect(key, data[key])

    experimental = data.get("experimental")
    if isinstance(experimental, dict) and "modelContextProtocolServers" in experimental:
        _collect("mcpServers", experimental["modelContextProtocolServers"])

    mcp_block = data.get("mcp")
    if isinstance(mcp_block, dict):
        if "servers" in mcp_block:
            _collect("servers", mcp_block["servers"])
        elif "mcpServers" in mcp_block:
            _collect("mcpServers", mcp_block["mcpServers"])

    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj_path, proj_cfg in projects.items():
            if isinstance(proj_cfg, dict) and "mcpServers" in proj_cfg:
                _collect("mcpServers", proj_cfg["mcpServers"], suffix=f" ({Path(str(proj_path)).name})")

    return found


def _load_json_config(path: Path) -> tuple[dict[str, Any] | None, bool, str | None]:
    """Load JSON/JSONC config file. Returns `(data, had_comments, skip_reason)`."""
    if path.suffix.lower() == ".toml":
        return None, False, "TOML files are not auto-edited yet (update manually to preserve comments)."
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        return None, False, f"Cannot read file: {exc}"

    had_comments = False
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        try:
            parsed = json.loads(strip_jsonc(raw))
            had_comments = True
        except json.JSONDecodeError as exc:
            return None, False, f"Invalid JSON/JSONC: {exc}"

    if not isinstance(parsed, dict):
        return None, had_comments, "Root JSON value is not an object."
    return parsed, had_comments, None


def _needs_secret_fix(key: str, val: str, *, is_header: bool) -> tuple[bool, str | None]:
    """Return `(should_replace, auth_scheme_or_none)` if `val` is a hardcoded secret."""
    if not isinstance(val, str):
        return False, None
    s = val.strip()
    if not s or _is_env_reference(s) or _is_placeholder(s):
        return False, None

    if is_header and key.lower() == "authorization":
        m = _AUTH_SCHEME_PREFIX_RE.match(s)
        if m:
            scheme, cred = m.group(1), m.group(3).strip()
            if len(cred) >= 6 and not _is_env_reference(cred) and not _is_placeholder(cred):
                return True, scheme
        if len(s) >= 6:
            return True, None

    if any(p.search(s) for _, p in SECRET_VALUE_PATTERNS):
        return True, None

    if is_sensitive_key_name(key) and len(s) >= 6:
        return True, None

    return False, None


def plan_secret_fixes(
    configs: list[ConfigFile],
    *,
    server_filter: set[str] | None = None,
) -> list[FilePatch]:
    """Plan secret migrations (hardcoded env/header literals -> `${ENV_VAR}`) without mutating files."""
    patches: list[FilePatch] = []
    seen_paths: set[Path] = set()

    for cfg in configs:
        resolved = cfg.path.resolve()
        if resolved in seen_paths or cfg.parse_error:
            continue
        seen_paths.add(resolved)

        data, had_comments, skip_reason = _load_json_config(cfg.path)
        if skip_reason is not None or data is None:
            patches.append(FilePatch(path=cfg.path, client=cfg.client, skipped_reason=skip_reason))
            continue

        redacted_data = copy.deepcopy(data)
        updated_data = copy.deepcopy(data)
        redacted_entries = _iter_mutable_server_entries(redacted_data)
        updated_entries = _iter_mutable_server_entries(updated_data)

        changes: list[FixChange] = []
        for (_, srv_name, red_entry), (_, _, upd_entry) in zip(redacted_entries, updated_entries, strict=True):
            if server_filter and srv_name not in server_filter:
                continue

            # 1. Hardcoded env secrets
            env_map = upd_entry.get("env")
            red_env = red_entry.get("env")
            if isinstance(env_map, dict) and isinstance(red_env, dict):
                for k, v in list(env_map.items()):
                    if not isinstance(v, str):
                        continue
                    should_fix, _ = _needs_secret_fix(str(k), v, is_header=False)
                    if should_fix:
                        env_var = _to_env_var_name(str(k))
                        replacement = f"${{{env_var}}}"
                        masked = redact_secret(v)
                        red_env[k] = masked
                        env_map[k] = replacement
                        changes.append(
                            FixChange(
                                server_name=srv_name,
                                location="env",
                                key=str(k),
                                old_display=masked,
                                new_value=replacement,
                                env_var=env_var,
                            )
                        )

            # 2. Hardcoded HTTP header secrets
            hdr_map = upd_entry.get("headers")
            red_hdr = red_entry.get("headers")
            if isinstance(hdr_map, dict) and isinstance(red_hdr, dict):
                for k, v in list(hdr_map.items()):
                    if not isinstance(v, str):
                        continue
                    should_fix, scheme = _needs_secret_fix(str(k), v, is_header=True)
                    if should_fix:
                        base_srv = srv_name.split(" (", 1)[0]
                        env_var = _to_env_var_name(base_srv, "TOKEN" if str(k).lower() == "authorization" else str(k))
                        replacement = f"{scheme} ${{{env_var}}}" if scheme else f"${{{env_var}}}"
                        masked = redact_secret(v)
                        red_hdr[k] = masked
                        hdr_map[k] = replacement
                        changes.append(
                            FixChange(
                                server_name=srv_name,
                                location="header",
                                key=str(k),
                                old_display=masked,
                                new_value=replacement,
                                env_var=env_var,
                            )
                        )

        if changes:
            patches.append(
                FilePatch(
                    path=cfg.path,
                    client=cfg.client,
                    changes=changes,
                    redacted_before=json.dumps(redacted_data, indent=2, ensure_ascii=False) + "\n",
                    after_text=json.dumps(updated_data, indent=2, ensure_ascii=False) + "\n",
                    had_comments=had_comments,
                )
            )

    return patches


def plan_server_states(
    configs: list[ConfigFile],
    desired_disabled: dict[str, bool],
) -> list[FilePatch]:
    """Plan per-server enable/disable transitions across discovered JSON config files.

    `desired_disabled` maps server name -> True (disable) or False (enable).
    Produces at most one FilePatch per config file even when toggling multiple servers.
    """
    normalized = {k.strip(): bool(v) for k, v in desired_disabled.items() if k.strip()}
    if not normalized:
        return []

    patches: list[FilePatch] = []
    seen_paths: set[Path] = set()

    for cfg in configs:
        resolved = cfg.path.resolve()
        if resolved in seen_paths or cfg.parse_error:
            continue
        seen_paths.add(resolved)

        data, had_comments, skip_reason = _load_json_config(cfg.path)
        if skip_reason is not None or data is None:
            if any(s.name in normalized or s.name.split(" (", 1)[0] in normalized for s in cfg.servers):
                patches.append(FilePatch(path=cfg.path, client=cfg.client, skipped_reason=skip_reason))
            continue

        before_text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        updated_data = copy.deepcopy(data)
        changes: list[FixChange] = []

        for container_kind, srv_name, entry in _iter_mutable_server_entries(updated_data):
            base_name = srv_name.split(" (", 1)[0]
            if srv_name in normalized:
                disable = normalized[srv_name]
            elif base_name in normalized:
                disable = normalized[base_name]
            else:
                continue

            if container_kind == "context_servers":
                # Zed uses `"enabled": false/true`
                cur_enabled = entry.get("enabled", True)
                target_enabled = not disable
                if bool(cur_enabled) == target_enabled and "enabled" in entry:
                    continue
                entry["enabled"] = target_enabled
                changes.append(
                    FixChange(
                        server_name=srv_name,
                        location="toggle",
                        key="enabled",
                        old_display=str(cur_enabled).lower(),
                        new_value=str(target_enabled).lower(),
                    )
                )
            else:
                # Standard MCP clients use `"disabled": true`
                cur_disabled = bool(entry.get("disabled", False)) or (entry.get("enabled") is False)
                if disable:
                    if cur_disabled and entry.get("disabled") is True:
                        continue
                    entry["disabled"] = True
                    if "enabled" in entry:
                        entry["enabled"] = False
                    changes.append(
                        FixChange(
                            server_name=srv_name,
                            location="toggle",
                            key="disabled",
                            old_display="false",
                            new_value="true",
                        )
                    )
                else:
                    if not cur_disabled and "disabled" not in entry:
                        continue
                    entry.pop("disabled", None)
                    if entry.get("enabled") is False:
                        entry["enabled"] = True
                    changes.append(
                        FixChange(
                            server_name=srv_name,
                            location="toggle",
                            key="disabled",
                            old_display="true",
                            new_value="false (removed)",
                        )
                    )

        if changes:
            patches.append(
                FilePatch(
                    path=cfg.path,
                    client=cfg.client,
                    changes=changes,
                    redacted_before=before_text,
                    after_text=json.dumps(updated_data, indent=2, ensure_ascii=False) + "\n",
                    had_comments=had_comments,
                )
            )

    return patches


def plan_server_toggle(
    configs: list[ConfigFile],
    server_names: list[str],
    *,
    disable: bool,
) -> list[FilePatch]:
    """Plan enabling or disabling named MCP server(s) across discovered JSON config files."""
    desired = {s.strip(): disable for s in server_names if s.strip()}
    return plan_server_states(configs, desired)


def apply_patches(patches: list[FilePatch], *, backup: bool = True) -> list[tuple[Path, Path | None]]:
    """Write planned FilePatch objects to disk, optionally creating `.bak` backups."""
    applied: list[tuple[Path, Path | None]] = []
    for patch in patches:
        if patch.skipped_reason or not patch.changes:
            continue
        bak_path: Path | None = None
        if backup:
            bak_path = patch.path.with_name(patch.path.name + ".bak")
            shutil.copy2(patch.path, bak_path)
        patch.path.write_text(patch.after_text, encoding="utf-8")
        applied.append((patch.path, bak_path))
    return applied
