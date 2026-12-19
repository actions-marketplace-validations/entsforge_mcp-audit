"""MCP server profile presets (`save`/`list`/`use`/`delete`) and token-budget shrink planner."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp_audit.fixer import FilePatch, plan_server_states
from mcp_audit.models import ConfigFile, ProbeResult

_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$")


def default_profiles_path() -> Path:
    """Return the default user-level path for storing MCP profiles."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "mcp-audit" / "profiles.json"
    return Path.home() / ".config" / "mcp-audit" / "profiles.json"


def validate_profile_name(name: str) -> str:
    cleaned = name.strip()
    if not _PROFILE_NAME_RE.match(cleaned):
        raise ValueError(
            f"Invalid profile name `{name}`. Use 1-48 characters: letters, digits, `.`, `_`, or `-`."
        )
    return cleaned


@dataclass
class ProfileEntry:
    """Saved MCP server activation preset."""

    name: str
    enabled: list[str] = field(default_factory=list)
    disabled: list[str] = field(default_factory=list)
    description: str = ""
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": list(self.enabled),
            "disabled": list(self.disabled),
            "description": self.description,
            "updated_at": self.updated_at,
        }


def load_profiles(path: Path) -> dict[str, ProfileEntry]:
    """Load saved profiles from a JSON store (returns empty dict if file does not exist)."""
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to read profiles file `{path}`: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError(f"Invalid profiles file `{path}`: expected a JSON object.")

    block = raw.get("profiles", raw)
    if not isinstance(block, dict):
        raise ValueError(f"Invalid profiles file `{path}`: `profiles` must be a JSON object.")

    out: dict[str, ProfileEntry] = {}
    for name, item in block.items():
        if not isinstance(name, str) or not isinstance(item, dict):
            continue
        enabled = [str(s) for s in item.get("enabled", []) if isinstance(s, str)]
        disabled = [str(s) for s in item.get("disabled", []) if isinstance(s, str)]
        out[name] = ProfileEntry(
            name=name,
            enabled=sorted(set(enabled)),
            disabled=sorted(set(disabled)),
            description=str(item.get("description", "") or ""),
            updated_at=str(item.get("updated_at", "") or ""),
        )
    return out


def save_profiles(path: Path, profiles: dict[str, ProfileEntry]) -> None:
    """Persist profiles map atomically-ish with readable indentation."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": 1,
        "profiles": {name: profiles[name].to_dict() for name in sorted(profiles)},
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def capture_profile_state(
    configs: list[ConfigFile],
    name: str,
    *,
    description: str = "",
) -> ProfileEntry:
    """Capture current enabled/disabled server states from discovered configs."""
    valid_name = validate_profile_name(name)
    enabled_set: set[str] = set()
    disabled_set: set[str] = set()

    for cfg in configs:
        if cfg.parse_error:
            continue
        for srv in cfg.servers:
            base = srv.name.split(" (", 1)[0]
            if srv.disabled:
                disabled_set.add(base)
            else:
                enabled_set.add(base)

    # If a server is active in at least one config, treat it as enabled in the preset
    disabled_only = disabled_set - enabled_set
    return ProfileEntry(
        name=valid_name,
        enabled=sorted(enabled_set),
        disabled=sorted(disabled_only),
        description=description.strip(),
        updated_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


def plan_profile_apply(
    configs: list[ConfigFile],
    profile: ProfileEntry,
    *,
    strict: bool = False,
) -> list[FilePatch]:
    """Build FilePatches to switch discovered configs to `profile`.

    By default, enables servers listed in `profile.enabled` and disables servers listed in
    `profile.disabled`. When `strict=True`, any other discovered server not listed in
    `profile.enabled` is also disabled.
    """
    desired: dict[str, bool] = {}
    for srv in profile.disabled:
        desired[srv] = True
    for srv in profile.enabled:
        desired[srv] = False

    if strict:
        enabled_set = set(profile.enabled)
        for cfg in configs:
            if cfg.parse_error:
                continue
            for s in cfg.servers:
                base = s.name.split(" (", 1)[0]
                if base not in enabled_set and s.name not in enabled_set:
                    desired[base] = True

    return plan_server_states(configs, desired)


@dataclass
class BudgetShrinkPlan:
    """Recommended server disable plan to fit MCP schema overhead inside a token budget."""

    budget_tokens: int
    current_tokens: int
    projected_tokens: int
    to_disable: list[tuple[str, int]] = field(default_factory=list)
    kept: list[tuple[str, int]] = field(default_factory=list)
    pinned_kept: list[str] = field(default_factory=list)
    budget_met: bool = True

    @property
    def saved_tokens(self) -> int:
        return max(0, self.current_tokens - self.projected_tokens)

    def to_dict(self) -> dict[str, Any]:
        return {
            "budget_tokens": self.budget_tokens,
            "current_tokens": self.current_tokens,
            "projected_tokens": self.projected_tokens,
            "saved_tokens": self.saved_tokens,
            "budget_met": self.budget_met,
            "to_disable": [{"server": n, "tokens": t} for n, t in self.to_disable],
            "kept": [{"server": n, "tokens": t} for n, t in self.kept],
            "pinned_kept": list(self.pinned_kept),
        }


def compute_budget_shrink(
    probes: list[ProbeResult],
    *,
    budget_tokens: int,
    keep_servers: set[str] | None = None,
) -> BudgetShrinkPlan:
    """Select the heaviest servers to disable until total schema tokens <= `budget_tokens`.

    Servers listed in `keep_servers` are never recommended for disabling.
    """
    if budget_tokens < 0:
        raise ValueError("Budget must be a non-negative integer.")

    keep_set = {k.strip() for k in (keep_servers or set()) if k.strip()}
    ok_probes = [p for p in probes if p.ok]
    # Deduplicate by server name keeping highest measured token count if duplicated across configs
    by_name: dict[str, int] = {}
    for p in ok_probes:
        base = p.server_name.split(" (", 1)[0]
        by_name[base] = max(by_name.get(base, 0), int(p.total_schema_tokens))

    current_total = sum(by_name.values())
    ranked = sorted(by_name.items(), key=lambda kv: (-kv[1], kv[0].lower()))

    remaining = current_total
    to_disable: list[tuple[str, int]] = []
    kept: list[tuple[str, int]] = []
    pinned_kept: list[str] = []

    for name, tok in ranked:
        if name in keep_set:
            kept.append((name, tok))
            pinned_kept.append(name)
            continue
        if remaining > budget_tokens and tok > 0:
            to_disable.append((name, tok))
            remaining -= tok
        else:
            kept.append((name, tok))

    return BudgetShrinkPlan(
        budget_tokens=budget_tokens,
        current_tokens=current_total,
        projected_tokens=remaining,
        to_disable=to_disable,
        kept=kept,
        pinned_kept=sorted(pinned_kept),
        budget_met=remaining <= budget_tokens,
    )
