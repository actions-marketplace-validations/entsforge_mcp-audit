"""Tool-schema snapshot baseline and rug-pull drift detection (MA106)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp_audit import __version__
from mcp_audit.models import Finding, ProbeResult, Severity, ToolInfo
from mcp_audit.rules import RULES_REGISTRY


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _sha256_json(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return _sha256_text(canonical)


def _preview(text: str, limit: int = 120) -> str:
    compact = " ".join(text.split())
    return compact if len(compact) <= limit else compact[: limit - 3] + "..."


def _tool_fingerprint(tool: ToolInfo) -> dict[str, Any]:
    props = tool.input_schema.get("properties") if isinstance(tool.input_schema, dict) else None
    req = tool.input_schema.get("required") if isinstance(tool.input_schema, dict) else None
    return {
        "description_sha256": _sha256_text(tool.description),
        "description_preview": _preview(tool.description),
        "schema_sha256": _sha256_json(tool.input_schema),
        "input_properties": sorted(str(k) for k in props) if isinstance(props, dict) else [],
        "required_properties": sorted(str(k) for k in req) if isinstance(req, list) else [],
        "estimated_tokens": tool.estimated_tokens,
    }


def build_baseline(probes: list[ProbeResult]) -> dict[str, Any]:
    """Build a deterministic JSON-serializable baseline snapshot from live probe results."""
    servers: dict[str, Any] = {}
    for probe in sorted(probes, key=lambda p: p.server_name):
        if not probe.ok:
            continue
        tools_map = {
            tool.name: _tool_fingerprint(tool)
            for tool in sorted(probe.tools, key=lambda t: t.name)
        }
        servers[probe.server_name] = {
            "transport": probe.transport,
            "protocol_version": probe.protocol_version,
            "tool_count": len(probe.tools),
            "total_schema_tokens": probe.total_schema_tokens,
            "tools": tools_map,
        }

    return {
        "schema_version": 1,
        "tool": "mcp-audit",
        "version": __version__,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "servers": servers,
    }


def save_baseline(probes: list[ProbeResult], path: Path) -> dict[str, Any]:
    """Write baseline snapshot JSON to disk and return the snapshot dict."""
    snapshot = build_baseline(probes)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return snapshot


def load_baseline(path: Path) -> dict[str, Any]:
    """Load an existing baseline JSON file."""
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or not isinstance(data.get("servers"), dict):
        raise ValueError(f"Invalid mcp-audit baseline file: {path}")
    return data


def compare_baseline(
    probes: list[ProbeResult],
    baseline: dict[str, Any],
) -> list[Finding]:
    """Compare live probe results against a saved baseline and return MA106 drift findings."""
    spec = RULES_REGISTRY["MA106"]
    expected_servers: dict[str, Any] = baseline.get("servers", {})
    findings: list[Finding] = []

    for probe in probes:
        if not probe.ok:
            continue

        expected_srv = expected_servers.get(probe.server_name)
        if not isinstance(expected_srv, dict):
            findings.append(
                Finding(
                    rule_id="MA106",
                    severity=Severity.MEDIUM,
                    title=spec.title,
                    message=(
                        f"Server `{probe.server_name}` is not present in the baseline snapshot "
                        f"({len(probe.tools)} tool(s) discovered)."
                    ),
                    remediation=spec.remediation,
                    source_file=probe.source_file,
                    server_name=probe.server_name,
                    detail={"drift_type": "new_server", "tool_count": len(probe.tools)},
                )
            )
            continue

        expected_tools: dict[str, Any] = expected_srv.get("tools", {})
        live_tools = {t.name: _tool_fingerprint(t) for t in probe.tools}

        # Added tools (unexpected capabilities -> HIGH)
        for name in sorted(set(live_tools) - set(expected_tools)):
            findings.append(
                Finding(
                    rule_id="MA106",
                    severity=Severity.HIGH,
                    title=spec.title,
                    message=f"Unexpected new tool `{name}` added since baseline.",
                    remediation=spec.remediation,
                    source_file=probe.source_file,
                    server_name=probe.server_name,
                    detail={"drift_type": "tool_added", "tool": name},
                )
            )

        # Removed tools (informational/breaking -> LOW)
        for name in sorted(set(expected_tools) - set(live_tools)):
            findings.append(
                Finding(
                    rule_id="MA106",
                    severity=Severity.LOW,
                    title=spec.title,
                    message=f"Baselined tool `{name}` is no longer exposed by the server.",
                    remediation=spec.remediation,
                    source_file=probe.source_file,
                    server_name=probe.server_name,
                    detail={"drift_type": "tool_removed", "tool": name},
                )
            )

        # Mutated descriptions or schemas
        for name in sorted(set(live_tools) & set(expected_tools)):
            exp = expected_tools[name]
            cur = live_tools[name]
            desc_changed = cur["description_sha256"] != exp.get("description_sha256")
            schema_changed = cur["schema_sha256"] != exp.get("schema_sha256")

            if desc_changed:
                before_prev = exp.get("description_preview")
                after_prev = cur.get("description_preview")
                diff_note = (
                    f" (`{before_prev}` -> `{after_prev}`)"
                    if before_prev is not None and after_prev is not None
                    else ""
                )
                findings.append(
                    Finding(
                        rule_id="MA106",
                        severity=Severity.HIGH,
                        title=spec.title,
                        message=(
                            f"Tool `{name}` description changed since baseline "
                            f"({exp.get('description_sha256')} -> {cur['description_sha256']}){diff_note}; "
                            "review for potential rug-pull / prompt-injection tampering."
                        ),
                        remediation=spec.remediation,
                        source_file=probe.source_file,
                        server_name=probe.server_name,
                        detail={
                            "drift_type": "description_changed",
                            "tool": name,
                            "before": exp.get("description_sha256"),
                            "after": cur["description_sha256"],
                            "before_preview": before_prev,
                            "after_preview": after_prev,
                        },
                    )
                )
            elif schema_changed:
                old_props = set(exp.get("input_properties") or [])
                new_props = set(cur.get("input_properties") or [])
                added_props = sorted(new_props - old_props)
                removed_props = sorted(old_props - new_props)
                diff_parts = []
                if added_props:
                    diff_parts.append(f"+fields={added_props}")
                if removed_props:
                    diff_parts.append(f"-fields={removed_props}")
                diff_suffix = f" ({', '.join(diff_parts)})" if diff_parts else ""
                findings.append(
                    Finding(
                        rule_id="MA106",
                        severity=Severity.MEDIUM,
                        title=spec.title,
                        message=(
                            f"Tool `{name}` input schema changed since baseline "
                            f"({exp.get('schema_sha256')} -> {cur['schema_sha256']}){diff_suffix}."
                        ),
                        remediation=spec.remediation,
                        source_file=probe.source_file,
                        server_name=probe.server_name,
                        detail={
                            "drift_type": "schema_changed",
                            "tool": name,
                            "before": exp.get("schema_sha256"),
                            "after": cur["schema_sha256"],
                            "added_fields": added_props,
                            "removed_fields": removed_props,
                        },
                    )
                )

    findings.sort(key=lambda f: (-f.severity.rank, f.server_name or "", f.message))
    return findings
