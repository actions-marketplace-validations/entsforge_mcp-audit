"""Output formatters (Terminal Table, JSON, Markdown, SARIF 2.1.0) for mcp-audit."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from mcp_audit import __version__
from mcp_audit.capabilities import (
    CAPABILITY_LABELS,
    CAPABILITY_ORDER,
    CapabilitySummary,
    summarize_capabilities,
)
from mcp_audit.models import AuditReport, ConfigFile, Finding, ProbeResult, ServerConfig, Severity
from mcp_audit.redaction import (
    is_sensitive_key_name,
    redact_args,
    redact_text,
    redact_url,
    redact_value,
)
from mcp_audit.rules import RULES_REGISTRY, _is_env_reference
from mcp_audit.tokens import build_token_profile, context_window_percent, render_share_bar


def _safe_finding(finding: Finding) -> Finding:
    """Defense-in-depth choke point ensuring no finding ever renders raw secrets."""
    return Finding(
        rule_id=finding.rule_id,
        severity=finding.severity,
        title=finding.title,
        message=redact_text(finding.message),
        remediation=finding.remediation,
        source_file=finding.source_file,
        server_name=finding.server_name,
        detail=redact_value(finding.detail),
    )

_ANSI_RESET = "\033[0m"
_ANSI_BOLD = "\033[1m"
_ANSI_DIM = "\033[2m"
_ANSI_RED = "\033[31m"
_ANSI_BRIGHT_RED = "\033[91m"
_ANSI_YELLOW = "\033[33m"
_ANSI_CYAN = "\033[36m"
_ANSI_GREEN = "\033[32m"
_ANSI_GRAY = "\033[90m"


def supports_color(no_color_flag: bool = False) -> bool:
    if no_color_flag or os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return sys.stdout.isatty()


def _style(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{_ANSI_RESET}" if enabled else text


def _severity_badge(sev: Severity, color: bool) -> str:
    label = f"{sev.value.upper():<8}"
    if not color:
        return f"[{label.strip()}]"
    palette = {
        Severity.CRITICAL: _ANSI_BOLD + _ANSI_BRIGHT_RED,
        Severity.HIGH: _ANSI_RED,
        Severity.MEDIUM: _ANSI_YELLOW,
        Severity.LOW: _ANSI_CYAN,
        Severity.INFO: _ANSI_GRAY,
    }
    return _style(f"[{sev.value.upper()}]", palette[sev], True)


def _short_path(path: Path | None) -> str:
    if path is None:
        return "<global>"
    try:
        return str(path.relative_to(Path.cwd()))
    except ValueError:
        return str(path)


def format_table(
    report: AuditReport,
    *,
    color: bool = True,
    context_window: int = 128_000,
    quiet: bool = False,
) -> str:
    """Render a human-friendly terminal report."""
    lines: list[str] = []
    lines.append(
        _style(f"mcp-audit v{__version__}", _ANSI_BOLD + _ANSI_CYAN, color)
        + _style(" — MCP Security & Token Budget Auditor", _ANSI_DIM, color)
    )
    lines.append("")

    counts = report.count_by_severity()
    summary_parts = [
        f"Configs: {len(report.configs)}",
        f"Servers: {len(report.servers)}",
        f"Findings: {len(report.findings)}",
    ]
    if report.probes:
        pct = context_window_percent(report.total_schema_tokens, context_window)
        is_exact = report.token_counting_mode != "estimated"
        prefix = "" if is_exact else "~"
        mode_tag = (
            report.token_counting_mode.split(":", 1)[1]
            if report.token_counting_mode.startswith("tiktoken:")
            else ("exact" if is_exact else "est")
        )
        summary_parts.append(
            f"Schema tokens: {prefix}{report.total_schema_tokens:,} ({pct:.1f}% of {context_window // 1000}k, {mode_tag})"
        )
    lines.append("  " + "  |  ".join(summary_parts))

    sev_bar = (
        f"  CRITICAL: {counts['critical']}   "
        f"HIGH: {counts['high']}   "
        f"MEDIUM: {counts['medium']}   "
        f"LOW: {counts['low']}   "
        f"INFO: {counts['info']}"
    )
    lines.append(_style(sev_bar, _ANSI_DIM, color))

    if report.policy_file or report.suppressed_count or report.ignored_rules or report.ignored_servers:
        notes: list[str] = []
        if report.policy_file:
            notes.append(f"policy={_short_path(report.policy_file)}")
        if report.suppressed_count:
            notes.append(f"suppressed={report.suppressed_count}")
        if report.ignored_rules:
            notes.append(f"ignored_rules={','.join(report.ignored_rules)}")
        if report.ignored_servers:
            notes.append(f"ignored_servers={','.join(report.ignored_servers)}")
        notice = "  Note: " + "; ".join(notes) + " (pass --no-config to ignore local policy)"
        lines.append(_style(notice, _ANSI_YELLOW, color))

    if quiet:
        return "\n".join(lines)

    lines.append("")

    if not report.configs:
        lines.append(_style("No MCP configuration files found.", _ANSI_YELLOW, color))
        return "\n".join(lines)

    # Live probe breakdown
    if report.probes:
        is_exact = report.token_counting_mode != "estimated"
        per_tool_exact = report.token_counting_mode.startswith("tiktoken:")
        tok_prefix = "" if is_exact else "~"
        total_mcp_tokens = report.total_schema_tokens
        lines.append(_style("Live Probe & Token Budget", _ANSI_BOLD, color))
        lines.append(
            f"  {'SERVER':<22} {'STATUS':<7} {'LATENCY':>9} {'TOOLS':>6} {'TOKENS':>9} {'CTX %':>7} {'MCP %':>7}"
        )
        lines.append("  " + "-" * 74)
        for p in report.probes:
            status = _style("OK", _ANSI_GREEN, color) if p.ok else _style("FAIL", _ANSI_RED, color)
            status_pad = "OK     " if p.ok else "FAIL   "
            status_cell = status + status_pad[len("OK" if p.ok else "FAIL") :]
            lat = f"{p.latency_ms:.0f}ms"
            tools_str = str(len(p.tools)) if p.ok else "-"
            tok_str = f"{tok_prefix}{p.total_schema_tokens:,}" if p.ok else "-"
            pct_str = f"{context_window_percent(p.total_schema_tokens, context_window):.1f}%" if p.ok else "-"
            share_str = (
                f"{(p.total_schema_tokens / total_mcp_tokens * 100.0):.1f}%"
                if p.ok and total_mcp_tokens > 0
                else ("0.0%" if p.ok else "-")
            )
            name = p.server_name if len(p.server_name) <= 22 else p.server_name[:19] + "..."
            lines.append(
                f"  {name:<22} {status_cell} {lat:>9} {tools_str:>6} {tok_str:>9} {pct_str:>7} {share_str:>7}"
            )
            if p.ok and p.tools:
                heaviest = sorted(p.tools, key=lambda t: -t.estimated_tokens)[:3]
                tool_prefix = "" if per_tool_exact else "~"
                top_str = ", ".join(f"{t.name} ({tool_prefix}{t.estimated_tokens}t)" for t in heaviest)
                top_label = "top tools (est)" if (is_exact and not per_tool_exact) else "top tools"
                lines.append(_style(f"    {top_label}: {top_str}", _ANSI_DIM, color))
            elif not p.ok and p.error:
                lines.append(_style(f"    error: {p.error}", _ANSI_RED, color))
        lines.append("")

        profile = build_token_profile(report.probes, context_window=context_window)
        ranked_servers = [s for s in profile["servers"] if s["tokens"] > 0]
        if ranked_servers:
            ctx_label = f"{context_window // 1000}k" if context_window >= 1000 else str(context_window)
            lines.append(_style(f"Token Budget Savings ({ctx_label} context)", _ANSI_BOLD, color))
            total_ctx_pct = context_window_percent(profile["total_schema_tokens"], context_window)
            lines.append(
                f"  Total MCP overhead: {tok_prefix}{profile['total_schema_tokens']:,} tokens "
                f"({total_ctx_pct:.1f}% of {ctx_label}) "
                f"across {profile['probed_ok_servers']} server(s)"
            )
            for idx, entry in enumerate(ranked_servers[:5], start=1):
                bar = render_share_bar(entry["mcp_share_pct"], width=20)
                sname = entry["server_name"]
                if len(sname) > 16:
                    sname = sname[:13] + "..."
                sav = entry["savings_if_disabled"]
                red_str = f"-{sav['mcp_overhead_reduction_pct']:.1f}%"
                freed_ctx = context_window_percent(sav["tokens"], context_window)
                lines.append(
                    f"  #{idx} {sname:<16} {bar} "
                    f"{red_str:>7} MCP "
                    f"(-{sav['tokens']:,}t, frees {freed_ctx:.1f}% ctx)"
                )
            top = ranked_servers[0]
            top_sav = top["savings_if_disabled"]
            top_freed_ctx = context_window_percent(top_sav["tokens"], context_window)
            tip = (
                f"  Tip: Disabling `{top['server_name']}` cuts MCP schema tokens by "
                f"{top_sav['mcp_overhead_reduction_pct']:.1f}% "
                f"(-{top_sav['tokens']:,}t, freeing {top_freed_ctx:.1f}% of {ctx_label} context)."
            )
            lines.append(_style(tip, _ANSI_CYAN, color))
            lines.append("")

    # Findings list
    if not report.findings:
        lines.append(_style("No issues detected. Your MCP configuration looks clean!", _ANSI_GREEN + _ANSI_BOLD, color))
        return "\n".join(lines)

    lines.append(_style("Findings", _ANSI_BOLD, color))
    for raw_f in report.findings:
        f = _safe_finding(raw_f)
        badge = _severity_badge(f.severity, color)
        loc_parts = []
        if f.server_name:
            loc_parts.append(f"server={f.server_name}")
        if f.source_file:
            loc_parts.append(_short_path(f.source_file))
        loc = f" ({', '.join(loc_parts)})" if loc_parts else ""
        lines.append(f"  {badge} {_style(f.rule_id, _ANSI_BOLD, color)}{_style(loc, _ANSI_DIM, color)}")
        lines.append(f"    {f.message}")
        lines.append(_style(f"    Fix: {f.remediation}", _ANSI_DIM, color))

    return "\n".join(lines)


def format_json(report: AuditReport, *, context_window: int = 128_000) -> str:
    """Render report as formatted JSON."""
    data = report.to_dict()
    data["findings"] = [_safe_finding(f).to_dict() for f in report.findings]
    payload: dict[str, Any] = {
        "tool": "mcp-audit",
        "version": __version__,
        **data,
    }
    if report.probes:
        payload["token_profile"] = build_token_profile(report.probes, context_window=context_window)
    return json.dumps(payload, indent=2, ensure_ascii=False)


def format_markdown(report: AuditReport, *, context_window: int = 128_000) -> str:
    """Render report as GitHub-flavored Markdown (ideal for PR comments)."""
    counts = report.count_by_severity()
    lines: list[str] = [
        f"## mcp-audit Report (`v{__version__}`)",
        "",
        (
            f"- **Configs scanned:** {len(report.configs)} | "
            f"**Servers:** {len(report.servers)} | "
            f"**Findings:** {len(report.findings)}"
        ),
        (
            f"- **Severity:** Critical `{counts['critical']}` · High `{counts['high']}` · "
            f"Medium `{counts['medium']}` · Low `{counts['low']}` · Info `{counts['info']}`"
        ),
    ]
    is_exact = report.token_counting_mode != "estimated"
    tok_prefix = "" if is_exact else "~"
    if report.probes:
        pct = context_window_percent(report.total_schema_tokens, context_window)
        budget_label = "Exact MCP Schema Budget" if is_exact else "Estimated MCP Schema Budget"
        lines.append(
            f"- **{budget_label}:** {tok_prefix}{report.total_schema_tokens:,} tokens "
            f"({pct:.1f}% of {context_window:,}-token context window)"
        )
    if report.policy_file or report.suppressed_count:
        lines.append(
            f"- **Policy Active:** `{_short_path(report.policy_file)}` "
            f"(suppressed `{report.suppressed_count}` finding(s); ignored rules: `{', '.join(report.ignored_rules) or 'none'}`)"
        )
    lines.append("")

    if report.probes:
        total_mcp_tokens = report.total_schema_tokens
        tok_col = "Exact Tokens" if is_exact else "Est. Tokens"
        lines.extend(
            [
                "### Live Probe & Token Budget",
                "",
                f"| Server | Status | Latency | Tools | {tok_col} | Context % | MCP % |",
                "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for p in report.probes:
            status = "OK" if p.ok else f"FAIL (`{p.error}`)"
            pct = context_window_percent(p.total_schema_tokens, context_window)
            share_pct = (p.total_schema_tokens / total_mcp_tokens * 100.0) if total_mcp_tokens > 0 else 0.0
            lines.append(
                f"| `{p.server_name}` | {status} | {p.latency_ms:.0f}ms | "
                f"{len(p.tools) if p.ok else '-'} | "
                f"{f'{tok_prefix}{p.total_schema_tokens:,}' if p.ok else '-'} | "
                f"{f'{pct:.1f}%' if p.ok else '-'} | "
                f"{f'{share_pct:.1f}%' if p.ok else '-'} |"
            )
        lines.append("")

        profile = build_token_profile(report.probes, context_window=context_window)
        ranked_servers = [s for s in profile["servers"] if s["tokens"] > 0]
        if ranked_servers:
            ctx_label = f"{context_window // 1000}k" if context_window >= 1000 else str(context_window)
            lines.extend(["### Token Budget Savings", ""])
            for entry in ranked_servers[:5]:
                sav = entry["savings_if_disabled"]
                freed_ctx = context_window_percent(sav["tokens"], context_window)
                lines.append(
                    f"- Disable `{entry['server_name']}` -> saves **{tok_prefix}{sav['tokens']:,} tokens** "
                    f"(**-{sav['mcp_overhead_reduction_pct']:.1f}%** of MCP overhead, "
                    f"frees **{freed_ctx:.1f}%** of {ctx_label} context)"
                )
            lines.append("")

    if not report.findings:
        lines.append("No issues detected.")
        return "\n".join(lines)

    lines.extend(
        [
            "### Findings",
            "",
            "| Severity | Rule | Server | Location | Message |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for raw_f in report.findings:
        f = _safe_finding(raw_f)
        msg = f.message.replace("|", "\\|")
        srv = f"`{f.server_name}`" if f.server_name else "-"
        loc = f"`{_short_path(f.source_file)}`" if f.source_file else "-"
        lines.append(f"| **{f.severity.value.upper()}** | `{f.rule_id}` | {srv} | {loc} | {msg} |")

    return "\n".join(lines)


def _find_server_line(
    source_file: Path | None,
    server_name: str | None,
    file_cache: dict[Path, list[str]],
) -> int:
    """Locate the 1-based line number where `server_name` is defined in `source_file`."""
    if not source_file or not server_name:
        return 1
    lines = file_cache.get(source_file)
    if lines is None:
        try:
            lines = source_file.read_text(encoding="utf-8-sig").splitlines()
        except OSError:
            lines = []
        file_cache[source_file] = lines

    if not lines:
        return 1

    escaped = re.escape(server_name)
    json_key_re = re.compile(rf'"{escaped}"\s*:')
    toml_tbl_re = re.compile(rf'^\s*\[mcp_servers\.(?:"{escaped}"|{escaped})\]')
    name_prop_re = re.compile(rf'"name"\s*:\s*"{escaped}"')

    for idx, line in enumerate(lines, start=1):
        if json_key_re.search(line) or toml_tbl_re.search(line) or name_prop_re.search(line):
            return idx
    return 1


def format_sarif(report: AuditReport) -> str:
    """Render report as SARIF 2.1.0 for GitHub Code Scanning & CI tools."""
    rules: list[dict[str, Any]] = []
    for spec in RULES_REGISTRY.values():
        rules.append(
            {
                "id": spec.rule_id,
                "name": spec.rule_id,
                "shortDescription": {"text": spec.title},
                "fullDescription": {"text": spec.description},
                "help": {
                    "text": f"{spec.description}\n\nRemediation: {spec.remediation}",
                },
                "defaultConfiguration": {"level": spec.default_severity.sarif_level},
                "properties": {
                    "tags": ["mcp", spec.category],
                    "security-severity": (
                        "9.5"
                        if spec.default_severity == Severity.CRITICAL
                        else "7.5"
                        if spec.default_severity == Severity.HIGH
                        else "5.0"
                        if spec.default_severity == Severity.MEDIUM
                        else "2.5"
                    ),
                },
            }
        )

    file_cache: dict[Path, list[str]] = {}
    results: list[dict[str, Any]] = []
    for raw_f in report.findings:
        f = _safe_finding(raw_f)
        uri = _short_path(f.source_file).replace("\\", "/") if f.source_file else "mcp-config"
        start_line = _find_server_line(f.source_file, f.server_name, file_cache)
        result: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": f.severity.sarif_level,
            "message": {
                "text": (
                    f"[{f.server_name}] {f.message} Fix: {f.remediation}"
                    if f.server_name
                    else f"{f.message} Fix: {f.remediation}"
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": start_line},
                    }
                }
            ],
        }
        results.append(result)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-audit",
                        "version": __version__,
                        "informationUri": "https://github.com/entsforge/mcp-audit",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def format_discovery(configs: list[ConfigFile], *, color: bool = True) -> str:
    """Format discovered MCP configs and servers."""
    if not configs:
        return _style("No MCP configuration files discovered.", _ANSI_YELLOW, color)

    lines = [_style(f"Discovered {len(configs)} MCP config file(s)", _ANSI_BOLD + _ANSI_CYAN, color), ""]
    for cfg in configs:
        header = f"  {_short_path(cfg.path)}  [{cfg.client}, {cfg.scope}]"
        lines.append(_style(header, _ANSI_BOLD, color))
        if cfg.parse_error:
            lines.append(_style(f"    parse error: {cfg.parse_error}", _ANSI_RED, color))
            continue
        if not cfg.servers:
            lines.append(_style("    (no servers defined)", _ANSI_DIM, color))
            continue
        for srv in cfg.servers:
            disabled = " [disabled]" if srv.disabled else ""
            lines.append(
                f"    - {srv.name} ({srv.transport}){disabled}: {_style(srv.target_summary, _ANSI_DIM, color)}"
            )
    return "\n".join(lines)


def format_rules(*, color: bool = True) -> str:
    """Format all registered audit rules."""
    lines = [
        _style(f"mcp-audit Rules ({len(RULES_REGISTRY)} total)", _ANSI_BOLD + _ANSI_CYAN, color),
        "",
        f"  {'ID':<7} {'SEVERITY':<10} {'CATEGORY':<13} TITLE",
        "  " + "-" * 72,
    ]
    for spec in RULES_REGISTRY.values():
        lines.append(
            f"  {spec.rule_id:<7} {spec.default_severity.value.upper():<10} "
            f"{spec.category:<13} {spec.title}"
        )
    return "\n".join(lines)


_HIGH_RISK_RULES = frozenset({"MA001", "MA003", "MA004", "MA011", "MA101"})


def compute_check_verdict(
    findings: list[Finding],
    probe: ProbeResult | None,
    capabilities: CapabilitySummary | None,
    *,
    context_window: int = 128_000,
    dry_run: bool = False,
) -> tuple[str, list[str]]:
    """Compute pre-install X-Ray verdict (`PASS`, `CAUTION`, `HIGH RISK`) and reasons."""
    reasons: list[str] = []

    critical_rules = sorted({f.rule_id for f in findings if f.severity == Severity.CRITICAL})
    high_risk_hits = sorted(
        {
            f.rule_id
            for f in findings
            if f.severity in (Severity.CRITICAL, Severity.HIGH) and f.rule_id in _HIGH_RISK_RULES
        }
    )

    if critical_rules:
        reasons.append(f"critical finding(s): {', '.join(critical_rules)}")
    if high_risk_hits:
        extra = [r for r in high_risk_hits if r not in critical_rules]
        if extra:
            reasons.append(f"high-risk finding(s): {', '.join(extra)}")
    if probe is not None and not probe.ok:
        reasons.append("live probe failed")

    if reasons:
        return "HIGH RISK", reasons

    caution_reasons: list[str] = []
    other_high_med = sorted(
        {f.rule_id for f in findings if f.severity in (Severity.HIGH, Severity.MEDIUM)}
    )
    if other_high_med:
        caution_reasons.append(f"findings: {', '.join(other_high_med)}")

    if capabilities is not None:
        if capabilities.counts.get("shell_exec", 0) > 0:
            caution_reasons.append(f"{capabilities.counts['shell_exec']} shell/exec tool(s)")
        if capabilities.counts.get("destructive", 0) > 0:
            caution_reasons.append(f"{capabilities.counts['destructive']} destructive tool(s)")

    if probe is not None and probe.ok and context_window > 0:
        pct = context_window_percent(probe.total_schema_tokens, context_window)
        if pct >= 5.0:
            caution_reasons.append(f"high token footprint ({pct:.1f}% of {context_window // 1000}k)")

    if caution_reasons:
        return "CAUTION", caution_reasons

    if dry_run:
        return "PASS", ["static checks clean (dry-run; server not executed)"]
    return "PASS", ["no high-risk findings or exec/destructive tools detected"]


def _env_var_placeholder(server_name: str, key: str) -> str:
    raw = f"{server_name}_{key}".upper()
    cleaned = re.sub(r"[^A-Z0-9]+", "_", raw).strip("_")
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"MCP_{cleaned}"
    return f"${{{cleaned}}}"


def build_safe_config_snippet(server: ServerConfig) -> dict[str, Any]:
    """Build a secret-safe `mcpServers` JSON snippet for copy-pasting into client configs."""
    entry: dict[str, Any] = {}
    if server.transport == "stdio" and server.command:
        entry["command"] = server.command
        if server.args:
            entry["args"] = redact_args(server.args)
        if server.env:
            safe_env: dict[str, str] = {}
            for k, v in server.env.items():
                if _is_env_reference(v):
                    safe_env[k] = v
                elif is_sensitive_key_name(k) or redact_text(v) != v:
                    safe_env[k] = f"${{{k}}}"
                else:
                    safe_env[k] = redact_text(v)
            entry["env"] = safe_env
    elif server.url:
        entry["url"] = redact_url(server.url)
        if server.headers:
            safe_headers: dict[str, str] = {}
            for k, v in server.headers.items():
                if _is_env_reference(v):
                    safe_headers[k] = v
                elif is_sensitive_key_name(k) or redact_text(v) != v:
                    scheme_match = re.match(r"^(Bearer|Basic|Token|ApiKey)\s+", v, re.IGNORECASE)
                    placeholder = _env_var_placeholder(server.name, k)
                    if scheme_match:
                        safe_headers[k] = f"{scheme_match.group(1)} {placeholder}"
                    else:
                        safe_headers[k] = placeholder
                else:
                    safe_headers[k] = redact_text(v)
            entry["headers"] = safe_headers

    return {"mcpServers": {server.name: entry}}


def _check_pin_hint(server: ServerConfig, probe: ProbeResult | None) -> str | None:
    if server.transport != "stdio" or not server.command or probe is None or not probe.ok:
        return None
    cmd = Path(server.command).name.lower()
    if cmd not in ("npx", "npx.cmd", "uvx", "uvx.exe"):
        return None
    version = str(probe.server_info.get("version", "") or "").strip()
    if not version or not re.match(r"^[0-9]+\.[0-9]+", version):
        return None
    op = "@" if cmd.startswith("npx") else "=="
    return f"Server reported version {version}; consider pinning your package argument with `{op}{version}`."


def format_check_table(
    server: ServerConfig,
    findings: list[Finding],
    probe: ProbeResult | None,
    *,
    capabilities: CapabilitySummary | None = None,
    color: bool = True,
    context_window: int = 128_000,
    token_counting_mode: str = "estimated",
    top_n: int = 8,
    dry_run: bool = False,
) -> str:
    """Render a pre-install MCP X-Ray report for terminal output."""
    if capabilities is None and probe is not None and probe.ok:
        capabilities = summarize_capabilities(probe.tools)

    verdict, reasons = compute_check_verdict(
        findings, probe, capabilities, context_window=context_window, dry_run=dry_run
    )
    verdict_colors = {
        "PASS": _ANSI_BOLD + _ANSI_GREEN,
        "CAUTION": _ANSI_BOLD + _ANSI_YELLOW,
        "HIGH RISK": _ANSI_BOLD + _ANSI_BRIGHT_RED,
    }

    lines: list[str] = []
    lines.append(
        _style(f"mcp-audit v{__version__}", _ANSI_BOLD + _ANSI_CYAN, color)
        + _style(" — Pre-Install MCP Server X-Ray", _ANSI_DIM, color)
    )
    lines.append("")
    lines.append(f"  Target:    {server.name} ({server.transport}) — {server.target_summary}")
    lines.append(
        "  Verdict:   "
        + _style(f"[{verdict}]", verdict_colors[verdict], color)
        + f" ({'; '.join(reasons)})"
    )

    if dry_run:
        lines.append(
            _style(
                "  Mode:      Dry run (static checks only; server process was NOT executed)",
                _ANSI_YELLOW,
                color,
            )
        )
    elif probe is not None:
        if probe.ok:
            pct = context_window_percent(probe.total_schema_tokens, context_window)
            is_exact = token_counting_mode != "estimated"
            prefix = "" if is_exact else "~"
            mode_tag = (
                token_counting_mode.split(":", 1)[1]
                if token_counting_mode.startswith("tiktoken:")
                else ("exact" if is_exact else "est")
            )
            srv_label = probe.server_info.get("name", "")
            srv_ver = probe.server_info.get("version", "")
            if srv_label:
                id_text = f"{srv_label} {srv_ver}".strip()
                lines.append(f"  Server:    {id_text}  (protocol {probe.protocol_version or 'unknown'})")
            lines.append(
                f"  Footprint: {len(probe.tools)} tool(s), {probe.resources_count} resource(s), "
                f"{probe.prompts_count} prompt(s)  |  {prefix}{probe.total_schema_tokens:,} tokens "
                f"({pct:.1f}% of {context_window // 1000}k, {mode_tag})  |  {probe.latency_ms:.0f}ms"
            )
        else:
            lines.append(
                _style(
                    f"  Probe err: {redact_text(probe.error or 'unknown error')}",
                    _ANSI_RED,
                    color,
                )
            )

    if capabilities is not None and capabilities.tools:
        lines.append("")
        source_note = (
            f"{capabilities.annotated_tools} annotated, {capabilities.inferred_tools} inferred"
        )
        lines.append(_style(f"Capability Profile ({source_note})", _ANSI_BOLD, color))
        for cap in CAPABILITY_ORDER:
            cnt = capabilities.counts.get(cap, 0)
            if cnt == 0:
                continue
            label = CAPABILITY_LABELS[cap]
            bar = render_share_bar((cnt / len(capabilities.tools)) * 100.0, width=16)
            cap_color = (
                _ANSI_RED
                if cap in ("shell_exec", "destructive")
                else (_ANSI_YELLOW if cap in ("file_write", "network") else _ANSI_GREEN)
            )
            lines.append(
                f"  {_style(f'{label:<20}', cap_color, color)} {cnt:>3}  {bar}"
            )

        ranked_tools = sorted(
            capabilities.tools,
            key=lambda t: (
                0 if t.risk == "high" else (1 if t.risk == "medium" else 2),
                -t.estimated_tokens,
                t.name,
            ),
        )
        shown = ranked_tools[: max(1, top_n)]
        lines.append("")
        lines.append(_style(f"Notable Tools (top {len(shown)} of {len(capabilities.tools)} by risk & tokens)", _ANSI_BOLD, color))
        lines.append(f"  {'TOOL':<32} {'RISK':<8} {'TOKENS':>8}  {'CAPABILITIES':<26} SOURCE")
        lines.append("  " + "-" * 86)
        is_exact_tool = token_counting_mode.startswith("tiktoken:")
        t_prefix = "" if is_exact_tool else "~"
        for tc in shown:
            tname = tc.name if len(tc.name) <= 32 else tc.name[:29] + "..."
            risk_col = (
                _ANSI_RED if tc.risk == "high" else (_ANSI_YELLOW if tc.risk == "medium" else _ANSI_GREEN)
            )
            tags_str = ", ".join(tc.tags)
            if len(tags_str) > 26:
                tags_str = tags_str[:23] + "..."
            lines.append(
                f"  {tname:<32} {_style(f'{tc.risk.upper():<8}', risk_col, color)} "
                f"{f'{t_prefix}{tc.estimated_tokens:,}':>8}  {tags_str:<26} {tc.source}"
            )

    lines.append("")
    if not findings:
        lines.append(_style("Security Findings: none.", _ANSI_GREEN, color))
    else:
        lines.append(_style(f"Security Findings ({len(findings)})", _ANSI_BOLD, color))
        for raw_f in sorted(findings, key=lambda item: (-item.severity.rank, item.rule_id)):
            f = _safe_finding(raw_f)
            badge = _severity_badge(f.severity, color)
            lines.append(f"  {badge} {f.rule_id}  {f.title}")
            lines.append(f"      {f.message}")
            lines.append(_style(f"      Fix: {f.remediation}", _ANSI_DIM, color))

    snippet_json = redact_text(json.dumps(build_safe_config_snippet(server), indent=2, ensure_ascii=False))
    lines.append("")
    lines.append(_style("Safe Config Snippet (secrets redacted)", _ANSI_BOLD, color))
    for sl in snippet_json.splitlines():
        lines.append(f"  {sl}")
    pin_hint = _check_pin_hint(server, probe)
    if pin_hint:
        lines.append(_style(f"  Tip: {pin_hint}", _ANSI_DIM, color))

    return "\n".join(lines)


def format_check_markdown(
    server: ServerConfig,
    findings: list[Finding],
    probe: ProbeResult | None,
    *,
    capabilities: CapabilitySummary | None = None,
    context_window: int = 128_000,
    token_counting_mode: str = "estimated",
    top_n: int = 8,
    dry_run: bool = False,
) -> str:
    """Render a pre-install MCP X-Ray report as Markdown."""
    if capabilities is None and probe is not None and probe.ok:
        capabilities = summarize_capabilities(probe.tools)

    verdict, reasons = compute_check_verdict(
        findings, probe, capabilities, context_window=context_window, dry_run=dry_run
    )
    lines = [
        f"# mcp-audit check — `{server.name}`",
        "",
        f"- **Target:** `{server.target_summary}` (`{server.transport}`)",
        f"- **Verdict:** **{verdict}** ({'; '.join(reasons)})",
    ]
    if dry_run:
        lines.append("- **Mode:** Dry run (static checks only; server not executed)")
    elif probe is not None and probe.ok:
        pct = context_window_percent(probe.total_schema_tokens, context_window)
        prefix = "" if token_counting_mode != "estimated" else "~"
        lines.append(
            f"- **Footprint:** {len(probe.tools)} tools, {prefix}{probe.total_schema_tokens:,} tokens "
            f"({pct:.1f}% of {context_window // 1000}k), {probe.latency_ms:.0f}ms"
        )
    elif probe is not None and probe.error:
        lines.append(f"- **Probe Error:** `{redact_text(probe.error)}`")

    if capabilities is not None and capabilities.tools:
        lines.extend(
            [
                "",
                f"## Capability Profile ({capabilities.annotated_tools} annotated, {capabilities.inferred_tools} inferred)",
                "",
                "| Capability | Tools |",
                "|---|---:|",
            ]
        )
        for cap in CAPABILITY_ORDER:
            cnt = capabilities.counts.get(cap, 0)
            if cnt:
                lines.append(f"| {CAPABILITY_LABELS[cap]} | {cnt} |")

        ranked = sorted(
            capabilities.tools,
            key=lambda t: (
                0 if t.risk == "high" else (1 if t.risk == "medium" else 2),
                -t.estimated_tokens,
                t.name,
            ),
        )[: max(1, top_n)]
        lines.extend(
            [
                "",
                "## Notable Tools",
                "",
                "| Tool | Risk | Tokens | Capabilities | Source |",
                "|---|---|---:|---|---|",
            ]
        )
        t_prefix = "" if token_counting_mode.startswith("tiktoken:") else "~"
        for tc in ranked:
            lines.append(
                f"| `{tc.name}` | {tc.risk.upper()} | {t_prefix}{tc.estimated_tokens:,} | "
                f"{', '.join(tc.tags)} | {tc.source} |"
            )

    lines.extend(["", "## Security Findings", ""])
    if not findings:
        lines.append("No security findings.")
    else:
        lines.extend(["| Severity | Rule | Message | Fix |", "|---|---|---|---|"])
        for raw_f in sorted(findings, key=lambda item: (-item.severity.rank, item.rule_id)):
            f = _safe_finding(raw_f)
            msg = f.message.replace("|", "\\|")
            fix = f.remediation.replace("|", "\\|")
            lines.append(f"| **{f.severity.value.upper()}** | `{f.rule_id}` | {msg} | {fix} |")

    snippet_json = redact_text(json.dumps(build_safe_config_snippet(server), indent=2, ensure_ascii=False))
    lines.extend(["", "## Safe Config Snippet", "", "```json", snippet_json, "```"])
    pin_hint = _check_pin_hint(server, probe)
    if pin_hint:
        lines.extend(["", f"> {pin_hint}"])
    return "\n".join(lines)


def format_check_json(
    server: ServerConfig,
    findings: list[Finding],
    probe: ProbeResult | None,
    *,
    capabilities: CapabilitySummary | None = None,
    context_window: int = 128_000,
    token_counting_mode: str = "estimated",
    dry_run: bool = False,
) -> str:
    """Render a pre-install MCP X-Ray report as machine-readable JSON."""
    if capabilities is None and probe is not None and probe.ok:
        capabilities = summarize_capabilities(probe.tools)

    verdict, reasons = compute_check_verdict(
        findings, probe, capabilities, context_window=context_window, dry_run=dry_run
    )
    safe_findings = [_safe_finding(f).to_dict() for f in findings]
    snippet = json.loads(
        redact_text(json.dumps(build_safe_config_snippet(server), ensure_ascii=False))
    )

    payload: dict[str, Any] = {
        "tool": "mcp-audit",
        "command": "check",
        "version": __version__,
        "dry_run": dry_run,
        "target": {
            "name": server.name,
            "transport": server.transport,
            "summary": server.target_summary,
        },
        "verdict": verdict,
        "verdict_reasons": reasons,
        "context_window": context_window,
        "token_counting_mode": token_counting_mode,
        "probe": (
            {
                **probe.to_dict(),
                "error": redact_text(probe.error) if probe.error else None,
                "context_window_percent": round(
                    context_window_percent(probe.total_schema_tokens, context_window), 2
                ),
            }
            if probe is not None
            else None
        ),
        "capabilities": capabilities.to_dict() if capabilities is not None else None,
        "findings": safe_findings,
        "safe_config_snippet": snippet,
        "pin_hint": _check_pin_hint(server, probe),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
