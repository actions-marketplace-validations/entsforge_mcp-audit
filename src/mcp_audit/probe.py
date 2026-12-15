"""Live JSON-RPC 2.0 prober for stdio and HTTP MCP servers."""

from __future__ import annotations

import contextlib
import json
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from pathlib import Path
from typing import Any

from mcp_audit import __version__
from mcp_audit.models import ProbeResult, ServerConfig, ToolInfo
from mcp_audit.redaction import redact_text
from mcp_audit.tokens import estimate_tool_schema_tokens

DEFAULT_PROTOCOL_VERSION = "2025-03-26"
MAX_MESSAGE_BYTES = 4 * 1024 * 1024  # 4 MiB cap against hostile OOM responses
_ENV_INTERP_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

# Minimal OS environment variables needed to spawn interpreters (python/node/npx/uvx)
# without leaking ambient developer secrets (AWS/OpenAI/GitHub tokens) to child servers.
_SAFE_BASE_ENV_KEYS = frozenset(
    {
        "PATH",
        "PATHEXT",
        "HOME",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "TMPDIR",
        "LOCALAPPDATA",
        "APPDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "COMMONPROGRAMFILES",
        "USER",
        "USERNAME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "NO_COLOR",
        "PYTHONUTF8",
        "PYTHONIOENCODING",
        "NODE_PATH",
        "UV_CACHE_DIR",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
    }
)


def _interpolate_env_str(value: str, env_map: dict[str, str]) -> str:
    return _ENV_INTERP_RE.sub(lambda m: env_map.get(m.group(1), m.group(0)), value)


def build_stdio_env(server: ServerConfig, *, inherit_env: bool = False) -> dict[str, str]:
    """Build subprocess environment for stdio probing.

    By default, passes only minimal OS variables plus variables explicitly declared or
    referenced in `server.env`, preventing ambient host secrets from leaking to servers.
    """
    host_env = dict(os.environ)
    if inherit_env:
        env = dict(host_env)
    else:
        env = {k: v for k, v in host_env.items() if k.upper() in _SAFE_BASE_ENV_KEYS}

    for k, v in server.env.items():
        env[k] = _interpolate_env_str(v, host_env)
    return env


def _terminate_process_tree(proc: subprocess.Popen[bytes]) -> None:
    """Terminate a spawned stdio server and its child processes cleanly."""
    with contextlib.suppress(Exception):
        if proc.stdin:
            proc.stdin.close()

    if proc.poll() is not None:
        return

    if sys.platform == "win32":
        with contextlib.suppress(Exception):
            proc.terminate()
            proc.wait(timeout=1.0)
        if proc.poll() is None:
            with contextlib.suppress(Exception):
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    timeout=3.0,
                )
            with contextlib.suppress(Exception):
                proc.kill()
                proc.wait(timeout=1.0)
    else:
        with contextlib.suppress(Exception):
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=1.5)
        if proc.poll() is None:
            with contextlib.suppress(Exception):
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=1.0)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP redirects during probing to mitigate SSRF and header leakage."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) blocked for SSRF safety",
            headers,
            fp,
        )


_STDERR_ERROR_LINE_RE = re.compile(
    r"^(?:[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Exit)\b|error:|fatal:|critical:|hint:)",
    re.IGNORECASE,
)


def _summarize_stderr(lines: list[str], *, max_chars: int = 320) -> str:
    """Extract the most diagnostic stderr lines (preferring exception/error lines over noisy tails)."""
    if not lines:
        return ""
    picked: list[str] = []
    # Prefer the last exception/error/fatal line plus any trailing hint/cause line
    error_indices = [i for i, ln in enumerate(lines) if _STDERR_ERROR_LINE_RE.match(ln)]
    if error_indices:
        # Include the primary exception line and up to 1 additional distinct error/hint line
        last_err_idx = error_indices[-1]
        if len(error_indices) >= 2 and lines[last_err_idx].lower().startswith("hint:"):
            picked.append(lines[error_indices[-2]])
            picked.append(lines[last_err_idx])
        else:
            # Find the last actual exception line (not just a hint) if followed by detail
            picked.append(lines[last_err_idx])
            if last_err_idx + 1 < len(lines) and not lines[last_err_idx + 1].startswith(("-", "File ")):
                picked.append(lines[last_err_idx + 1])
    else:
        picked = lines[-3:]

    summary = "; ".join(picked)
    if len(summary) > max_chars:
        summary = summary[: max_chars - 3] + "..."
    return summary


class _StdioJsonRpcClient:
    """Minimal JSON-RPC 2.0 client over stdio supporting NDJSON and Content-Length framing."""

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self._proc = proc
        self._messages: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._stderr_lines: deque[str] = deque(maxlen=40)
        self._reader_error: str | None = None
        self._next_id = 1

        self._stdout_thread = threading.Thread(target=self._read_stdout, daemon=True)
        self._stderr_thread = threading.Thread(target=self._read_stderr, daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()

    def _read_stderr(self) -> None:
        assert self._proc.stderr is not None
        try:
            lines_read = 0
            while lines_read < 500:
                raw = self._proc.stderr.readline(4096)
                if not raw:
                    break
                lines_read += 1
                line = raw.decode("utf-8", errors="replace").strip()
                if line:
                    self._stderr_lines.append(line)
        except Exception:
            pass

    def _read_stdout(self) -> None:
        assert self._proc.stdout is not None
        stream = self._proc.stdout
        try:
            while True:
                line = stream.readline(MAX_MESSAGE_BYTES + 1)
                if not line:
                    break
                if len(line) > MAX_MESSAGE_BYTES:
                    self._reader_error = (
                        f"Server stdout message exceeded {MAX_MESSAGE_BYTES} byte limit."
                    )
                    break

                stripped = line.strip()
                if not stripped:
                    continue

                # Support Content-Length framed JSON-RPC (LSP-style)
                if stripped.lower().startswith(b"content-length:"):
                    try:
                        length = int(stripped.split(b":", 1)[1].strip())
                    except ValueError:
                        continue
                    if length < 0 or length > MAX_MESSAGE_BYTES:
                        self._reader_error = (
                            f"Server declared unsafe Content-Length ({length} bytes; limit {MAX_MESSAGE_BYTES})."
                        )
                        break
                    # Consume headers until blank line
                    while True:
                        hdr = stream.readline(4096)
                        if not hdr or hdr in (b"\r\n", b"\n"):
                            break
                    body = stream.read(length)
                    if not body:
                        break
                    try:
                        msg = json.loads(body.decode("utf-8", errors="replace"))
                        if isinstance(msg, dict):
                            self._messages.put(msg)
                    except json.JSONDecodeError:
                        continue
                    continue

                # Standard MCP newline-delimited JSON-RPC
                if stripped.startswith(b"{"):
                    try:
                        msg = json.loads(stripped.decode("utf-8", errors="replace"))
                        if isinstance(msg, dict):
                            self._messages.put(msg)
                    except json.JSONDecodeError:
                        continue
        finally:
            self._messages.put(None)

    def send(self, payload: dict[str, Any]) -> None:
        assert self._proc.stdin is not None
        encoded = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        self._proc.stdin.write(encoded)
        self._proc.stdin.flush()

    def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float = 8.0,
    ) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        body: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            body["params"] = params
        self.send(body)

        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out waiting for response to `{method}` ({timeout:.1f}s)")
            try:
                msg = self._messages.get(timeout=remaining)
            except queue.Empty as exc:
                raise TimeoutError(
                    f"Timed out waiting for response to `{method}` ({timeout:.1f}s)"
                ) from exc

            if msg is None:
                if self._reader_error:
                    raise RuntimeError(self._reader_error)
                self._stderr_thread.join(timeout=0.4)
                stderr_hint = _summarize_stderr(list(self._stderr_lines))
                extra = f" (stderr: {stderr_hint})" if stderr_hint else ""
                raise RuntimeError(f"Server closed stdout while awaiting `{method}`{extra}")

            if msg.get("id") == req_id:
                if "error" in msg:
                    err = msg["error"]
                    err_msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
                    raise RuntimeError(f"JSON-RPC error on `{method}`: {err_msg}")
                result = msg.get("result")
                return result if isinstance(result, dict) else {}

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        body: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        self.send(body)


def _extract_tools(raw_tools: list[Any]) -> list[ToolInfo]:
    tools: list[ToolInfo] = []
    for item in raw_tools:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "<unnamed>"))
        desc = str(item.get("description", "") or "")
        schema = item.get("inputSchema")
        if not isinstance(schema, dict):
            schema = {}
        out_schema = item.get("outputSchema")
        if not isinstance(out_schema, dict):
            out_schema = {}
        annotations = item.get("annotations")
        if not isinstance(annotations, dict):
            annotations = {}
        tokens = estimate_tool_schema_tokens(name, desc, schema)
        tools.append(
            ToolInfo(
                name=name,
                description=desc,
                input_schema=schema,
                output_schema=out_schema,
                annotations=annotations,
                estimated_tokens=tokens,
            )
        )
    return tools


def _probe_stdio(server: ServerConfig, timeout: float, *, inherit_env: bool = False) -> ProbeResult:
    start = time.perf_counter()
    if not server.command:
        return ProbeResult(
            server_name=server.name,
            source_file=server.source_file,
            transport="stdio",
            ok=False,
            latency_ms=0.0,
            error="Missing stdio command.",
        )

    env = build_stdio_env(server, inherit_env=inherit_env)

    cwd = str(Path(server.cwd).expanduser()) if server.cwd else str(server.source_file.parent)
    if not Path(cwd).is_dir():
        cwd = str(Path.cwd())

    cmd = [server.command, *server.args]
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": env,
        "cwd": cwd,
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True

    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
        client = _StdioJsonRpcClient(proc)

        init_res = client.request(
            "initialize",
            {
                "protocolVersion": DEFAULT_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "mcp-audit", "version": __version__},
            },
            timeout=timeout,
        )
        client.notify("notifications/initialized")

        # Fetch all tools (supporting cursor pagination)
        all_raw_tools: list[Any] = []
        cursor: str | None = None
        for _ in range(10):
            params = {"cursor": cursor} if cursor else {}
            try:
                tools_res = client.request("tools/list", params, timeout=timeout)
            except RuntimeError as exc:
                if "not found" in str(exc).lower() or "not supported" in str(exc).lower():
                    break
                raise
            batch = tools_res.get("tools")
            if isinstance(batch, list):
                all_raw_tools.extend(batch)
            cursor = tools_res.get("nextCursor")
            if not cursor:
                break

        caps = init_res.get("capabilities") if isinstance(init_res.get("capabilities"), dict) else {}
        resources_count = 0
        prompts_count = 0

        if "resources" in caps:
            try:
                res_resp = client.request("resources/list", {}, timeout=min(timeout, 3.0))
                if isinstance(res_resp.get("resources"), list):
                    resources_count = len(res_resp["resources"])
            except Exception:
                pass

        if "prompts" in caps:
            try:
                prm_resp = client.request("prompts/list", {}, timeout=min(timeout, 3.0))
                if isinstance(prm_resp.get("prompts"), list):
                    prompts_count = len(prm_resp["prompts"])
            except Exception:
                pass

        tools = _extract_tools(all_raw_tools)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return ProbeResult(
            server_name=server.name,
            source_file=server.source_file,
            transport="stdio",
            ok=True,
            latency_ms=elapsed_ms,
            protocol_version=str(init_res.get("protocolVersion", "")) or None,
            server_info=init_res.get("serverInfo") if isinstance(init_res.get("serverInfo"), dict) else {},
            server_instructions=str(init_res.get("instructions") or ""),
            tools=tools,
            resources_count=resources_count,
            prompts_count=prompts_count,
            total_schema_tokens=sum(t.estimated_tokens for t in tools),
        )
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return ProbeResult(
            server_name=server.name,
            source_file=server.source_file,
            transport="stdio",
            ok=False,
            latency_ms=elapsed_ms,
            error=redact_text(str(exc)),
        )
    finally:
        if proc is not None:
            _terminate_process_tree(proc)


def _parse_http_jsonrpc_body(content_type: str, body: bytes) -> dict[str, Any]:
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return {}
    if "text/event-stream" in content_type.lower() or text.startswith("event:") or text.startswith("data:"):
        for line in text.splitlines():
            if line.startswith("data:"):
                data_str = line[5:].strip()
                if data_str.startswith("{"):
                    try:
                        parsed = json.loads(data_str)
                        if isinstance(parsed, dict):
                            return parsed
                    except json.JSONDecodeError:
                        continue
        raise RuntimeError("SSE response contained no JSON-RPC payload.")
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise RuntimeError("HTTP response was not a JSON object.")
    return parsed


def _probe_http(server: ServerConfig, timeout: float) -> ProbeResult:
    start = time.perf_counter()
    if not server.url:
        return ProbeResult(
            server_name=server.name,
            source_file=server.source_file,
            transport="http",
            ok=False,
            latency_ms=0.0,
            error="Missing HTTP URL.",
        )

    env_map = dict(os.environ)
    base_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": f"mcp-audit/{__version__}",
    }
    for k, v in server.headers.items():
        base_headers[k] = _interpolate_env_str(v, env_map)

    opener = urllib.request.build_opener(_NoRedirectHandler())
    session_id: str | None = None

    def _post(payload: dict[str, Any]) -> dict[str, Any]:
        nonlocal session_id
        hdrs = dict(base_headers)
        if session_id:
            hdrs["Mcp-Session-Id"] = session_id
        req = urllib.request.Request(
            server.url or "",
            data=json.dumps(payload).encode("utf-8"),
            headers=hdrs,
            method="POST",
        )
        with opener.open(req, timeout=timeout) as resp:
            sid = resp.headers.get("Mcp-Session-Id")
            if sid:
                session_id = sid
            ctype = resp.headers.get("Content-Type", "application/json")
            raw = resp.read(MAX_MESSAGE_BYTES + 1)
            if len(raw) > MAX_MESSAGE_BYTES:
                raise RuntimeError(f"HTTP response exceeded {MAX_MESSAGE_BYTES} byte limit.")
            if not raw.strip():
                return {}
            msg = _parse_http_jsonrpc_body(ctype, raw)
            if "error" in msg:
                err = msg["error"]
                raise RuntimeError(err.get("message", str(err)) if isinstance(err, dict) else str(err))
            res = msg.get("result")
            return res if isinstance(res, dict) else {}

    try:
        init_res = _post(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": DEFAULT_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-audit", "version": __version__},
                },
            }
        )
        with contextlib.suppress(Exception):
            _post({"jsonrpc": "2.0", "method": "notifications/initialized"})

        # Fetch all pages of tools/list (supporting nextCursor pagination)
        all_raw_tools: list[Any] = []
        cursor: str | None = None
        req_id = 2
        for _ in range(10):
            params = {"cursor": cursor} if cursor else {}
            tools_res = _post({"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": params})
            req_id += 1
            batch = tools_res.get("tools")
            if isinstance(batch, list):
                all_raw_tools.extend(batch)
            cursor = tools_res.get("nextCursor")
            if not cursor:
                break

        tools = _extract_tools(all_raw_tools)

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return ProbeResult(
            server_name=server.name,
            source_file=server.source_file,
            transport="http",
            ok=True,
            latency_ms=elapsed_ms,
            protocol_version=str(init_res.get("protocolVersion", "")) or None,
            server_info=init_res.get("serverInfo") if isinstance(init_res.get("serverInfo"), dict) else {},
            server_instructions=str(init_res.get("instructions") or ""),
            tools=tools,
            total_schema_tokens=sum(t.estimated_tokens for t in tools),
        )
    except urllib.error.HTTPError as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return ProbeResult(
            server_name=server.name,
            source_file=server.source_file,
            transport="http",
            ok=False,
            latency_ms=elapsed_ms,
            error=redact_text(f"HTTP {exc.code}: {exc.reason}"),
        )
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return ProbeResult(
            server_name=server.name,
            source_file=server.source_file,
            transport="http",
            ok=False,
            latency_ms=elapsed_ms,
            error=redact_text(str(exc)),
        )


def probe_server(
    server: ServerConfig,
    *,
    timeout: float = 8.0,
    inherit_env: bool = False,
) -> ProbeResult:
    """Live-probe one MCP server (stdio or Streamable HTTP)."""
    if server.transport == "stdio":
        return _probe_stdio(server, timeout=timeout, inherit_env=inherit_env)
    if server.transport == "http":
        return _probe_http(server, timeout=timeout)
    return ProbeResult(
        server_name=server.name,
        source_file=server.source_file,
        transport=server.transport,
        ok=False,
        latency_ms=0.0,
        error=f"Unsupported or unknown transport: {server.transport}",
    )
