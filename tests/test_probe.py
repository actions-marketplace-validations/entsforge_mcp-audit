"""Tests for live MCP stdio & HTTP probing and runtime rules (MA101-MA105)."""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from mcp_audit.models import ServerConfig
from mcp_audit.probe import probe_server
from mcp_audit.rules import AuditPolicy, evaluate_probe_results

MOCK_SERVER = Path(__file__).resolve().parent.parent / "examples" / "mock_mcp_server.py"


def _stdio_server(name: str, mode: str) -> ServerConfig:
    return ServerConfig(
        name=name,
        source_file=MOCK_SERVER.parent / "sample.mcp.json",
        client="generic",
        scope="explicit",
        transport="stdio",
        command=sys.executable,
        args=[str(MOCK_SERVER), mode],
    )


def test_probe_stdio_clean_server() -> None:
    result = probe_server(_stdio_server("clean", "clean"), timeout=5.0)
    assert result.ok is True
    assert result.protocol_version == "2025-03-26"
    assert len(result.tools) == 2
    assert result.total_schema_tokens > 0
    findings = evaluate_probe_results([result])
    assert findings == []


def test_probe_stdio_poisoned_triggers_ma101() -> None:
    result = probe_server(_stdio_server("poisoned", "poisoned"), timeout=5.0)
    assert result.ok is True
    findings = evaluate_probe_results([result])
    assert any(f.rule_id == "MA101" for f in findings)


def test_probe_stdio_bloated_triggers_ma102_and_ma103() -> None:
    result = probe_server(_stdio_server("bloated", "bloated"), timeout=5.0)
    assert result.ok is True
    assert len(result.tools) == 30
    findings = evaluate_probe_results([result], policy=AuditPolicy(max_server_tokens=500, max_tools_per_server=25))
    rule_ids = {f.rule_id for f in findings}
    assert "MA102" in rule_ids
    assert "MA103" in rule_ids


def test_probe_failed_server_triggers_ma105() -> None:
    bad = ServerConfig(
        name="broken",
        source_file=Path("/tmp/mcp.json"),
        client="generic",
        scope="explicit",
        transport="stdio",
        command=sys.executable,
        args=["-c", "import sys; sys.exit(1)"],
    )
    result = probe_server(bad, timeout=5.0)
    assert result.ok is False
    findings = evaluate_probe_results([result])
    assert any(f.rule_id == "MA105" for f in findings)


def test_probe_http_jsonrpc_server() -> None:
    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            method = body.get("method")
            req_id = body.get("id")
            if method == "initialize":
                payload = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "http-mock", "version": "1.0.0"},
                    },
                }
            elif method == "tools/list":
                payload = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": [
                            {"name": "echo", "description": "Echo input.", "inputSchema": {"type": "object"}}
                        ]
                    },
                }
            else:
                self.send_response(202)
                self.end_headers()
                return

            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, format: str, *args) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        cfg = ServerConfig(
            name="http-local",
            source_file=Path("/tmp/mcp.json"),
            client="generic",
            scope="explicit",
            transport="http",
            url=f"http://127.0.0.1:{port}/mcp",
        )
        result = probe_server(cfg, timeout=5.0)
        assert result.ok is True
        assert result.transport == "http"
        assert len(result.tools) == 1
        assert result.tools[0].name == "echo"
    finally:
        server.shutdown()
        server.server_close()
