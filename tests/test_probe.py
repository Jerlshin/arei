"""MCP probe against fake stdio and HTTP servers (no network, no credentials)."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from conftest import posix_only

from arei.probe import probe, probe_all

FAKE_STDIO = r'''
import json, sys
print("starting up (log line on stdout)", flush=True)
TOOLS = [{"name": f"t{i}", "inputSchema": {"type": "object"}} for i in range(5)]
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    m, rid = msg["method"], msg["id"]
    if m == "initialize":
        res = {"protocolVersion": msg["params"]["protocolVersion"], "capabilities": {"tools": {}}, "serverInfo": {"name": "fake", "version": "1"}}
    elif m == "tools/list":
        cur = (msg.get("params") or {}).get("cursor")
        res = {"tools": TOOLS[3:]} if cur == "p2" else {"tools": TOOLS[:3], "nextCursor": "p2"}
    elif m == "tools/call":
        res = {"content": [{"type": "text", "text": "pong"}], "isError": msg["params"]["name"] != "t0"}
    else:
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "nope"}}), flush=True)
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}), flush=True)
'''


@pytest.fixture
def stdio_spec(tmp_path):
    script = tmp_path / "fake_mcp.py"
    script.write_text(FAKE_STDIO)
    return {"transport": "stdio", "command": sys.executable, "args": [str(script)], "healthcheck": {"min_tools": 5, "expected_tools": ["t0"]}}


def test_stdio_paginates_and_reports_healthy(stdio_spec):
    r = probe("fake", stdio_spec, {})
    assert r.state == "healthy" and r.tools == 5, r


@posix_only
@pytest.mark.parametrize("command", [("arei.cli", "zones"), ("arei.memory", "projects")])
def test_a_closed_pipe_is_not_an_error(ready, command):
    """`arei ... | head`: Python used to add two lines about a broken pipe."""
    p = subprocess.Popen([sys.executable, "-m", *command], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p.stdout.close()
    err = p.stderr.read().decode()
    p.stderr.close()
    assert p.wait() == 141 and err == ""


def test_probes_run_side_by_side_and_keep_their_order(stdio_spec):
    import time

    slow = {**stdio_spec, "args": ["-c", "import time; time.sleep(1.5)\n" + FAKE_STDIO]}
    servers = {"c": slow, "a": slow, "b": slow, "x": {**stdio_spec, "auth": "oauth"}}
    started = time.monotonic()
    results = probe_all(servers, {})
    assert [r.server for r in results] == ["c", "a", "b", "x"]
    assert [r.state for r in results] == ["healthy"] * 3 + ["oauth"]
    assert time.monotonic() - started < 4.0  # 4.5 s one after another, before any start-up time


def test_probe_measures_what_the_definitions_cost(stdio_spec):
    size = probe("fake", stdio_spec, {}).size
    assert size.tools == 5 and size.definitions == 5 * 13  # {"name": "t0", "inputSchema": {"type": "object"}}
    assert 0 < size.names < size.definitions and size.instructions == 0


def test_stdio_below_minimum_is_unhealthy(stdio_spec):
    stdio_spec["healthcheck"] = {"min_tools": 30}
    r = probe("fake", stdio_spec, {})
    assert r.state == "unhealthy" and "minimum 30" in r.detail


def test_stdio_tool_call(stdio_spec):
    assert probe("fake", stdio_spec, {}, call=("t0", {})).call == "t0: ok"
    assert probe("fake", stdio_spec, {}, call=("t1", {})).call == "t1: error"


def test_missing_credential_is_skipped_not_probed(stdio_spec):
    stdio_spec["env"] = {"KEY": "${SOME_KEY}"}
    r = probe("fake", stdio_spec, {})
    assert r.state == "skipped" and "SOME_KEY" in r.detail


def test_dead_server_is_unreachable(tmp_path):
    r = probe("dead", {"transport": "stdio", "command": sys.executable, "args": ["-c", "pass"]}, {}, timeout=5)
    assert r.state == "unreachable"


def test_oauth_servers_are_not_probed():
    r = probe("o", {"transport": "http", "url": "https://example.invalid/mcp", "auth": "oauth"}, {})
    assert r.state == "oauth"


class _Handler(BaseHTTPRequestHandler):
    token = "Bearer right-token-value"  # noqa: S105 - synthetic test value

    def log_message(self, *a):
        pass

    def do_POST(self):  # noqa: N802
        # Read the body before any response, as real servers do: closing a socket with unread
        # request data makes Windows send a TCP reset that can overtake the 401.
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.headers.get("Authorization") != self.token:
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        msg = json.loads(raw)
        if "id" not in msg:
            self.send_response(202)
            self.end_headers()
            return
        if msg["method"] == "initialize":
            res = {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "h", "version": "1"}}
        else:
            res = {"tools": [{"name": "a"}, {"name": "b"}]}
        body = "event: message\ndata: " + json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}) + "\n\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Mcp-Session-Id", "s1")
        self.end_headers()
        self.wfile.write(body.encode())


@pytest.fixture
def http_url():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/mcp"
    srv.shutdown()


def test_http_authorised_and_unauthorised(http_url):
    spec = {"transport": "http", "url": http_url, "headers": {"Authorization": "Bearer ${TOKEN}"}, "healthcheck": {"min_tools": 2}}
    ok = probe("h", spec, {"TOKEN": "right-token-value"})
    assert ok.state == "healthy" and ok.tools == 2
    bad = probe("h", spec, {"TOKEN": "wrong-token-value"})
    assert bad.state == "unauthorised" and "wrong-token-value" not in bad.detail


def test_probe_cli_validates_arguments(ready):
    assert ready.cli("probe", "--server", "nope").code == 2
    assert ready.cli("probe", "--call", "x").code == 2


@pytest.mark.skipif(sys.platform != "win32", reason="Windows .cmd launcher resolution")
def test_stdio_probe_resolves_cmd_launcher_on_path(tmp_path, monkeypatch):
    """On Windows, npm/npx shims are .cmd files; bare command names must resolve via PATHEXT."""
    script = tmp_path / "fake_mcp.py"
    script.write_text(FAKE_STDIO, encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    shim = bin_dir / "fake-mcp-shim.cmd"
    shim.write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="utf-8", newline="")
    monkeypatch.setenv("PATH", str(bin_dir) + ";" + (sys.modules["os"].environ.get("PATH", "")))
    spec = {"transport": "stdio", "command": "fake-mcp-shim", "args": [], "healthcheck": {"min_tools": 5, "expected_tools": ["t0"]}}
    r = probe("fake-cmd", spec, {})
    assert r.state == "healthy" and r.tools == 5, r
