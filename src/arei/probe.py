"""Deterministic MCP health probes, without any model in the loop.

For each server the probe renders the home-scope entry (the same values a
client receives), then speaks MCP directly: ``initialize``, the
``notifications/initialized`` notification, and paginated ``tools/list``.
Optionally it calls one tool. Results report states separately:

* ``configured`` - a client entry can be rendered (credentials present);
* ``reachable``  - the server completed ``initialize``;
* ``authorised`` - ``tools/list`` succeeded (for header-auth servers this
  proves the credential is accepted);
* ``healthy``    - at least ``healthcheck.min_tools`` tools were listed and
  every ``healthcheck.expected_tools`` name is present.

OAuth servers are reported as ``oauth (client-managed)``: their tokens live
in each client's own store and AREI never handles them.

Credential values are never printed; error text is redacted.

:func:`probe_all` runs several probes at a time: nearly all of the time goes to
servers starting up. What the tool definitions of each server would cost a model
is measured on the way.
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import subprocess
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from . import __version__
from .context import ServerSize, measure_server
from .paths import find_executable
from .render import render
from .secrets import redact

PROTOCOL = "2025-06-18"
MAX_PARALLEL = 6  # local servers are whole Node or Python processes


@dataclass
class ProbeResult:
    server: str
    state: str  # skipped | unreachable | unauthorised | unhealthy | healthy | oauth
    tools: int = 0
    detail: str = ""
    seconds: float = 0.0
    missing_tools: list[str] = field(default_factory=list)
    call: str | None = None
    size: ServerSize | None = None


class _Stdio:
    def __init__(self, command: str, args: list[str], env: dict[str, str], timeout: float):
        full_env = dict(os.environ)
        full_env.update(env)
        exe = find_executable(command) or command
        self.p = subprocess.Popen([exe, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  env=full_env, text=True, encoding="utf-8", errors="replace", bufsize=1)
        self.q: queue.Queue = queue.Queue()
        self.timeout = timeout
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self) -> None:
        assert self.p.stdout is not None
        try:
            for line in self.p.stdout:
                line = line.strip()
                if line:
                    self.q.put(line)
        except OSError:
            pass
        finally:
            self.q.put(None)

    def send(self, msg: dict) -> None:
        assert self.p.stdin is not None
        self.p.stdin.write(json.dumps(msg) + "\n")
        self.p.stdin.flush()

    def request(self, rid: int, method: str, params: dict) -> dict:
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        deadline = time.monotonic() + self.timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(method)
            try:
                line = self.q.get(timeout=left)
            except queue.Empty:
                raise TimeoutError(method) from None
            if line is None:
                raise ConnectionError("server exited")
            try:
                msg = json.loads(line)
            except ValueError:
                continue  # stray log output on stdout
            if msg.get("id") == rid:
                return msg

    def close(self) -> None:
        try:
            if self.p.stdin:
                self.p.stdin.close()
            self.p.terminate()
            self.p.wait(timeout=5)
        except Exception:  # noqa: BLE001
            self.p.kill()
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                self.p.wait(timeout=2)
        finally:
            if self.p.stdout:
                with contextlib.suppress(OSError):
                    self.p.stdout.close()


class _Http:
    def __init__(self, url: str, headers: dict[str, str], timeout: float):
        self.url = url
        self.headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                        "User-Agent": f"arei-probe/{__version__}", **headers}
        self.timeout = timeout
        self.session: str | None = None

    def _post(self, msg: dict) -> dict | None:
        h = dict(self.headers)
        if self.session:
            h["Mcp-Session-Id"] = self.session
            h["MCP-Protocol-Version"] = PROTOCOL
        req = urllib.request.Request(self.url, data=json.dumps(msg).encode(), headers=h, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - https enforced by schema
            sid = resp.headers.get("Mcp-Session-Id")
            if sid:
                self.session = sid
            body = resp.read().decode("utf-8", "replace")
            ctype = resp.headers.get("Content-Type", "")
        if "id" not in msg or not body.strip():
            return None
        if "text/event-stream" in ctype:
            for line in body.splitlines():
                if line.startswith("data:"):
                    try:
                        data = json.loads(line[5:].strip())
                    except ValueError:
                        continue
                    if data.get("id") == msg["id"]:
                        return data
            return None
        return json.loads(body)

    def send(self, msg: dict) -> None:
        self._post(msg)

    def request(self, rid: int, method: str, params: dict) -> dict:
        out = self._post({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        if out is None:
            raise ConnectionError("no response")
        return out

    def close(self) -> None:
        pass


def probe_all(servers: dict[str, dict], secrets: dict[str, str], *, timeout: float | None = None,
              call: tuple[str, dict] | None = None) -> list[ProbeResult]:
    """Results in the order of ``servers``."""
    with ThreadPoolExecutor(max_workers=MAX_PARALLEL) as pool:
        return list(pool.map(lambda item: probe(*item, secrets, timeout=timeout, call=call), servers.items()))


def probe(name: str, spec: dict, secrets: dict[str, str], *, timeout: float | None = None, call: tuple[str, dict] | None = None) -> ProbeResult:
    hc = spec.get("healthcheck") or {}
    t = float(timeout or hc.get("timeout_sec") or 20)
    if spec.get("auth") == "oauth":
        return ProbeResult(name, "oauth", detail="OAuth tokens are managed by each client; verify with the client's own MCP status")
    r = render(name, spec, "claude", "home", secrets)
    if not r.ok:
        return ProbeResult(name, "skipped", detail=r.reason or "not configured")
    e = r.entry
    start = time.monotonic()
    conn = None
    try:
        if e.get("type") == "http":
            conn = _Http(e["url"], e.get("headers") or {}, t)
        else:
            conn = _Stdio(e["command"], e.get("args") or [], e.get("env") or {}, t)
        init = conn.request(1, "initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                              "clientInfo": {"name": "arei-probe", "version": __version__}})
        if "error" in init:
            return ProbeResult(name, "unreachable", detail=redact(str(init["error"].get("message", "")), secrets)[:200],
                               seconds=time.monotonic() - start)
        conn.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        definitions: list[dict] = []
        cursor = None
        rid = 2
        for _ in range(50):
            params = {"cursor": cursor} if cursor else {}
            resp = conn.request(rid, "tools/list", params)
            rid += 1
            if "error" in resp:
                return ProbeResult(name, "unauthorised", detail=redact(str(resp["error"].get("message", "")), secrets)[:200],
                                   seconds=time.monotonic() - start)
            res = resp.get("result") or {}
            definitions += res.get("tools") or []
            cursor = res.get("nextCursor")
            if not cursor:
                break
        tools = [x.get("name", "") for x in definitions]
        missing = [x for x in hc.get("expected_tools") or [] if x not in tools]
        state = "healthy" if len(tools) >= int(hc.get("min_tools") or 1) and not missing else "unhealthy"
        detail = "" if state == "healthy" else f"{len(tools)} tools (minimum {hc.get('min_tools') or 1})"
        size = measure_server(name, definitions, str((init.get("result") or {}).get("instructions") or ""))
        out = ProbeResult(name, state, len(tools), detail, time.monotonic() - start, missing, size=size)
        if call:
            tool, args = call
            resp = conn.request(rid, "tools/call", {"name": tool, "arguments": args})
            res = resp.get("result") or {}
            ok = "error" not in resp and not res.get("isError")
            out.call = f"{tool}: {'ok' if ok else 'error'}"
        return out
    except urllib.error.HTTPError as exc:
        state = "unauthorised" if exc.code in (401, 403) else "unreachable"
        return ProbeResult(name, state, detail=f"HTTP {exc.code}", seconds=time.monotonic() - start)
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError, ValueError) as exc:
        return ProbeResult(name, "unreachable", detail=redact(f"{type(exc).__name__}: {exc}", secrets)[:200],
                           seconds=time.monotonic() - start)
    finally:
        if conn:
            conn.close()
