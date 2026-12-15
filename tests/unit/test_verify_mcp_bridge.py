"""The stdio-to-HTTP bridge the sandbox runs in a stdio MCP server's place: it tries the candidate commands until one
answers ``initialize``, serves the server's answers over HTTP, starts it again after a crash, and exits with every
trial when no command starts a server.  The server here is a small stdio JSON-RPC program (no MCP package needed)."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import textwrap
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import pytest

BRIDGE = Path(__file__).resolve().parents[2] / "src" / "pyspector" / "verify" / "adapters" / "_mcp_bridge.py"

SERVER = """
    import json
    import os
    import sys

    print("notes server starting")             # a log line on stdout is no message
    sys.stdout.flush()
    for line in sys.stdin:
        message = json.loads(line)
        method, ident = message.get("method"), message.get("id")
        if ident is None:
            continue
        if method == "initialize":
            result = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}},
                      "serverInfo": {"name": "notes", "version": "0"}}
        elif method == "tools/list":
            result = {"tools": [{"name": "echo", "inputSchema": {"type": "object", "required": ["text"],
                                                                 "properties": {"text": {"type": "string"}}}}]}
        elif method == "tools/call":
            text = message["params"]["arguments"]["text"]
            if text == "crash":
                os._exit(3)
            result = {"content": [{"type": "text", "text": text}], "isError": False}
        else:
            print(json.dumps({"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": "no"}}))
            sys.stdout.flush()
            continue
        print(json.dumps({"jsonrpc": "2.0", "id": ident, "result": result}))
        sys.stdout.flush()
"""


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def http(port: int, method: str, path: str = "/mcp", body: Any = None) -> Tuple[int, Optional[Any]]:
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), data=data, method=method,
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
            return response.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        return exc.code, (json.loads(raw) if raw else None)


def start(tmp_path: Path, candidates: Any) -> Tuple[subprocess.Popen, int]:
    (tmp_path / "server.py").write_text(textwrap.dedent(SERVER), encoding="utf-8")
    port = free_port()
    env = dict(os.environ, PYSPECTOR_BIND_HOST="127.0.0.1")
    process = subprocess.Popen([sys.executable, str(BRIDGE), str(port), json.dumps({"candidates": candidates,
                                                                                    "startup_s": 10})],
                               cwd=str(tmp_path), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return process, port


def wait_ready(process: subprocess.Popen, port: int) -> int:
    deadline = time.monotonic() + 40
    status = 0
    while time.monotonic() < deadline and process.poll() is None:
        try:
            status, _body = http(port, "GET", "/")
        except OSError:
            status = 0
        if status == 200:
            return status
        time.sleep(0.2)
    return status


@pytest.fixture
def bridge(tmp_path):
    process, port = start(tmp_path, [{"kind": "path", "target": "missing.py", "argv": ["missing.py"]},
                                     {"kind": "path", "target": "server.py", "argv": ["server.py"]}])
    try:
        assert wait_ready(process, port) == 200
        yield port
    finally:
        process.kill()
        process.wait(timeout=10)


def test_the_first_command_that_answers_initialize_is_served(bridge):
    status, reply = http(bridge, "POST", body={"jsonrpc": "2.0", "id": 7, "method": "initialize", "params": {}})
    assert status == 200 and reply["id"] == 7 and reply["result"]["serverInfo"]["name"] == "notes"
    assert http(bridge, "POST", body={"jsonrpc": "2.0", "method": "notifications/initialized"}) == (202, None)
    status, reply = http(bridge, "POST", body={"jsonrpc": "2.0", "id": 8, "method": "tools/list"})
    assert [t["name"] for t in reply["result"]["tools"]] == ["echo"]
    status, reply = http(bridge, "POST", body={"jsonrpc": "2.0", "id": "a", "method": "tools/call",
                                               "params": {"name": "echo", "arguments": {"text": "hello"}}})
    assert status == 200 and reply["id"] == "a" and reply["result"]["content"][0]["text"] == "hello"
    status, report = http(bridge, "GET", "/__bridge")
    assert report["state"] == "ready" and report["candidate"]["target"] == "server.py"
    missing = report["trials"][0]
    assert missing["candidate"]["target"] == "missing.py" and missing["outcome"].startswith("exited (1)")


def test_a_server_that_crashed_is_started_again(bridge):
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo", "arguments": {}}}
    call["params"]["arguments"] = {"text": "crash"}
    status, reply = http(bridge, "POST", body=call)
    assert status == 200 and "exited" in reply["error"]["message"]
    call["params"]["arguments"] = {"text": "again"}
    status, reply = http(bridge, "POST", body=call)
    assert reply["result"]["content"][0]["text"] == "again"


def test_no_command_that_starts_a_server_ends_the_bridge_with_every_trial(tmp_path):
    process, _port = start(tmp_path, [{"kind": "path", "target": "missing.py", "argv": ["missing.py"]},
                                      {"kind": "module", "target": "no_such_module", "argv": ["x"]}])
    try:
        assert process.wait(timeout=60) == 1
        stderr = process.stderr.read().decode()
    finally:
        process.kill()
    assert "no candidate command started an MCP server over stdio" in stderr
    assert "missing.py" in stderr and "no_such_module" in stderr
