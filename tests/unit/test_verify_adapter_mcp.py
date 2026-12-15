"""The MCP server adapter: static discovery of servers, tools and transports, launch planning, tool requests, the
handshake and the alignment with the running server (no sandbox, no MCP package needed)."""
from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any, Dict, List

import pytest

from pyspector.findings.model import (ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location,
                                      McpContext, SinkInfo, SourceInfo)
from pyspector.verify.adapters import get_adapter
from pyspector.verify.adapters._fastapi_launch import PROGRAM_LAUNCHER_NAME
from pyspector.verify.adapters.mcp import (ADAPTER, BRIDGE_NAME, fill_arguments, http_poc, rpc_message, scan_project,
                                           stdio_poc)
from pyspector.verify.families.base import PlanContext, get_verifier, new_plan
from pyspector.verify.models import OracleSpec, RequestSpec
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.sandbox.base import HttpResult
from pyspector.verify.session import capture


def project(tmp_path: Path, files: Dict[str, str]) -> Path:
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
    return tmp_path


HTTP_SERVER = """
    import subprocess

    from mcp.server.fastmcp import Context, FastMCP

    mcp = FastMCP("notes")


    @mcp.tool()
    def ping(host: str, count: int = 1, ctx: Context = None) -> str:
        return subprocess.run("ping -c %d %s" % (count, host), shell=True, capture_output=True, text=True).stdout


    @mcp.tool(name="read_note")
    def read(path: str) -> str:
        return open(path).read()


    if __name__ == "__main__":
        mcp.run(transport="streamable-http")
"""

STDIO_SERVER = """
    import subprocess

    from mcp.server.fastmcp import FastMCP

    mcp = FastMCP("notes")


    @mcp.tool()
    def ping(host: str) -> str:
        return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True, text=True).stdout


    if __name__ == "__main__":
        mcp.run()
"""

LOWLEVEL_SERVER = """
    import asyncio
    import subprocess

    import mcp.types as types
    from mcp.server.lowlevel import Server
    from mcp.server.stdio import stdio_server

    server = Server("notes")


    @server.call_tool()
    async def call_tool(name: str, arguments: dict) -> list:
        if name == "run":
            out = subprocess.run(arguments["command"], shell=True, capture_output=True, text=True).stdout
            return [types.TextContent(type="text", text=out)]
        raise ValueError(name)


    async def main():
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())


    if __name__ == "__main__":
        asyncio.run(main())
"""


def descriptor(rel: str, line: int, name: str, tool: str = "ping", server: str = "mcp",
               family: str = "command-injection") -> FindingDescriptor:
    return FindingDescriptor(
        finding_id="pys1-00000000000000aa", fingerprint="f" * 40, rule_id="PY102", family=family,
        sink_family="subprocess", classification="causal", verifier="command",
        sink=SinkInfo(call="subprocess.run", location=Location(file=rel, line=line),
                      argument=ArgumentInfo(index=0, expression=name)),
        file_path=rel, line_number=line, source=SourceInfo(expression=name, kind="mcp", name=name,
                                                           location=Location(file=rel, line=line - 1)),
        required_inputs=[InputSpec(name=name, location="json", role="tainted")], request_encoding="json",
        entry=EntryContext(framework="mcp", mcp=McpContext(server=server, name="notes", tool=tool)))


# --------------------------------------------------------------------------------------------
# discovery
# --------------------------------------------------------------------------------------------

def test_the_adapter_is_registered():
    assert get_adapter("mcp") is ADAPTER


def test_fastmcp_tools_are_found_with_their_names_and_arguments(tmp_path):
    root = project(tmp_path, {"server.py": HTTP_SERVER, "requirements.txt": "mcp[cli]\n"})
    found = scan_project(root)
    server = found.servers["server.py:mcp"]
    assert (server.api, server.name, server.transports) == ("fastmcp", "notes", {"streamable-http"})
    tools = {t.name: t for t in found.tools}
    assert set(tools) == {"ping", "read_note"}
    # the Context FastMCP injects is no argument a client sends
    assert [(p.name, p.required, p.type_hint) for p in tools["ping"].params] == [
        ("host", True, "str"), ("count", False, "int")]


def test_a_class_of_the_same_name_from_another_package_is_no_mcp_server(tmp_path):
    root = project(tmp_path, {"server.py": """
        from tools.server import FastMCP

        mcp = FastMCP("x")


        @mcp.tool()
        def run(cmd: str) -> str:
            return cmd
    """})
    found = scan_project(root)
    assert not found.servers and not found.tools
    assert ADAPTER.detect(root) is None


def test_a_tool_registered_on_a_server_imported_from_another_module_is_found(tmp_path):
    root = project(tmp_path, {
        "app/server.py": """
            from mcp.server.fastmcp import FastMCP

            mcp = FastMCP("notes")
        """,
        "app/tools.py": """
            import os

            from app.server import mcp


            @mcp.tool()
            def remove(name: str) -> str:
                os.remove(name)
                return "ok"
        """,
        "app/__init__.py": "",
    })
    found = scan_project(root)
    assert [(t.server, t.name, t.file) for t in found.tools] == [("app/server.py:mcp", "remove", "app/tools.py")]


def test_the_low_level_call_tool_handler_serves_every_tool(tmp_path):
    root = project(tmp_path, {"server.py": LOWLEVEL_SERVER})
    found = scan_project(root)
    server = found.servers["server.py:server"]
    assert (server.api, server.transports) == ("lowlevel", {"stdio"})
    [tool] = found.tools
    assert tool.name is None and tool.name_param == "name"
    assert [p.name for p in tool.params] == ["name", "arguments"]


# --------------------------------------------------------------------------------------------
# launch planning
# --------------------------------------------------------------------------------------------

def test_a_server_run_over_streamable_http_starts_with_its_own_program(tmp_path):
    root = project(tmp_path, {"server.py": HTTP_SERVER, "requirements.txt": "mcp[cli]\n"})
    app = ADAPTER.discover(root, ADAPTER.detect(root))
    assert app.unlaunchable is None
    assert app.launch.command == ["python", PROGRAM_LAUNCHER_NAME, "{port}"]
    launcher = app.launch.extra_files[PROGRAM_LAUNCHER_NAME]
    assert '"server.py"' in launcher and "uvicorn.config.Config.__init__" in launcher
    assert app.launch.requirements_files == ["requirements.txt"]
    assert {r.extras["mcp_tool"] for r in app.routes} == {"ping", "read_note"}
    assert all(r.path == "/mcp" and r.extras["mcp_transport"] == "streamable-http" for r in app.routes)


def test_a_stdio_server_starts_behind_the_bridge_with_the_commands_that_may_start_it(tmp_path):
    root = project(tmp_path, {"server.py": STDIO_SERVER, "pyproject.toml": """
        [project]
        name = "notes"
        dependencies = ["mcp[cli]>=1.10"]
    """})
    app = ADAPTER.discover(root, ADAPTER.detect(root))
    assert app.launch.command[:3] == ["python", BRIDGE_NAME, "{port}"]
    spec = json.loads(app.launch.command[3])
    assert [(c["kind"], c["target"]) for c in spec["candidates"]] == [("path", "server.py"), ("object", "server:mcp")]
    assert BRIDGE_NAME in app.launch.extra_files and "def main()" in app.launch.extra_files[BRIDGE_NAME]
    # the dependencies the project declares in its pyproject.toml are installed
    assert "mcp[cli]>=1.10" in app.launch.extra_files[app.launch.requirements_files[0]]
    assert app.routes[0].extras["mcp_transport"] == "stdio"


def test_a_console_script_that_runs_the_server_is_a_candidate(tmp_path):
    root = project(tmp_path, {
        "pyproject.toml": """
            [project]
            name = "notes"
            dependencies = ["mcp"]

            [project.scripts]
            notes-server = "notes.server:main"
        """,
        "notes/__init__.py": "",
        "notes/server.py": """
            from mcp.server.fastmcp import FastMCP

            mcp = FastMCP("notes")


            @mcp.tool()
            def echo(text: str) -> str:
                return text


            def main():
                mcp.run()
        """,
    })
    spec = json.loads(ADAPTER.discover(root, ADAPTER.detect(root)).launch.command[3])
    assert spec["candidates"][0] == {"kind": "function", "target": "notes.server:main", "argv": ["notes-server"],
                                     "sys_path": ["."]}


def test_the_low_level_stdio_server_is_run_as_its_script(tmp_path):
    root = project(tmp_path, {"server.py": LOWLEVEL_SERVER})
    spec = json.loads(ADAPTER.discover(root, ADAPTER.detect(root)).launch.command[3])
    assert [(c["kind"], c["target"]) for c in spec["candidates"]] == [("path", "server.py")]


def test_a_server_served_only_over_sse_is_not_driven(tmp_path):
    root = project(tmp_path, {"server.py": HTTP_SERVER.replace('transport="streamable-http"', 'transport="sse"')})
    app = ADAPTER.discover(root, ADAPTER.detect(root))
    assert "legacy SSE transport" in (app.unlaunchable or "")


# --------------------------------------------------------------------------------------------
# routes and requests
# --------------------------------------------------------------------------------------------

def test_the_route_is_the_tool_that_contains_the_finding(tmp_path):
    root = project(tmp_path, {"server.py": HTTP_SERVER})
    app = ADAPTER.discover(root, ADAPTER.detect(root))
    route = ADAPTER.resolve_route(app, descriptor("server.py", 15, "path", tool="read_note"))
    assert route is not None and route.extras["mcp_tool"] == "read_note"
    route = ADAPTER.resolve_route(app, descriptor("server.py", 10, "host"))
    assert route is not None and route.extras["mcp_tool"] == "ping"
    assert ADAPTER.variants(app, route, descriptor("server.py", 10, "host")) == ["json"]


def test_a_tool_call_carries_the_payload_and_valid_siblings(tmp_path):
    root = project(tmp_path, {"server.py": HTTP_SERVER})
    app = ADAPTER.discover(root, ADAPTER.detect(root))
    d = descriptor("server.py", 10, "host")
    route = ADAPTER.resolve_route(app, d)
    request = ADAPTER.build_request(app, route, d, "x; id", "json")
    assert (request.method, request.path, request.encoding) == ("POST", "/mcp", "json")
    assert request.headers["Accept"] == "application/json, text/event-stream"
    assert request.json == {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                            "params": {"name": "ping", "arguments": {"host": "x; id"}}}
    # the schema the running server lists decides the other arguments
    route.extras["input_schema"] = {"type": "object", "required": ["host", "count", "mode"], "properties": {
        "host": {"type": "string"}, "count": {"type": "integer", "minimum": 3},
        "mode": {"enum": ["fast", "slow"]}}}
    request = ADAPTER.build_request(app, route, d, "x; id", "json")
    assert request.json["params"]["arguments"] == {"count": 3, "mode": "fast", "host": "x; id"}
    with pytest.raises(ValueError):
        ADAPTER.build_request(app, route, d, "x", "query")


def test_the_low_level_handler_calls_the_listed_tool_that_takes_the_argument(tmp_path):
    root = project(tmp_path, {"server.py": LOWLEVEL_SERVER})
    app = ADAPTER.discover(root, ADAPTER.detect(root))
    d = descriptor("server.py", 13, "command", tool=None, server="server")
    route = ADAPTER.resolve_route(app, d)
    route.extras["mcp_schemas"] = {
        "list": {"type": "object", "properties": {"limit": {"type": "integer"}}},
        "run": {"type": "object", "required": ["command", "timeout"],
                "properties": {"command": {"type": "string"}, "timeout": {"type": "number"}}}}
    request = ADAPTER.build_request(app, route, d, "x; id", "json")
    assert request.json["params"] == {"name": "run", "arguments": {"timeout": 1, "command": "x; id"}}


def test_every_plan_shakes_hands_first_and_records_the_tool(tmp_path):
    root = project(tmp_path, {"server.py": HTTP_SERVER})
    app = ADAPTER.discover(root, ADAPTER.detect(root))
    d = descriptor("server.py", 10, "host")
    route = ADAPTER.resolve_route(app, d)
    route.extras["mcp_host"] = "localhost:8000"
    ctx = PlanContext(descriptor=d, app=app, route=route, adapter=ADAPTER, canary_factory=CanaryFactory(seed=1),
                      canary_dir="/pyspector-canary", oracle_url="http://oracle:9000")
    request = ctx.request("x", "json")
    plan = new_plan(ctx, verifier=get_verifier("command"), request=request, oracle=OracleSpec(kind="canary-file"))
    initialize, initialized = plan.setup
    assert json.loads(initialize.body)["method"] == "initialize"
    assert json.loads(initialized.body) == {"jsonrpc": "2.0", "method": "notifications/initialized"}
    assert initialize.json is None and initialize.headers["Content-Type"] == "application/json"
    assert initialize.headers["Host"] == request.headers["Host"] == "localhost:8000"
    assert plan.shape["mcp_tool"] == "ping" and plan.shape["mcp_transport"] == "streamable-http"


def test_the_session_an_mcp_server_issues_is_carried():
    answer = HttpResult(status=200, headers={"mcp-session-id": "abc123", "content-type": "text/event-stream"},
                        body=b'event: message\ndata: {"jsonrpc":"2.0","id":0,"result":{}}\n\n')
    assert capture(answer).headers == {"Mcp-Session-Id": "abc123"}


# --------------------------------------------------------------------------------------------
# schemas and messages
# --------------------------------------------------------------------------------------------

def test_arguments_satisfy_the_schema_they_come_from():
    schema = {"type": "object", "required": ["limit", "url", "tags", "opts", "flag", "when", "name", "kind"],
              "properties": {
                  "limit": {"type": "integer", "minimum": 5, "maximum": 9},
                  "url": {"type": "string", "format": "uri"},
                  "tags": {"type": "array", "minItems": 2, "items": {"type": "string"}},
                  "opts": {"type": "object", "required": ["depth"],
                           "properties": {"depth": {"type": "number", "exclusiveMinimum": 2}}},
                  "flag": {"type": "boolean"},
                  "when": {"anyOf": [{"type": "string", "format": "date"}, {"type": "null"}]},
                  "name": {"type": "string", "minLength": 12},
                  "kind": {"const": "a"},
                  "unused": {"type": "string"}}}
    arguments = fill_arguments(schema, [], "name", "PAYLOAD")
    assert arguments == {"limit": 5, "url": "https://example.com/", "tags": ["sample", "sample"],
                         "opts": {"depth": 3}, "flag": True, "when": "2024-01-01", "kind": "a", "name": "PAYLOAD"}


def test_the_reply_is_read_from_json_and_from_an_event_stream():
    assert rpc_message('{"jsonrpc":"2.0","id":3,"result":{"ok":1}}', 3) == {"jsonrpc": "2.0", "id": 3,
                                                                          "result": {"ok": 1}}
    stream = ('event: message\r\ndata: {"jsonrpc":"2.0","method":"notifications/message","params":{}}\r\n\r\n'
              'event: message\r\ndata: {"jsonrpc":"2.0","id":3,"result":{"tools":[]}}\r\n\r\n')
    assert rpc_message(stream, 3)["result"] == {"tools": []}
    assert rpc_message("not json", 3) is None
    assert rpc_message('{"jsonrpc":"2.0","id":4,"result":{}}', 3) is None


# --------------------------------------------------------------------------------------------
# the running server
# --------------------------------------------------------------------------------------------

class FakeServer:
    """A Streamable HTTP MCP server as the oracle client sees it: DNS-rebinding protection (only ``localhost``
    hosts), a session id, event-stream replies, two pages of tools; optionally a stdio bridge's report."""

    base_url = "http://app:8000"

    def __init__(self, bridge: Any = None) -> None:
        self.sent: List[RequestSpec] = []
        self.bridge = bridge

    def request(self, spec: RequestSpec) -> HttpResult:
        self.sent.append(spec)
        if spec.method == "GET":
            if spec.path == "/__bridge" and self.bridge is not None:
                return HttpResult(status=200, headers={"content-type": "application/json"},
                                  body=json.dumps({"state": "ready", "candidate": self.bridge}).encode())
            return HttpResult(status=404, body=b"Not Found")
        if not spec.headers.get("Host", "").startswith("localhost:"):
            return HttpResult(status=421, body=b"Invalid Host header")
        if spec.path != "/mcp":
            return HttpResult(status=404, body=b"Not Found")
        message = json.loads(spec.body or "{}")
        if message.get("method") == "initialize":
            reply = {"jsonrpc": "2.0", "id": message["id"], "result": {"protocolVersion": "2025-03-26"}}
            return HttpResult(status=200, headers={"mcp-session-id": "s1"},
                              body=("event: message\ndata: %s\n\n" % json.dumps(reply)).encode())
        if spec.headers.get("Mcp-Session-Id") != "s1":
            return HttpResult(status=400, body=b"Bad Request: Missing session ID")
        if "id" not in message:
            return HttpResult(status=202)
        cursor = (message.get("params") or {}).get("cursor")
        tools = ([{"name": "read_note", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}]
                 if cursor else [{"name": "ping", "inputSchema": {"type": "object", "required": ["host"],
                                                                  "properties": {"host": {"type": "string"}}}}])
        result: Dict[str, Any] = {"tools": tools}
        if not cursor:
            result["nextCursor"] = "page2"
        reply = {"jsonrpc": "2.0", "id": message["id"], "result": result}
        return HttpResult(status=200, body=("event: message\ndata: %s\n\n" % json.dumps(reply)).encode())


def test_the_running_server_gives_every_tool_its_schema(tmp_path):
    root = project(tmp_path, {"server.py": HTTP_SERVER})
    app = ADAPTER.discover(root, ADAPTER.detect(root))
    server = FakeServer()
    assert ADAPTER.align_running(app, server) == 2
    routes = {r.extras["mcp_tool"]: r for r in app.routes}
    assert routes["ping"].extras["input_schema"]["required"] == ["host"]
    assert "path" in routes["read_note"].extras["input_schema"]["properties"]
    assert all(r.extras["mcp_host"] == "localhost:8000" and r.extras["mcp_transport"] == "streamable-http"
               for r in app.routes)
    assert [json.loads(s.body).get("method") for s in server.sent if s.body] == [
        "initialize", "initialize", "notifications/initialized", "tools/list", "tools/list"]


def test_a_server_behind_the_bridge_is_reached_over_stdio(tmp_path):
    root = project(tmp_path, {"server.py": STDIO_SERVER})
    app = ADAPTER.discover(root, ADAPTER.detect(root))
    candidate = {"kind": "path", "target": "server.py", "argv": ["server.py"], "sys_path": ["."]}
    ADAPTER.align_running(app, FakeServer(bridge=candidate))
    route = app.routes[0]
    assert route.extras["mcp_transport"] == "stdio" and route.extras["mcp_stdio"] == candidate
    assert ADAPTER.plan_facts(app, route)["mcp_transport"] == "stdio"


def test_nothing_is_learnt_when_no_endpoint_answers(tmp_path):
    root = project(tmp_path, {"server.py": HTTP_SERVER})
    app = ADAPTER.discover(root, ADAPTER.detect(root))

    class Silent:
        base_url = "http://app:8000"

        def request(self, spec):
            return HttpResult(status=404, body=b"Not Found")

    assert ADAPTER.align_running(app, Silent()) == 0
    assert any("no MCP endpoint answered" in n for n in app.notes)


# --------------------------------------------------------------------------------------------
# reproduction
# --------------------------------------------------------------------------------------------

def test_the_http_reproduction_keeps_the_session_the_server_issues():
    command = http_poc("http://app:8000/mcp", "localhost:8000", "ping", {"host": "x; id"})
    assert "initialize" in command and "notifications/initialized" in command and "tools/call" in command
    assert 'Mcp-Session-Id: $sid' in command and "Host: localhost:8000" in command
    assert '"arguments":{"host":"x; id"}' in command


def test_the_stdio_reproduction_starts_the_server_with_the_sdk_client():
    command = stdio_poc({"kind": "path", "target": "server.py", "argv": ["server.py"]}, "ping", {"host": "x; id"})
    assert 'StdioServerParameters(command="python", args=["server.py"])' in command
    assert 'session.call_tool("ping", {"host": "x; id"})' in command
    console = stdio_poc({"kind": "function", "target": "notes.server:main", "argv": ["notes-server"]}, "ping", {})
    assert 'StdioServerParameters(command="notes-server", args=[])' in console
