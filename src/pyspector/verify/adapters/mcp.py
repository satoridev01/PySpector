"""MCP (Model Context Protocol) server adapter: static discovery of MCP servers and their tools, the launch that serves
them in the sandbox, and the JSON-RPC requests that call a tool.

An MCP tool's arguments are chosen by the client that calls it (and through it by whatever text its model read); a
tool function hands them to shells, files and HTTP clients the way a route handler hands on request fields.  The
verifier drives a tool as any client does: ``initialize`` (keeping the session id the Streamable HTTP transport
issues) and ``notifications/initialized`` as setup steps, ``tools/list`` for the tool's input schema once the server
runs, then ``tools/call`` with the payload in the tainted argument and every other required argument filled from that
schema.  The family verifiers and their oracles (canary file, callback, system file) judge the effect unchanged.

Discovery is static (``ast``; nothing of the project runs on the host):

* servers: ``X = FastMCP(...)`` (the MCP SDK's ``mcp.server.fastmcp`` or the ``fastmcp`` package) and the SDK's
  low-level ``X = Server(...)`` (``mcp.server``, ``mcp.server.lowlevel``), resolved through the module's imports - also
  when a module registers tools on a server it imports from another module of the project;
* tools: functions decorated ``@X.tool(...)`` (named by the decorator's ``name``, else after the function) and the
  low-level server's ``@X.call_tool()`` handler, which serves every tool the server lists;
* transports: ``X.run()`` (stdio, FastMCP's default) and ``X.run(transport=...)`` (``stdio``, ``sse``,
  ``streamable-http``), FastMCP's HTTP applications (``X.streamable_http_app()``, ``X.sse_app()``), and the low-level
  server's ``stdio_server()``.

Launch: a server the project runs over Streamable HTTP is started with the program that runs it (the script whose
``__main__`` block runs it, or the command or console script the project declares), uvicorn bound to the sandbox's
address and port (the FastAPI adapter's program launcher).  A server that speaks only stdio is started by a small
stdio-to-HTTP bridge (``_mcp_bridge.py``) that the sandbox runs in the app's place: it starts the project's own
command as its child and serves what the child answers as a stateless HTTP endpoint on the sandbox's internal network.
A finding reached only over stdio is rated with a local attack vector (:mod:`pyspector.cvss_rating`).  A server that
serves only the legacy SSE transport is not driven yet.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import json
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from pyspector.findings.model import FindingDescriptor, InputSpec
from pyspector.verify.adapters import common as C
from pyspector.verify.adapters._fastapi_launch import PROGRAM_LAUNCHER_NAME, parse_uvicorn, render_program_launcher
from pyspector.verify.adapters.base import AppModel, Detection, FrameworkAdapter, RouteSpec
from pyspector.verify.models import ExploitPlan, RequestSpec
from pyspector.verify.sandbox.base import LaunchSpec

__all__ = ["ADAPTER", "BRIDGE_NAME", "McpAdapter", "McpProject", "fill_arguments", "rpc_message", "scan_project"]

BRIDGE_NAME = "pyspector_mcp_bridge.py"
PROTOCOL = "2025-03-26"
#: The endpoint paths a Streamable HTTP server is tried at after the one its source declares: FastMCP's default.
DEFAULT_PATHS = ("/mcp", "/mcp/")
#: ``run(transport=...)`` values -> the transport served.
_TRANSPORTS = {"stdio": "stdio", "sse": "sse", "streamable-http": "streamable-http"}
#: What a request of the protocol carries: its body is JSON, and a Streamable HTTP server answers in JSON or as an event
#: stream (it refuses a POST whose Accept header does not take both).
_HEADERS = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
_TIMEOUT_S = 20.0
#: Candidate commands the stdio bridge tries, at most.
MAX_STDIO_CANDIDATES = 6
_STARTUP_S = 15


# --------------------------------------------------------------------------------------------
# JSON-RPC
# --------------------------------------------------------------------------------------------

def rpc(ident: Optional[int], method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    message: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
    if ident is not None:
        message["id"] = ident
    if params is not None:
        message["params"] = params
    return message


def initialize_message(ident: int = 0) -> Dict[str, Any]:
    return rpc(ident, "initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                     "clientInfo": {"name": "pyspector", "version": "0"}})


def rpc_message(text: str, ident: Any) -> Optional[Dict[str, Any]]:
    """The JSON-RPC message answering ``ident`` in a response body: a whole JSON reply, or an event stream whose
    events each carry one message (a request's reply can follow progress or log notifications)."""

    def pick(value: Any) -> Optional[Dict[str, Any]]:
        for message in value if isinstance(value, list) else [value]:
            if isinstance(message, dict) and message.get("id") == ident and ("result" in message or "error" in message):
                return message
        return None

    try:
        found = pick(json.loads(text))
        if found is not None:
            return found
    except ValueError:
        pass
    for event in re.split(r"\r?\n\r?\n", text or ""):
        data = "\n".join(line[5:].lstrip(" ") if line.startswith("data:") else "" for line in event.splitlines()
                         if line.startswith("data:"))
        if not data:
            continue
        try:
            found = pick(json.loads(data))
        except ValueError:
            continue
        if found is not None:
            return found
    return None


# --------------------------------------------------------------------------------------------
# argument values from a tool's input schema
# --------------------------------------------------------------------------------------------

def _fill(schema: Any, name: str, depth: int = 0) -> Any:
    """A value ``schema`` accepts (its ``const``, its first ``enum`` value, a number within its bounds, ...)."""
    if not isinstance(schema, dict) or depth > 4:
        return C.benign_json_value(name)
    if "const" in schema:
        return schema["const"]
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return schema["enum"][0]
    if isinstance(schema.get("default"), (str, int, float, bool)):
        return schema["default"]
    for key in ("anyOf", "oneOf", "allOf"):
        branches = [b for b in schema.get(key) or [] if isinstance(b, dict) and b.get("type") != "null"]
        if branches:
            return _fill(branches[0], name, depth + 1)
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((k for k in kind if k != "null"), None)
    if kind is None:
        kind = "object" if "properties" in schema else "array" if "items" in schema else "string"
    if kind in ("integer", "number"):
        value: float = 1
        if isinstance(schema.get("minimum"), (int, float)):
            value = max(value, schema["minimum"])
        if isinstance(schema.get("exclusiveMinimum"), (int, float)):
            value = max(value, schema["exclusiveMinimum"] + 1)
        if isinstance(schema.get("maximum"), (int, float)):
            value = min(value, schema["maximum"])
        return int(value) if kind == "integer" or float(value).is_integer() else value
    if kind == "boolean":
        return True
    if kind == "null":
        return None
    if kind == "array":
        count = min(int(schema.get("minItems") or 0), 8)
        return [_fill(schema.get("items"), name, depth + 1) for _ in range(count)]
    if kind == "object":
        properties = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        return {key: _fill(properties.get(key), key, depth + 1)
                for key in schema.get("required") or [] if isinstance(key, str)}
    text = {"uri": "https://example.com/", "url": "https://example.com/", "uri-reference": "https://example.com/",
            "email": "user@example.com", "uuid": "00000000-0000-4000-8000-000000000001",
            "date-time": "2024-01-01T00:00:00Z", "date": "2024-01-01"}.get(str(schema.get("format") or ""))
    if text is None:
        text = str(C.benign_value(name, "str"))
    minimum = schema.get("minLength")
    if isinstance(minimum, int) and len(text) < minimum:
        text += "a" * (min(minimum, 256) - len(text))
    return text


def takes_text(schema: Any) -> bool:
    """Whether an argument's schema accepts free text (a string, or no type that says otherwise)."""
    if not isinstance(schema, dict):
        return True
    if "enum" in schema or "const" in schema:
        return False
    kind = schema.get("type")
    if isinstance(kind, str):
        return kind == "string"
    if isinstance(kind, list):
        return "string" in kind
    branches = [b for key in ("anyOf", "oneOf") for b in schema.get(key) or []]
    if branches:
        return any(takes_text(b) for b in branches)
    return not ("properties" in schema or "items" in schema)


def fill_arguments(schema: Optional[Dict[str, Any]], params: Sequence[InputSpec], tainted: Optional[str],
                   value: Any) -> Dict[str, Any]:
    """The ``arguments`` of a ``tools/call``: ``value`` in ``tainted`` and every other required argument with a value
    its schema accepts - from the input schema the server lists when there is one, else from the function's own
    parameters (required ones, typed by their annotations)."""
    arguments: Dict[str, Any] = {}
    if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
        properties = schema["properties"]
        for key in schema.get("required") or []:
            if isinstance(key, str) and key != tainted:
                arguments[key] = _fill(properties.get(key), key)
    else:
        for spec in params:
            if spec.name != tainted and spec.required:
                arguments[spec.name] = C.benign_json_value(spec.name, spec.type_hint)
    if tainted:
        arguments[tainted] = value
    return arguments


# --------------------------------------------------------------------------------------------
# static model of the project's MCP servers
# --------------------------------------------------------------------------------------------

@dataclass
class McpServer:
    """One server object: where it is created, its API, the transports the project runs it over and the programs that
    run it."""

    file: str                                   # POSIX, project-relative
    var: str                                    # the name the module binds it to ("mcp")
    api: str                                    # "fastmcp" | "lowlevel"
    line: int
    name: Optional[str] = None                  # FastMCP("notes") -> "notes"
    path: Optional[str] = None                  # the Streamable HTTP path its constructor declares
    transports: Set[str] = field(default_factory=set)     # stdio | sse | streamable-http | unknown
    #: (file, enclosing function or None, under a ``__main__`` guard) of each call that runs it
    runners: List[Tuple[str, Optional[str], bool]] = field(default_factory=list)

    @property
    def key(self) -> str:
        return "%s:%s" % (self.file, self.var)


@dataclass
class McpTool:
    server: str                                 # McpServer.key
    name: Optional[str]                         # None: the low-level call_tool handler
    file: str
    func: C.FuncInfo
    params: List[InputSpec] = field(default_factory=list)
    name_param: Optional[str] = None            # the low-level handler's tool-name parameter


@dataclass
class McpProject:
    root: Path
    servers: Dict[str, McpServer] = field(default_factory=dict)
    tools: List[McpTool] = field(default_factory=list)
    files: List[Path] = field(default_factory=list)


def _imports(tree: ast.Module, index: C.ModuleIndex, path: Path) -> Dict[str, str]:
    """Local name -> fully qualified name of what the module imports (relative imports resolved)."""
    out: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                out[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom):
            base = index.absolute_module(path, node.module, node.level) if node.level else node.module
            if not base:
                continue
            for alias in node.names:
                out[alias.asname or alias.name] = "%s.%s" % (base, alias.name)
    return out


def _resolve(name: Optional[str], imports: Dict[str, str]) -> str:
    if not name:
        return ""
    head, _, tail = name.partition(".")
    base = imports.get(head)
    if base is None:
        return name
    return base + ("." + tail if tail else "")


def server_api(callee: Optional[str], imports: Dict[str, str]) -> Optional[str]:
    """``fastmcp`` / ``lowlevel`` when ``callee`` (as written) constructs an MCP server class, resolved through
    ``imports``: the SDK's or the ``fastmcp`` package's ``FastMCP``, the SDK's low-level ``Server``."""
    full = _resolve(callee, imports)
    module, _, cls = full.rpartition(".")
    if cls == "FastMCP" and (module.startswith("mcp.server.fastmcp") or module.split(".")[0] == "fastmcp"):
        return "fastmcp"
    if cls == "Server" and (module == "mcp.server" or module.startswith("mcp.server.lowlevel")):
        return "lowlevel"
    return None


def _literal(node: Optional[ast.AST]) -> Optional[str]:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _kw(call: ast.Call, name: str) -> Optional[ast.expr]:
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _main_guard(node: ast.AST) -> bool:
    test = getattr(node, "test", None)
    return isinstance(node, ast.If) and isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) \
        and test.left.id == "__name__" and any(_literal(c) == "__main__" for c in test.comparators)


def _type_hint(annotation: Optional[ast.expr]) -> Optional[str]:
    if annotation is None:
        return None
    try:
        return ast.unparse(annotation)  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        return None


def _is_context(annotation: Optional[ast.expr]) -> bool:
    """FastMCP's injected ``Context`` (``ctx: Context``, ``ctx: Context[ServerSession, None]``)."""
    node = annotation.value if isinstance(annotation, ast.Subscript) else annotation
    name = C.dotted_name(node) if node is not None else None
    return bool(name) and name.split(".")[-1] == "Context"


def _tool_params(func: ast.AST, api: str) -> Tuple[List[InputSpec], Optional[str]]:
    args = getattr(func, "args")
    positional = list(getattr(args, "posonlyargs", [])) + list(args.args)
    defaults: Dict[str, ast.expr] = {}
    for arg, default in zip(positional[len(positional) - len(args.defaults):], args.defaults):
        defaults[arg.arg] = default
    for arg, default in zip(args.kwonlyargs, args.kw_defaults):
        if default is not None:
            defaults[arg.arg] = default
    out: List[InputSpec] = []
    for arg in positional + list(args.kwonlyargs):
        if arg.arg in ("self", "cls") or (api == "fastmcp" and _is_context(arg.annotation)):
            continue
        default = defaults.get(arg.arg)
        literal = None
        if default is not None:
            try:
                literal = repr(ast.literal_eval(default))
            except (ValueError, SyntaxError):
                literal = None
        out.append(InputSpec(name=arg.arg, location="json", required=default is None,
                             type_hint=_type_hint(arg.annotation), default=literal))
    name_param = out[0].name if api == "lowlevel" and out else None
    return out, name_param


class _FileScan:
    """What one module contributes: the servers it creates, its tool registrations and the calls that run servers."""

    def __init__(self, rel: str, path: Path, tree: ast.Module, imports: Dict[str, str]) -> None:
        self.rel, self.path, self.tree, self.imports = rel, path, tree, imports
        self.servers: Dict[str, McpServer] = {}
        self.registrations: List[Tuple[str, str, Optional[str], C.FuncInfo]] = []   # (receiver, attr, name, func)
        #: (receiver, transport, enclosing function, HTTP application method or None, under the __main__ guard)
        self.runs: List[Tuple[str, str, Optional[str], Optional[str], bool]] = []
        #: (enclosing function, under the __main__ guard) of each `stdio_server()` (the low-level server's stdio)
        self.stdio_runs: List[Tuple[Optional[str], bool]] = []

    def scan(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                api = server_api(C.dotted_name(node.value.func), self.imports)
                if api is None:
                    continue
                call = node.value
                name = _literal(call.args[0]) if call.args else _literal(_kw(call, "name"))
                path = _literal(_kw(call, "streamable_http_path"))
                for target in node.targets:
                    var = C.dotted_name(target)
                    if var:
                        self.servers[var] = McpServer(file=self.rel, var=var, api=api, line=node.lineno, name=name,
                                                      path=path)
        for info in C.iter_functions(self.tree):
            for dec in info.node.decorator_list:
                if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                    continue
                receiver = C.dotted_name(dec.func.value)
                if not receiver or dec.func.attr not in ("tool", "call_tool"):
                    continue
                name = _literal(dec.args[0]) if dec.args else _literal(_kw(dec, "name"))
                self.registrations.append((receiver, dec.func.attr, name, info))
        self._visit(self.tree, None, False)

    def _visit(self, node: ast.AST, function: Optional[str], guarded: bool) -> None:
        """Every call that runs a server, with the module-level function it is in and whether the module's
        ``__main__`` block runs it."""
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._visit(child, child.name if function is None else function, guarded)
                continue
            if isinstance(child, ast.Call):
                self._note_call(child, function, guarded)
            self._visit(child, function, guarded or (function is None and _main_guard(child)))

    def _note_call(self, call: ast.Call, function: Optional[str], guarded: bool) -> None:
        if _resolve(C.dotted_name(call.func), self.imports) == "mcp.server.stdio.stdio_server":
            self.stdio_runs.append((function, guarded))
            return
        if not isinstance(call.func, ast.Attribute):
            return
        receiver = C.dotted_name(call.func.value)
        attr = call.func.attr
        if not receiver:
            return
        if attr == "run":
            value = call.args[0] if call.args else _kw(call, "transport")
            # FastMCP's run() serves stdio unless told otherwise; a transport chosen at run time is unknown here
            transport = "stdio" if value is None else _TRANSPORTS.get(_literal(value) or "", "unknown")
            self.runs.append((receiver, transport, function, None, guarded))
        elif attr in ("streamable_http_app", "sse_app"):
            self.runs.append((receiver, "streamable-http" if attr == "streamable_http_app" else "sse", function,
                              attr, guarded))


def scan_project(root: Path, app_dir: str = ".") -> McpProject:
    """Every MCP server, tool and transport declaration under ``root`` (static)."""
    root = Path(root).resolve()
    index = C.ModuleIndex(root, app_dir)
    project = McpProject(root=root)
    scans: Dict[str, _FileScan] = {}
    for path in C.iter_python_files(root):
        text = C.read_text(path)
        if text is None or "mcp" not in text.lower():
            continue
        tree = C.parse_python(path)
        if tree is None:
            continue
        rel = C.rel_posix(path, root)
        scan = _FileScan(rel, path, tree, _imports(tree, index, path))
        scan.scan()
        scans[rel] = scan
        project.files.append(path)
        for server in scan.servers.values():
            project.servers[server.key] = server

    def server_for(scan: _FileScan, receiver: str) -> Optional[McpServer]:
        if receiver in scan.servers:
            return scan.servers[receiver]
        full = _resolve(receiver, scan.imports)        # imported from another module: `from server import mcp`
        module, _, attr = full.rpartition(".")
        target = index.file_for_module(module) if module else None
        other = scans.get(C.rel_posix(target, root)) if target is not None else None
        return other.servers.get(attr) if other is not None else None

    for scan in scans.values():
        for receiver, attr, name, info in scan.registrations:
            server = server_for(scan, receiver)
            if server is None or (server.api, attr) not in (("fastmcp", "tool"), ("lowlevel", "call_tool")):
                continue
            params, name_param = _tool_params(info.node, server.api)
            tool = (name or info.name) if server.api == "fastmcp" else None
            project.tools.append(McpTool(server=server.key, name=tool, file=scan.rel, func=info, params=params,
                                         name_param=name_param))
        sessions: List[McpServer] = []
        for receiver, transport, function, _how, guarded in scan.runs:
            server = server_for(scan, receiver)
            if server is None:
                continue
            if server.api != "fastmcp":
                # the low-level `run(read, write, options)` is a session over the streams the module opens
                if all(s.key != server.key for s in sessions):
                    sessions.append(server)
                continue
            server.transports.add(transport)
            server.runners.append((scan.rel, function, guarded))
        for function, guarded in scan.stdio_runs:
            # the streams of `stdio_server()` serve the low-level server the module runs (else the one it creates)
            for server in sessions or [s for s in scan.servers.values() if s.api == "lowlevel"]:
                server.transports.add("stdio")
                server.runners.append((scan.rel, function, guarded))
    return project


# --------------------------------------------------------------------------------------------
# the adapter
# --------------------------------------------------------------------------------------------

def _http(server: McpServer) -> bool:
    return "streamable-http" in server.transports


def _transport(server: McpServer) -> str:
    """How the sandbox reaches the server: ``streamable-http`` when the project serves it so, else ``stdio`` through the
    bridge (``sse`` when it only serves the legacy event stream, which is not driven)."""
    if _http(server):
        return "streamable-http"
    if server.transports == {"sse"}:
        return "sse"
    return "stdio"


class McpAdapter(FrameworkAdapter):
    """MCP servers (FastMCP and the SDK's low-level server): tools as entry points, called over JSON-RPC."""

    name = "mcp"

    # -- detection -----------------------------------------------------------------------------
    def detect_all(self, project_root: Path) -> List[Detection]:
        root = Path(project_root).resolve()
        project = scan_project(root)
        by_dir: Dict[str, List[McpServer]] = {}
        for server in project.servers.values():
            if any(t.server == server.key for t in project.tools):
                by_dir.setdefault(C.find_app_root(root, server.file), []).append(server)
        found: List[Detection] = []
        for app_dir, servers in sorted(by_dir.items()):
            tools = [t for t in project.tools if any(t.server == s.key for s in servers)]
            evidence = ["%s server `%s` in %s with %d tool(s)" % (
                "FastMCP" if s.api == "fastmcp" else "MCP", s.var, s.file,
                sum(1 for t in tools if t.server == s.key)) for s in servers[:3]]
            # an MCP server is what a finding in its tools is about (the descriptor names the framework); among
            # adapters that detect the same directory without that hint, the web framework's own adapter goes first
            found.append(Detection(adapter=self.name, confidence=0.5, evidence=evidence, app_dir=app_dir))
        return found

    def detect(self, project_root: Path) -> Optional[Detection]:
        found = self.detect_all(project_root)
        return found[0] if found else None

    # -- discovery -----------------------------------------------------------------------------
    def discover(self, project_root: Path, detection: Detection) -> AppModel:
        root = Path(project_root).resolve()
        app_dir = detection.app_dir or "."
        project = scan_project(root, app_dir)
        servers = [s for s in project.servers.values() if C.under_dir(s.file, app_dir) or app_dir in ("", ".")]
        served = [s for s in servers if any(t.server == s.key for t in project.tools)]
        wanted = getattr(detection, "entry", None)
        server = next((s for s in served if s.key == wanted), None) if wanted else None
        if server is None:
            # the server with the most tools; one the project runs over HTTP before one it does not
            served.sort(key=lambda s: (not _http(s), -sum(1 for t in project.tools if t.server == s.key), s.key))
            server = served[0] if served else None
        deps = C.collect_dependencies(root, app_dir)
        notes: List[str] = []
        transport = _transport(server) if server is not None else "stdio"
        launch, alts, unlaunchable = self._plan_launch(root, app_dir, project, server, deps, notes)
        endpoint = (server.path if server is not None and server.path else DEFAULT_PATHS[0])
        routes: List[RouteSpec] = []
        index = C.ModuleIndex(root, app_dir)
        for tool in project.tools:
            owner = project.servers.get(tool.server)
            if owner is None or not (C.under_dir(tool.file, app_dir) or app_dir in ("", ".")):
                continue
            info = tool.func
            routes.append(RouteSpec(
                path=endpoint, methods=["POST"], handler=info.name, handler_qualname=info.qualname, file=tool.file,
                line=info.line, end_line=info.end_line, module=index.module_name(root / tool.file),
                params=[InputSpec(name=p.name, location="json", required=p.required, type_hint=p.type_hint,
                                  default=p.default) for p in tool.params],
                body_kind="json", auth_required=None,
                extras={"mcp_tool": tool.name, "mcp_server": owner.var, "mcp_server_name": owner.name,
                        "mcp_api": owner.api, "mcp_name_param": tool.name_param,
                        "mcp_transport": transport if server is not None and owner.key == server.key
                        else _transport(owner),
                        "served": server is not None and owner.key == server.key,
                        "root_file": owner.file, "root_scope": "", "root_app": owner.var}))
        entries = {C.root_id((s.file, "", s.var)): s.key for s in served}
        python_version = C.detect_python_version(root, app_dir, deps)
        databases = C.detect_databases(root, app_dir, deps, project.files)
        if server is not None:
            notes.append("mcp: %s server `%s` (%s), %s" % (
                "FastMCP" if server.api == "fastmcp" else "low-level", server.var, server.file,
                "transports declared: %s" % ", ".join(sorted(server.transports)) if server.transports
                else "no transport declared"))
        return AppModel(framework=self.name, project_root=str(root), app_dir=app_dir, routes=routes, launch=launch,
                        health_path="/", databases=databases, python_version=python_version,
                        entrypoint=server.key if server is not None else None, notes=notes, alt_launches=alts,
                        unlaunchable=unlaunchable, entry=server.key if server is not None else None,
                        entries=entries)

    # -- launch planning --------------------------------------------------------------------------
    def _plan_launch(self, root: Path, app_dir: str, project: McpProject, server: Optional[McpServer],
                     deps: C.DependencyInfo, notes: List[str]
                     ) -> Tuple[LaunchSpec, List[LaunchSpec], Optional[str]]:
        prefix = "" if app_dir in ("", ".") else app_dir.rstrip("/") + "/"
        base = C.safe_join(root, app_dir) or root
        index = C.ModuleIndex(root, app_dir)
        extra_files: Dict[str, str] = {}
        install: List[List[str]] = []
        requirements = list(deps.requirement_files)
        if not requirements and deps.requirements:
            name = prefix + "pyspector_requirements.txt"
            extra_files[name] = C.synthesize_requirements(deps)
            requirements = [name]
        writable, seeded = C.runtime_dirs(root, app_dir, [], [])
        common = dict(env={"PYTHONUNBUFFERED": "1"}, workdir=app_dir if app_dir else ".", port=8000, health_path="/",
                      requirements_files=requirements, install_commands=install, writable_dirs=writable,
                      seeded_dirs=seeded)
        placeholder = LaunchSpec(command=["python", "-c", "raise SystemExit('no MCP server to start')"],
                                 extra_files=dict(extra_files), **common)
        if server is None:
            return placeholder, [], "no MCP server with tools was found statically"
        if server.transports == {"sse"}:
            return placeholder, [], ("the MCP server `%s` is served only over the legacy SSE transport, which "
                                     "verification does not drive yet" % server.var)
        hints = C.collect_launch_hints(root, app_dir)
        programs = self._programs(root, app_dir, base, index, server, hints)
        http: List[LaunchSpec] = []
        if _http(server):
            # the program that serves it over Streamable HTTP, uvicorn bound to the sandbox's address and port
            for kind, target, argv, sys_path, source in programs:
                files = dict(extra_files)
                files[prefix + PROGRAM_LAUNCHER_NAME] = render_program_launcher(kind, target, argv, sys_path)
                http.append(LaunchSpec(command=["python", PROGRAM_LAUNCHER_NAME, C.PORT_TOKEN], extra_files=files,
                                       **common))
                notes.append("launch: the program %s (%s) serves the MCP server over Streamable HTTP" % (
                    " ".join(argv) or target, source))
            for hint in hints:
                parsed = parse_uvicorn(hint.argv) if hint.argv else None
                if parsed is not None and index.file_for_module(parsed[0]) is not None:
                    http.append(LaunchSpec(command=["python", "-m", "uvicorn", "%s:%s" % (parsed[0], parsed[1])]
                                           + (["--factory"] if parsed[2] else [])
                                           + ["--host", "0.0.0.0", "--port", C.PORT_TOKEN],
                                           extra_files=dict(extra_files), **common))
                    notes.append("launch: uvicorn %s:%s (%s) serves the MCP application" % (
                        parsed[0], parsed[1], hint.source))
        stdio: List[LaunchSpec] = []
        if not _http(server) or server.transports & {"stdio", "unknown"}:
            candidates = [{"kind": kind, "target": target, "argv": list(argv), "sys_path": list(sys_path)}
                          for kind, target, argv, sys_path, _source in programs]
            if server.api == "fastmcp":
                # as the SDK's `mcp run FILE` starts a server: its module imported, the object run over stdio
                modname, sys_path = C.launcher_import(index, root / server.file, base)
                rel = posixpath.relpath(server.file, app_dir) if app_dir not in ("", ".") else server.file
                candidates.append({"kind": "object", "target": "%s:%s" % (modname or rel, server.var),
                                   "argv": [rel], "sys_path": list(sys_path)})
            unique: List[Dict[str, Any]] = []
            for candidate in candidates:
                if candidate not in unique:
                    unique.append(candidate)
            unique = unique[:MAX_STDIO_CANDIDATES]
            if unique:
                files = dict(extra_files)
                files[prefix + BRIDGE_NAME] = bridge_source()
                spec = {"candidates": unique, "startup_s": _STARTUP_S}
                stdio.append(LaunchSpec(command=["python", BRIDGE_NAME, C.PORT_TOKEN, json.dumps(spec, sort_keys=True)],
                                        extra_files=files,
                                        **dict(common, health_timeout_s=30 + _STARTUP_S * len(unique))))
                notes.append("launch: stdio bridge over %d candidate command(s) of the MCP server `%s`" % (
                    len(unique), server.var))
        launches = http + stdio
        if not launches:
            return placeholder, [], ("no program or command that starts the MCP server `%s` was found statically"
                                     % server.var)
        return launches[0], launches[1:], None

    def _programs(self, root: Path, app_dir: str, base: Path, index: C.ModuleIndex, server: McpServer,
                  hints: Sequence[C.LaunchHint]) -> List[Tuple[str, str, List[str], List[str], str]]:
        """The programs that run ``server``, likeliest first, as ``(kind, target, argv, sys_path, where declared)``:
        the commands the project declares (Dockerfile, Procfile, compose, Makefile) that run one of its modules,
        files or console scripts; its console scripts whose function runs the server; the scripts whose
        ``__main__`` block runs it."""
        out: List[Tuple[str, str, List[str], List[str], str]] = []
        scripts = C.console_scripts(base, root)
        runner_files = {f for f, _func, _guard in server.runners}
        runner_funcs = {(f, func) for f, func, _guard in server.runners if func}

        def sys_path_for(module_file: Optional[Path]) -> List[str]:
            return C.launcher_import(index, module_file, base)[1] if module_file is not None else []

        for hint in sorted(hints, key=lambda h: 0 if h.directory == app_dir else 1):
            if not hint.argv or hint.kind not in ("web", "docker", "compose", "make"):
                continue
            argv = C.strip_init(hint.argv)
            kind = C.command_kind(argv)
            rest = list(argv[1:])
            while rest and rest[0].startswith("-") and rest[0] != "-m":
                rest.pop(0)
            if kind == "python-module" and len(rest) >= 2:
                module_file = index.file_for_module(rest[1]) or index.file_for_module(rest[1] + ".__main__")
                if module_file is not None:
                    out.append(("module", rest[1], [rest[1]] + rest[2:], sys_path_for(module_file), hint.source))
            elif kind == "python-script" and rest:
                script = C.safe_join(base, rest[0])
                if script is not None and script.is_file():
                    out.append(("path", posixpath.normpath(rest[0]), rest, sys_path_for(script), hint.source))
            elif argv and posixpath.basename(argv[0]) in scripts:
                target = scripts[posixpath.basename(argv[0])]
                module_file = index.file_for_module(target.split(":")[0])
                out.append(("function", target, [posixpath.basename(argv[0])] + list(argv[1:]),
                            sys_path_for(module_file), hint.source))
        for script, target in scripts.items():
            module, _, function = target.partition(":")
            module_file = index.file_for_module(module)
            if module_file is None:
                continue
            rel = C.rel_posix(module_file, root)
            if (rel, function.split(".")[0]) in runner_funcs or (rel in runner_files and any(
                    f == rel and func is None for f, func, _g in server.runners)):
                out.append(("function", target, [script], sys_path_for(module_file), "pyproject.toml [project.scripts]"))
        for rel, function, guarded in server.runners:
            if guarded or self._called_under_guard(root, rel, function):
                script = posixpath.relpath(rel, app_dir) if app_dir not in ("", ".") else rel
                out.append(("path", script, [script], sys_path_for(root / rel), "%s (__main__)" % rel))
        unique: List[Tuple[str, str, List[str], List[str], str]] = []
        seen: Set[Tuple[str, str, Tuple[str, ...]]] = set()
        for item in out:
            key = (item[0], item[1], tuple(item[2]))
            if key not in seen:
                seen.add(key)
                unique.append(item)
        return unique

    @staticmethod
    def _called_under_guard(root: Path, rel: str, function: Optional[str]) -> bool:
        """Whether the module's ``__main__`` block calls ``function`` (``main()``, ``asyncio.run(main())``)."""
        if not function:
            return False
        tree = C.parse_python(root / rel)
        if tree is None:
            return False
        for stmt in tree.body:
            if _main_guard(stmt):
                for node in ast.walk(stmt):
                    if isinstance(node, ast.Call) and C.dotted_name(node.func) == function:
                        return True
        return False

    # -- route resolution ------------------------------------------------------------------------
    def resolve_route(self, app: AppModel, descriptor: FindingDescriptor) -> Optional[RouteSpec]:
        """The tool the finding is in: the one the descriptor's MCP entry names, else the tool whose function
        contains the finding's source (a parameter of the tool) or its sink."""
        mcp = descriptor.entry.mcp if descriptor.entry is not None else None
        locations = []
        if descriptor.source is not None and descriptor.source.location is not None:
            locations.append((descriptor.source.location.file, descriptor.source.location.line))
        if descriptor.sink is not None and descriptor.sink.location is not None:
            locations.append((descriptor.sink.location.file, descriptor.sink.location.line))
        for step in descriptor.trace:
            if step.location is not None:
                locations.append((step.location.file, step.location.line))
        best: Optional[Tuple[int, RouteSpec]] = None
        for route in app.routes:
            score = 0
            if mcp is not None and route.extras.get("mcp_server") == mcp.server and (
                    mcp.tool is None or route.extras.get("mcp_tool") == mcp.tool):
                score += 50
            for rank, (file, line) in enumerate(locations):
                if route.file and C.paths_match(route.file, file) and route.line and line \
                        and route.line - 1 <= line <= (route.end_line or route.line):
                    score += 40 - rank if rank < 2 else 10
                    break
            if score and (best is None or score > best[0]):
                best = (score, route)
        return best[1] if best else None

    def variants(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor) -> List[str]:
        return ["json"]

    # -- requests ---------------------------------------------------------------------------------
    @staticmethod
    def _headers(route: RouteSpec) -> Dict[str, str]:
        headers = dict(_HEADERS)
        host = route.extras.get("mcp_host")
        if host:
            headers["Host"] = str(host)
        return headers

    @staticmethod
    def tool_name(route: RouteSpec, descriptor: FindingDescriptor) -> Optional[str]:
        """The tool to call: the route's own, else (the low-level handler serves every tool) the tool the server lists
        whose input schema has the argument the finding reads."""
        if route.extras.get("mcp_tool"):
            return str(route.extras["mcp_tool"])
        schemas: Dict[str, Any] = route.extras.get("mcp_schemas") or {}
        wanted = descriptor.source.name if descriptor.source is not None else None
        for name, schema in schemas.items():
            properties = schema.get("properties") if isinstance(schema, dict) else None
            if wanted and isinstance(properties, dict) and wanted in properties:
                return name
        for name, schema in schemas.items():
            properties = schema.get("properties") if isinstance(schema, dict) else None
            if isinstance(properties, dict) and any(takes_text(p) for p in properties.values()):
                return name
        return next(iter(schemas), None)

    @staticmethod
    def _tainted(route: RouteSpec, descriptor: FindingDescriptor, schema: Optional[Dict[str, Any]]) -> Optional[str]:
        names = [p.name for p in route.params]
        properties = schema.get("properties") if isinstance(schema, dict) else None
        candidates = []
        if descriptor.source is not None and descriptor.source.name:
            candidates.append(descriptor.source.name)
        candidates += [s.name for s in descriptor.required_inputs if s.role == "tainted"]
        for name in candidates:
            if name in names or (isinstance(properties, dict) and name in properties):
                return name
        if isinstance(properties, dict):
            for key, value in properties.items():
                if takes_text(value):
                    return key
        for spec in route.params:
            if spec.name != route.extras.get("mcp_name_param"):
                return spec.name
        return candidates[0] if candidates else None

    def build_request(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor,
                      value: str, variant: str) -> RequestSpec:
        """``tools/call`` of the route's tool with ``value`` in the tainted argument; the other required arguments
        get values the tool's input schema accepts (the one the server lists, else the function's parameters)."""
        if variant != "json":
            raise ValueError("an MCP tool takes its arguments as JSON, not %r" % (variant,))
        tool = self.tool_name(route, descriptor)
        if not tool:
            raise ValueError("the server lists no tool for the call_tool handler")
        schemas: Dict[str, Any] = route.extras.get("mcp_schemas") or {}
        schema = route.extras.get("input_schema") if route.extras.get("mcp_tool") else schemas.get(tool)
        tainted = self._tainted(route, descriptor, schema)
        name_param = route.extras.get("mcp_name_param")
        params: Dict[str, Any] = {"name": tool}
        if name_param and tainted == name_param:
            params = {"name": value, "arguments": fill_arguments(schema, [], None, None)}
        else:
            params["arguments"] = fill_arguments(schema, route.params if route.extras.get("mcp_tool") else [],
                                                 tainted if tainted != name_param else None, value)
        return RequestSpec(method="POST", path=route.path, headers=self._headers(route),
                           json=rpc(2, "tools/call", params), encoding="json", timeout_s=_TIMEOUT_S)

    def setup_requests(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor) -> List[RequestSpec]:
        """The handshake before every call: ``initialize`` (a stateful Streamable HTTP server answers it with the
        ``Mcp-Session-Id`` the later requests carry, see ``verify.session``) and ``notifications/initialized``."""
        headers = self._headers(route)
        return [RequestSpec(method="POST", path=route.path, headers=dict(headers),
                            body=json.dumps(initialize_message(), separators=(",", ":")), encoding="body",
                            timeout_s=_TIMEOUT_S),
                RequestSpec(method="POST", path=route.path, headers=dict(headers),
                            body=json.dumps(rpc(None, "notifications/initialized"), separators=(",", ":")),
                            encoding="body", timeout_s=_TIMEOUT_S)]

    def plan_facts(self, app: AppModel, route: RouteSpec) -> Dict[str, str]:
        facts = {"mcp_server": str(route.extras.get("mcp_server") or ""),
                 "mcp_transport": str(route.extras.get("mcp_transport") or "")}
        if route.extras.get("mcp_tool"):
            facts["mcp_tool"] = str(route.extras["mcp_tool"])
        if route.extras.get("mcp_stdio"):
            facts["mcp_stdio"] = json.dumps(route.extras["mcp_stdio"], sort_keys=True)
        return {k: v for k, v in facts.items() if v}

    # -- the running server -------------------------------------------------------------------------
    def align_running(self, app: AppModel, running: Any) -> int:
        """Meet the running server as a client does: find its endpoint (the path its source declares, then FastMCP's
        defaults; with ``Host: localhost`` when it refuses the sandbox's name), shake hands, read ``tools/list`` and
        give every tool route its input schema.  Returns how many routes learnt one."""
        mcp_routes = [r for r in app.routes if r.extras.get("mcp_api")]
        if not mcp_routes:
            return 0
        from pyspector.verify.session import host_refused

        port = urlsplit(str(getattr(running, "base_url", "") or "")).port or getattr(app.launch, "port", 8000)
        paths: List[str] = []
        for path in [mcp_routes[0].path] + list(DEFAULT_PATHS):
            if path and path not in paths:
                paths.append(path)
        found: Optional[Tuple[str, Optional[str], Any]] = None
        for path in paths:
            for host in (None, "localhost:%d" % port):
                headers = dict(_HEADERS)
                if host:
                    headers["Host"] = host
                spec = RequestSpec(method="POST", path=path, headers=headers,
                                   body=json.dumps(initialize_message()), encoding="body", timeout_s=_TIMEOUT_S)
                answer = running.request(spec)
                if host is None and host_refused(answer.status, answer.body):
                    continue
                message = rpc_message(answer.text(), 0)
                if message is not None and isinstance(message.get("result"), dict):
                    found = (path, host, answer)
                break
            if found is not None:
                break
        if found is None:
            app.notes.append("mcp: no MCP endpoint answered initialize at %s" % ", ".join(paths))
            return 0
        path, host, answer = found
        headers = dict(_HEADERS)
        if host:
            headers["Host"] = host
        session = answer.headers.get("mcp-session-id")
        if session:
            headers["Mcp-Session-Id"] = session
        running.request(RequestSpec(method="POST", path=path, headers=headers,
                                    body=json.dumps(rpc(None, "notifications/initialized")), encoding="body",
                                    timeout_s=_TIMEOUT_S))
        schemas: Dict[str, Any] = {}
        cursor: Optional[str] = None
        for page in range(20):
            params = {"cursor": cursor} if cursor else {}
            reply = running.request(RequestSpec(method="POST", path=path, headers=headers,
                                                body=json.dumps(rpc(100 + page, "tools/list", params)),
                                                encoding="body", timeout_s=_TIMEOUT_S))
            message = rpc_message(reply.text(), 100 + page)
            result = message.get("result") if message is not None else None
            if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
                break
            for tool in result["tools"]:
                if isinstance(tool, dict) and isinstance(tool.get("name"), str) and len(schemas) < 512:
                    schemas[tool["name"]] = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
            cursor = result.get("nextCursor") if isinstance(result.get("nextCursor"), str) else None
            if not cursor:
                break
        # the bridge reports the command that started a stdio server; a server the project serves over HTTP has no
        # such report: how the sandbox reached it decides the attack vector (cvss_rating)
        stdio = self._bridge_command(running)
        learnt = 0
        for route in mcp_routes:
            if route.extras.get("served") is False:
                continue
            route.path = path
            route.extras["mcp_transport"] = "stdio" if stdio else "streamable-http"
            if host:
                route.extras["mcp_host"] = host
            route.extras["mcp_schemas"] = schemas
            if stdio:
                route.extras["mcp_stdio"] = stdio
            tool = route.extras.get("mcp_tool")
            if tool and tool in schemas:
                route.extras["input_schema"] = schemas[tool]
                learnt += 1
        app.notes.append("mcp: the server answered initialize at %s (%s) and lists %d tool(s)" % (
            path, "stdio, through the bridge" if stdio else "Streamable HTTP", len(schemas)))
        return learnt

    @staticmethod
    def _bridge_command(running: Any) -> Optional[Dict[str, Any]]:
        """The candidate command that started a stdio server behind the bridge (for the reproduction)."""
        try:
            answer = running.request(RequestSpec(method="GET", path="/__bridge", timeout_s=10.0))
            report = answer.json() if answer.status == 200 else None
        except Exception:  # noqa: BLE001 - only the reproduction needs it
            return None
        candidate = report.get("candidate") if isinstance(report, dict) else None
        return candidate if isinstance(candidate, dict) else None

    # -- reproduction ---------------------------------------------------------------------------------
    def reproduction(self, app: AppModel, plan: ExploitPlan, base_url: str) -> Optional[List[str]]:
        """How a reader reproduces the verified call: for a Streamable HTTP server the ``curl`` sequence a client
        sends (``initialize``, keeping the session id it issues, ``notifications/initialized``, ``tools/call``); for a
        stdio server the SDK's own client starting the server with the command that started it in the sandbox."""
        call = plan.request.json if isinstance(plan.request.json, dict) else None
        params = call.get("params") if call is not None else None
        if not isinstance(params, dict):
            return None
        transport = plan.shape.get("mcp_transport")
        if transport == "stdio":
            command = None
            try:
                command = json.loads(plan.shape.get("mcp_stdio") or "null")
            except ValueError:
                command = None
            return [stdio_poc(command, str(params.get("name")), params.get("arguments") or {})]
        if transport != "streamable-http":
            return None
        return [http_poc(base_url.rstrip("/") + plan.request.path, plan.request.headers.get("Host"),
                         str(params.get("name")), params.get("arguments") or {})]


def _shq(text: str) -> str:
    return shlex.quote(text)


def http_poc(url: str, host: Optional[str], tool: str, arguments: Dict[str, Any]) -> str:
    """A shell script that calls ``tool`` on a Streamable HTTP server as a client does: ``initialize`` keeping the
    ``Mcp-Session-Id`` a stateful server issues, ``notifications/initialized``, then ``tools/call``."""
    compact = {"separators": (",", ":")}
    headers = "-H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream'"
    if host:
        headers += " -H %s" % _shq("Host: %s" % host)
    session = '${sid:+-H "Mcp-Session-Id: $sid"}'
    initialize = _shq(json.dumps(initialize_message(), **compact))
    initialized = _shq(json.dumps(rpc(None, "notifications/initialized"), **compact))
    call = _shq(json.dumps(rpc(2, "tools/call", {"name": tool, "arguments": arguments}), **compact))
    return ("url=%s; sid=$(curl -sS -D - -o /dev/null \"$url\" %s --data-raw %s | "
            "awk -F': ' 'tolower($1)==\"mcp-session-id\"{print $2}' | tr -d '\\r'); "
            "curl -sS \"$url\" %s %s --data-raw %s; "
            "curl -sS \"$url\" %s %s --data-raw %s" % (
                _shq(url), headers, initialize, headers, session, initialized, headers, session, call))


def stdio_poc(command: Optional[Dict[str, Any]], tool: str, arguments: Dict[str, Any]) -> str:
    """A script that starts the stdio server as a client does (the SDK's own client, with the command that started
    it in the sandbox, run from the project's directory) and calls ``tool``."""
    program, args = "python", ["server.py"]
    if isinstance(command, dict):
        kind, target = str(command.get("kind") or ""), str(command.get("target") or "")
        argv = [str(a) for a in command.get("argv") or []]
        if kind == "path":
            args = [target] + argv[1:]
        elif kind == "module":
            args = ["-m", target] + argv[1:]
        elif kind == "function":
            program, args = (argv[0] if argv else target), argv[1:]
        elif kind == "object":
            program, args = "mcp", ["run", argv[0] if argv else target.rpartition(":")[0]]
    script = (
        "import asyncio\n"
        "from mcp import ClientSession, StdioServerParameters\n"
        "from mcp.client.stdio import stdio_client\n\n"
        "async def main():\n"
        "    server = StdioServerParameters(command=%s, args=%s)\n"
        "    async with stdio_client(server) as (read, write):\n"
        "        async with ClientSession(read, write) as session:\n"
        "            await session.initialize()\n"
        "            print(await session.call_tool(%s, %s))\n\n"
        "asyncio.run(main())\n" % (json.dumps(program), json.dumps(args), json.dumps(tool),
                                   json.dumps(arguments, sort_keys=True)))
    return "# from the project's directory, with its dependencies and the MCP SDK installed\npython -c %s" % _shq(
        script)


def bridge_source() -> str:
    """The stdio-to-HTTP bridge script the sandbox runs in a stdio server's place (``_mcp_bridge.py``)."""
    return (Path(__file__).resolve().parent / "_mcp_bridge.py").read_text(encoding="utf-8")


ADAPTER = McpAdapter()
