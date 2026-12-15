"""Socket.IO event handlers as entry points the verifier can address.

Purpose
    A Flask-SocketIO or python-socketio handler (``@socketio.on("run")``, ``@sio.on("run", namespace="/jobs")``,
    ``@sio.event``) receives what a client sends with an event: attacker data, like an HTTP request's.  The scanner
    reports the findings it reaches with the source kind ``socket-event``; this module gives each handler a
    :class:`~pyspector.verify.adapters.base.RouteSpec` (``SOCKETIO`` + the server's path, the event in
    ``extras["socketio"]``) so the engine resolves the finding to its handler, and builds the event a payload rides in:
    a :class:`~pyspector.verify.models.RequestSpec` whose ``socketio`` part ``oracle/client.py`` sends over Engine.IO
    long-polling from the oracle's side of the sandbox network.  The family oracles judge the effect unchanged.

Invariants
    * Static only (``ast``).  The decorators recognised are the scanner's (``socket_event_of`` in the Rust core): a
      receiver named ``socketio`` or ``sio``, ``.on("<event>")`` or the bare ``.event``; the connection events
      (``connect``, ``disconnect``) carry no event data and are left out.
    * python-socketio passes the connection's session id first (``sid``): it is not a data argument.
    * Only the families whose oracles need nothing but the payload's place are driven over an event (see
      :data:`SOCKET_FAMILIES`); any other is refused with its reason before an attempt is spent.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, Iterable, List, Optional, Tuple

from pyspector.findings.model import FindingDescriptor, InputSpec
from pyspector.verify.adapters.base import RouteSpec
from pyspector.verify.models import RequestSpec

#: Names Socket.IO servers are bound to (Flask-SocketIO ``socketio = SocketIO(app)``, python-socketio ``sio``).
SERVER_NAMES = ("socketio", "sio")
#: Events the server raises itself when a connection opens or closes.
BUILTIN_EVENTS = ("connect", "disconnect")
#: The method of a route that is a Socket.IO event.
METHOD = "SOCKETIO"
#: Families driven over a Socket.IO event: their oracles need only the payload's place in the request.
SOCKET_FAMILIES = ("command-injection", "code-injection", "path-traversal", "ssrf", "xxe")
DEFAULT_PATH = "socket.io"


def event_of(func: ast.AST) -> Optional[Tuple[str, Optional[str]]]:
    """``(event, namespace)`` a handler's decorators register it for (``None``: no Socket.IO event, or a connection
    event)."""
    for dec in getattr(func, "decorator_list", []):
        call = dec if isinstance(dec, ast.Call) else None
        target = dec.func if call is not None else dec
        if not (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                and target.value.id in SERVER_NAMES):
            continue
        event: Optional[str] = None
        if target.attr == "on" and call is not None and call.args and isinstance(call.args[0], ast.Constant) \
                and isinstance(call.args[0].value, str):
            event = call.args[0].value
        elif target.attr == "event" and call is None:
            event = getattr(func, "name", None)
        if event is None:
            continue
        if event in BUILTIN_EVENTS:
            return None
        namespace = None
        for kw in (call.keywords if call is not None else []):
            if kw.arg == "namespace" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                namespace = kw.value.value
        return event, namespace
    return None


def data_params(func: ast.AST) -> List[str]:
    """The handler's data arguments: its positional parameters but ``self`` and python-socketio's ``sid``."""
    args = getattr(func, "args", None)
    if args is None:
        return []
    names = [a.arg for a in list(args.posonlyargs) + list(args.args) if a.arg not in ("self", "cls")]
    if names[:1] == ["sid"]:
        names = names[1:]
    return names


def _server_path(trees: Iterable[ast.Module]) -> str:
    """The path the Socket.IO server is served under (``SocketIO(app, path="ws")``), ``socket.io`` by default."""
    for tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                callee = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
                if callee in ("SocketIO", "Server", "AsyncServer", "WSGIApp", "ASGIApp"):
                    for kw in node.keywords:
                        if kw.arg in ("path", "socketio_path") and isinstance(kw.value, ast.Constant) \
                                and isinstance(kw.value.value, str) and kw.value.value.strip("/"):
                            return kw.value.value.strip("/")
    return DEFAULT_PATH


def socket_routes(project_root: Path, files: Iterable[Path]) -> List[RouteSpec]:
    """A route for every Socket.IO event handler of ``files`` (absolute paths under ``project_root``)."""
    from pyspector.verify.adapters.common import parse_python, rel_posix

    parsed: List[Tuple[str, ast.Module]] = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "socketio" not in text and "sio" not in text:
            continue
        tree = parse_python(path)
        if tree is not None:
            parsed.append((rel_posix(path, project_root), tree))
    server_path = _server_path(tree for _rel, tree in parsed)
    routes: List[RouteSpec] = []
    for rel, tree in parsed:
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            found = event_of(node)
            if found is None:
                continue
            event, namespace = found
            params = data_params(node)
            routes.append(RouteSpec(
                path="/%s/" % server_path, methods=[METHOD], handler=node.name, handler_qualname=node.name, file=rel,
                line=node.lineno, end_line=getattr(node, "end_lineno", None) or node.lineno,
                params=[InputSpec(name=p, location="json", required=True) for p in params], body_kind="json",
                extras={"socketio": {"event": event, "namespace": namespace or "/", "path": server_path,
                                     "args": params}}))
    return routes


def is_socket_route(route: Any) -> bool:
    return bool((getattr(route, "extras", None) or {}).get("socketio"))


def socket_request(route: RouteSpec, descriptor: FindingDescriptor, value: str) -> RequestSpec:
    """The event of ``route`` carrying ``value`` where the finding's source reads it: a field of the data argument
    (``data["cmd"]``), else the argument itself."""
    info = dict(route.extras["socketio"])
    args = [str(a) for a in info.get("args") or []] or ["data"]
    source = descriptor.source
    expression = (source.expression if source is not None else "") or ""
    name = (source.name if source is not None else None) or None
    param = expression if expression in args else (name if name in args else args[0])
    payload: Any = value if name in (None, param) else {name: value}
    return RequestSpec(
        method=METHOD, path="/%s/" % str(info.get("path") or DEFAULT_PATH).strip("/"), json=payload,
        encoding="socketio", timeout_s=15.0, route="SOCKET.IO %s" % info.get("event"),
        socketio={"event": info.get("event"), "namespace": info.get("namespace") or "/",
                  "path": info.get("path") or DEFAULT_PATH, "position": args.index(param), "arity": len(args)})


def socket_refusal(route: Any, descriptor: Any) -> Optional[str]:
    """Why a finding cannot be driven through ``route`` as a Socket.IO event (``None``: it can, or it is no event)."""
    source_kind = getattr(getattr(descriptor, "source", None), "kind", None)
    family = getattr(descriptor, "family", "") or ""
    if not is_socket_route(route):
        if source_kind == "socket-event":
            return "the Socket.IO event handler the data comes from is not one the application's routes serve"
        return None
    if family not in SOCKET_FAMILIES:
        return ("%s over a Socket.IO event is not driven yet (command and code injection, path traversal, SSRF and "
                "XXE only)" % family)
    return None


__all__ = ["BUILTIN_EVENTS", "METHOD", "SERVER_NAMES", "SOCKET_FAMILIES", "data_params", "event_of",
           "is_socket_route", "socket_refusal", "socket_request", "socket_routes"]
