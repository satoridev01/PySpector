"""``pyspector routes``: the HTTP entry points of a project as the verifier sees them.

Every framework adapter (Flask, FastAPI/Starlette, Django/DRF, aiohttp) recovers its applications' routes
statically - nothing of the project runs - with the inputs each handler reads and whether it checks
authentication.  This module lists them as a table, as JSON, or as an OpenAPI 3.1 document.  The tools of an MCP
server are entry points too: they are listed with the method ``TOOL`` and the tool's name (no OpenAPI operation).
The Socket.IO events an application serves are listed too (method ``SOCKETIO``, the server's path and the event);
OpenAPI has no place for them.

Python 3.9 compatible.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

#: Framework route syntax -> OpenAPI path templating: ``<int:id>`` (Werkzeug, Django), ``{id:path}`` (Starlette,
#: aiohttp) and ``(?P<id>...)`` (Django ``re_path``) all become ``{id}``.
_ANGLE = re.compile(r"<(?:[^<>:]+:)?([A-Za-z_]\w*)>")
_TYPED_BRACE = re.compile(r"\{([A-Za-z_]\w*)(?::[^{}]*)?\}")
_NAMED_GROUP = re.compile(r"\(\?P<([A-Za-z_]\w*)>(?:[^()]|\([^()]*\))*\)")

#: Where an input travels -> its OpenAPI parameter location (``path``, ``query``, ``header``, ``cookie``); the
#: others are request-body fields.
_PARAMETER_IN = {"path": "path", "query": "query", "header": "header", "cookie": "cookie"}
_BODY_MEDIA = {"json": "application/json", "form": "application/x-www-form-urlencoded",
               "file": "multipart/form-data", "multipart": "multipart/form-data", "raw": "application/octet-stream",
               "body": "application/octet-stream"}
_HINT_TYPES = {"int": "integer", "float": "number", "bool": "boolean", "str": "string", "uuid": "string",
               "path": "string", "slug": "string", "list": "array", "dict": "object"}


def openapi_path(path: str) -> str:
    """``path`` in OpenAPI's templating (``/users/<int:id>`` -> ``/users/{id}``), anchors and regex groups removed."""
    out = _NAMED_GROUP.sub(lambda m: "{%s}" % m.group(1), path or "/")
    out = _ANGLE.sub(lambda m: "{%s}" % m.group(1), out)
    out = _TYPED_BRACE.sub(lambda m: "{%s}" % m.group(1), out)
    out = out.lstrip("^").rstrip("$")
    return out if out.startswith("/") else "/" + out


def _auth(value: Optional[bool]) -> str:
    return "required" if value is True else ("none" if value is False else "unknown")


def collect(root: Path) -> List[Dict[str, Any]]:
    """Every route of every application the adapters detect under ``root``, one entry per route."""
    from pyspector.verify.adapters.detect import detect_all

    root = Path(root).resolve()
    out: List[Dict[str, Any]] = []
    seen = set()
    for adapter, detection in detect_all(root):
        try:
            app = adapter.discover(root, detection)
        except Exception as exc:  # noqa: BLE001 - one adapter's failure never hides the others' routes
            out.append({"framework": adapter.name, "app_dir": detection.app_dir or ".", "error": "%s: %s" % (
                type(exc).__name__, exc)})
            continue
        for route in app.routes:
            key = (app.framework, app.app_dir, route.path, tuple(route.methods), route.file, route.line)
            if key in seen:
                continue
            seen.add(key)
            entry = {
                "framework": app.framework, "app_dir": app.app_dir or ".",
                "entry": app.entrypoint, "served": route.extras.get("served", True) is not False,
                "methods": sorted(m.upper() for m in route.methods) or ["GET"], "path": route.path,
                "handler": route.handler_qualname or route.handler, "file": route.file, "line": route.line,
                "auth": _auth(route.auth_required), "body": route.body_kind,
                "inputs": [{"name": p.name, "location": p.location, "required": p.required, "type": p.type_hint}
                           for p in route.params],
            }
            if route.extras.get("mcp_api"):
                # an MCP tool: called by name over the server's transport, not at an HTTP path of its own (``*``:
                # the low-level server's call_tool handler, which serves every tool the server lists)
                entry.update(methods=["TOOL"], path=str(route.extras.get("mcp_tool") or "*"),
                             server=route.extras.get("mcp_server_name") or route.extras.get("mcp_server"),
                             transport=route.extras.get("mcp_transport"))
            event = route.extras.get("socketio")
            if event:
                entry["socketio"] = {"event": event.get("event"), "namespace": event.get("namespace") or "/"}
            out.append(entry)
    out.sort(key=lambda r: (r.get("app_dir", ""), r.get("path", ""), ",".join(r.get("methods", [])), r.get("file") or ""))
    return out


def render_table(routes: Sequence[Dict[str, Any]]) -> str:
    """A plain-text table: method, path, authentication, inputs and the handler's location."""
    rows = [("METHOD", "PATH", "AUTH", "INPUTS", "HANDLER")]
    errors = []
    for r in routes:
        if "error" in r:
            errors.append("%s in %s: %s" % (r["framework"], r["app_dir"], r["error"]))
            continue
        inputs = ", ".join("%s:%s" % (i["location"], i["name"]) for i in r["inputs"]) or "-"
        where = "%s:%s" % (r["file"], r["line"]) if r.get("file") else "-"
        handler = "%s (%s)" % (r["handler"], where) if r.get("handler") else where
        if not r["served"]:
            handler += " [another application object serves it]"
        path = r["path"]
        event = r.get("socketio")
        if event:
            path += " event %r%s" % (event["event"], "" if event["namespace"] == "/" else " in " + event["namespace"])
        rows.append((",".join(r["methods"]), path, r["auth"], inputs, handler))
    if len(rows) == 1:
        return "\n".join(["No HTTP routes found."] + ["error: " + e for e in errors]) + "\n"
    widths = [max(len(row[i]) for row in rows) for i in range(4)]
    lines = ["  ".join(row[i].ljust(widths[i]) for i in range(4)) + "  " + row[4] for row in rows]
    return "\n".join(lines + ["%d route(s)" % (len(rows) - 1)] + ["error: " + e for e in errors]) + "\n"


def openapi_document(routes: Sequence[Dict[str, Any]], title: str, version: str = "0.0.0") -> Dict[str, Any]:
    """An OpenAPI 3.1 document of ``routes``.  What a handler's authentication checks is not known statically, so no
    security scheme is declared: ``x-pyspector-auth`` says whether it checks one, and the other ``x-pyspector-*``
    fields locate the handler.  Responses are not modeled."""
    paths: Dict[str, Dict[str, Any]] = {}
    used_ids: Dict[str, int] = {}
    for r in routes:
        if "error" in r or r.get("methods") == ["TOOL"]:      # an MCP tool is no HTTP operation of the app
            continue
        item = paths.setdefault(openapi_path(r["path"]), {})
        templated = set(re.findall(r"\{([A-Za-z_]\w*)\}", openapi_path(r["path"])))
        for method in r["methods"]:
            verb = method.lower()
            if verb not in ("get", "put", "post", "delete", "options", "head", "patch", "trace") or verb in item:
                continue
            parameters: List[Dict[str, Any]] = []
            body: Dict[str, Dict[str, Any]] = {}
            for name in sorted(templated):
                parameters.append({"name": name, "in": "path", "required": True, "schema": {"type": "string"}})
            for i in r["inputs"]:
                schema = {"type": _HINT_TYPES.get((i.get("type") or "").lower(), "string")}
                where = _PARAMETER_IN.get(i["location"])
                if where == "path":
                    for p in parameters:
                        if p["name"] == i["name"]:
                            p["schema"] = schema
                    continue
                if where is not None:
                    parameters.append({"name": i["name"], "in": where, "required": bool(i.get("required")),
                                       "schema": schema})
                    continue
                media = _BODY_MEDIA.get(i["location"]) or _BODY_MEDIA.get(r.get("body") or "", "application/json")
                media_body = body.setdefault(media, {"type": "object", "properties": {}, "required": []})
                media_body["properties"][i["name"]] = (
                    {"type": "string", "format": "binary"} if i["location"] == "file" else schema)
                if i.get("required"):
                    media_body["required"].append(i["name"])
            base_id = re.sub(r"\W+", "_", "%s_%s" % (verb, r.get("handler") or r["path"])).strip("_")
            used_ids[base_id] = used_ids.get(base_id, 0) + 1
            operation: Dict[str, Any] = {
                "operationId": base_id if used_ids[base_id] == 1 else "%s_%d" % (base_id, used_ids[base_id]),
                "responses": {"default": {"description": "Not modeled"}},
                "x-pyspector-auth": r["auth"],
                "x-pyspector-framework": r["framework"],
                "x-pyspector-handler": "%s:%s" % (r.get("file"), r.get("line")) if r.get("file") else r.get("handler"),
            }
            if parameters:
                operation["parameters"] = parameters
            if body:
                for schema in body.values():
                    if not schema["required"]:
                        del schema["required"]
                operation["requestBody"] = {"content": {m: {"schema": s} for m, s in sorted(body.items())}}
            item[verb] = operation
    return {"openapi": "3.1.0",
            "info": {"title": title, "version": version,
                     "description": "Generated by PySpector from source code (static analysis)."},
            "paths": dict(sorted(paths.items()))}
