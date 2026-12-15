"""FastAPI adapter: resolve_route, variants and build_request (exact request construction), with
descriptors built by hand and by the real scanner."""
from __future__ import annotations

import ast
import json
import shutil
import textwrap
import warnings
from pathlib import Path
from typing import Dict, List, Optional

import pytest

from pyspector.findings.model import (
    ArgumentInfo, AuthContext, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo)
from pyspector.verify.adapters.base import AppModel, RouteSpec
from pyspector.verify.adapters.fastapi import ADAPTER

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "fastapi"


def fixture(tmp_path: Path, name: str) -> Path:
    dest = tmp_path / name
    shutil.copytree(FIXTURES / name, dest, ignore=shutil.ignore_patterns("__pycache__"))
    return dest


def discover(root: Path) -> AppModel:
    return ADAPTER.discover(root, ADAPTER.detect_all(root)[0])


def line_of(root: Path, rel: str, snippet: str) -> int:
    for i, text in enumerate((root / rel).read_text().splitlines(), 1):
        if snippet in text:
            return i
    raise AssertionError("snippet %r not found in %s" % (snippet, rel))


def descriptor(root: Path, rel: str, snippet: str, *, kind: Optional[str], name: Optional[str] = None,
               expression: str = "", function: Optional[str] = None, route: Optional[RouteContext] = None,
               required_inputs: Optional[List[InputSpec]] = None, call: str = "os.system",
               argument: str = "", code: str = "") -> FindingDescriptor:
    line = line_of(root, rel, snippet)
    return FindingDescriptor(
        finding_id="pys1-0000000000000000", fingerprint="fp", rule_id="R1", family="command-injection",
        sink_family="os-system", classification="causal",
        sink=SinkInfo(call=call, location=Location(file=rel, line=line), function=function,
                      argument=ArgumentInfo(index=0, expression=argument)),
        file_path=rel, line_number=line, code=code,
        source=SourceInfo(expression=expression, kind=kind, name=name) if kind else None,
        entry=EntryContext(framework="fastapi", route=route, authentication=AuthContext()),
        required_inputs=required_inputs or [])


def route_for(app: AppModel, path: str, method: Optional[str] = None) -> RouteSpec:
    for r in app.routes:
        if r.path == path and (method is None or method in r.methods):
            return r
    raise AssertionError("route %s not found" % path)


def req(app: AppModel, route: RouteSpec, d: FindingDescriptor, variant: str, value: str = "VALUE") -> Dict[str, object]:
    spec = ADAPTER.build_request(app, route, d, value, variant)
    out: Dict[str, object] = {"method": spec.method, "path": spec.path, "encoding": spec.encoding}
    for key in ("query", "headers", "cookies", "json", "form", "files", "body"):
        val = getattr(spec, key)
        if val not in (None, {}, ""):
            out[key] = val
    return out


# --------------------------------------------------------------------------------------------
# resolve_route
# --------------------------------------------------------------------------------------------

def test_resolve_by_file_line_containment(tmp_path: Path):
    root = fixture(tmp_path, "cmd_single")
    app = discover(root)
    d = descriptor(root, "main.py", 'os.system("echo ping', kind="http-query", name="host", function="ping")
    route = ADAPTER.resolve_route(app, d)
    assert route is not None and (route.path, route.handler) == ("/ping", "ping")
    d = descriptor(root, "main.py", "subprocess.run", kind="http-path", name="name", function="lookup", call="subprocess.run")
    assert ADAPTER.resolve_route(app, d).path == "/lookup/{name:path}"


def test_resolve_through_router_prefixes_and_sub_modules(tmp_path: Path):
    root = fixture(tmp_path, "cmd_package")
    app = discover(root)
    d = descriptor(root, "app/routers/items.py", "os.system", kind="http-json", name="source", function="convert")
    assert ADAPTER.resolve_route(app, d).path == "/api/v1/catalog/items/{item_id}/convert"
    d = descriptor(root, "app/routers/admin.py", "os.system", kind="http-query", name="cmd", function="run")
    assert ADAPTER.resolve_route(app, d).path == "/admin/run"
    d = descriptor(root, "app/routers/tools.py", "os.system", kind="http-query", name="host", function="ping",
                   route=RouteContext(path="/tools/ping", methods=["GET"], handler="ping"))
    assert ADAPTER.resolve_route(app, d).path == "/tools/ping"          # the finding's own route breaks the tie
    d = descriptor(root, "app/routers/tools.py", "os.system", kind="http-query", name="host", function="ping",
                   route=RouteContext(path="/ping", methods=["GET"], handler="ping"))
    assert ADAPTER.resolve_route(app, d).path in ("/tools/ping", "/api/v1/tools/ping")
    assert ADAPTER.resolve_route(app, d).path == "/tools/ping"          # suffix match, shortest path wins deterministically


def test_resolve_factory_nested_function_names(tmp_path: Path):
    root = fixture(tmp_path, "cmd_factory")
    app = discover(root)
    d = descriptor(root, "service/routes.py", 'os.system("echo job', kind="http-query", name="target",
                   function="register_routes.<locals>.jobs")
    r = ADAPTER.resolve_route(app, d)
    assert (r.path, r.methods, r.handler_qualname) == ("/v2/svc/jobs", ["POST"], "register_routes.jobs")


def test_resolve_starlette_endpoint_class_and_dependency_helper(tmp_path: Path):
    root = fixture(tmp_path, "cmd_starlette")
    app = discover(root)
    d = descriptor(root, "app.py", 'os.system("echo tool', kind="http-json", name="cmd", function="Tools.post")
    r = ADAPTER.resolve_route(app, d)
    assert (r.path, r.methods, r.handler_qualname) == ("/api/tools", ["POST"], "Tools.post")
    write = tmp_path / "dep"
    write.mkdir()
    (write / "requirements.txt").write_text("fastapi\n")
    (write / "main.py").write_text(textwrap.dedent('''
        import os
        from fastapi import Depends, FastAPI

        app = FastAPI()


        def run_it(cmd: str):
            os.system("echo " + cmd)
            return cmd


        @app.get("/dep")
        def dep(result=Depends(run_it)):
            return result
    '''))
    dapp = discover(write)
    d2 = descriptor(write, "main.py", "os.system", kind="http-query", name="cmd", function="run_it")
    r2 = ADAPTER.resolve_route(dapp, d2)
    assert r2 is not None and r2.path == "/dep"                         # the sink lives in a dependency function
    assert [p.name for p in r2.params] == ["cmd"]


def test_resolve_returns_none_when_nothing_matches(tmp_path: Path):
    root = fixture(tmp_path, "cmd_single")
    app = discover(root)
    d = descriptor(root, "main.py", "import os", kind="http-query", name="x")
    assert ADAPTER.resolve_route(app, d) is None
    empty = AppModel(framework="fastapi", project_root=str(root), app_dir=".", routes=[], launch=app.launch)
    assert ADAPTER.resolve_route(empty, d) is None


def test_resolve_with_route_context_only(tmp_path: Path):
    root = fixture(tmp_path, "cmd_single")
    app = discover(root)
    d = descriptor(root, "main.py", "import os", kind="http-query", name="host",
                   route=RouteContext(path="/lookup/{name:str}", methods=["GET"], handler=None))
    assert ADAPTER.resolve_route(app, d).path == "/lookup/{name:path}"      # converter text is normalised away


# --------------------------------------------------------------------------------------------
# variants
# --------------------------------------------------------------------------------------------

def test_variants_follow_source_kind_then_declared_locations(tmp_path: Path):
    root = fixture(tmp_path, "cmd_single")
    app = discover(root)
    q = route_for(app, "/ping")
    d = descriptor(root, "main.py", 'os.system("echo ping', kind="http-query", name="host")
    assert ADAPTER.variants(app, q, d) == ["query"]
    p = route_for(app, "/lookup/{name:path}")
    d = descriptor(root, "main.py", "subprocess.run", kind="http-path", name="name")
    assert ADAPTER.variants(app, p, d) == ["path"]
    j = route_for(app, "/api/jobs")
    d = descriptor(root, "main.py", 'os.system("echo scan', kind="http-json", name="target")
    assert ADAPTER.variants(app, j, d) == ["json"]
    h = route_for(app, "/tool")
    d = descriptor(root, "main.py", 'os.system("echo tool', kind="http-header", name="x-tool")
    assert ADAPTER.variants(app, h, d) == ["header"]


def test_variants_trust_the_declared_location_over_a_mislabelled_source_kind(tmp_path: Path):
    """The scanner calls a request-model field ``http-query``; the route declares it in the JSON body."""
    root = fixture(tmp_path, "cmd_package")
    app = discover(root)
    convert = route_for(app, "/api/v1/catalog/items/{item_id}/convert")
    d = descriptor(root, "app/routers/items.py", "os.system", kind="http-query", name="body", expression="body",
                   function="convert", argument='"echo convert " + body.source + " " + body.fmt')
    assert ADAPTER.variants(app, convert, d) == ["json", "query"]
    assert req(app, convert, d, "json") == {
        "method": "POST", "path": "/api/v1/catalog/items/1/convert", "encoding": "json",
        "headers": {"Content-Type": "application/json"}, "json": {"source": "VALUE"}}
    d2 = descriptor(root, "app/routers/items.py", "os.system", kind="http-query", name="body", expression="body",
                    function="convert", argument='"echo " + body.fmt')
    assert req(app, convert, d2, "json")["json"] == {"source": "sample", "format": "VALUE"}   # alias key, siblings filled


def test_variants_without_a_source_use_the_routes_own_shape(tmp_path: Path):
    root = fixture(tmp_path, "cmd_package")
    app = discover(root)
    files = route_for(app, "/tools/files/{file_path:path}")
    d = descriptor(root, "app/routers/tools.py", "subprocess.call", kind=None, call="subprocess.call")
    assert ADAPTER.variants(app, files, d) == ["path"]
    ping = route_for(app, "/tools/ping")
    d = descriptor(root, "app/routers/tools.py", "os.system", kind=None)
    assert ADAPTER.variants(app, ping, d) == ["query"]
    convert = route_for(app, "/api/v1/catalog/items/{item_id}/convert")
    d = descriptor(root, "app/routers/items.py", "os.system", kind=None)
    assert ADAPTER.variants(app, convert, d) == ["json"]


def test_path_variant_is_dropped_for_typed_or_restricted_path_params(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    item = route_for(app, "/items/{item_id}")                           # int-typed path parameter
    d = descriptor(root, "main.py", "os.system", kind="http-path", name="item_id")
    assert "path" not in ADAPTER.variants(app, item, d)
    color = route_for(app, "/by-color/{color}")                         # enum path parameter
    d = descriptor(root, "main.py", "os.system", kind="http-path", name="color")
    assert "path" not in ADAPTER.variants(app, color, d)


def test_body_variants_need_a_body_capable_route(tmp_path: Path):
    root = fixture(tmp_path, "cmd_single")
    app = discover(root)
    q = route_for(app, "/ping")
    d = descriptor(root, "main.py", 'os.system("echo ping', kind="http-form", name="host")
    assert ADAPTER.variants(app, q, d) == ["query"]                    # the handler declares ``host`` in the query string
    d = descriptor(root, "main.py", 'os.system("echo ping', kind="http-form", name="undeclared")
    assert ADAPTER.variants(app, q, d) == []                           # GET with no declared body takes no form
    d = descriptor(root, "main.py", 'os.system("echo ping', kind="http-any", name="host")
    assert ADAPTER.variants(app, q, d) == ["query"]


def test_an_input_of_unknown_origin_goes_in_the_json_body_a_route_declares(tmp_path: Path):
    # as in the online run: the sink is in a helper that names the input otherwise than the request model does
    root = tmp_path / "reveal"
    root.mkdir()
    (root / "requirements.txt").write_text("fastapi\nuvicorn\n")
    (root / "main.py").write_text(textwrap.dedent("""\
        import subprocess

        from fastapi import FastAPI
        from pydantic import BaseModel

        app = FastAPI()


        class RevealRequest(BaseModel):
            path: str


        def open_folder(target: str):
            subprocess.run("open " + target, shell=True)


        @app.post("/reveal")
        def reveal(payload: RevealRequest):
            open_folder(payload.path)
            return {"ok": True}


        @app.post("/notify")
        def notify(target: str):
            open_folder(target)
            return {"ok": True}
        """))
    app = discover(root)
    d = descriptor(root, "main.py", 'subprocess.run("open', kind="http-any", name="target", function="open_folder",
                   call="subprocess.run")
    assert ADAPTER.variants(app, route_for(app, "/reveal"), d) == ["json", "query"]   # never a form body it refuses
    assert req(app, route_for(app, "/reveal"), d, "json")["encoding"] == "json"
    assert ADAPTER.variants(app, route_for(app, "/notify"), d)[0] == "query"          # no body declared: as before


def test_a_request_model_the_index_cannot_see_is_the_json_body_whose_fields_the_handler_reads(tmp_path: Path):
    # as on the online run's sign-in routes: the model lives in another package of the monorepo
    from pyspector.verify.session import login_steps

    root = tmp_path / "accounts"
    root.mkdir()
    (root / "requirements.txt").write_text("fastapi\nuvicorn\n")
    (root / "main.py").write_text(textwrap.dedent("""\
        from fastapi import FastAPI

        from shared_schemas.auth import LoginRequest, OrderStatus

        app = FastAPI()


        @app.post("/api/auth/login")
        async def login(data: LoginRequest):
            return {"user": data.login, "ok": check(data.login, data.password), "dump": data.model_dump()}


        @app.get("/orders")
        def orders(status: OrderStatus):
            return {"status": status.value}


        def check(login, password):
            return bool(login and password)
        """))
    app = discover(root)
    login = route_for(app, "/api/auth/login")
    assert login.body_kind == "json" and login.extras["body_template"].keys() == {"login", "password"}
    step = login_steps(app)[0]
    assert step.encoding == "json" and set(step.json) == {"login", "password"}       # the account, as JSON
    assert route_for(app, "/orders").body_kind != "json"                            # read for .value: an enum


def test_form_and_multipart_routes(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    login = route_for(app, "/login")
    d = descriptor(root, "main.py", "os.system", kind="http-form", name="username", function="login")
    assert ADAPTER.variants(app, login, d) == ["form", "multipart"]
    upload = route_for(app, "/upload")
    d = descriptor(root, "main.py", "os.system", kind="http-form", name="description", function="upload")
    assert ADAPTER.variants(app, upload, d) == ["multipart", "form"]
    d = descriptor(root, "main.py", "os.system", kind="http-file", name="file", function="upload")
    assert ADAPTER.variants(app, upload, d) == ["multipart"]


# --------------------------------------------------------------------------------------------
# build_request: every variant
# --------------------------------------------------------------------------------------------

def test_query_variant_fills_required_siblings_and_skips_optional(tmp_path: Path):
    root = fixture(tmp_path, "cmd_single")
    app = discover(root)
    d = descriptor(root, "main.py", 'os.system("echo ping', kind="http-query", name="host")
    assert req(app, route_for(app, "/ping"), d, "query") == {
        "method": "GET", "path": "/ping", "encoding": "query", "query": {"host": ["VALUE"]}}
    root2 = fixture(tmp_path, "inputs_app")
    app2 = discover(root2)
    search = route_for(app2, "/search")
    d2 = descriptor(root2, "main.py", "os.system", kind="http-query", name="q", function="search")
    spec = req(app2, search, d2, "query")
    assert spec["query"] == {"q": ["VALUE"]} and spec["headers"] == {"x-token": "sample"}   # required header sibling only
    assert "cookies" not in spec


def test_query_alias_is_the_wire_name(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    search = route_for(app, "/search")
    d = descriptor(root, "main.py", "os.system", kind="http-query", name="page", function="search")   # python name
    assert req(app, search, d, "query")["query"]["p"] == ["VALUE"]


def test_path_variant_substitutes_and_keeps_slashes_for_path_converter(tmp_path: Path):
    root = fixture(tmp_path, "cmd_single")
    app = discover(root)
    d = descriptor(root, "main.py", "subprocess.run", kind="http-path", name="name")
    spec = req(app, route_for(app, "/lookup/{name:path}"), d, "path", "a b;x")
    assert spec["path"] == "/lookup/a%20b%3Bx" and spec["method"] == "GET" and spec["encoding"] == "path"
    inp = fixture(tmp_path, "inputs_app")
    iapp = discover(inp)
    d_str = descriptor(inp, "main.py", 'os.system("echo " + word', kind="http-path", name="word", function="greet")
    assert req(iapp, route_for(iapp, "/greet/{word}"), d_str, "path", "a/b c")["path"] == "/greet/a%2Fb%20c"   # str converter: "/" is escaped
    pkg = fixture(tmp_path, "cmd_package")
    papp = discover(pkg)
    files = route_for(papp, "/tools/files/{file_path:path}")
    d2 = descriptor(pkg, "app/routers/tools.py", "subprocess.call", kind="http-path", name="file_path", call="subprocess.call")
    assert req(papp, files, d2, "path", "a/b")["path"] == "/tools/files/a/b"
    convert = route_for(papp, "/api/v1/catalog/items/{item_id}/convert")
    d3 = descriptor(pkg, "app/routers/items.py", "os.system", kind="http-query", name="source")
    assert req(papp, convert, d3, "json")["path"] == "/api/v1/catalog/items/1/convert"     # int-typed sibling gets 1


def test_enum_path_sibling_uses_a_valid_member(tmp_path: Path):
    root = tmp_path / "enum"
    root.mkdir()
    (root / "requirements.txt").write_text("fastapi\n")
    (root / "main.py").write_text(textwrap.dedent('''
        import enum
        import os
        from fastapi import FastAPI

        app = FastAPI()


        class Kind(str, enum.Enum):
            a = "alpha"
            b = "beta"


        @app.get("/{kind}/run/{cmd}")
        def run(kind: Kind, cmd: str):
            os.system("echo " + cmd)
    '''))
    eapp = discover(root)
    d = descriptor(root, "main.py", "os.system", kind="http-path", name="cmd", function="run")
    spec = req(eapp, route_for(eapp, "/{kind}/run/{cmd}"), d, "path", "VALUE")
    assert spec["path"] == "/alpha/run/VALUE"
    assert ADAPTER.variants(eapp, route_for(eapp, "/{kind}/run/{cmd}"), d) == ["path"]


def test_header_and_cookie_variants(tmp_path: Path):
    root = fixture(tmp_path, "cmd_single")
    app = discover(root)
    d = descriptor(root, "main.py", 'os.system("echo tool', kind="http-header", name="x_tool")      # python name resolves to the wire name
    assert req(app, route_for(app, "/tool"), d, "header") == {
        "method": "GET", "path": "/tool", "encoding": "header", "headers": {"x-tool": "VALUE"}}
    root2 = fixture(tmp_path, "inputs_app")
    app2 = discover(root2)
    d2 = descriptor(root2, "main.py", "os.system", kind="http-cookie", name="session_id", function="search")
    spec = req(app2, route_for(app2, "/search"), d2, "cookie")
    assert spec["cookies"] == {"session_id": "VALUE"} and spec["query"] == {"q": ["sample"]}
    assert spec["headers"] == {"x-token": "sample"} and spec["encoding"] == "cookie"


def test_json_variant_uses_the_model_template_with_constraints(tmp_path: Path):
    root = fixture(tmp_path, "cmd_single")
    app = discover(root)
    d = descriptor(root, "main.py", 'os.system("echo scan', kind="http-json", name="target", expression="job")
    assert req(app, route_for(app, "/api/jobs"), d, "json") == {
        "method": "POST", "path": "/api/jobs", "encoding": "json", "headers": {"Content-Type": "application/json"},
        "json": {"job_type": "scan", "target": "VALUE"}}                  # job_type fixed by the handler's own guard
    root2 = fixture(tmp_path, "inputs_app")
    app2 = discover(root2)
    d2 = descriptor(root2, "main.py", "os.system", kind="http-json", name="name", function="create_profile")
    body = req(app2, route_for(app2, "/profiles"), d2, "json")["json"]
    assert body == {"name": "VALUE", "score": 5.0, "color": "red", "kind": "a", "address": {"street": "sample"},
                    "tags": ["sample"], "handle": "sample", "when": "2024-01-01T00:00:00",
                    "uid": "00000000-0000-4000-8000-000000000001"}


def test_json_variant_nested_field_and_attribute_source(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    route = route_for(app, "/profiles")
    d = descriptor(root, "main.py", "os.system", kind="http-json", name="street", expression="profile.address.street",
                   function="create_profile")
    body = req(app, route, d, "json")["json"]
    assert body["address"] == {"street": "VALUE"} and body["name"] == "sample"
    d2 = descriptor(root, "main.py", "os.system", kind="http-query", name="profile", expression="profile.address.street",
                    function="create_profile")
    assert req(app, route, d2, "json")["json"]["address"] == {"street": "VALUE"}
    assert ADAPTER.variants(app, route, d2)[0] == "json"


def test_json_embedded_scalar_and_dict_bodies(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    d = descriptor(root, "main.py", "os.system", kind="http-json", name="note", function="embed")
    body = req(app, route_for(app, "/embed"), d, "json")["json"]
    assert body["note"] == "VALUE" and body["profile"]["address"] == {"street": "sample"} and "draft" not in body
    d2 = descriptor(root, "main.py", "os.system", kind="http-json", name="street", function="embed",
                    expression="profile.address.street")
    assert req(app, route_for(app, "/embed"), d2, "json")["json"]["profile"]["address"] == {"street": "VALUE"}
    d3 = descriptor(root, "main.py", "os.system", kind="http-json", name="text", function="scalar")
    assert req(app, route_for(app, "/scalar"), d3, "json")["json"] == "VALUE"              # a lone scalar body IS the value
    d4 = descriptor(root, "main.py", 'os.system("echo " + payload', kind="http-json", name="cmd", function="dictbody",
                    expression='payload["cmd"]')
    assert req(app, route_for(app, "/dictbody"), d4, "json")["json"] == {"cmd": "VALUE"}


def test_required_json_body_is_attached_when_the_taint_is_elsewhere(tmp_path: Path):
    root = fixture(tmp_path, "cmd_package")
    app = discover(root)
    convert = route_for(app, "/api/v1/catalog/items/{item_id}/convert")
    d = descriptor(root, "app/routers/items.py", "os.system", kind="http-path", name="item_id", function="convert")
    spec = req(app, convert, d, "query")
    assert spec["json"] == {"source": "sample"} and spec["headers"] == {"Content-Type": "application/json"}


def test_form_variant_urlencoded_with_siblings(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    d = descriptor(root, "main.py", "os.system", kind="http-form", name="username", function="login")
    assert req(app, route_for(app, "/login"), d, "form") == {
        "method": "POST", "path": "/login", "encoding": "form",
        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        "form": {"username": ["VALUE"], "password": ["Sample-pass-1"]}}


def test_multipart_variant_with_file_siblings_and_filename_source(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    upload = route_for(app, "/upload")
    d = descriptor(root, "main.py", "os.system", kind="http-form", name="description", function="upload")
    spec = req(app, upload, d, "multipart")
    assert spec["form"] == {"description": ["VALUE"]} and spec["encoding"] == "multipart"
    assert spec["files"] == {"file": {"filename": "sample.txt", "content": "sample", "content_type": "text/plain"}}
    d2 = descriptor(root, "main.py", "os.system", kind="http-file", name="file", function="upload", expression="file.filename")
    spec2 = req(app, upload, d2, "multipart")
    assert spec2["files"]["file"]["filename"] == "VALUE" and spec2["form"] == {"description": ["sample"]}
    d3 = descriptor(root, "main.py", "os.system", kind="http-file", name="file", function="upload", expression="file")
    assert req(app, upload, d3, "multipart")["files"]["file"]["content"] == "VALUE"


def test_raw_body_variant(tmp_path: Path):
    root = fixture(tmp_path, "inputs_app")
    app = discover(root)
    d = descriptor(root, "main.py", "os.system(body.decode", kind="http-body", function="raw")
    assert ADAPTER.variants(app, route_for(app, "/raw"), d) == ["body"]
    assert req(app, route_for(app, "/raw"), d, "body") == {
        "method": "POST", "path": "/raw", "encoding": "body", "headers": {"Content-Type": "text/plain"}, "body": "VALUE"}


def test_request_object_json_and_form_reads(tmp_path: Path):
    root = fixture(tmp_path, "cmd_single")
    app = discover(root)
    d = descriptor(root, "main.py", 'os.system("echo raw', kind="http-json", name="cmd", expression="data['cmd']")
    assert req(app, route_for(app, "/raw"), d, "json")["json"] == {"cmd": "VALUE"}
    root2 = fixture(tmp_path, "inputs_app")
    app2 = discover(root2)
    d2 = descriptor(root2, "main.py", 'os.system("echo " + form', kind="http-form", name="name", function="form_req")
    assert req(app2, route_for(app2, "/form-req"), d2, "form")["form"] == {"name": ["VALUE"]}


def test_starlette_requests(tmp_path: Path):
    root = fixture(tmp_path, "cmd_starlette")
    app = discover(root)
    d = descriptor(root, "app.py", 'os.system("echo ping', kind="http-query", name="host", function="ping")
    assert req(app, route_for(app, "/api/ping"), d, "query") == {
        "method": "GET", "path": "/api/ping", "encoding": "query", "query": {"host": ["VALUE"]}}
    d2 = descriptor(root, "app.py", 'os.system("echo lookup', kind="http-path", name="name", function="lookup")
    assert req(app, route_for(app, "/api/lookup/{name:path}"), d2, "path")["path"] == "/api/lookup/VALUE"
    d3 = descriptor(root, "app.py", 'os.system("echo tool', kind="http-json", name="cmd", function="Tools.post")
    spec = req(app, route_for(app, "/api/tools", "POST"), d3, "json")
    assert spec["method"] == "POST" and spec["json"] == {"cmd": "VALUE"}


def test_declared_required_inputs_of_the_descriptor_are_added(tmp_path: Path):
    root = fixture(tmp_path, "cmd_single")
    app = discover(root)
    d = descriptor(root, "main.py", 'os.system("echo ping', kind="http-query", name="host",
                   required_inputs=[InputSpec(name="host", location="query", role="tainted", required=True),
                                    InputSpec(name="trace", location="query", role="sibling", required=True)])
    assert req(app, route_for(app, "/ping"), d, "query")["query"] == {"host": ["VALUE"], "trace": ["sample"]}


def test_build_request_is_deterministic_and_rejects_unknown_variants(tmp_path: Path):
    root = fixture(tmp_path, "cmd_single")
    app = discover(root)
    d = descriptor(root, "main.py", 'os.system("echo scan', kind="http-json", name="target")
    route = route_for(app, "/api/jobs")
    a = ADAPTER.build_request(app, route, d, "X", "json")
    b = ADAPTER.build_request(app, route, d, "X", "json")
    assert a.to_dict() == b.to_dict()
    a.json["job_type"] = "mutated"                                         # the route's template is never aliased
    assert ADAPTER.build_request(app, route, d, "X", "json").json["job_type"] == "scan"
    assert route.extras["body_template"] == {"job_type": "scan", "target": "sample"}
    with pytest.raises(ValueError):
        ADAPTER.build_request(app, route, d, "X", "carrier-pigeon")


# --------------------------------------------------------------------------------------------
# descriptors from the real scanner
# --------------------------------------------------------------------------------------------

def scan_descriptors(source: Path) -> List[FindingDescriptor]:
    """Run the real scanner over a copy of ``source`` and enrich the issues (skips when the Rust extension
    lacks semantics).  The copy lives in a neutral directory: the scanner's pattern rules skip any path
    containing a ``test_*`` component, which pytest's ``tmp_path`` always has."""
    import tempfile

    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules
    from pyspector.findings import enrich

    scratch = Path(tempfile.mkdtemp(prefix="pys-scan-"))
    try:
        root = scratch / "proj"
        shutil.copytree(source, root)
        files = []
        for path in sorted(root.rglob("*.py")):
            code = path.read_text()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                ast_json = json.dumps(ast.parse(code), cls=AstEncoder)
            files.append({"file_path": path.relative_to(root).as_posix(), "content": code, "ast_json": ast_json})
        issues = list(run_scan(str(root), get_default_rules(), {"exclude": []}, files))
        if issues and getattr(issues[0], "semantic_json", None) is None:
            pytest.skip("Issue.semantic_json is not populated by this build")
        return [d for d in enrich.descriptors_from_issues(issues, str(root)) if d.family == "command-injection"]
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def test_real_scanner_descriptors_resolve_and_build_requests(tmp_path: Path):
    root = fixture(tmp_path, "cmd_single")
    app = discover(root)
    got = {}
    for d in scan_descriptors(root):
        route = ADAPTER.resolve_route(app, d)
        assert route is not None, d.file_path + ":" + str(d.line_number)
        variants = ADAPTER.variants(app, route, d)
        assert variants, route.path
        got[route.path] = (variants[0], ADAPTER.build_request(app, route, d, "VALUE", variants[0]))
    assert set(got) == {"/ping", "/lookup/{name:path}", "/api/jobs", "/tool", "/raw"}
    assert got["/ping"][0] == "query" and got["/ping"][1].query == {"host": ["VALUE"]}
    assert got["/lookup/{name:path}"][1].path == "/lookup/VALUE"
    assert got["/api/jobs"][1].json == {"job_type": "scan", "target": "VALUE"}
    assert got["/tool"][1].headers == {"x-tool": "VALUE"}
    assert got["/raw"][1].json == {"cmd": "VALUE"}


def test_real_scanner_descriptors_package_layout(tmp_path: Path):
    root = fixture(tmp_path, "cmd_package")
    app = discover(root)
    paths = {}
    for d in scan_descriptors(root):
        route = ADAPTER.resolve_route(app, d)
        assert route is not None, d.file_path + ":" + str(d.line_number)
        variants = ADAPTER.variants(app, route, d)
        paths[route.path] = (variants, ADAPTER.build_request(app, route, d, "VALUE", variants[0]))
    assert set(paths) == {"/tools/ping", "/admin/run", "/api/v1/catalog/items/{item_id}/convert",
                          "/tools/files/{file_path:path}"}
    convert_variants, convert_req = paths["/api/v1/catalog/items/{item_id}/convert"]
    assert convert_variants[0] == "json"                                  # scanner says query, the route declares a body
    assert convert_req.json == {"source": "VALUE"} or convert_req.json == {"source": "sample", "format": "VALUE"}
    assert paths["/tools/files/{file_path:path}"][1].path == "/tools/files/VALUE"
    assert paths["/admin/run"][1].query == {"cmd": ["VALUE"]}


def test_real_scanner_descriptors_factory_layout(tmp_path: Path):
    root = fixture(tmp_path, "cmd_factory")
    app = discover(root)
    found = {}
    for d in scan_descriptors(root):
        route = ADAPTER.resolve_route(app, d)
        assert route is not None
        found[route.path] = ADAPTER.build_request(app, route, d, "VALUE", ADAPTER.variants(app, route, d)[0])
    assert found["/v2/svc/ping"].query == {"host": ["VALUE"]}
    assert found["/v2/svc/jobs"].query == {"target": ["VALUE"]} and found["/v2/svc/jobs"].method == "POST"
