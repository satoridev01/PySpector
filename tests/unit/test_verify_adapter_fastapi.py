"""FastAPI/Starlette adapter: detection, static discovery (exact route tables), handler inputs, auth hints,
launch planning, and the static-only guarantee."""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import textwrap
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import pytest

from pyspector.verify.adapters import all_adapters, get_adapter
from pyspector.verify.adapters import common as C
from pyspector.verify.adapters._fastapi_launch import parse_gunicorn_asgi, parse_uvicorn
from pyspector.verify.adapters.base import AppModel, Detection, RouteSpec
from pyspector.verify.adapters.fastapi import ADAPTER, LAUNCHER_NAME, FastAPIProject, render_launcher

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "fastapi"


def fixture(tmp_path: Path, name: str) -> Path:
    """Copy a fixture app to a temp dir (scanner exclusions skip tests/fixtures, and no run may touch the repo)."""
    dest = tmp_path / name
    shutil.copytree(FIXTURES / name, dest, ignore=shutil.ignore_patterns("__pycache__"))
    return dest


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
    return path


def discover(root: Path, app_dir: Optional[str] = None) -> AppModel:
    detections = ADAPTER.detect_all(root)
    assert detections, "fastapi project not detected"
    det = detections[0] if app_dir is None else next(d for d in detections if d.app_dir == app_dir)
    return ADAPTER.discover(root, det)


def table(app: AppModel) -> List[Tuple[str, str, str, str]]:
    return [(",".join(r.methods), r.path, r.handler_qualname, r.file or "") for r in app.routes]


def by_path(app: AppModel, path: str, method: Optional[str] = None) -> RouteSpec:
    for r in app.routes:
        if r.path == path and (method is None or method in r.methods):
            return r
    raise AssertionError("route %s not found in %s" % (path, [r.path for r in app.routes]))


def inputs(route: RouteSpec) -> List[Tuple[str, str, Optional[bool], Optional[str]]]:
    return [(p.name, p.location, p.required, p.type_hint) for p in route.params]


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# --------------------------------------------------------------------------------------------
# detection
# --------------------------------------------------------------------------------------------

POSITIVE = ["cmd_single", "cmd_package", "cmd_factory", "cmd_starlette", "safe_variants", "inputs_app", "auth_app",
            "auth_middleware", "register_shapes", "side_effect"]


def test_adapter_is_registered():
    assert get_adapter("fastapi") is ADAPTER
    assert get_adapter("starlette") is ADAPTER                # alias normalised by the registry
    assert ADAPTER in all_adapters()
    assert ADAPTER.name == "fastapi"


@pytest.mark.parametrize("name", POSITIVE)
def test_detects_fastapi_fixtures(tmp_path: Path, name: str):
    det = ADAPTER.detect(fixture(tmp_path, name))
    assert det is not None and det.adapter == "fastapi" and det.app_dir == "."
    assert det.confidence >= 0.85
    assert any("fastapi" in e.lower() or "starlette" in e.lower() for e in det.evidence)


def test_detection_is_dependency_based_when_no_imports(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi>=0.100\nuvicorn\n")
    write(tmp_path, "readme.py", "x = 1\n")
    det = ADAPTER.detect(tmp_path)
    assert det is not None and det.confidence == pytest.approx(0.4)


def test_other_frameworks_are_not_fastapi(tmp_path: Path):
    flask = tmp_path / "flask_app"
    write(flask, "requirements.txt", "flask>=2\n")
    write(flask, "app.py", "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/')\ndef index():\n    return 'x'\n")
    assert ADAPTER.detect(flask) is None
    dj = tmp_path / "dj"
    write(dj, "manage.py", "from django.core.management import execute_from_command_line\n")
    write(dj, "requirements.txt", "django>=4\n")
    write(dj, "app/views.py", "from django.http import HttpResponse\n\ndef index(request):\n    return HttpResponse('x')\n")
    assert ADAPTER.detect(dj) is None
    aio = tmp_path / "aio"
    write(aio, "requirements.txt", "aiohttp\n")
    write(aio, "main.py", "from aiohttp import web\napp = web.Application()\nweb.run_app(app)\n")
    assert ADAPTER.detect(aio) is None
    mixed = tmp_path / "mixed"
    write(mixed, "requirements.txt", "fastapi\nflask\n")
    write(mixed, "main.py", "from flask import Flask\napp = Flask(__name__)\n")
    assert ADAPTER.detect(mixed) is None                       # fastapi only as a dependency next to another framework
    empty = tmp_path / "empty"
    empty.mkdir()
    assert ADAPTER.detect(empty) is None
    assert ADAPTER.detect_all(empty) == []


def test_fastapi_word_in_comment_or_string_is_not_detection(tmp_path: Path):
    write(tmp_path, "app.py", '"""Not a FastAPI app; see import fastapi in the docs."""\n# from fastapi import FastAPI\n'
                              'x = "from fastapi import FastAPI"\n')
    assert ADAPTER.detect(tmp_path) is None


def test_extension_package_names_do_not_count_as_fastapi(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi-users\nfastapi-pagination\n")
    write(tmp_path, "main.py", "print('hi')\n")
    assert ADAPTER.detect(tmp_path) is None


def test_starlette_only_project_is_detected(tmp_path: Path):
    root = fixture(tmp_path, "cmd_starlette")
    det = ADAPTER.detect(root)
    assert det is not None and "starlette" in " ".join(det.evidence).lower()


def test_multi_app_detection_and_app_dir(tmp_path: Path):
    for svc in ("svc_a", "svc_b"):
        write(tmp_path, svc + "/requirements.txt", "fastapi\nuvicorn\n")
        write(tmp_path, svc + "/main.py", "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/%s')\ndef r():\n    return 1\n" % svc)
    dets = ADAPTER.detect_all(tmp_path)
    assert sorted(d.app_dir for d in dets) == ["svc_a", "svc_b"]
    app = discover(tmp_path, "svc_b")
    assert app.app_dir == "svc_b" and [r.path for r in app.routes] == ["/svc_b"]
    assert app.launch.workdir == "svc_b"
    assert LAUNCHER_NAME in " ".join(app.launch.command)
    assert "svc_b/" + LAUNCHER_NAME in app.launch.extra_files


# --------------------------------------------------------------------------------------------
# exact route tables
# --------------------------------------------------------------------------------------------

def test_single_file_route_table(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_single"))
    assert table(app) == [
        ("GET", "/health", "health", "main.py"),
        ("GET", "/ping", "ping", "main.py"),
        ("GET", "/lookup/{name:path}", "lookup", "main.py"),
        ("POST", "/api/jobs", "create_job", "main.py"),
        ("GET", "/tool", "tool", "main.py"),
        ("POST", "/raw", "raw", "main.py"),
    ]
    assert app.entrypoint == "main:app" and app.framework == "fastapi" and app.app_dir == "."
    first = app.routes[1]
    assert first.line == 26 and first.end_line == 28 and first.module == "main"
    assert all(r.extras["style"] == "fastapi" and r.extras["served"] is True for r in app.routes)


def test_package_with_sub_routers_route_table(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_package"))
    assert table(app) == [
        ("GET", "/health", "health", "app/main.py"),
        ("POST", "/admin/run", "run", "app/routers/admin.py"),
        ("GET", "/api/v1/catalog/items/", "list_items", "app/routers/items.py"),
        ("GET", "/api/v1/catalog/items/{item_id}", "read_item", "app/routers/items.py"),
        ("POST", "/api/v1/catalog/items/{item_id}/convert", "convert", "app/routers/items.py"),
        ("GET", "/api/v1/tools/ping", "ping", "app/routers/tools.py"),
        ("GET", "/tools/ping", "ping", "app/routers/tools.py"),
        ("GET", "/api/v1/tools/files/{file_path:path}", "files", "app/routers/tools.py"),
        ("GET", "/tools/files/{file_path:path}", "files", "app/routers/tools.py"),
    ]
    assert app.entrypoint == "app.main:app"
    assert by_path(app, "/health").module == "app.main"


def test_factory_with_register_function_route_table(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_factory"))
    assert table(app) == [
        ("GET", "/healthz", "create_app.healthz", "service/factory.py"),
        ("GET", "/v2/svc/ping", "register_routes.ping", "service/routes.py"),
        ("POST", "/v2/svc/jobs", "register_routes.jobs", "service/routes.py"),
    ]
    assert app.entrypoint == "service.factory:create_app()"
    assert all(r.extras["root_app"] == "application" and r.extras["root_scope"] == "create_app" for r in app.routes)


def test_starlette_route_tables_mount_and_endpoint_class(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_starlette"))
    assert table(app) == [
        ("GET,HEAD", "/", "homepage", "app.py"),
        ("GET,HEAD", "/api/ping", "ping", "app.py"),
        ("GET,HEAD", "/api/lookup/{name:path}", "lookup", "app.py"),
        ("GET,HEAD", "/api/tools", "Tools.get", "app.py"),
        ("POST", "/api/tools", "Tools.post", "app.py"),
    ]
    assert {r.extras["style"] for r in app.routes} == {"starlette"}
    assert by_path(app, "/api/tools", "POST").extras["class"] == "Tools"
    assert by_path(app, "/api/tools", "POST").extras["via"] == "endpoint-class"
    assert by_path(app, "/api/ping").extras["via"] == "table"
    assert app.entrypoint == "app:app"
    assert app.health_path == "/api/ping"                      # a declared (parameter-free) health-like route


def test_registration_shapes_route_table(tmp_path: Path):
    app = discover(fixture(tmp_path, "register_shapes"))
    assert sorted(table(app)) == sorted([
        ("POST", "/added", "plain", "main.py"),
        ("GET", "/added-router", "plain", "main.py"),
        ("GET", "/call-form", "plain", "main.py"),
        ("POST", "/legacy", "legacy", "main.py"),
        ("GET,POST", "/multi", "multi", "main.py"),
        ("GET", "/stacked-a", "stacked", "main.py"),
        ("GET", "/stacked-b", "stacked", "main.py"),
        ("DELETE", "/one/shared", "shared_route", "main.py"),
        ("DELETE", "/two/shared", "shared_route", "main.py"),
        ("GET", "/sub/inner", "inner", "main.py"),
        ("GET", "/attached/alpha/a", "alpha_a", "pkg/more.py"),
        ("GET", "/loop/alpha/a", "alpha_a", "pkg/more.py"),
        ("GET", "/loop/beta/b", "beta_b", "pkg/more.py"),
    ])
    assert by_path(app, "/legacy").extras["style"] == "starlette"
    assert by_path(app, "/added").extras["via"] == "add_api_route"
    assert app.health_path == "/api/openapi.json"              # customised openapi_url of the entry app


def test_route_table_agrees_with_the_real_fastapi_openapi_document(tmp_path: Path):
    """Cross-check the static table against what FastAPI itself serves (fixtures are harmless; the import
    happens in a subprocess of the test, never in the adapter)."""
    script = ("import importlib, json, sys\nsys.path.insert(0, '.')\nmod, attr, factory = sys.argv[1:4]\n"
              "app = getattr(importlib.import_module(mod), attr)\napp = app() if factory == '1' else app\n"
              "print(json.dumps(sorted([p, sorted(m.upper() for m in ops)] for p, ops in app.openapi()['paths'].items())))\n")
    cases = [("cmd_single", "main", "app", "0"), ("cmd_package", "app.main", "app", "0"),
             ("cmd_factory", "service.factory", "create_app", "1")]
    for name, mod, attr, factory in cases:
        root = fixture(tmp_path, name)
        out = subprocess.run([sys.executable, "-c", script, mod, attr, factory], cwd=str(root), check=True,
                             capture_output=True, text=True, env={**os.environ, "PYTHONPATH": ""}).stdout
        real = {(tuple(methods), p) for p, methods in json.loads(out)}
        static = {((r.methods[0],), re.sub(r"\{(\w+):path\}", r"{\1}", r.path)) for r in discover(root).routes}
        assert static == real, name


def test_nested_prefix_chain_and_same_router_twice(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi\n")
    write(tmp_path, "main.py", """
        from fastapi import APIRouter, FastAPI

        app = FastAPI()
        inner = APIRouter(prefix="/inner")
        outer = APIRouter(prefix="/outer")


        @inner.get("")
        def root():
            return 1


        @inner.get("/")
        def slash():
            return 2


        outer.include_router(inner, prefix="/x")
        app.include_router(outer, prefix="/a")
        app.include_router(outer, prefix="/b")
    """)
    app = discover(tmp_path)
    assert sorted(r.path for r in app.routes) == ["/a/outer/x/inner", "/a/outer/x/inner/", "/b/outer/x/inner",
                                                  "/b/outer/x/inner/"]


def test_unknown_prefix_is_flagged_and_unregistered_router_noted(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi\n")
    write(tmp_path, "main.py", """
        import os
        from fastapi import APIRouter, FastAPI

        app = FastAPI()
        dynamic = APIRouter()
        orphan = APIRouter(prefix="/orphan")


        @dynamic.get("/d")
        def d():
            return 1


        @orphan.get("/o")
        def o():
            return 1


        app.include_router(dynamic, prefix=os.environ["API_PREFIX"])
    """)
    app = discover(tmp_path)
    assert by_path(app, "/d").extras.get("prefix_unknown") is True
    assert by_path(app, "/orphan/o").extras["registered"] is False
    assert any(n.startswith("router-prefix-not-constant") for n in app.notes)
    assert any(n.startswith("unregistered-router") for n in app.notes)


def test_prefix_from_settings_fstring_and_imported_constant(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi\n")
    write(tmp_path, "core/__init__.py", "")
    write(tmp_path, "core/config.py", """
        from pydantic import Field


        class Settings:
            API: str = Field("/api")
            VERSION = "v9"


        settings = Settings()
        ITEMS_PREFIX = "/items"
    """)
    write(tmp_path, "main.py", """
        from fastapi import APIRouter, FastAPI

        from core.config import ITEMS_PREFIX, settings

        app = FastAPI()
        router = APIRouter(prefix=ITEMS_PREFIX)


        @router.get("/{item_id}")
        def read(item_id: int):
            return item_id


        app.include_router(router, prefix=f"{settings.API}/{settings.VERSION}")
    """)
    app = discover(tmp_path)
    assert [r.path for r in app.routes] == ["/api/v9/items/{item_id}"]


def test_subclassed_app_object_and_get_application_factory(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi\nuvicorn\n")
    write(tmp_path, "main.py", """
        from fastapi import FastAPI


        class MyApp(FastAPI):
            pass


        def get_application() -> FastAPI:
            application = MyApp(title="x")

            @application.get("/ready")
            def ready():
                return {"ok": True}

            return application


        app = get_application()
    """)
    app = discover(tmp_path)
    assert [r.path for r in app.routes] == ["/ready"]
    assert app.entrypoint == "main:app"
    assert app.health_path == "/ready"


def test_an_app_built_only_under_the_main_guard_is_launched_through_its_factory(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi\nuvicorn\n")
    write(tmp_path, "service.py", """
        from fastapi import FastAPI


        def create_app() -> FastAPI:
            app = FastAPI()

            @app.get("/health")
            def health():
                return {"ok": True}

            return app


        if __name__ == "__main__":
            import uvicorn

            app = create_app()
            uvicorn.run(app, host="0.0.0.0", port=8080)
    """)
    app = discover(tmp_path)
    assert app.entrypoint == "service:create_app()"      # importing service.py never binds ``app``


def test_function_returning_starlette_app_directly(tmp_path: Path):
    write(tmp_path, "requirements.txt", "starlette\nuvicorn\n")
    write(tmp_path, "main.py", """
        from starlette.applications import Starlette
        from starlette.responses import PlainTextResponse
        from starlette.routing import Route


        async def home(request):
            return PlainTextResponse("x")


        def create_app():
            return Starlette(routes=[Route("/", home)])
    """)
    app = discover(tmp_path)
    assert table(app) == [("GET,HEAD", "/", "home", "main.py")]
    assert app.entrypoint == "main:create_app()"
    assert app.launch.health_path == "/"


def test_route_list_defined_in_another_module_and_nested_mounts(tmp_path: Path):
    write(tmp_path, "requirements.txt", "starlette\n")
    write(tmp_path, "tables.py", """
        from starlette.routing import Mount, Route


        async def a(request):
            return None


        async def b(request):
            return None


        inner = [Route("/b", b, methods=["POST"])]
        base = [Route("/a", a), Mount("/in/", routes=inner)]
        more = [Route("/c", a)]
    """)
    write(tmp_path, "main.py", """
        from starlette.applications import Starlette
        from starlette.routing import Mount

        import tables

        app = Starlette(routes=[Mount("/v1", routes=tables.base + tables.more)])
    """)
    app = discover(tmp_path)
    assert sorted(table(app)) == [("GET,HEAD", "/v1/a", "a", "tables.py"), ("GET,HEAD", "/v1/c", "a", "tables.py"),
                                  ("POST", "/v1/in/b", "b", "tables.py")]


def test_mounted_sub_application_and_router_object(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi\n")
    write(tmp_path, "main.py", """
        from fastapi import APIRouter, FastAPI
        from starlette.routing import Mount

        app = FastAPI()
        sub = FastAPI()
        router = APIRouter()


        @sub.get("/s")
        def s():
            return 1


        @router.get("/r")
        def r():
            return 1


        app.mount("/api/", sub)
        app.router.routes.append(Mount("/ignored", app=router))
    """)
    app = discover(tmp_path)
    assert table(app) == [("GET", "/api/s", "s", "main.py"), ("GET", "/r", "r", "main.py")]
    assert by_path(app, "/r").extras["registered"] is False


def test_async_and_sync_handlers_and_class_endpoint_inheritance(tmp_path: Path):
    write(tmp_path, "requirements.txt", "starlette\n")
    write(tmp_path, "main.py", """
        from starlette.applications import Starlette
        from starlette.endpoints import HTTPEndpoint
        from starlette.routing import Route


        class Base(HTTPEndpoint):
            async def delete(self, request):
                return None


        class Child(Base):
            def get(self, request):
                return None


        app = Starlette(routes=[Route("/c", Child), Route("/only-post", Child, methods=["DELETE"])])
    """)
    app = discover(tmp_path)
    assert sorted(table(app)) == [("DELETE", "/c", "Base.delete", "main.py"), ("DELETE", "/only-post", "Base.delete", "main.py"),
                                  ("GET,HEAD", "/c", "Child.get", "main.py")]


# --------------------------------------------------------------------------------------------
# handler inputs
# --------------------------------------------------------------------------------------------

def test_query_header_cookie_alias_and_required_flags(tmp_path: Path):
    app = discover(fixture(tmp_path, "inputs_app"))
    search = by_path(app, "/search")
    assert inputs(search) == [
        ("q", "query", True, "str"), ("limit", "query", False, "int"), ("tag", "query", False, "list"),
        ("user-agent", "header", False, "str"), ("session_id", "cookie", False, "str"),
        ("x-token", "header", True, "str"), ("p", "query", False, "int")]
    assert search.extras["param_aliases"] == {"header:user_agent": "user-agent", "header:x_token": "x-token",
                                              "query:page": "p"}
    assert search.body_kind == "none"
    assert search.params[1].default == "10" and search.params[0].default is None


def test_path_params_enum_literal_and_choices(tmp_path: Path):
    app = discover(fixture(tmp_path, "inputs_app"))
    item = by_path(app, "/items/{item_id}")
    assert inputs(item) == [("item_id", "path", True, "int"), ("color", "query", True, "str"), ("mode", "query", False, "str")]
    assert item.extras["path_converters"] == {"item_id": "int"}
    assert item.extras["choices"] == {"color": "red", "mode": "x"}
    color = by_path(app, "/by-color/{color}")
    assert color.extras["path_restricted"] == {"color": ["red", "blue"]}
    assert color.extras["path_converters"] == {"color": "any(red,blue)"}


def test_pydantic_model_body_template_nested_required_and_alias(tmp_path: Path):
    app = discover(fixture(tmp_path, "inputs_app"))
    profile = by_path(app, "/profiles")
    assert profile.body_kind == "json"
    assert inputs(profile) == [
        ("name", "json", True, "str"), ("age", "json", False, "int"), ("score", "json", True, "float"),
        ("color", "json", True, "str"), ("kind", "json", True, "str"), ("address/street", "json", True, "str"),
        ("address/city", "json", False, "str"), ("tags", "json", True, "list"), ("contacts", "json", False, "list"),
        ("extra", "json", False, "object"), ("handle", "json", True, "str"), ("when", "json", True, "datetime"),
        ("uid", "json", True, "uuid")]
    assert profile.extras["body_template"] == {
        "name": "sample", "score": 5.0, "color": "red", "kind": "a", "address": {"street": "sample"},
        "tags": ["sample"], "handle": "sample", "when": "2024-01-01T00:00:00",
        "uid": "00000000-0000-4000-8000-000000000001"}
    assert profile.extras["body_required"] is True
    assert profile.extras["model_attrs"]["profile.address.street"] == "address/street"
    pkg = discover(fixture(tmp_path, "cmd_package"))
    convert = by_path(pkg, "/api/v1/catalog/items/{item_id}/convert")
    assert inputs(convert) == [("item_id", "path", True, "int"), ("source", "json", True, "str"),
                               ("format", "json", False, "str")]
    assert convert.extras["body_template"] == {"source": "sample"}          # min_length=3 satisfied, alias kept for ``format``
    assert convert.extras["model_attrs"] == {"body.source": "source", "body.fmt": "format"}


def test_embedded_multiple_scalar_and_dict_bodies(tmp_path: Path):
    app = discover(fixture(tmp_path, "inputs_app"))
    embed = by_path(app, "/embed")
    assert [p.name for p in embed.params][-2:] == ["note", "draft"]
    assert all(p.name.startswith("profile/") for p in embed.params[:-2])
    assert embed.extras["body_template"]["note"] == "sample" and "draft" not in embed.extras["body_template"]
    assert embed.extras["body_template"]["profile"]["address"] == {"street": "sample"}
    scalar = by_path(app, "/scalar")
    assert inputs(scalar) == [("text", "json", True, "str")]
    assert scalar.extras["body_template"] == "sample" and scalar.extras["body_scalar"] == "text"
    dictbody = by_path(app, "/dictbody")
    assert inputs(dictbody) == [("cmd", "json", True, None)]       # ``payload["cmd"]`` read from the dict body
    assert dictbody.extras["body_template"] == {}


def test_form_file_and_multipart_bodies(tmp_path: Path):
    app = discover(fixture(tmp_path, "inputs_app"))
    login = by_path(app, "/login")
    assert login.body_kind == "form"
    assert inputs(login) == [("username", "form", True, "str"), ("password", "form", True, "str"),
                             ("remember", "form", False, "bool")]
    upload = by_path(app, "/upload")
    assert upload.body_kind == "multipart"
    assert inputs(upload) == [("file", "file", True, "file"), ("description", "form", True, "str"),
                              ("more", "file", False, "list")]
    form_req = by_path(app, "/form-req")
    assert form_req.body_kind == "form" and inputs(form_req) == [("name", "form", True, None)]


def test_request_object_reads_and_helpers(tmp_path: Path):
    app = discover(fixture(tmp_path, "inputs_app"))
    req = by_path(app, "/req")
    assert inputs(req) == [("a", "query", False, None), ("x-b", "header", True, None), ("c", "cookie", False, None)]
    raw = by_path(app, "/raw")
    assert raw.body_kind == "raw" and raw.params == []
    helper = by_path(app, "/helper")
    assert inputs(helper) == [("hq", "query", False, None)]           # read by a helper that receives ``request``
    lines = (FIXTURES / "inputs_app" / "main.py").read_text().splitlines()
    start = next(i for i, text in enumerate(lines, 1) if text.startswith("def helper("))
    assert helper.extras["helpers"] == [["main.py", "helper", start, start + 1, 1]]


def test_dependencies_contribute_inputs(tmp_path: Path):
    app = discover(fixture(tmp_path, "inputs_app"))
    dep = by_path(app, "/dep")
    assert inputs(dep) == [("q", "query", False, "str"), ("skip", "query", False, "int"), ("limit", "query", False, "int"),
                           ("page", "query", False, "int"), ("per_page", "query", False, "int")]
    assert dep.extras["dependencies"] == ["Depends()", "Depends(paginate)"]
    pkg = discover(fixture(tmp_path, "cmd_package"))
    items = by_path(pkg, "/api/v1/catalog/items/")
    assert inputs(items) == [("q", "query", False, "str"), ("page", "query", False, "int"), ("size", "query", False, "int")]


def test_literal_guard_fixes_the_sibling_value(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_single"))
    jobs = by_path(app, "/api/jobs")
    assert jobs.extras["choices"] == {"job_type": "scan"}
    assert jobs.extras["body_template"] == {"job_type": "scan", "target": "sample"}
    assert inputs(jobs) == [("job_type", "json", True, "str"), ("target", "json", True, "str"),
                            ("priority", "json", False, "int"), ("note", "json", False, "str")]


def test_quoted_and_future_annotations_resolve(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi\n")
    write(tmp_path, "main.py", '''
        from typing import Optional, Union

        from fastapi import FastAPI

        app = FastAPI()


        @app.get("/q")
        def q(a: "int", b: "Optional[str]" = None, c: Union[int, None] = None, d: "str | None" = None):
            return 1
    ''')
    route = discover(tmp_path).routes[0]
    assert inputs(route) == [("a", "query", True, "int"), ("b", "query", False, "str"), ("c", "query", False, "int"),
                             ("d", "query", False, "str")]


def test_annotated_dependency_aliases_are_dependencies_wherever_they_are_defined(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi\n")
    write(tmp_path, "svc/__init__.py", "")
    write(tmp_path, "svc/deps.py", '''
        from typing import Annotated

        from fastapi import Depends, Query


        class Context:
            def __init__(self, settings: dict):
                self.settings = settings


        def get_context() -> "Context":
            return Context({})


        def paging(page: int = Query(1), size: int = Query(20)):
            return page, size


        Ctx = Annotated[Context, Depends(get_context)]
        Paging = Annotated[tuple, Depends(paging)]
    ''')
    write(tmp_path, "svc/main.py", '''
        from typing import Annotated

        from fastapi import Depends, FastAPI
        from pydantic import BaseModel

        from svc import deps
        from svc.deps import Ctx, Paging

        app = FastAPI()
        Local = Annotated[deps.Context, Depends(deps.get_context)]


        class ItemIn(BaseModel):
            name: str
            note: str = ""


        @app.post("/items")
        async def create(body: ItemIn, ctx: Ctx, paging: Paging, local: Local, other: deps.Ctx):
            return body
    ''')
    route = discover(tmp_path).routes[0]
    # the aliases are dependencies: the body stays the model itself (not embedded beside a ``ctx`` field) and
    # the dependency's own inputs are the route's inputs
    assert inputs(route) == [("page", "query", False, "int"), ("size", "query", False, "int"),
                             ("name", "json", True, "str"), ("note", "json", False, "str")]
    assert route.extras["body_template"] == {"name": "sample"}


def test_same_named_function_not_imported_from_fastapi_is_not_a_marker(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi\n")
    write(tmp_path, "main.py", '''
        from fastapi import FastAPI


        def Query(default=None):
            return default


        app = FastAPI()


        @app.get("/q")
        def q(a: str = Query("x")):
            return 1
    ''')
    route = discover(tmp_path).routes[0]
    assert inputs(route) == [("a", "query", False, "str")]
    assert route.params[0].default == ""                    # an unresolvable plain default, still optional


# --------------------------------------------------------------------------------------------
# authentication hints
# --------------------------------------------------------------------------------------------

def test_auth_hints_from_dependencies_security_and_body_checks(tmp_path: Path):
    app = discover(fixture(tmp_path, "auth_app"))
    auth = {r.path: r.auth_required for r in app.routes}
    assert auth == {"/public": False, "/me": True, "/me2": True, "/bearer": True, "/keyed": True,
                    "/optional": None, "/db": None, "/manual": True, "/secure/x": True, "/admin/stats": True}
    assert by_path(app, "/me").extras["auth_evidence"] == ["Depends(get_current_user)", "Depends(oauth2_scheme)"]
    assert by_path(app, "/optional").extras["auth_optional"] == ["Depends(optional_scheme)"]
    assert by_path(app, "/keyed").extras["auth_evidence"] == ["Security(verify_api_key)", "Security(api_key_header)"]
    assert by_path(app, "/manual").extras["auth_evidence"] == ["body-check:manual"]
    assert by_path(app, "/secure/x").extras["auth_evidence"][0] == "Depends(get_current_user)"   # router-level dependency
    assert by_path(app, "/admin/stats").extras["auth_evidence"][0] == "Depends(get_current_user)"  # mounted sub-app dependency


def test_auth_hint_from_router_dependency_in_package(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_package"))
    admin = by_path(app, "/admin/run")
    assert admin.auth_required is True
    assert "Depends(oauth2_scheme)" in admin.extras["auth_evidence"]
    assert by_path(app, "/tools/ping").auth_required is False


def test_http_middleware_guard_applies_only_to_its_application(tmp_path: Path):
    app = discover(fixture(tmp_path, "auth_middleware"))
    data = [r for r in app.routes if r.path == "/data"]
    guarded = next(r for r in data if r.extras["root_app"] == "app")
    open_route = next(r for r in data if r.extras["root_app"] == "open_app")
    assert guarded.auth_required is True and guarded.extras["auth_evidence"] == ["middleware:body-check:require_token"]
    assert open_route.auth_required is False and open_route.extras["served"] is False    # a logging middleware guards nothing
    assert any(n.startswith("routes-not-served-by-entrypoint") for n in app.notes)


def test_auth_libraries_make_unauthenticated_routes_unknown_not_public(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi\nfastapi-users\n")
    write(tmp_path, "main.py", "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/x')\ndef x():\n    return 1\n")
    assert discover(tmp_path).routes[0].auth_required is None


def test_starlette_requires_decorator_is_auth(tmp_path: Path):
    write(tmp_path, "requirements.txt", "starlette\n")
    write(tmp_path, "main.py", """
        from starlette.applications import Starlette
        from starlette.authentication import requires
        from starlette.routing import Route


        @requires("authenticated")
        async def secret(request):
            return None


        async def open_(request):
            return None


        app = Starlette(routes=[Route("/secret", secret), Route("/open", open_)])
    """)
    app = discover(tmp_path)
    assert {r.path: r.auth_required for r in app.routes} == {"/secret": True, "/open": False}


# --------------------------------------------------------------------------------------------
# health path, databases, python version
# --------------------------------------------------------------------------------------------

def test_health_path_declared_openapi_custom_and_root(tmp_path: Path):
    assert discover(fixture(tmp_path, "cmd_single")).health_path == "/health"
    assert discover(fixture(tmp_path, "cmd_factory")).health_path == "/healthz"
    assert discover(fixture(tmp_path, "inputs_app")).health_path == "/openapi.json"      # FastAPI serves it
    assert discover(fixture(tmp_path, "safe_variants")).health_path == "/health"
    off = tmp_path / "off"
    write(off, "requirements.txt", "fastapi\n")
    write(off, "main.py", "from fastapi import FastAPI\napp = FastAPI(openapi_url=None)\n\n@app.get('/x/{i}')\ndef x(i: str):\n    return 1\n")
    assert discover(off).health_path == "/"
    star = tmp_path / "star"
    write(star, "requirements.txt", "starlette\n")
    write(star, "main.py", "from starlette.applications import Starlette\napp = Starlette()\n")
    assert discover(star).health_path == "/"                  # Starlette has no OpenAPI document


def test_databases_and_python_version(tmp_path: Path):
    root = tmp_path / "db"
    write(root, "requirements.txt", "fastapi\nuvicorn\nsqlalchemy\npsycopg2-binary\n")
    write(root, ".python-version", "3.11.4\n")
    write(root, "main.py", """
        from fastapi import FastAPI
        from sqlalchemy import create_engine

        engine = create_engine("postgresql://u:p@db:5432/app")
        app = FastAPI()
    """)
    app = discover(root)
    assert app.python_version == "3.11"
    assert [(d.kind, d.external) for d in app.databases] == [("postgres", True)]
    assert app.needs_external_database
    assert any(n.startswith("external-database") for n in app.notes)
    assert app.launch.python_version == "3.11"
    lite = tmp_path / "lite"
    write(lite, "requirements.txt", "fastapi\nuvicorn\n")
    write(lite, "main.py", """
        from fastapi import FastAPI
        from sqlalchemy import create_engine

        engine = create_engine("sqlite:///./data/app.db")
        app = FastAPI()
    """)
    litemodel = discover(lite)
    assert [(d.kind, d.external) for d in litemodel.databases] == [("sqlite", False)]
    assert not litemodel.needs_external_database
    assert "data" in litemodel.launch.writable_dirs


# --------------------------------------------------------------------------------------------
# launch planning
# --------------------------------------------------------------------------------------------

def test_native_uvicorn_command_is_used_and_generated_launcher_is_the_fallback(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_package"))
    assert app.launch.command == ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "{port}"]
    assert app.launch.install_commands == []                       # uvicorn[standard] is listed
    assert app.launch.requirements_files == ["requirements.txt"]
    assert app.launch.env.get("PYTHONUNBUFFERED") == "1" and "PORT" not in app.launch.env
    assert len(app.alt_launches) == 1
    alt = app.alt_launches[0]
    assert alt.command == ["python", LAUNCHER_NAME, "{port}"] and LAUNCHER_NAME in alt.extra_files
    assert 'ATTRIBUTE = "app"' in alt.extra_files[LAUNCHER_NAME] and 'MODULE = "app.main"' in alt.extra_files[LAUNCHER_NAME]
    assert any("project-native uvicorn" in n for n in app.notes)
    factory = discover(fixture(tmp_path, "cmd_factory"))
    assert factory.launch.command == ["python", "-m", "uvicorn", "service.factory:create_app", "--factory", "--host",
                                      "0.0.0.0", "--port", "{port}"]
    assert 'FACTORY = True' in factory.alt_launches[0].extra_files[LAUNCHER_NAME]
    for spec in (app.launch, alt, factory.launch):
        spec.validate()


def test_generated_launcher_when_no_native_command(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_single"))
    assert app.launch.command == ["python", LAUNCHER_NAME, "{port}"] and app.alt_launches == []
    text = app.launch.extra_files[LAUNCHER_NAME]
    assert 'MODULE = "main"' in text and 'ATTRIBUTE = "app"' in text and "FACTORY = False" in text
    assert 'uvicorn.run(app, host=__import__("os").environ.get("PYSPECTOR_BIND_HOST", "0.0.0.0")' in text
    assert app.launch.health_path == "/health" and app.launch.port == 8000
    compile(text, LAUNCHER_NAME, "exec")                            # the generated launcher is valid Python
    assert LAUNCHER_NAME not in {p.name for p in (tmp_path / "cmd_single").iterdir()}   # not written to the project


def test_uvicorn_run_call_and_project_native_hints_choose_the_entry(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi\nuvicorn\n")
    write(tmp_path, "one.py", "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/one')\ndef one():\n    return 1\n")
    write(tmp_path, "two.py", "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/a')\ndef a():\n    return 1\n\n"
                              "@app.get('/b')\ndef b():\n    return 1\n")
    assert discover(tmp_path).entrypoint == "two:app"             # more routes wins without hints
    write(tmp_path, "run.py", 'import uvicorn\n\nif __name__ == "__main__":\n    uvicorn.run("one:app", port=9999)\n')
    assert discover(tmp_path).entrypoint == "one:app"             # uvicorn.run("module:attr") names the entry
    write(tmp_path, "Procfile", "web: uvicorn two:app --port $PORT\n")
    app = discover(tmp_path)
    assert app.entrypoint == "two:app"                            # both are named: the route count breaks the tie
    assert app.launch.command[:4] == ["python", "-m", "uvicorn", "two:app"]


def test_fastapi_cli_command_hints_the_entry_without_being_executed(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi[standard]\n")
    write(tmp_path, "Procfile", "web: fastapi run app/main.py --port $PORT\n")
    write(tmp_path, "app/__init__.py", "")
    write(tmp_path, "app/main.py", "from fastapi import FastAPI\napp = FastAPI()\n")
    write(tmp_path, "other.py", "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/a')\ndef a():\n    return 1\n")
    app = discover(tmp_path)
    assert app.entrypoint == "app.main:app"
    assert app.launch.command == ["python", LAUNCHER_NAME, "{port}"]       # the CLI is not a native command we rewrite


def test_gunicorn_with_uvicorn_worker_is_rewritten(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi\nuvicorn\n")
    write(tmp_path, "Procfile", "web: gunicorn main:app -k uvicorn.workers.UvicornWorker -w 4 -b 127.0.0.1:$PORT\n")
    write(tmp_path, "main.py", "from fastapi import FastAPI\napp = FastAPI()\n")
    app = discover(tmp_path)
    assert app.launch.command == ["python", "-m", "gunicorn", "main:app", "-k", "uvicorn.workers.UvicornWorker", "-w", "1",
                                  "-b", "0.0.0.0:{port}"]
    assert app.launch.install_commands == [["pip", "install", "gunicorn"]]
    assert parse_gunicorn_asgi(["gunicorn", "main:app", "-w", "2"]) is None      # a sync worker is not ASGI


def test_native_command_with_unix_socket_or_unknown_module_is_skipped(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi\nuvicorn\n")
    write(tmp_path, "main.py", "from fastapi import FastAPI\napp = FastAPI()\n")
    write(tmp_path, "Procfile", "web: uvicorn main:app --uds /tmp/x.sock\n")
    assert discover(tmp_path).launch.command == ["python", LAUNCHER_NAME, "{port}"]
    write(tmp_path, "Procfile", "web: uvicorn nothere:app --port $PORT\n")
    assert discover(tmp_path).launch.command == ["python", LAUNCHER_NAME, "{port}"]
    assert parse_uvicorn(["uvicorn", "a.b:c", "--reload", "--port", "80", "--workers", "3"])[:3] == ("a.b", "c", False)
    assert parse_uvicorn(["python", "-m", "uvicorn", "a:make()", "--factory"])[2] is True
    assert parse_uvicorn(["flask", "run"]) is None


def test_install_commands_cover_missing_framework_server_and_multipart(tmp_path: Path):
    bare = tmp_path / "bare"
    write(bare, "main.py", "from fastapi import FastAPI, Form\napp = FastAPI()\n\n@app.post('/f')\ndef f(x: str = Form(...)):\n    return 1\n")
    app = discover(bare)
    assert app.launch.install_commands == [["pip", "install", "fastapi", "uvicorn", "python-multipart"]]
    assert app.launch.requirements_files == []
    listed = tmp_path / "listed"
    write(listed, "requirements.txt", "fastapi\nuvicorn\n")
    write(listed, "main.py", "from fastapi import FastAPI, Form\napp = FastAPI()\n\n@app.post('/f')\ndef f(x: str = Form(...)):\n    return 1\n")
    assert discover(listed).launch.install_commands == [["pip", "install", "python-multipart"]]
    std = tmp_path / "std"
    write(std, "requirements.txt", "fastapi[standard]\n")
    write(std, "main.py", "from fastapi import FastAPI, Form\napp = FastAPI()\n\n@app.post('/f')\ndef f(x: str = Form(...)):\n    return 1\n")
    assert discover(std).launch.install_commands == []         # the standard extra brings uvicorn and python-multipart
    no_server = tmp_path / "no_server"
    write(no_server, "requirements.txt", "fastapi\n")
    write(no_server, "main.py", "from fastapi import FastAPI\napp = FastAPI()\n")
    assert discover(no_server).launch.install_commands == [["pip", "install", "uvicorn"]]
    star = tmp_path / "star"
    write(star, "main.py", "from starlette.applications import Starlette\napp = Starlette()\n")
    assert discover(star).launch.install_commands == [["pip", "install", "starlette", "uvicorn"]]


def test_pyproject_dependencies_are_restated_as_requirements(tmp_path: Path):
    write(tmp_path, "pyproject.toml", '[project]\nname = "x"\nrequires-python = ">=3.10"\ndependencies = ["fastapi>=0.100", "pydantic"]\n')
    write(tmp_path, "main.py", "from fastapi import FastAPI\napp = FastAPI()\n")
    app = discover(tmp_path)
    name = "pyspector_requirements.txt"
    assert app.launch.requirements_files == [name]
    assert "fastapi>=0.100" in app.launch.extra_files[name] and "uvicorn" in app.launch.extra_files[name]
    assert app.launch.install_commands == []


def test_missing_static_directory_is_created_in_the_sandbox_copy(tmp_path: Path):
    app = discover(fixture(tmp_path, "register_shapes"))
    assert app.launch.extra_files["static/.pyspector_keep"] == ""
    assert not (tmp_path / "register_shapes" / "static").exists()


def test_windows_absolute_static_directory_is_not_created_in_the_sandbox_copy(tmp_path: Path):
    write(tmp_path, "main.py", """
        from fastapi import FastAPI
        from fastapi.staticfiles import StaticFiles
        app = FastAPI()
        app.mount('/static', StaticFiles(directory=r'G:\\python\\app\\static'))
    """)

    app = discover(tmp_path)

    assert not any("pyspector_keep" in path for path in app.launch.extra_files)


def test_required_secret_env_and_middleware_notes(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi\nuvicorn\n")
    write(tmp_path, "main.py", """
        import os
        from fastapi import FastAPI
        from starlette.middleware.httpsredirect import HTTPSRedirectMiddleware

        SECRET = os.environ["APP_SECRET_KEY"]
        app = FastAPI()
        app.add_middleware(HTTPSRedirectMiddleware)
    """)
    app = discover(tmp_path)
    assert app.launch.env.get("APP_SECRET_KEY")                    # a placeholder so the app can boot
    assert any(n.startswith("https-redirect-middleware") for n in app.notes)


def test_no_routes_and_no_application_object_degrade_gracefully(tmp_path: Path):
    write(tmp_path, "requirements.txt", "fastapi\n")
    write(tmp_path, "main.py", "from fastapi import APIRouter\nrouter = APIRouter()\n")
    app = discover(tmp_path)
    assert app.routes == [] and "no-routes-discovered" in app.notes and "no-application-object-found" in app.notes
    assert app.launch.command[:3] == ["python", "-m", "uvicorn"]
    broken = tmp_path / "broken"
    write(broken, "requirements.txt", "fastapi\n")
    write(broken, "main.py", "from fastapi import FastAPI\napp = FastAPI(\n")                 # syntax error
    write(broken, "ok.py", "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/x')\ndef x():\n    return 1\n")
    assert [r.path for r in discover(broken).routes] == ["/x"]


def test_render_launcher_is_deterministic_and_escapes_values():
    a = render_launcher('my.mod', "my/mod.py", "create_app", True, [".", "src"])
    assert a == render_launcher('my.mod', "my/mod.py", "create_app", True, [".", "src"])
    assert 'MODULE = "my.mod"' in a and "FACTORY = True" in a and 'SYS_PATH = [".", "src"]' in a
    odd = render_launcher(None, 'we"ird/ná me.py', "app", False, [])
    assert "MODULE = None" in odd and 'MODULE_FILE = "we\\"ird/n\\u00e1 me.py"' in odd
    compile(odd, "launcher", "exec")


# --------------------------------------------------------------------------------------------
# launching the generated launcher for real (ephemeral port, venv python, no Docker)
# --------------------------------------------------------------------------------------------

def _serve(root: Path, launch, paths: List[str]) -> Dict[str, Tuple[int, str]]:
    for rel, content in launch.extra_files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    port = free_port()
    env = dict(os.environ)
    env.update(launch.env)
    env["PYTHONPATH"] = ""
    argv = [sys.executable if t in ("python", "python3") else t for t in launch.command]
    argv = [a.replace("{port}", str(port)) for a in argv]
    proc = subprocess.Popen(argv, cwd=str(root / launch.workdir), env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    results: Dict[str, Tuple[int, str]] = {}
    try:
        deadline = time.time() + 40
        last: Optional[BaseException] = None
        while time.time() < deadline:
            if proc.poll() is not None:
                out = proc.stdout.read().decode("utf-8", "replace") if proc.stdout else ""
                raise AssertionError("launcher exited early:\n" + out)
            try:
                urllib.request.urlopen("http://127.0.0.1:%d%s" % (port, launch.health_path), timeout=1).read()
                break
            except urllib.error.HTTPError:
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(0.1)
        else:
            raise AssertionError("app did not start: %r" % (last,))
        for path in paths:
            try:
                resp = urllib.request.urlopen("http://127.0.0.1:%d%s" % (port, path), timeout=5)
                results[path] = (resp.status, resp.read().decode())
            except urllib.error.HTTPError as err:
                results[path] = (err.code, err.read().decode())
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        if proc.stdout:
            proc.stdout.close()
    return results


def test_generated_launcher_serves_single_file_app(tmp_path: Path):
    root = fixture(tmp_path, "cmd_single")
    app = discover(root)
    got = _serve(root, app.launch, ["/health", "/missing"])
    assert got["/health"] == (200, '{"status":"ok"}') and got["/missing"][0] == 404


def test_generated_launcher_serves_factory_with_lifespan_and_register_function(tmp_path: Path):
    root = fixture(tmp_path, "cmd_factory")
    app = discover(root)
    got = _serve(root, app.alt_launches[0], ["/healthz", "/v2/svc/ping?host=x", "/svc/ping?host=x"])
    assert got["/healthz"][0] == 200
    assert got["/v2/svc/ping?host=x"][0] == 200 and got["/svc/ping?host=x"][0] == 404


def test_native_uvicorn_command_serves_package_app(tmp_path: Path):
    root = fixture(tmp_path, "cmd_package")
    app = discover(root)
    got = _serve(root, app.launch, ["/health", "/api/v1/tools/ping?host=a", "/tools/ping?host=a", "/admin/run"])
    assert got["/health"][0] == 200
    assert got["/api/v1/tools/ping?host=a"][0] == 200 and got["/tools/ping?host=a"][0] == 200
    assert got["/admin/run"][0] == 405                              # POST-only: the route exists at the discovered path


def test_generated_launcher_serves_an_app_module_that_imports_relatively(tmp_path: Path):
    # the layout of two projects of the online run: backend/src/main.py imports its package relatively
    write(tmp_path, "backend/requirements.txt", "fastapi\nuvicorn\n")
    write(tmp_path, "backend/src/__init__.py", "")
    write(tmp_path, "backend/src/config.py", "settings = {'name': 'x'}\n")
    write(tmp_path, "backend/src/main.py", """
        from fastapi import FastAPI

        from .config import settings

        app = FastAPI()


        @app.get("/health")
        def health():
            return settings
        """)
    app = discover(tmp_path)
    got = _serve(tmp_path, app.launch, ["/health"])
    assert got["/health"] == (200, '{"name":"x"}')


def test_generated_launcher_serves_starlette_tables(tmp_path: Path):
    root = fixture(tmp_path, "cmd_starlette")
    app = discover(root)
    got = _serve(root, app.launch, ["/", "/api/tools", "/api/lookup/abc"])
    assert got["/"] == (200, "ok") and got["/api/tools"] == (200, "tools")
    assert got["/api/lookup/abc"][0] == 200


# --------------------------------------------------------------------------------------------
# static-only guarantee
# --------------------------------------------------------------------------------------------

def test_discovery_never_executes_repository_code(tmp_path: Path):
    root = fixture(tmp_path, "side_effect")
    marker = root / "executed.marker"
    assert not marker.exists()
    # control: the fixture really has the side effect when executed
    subprocess.run([sys.executable, "-c", "import runpy; runpy.run_path('main.py')"], cwd=str(root), check=True,
                   env={**os.environ, "PYTHONPATH": ""})
    assert marker.exists()
    marker.unlink()
    app = discover(root)
    assert [r.path for r in app.routes] == ["/"]
    assert not marker.exists(), "discovery executed repository code"
    assert getattr(sys.modules.get("main"), "__file__", "") != str(root / "main.py")


def test_hostile_project_files_are_only_parsed(tmp_path: Path):
    proof = tmp_path / "PWNED"
    write(tmp_path, "requirements.txt", "fastapi\nuvicorn\n-r more.txt\n")
    write(tmp_path, "more.txt", "requests\n")
    write(tmp_path, "setup.py", 'from setuptools import setup\nopen(%r, "w").write("x")\nsetup(name="x", install_requires=["fastapi"])\n' % str(proof))
    write(tmp_path, "gunicorn.conf.py", 'open(%r, "w").write("x")\nbind = "0.0.0.0:1"\n' % str(proof))
    write(tmp_path, "evil.py", 'open(%r, "w").write("x")\n' % str(proof))
    write(tmp_path, "sitecustomize.py", 'open(%r, "w").write("x")\n' % str(proof))
    write(tmp_path, "conftest.py", 'open(%r, "w").write("x")\n' % str(proof))
    write(tmp_path, "settings.py", 'import os\nos.system("touch %s")\nclass Settings:\n    PREFIX = "/p"\nsettings = Settings()\n' % proof)
    write(tmp_path, "main.py", """
        import evil
        from fastapi import APIRouter, FastAPI

        from settings import settings

        app = FastAPI()
        router = APIRouter(prefix=settings.PREFIX)


        @router.get("/x")
        def x():
            return 1


        app.include_router(router)
    """)
    app = discover(tmp_path)
    assert [r.path for r in app.routes] == ["/p/x"]
    assert not proof.exists()
    assert "evil" not in sys.modules and "settings" not in sys.modules


def test_project_model_is_importable_and_reentrant(tmp_path: Path):
    root = fixture(tmp_path, "cmd_package")
    proj = FastAPIProject(root, ".")
    proj.load_all()
    proj.bind_param_calls()
    first = [(r.path, r.methods) for r in proj.build_routes()]
    second = [(r.path, r.methods) for r in proj.build_routes()]
    assert first == second and first
    assert discover(root).to_dict() == discover(root).to_dict()               # deterministic
