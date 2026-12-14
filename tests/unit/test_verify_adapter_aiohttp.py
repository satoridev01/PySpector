"""aiohttp adapter: detection, static discovery (exact route tables), launch planning, static-only guarantee."""
from __future__ import annotations

import os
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

from pyspector.verify.adapters import all_adapters, get_adapter, load_errors
from pyspector.verify.adapters._aiohttp_launch import (
    aiohttp_cli_target,
    gunicorn_target,
    render_launcher,
)
from pyspector.verify.adapters.aiohttp import ADAPTER, LAUNCHER_NAME
from pyspector.verify.adapters.base import AppModel
from pyspector.verify.adapters.detect import detect_all, detect_framework

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "aiohttp"
FLASK_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"


def fixture(tmp_path: Path, name: str, base: Path = FIXTURES) -> Path:
    """Copy a fixture app to a temp dir (scanner exclusions skip tests/fixtures, and no run may touch the repo)."""
    dest = tmp_path / name
    shutil.copytree(base / name, dest)
    return dest


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
    return path


def discover(root: Path, app_dir: Optional[str] = None) -> AppModel:
    detections = ADAPTER.detect_all(root)
    assert detections, "aiohttp project not detected"
    det = detections[0] if app_dir is None else next(d for d in detections if d.app_dir == app_dir)
    return ADAPTER.discover(root, det)


def table(app: AppModel) -> List[Tuple[str, str, str, str]]:
    return [(",".join(r.methods), r.path, r.handler_qualname, r.file or "") for r in app.routes]


def params(app: AppModel, path: str, method: Optional[str] = None):
    route = next(r for r in app.routes if r.path == path and (method is None or method in r.methods))
    return [(p.name, p.location, p.required, p.type_hint, p.default) for p in route.params]


def route(app: AppModel, path: str, method: Optional[str] = None):
    return next(r for r in app.routes if r.path == path and (method is None or method in r.methods))


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# --------------------------------------------------------------------------------------------
# registry and detection
# --------------------------------------------------------------------------------------------

POSITIVE = ["cmd_basic", "cmd_routetable", "cmd_package", "cmd_factory", "cmd_class_server", "cmd_main_capture",
            "safe_variants", "auth_app", "inputs_app", "register_shapes"]


def test_adapter_is_registered():
    names = [a.name for a in all_adapters()]
    assert "aiohttp" in names
    assert get_adapter("aiohttp") is ADAPTER
    assert load_errors() == {}


@pytest.mark.parametrize("name", POSITIVE)
def test_detects_aiohttp_fixtures(tmp_path: Path, name: str):
    root = fixture(tmp_path, name)
    det = ADAPTER.detect(root)
    assert det is not None and det.adapter == "aiohttp" and det.app_dir == "."
    assert det.confidence >= 0.9
    assert any("aiohttp" in e for e in det.evidence)
    ranked = detect_framework(root)
    assert ranked is not None and ranked[0].name == "aiohttp"


def test_import_only_detection_has_lower_confidence_than_app_evidence(tmp_path: Path):
    write(tmp_path, "helpers.py", "from aiohttp import web\n\ndef ok():\n    return web.Response(text='x')\n")
    det = ADAPTER.detect(tmp_path)
    assert det is not None and det.confidence == 0.55


def test_flask_fastapi_django_starlette_tornado_are_not_aiohttp(tmp_path: Path):
    flask_root = fixture(tmp_path, "cmd_basic", FLASK_FIXTURES)
    assert ADAPTER.detect(flask_root) is None
    write(tmp_path / "fa", "main.py", """
        from fastapi import FastAPI
        app = FastAPI()
        @app.get("/")
        async def index():
            return {}
    """)
    write(tmp_path / "fa", "requirements.txt", "fastapi\nuvicorn\n")
    assert ADAPTER.detect(tmp_path / "fa") is None
    write(tmp_path / "dj", "manage.py", "import django\n")
    write(tmp_path / "dj", "app/urls.py", "from django.urls import path\nurlpatterns = []\n")
    write(tmp_path / "dj", "requirements.txt", "django\n")
    assert ADAPTER.detect(tmp_path / "dj") is None
    write(tmp_path / "st", "app.py", """
        from starlette.applications import Starlette
        app = Starlette()
    """)
    assert ADAPTER.detect(tmp_path / "st") is None
    write(tmp_path / "tn", "app.py", """
        import tornado.web
        class H(tornado.web.RequestHandler):
            def get(self):
                self.write("x")
    """)
    assert ADAPTER.detect(tmp_path / "tn") is None
    # cross-adapter ranking never offers aiohttp for them
    assert all(a.name != "aiohttp" for a, _d in detect_all(flask_root))


def test_client_only_aiohttp_is_not_a_server(tmp_path: Path):
    write(tmp_path, "fetch.py", """
        import aiohttp

        async def fetch(url):
            async with aiohttp.ClientSession() as session:
                async with session.get(url) as resp:
                    return await resp.text()
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    assert ADAPTER.detect(tmp_path) is None
    # ... and inside a Flask project the Flask adapter wins, aiohttp stays out
    flask_root = fixture(tmp_path, "cmd_basic", FLASK_FIXTURES)
    write(flask_root, "client.py", "import aiohttp\nSESSION = aiohttp.ClientSession\n")
    assert ADAPTER.detect(flask_root) is None
    best = detect_framework(flask_root)
    assert best is not None and best[0].name == "flask"


def test_aiohttp_word_in_comment_string_or_docstring_is_not_detection(tmp_path: Path):
    write(tmp_path, "doc.py", '"""\nfrom aiohttp import web\napp = web.Application()\n"""\nx = "from aiohttp import web"\n# import aiohttp.web\n')
    assert ADAPTER.detect(tmp_path) is None


def test_extension_package_names_do_not_count_as_aiohttp(tmp_path: Path):
    write(tmp_path, "app.py", """
        import aiohttp_session
        from aiohttp_jinja2 import render_template
        from aiohttp_cors import setup
    """)
    assert ADAPTER.detect(tmp_path) is None


def test_test_files_do_not_create_detections_or_routes(tmp_path: Path):
    write(tmp_path, "tests/test_app.py", """
        from aiohttp import web
        app = web.Application()
        app.router.add_get("/only-in-tests", lambda r: None)
    """)
    write(tmp_path, "conftest.py", "from aiohttp import web\napp = web.Application()\n")
    assert ADAPTER.detect(tmp_path) is None


def test_multi_app_detection_and_app_dir(tmp_path: Path):
    root = fixture(tmp_path, "multi_app")
    dets = ADAPTER.detect_all(root)
    assert sorted(d.app_dir for d in dets) == ["svc_a", "svc_b"]
    app_b = ADAPTER.discover(root, next(d for d in dets if d.app_dir == "svc_b"))
    assert table(app_b) == [("GET", "/run_b", "run", "svc_b/app.py")]
    assert app_b.app_dir == "svc_b" and app_b.launch.workdir == "svc_b"
    assert "svc_b/" + LAUNCHER_NAME in app_b.launch.extra_files


def test_hint_only_detection_from_gunicorn_worker(tmp_path: Path):
    write(tmp_path, "Procfile", "web: gunicorn app:make --worker-class aiohttp.GunicornWebWorker --bind 0.0.0.0:$PORT\n")
    write(tmp_path, "requirements.txt", "aiohttp\ngunicorn\n")
    write(tmp_path, "helpers.txt", "no python at all\n")
    det = ADAPTER.detect(tmp_path)
    assert det is not None and det.confidence == 0.4


# --------------------------------------------------------------------------------------------
# route tables of the fixtures (exact)
# --------------------------------------------------------------------------------------------

def test_route_table_cmd_basic(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_basic"))
    assert table(app) == [("GET", "/", "index", "app.py"), ("GET", "/health", "health", "app.py"),
                          ("GET", "/ping", "ping", "app.py")]
    assert app.framework == "aiohttp" and app.health_path == "/health" and app.entrypoint == "app:app"
    assert params(app, "/ping") == [("host", "query", False, None, "localhost")]
    assert [r.auth_required for r in app.routes] == [False, False, False]
    assert all(r.extras["registered"] and r.extras["served"] for r in app.routes)


def test_route_table_routetable_decorators_and_view(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_routetable"))
    assert table(app) == [
        ("GET", "/", "index", "app.py"),
        ("GET", "/healthz", "health", "app.py"),
        ("POST", "/api/convert", "convert", "app.py"),
        ("POST", "/api/jobs", "create_job", "app.py"),
        ("GET", "/files/{name}", "show_file", "app.py"),
        ("GET", "/orders/{order_id:\\d+}", "show_order", "app.py"),
        ("GET", "/debug/run", "debug_run", "app.py"),
        ("GET", "/tasks", "TaskView.get", "app.py"),
        ("POST", "/tasks", "TaskView.post", "app.py"),
    ]
    assert app.health_path == "/healthz"
    convert = route(app, "/api/convert")
    assert convert.body_kind == "json"
    assert params(app, "/api/convert") == [("format", "json", False, None, "png"), ("name", "json", True, None, None)]
    jobs = route(app, "/api/jobs")
    assert jobs.body_kind == "form" and jobs.extras["choices"] == {"queue": "default"}
    assert params(app, "/api/jobs") == [("queue", "form", True, None, None), ("command", "form", False, None, "status")]
    # dynamic resources
    assert route(app, "/debug/run").extras["choices"] == {"X-Debug": "yes"}      # the handler's own header guard
    assert params(app, "/debug/run") == [("cmd", "query", False, None, ""), ("X-Debug", "header", False, None, None)]
    assert params(app, "/files/{name}") == [("name", "path", True, "str", None)]
    assert route(app, "/files/{name}").extras["path_converters"] == {"name": "str"}
    assert params(app, "/orders/{order_id:\\d+}") == [("order_id", "path", True, "int", None)]
    assert route(app, "/orders/{order_id:\\d+}").extras["path_converters"] == {"order_id": "regex:\\d+"}
    # class based view: one entry per HTTP-method handler, self.request inputs
    assert params(app, "/tasks", "GET") == [("tag", "query", False, None, "all")]
    assert params(app, "/tasks", "POST") == [("title", "json", True, None, None)]
    assert route(app, "/tasks", "POST").body_kind == "json" and route(app, "/tasks", "GET").extras["class"] == "TaskView"


def test_route_table_package_with_nested_cross_file_subapps(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_package"))
    assert table(app) == [
        ("POST", "/admin/exec", "exec_cmd", "shop/admin.py"),
        ("POST", "/api/v1/run", "run_job", "shop/api/routes.py"),
        ("GET", "/api/v1/items/{item_id:\\d+}", "get_item", "shop/api/routes.py"),
        ("GET", "/api/v1/tools/ping", "ping", "shop/api/tools.py"),
        ("GET", "/", "index", "shop/views.py"),
        ("GET", "/health", "health", "shop/views.py"),
        ("GET", "/search", "search", "shop/views.py"),
    ]
    assert app.entrypoint == "shop.app:create_app()" and app.health_path == "/health"
    assert [r.extras["prefix"] for r in app.routes] == ["/admin", "/api/v1", "/api/v1", "/api/v1/tools", "", "", ""]
    # every route belongs to the application the factory builds
    assert all(r.extras["served"] for r in app.routes)
    assert params(app, "/api/v1/run") == [("priority", "json", False, None, "1"), ("job", "json", True, None, None)]
    assert params(app, "/api/v1/tools/ping") == [("host", "query", True, None, None)]
    assert route(app, "/admin/exec").body_kind == "form"
    assert app.launch.command == ["python", LAUNCHER_NAME, "{port}"]
    text = app.launch.extra_files[LAUNCHER_NAME]
    assert 'MODULE = "shop.app"' in text and 'ATTRIBUTE = "create_app"' in text and 'MODE = "factory"' in text


def test_class_server_bound_methods_instances_and_views(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_class_server"))
    assert sorted(table(app)) == sorted([
        ("GET", "/", "Server.index", "server.py"),
        ("GET", "/hello", "Handlers.hello", "server.py"),
        ("GET", "/lookup", "Handlers.lookup", "server.py"),
        ("POST", "/run", "RunView.post", "views.py"),
    ])
    assert params(app, "/lookup") == [("host", "query", False, None, "localhost")]
    assert params(app, "/run") == [("target", "form", True, None, None)]
    assert app.entrypoint == "server:app"       # ``app = server.app`` is an alias of the object built in __init__


def test_factory_with_async_init_func_and_native_cli(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_factory"))
    assert table(app) == [("GET", "/", "index", "app.py"), ("POST", "/convert", "convert", "app.py")]
    assert app.entrypoint == "app:init_func()"
    assert app.launch.command == ["python", "-m", "aiohttp.web", "-H", "0.0.0.0", "-P", "{port}", "app:init_func"]
    assert [a.command for a in app.alt_launches] == [["python", LAUNCHER_NAME, "{port}"]] * 2
    assert 'MODE = "factory"' in app.alt_launches[0].extra_files[LAUNCHER_NAME]
    assert 'MODE = "capture"' in app.alt_launches[1].extra_files[LAUNCHER_NAME]      # last-resort fallback
    assert any("project-native aiohttp-cli command from Procfile" in n for n in app.notes)


def test_application_only_inside_main_uses_capture_mode(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_main_capture"))
    assert table(app) == [("GET", "/", "index", "server.py"), ("GET", "/run", "run", "server.py")]
    assert app.entrypoint == "server:main()"
    text = app.launch.extra_files[LAUNCHER_NAME]
    assert 'MODE = "capture"' in text and 'ATTRIBUTE = "main"' in text


def test_registration_shapes(tmp_path: Path):
    app = discover(fixture(tmp_path, "register_shapes"))
    expected = sorted([
        ("GET", "/get", "h_get", "app.py"), ("POST", "/post", "h_post", "app.py"),
        ("PUT", "/put", "h_put", "app.py"), ("PATCH", "/patch", "h_patch", "app.py"),
        ("DELETE", "/delete", "h_delete", "app.py"), ("GET", "/route", "h_route", "app.py"),
        ("GET,POST,PUT,PATCH,DELETE", "/any", "h_any", "app.py"),
        ("POST", "/things-post", "Things.post", "app.py"),
        ("GET", "/things", "Things.get", "app.py"), ("POST", "/things", "Things.post", "app.py"),
        ("DELETE", "/things", "Things.delete", "app.py"),
        ("GET", "/res/{rid}", "h_res_get", "app.py"), ("POST", "/res/{rid}", "h_res_post", "app.py"),
        ("GET", "/l/get", "h_l_get", "app.py"), ("POST", "/l/post", "h_l_post", "app.py"),
        ("PUT", "/l/put", "h_l_put", "app.py"), ("DELETE", "/l/del", "h_l_del", "app.py"),
        ("GET", "/l/things", "Things.get", "app.py"), ("POST", "/l/things", "Things.post", "app.py"),
        ("DELETE", "/l/things", "Things.delete", "app.py"),
        ("GET", "/var/one", "h_var", "app.py"), ("POST", "/var/two", "h_var2", "app.py"),
        ("GET", "/extra/one", "e_one", "extra.py"), ("POST", "/extra/two", "e_two", "extra.py"),
        ("GET", "/made/three", "e_three", "extra.py"), ("GET", "/more/four", "e_four", "extra.py"),
        ("GET", "/loop/a", "h_a", "app.py"), ("GET", "/loop/b", "h_b", "app.py"),
        ("GET", "/partial", "h_partial", "app.py"), ("GET", "/wrapped", "h_wrapped", "app.py"),
        ("GET", "/via-router", "h_router_param", "app.py"),
    ])
    assert sorted(table(app)) == expected
    assert route(app, "/any").extras["any_method"] is True
    assert route(app, "/res/{rid}", "GET").extras["via"] == "resource"
    assert route(app, "/get").extras["via"] == "add_route"
    assert route(app, "/l/get").extras["via"] == "add_routes"


def test_registration_inside_functions_with_application_parameter(tmp_path: Path):
    write(tmp_path, "app.py", """
        from aiohttp import web
        from handlers import setup_routes

        def create_app():
            app = web.Application()
            setup_routes(app)
            return app
    """)
    write(tmp_path, "handlers.py", """
        import os
        from aiohttp import web

        async def run(request):
            os.system("echo " + request.query["x"])
            return web.Response(text="ok")

        def setup_routes(app):
            app.router.add_post("/run", run)
            app.router.add_get("/run2", run)
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    assert sorted(table(app)) == [("GET", "/run2", "run", "handlers.py"), ("POST", "/run", "run", "handlers.py")]
    assert app.entrypoint == "app:create_app()"


def test_same_subapp_mounted_twice_and_prefix_normalisation(tmp_path: Path):
    write(tmp_path, "app.py", """
        from aiohttp import web

        async def hello(request):
            return web.Response(text="hi")

        def build():
            sub = web.Application()
            sub.router.add_get("/hello", hello)
            return sub

        app = web.Application()
        app.add_subapp("/v1/", build())
        app.add_subapp("/v2", build())
        sub_local = build()
        app.add_subapp("/local///", sub_local)
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    assert sorted(r.path for r in app.routes) == ["/local/hello", "/v1/hello", "/v2/hello"]


def test_nested_subapps_through_variables_and_loops(tmp_path: Path):
    write(tmp_path, "app.py", """
        from aiohttp import web

        async def leaf(request):
            return web.Response(text="leaf")

        inner = web.Application()
        inner.router.add_get("/leaf", leaf)
        middle = web.Application()
        middle.add_subapp("/inner", inner)
        outer = web.Application()
        outer.add_subapp("/middle", middle)
        app = web.Application()
        for prefix, sub in (("/a", outer), ("/b", middle)):
            app.add_subapp(prefix, sub)
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    assert sorted(r.path for r in app.routes) == ["/a/middle/inner/leaf", "/b/inner/leaf"]
    assert all(r.extras["registered"] for r in app.routes)


def test_non_constant_prefix_is_flagged_not_guessed(tmp_path: Path):
    write(tmp_path, "app.py", """
        import os
        from aiohttp import web

        async def h(request):
            return web.Response(text="x")

        sub = web.Application()
        sub.router.add_get("/x", h)
        app = web.Application()
        app.add_subapp(os.environ["PREFIX"], sub)
        app.router.add_get(os.environ["ROUTE"], h)
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    assert [r.path for r in app.routes] == ["/x"]
    assert app.routes[0].extras.get("prefix_unknown") is True
    assert any(n.startswith("subapp-prefix-not-constant") for n in app.notes)
    assert any(n.startswith("route-path-not-constant") for n in app.notes)


def test_route_table_never_registered_is_flagged(tmp_path: Path):
    write(tmp_path, "app.py", """
        from aiohttp import web

        routes = web.RouteTableDef()

        @routes.get("/orphan")
        async def orphan(request):
            return web.Response(text="o")

        app = web.Application()
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    assert [(r.path, r.extras["registered"], r.extras["served"]) for r in app.routes] == [("/orphan", False, False)]
    assert any(n.startswith("unregistered-routes") for n in app.notes)
    assert any(n.startswith("routes-not-served-by-entrypoint") for n in app.notes)


def test_route_table_in_two_applications_and_import_forms(tmp_path: Path):
    write(tmp_path, "routes.py", """
        from aiohttp.web import RouteTableDef, Response

        routes = RouteTableDef()

        @routes.get("/shared")
        async def shared(request):
            return Response(text="s")
    """)
    write(tmp_path, "app.py", """
        import aiohttp.web
        from aiohttp.web import Application as App
        from routes import routes

        main_app = aiohttp.web.Application()
        main_app.add_routes(routes)
        admin = App()
        admin.router.add_routes(routes)
        main_app.add_subapp("/admin", admin)
        app = main_app
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    assert sorted(r.path for r in app.routes) == ["/admin/shared", "/shared"]
    assert app.entrypoint in ("app:app", "app:main_app")      # ``app`` is an alias of ``main_app``


def test_star_import_and_module_attribute_forms(tmp_path: Path):
    write(tmp_path, "app.py", """
        from aiohttp.web import *

        async def h(request):
            return Response(text="x")

        routes = RouteTableDef()

        @routes.post("/star")
        async def star(request):
            return Response(text="s")

        app = Application()
        app.add_routes([get("/h", h)])
        app.add_routes(routes)
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    assert sorted(table(app)) == [("GET", "/h", "h", "app.py"), ("POST", "/star", "star", "app.py")]


def test_not_an_aiohttp_receiver_is_ignored(tmp_path: Path):
    write(tmp_path, "app.py", """
        from aiohttp import web

        class Registry:
            def add_get(self, path, handler):
                pass

            def get(self, path):
                return lambda f: f

        reg = Registry()
        other = Registry()

        @reg.get("/not-aiohttp")
        async def h(request):
            return web.Response(text="x")

        reg.add_get("/also-not", h)
        app = web.Application()
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    assert app.routes == []
    assert "no-routes-discovered" in app.notes


def test_stacked_decorators_and_multiple_routes_for_one_handler(tmp_path: Path):
    write(tmp_path, "app.py", """
        from aiohttp import web

        routes = web.RouteTableDef()

        @routes.get("/a")
        @routes.post("/b")
        @routes.route("PUT", "/c")
        @routes.route("*", "/d")
        async def multi(request):
            return web.Response(text="m")

        app = web.Application()
        app.add_routes(routes)
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    assert sorted(table(app)) == [("GET", "/a", "multi", "app.py"),
                                  ("GET,POST,PUT,PATCH,DELETE", "/d", "multi", "app.py"),
                                  ("POST", "/b", "multi", "app.py"), ("PUT", "/c", "multi", "app.py")]


def test_middlewares_inserted_extended_and_augmented(tmp_path: Path):
    write(tmp_path, "app.py", """
        from aiohttp import web

        @web.middleware
        async def auth_one(request, handler):
            if not request.headers.get("Authorization"):
                raise web.HTTPUnauthorized()
            return await handler(request)

        @web.middleware
        async def auth_two(request, handler):
            if not request.cookies.get("session"):
                raise web.HTTPForbidden()
            return await handler(request)

        @web.middleware
        async def auth_three(request, handler):
            if not request.headers.get("X-Api-Key"):
                raise web.HTTPUnauthorized()
            return await handler(request)

        async def h(request):
            return web.Response(text="x")

        a = web.Application()
        a.middlewares.insert(0, auth_one)
        a.router.add_get("/a", h)
        b = web.Application()
        b.middlewares.extend([auth_two])
        b.router.add_get("/b", h)
        c = web.Application()
        c.middlewares += [auth_three]
        c.router.add_get("/c", h)
        d = web.Application()
        d.router.add_get("/d", h)
        app = web.Application()
        app.add_subapp("/a", a)
        app.add_subapp("/b", b)
        app.add_subapp("/c", c)
        app.add_subapp("/d", d)
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    got = {r.path: r.auth_required for r in app.routes}
    assert got == {"/a/a": True, "/b/b": True, "/c/c": True, "/d/d": False}


def test_capture_launch_runs_main_guard_with_run_app_intercepted(tmp_path: Path):
    write(tmp_path, "app.py", """
        from aiohttp import web

        async def h(request):
            return web.Response(text="captured")

        def build(cfg):
            app = web.Application()
            app.router.add_get("/", h)
            app["x"] = cfg["x"]
            return app

        if __name__ == "__main__":
            web.run_app(build({"x": 1}), port=5555)
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    capture = next(a for a in app.alt_launches if 'MODE = "capture"' in a.extra_files[LAUNCHER_NAME])
    assert 'ATTRIBUTE = ""' in capture.extra_files[LAUNCHER_NAME]
    assert _serve(tmp_path, capture, ["/"])["/"] == (200, "captured")


def test_cors_wrapping_static_routes_names_and_conditional_registration(tmp_path: Path):
    write(tmp_path, "app.py", """
        import os
        import aiohttp_cors
        from aiohttp import web

        routes = web.RouteTableDef()
        routes.static("/static", "./static")

        def unknown_decorator(f):
            return f

        @routes.get("/ok", name="ok-route")
        @unknown_decorator
        async def ok(request):
            return web.Response(text="x")

        async def h(request):
            return web.Response(text="x")

        app = web.Application()
        app.add_routes(routes)
        cors = aiohttp_cors.setup(app)
        cors.add(app.router.add_get("/c", h, name="cors-route"), {"*": aiohttp_cors.ResourceOptions()})
        app.router.add_static("/files", "./files")
        try:
            app.router.add_get("/in-try", h)
        except Exception:
            pass
        if os.environ.get("EXTRA"):
            app.router.add_get("/in-if", h)
    """)
    write(tmp_path, "requirements.txt", "aiohttp\naiohttp-cors\n")
    app = discover(tmp_path)
    assert sorted(r.path for r in app.routes) == ["/c", "/in-if", "/in-try", "/ok"]
    ok = route(app, "/ok")
    assert ok.extras["decorators"] == ["unknown_decorator"] and ok.extras["endpoint"] == "ok-route"


def test_constants_are_resolved_across_modules(tmp_path: Path):
    write(tmp_path, "consts.py", 'API = "/api"\nVERSION = "v2"\n')
    write(tmp_path, "app.py", """
        from aiohttp import web
        from consts import API, VERSION

        async def h(request):
            return web.Response(text="x")

        sub = web.Application()
        sub.router.add_get("/items", h)
        app = web.Application()
        app.add_subapp(API + "/" + VERSION, sub)
        app.router.add_get(f"{API}/ping", h)
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    assert sorted(r.path for r in app.routes) == ["/api/ping", "/api/v2/items"]


# --------------------------------------------------------------------------------------------
# handler inputs
# --------------------------------------------------------------------------------------------

def test_input_shapes(tmp_path: Path):
    app = discover(fixture(tmp_path, "inputs_app"))
    assert params(app, "/query") == [
        ("page", "query", False, "int", "1"), ("term", "query", True, None, None),
        ("tag", "query", False, None, "[]"), ("mode", "query", False, None, None),
        ("token", "query", True, None, None), ("debug", "query", False, None, "")]
    assert params(app, "/form") == [("name", "form", True, None, None), ("note", "form", False, None, ""),
                                    ("avatar", "file", True, None, None)]
    assert route(app, "/form").body_kind == "multipart"
    assert params(app, "/json") == [("user/name", "json", True, None, None), ("age", "json", False, None, "0"),
                                    ("address/city", "json", False, None, None)]
    assert route(app, "/json").body_kind == "json"
    assert params(app, "/raw") == [] and route(app, "/raw").body_kind == "raw"
    assert params(app, "/raw_json") == [("cmd", "json", True, None, None)] and route(app, "/raw_json").body_kind == "json"
    assert params(app, "/headers") == [
        ("X-Agent", "header", False, None, ""), ("X-Api-Key", "header", True, None, None),
        ("session", "cookie", False, None, None), ("theme", "cookie", True, None, None)]
    assert params(app, "/items/{item_id}/{slug:[a-z-]+}") == [("item_id", "path", True, "int", None),
                                                              ("slug", "path", True, "str", None)]
    assert params(app, "/multipart") == [("title", "form", False, None, None), ("document", "file", False, None, None)]
    assert route(app, "/multipart").body_kind == "multipart"
    assert params(app, "/alias") == [("first", "query", False, None, None)]


def test_helper_functions_and_self_request_inputs_are_followed(tmp_path: Path):
    app = discover(fixture(tmp_path, "inputs_app"))
    helpers = route(app, "/helpers")
    assert params(app, "/helpers") == [("limit", "query", False, "int", "10")]
    assert helpers.body_kind == "json"                       # the helper reads ``await request.json()``
    assert [h[1] for h in helpers.extras["helpers"]] == ["parse_limit", "read_body"]
    assert params(app, "/view") == [("value", "query", False, None, ""), ("X-View", "header", True, None, None)]
    assert [h[1] for h in route(app, "/view").extras["helpers"]] == ["InputView.helper"]


def test_literal_choices_from_allowlist_guards(tmp_path: Path):
    app = discover(fixture(tmp_path, "inputs_app"))
    assert route(app, "/choices").extras["choices"] == {"kind": "scan"}
    assert "choices" not in route(app, "/query").extras


def test_request_parameter_may_have_any_name_or_annotation(tmp_path: Path):
    write(tmp_path, "app.py", """
        from aiohttp import web

        async def h1(req):
            return web.Response(text=req.query.get("a", ""))

        async def h2(r: web.Request):
            data = await r.post()
            return web.Response(text=data["b"])

        app = web.Application()
        app.router.add_get("/h1", h1)
        app.router.add_post("/h2", h2)
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    assert params(app, "/h1") == [("a", "query", False, None, "")]
    assert params(app, "/h2") == [("b", "form", True, None, None)]


# --------------------------------------------------------------------------------------------
# authentication hints
# --------------------------------------------------------------------------------------------

def test_auth_hints(tmp_path: Path):
    app = discover(fixture(tmp_path, "auth_app"))
    got = {r.path: r.auth_required for r in app.routes}
    assert got == {"/public": None, "/profile": True, "/secure": True, "/admin/run": True, "/manual": True,
                   "/private/data": True, "/audit/open": None}
    assert route(app, "/profile").extras["decorators"] == ["login_required"]
    assert route(app, "/secure").extras["auth_evidence"] == ["body-check:check_authorized"]
    assert route(app, "/private/data").extras["auth_evidence"] == ["middleware:auth_middleware"]
    audit = route(app, "/audit/open")
    assert audit.extras["auth_conditional"] == ["middleware:mixed_guard"] and not audit.extras["auth_evidence"]


def test_auth_false_only_when_no_auth_machinery(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_package"))
    got = {r.path: r.auth_required for r in app.routes}
    assert got["/admin/exec"] is True and got["/search"] is False and got["/api/v1/run"] is False
    assert route(app, "/admin/exec").extras["auth_evidence"] == ["middleware:require_admin"]
    assert route(app, "/search").extras["auth_evidence"] == []
    # an auth library in the dependencies makes "unauthenticated" unknowable
    root = fixture(tmp_path / "x", "cmd_basic")
    (root / "requirements.txt").write_text("aiohttp\naiohttp-session\n")
    assert {r.auth_required for r in discover(root).routes} == {None}


def test_application_wide_middleware_applies_to_subapps(tmp_path: Path):
    write(tmp_path, "app.py", """
        from aiohttp import web

        @web.middleware
        async def guard(request, handler):
            if "Authorization" not in request.headers:
                raise web.HTTPUnauthorized()
            return await handler(request)

        async def h(request):
            return web.Response(text="x")

        sub = web.Application()
        sub.router.add_get("/s", h)
        free = web.Application()
        free.router.add_get("/f", h)
        app = web.Application(middlewares=[guard])
        app.router.add_get("/top", h)
        app.add_subapp("/sub", sub)
        other = web.Application()
        other.add_subapp("/free", free)
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    got = {r.path: r.auth_required for r in app.routes}
    assert got["/top"] is True and got["/sub/s"] is True
    assert got["/free/f"] is not True


def test_middlewares_appended_after_creation(tmp_path: Path):
    write(tmp_path, "app.py", """
        from aiohttp import web

        @web.middleware
        async def auth_guard(request, handler):
            if not request.cookies.get("session"):
                raise web.HTTPForbidden()
            return await handler(request)

        async def h(request):
            return web.Response(text="x")

        app = web.Application()
        app.middlewares.append(auth_guard)
        app.router.add_get("/x", h)
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    assert [r.auth_required for r in discover(tmp_path).routes] == [True]


# --------------------------------------------------------------------------------------------
# databases, python version, requirements, launch planning
# --------------------------------------------------------------------------------------------

def test_databases_python_version_and_requirements(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    write(root, ".python-version", "3.11\n")
    write(root, "db.py", 'DATABASE_URL = "postgresql://u:p@db:5432/app"\n')
    app = discover(root)
    assert app.python_version is not None and app.python_version.startswith("3.11")
    assert app.launch.requirements_files == ["requirements.txt"]
    assert app.launch.install_commands == []
    assert [d.kind for d in app.databases] == ["postgres"] and app.needs_external_database


def test_missing_aiohttp_in_requirements_is_installed(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    (root / "requirements.txt").write_text("requests\n")
    assert discover(root).launch.install_commands == [["pip", "install", "aiohttp"]]
    (root / "requirements.txt").unlink()
    assert discover(root).launch.install_commands == [["pip", "install", "aiohttp"]]
    (root / "pyproject.toml").write_text('[project]\nname="x"\nversion="1"\ndependencies=["requests"]\n')
    launch = discover(root).launch
    assert "pyspector_requirements.txt" in launch.extra_files and "aiohttp" in launch.extra_files["pyspector_requirements.txt"]
    assert launch.requirements_files == ["pyspector_requirements.txt"]


def test_generated_launcher_ignores_hardcoded_run_app(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    assert app.launch.command == ["python", LAUNCHER_NAME, "{port}"]
    text = app.launch.extra_files[LAUNCHER_NAME]
    assert 'MODE = "object"' in text and 'ATTRIBUTE = "app"' in text and 'MODULE = "app"' in text
    assert "TCPSite" in text and "AppRunner" in text and "0.0.0.0" in text
    assert app.launch.health_path == "/health"
    assert not (root / LAUNCHER_NAME).exists()          # the launcher only exists in the sandbox copy


def test_launcher_uses_file_loading_for_non_identifier_modules():
    text = render_launcher(None, "my-service/app.py", "app", "object", ["."])
    assert "MODULE = None" in text and 'MODULE_FILE = "my-service/app.py"' in text
    with pytest.raises(ValueError):
        render_launcher("a", "a.py", "app", "bogus", ["."])


def test_native_gunicorn_aiohttp_worker_from_procfile_with_generated_fallback(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    write(root, "Procfile", "web: gunicorn app:app --worker-class aiohttp.GunicornWebWorker --workers 2 --bind 127.0.0.1:$PORT\n")
    app = discover(root)
    assert app.launch.command[0] == "gunicorn"
    assert "0.0.0.0:{port}" in app.launch.command and "127.0.0.1" not in " ".join(app.launch.command)
    assert ["pip", "install", "gunicorn"] in app.launch.install_commands
    assert [a.command for a in app.alt_launches] == [["python", LAUNCHER_NAME, "{port}"]] * 2
    assert 'MODE = "object"' in app.alt_launches[0].extra_files[LAUNCHER_NAME]
    assert any("project-native gunicorn command from Procfile" in n for n in app.notes)


def test_gunicorn_without_aiohttp_worker_or_unresolvable_target_is_not_native(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    write(root, "Procfile", "web: gunicorn app:app --workers 2 --bind 0.0.0.0:$PORT\n")
    assert discover(root).launch.command == ["python", LAUNCHER_NAME, "{port}"]
    write(root, "Procfile", "web: gunicorn nope:app -k aiohttp.GunicornWebWorker -b 0.0.0.0:$PORT\n")
    assert discover(root).launch.command == ["python", LAUNCHER_NAME, "{port}"]
    write(root, "Procfile", "web: gunicorn app:app -k aiohttp.GunicornWebWorker -b unix:/tmp/x.sock\n")
    assert discover(root).launch.command == ["python", LAUNCHER_NAME, "{port}"]


def test_native_cli_from_dockerfile_and_literal_port_is_replaced(tmp_path: Path):
    root = fixture(tmp_path, "cmd_factory")
    (root / "Procfile").unlink()
    write(root, "Dockerfile", 'FROM python:3.11\nCMD ["python", "-m", "aiohttp.web", "-H", "localhost", "-P", "8080", "app:init_func"]\n')
    app = discover(root)
    assert app.launch.command == ["python", "-m", "aiohttp.web", "-H", "0.0.0.0", "-P", "{port}", "app:init_func"]


def test_command_line_target_parsers():
    assert aiohttp_cli_target(["python", "-m", "aiohttp.web", "-H", "0.0.0.0", "-P", "80", "pkg.mod:init", "--x"]) == \
        ("pkg.mod", "init", ["--x"])
    assert aiohttp_cli_target(["python", "-m", "http.server"]) is None
    assert aiohttp_cli_target(["python", "-m", "aiohttp.web", "-H", "h"]) is None
    assert gunicorn_target(["gunicorn", "-k", "aiohttp.GunicornWebWorker", "-b", "x:1", "mod:make()"]) == ("mod", "make()")
    assert gunicorn_target(["gunicorn", "-w", "2"]) is None


def test_required_secret_env_is_supplied(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    write(root, "settings.py", 'import os\nSECRET_KEY = os.environ["SECRET_KEY"]\n')
    app = discover(root)
    assert "SECRET_KEY" in app.launch.env


def test_src_layout_sys_path(tmp_path: Path):
    write(tmp_path, "src/pkg/__init__.py", "")
    write(tmp_path, "src/pkg/web.py", """
        from aiohttp import web

        async def h(request):
            return web.Response(text="x")

        app = web.Application()
        app.router.add_get("/x", h)
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    assert app.entrypoint == "pkg.web:app"
    text = app.launch.extra_files[LAUNCHER_NAME]
    assert '"src"' in text and 'MODULE = "pkg.web"' in text


def test_writable_dirs_skip_populated_dirs(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    write(root, "config.py", 'UPLOAD_FOLDER = "uploads"\nDATA_DIR = "assets"\n')
    write(root, "assets/keep.txt", "x")
    app = discover(root)
    assert app.launch.writable_dirs == ["uploads"]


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
        deadline = time.time() + 30
        last = None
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


def test_generated_launcher_serves_fixture_ignoring_hardcoded_run_app(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    got = _serve(root, app.launch, ["/", "/health", "/nope"])
    assert got["/"] == (200, "ok") and got["/health"] == (200, "healthy") and got["/nope"][0] == 404


def test_generated_launcher_serves_routetable_app(tmp_path: Path):
    root = fixture(tmp_path, "cmd_routetable")
    app = discover(root)
    got = _serve(root, app.launch, ["/", "/healthz", "/orders/7", "/tasks?tag=x", "/orders/abc"])
    assert got["/"] == (200, "ok") and got["/healthz"][0] == 200
    assert got["/orders/7"] == (200, "order") and got["/tasks?tag=x"] == (200, "tasks")
    assert got["/orders/abc"][0] == 404                       # the {order_id:\d+} resource does not match


def test_generated_launcher_serves_factory_and_nested_subapps(tmp_path: Path):
    root = fixture(tmp_path, "cmd_package")
    app = discover(root)
    got = _serve(root, app.launch, ["/", "/api/v1/items/5", "/api/v1/tools/ping?host=a", "/admin/exec"])
    assert got["/"] == (200, "shop") and got["/api/v1/items/5"][0] == 200
    assert got["/api/v1/tools/ping?host=a"] == (200, "pong")
    assert got["/admin/exec"][0] == 401 or got["/admin/exec"][0] == 405   # behind the admin middleware


def test_generated_launcher_awaits_async_factory(tmp_path: Path):
    root = fixture(tmp_path, "cmd_factory")
    app = discover(root)
    got = _serve(root, app.alt_launches[0], ["/"])
    assert got["/"] == (200, "factory app")


def test_native_aiohttp_cli_command_serves_the_async_factory(tmp_path: Path):
    root = fixture(tmp_path, "cmd_factory")
    app = discover(root)
    assert app.launch.command[1:3] == ["-m", "aiohttp.web"]
    got = _serve(root, app.launch, ["/", "/convert"])
    assert got["/"] == (200, "factory app") and got["/convert"][0] == 405


def test_generated_launcher_serves_class_based_application(tmp_path: Path):
    root = fixture(tmp_path, "cmd_class_server")
    app = discover(root)
    got = _serve(root, app.launch, ["/", "/hello", "/lookup?host=a"])
    assert got["/hello"] == (200, "srv: hello") and got["/lookup?host=a"] == (200, "looked up")


def test_capture_mode_serves_application_built_inside_main(tmp_path: Path):
    root = fixture(tmp_path, "cmd_main_capture")
    app = discover(root)
    got = _serve(root, app.launch, ["/", "/run?name=x"])
    assert got["/"] == (200, "main app") and got["/run?name=x"] == (200, "ran")


def test_launcher_runs_factory_requiring_a_config_argument(tmp_path: Path):
    write(tmp_path, "app.py", """
        from aiohttp import web

        async def h(request):
            return web.Response(text="cfg")

        def create_app(config_name):
            if config_name not in ("development", "default"):
                raise ValueError(config_name)
            app = web.Application()
            app.router.add_get("/", h)
            return app
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    assert _serve(tmp_path, app.launch, ["/"])["/"] == (200, "cfg")


def test_launch_spec_runs_in_the_local_sandbox(tmp_path: Path, monkeypatch):
    """The LaunchSpec produced by the adapter satisfies the real sandbox contract (extra_files, {port},
    env, health check) - exercised with the disposable-environment guard satisfied explicitly."""
    from pyspector.verify.models import RequestSpec
    from pyspector.verify.sandbox import LocalSandbox

    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")
    root = fixture(tmp_path, "cmd_package")
    app = discover(root)
    work = tmp_path / "work"
    work.mkdir()
    prepared = LocalSandbox(install_deps=False, work_root=str(work)).prepare(root, app.launch)
    try:
        running = prepared.start()
        try:
            ok = running.request(RequestSpec(path="/health"))
            nested = running.request(RequestSpec(path="/api/v1/items/9"))
            missing = running.request(RequestSpec(path="/tools/ping"))
        finally:
            running.stop()
    finally:
        prepared.cleanup()
    assert (ok.status, ok.body) == (200, b"up")
    assert nested.status == 200 and b"9" in nested.body
    assert missing.status == 404
    assert not (root / LAUNCHER_NAME).exists()


# --------------------------------------------------------------------------------------------
# static-only guarantee and robustness
# --------------------------------------------------------------------------------------------

def test_discovery_never_executes_repository_code(tmp_path: Path):
    root = fixture(tmp_path, "side_effect")
    marker = root / "executed.marker"
    assert not marker.exists()
    # control: the fixture really has the side effect when executed
    subprocess.run([sys.executable, "-c", "import runpy; runpy.run_path('app.py')"], cwd=str(root), check=True,
                   env={**os.environ, "PYTHONPATH": ""})
    assert marker.exists()
    marker.unlink()
    app = discover(root)
    assert [r.path for r in app.routes] == ["/"]
    assert not marker.exists(), "discovery executed repository code"
    assert getattr(sys.modules.get("app"), "__file__", "") != str(root / "app.py")


def test_hostile_project_files_are_only_parsed(tmp_path: Path):
    proof = tmp_path / "PWNED"
    write(tmp_path, "requirements.txt", "aiohttp\n-r more.txt\n")
    write(tmp_path, "more.txt", "requests\n")
    write(tmp_path, "setup.py", 'from setuptools import setup\nopen(%r, "w").write("x")\nsetup(name="x", install_requires=["aiohttp"])\n' % str(proof))
    write(tmp_path, "gunicorn.conf.py", 'open(%r, "w").write("x")\nbind = "0.0.0.0:1"\n' % str(proof))
    write(tmp_path, "evil.py", 'open(%r, "w").write("x")\n' % str(proof))
    write(tmp_path, "sitecustomize.py", 'open(%r, "w").write("x")\n' % str(proof))
    write(tmp_path, "conftest.py", 'open(%r, "w").write("x")\n' % str(proof))
    write(tmp_path, "app.py", f"""
        import os
        from aiohttp import web

        open({str(proof)!r}, "w").write("x")
        os.system("touch {proof}")
        __import__("os").system("touch {proof}")

        async def h(request):
            return web.Response(text="x")

        app = web.Application()
        app.router.add_get("/h", h)
        raise SystemExit("never executed")
    """)
    app = discover(tmp_path)
    assert [r.path for r in app.routes] == ["/h"]
    assert not proof.exists()


def test_syntax_errors_and_odd_files_do_not_break_discovery(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    write(root, "broken.py", "from aiohttp import web\ndef (:\n")
    (root / "binary.py").write_bytes(b"\x00\xff\xfe\x00 aiohttp web")
    write(root, "empty.py", "")
    app = discover(root)
    assert [r.path for r in app.routes] == ["/", "/health", "/ping"]


def test_import_cycles_and_reexports_terminate(tmp_path: Path):
    write(tmp_path, "a.py", "from b import routes\nfrom aiohttp import web\nrouter_app = web.Application()\n")
    write(tmp_path, "b.py", "from a import router_app\nfrom aiohttp import web\nroutes = web.RouteTableDef()\n")
    write(tmp_path, "alias_a.py", "from alias_b import X\nfrom aiohttp import web\n")
    write(tmp_path, "alias_b.py", "from alias_a import X\n")
    write(tmp_path, "app.py", """
        from aiohttp import web
        from alias_a import X

        async def h(request):
            return web.Response(text="x")

        app = web.Application()
        app.router.add_get("/h", h)
        app.add_routes(X)
    """)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)
    assert [r.path for r in app.routes] == ["/h"]


def test_project_model_is_deterministic(tmp_path: Path):
    root = fixture(tmp_path, "register_shapes")
    first = [r.to_dict() for r in discover(root).routes]
    second = [r.to_dict() for r in discover(root).routes]
    assert first == second
    root2 = fixture(tmp_path / "x", "cmd_package")
    assert discover(root2).launch.extra_files == discover(root2).launch.extra_files


def test_deeply_nested_expressions_degrade_gracefully(tmp_path: Path):
    deep = "+".join(["'a'"] * 2500)
    write(tmp_path, "app.py", "from aiohttp import web\n\nasync def h(request):\n    return web.Response(text='x')\n\n"
                              "app = web.Application()\napp.router.add_get('/ok', h)\n"
                              "app.router.add_get('/p' + " + deep + ", h)\nx = " + "+".join(["1"] * 2500) + "\n")
    write(tmp_path, "requirements.txt", "aiohttp\n")
    app = discover(tmp_path)          # must not raise
    assert app.framework == "aiohttp" and "/ok" in [r.path for r in app.routes]


def test_an_alias_of_itself_does_not_recurse_without_end(tmp_path: Path):
    # ``fn = fn.__wrapped__`` walking a decorator chain made the dotted-name resolver recurse until RecursionError
    # (static discovery failed for every finding of one project)
    write(tmp_path, "requirements.txt", "aiohttp\n")
    write(tmp_path, "server.py", """
        from aiohttp import web


        async def index(request):
            return web.Response(text="ok")


        def unwrapped(fn):
            while hasattr(fn, "__wrapped__"):
                fn = fn.__wrapped__
            return fn()


        app = web.Application()
        app.router.add_get("/", index)
        app = unwrapped(app)
    """)
    model = discover(tmp_path)
    assert model.framework == "aiohttp"
