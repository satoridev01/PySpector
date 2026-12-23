"""The Odoo adapter on a repository of addons (no Odoo source tree): the series its manifests' ``version`` declares and
the official image it names, the launch on the image's own Odoo, the routes its controllers declare, the route of a
finding's handler, the requests of ``http`` and ``jsonrpc`` routes, the attacker a signed-in route is called by, and
the reproduction (no sandbox, no Odoo needed).  The repository and its addons are invented; the forms of the
manifests and the routes are those of the addon repositories of an online run."""
from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from pyspector.findings.model import (EntryContext, FindingDescriptor, Location, OdooRouteContext, RouteContext,
                                      SinkInfo, SourceInfo, TraceStep)
from pyspector.verify.adapters.base import Detection
from pyspector.verify.adapters.environment import declared_environment
from pyspector.verify.adapters.odoo import ADAPTER, controller_reproduction, controller_routes, login, scan_tree
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleSpec, RequestSpec, SinkTarget
from tests.unit.test_verify_adapter_odoo import FakeOdoo, answer

CONTROLLER = """
    import subprocess

    from odoo import http
    from odoo.http import request


    class ExampleController(http.Controller):

        @http.route('/example/run', type='http', auth='public', methods=['POST'], csrf=False)
        def run(self, **kw):
            subprocess.call(kw.get('cmd'), shell=True)
            return "ok"

        @http.route(['/example/read', '/example/read/<int:item_id>'], type='jsonrpc', auth='user')
        def read(self, path=None, item_id=None, **kwargs):
            return open(path).read()

        @http.route('/example/raw', type='http', auth='none', methods=['POST'], csrf=False)
        def raw(self):
            data = request.get_json_data()
            subprocess.call(data['cmd'], shell=True)
            return "ok"
"""


def repository(tmp_path: Path, versions: Optional[Dict[str, str]] = None) -> Path:
    """Two addons at the root of the repository: ``example_addon`` (with the controller) and ``example_extra``, which
    depends on it."""
    versions = versions or {"example_addon": "19.0.1.0.0", "example_extra": "19.0.3.2"}
    depends = {"example_addon": ["web"], "example_extra": ["example_addon", "mail"]}
    for name, version in versions.items():
        (tmp_path / name).mkdir()
        (tmp_path / name / "__init__.py").write_text("from . import controllers\n" if name == "example_addon" else "")
        (tmp_path / name / "__manifest__.py").write_text(
            "{\n    'name': %r,\n    'version': %r,\n    'depends': %r,\n}\n" % (name, version, depends[name]))
    controllers = tmp_path / "example_addon" / "controllers"
    controllers.mkdir()
    (controllers / "__init__.py").write_text("from . import main\n")
    (controllers / "main.py").write_text(textwrap.dedent(CONTROLLER).lstrip("\n"))
    (tmp_path / "README.md").write_text("addons\n")
    return tmp_path


def served(tmp_path: Path, entry: Optional[str] = "example_addon"):
    root = repository(tmp_path)
    return ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry=entry))


def descriptor(handler: str, path: str, kind: str, name: str, route_type: str = "http", auth: str = "public",
               methods: Optional[List[str]] = None) -> FindingDescriptor:
    file = "example_addon/controllers/main.py"
    return FindingDescriptor(
        finding_id="pys1-0dd00dd00dd00dd1", fingerprint="f", rule_id="PY102", family="command-injection",
        sink_family="subprocess", classification="causal", verifier="command", file_path=file, line_number=10,
        sink=SinkInfo(call="subprocess.call", location=Location(file=file, line=10)),
        source=SourceInfo(expression=name, kind=kind, name=name, location=Location(file=file, line=9)),
        trace=[TraceStep(kind="source", location=Location(file=file, line=9), function=handler)],
        entry=EntryContext(framework="odoo",
                           route=RouteContext(path=path, methods=methods or [], handler=handler.split(".")[-1],
                                              handler_qualname=handler, location=Location(file=file, line=9)),
                           odoo_route=OdooRouteContext(route_type=route_type, auth=auth, paths=[path])))


def test_a_repository_of_addons_is_detected_with_the_series_its_manifests_declare(tmp_path):
    root = repository(tmp_path)
    tree = scan_tree(root)
    assert tree is not None and tree.kind == "addons" and tree.addons_dirs == ["."]
    assert sorted(tree.addons) == ["example_addon", "example_extra"]
    # five numbers (the series, then the module's own three) and four (two of the module's): both start with it
    assert {name: info.series for name, info in tree.addons.items()} == {"example_addon": "19.0", "example_extra": "19.0"}
    assert tree.series == "19.0"
    found = ADAPTER.detect(root)
    assert found is not None and "a repository of 2 Odoo addons" in found.evidence[0] and "19.0" in found.evidence[0]


def test_the_official_image_of_the_series_its_manifests_declare_is_the_runtime(tmp_path):
    root = repository(tmp_path)
    runtime = declared_environment(root, ".").runtime
    assert runtime.image == "odoo:19.0"
    assert runtime.declared.kind == "odoo-manifest" and runtime.declared.source == "example_addon/__manifest__.py:3"


def test_a_module_version_without_its_series_declares_none_and_nothing_can_start(tmp_path):
    root = repository(tmp_path, {"example_addon": "1.0", "example_extra": "2.0.0"})
    tree = scan_tree(root)
    assert tree.series is None and all(info.series is None for info in tree.addons.values())
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9))
    assert app.unlaunchable and "declares no Odoo series" in app.unlaunchable


def _marketplace_metadata(root: Path, series: str = "20.0", module: str = "example_addon") -> None:
    (root / ".pyspector-odoo-source.json").write_text(json.dumps({
        "source_kind": "odoo_apps", "series": series,
        "technical_name": module,
        "listing_url": "https://apps.odoo.com/apps/modules/%s/%s" % (series, module),
        "sha256": "a" * 64,
    }))


def test_an_apps_listing_supplies_only_a_missing_manifest_series_and_selects_its_module(tmp_path):
    root = repository(tmp_path, {"example_addon": "1.0", "example_extra": "2.0.0"})
    _marketplace_metadata(root)
    tree = scan_tree(root)
    assert tree is not None and tree.addons["example_addon"].series == "20.0"
    assert tree.addons["example_extra"].series is None
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9))
    assert app.entry == "example_addon" and app.unlaunchable is None
    runtime = declared_environment(root, ".").runtime
    assert runtime.image == "odoo:20.0"
    assert runtime.declared.source == ".pyspector-odoo-source.json:1"


def test_an_apps_listing_conflicting_with_the_manifest_is_unlaunchable(tmp_path):
    root = repository(tmp_path)
    _marketplace_metadata(root)
    tree = scan_tree(root)
    assert tree is not None and tree.addons["example_addon"].series == "19.0"
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9))
    assert "manifest declares series 19.0" in str(app.unlaunchable)


def test_invalid_apps_source_metadata_cannot_supply_a_series(tmp_path):
    root = repository(tmp_path, {"example_addon": "1.0", "example_extra": "2.0.0"})
    _marketplace_metadata(root)
    data = json.loads((root / ".pyspector-odoo-source.json").read_text())
    data["listing_url"] = "https://example.com/apps/modules/20.0/example_addon"
    (root / ".pyspector-odoo-source.json").write_text(json.dumps(data))
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9))
    assert "invalid Odoo Apps source metadata" in str(app.unlaunchable)


def test_a_pathless_route_override_inherits_the_route_of_a_scanned_dependency(tmp_path):
    root = repository(tmp_path)
    base = root / "example_addon" / "controllers" / "main.py"
    base.write_text(base.read_text() + "\nclass BaseController(http.Controller):\n"
                    "    @http.route(route='/example/inherited', type='http', auth='public', methods=['POST'], csrf=False)\n"
                    "    def submit(self, value):\n        return value\n")
    extra = root / "example_extra" / "controllers"
    extra.mkdir()
    (extra / "__init__.py").write_text("from . import main\n")
    (extra / "main.py").write_text(
        "from odoo import http\n"
        "from odoo.addons.example_addon.controllers.main import BaseController\n"
        "class Extension(BaseController):\n"
        "    @http.route(auth='user')\n"
        "    def submit(self, value):\n        return value\n")
    routes = controller_routes(root, scan_tree(root).addons["example_extra"])
    assert len(routes) == 1
    route = routes[0]
    assert route.path == "/example/inherited" and route.methods == ["POST"]
    assert route.extras["odoo_inherited_path"] is True and route.extras["odoo_csrf"] is False
    assert route.extras["odoo_auth"] == "user" and route.handler_qualname == "Extension.submit"


def test_a_protected_http_post_fetches_a_fresh_odoo_token_in_its_proof_and_reproduction(tmp_path):
    root = repository(tmp_path)
    controller = root / "example_addon" / "controllers" / "main.py"
    controller.write_text(controller.read_text() + "\nclass Protected(http.Controller):\n"
                          "    @http.route('/example/protected', type='http', auth='public', methods=['POST'])\n"
                          "    def submit(self, **kw):\n        return kw.get('value')\n")
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_addon"))
    route = next(r for r in app.routes if r.path == "/example/protected")
    assert route.extras["odoo_csrf"] is True
    found = descriptor("Protected.submit", "/example/protected", "http-form", "value", methods=["POST"])
    request = ADAPTER.build_request(app, route, found, "attack", "form")
    assert request.method == "POST" and request.csrf_page == "/web/login"
    assert request.form == {"value": ["attack"]}
    request.form["csrf_token"] = ["sandbox-bound-token"]
    plan = ExploitPlan(plan_id="p", finding_id="f", family="command-injection", verifier="command", framework="odoo",
                       sink=SinkTarget(sink_id="s", file="example_addon/controllers/main.py", line=1, call="open"),
                       request=request, controls=[ControlSpec(name="negative", kind="negative", request=RequestSpec(
                           method="POST", path="/example/protected", form={"value": ["control"],
                                                                           "csrf_token": ["sandbox-bound-token"]}))],
                       oracle=OracleSpec(kind="canary-file"))
    script = controller_reproduction("http://localhost:8069", plan)
    assert "CSRF_TOKEN=$(curl" in script and 'csrf_token="$CSRF_TOKEN"' in script
    assert "sandbox-bound-token" not in script and script.count('csrf_token="$CSRF_TOKEN"') == 2


@pytest.mark.parametrize("body_kind", ["form", "json", "raw"])
def test_a_csrf_reproduction_sends_the_fresh_token_and_cookie_for_both_requests(tmp_path, body_kind):
    import shutil
    import subprocess
    import threading
    import urllib.parse
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    if shutil.which("curl") is None:
        pytest.skip("curl is unavailable")
    token, cookie = "token-from-this-server-123", "session-from-this-server"
    received = []

    class Server(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            assert self.path == "/web/login"
            body = ('<input type="hidden" name="csrf_token" value="%s">' % token).encode()
            self.send_response(200)
            self.send_header("Set-Cookie", "session_id=%s; Path=/" % cookie)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            if body_kind == "form":
                sent = urllib.parse.parse_qs(body.decode()).get("csrf_token")
            elif body_kind == "json":
                assert json.loads(body) in ({"value": "attack"}, {"value": "control"})
                sent = query.get("csrf_token")
            else:
                sent = query.get("csrf_token")
            received.append((self.path, self.headers.get("Cookie"), sent))
            self.send_response(200 if sent == [token] else 403)
            self.end_headers()

    def request(value):
        options = ({"form": {"value": [value]}} if body_kind == "form" else
                   {"json": {"value": value}} if body_kind == "json" else {"body": value})
        return RequestSpec(method="POST", path="/protected", csrf_page="/web/login", **options)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Server)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        plan = ExploitPlan(plan_id="p", finding_id="f", family="command-injection", verifier="command",
                           framework="odoo", sink=SinkTarget(sink_id="s", file="app.py", line=1, call="open"),
                           request=request("attack"), controls=[ControlSpec(name="negative", kind="negative",
                                                                              request=request("control"))],
                           oracle=OracleSpec(kind="canary-file"))
        script = controller_reproduction("http://127.0.0.1:%d" % server.server_port, plan)
        completed = subprocess.run(["sh", "-e", "-c", script], cwd=tmp_path, capture_output=True, text=True,
                                   timeout=10)
        assert completed.returncode == 0, completed.stderr
        assert len(received) == 2
        assert all(cookie in (sent_cookie or "") and sent_token == [token]
                   for _path, sent_cookie, sent_token in received)
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def test_the_addons_of_one_branch_run_on_the_series_each_one_declares(tmp_path):
    """An online run's repository: five addons of one branch declare 19.0 and three 20.0. The sandbox of a finding
    runs on the series of its own addon."""
    from pyspector.verify.adapters.environment import apply_declared_environment

    root = repository(tmp_path, {"example_addon": "19.0.1.0.0", "example_extra": "20.0.1.0.0"})
    assert scan_tree(root).series is None
    for entry, image in (("example_addon", "odoo:19.0"), ("example_extra", "odoo:20.0")):
        app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry=entry))
        assert app.unlaunchable is None
        apply_declared_environment(app, root)
        assert app.launch.base_image == image
        assert declared_environment(root, ".", entry=entry).runtime.image == image


def test_the_images_own_odoo_serves_the_whole_repository_with_nothing_hidden(tmp_path):
    app = served(tmp_path)
    script = app.launch.command[-1]
    init, serve = script.split(" && exec ")
    assert init.startswith("odoo --addons-path=. ") and "-d pyspector -i example_addon --stop-after-init" in init
    assert serve.startswith("odoo --addons-path=. ") and "--db-filter=" in serve
    assert app.launch.hidden_dirs == [] and app.runtime_dependencies
    assert app.unlaunchable is None


def test_the_routes_of_the_controllers_take_what_their_decorators_declare(tmp_path):
    app = served(tmp_path)
    routes = {r.path: r for r in app.routes}
    assert sorted(routes) == ["/example/raw", "/example/read", "/example/read/<int:item_id>", "/example/run"]
    run = routes["/example/run"]
    assert (run.methods, run.body_kind, run.auth_required, run.handler_qualname) == (
        ["POST"], "form", False, "ExampleController.run")
    assert [(p.name, p.location, p.required) for p in run.params] == [("cmd", "form", False)]
    assert run.extras["odoo_csrf"] is False and run.extras["odoo_kwarg"] == "kw"
    read = routes["/example/read/<int:item_id>"]
    assert (read.extras["odoo_route_type"], read.extras["odoo_auth"], read.auth_required) == ("jsonrpc", "user", True)
    assert [(p.name, p.location) for p in read.params] == [("path", "json"), ("item_id", "path")]


def test_the_route_of_a_finding_is_the_one_its_handler_serves(tmp_path):
    app = served(tmp_path)
    route = ADAPTER.resolve_route(app, descriptor("ExampleController.run", "/example/run", "http-form", "cmd"))
    assert route is not None and route.path == "/example/run"
    route = ADAPTER.resolve_route(app, descriptor("ExampleController.read", "/example/read", "http-json", "path",
                                                  route_type="jsonrpc", auth="user"))
    assert route is not None and route.path == "/example/read"


def test_an_http_route_takes_the_value_in_its_form_and_a_jsonrpc_route_in_its_params(tmp_path):
    app = served(tmp_path)
    run = descriptor("ExampleController.run", "/example/run", "http-form", "cmd", methods=["POST"])
    route = ADAPTER.resolve_route(app, run)
    assert ADAPTER.variants(app, route, run) == ["form"]
    spec = ADAPTER.build_request(app, route, run, "id", "form")
    assert (spec.method, spec.path, spec.form) == ("POST", "/example/run", {"cmd": ["id"]})
    read = descriptor("ExampleController.read", "/example/read", "http-json", "path", route_type="jsonrpc", auth="user")
    route = ADAPTER.resolve_route(app, read)
    assert ADAPTER.variants(app, route, read) == ["json"]
    spec = ADAPTER.build_request(app, route, read, "/etc/passwd", "json")
    assert (spec.method, spec.path) == ("POST", "/example/read")
    assert spec.json == {"jsonrpc": "2.0", "method": "call", "params": {"path": "/etc/passwd"}, "id": 1}
    raw = descriptor("ExampleController.raw", "/example/raw", "http-json", "cmd", auth="none", methods=["POST"])
    route = ADAPTER.resolve_route(app, raw)
    assert ADAPTER.variants(app, route, raw) == ["json"]
    spec = ADAPTER.build_request(app, route, raw, "id", "json")
    assert (spec.method, spec.json) == ("POST", {"cmd": "id"})


class FakeAddons(FakeOdoo):
    """The fake JSON-RPC server, with the module registry of a database that got the addon installed."""

    def call(self, uid: Optional[int], model: str, method: str, args: List[Any], kwargs: Dict[str, Any]) -> Any:
        if model == "ir.module.module" and method == "search_read":
            return [{"state": "installed"}] if args[0][0][2] == "example_addon" else []
        return super().call(uid, model, method, args, kwargs)


class Running:
    def __init__(self, server: FakeOdoo) -> None:
        self.server = server

    def request(self, spec: RequestSpec) -> Any:
        return self.server.request(spec)


def test_a_signed_in_route_is_called_by_the_attacker_the_administrator_creates(tmp_path):
    app = served(tmp_path)
    server = FakeAddons()
    assert ADAPTER.align_running(app, Running(server)) == 2          # the two paths of the user route
    assert "odoo: example_addon is installed" in app.notes
    read = next(r for r in app.routes if r.path == "/example/read")
    steps = ADAPTER.setup_requests(app, read, descriptor("ExampleController.read", "/example/read", "http-json",
                                                         "path", route_type="jsonrpc", auth="user"))
    assert [s.path for s in steps] == ["/web/session/authenticate", "/web/dataset/call_kw/res.users/create",
                                       "/web/session/authenticate"]
    assert steps[0].json["params"]["login"] == "admin"
    created = steps[1].json["params"]["args"][0]
    assert created["login"] == steps[2].json["params"]["login"] and created["group_ids"] == [[6, 0, [1]]]
    # a public route needs no account
    run = next(r for r in app.routes if r.path == "/example/run")
    assert ADAPTER.setup_requests(app, run, descriptor("ExampleController.run", "/example/run", "http-form",
                                                       "cmd")) == []


def test_a_controller_plan_is_reproduced_with_the_attackers_session_and_its_requests_as_sent():
    request = RequestSpec(method="POST", path="/example/read", headers={"Content-Type": "application/json"},
                          json={"jsonrpc": "2.0", "method": "call", "params": {"path": "/etc/passwd"}, "id": 1},
                          cookies={"session_id": "sandbox-session"})
    control = RequestSpec(method="POST", path="/example/read", json={"jsonrpc": "2.0", "method": "call",
                                                                     "params": {"path": "benign"}, "id": 1})
    plan = ExploitPlan(
        plan_id="p", finding_id="f", family="path-traversal", verifier="path", framework="odoo",
        sink=SinkTarget(sink_id="s", file="example_addon/controllers/main.py", line=16, call="open"),
        request=request, oracle=OracleSpec(kind="canary-file"),
        controls=[ControlSpec(name="negative", kind="negative", request=control)],
        setup=[login("pyspector", "admin", "admin"), RequestSpec.from_dict({
            "method": "POST", "path": "/web/dataset/call_kw/res.users/create", "json": {"params": {}}}),
            login("pyspector", "pyspector-x", "secret")],
        shape={"odoo_route_type": "jsonrpc"})
    [script] = ADAPTER.reproduction(None, plan, "http://app:8069")
    commands = [line for line in script.splitlines() if line.startswith("curl")]
    assert len(commands) == 5
    assert "-c admin.jar" in commands[0] and "-b admin.jar" in commands[1] and "-c user.jar" in commands[2]
    assert commands[3].startswith("curl -b user.jar ") and "/example/read" in commands[3]
    assert "sandbox-session" not in script
    public = ExploitPlan(plan_id="q", finding_id="f", family="command-injection", verifier="command",
                         framework="odoo", sink=plan.sink, request=RequestSpec(method="POST", path="/example/run",
                                                                               form={"cmd": ["id"]}),
                         oracle=OracleSpec(kind="canary-file"), shape={"odoo_route_type": "http"})
    lines = [line for line in controller_reproduction("http://app:8069", public).splitlines()
             if line.startswith("curl")]
    assert len(lines) == 1 and "-b " not in lines[0] and "cmd=id" in lines[0]


def test_a_route_type_named_by_a_constant_of_its_package_is_read_from_it(tmp_path):
    """The forms of the online run: ``type=JSONRPC`` imported from a sibling module that assigns ``'jsonrpc'``,
    ``type=JSON_ROUTE_TYPE`` imported from a module of the parent package that chooses between ``'jsonrpc'`` and
    ``'json'`` by the Odoo version (a JSON-RPC route either way), and the literal ``'json'`` of Odoo before 19."""
    root = repository(tmp_path)
    controllers = root / "example_addon" / "controllers"
    (controllers / "common.py").write_text("JSONRPC = 'jsonrpc'\n")
    (root / "example_addon" / "utils").mkdir()
    (root / "example_addon" / "utils" / "__init__.py").write_text("")
    (root / "example_addon" / "utils" / "compat.py").write_text(
        "ODOO_VERSION = 19\nJSON_ROUTE_TYPE = 'jsonrpc' if ODOO_VERSION >= 19 else 'json'\n")
    (controllers / "more.py").write_text(textwrap.dedent("""
        from odoo import http

        from .common import JSONRPC
        from ..utils.compat import JSON_ROUTE_TYPE


        class MoreController(http.Controller):

            @http.route('/example/one', type=JSONRPC, auth='user')
            def one(self, value=None):
                return value

            @http.route('/example/two', type=JSON_ROUTE_TYPE, auth='user')
            def two(self, value=None):
                return value

            @http.route('/example/three', type='json', auth='user')
            def three(self, value=None):
                return value
    """).lstrip("\n"))
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_addon"))
    kinds = {r.path: (r.extras["odoo_route_type"], r.body_kind) for r in app.routes if r.path.startswith("/example/")}
    assert kinds["/example/one"] == kinds["/example/two"] == kinds["/example/three"] == ("jsonrpc", "json")


def test_a_bearer_route_is_called_from_the_attackers_session_with_a_browsers_navigation_headers(tmp_path):
    """Without an API key, Odoo's ``bearer`` auth takes a signed-in session only with the headers a browser sends on
    its own navigation (``check_sec_headers`` of the official image's ``ir.http``)."""
    root = repository(tmp_path)
    (root / "example_addon" / "controllers" / "main.py").write_text(textwrap.dedent("""
        from odoo import http


        class ExampleController(http.Controller):

            @http.route('/example/api/read', type='http', auth='bearer', methods=['GET'])
            def read(self, path=None):
                return open(path).read()
    """).lstrip("\n"))
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_addon"))
    found = descriptor("ExampleController.read", "/example/api/read", "http-query", "path", auth="bearer",
                       methods=["GET"])
    route = ADAPTER.resolve_route(app, found)
    assert route.auth_required and ADAPTER.variants(app, route, found) == ["query"]
    spec = ADAPTER.build_request(app, route, found, "/etc/passwd", "query")
    assert spec.query == {"path": ["/etc/passwd"]}
    assert {k: spec.headers[k] for k in ("Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site", "Sec-Fetch-User")} == {
        "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-User": "?1"}


def test_a_url_variable_never_carries_a_value_that_starts_with_a_slash(tmp_path):
    """Odoo's routing merges the slashes of a path and redirects (``GET /_next//etc/passwd`` answered 308 in the
    sandbox): an absolute path cannot reach a ``<path:...>`` variable, a traversal can."""
    import pytest

    root = repository(tmp_path)
    (root / "example_addon" / "controllers" / "main.py").write_text(textwrap.dedent("""
        from odoo import http


        class ExampleController(http.Controller):

            @http.route(["/example/static/<path:path>"], type="http", auth="public", methods=["GET"])
            def static(self, path, **kwargs):
                return open("/srv/example/" + path).read()
    """).lstrip("\n"))
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_addon"))
    found = descriptor("ExampleController.static", "/example/static/<path:path>", "http-path", "path",
                       methods=["GET"])
    route = ADAPTER.resolve_route(app, found)
    assert ADAPTER.variants(app, route, found) == ["path"]
    with pytest.raises(ValueError):
        ADAPTER.build_request(app, route, found, "/etc/passwd", "path")
    spec = ADAPTER.build_request(app, route, found, "../../../../etc/passwd", "path")
    assert spec.method == "GET" and spec.path.startswith("/example/static/") and "etc" in spec.path


def test_the_route_of_a_finding_in_another_addon_than_the_served_one_is_found_in_its_addon(tmp_path):
    """The app serves one addon of the repository; a finding of another one resolves to that addon's route (the
    engine then starts its entry), and the file of an addon of the root is that addon's."""
    root = repository(tmp_path)
    controllers = root / "example_extra" / "controllers"
    controllers.mkdir()
    (root / "example_extra" / "__init__.py").write_text("from . import controllers\n")
    (controllers / "__init__.py").write_text("from . import extra\n")
    (controllers / "extra.py").write_text(textwrap.dedent("""
        from odoo import http


        class ExtraController(http.Controller):

            @http.route('/example/extra', type='http', auth='public')
            def extra(self, value=None):
                return value
    """).lstrip("\n"))
    tree = scan_tree(root)
    assert tree.addon_of("example_extra/controllers/extra.py").name == "example_extra"
    assert tree.addon_of("./example_addon/controllers/main.py").name == "example_addon"
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_addon"))
    found = descriptor("ExtraController.extra", "/example/extra", "http-query", "value")
    found.entry.route.location = Location(file="example_extra/controllers/extra.py", line=6)
    route = ADAPTER.resolve_route(app, found)
    assert route is not None and route.path == "/example/extra"
    assert route.extras["root_app"] == "example_extra" and route.extras["served"] is False


def test_a_flow_from_the_handler_into_a_model_method_resolves_to_the_handlers_route(tmp_path):
    """The report's entry names the route handler (``route.handler``) and, for a flow that goes on into a model method,
    that method and its file (``handler_qualname``, ``location``): the route is the handler's, in the file of the
    trace's step that runs it."""
    app = served(tmp_path, entry="example_extra")
    found = descriptor("ExampleController.run", "/example/run", "http-form", "cmd", methods=["POST"])
    model = "example_addon/models/job.py"
    found.entry.route.handler = "ExampleController.run"
    found.entry.route.handler_qualname = "ExampleJob._run"
    found.entry.route.location = Location(file=model, line=20)
    found.trace = [TraceStep(kind="source", location=Location(file="example_addon/controllers/main.py", line=10),
                             function="ExampleController.run"),
                   TraceStep(kind="call", location=Location(file=model, line=22), function="ExampleJob._run")]
    route = ADAPTER.resolve_route(app, found)
    assert route is not None and route.path == "/example/run" and route.extras["root_app"] == "example_addon"


def test_route_paths_named_by_constants_are_evaluated_as_the_controllers_write_them(tmp_path):
    """The forms of the online run: class attributes listed by the decorator, a constant imported from a module of the
    package plus a literal, an f-string of a module constant, ``%`` with one constant, an attribute of a module of
    the package; a path nothing resolves statically is left out."""
    root = repository(tmp_path)
    addon = root / "example_addon"
    (addon / "const.py").write_text("ISSUER_PATH = '/example/oauth'\n")
    (addon / "controllers" / "domain.py").write_text("PATH = '/.well-known/example-domain'\n")
    (addon / "controllers" / "paths.py").write_text(textwrap.dedent("""
        from odoo import http

        from ..const import ISSUER_PATH
        from . import domain

        SHOP_PATH = '/example/shop'
        METADATA_PATH = '/example/metadata'


        class PathsController(http.Controller):
            _success_url = '/example/pay/success'
            _cancel_url = '/example/pay/cancel'

            @http.route([_success_url, _cancel_url], type='http', auth='public')
            def done(self, **kw):
                return ""

            @http.route(ISSUER_PATH + '/register', type='http', auth='public', methods=['POST'], csrf=False)
            def register(self, **kw):
                return ""

            @http.route(f'{SHOP_PATH}/category/<int:category_id>', type='http', auth='public')
            def category(self, category_id, **kw):
                return ""

            @http.route([METADATA_PATH, '%s/mcp' % METADATA_PATH], type='http', auth='none')
            def metadata(self, **kw):
                return ""

            @http.route([domain.PATH, f'{domain.PATH}.txt'], type='http', auth='public')
            def apple(self, **kw):
                return ""

            @http.route(UNKNOWN_PATH, type='http', auth='public')
            def unknown(self, **kw):
                return ""
    """).lstrip("\n"))
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_addon"))
    paths = sorted(r.path for r in app.routes if r.handler_qualname.startswith("PathsController."))
    assert paths == ["/.well-known/example-domain", "/.well-known/example-domain.txt", "/example/metadata",
                     "/example/metadata/mcp", "/example/oauth/register", "/example/pay/cancel",
                     "/example/pay/success", "/example/shop/category/<int:category_id>"]


def test_a_route_type_reexported_from_another_addon_of_the_repository_is_read_from_it(tmp_path):
    """The form of the online run: the addon re-exports its route type from an addon it depends on
    (``from odoo.addons.<base>.utils.compat import JSON_ROUTE_TYPE`` in its own ``utils/compat.py``)."""
    root = repository(tmp_path)
    base = root / "example_extra" / "utils"
    base.mkdir()
    (base / "__init__.py").write_text("")
    (base / "compat.py").write_text("ODOO_VERSION = 19\nJSON_ROUTE_TYPE = 'jsonrpc' if ODOO_VERSION >= 19 else 'json'\n")
    own = root / "example_addon" / "utils"
    own.mkdir()
    (own / "__init__.py").write_text("")
    (own / "compat.py").write_text("from odoo.addons.example_extra.utils.compat import (  # noqa: F401\n"
                                   "    JSON_ROUTE_TYPE,\n)\n")
    (root / "example_addon" / "controllers" / "choice.py").write_text(textwrap.dedent("""
        from odoo import http

        from ..utils.compat import JSON_ROUTE_TYPE


        class ChoiceController(http.Controller):

            @http.route('/example/choice/accept', type=JSON_ROUTE_TYPE, auth='user')
            def accept(self, choice_id=None, **kwargs):
                return choice_id
    """).lstrip("\n"))
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_addon"))
    route = next(r for r in app.routes if r.path == "/example/choice/accept")
    assert route.extras["odoo_route_type"] == "jsonrpc" and route.body_kind == "json"


def test_the_copy_takes_the_install_and_the_python_files_of_the_other_addons(tmp_path):
    """A repository of 265 addons of the online run weighed 611 MB, over the sandbox's copy limit: the copy takes the
    addons the database installs, and only the Python files of the others."""
    root = repository(tmp_path)
    (root / "example_extra" / "static").mkdir()
    (root / "example_extra" / "static" / "big.js").write_text("x" * 1000)
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_addon"))
    assert app.copy_paths == ["example_addon", "*.py"]
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_extra"))
    assert app.copy_paths == ["example_addon", "example_extra", "*.py"]


def test_the_python_packages_the_install_declares_are_installed_for_the_images_odoo(tmp_path):
    """The form of the online run: Odoo refused an addon whose manifest declares ``external_dependencies`` the image
    lacks (``external dependency is not met: mcp-types``); they are installed for the image's own interpreter."""
    root = repository(tmp_path)
    manifest = root / "example_addon" / "__manifest__.py"
    manifest.write_text(manifest.read_text().replace(
        "'depends'", "'external_dependencies': {'python': ['mcp-types', 'qrcode']},\n    'depends'"))
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_extra"))
    commands = [" ".join(c) for c in app.launch.install_commands]
    assert len(commands) == 2 and all("/usr/bin/python3 -m pip install --break-system-packages "
                                      in c for c in commands)
    assert "mcp-types" in commands[0] and "qrcode" in commands[1]


def test_a_package_the_images_odoo_already_finds_is_not_installed_again(tmp_path):
    """The form of an online run: an addon declares ``cryptography``, which the official image ships; installing it
    again put a newer one ahead of the distribution's, and Odoo's own import of pyOpenSSL failed (``module 'lib' has no
    attribute 'GEN_EMAIL'``).  Each declared package is first looked up as Odoo looks it up before installing the
    addon, and pip runs only when Odoo would not find it."""
    root = repository(tmp_path)
    manifest = root / "example_addon" / "__manifest__.py"
    manifest.write_text(manifest.read_text().replace(
        "'depends'", "'external_dependencies': {'python': ['requests', 'cryptography']},\n    'depends'"))
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_addon"))
    for argv, package in zip(app.launch.install_commands, ["requests", "cryptography"]):
        assert argv[:2] == ["sh", "-c"]
        check, install = argv[2].split(" && ", 1)
        assert check.startswith("/usr/bin/python3 -c ") and "check_python_external_dependency" in check
        assert check.endswith(" %s >/dev/null 2>&1" % package)
        assert install.startswith("echo 'already installed: %s' || " % package)
        assert install.index("/usr/bin/python3 -m pip install --break-system-packages %s" % package) < install.index(
            "/usr/bin/python3 -m pip install --break-system-packages --ignore-installed --no-deps %s" % package)


# --------------------------------------------------------------------------------------------
# a flow that starts in a function no route decorator is on
# --------------------------------------------------------------------------------------------

CALLS = """
    import re

    from odoo import http
    from odoo.http import request


    class CallController(http.Controller):

        def _caller_digits(self):
            return len(re.sub(r'\\D', '', request.httprequest.form.get('From', ''))) >= 7

        def _dead_end(self, number=None):
            if self._caller_digits():
                return "callback"
            return "hangup"

        def _ring(self, number):
            return self._dead_end(number)

        @http.route()
        def call_button(self, model, method, args, kwargs, path=None):
            return self._dead_end()

        @http.route('/example/call/inbound', type='http', auth='public', methods=['POST'], csrf=False)
        def inbound(self, **kwargs):
            return self._ring(kwargs.get('To'))

        @http.route('/example/call/menu/<int:menu_id>', type='http', auth='public', methods=['POST'], csrf=False)
        def menu(self, menu_id, **kwargs):
            return self._dead_end(menu_id)

        @http.route('/example/call/gate', type='http', auth='user')
        def gate(self, **kwargs):
            Job = request.env['example.job']
            return Job.sudo()._gate(kwargs.get('value'))

        @http.route('/example/call/endpoint', type='http', auth='public')
        def endpoint(self, **kwargs):
            record = request.env['example.job']._find(kwargs.get('name'))
            return record._validate(request)
"""

JOB = """
    from odoo import models
    from odoo.http import request


    class ExampleJob(models.Model):
        _name = 'example.job'

        def _gate(self, value):
            return self._check(value)

        def _check(self, value):
            return request.httprequest.get_data()

        def _validate(self, request):
            return request.httprequest.get_data()
"""


def with_calls(tmp_path: Path) -> Path:
    root = repository(tmp_path)
    (root / "example_addon" / "controllers" / "calls.py").write_text(textwrap.dedent(CALLS).lstrip("\n"))
    (root / "example_addon" / "models").mkdir()
    (root / "example_addon" / "models" / "job.py").write_text(textwrap.dedent(JOB).lstrip("\n"))
    return root


def started_in(function: str, file: str, line: int, expression: str, kind: str, name: Optional[str]) -> FindingDescriptor:
    """A finding whose flow starts in ``function``, with no route context: the core found no route on its chain."""
    return FindingDescriptor(
        finding_id="pys1-0dd00dd00dd00dd2", fingerprint="f", rule_id="REDOS001", family="redos", sink_family="regex",
        classification="causal", verifier="redos", file_path=file, line_number=line,
        sink=SinkInfo(call="re.sub", location=Location(file=file, line=line), function=function),
        source=SourceInfo(expression=expression, kind=kind, name=name, location=Location(file=file, line=line)),
        trace=[TraceStep(kind="source", location=Location(file=file, line=line), function=function)],
        entry=EntryContext())


def test_a_flow_that_starts_in_a_helper_of_a_controller_resolves_to_the_nearest_route_that_calls_it(tmp_path):
    """The form of the online run: a helper of the controller reads the request Odoo binds (``request.httprequest
    .form``); the handlers reach it through ``self.`` calls, the menu in two, the inbound call in three.  A handler
    whose route declares no path (an override of a route of the image's addons) serves none."""
    root = with_calls(tmp_path)
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_extra"))
    found = started_in("CallController._caller_digits", "example_addon/controllers/calls.py", 10,
                       "request.httprequest.form.get('From', '')", "http-form", "From")
    route = ADAPTER.resolve_route(app, found)
    assert route is not None and route.path == "/example/call/menu/<int:menu_id>"
    assert route.handler_qualname == "CallController.menu" and route.methods == ["POST"]
    assert route.extras["root_app"] == "example_addon" and route.extras["served"] is False
    request = ADAPTER.build_request(app, route, found, "1" * 30, "form")
    assert request.method == "POST" and request.form == {"From": ["1" * 30]}


def test_a_model_method_a_handler_calls_through_its_model_resolves_to_the_handlers_route(tmp_path):
    """``Job = request.env['example.job']`` then ``Job.sudo()._gate(...)``, which calls ``self._check(...)``."""
    root = with_calls(tmp_path)
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_addon"))
    found = started_in("ExampleJob._check", "example_addon/models/job.py", 12, "request.httprequest.get_data()",
                       "http-body", None)
    route = ADAPTER.resolve_route(app, found)
    assert route is not None and route.path == "/example/call/gate" and route.extras["served"] is True


def test_a_function_only_a_looked_up_record_calls_has_no_route(tmp_path):
    """``record._validate(request)`` on a record ``_find`` returned names no callee: no route is taken for it, and a
    function no call reaches has none either."""
    root = with_calls(tmp_path)
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_addon"))
    found = started_in("ExampleJob._validate", "example_addon/models/job.py", 15, "request.httprequest.get_data()",
                       "http-body", None)
    assert ADAPTER.resolve_route(app, found) is None



# --------------------------------------------------------------------------------------------
# an install that needs what the repository does not hold
# --------------------------------------------------------------------------------------------

MISSING_DEPENDENCY_LOG = """2026-12-20 03:00:41,553 12 ERROR pyspector odoo.registry: Failed to load registry
Traceback (most recent call last):
  File "/usr/lib/python3/dist-packages/odoo/addons/base/models/ir_module.py", line 389, in _state_update
    raise UserError(_(
odoo.exceptions.UserError: You try to install module "example_addon" that depends on module "x_base".
But the latter module is not available in your system.
"""
MISSING_PACKAGE_LOG = """odoo.exceptions.UserError: Unable to install module "x_mcp" because an external dependency is not \
met: mcp-types
"""
DATA_LOG = """psycopg2.errors.NotNullViolation: null value in column "provider_id" of relation "payment_method" \
violates not-null constraint
DETAIL:  Failing row contains (1, 1000, null, null, 1, 1, x_coin, none, none).

The above exception was the direct cause of the following exception:

odoo.tools.convert.ParseError: while parsing /app/payment_x_coin/data/payment_provider_data.xml:5, somewhere inside
<record id="payment_method_x_coin" model="payment.method">
"""


def test_what_stopped_odoo_is_said_in_a_sentence_for_the_refusals_of_the_online_runs():
    """The three refusals of the online runs' addon repositories: a dependency in no addons path, a declared Python
    package that did not install, the addon's own data that does not load on its series."""
    from pyspector.verify.adapters.odoo import start_failure_summary

    assert start_failure_summary(MISSING_DEPENDENCY_LOG) == (
        "odoo: example_addon depends on the addon x_base, which neither the repository nor the image holds")
    assert start_failure_summary(MISSING_PACKAGE_LOG.replace("\\\n", "")) == (
        "odoo: x_mcp declares the Python package mcp-types, which does not install for the image's Odoo")
    summary = start_failure_summary(DATA_LOG.replace("\\\n", ""))
    assert summary.startswith("odoo: the addon does not install as published: its data "
                              "payment_x_coin/data/payment_provider_data.xml (line 5) does not load: "
                              "psycopg2.errors.NotNullViolation: null value in column \"provider_id\"")
    assert start_failure_summary("Traceback: something else\n") is None


class AddonAdvisor:
    """The AI lane's model as the repair asks it: the sources it names, per lane."""

    def __init__(self, sources, rescue=False):
        from pyspector.verify.ai_environment import AddonSource

        self.sources = {lane: [AddonSource(*s) for s in found] for lane, found in sources.items()}
        self.rescue = rescue
        self.asked = []
        self.refusals = []

    def lane_enabled(self, lane):
        return lane == "alternative" or (lane == "rescue" and self.rescue)

    def locate_addon_sources(self, missing, needed_by, series, repository, manifest, lane="alternative",
                             refusal=None):
        from pyspector.verify.ai_exploit import AddonAnswer

        self.asked.append((lane, missing, needed_by, series, manifest.get("name")))
        self.refusals.append(refusal)
        return AddonAnswer(sources=list(self.sources.get(lane, [])), model="model-" + lane)


def published(tmp_path: Path, repos: Dict[str, Dict[str, str]]):
    """A stand-in for GitHub: ``clone(url, branch, dest)`` copies the files of ``repos[url][branch]``."""
    def clone(url, branch, dest):
        files = repos.get(url, {}).get(branch or "main")
        if files is None:
            return False
        for rel, text in files.items():
            path = Path(dest) / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return True
    return clone


def test_an_addon_the_repository_lacks_is_fetched_from_the_source_the_ai_lane_names(tmp_path, monkeypatch):
    """The form of an online run: an addon depends on one its author publishes in another repository, which Odoo then
    lacks.  The model names candidate sources; one declaring another series is refused, the next one's addon is placed
    beside the repository's (with the Python package it declares) and a second refusal of the same addon fetches
    nothing more."""
    from pyspector.telemetry import NullEventLog
    from pyspector.verify.adapters import odoo

    (tmp_path / "repo").mkdir()
    root = repository(tmp_path / "repo")
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_addon"))
    copy_dir = tmp_path / "copy"
    (copy_dir / "example_addon").mkdir(parents=True)
    (copy_dir / "example_addon" / "__manifest__.py").write_text((root / "example_addon" / "__manifest__.py").read_text())
    manifest = "{'name': 'Base', 'version': '%s', 'depends': ['web'], 'external_dependencies': {'python': ['qrcode']}}"
    monkeypatch.setattr(odoo, "clone_source", published(tmp_path, {
        "https://github.com/example/old-base.git": {"19.0": {"x_base/__manifest__.py": manifest % "18.0.1.0.0"}},
        "https://github.com/example/x_base.git": {"19.0": {"x_base/__manifest__.py": manifest % "19.0.1.0.0",
                                                           "x_base/__init__.py": ""}},
    }))
    advisor = AddonAdvisor({"alternative": [("https://github.com/example/old-base", "19.0", "x_base"),
                                            ("https://github.com/example/x_base", "", "")]})
    repaired = ADAPTER.repair_start(app, app.launch, copy_dir, MISSING_DEPENDENCY_LOG, advisor, NullEventLog())
    assert repaired is not None
    launch, note = repaired
    assert (copy_dir / "x_base" / "__manifest__.py").read_text() == manifest % "19.0.1.0.0"
    assert any("check_python_external_dependency" in " ".join(c) and "qrcode" in " ".join(c)
               for c in launch.install_commands)
    assert note.startswith("odoo: fetched x_base, which example_addon depends on") and "example/x_base" in note
    assert launch.fetched == ["the addon x_base from https://github.com/example/x_base, branch of the series, "
                              "named by model-alternative"]
    assert advisor.asked == [("alternative", "x_base", "example_addon", "19.0", "example_addon")]
    assert advisor.refusals == ['You try to install module "example_addon" that depends on module "x_base". '
                                'But the latter module is not available in your system.']
    assert ADAPTER.repair_start(app, launch, copy_dir, MISSING_DEPENDENCY_LOG, advisor, NullEventLog()) is None


def test_no_source_is_fetched_outside_the_ai_lane_or_when_none_holds_the_addon(tmp_path, monkeypatch):
    from pyspector.telemetry import NullEventLog
    from pyspector.verify.adapters import odoo

    (tmp_path / "repo").mkdir()
    root = repository(tmp_path / "repo")
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_addon"))
    copy_dir = tmp_path / "copy"
    copy_dir.mkdir()
    monkeypatch.setattr(odoo, "clone_source", published(tmp_path, {}))
    assert ADAPTER.repair_start(app, app.launch, copy_dir, MISSING_DEPENDENCY_LOG, None, NullEventLog()) is None
    advisor = AddonAdvisor({"alternative": [("https://github.com/example/nowhere", "", "")], "rescue": []},
                           rescue=True)
    assert ADAPTER.repair_start(app, app.launch, copy_dir, MISSING_DEPENDENCY_LOG, advisor, NullEventLog()) is None
    assert [a[0] for a in advisor.asked] == ["alternative", "rescue"]
    assert not (copy_dir / "x_base").exists()


# --------------------------------------------------------------------------------------------
# routes declared through a decorator factory of the addon
# --------------------------------------------------------------------------------------------

ROUTE_FACTORY = '''
import functools
import json

from odoo import http
from odoo.http import request


def app_route(route, auth='app', methods=('POST',), upload=False):
    """Declare an app endpoint: `handler(self, payload) -> data`."""
    def decorator(func):
        @http.route(route, type='http', auth=auth, methods=list(methods), csrf=False, save_session=False, cors=False)
        @functools.wraps(func)
        def wrapper(self, **kwargs):
            path_args = {k: v for k, v in kwargs.items() if k not in request.httprequest.args}
            raw = request.httprequest.get_data(as_text=True)
            payload = json.loads(raw) if raw and raw.strip() else {}
            return request.make_json_response({'ok': True, 'data': func(self, payload, **path_args)})
        return wrapper
    return decorator
'''
FACTORY_CONTROLLER = '''
from odoo import http
from odoo.http import request

from .utils import app_route


class AppController(http.Controller):

    @app_route('/x_app/api/v1/i18n', auth='none', methods=('GET', 'POST'))
    def i18n(self, payload):
        lang = payload.get('lang') or request.httprequest.args.get('lang')
        return request.env['x.app.api'].sudo()._i18n(lang)

    @app_route('/x_app/api/v1/sync')
    def sync(self, payload):
        return request.env['x.app.api']._sync(payload)
'''


def test_a_route_declared_through_the_addons_decorator_factory_is_served(tmp_path):
    """The form of an online run: an addon declares its endpoints with a decorator of its own whose wrapper carries
    Odoo's route decorator; each handler is served at the path, auth and methods its decorator call passes (else the
    factory's defaults)."""
    addon = tmp_path / "x_app"
    (addon / "controllers").mkdir(parents=True)
    (addon / "__manifest__.py").write_text("{'name': 'App', 'version': '20.0.1.0.0', 'depends': ['web']}\n")
    (addon / "__init__.py").write_text("from . import controllers\n")
    (addon / "controllers" / "__init__.py").write_text("from . import main\n")
    (addon / "controllers" / "utils.py").write_text(ROUTE_FACTORY)
    (addon / "controllers" / "main.py").write_text(FACTORY_CONTROLLER)
    from pyspector.verify.adapters.odoo import controller_routes
    tree = scan_tree(tmp_path)
    routes = {r.handler_qualname: r for r in controller_routes(tmp_path, tree.addons["x_app"])}
    i18n, sync = routes["AppController.i18n"], routes["AppController.sync"]
    assert (i18n.path, i18n.methods, i18n.extras["odoo_auth"], i18n.extras["odoo_route_type"]) == (
        "/x_app/api/v1/i18n", ["GET", "POST"], "none", "http")
    assert i18n.extras["odoo_csrf"] is False and i18n.file == "x_app/controllers/main.py"
    assert (sync.path, sync.methods, sync.extras["odoo_auth"]) == ("/x_app/api/v1/sync", ["POST"], "app")



def test_a_flow_that_starts_in_a_handler_of_the_addons_decorator_factory_is_served_by_its_route(tmp_path):
    """The core sees no route on the chain (it reads only Odoo's own decorator), so the finding names no route; the
    handler the flow starts in is one of the routes the decorator factory declares, served at its path: the request
    carries the tainted query parameter."""
    addon = tmp_path / "x_app"
    (addon / "controllers").mkdir(parents=True)
    (addon / "__manifest__.py").write_text("{'name': 'App', 'version': '20.0.1.0.0', 'depends': ['web']}\n")
    (addon / "__init__.py").write_text("from . import controllers\n")
    (addon / "controllers" / "__init__.py").write_text("from . import main\n")
    (addon / "controllers" / "utils.py").write_text(ROUTE_FACTORY)
    (addon / "controllers" / "main.py").write_text(FACTORY_CONTROLLER)
    app = ADAPTER.discover(tmp_path, Detection(adapter="odoo", confidence=0.9, entry="x_app"))
    line = next(i for i, t in enumerate(FACTORY_CONTROLLER.splitlines(), 1) if "lang = payload" in t)
    found = started_in("AppController.i18n", "x_app/controllers/main.py", line,
                       "request.httprequest.args.get('lang')", "http-query", "lang")
    route = ADAPTER.resolve_route(app, found)
    assert route is not None and route.path == "/x_app/api/v1/i18n" and route.extras["odoo_auth"] == "none"
    request = ADAPTER.build_request(app, route, found, "../../x", "query")
    assert request.method in ("GET", "POST") and request.query.get("lang") == ["../../x"]


# --------------------------------------------------------------------------------------------
# a route type another repository's addon defines
# --------------------------------------------------------------------------------------------

def test_a_route_type_the_fetched_addon_defines_is_read_once_it_is_there(tmp_path):
    """The form of an online run: the controllers name ``type=JSON_ROUTE_TYPE``, which their own ``utils.compat``
    re-exports from the addon of another repository (``'jsonrpc' if ODOO_VERSION >= 19 else 'json'``).  Before that
    addon is fetched the route is served as ``http`` and marked; once it is there, the route is a JSON-RPC route."""
    from pyspector.verify.adapters.odoo import controller_routes, refresh_route_types

    repo = tmp_path / "repo"
    addon = repo / "x_chat"
    (addon / "controllers").mkdir(parents=True)
    (addon / "utils").mkdir()
    (addon / "__manifest__.py").write_text("{'name': 'Chat', 'version': '20.0.2.1.0', 'depends': ['web', 'x_base']}\n")
    (addon / "__init__.py").write_text("from . import controllers\n")
    (addon / "controllers" / "__init__.py").write_text("from . import main\n")
    (addon / "utils" / "__init__.py").write_text("")
    (addon / "utils" / "compat.py").write_text(
        "from odoo.addons.x_base.utils.compat import (  # noqa: F401\n    ODOO_VERSION,\n    JSON_ROUTE_TYPE,\n)\n")
    (addon / "controllers" / "main.py").write_text(textwrap.dedent('''
        from odoo import http

        from ..utils.compat import JSON_ROUTE_TYPE


        class Chat(http.Controller):

            @http.route('/x_chat/sessions/save', type=JSON_ROUTE_TYPE, auth='user')
            def save_session(self, session_id, messages, input_history, conversation_id=None):
                return {'status': 'ok'}
    ''').lstrip("\n"))
    app = ADAPTER.discover(repo, Detection(adapter="odoo", confidence=0.9, entry="x_chat"))
    route = next(r for r in app.routes if r.path == "/x_chat/sessions/save")
    assert route.extras["odoo_route_type"] == "http" and route.extras["odoo_type_unresolved"] is True
    fetched = tmp_path / "copy" / "x_base"
    (fetched / "utils").mkdir(parents=True)
    (fetched / "__manifest__.py").write_text("{'name': 'Base', 'version': '20.0.1.0.0', 'depends': ['web']}\n")
    (fetched / "__init__.py").write_text("")
    (fetched / "utils" / "__init__.py").write_text("")
    (fetched / "utils" / "compat.py").write_text(
        "import odoo\n\nODOO_VERSION = odoo.release.version_info[0]\n\n"
        "JSON_ROUTE_TYPE = 'jsonrpc' if ODOO_VERSION >= 19 else 'json'\n")
    assert refresh_route_types(app, tmp_path / "copy") == 1
    assert route.extras["odoo_route_type"] == "jsonrpc" and "odoo_type_unresolved" not in route.extras
    assert route.body_kind == "json" and {p.name: p.location for p in route.params}["messages"] == "json"


# --------------------------------------------------------------------------------------------
# preconditions the AI lane names
# --------------------------------------------------------------------------------------------

class PreconditionOdoo:
    """The administrator's JSON-RPC that preconditions go through: the attacker's account, groups by external id
    (one of which may imply the settings group), the external ids that say which addon created a model."""

    SYSTEM, CHAT, IMPLIES_ADMIN = 4, 31, 32

    def __init__(self, owner_only: Tuple[str, ...] = (), once_per_user: Tuple[str, ...] = ()) -> None:
        self.sessions: Dict[str, int] = {}
        #: models whose create refuses a second record for the same user (an addon's own check, a UserError)
        self.once_per_user = once_per_user
        self.groups: Dict[int, List[int]] = {7: [1], 2: [self.SYSTEM, 1]}   # the attacker, the administrator
        #: models whose record rule lets only the owner create a record (the administrator is refused)
        self.owner_only = owner_only
        self.created: List[Tuple[str, Dict[str, Any]]] = []
        self.creators: List[Optional[int]] = []
        self.data = [  # ir.model.data: (module, name, model, res_id), in creation order
            ("base", "group_system", "res.groups", self.SYSTEM), ("base", "group_erp_manager", "res.groups", 3),
            ("base", "model_res_partner", "ir.model", 80),
            ("x_mcp", "group_ai_conversational", "res.groups", self.CHAT),
            ("x_mcp", "group_ai_settings", "res.groups", self.IMPLIES_ADMIN),
            ("x_mcp", "model_x_mcp_user", "ir.model", 90),
            ("example_addon", "model_x_chat_session", "ir.model", 91),
            ("example_addon", "model_res_partner", "ir.model", 80)]

    def request(self, spec: Any) -> Any:
        from tests.unit.test_verify_adapter_odoo import answer

        params = (spec.json or {}).get("params") or {}
        if spec.path == "/web/session/authenticate":
            uid = {"admin": 2, "pyspector-attacker": 7}[params["login"]]
            sid = "sid%d" % (len(self.sessions) + 1)
            self.sessions[sid] = uid
            return answer({"jsonrpc": "2.0", "id": 1, "result": {"uid": uid}}, cookie=sid)
        model, method, args, kwargs = params["model"], params["method"], params["args"], params.get("kwargs") or {}
        uid = self.sessions.get(spec.cookies.get("session_id", ""))
        # Odoo validates the fields before a record rule refuses the record (the online run's order)
        unknown = [f for f in (args[0] if method == "create" else {}) if f.endswith("_data")]
        if unknown:
            return answer({"jsonrpc": "2.0", "id": 1, "error": {"data": {
                "name": "builtins.ValueError", "message": "Invalid field %r on model %r" % (unknown[0], model)}}})
        if method == "create" and model in self.owner_only and uid != args[0].get("user_id"):
            return answer({"jsonrpc": "2.0", "id": 1, "error": {"data": {
                "name": "odoo.exceptions.AccessError", "message": "Uh-oh! ... doesn't have 'create' access to"}}})
        if method == "create" and model in self.once_per_user and any(
                m == model and v.get("user_id") == args[0].get("user_id") for m, v in self.created):
            return answer({"jsonrpc": "2.0", "id": 1, "error": {"data": {
                "name": "odoo.exceptions.UserError", "message": "An MCP record already exists for this user"}}})
        if method == "create":
            self.creators.append(uid)
        return answer({"jsonrpc": "2.0", "id": 1, "result": self.call(model, method, args, kwargs)})

    def call(self, model: str, method: str, args: List[Any], kwargs: Dict[str, Any]) -> Any:
        if (model, method) == ("res.users", "search_read"):
            return [{"id": 7}]
        if (model, method) == ("ir.model.fields", "search_read"):
            return [{"name": "group_ids", "store": True}, {"name": "all_group_ids", "store": False}]
        if (model, method) == ("ir.model.data", "search_read"):
            rows = [{"module": m, "name": n, "model": t, "res_id": r} for m, n, t, r in self.data]
            for field, op, value in args[0]:
                rows = [r for r in rows if (r[field] in value if op == "in" else r[field] == value)]
            return rows[: kwargs.get("limit") or None]
        if (model, method) == ("res.users", "write"):
            groups = self.groups[args[0][0]]
            for command, gid in args[1]["group_ids"]:
                if command == 4 and gid not in groups:
                    groups.append(gid)
                elif command == 3 and gid in groups:
                    groups.remove(gid)
            return True
        if (model, method) == ("res.users", "read"):
            groups = self.groups[args[0][0]]
            implied = [self.SYSTEM] if self.IMPLIES_ADMIN in groups else []
            return [{"id": args[0][0], "all_group_ids": groups + implied}]
        if method == "create":
            self.created.append((model, args[0]))
            return [100 + len(self.created)]
        if method == "search":
            found = [101 + i for i, (m, v) in enumerate(self.created)
                     if m == model and all(v.get(f) == value for f, _op, value in args[0])]
            return sorted(found, reverse=True)[: kwargs.get("limit") or None]
        raise AssertionError((model, method))


def granted_app(tmp_path: Path):
    (tmp_path / "repo").mkdir()
    root = repository(tmp_path / "repo")
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="example_addon"))
    app.notes.append("odoo: fetched x_mcp, which example_addon depends on and the repository does not hold, from ...")
    route = app.routes[0]
    route.extras["odoo_attacker"] = {"login": "pyspector-attacker", "password": "p"}
    return app, route


OBSERVED_PRECONDITIONS = {
    "groups": ["x_mcp.group_ai_conversational"],
    "records": [{"model": "x.mcp.user", "values": {"user_id": "{{ATTACKER}}", "mcp_api_key_hash": "k"}, "as": "key"},
                {"model": "x.chat.session", "values": {"user_id": "{{ATTACKER}}"}, "as": "session"}],
    "siblings_from": {"session_id": "session"}}


def test_the_administrator_grants_the_installs_own_access_and_creates_the_attackers_records(tmp_path):
    """The form of an online run: a route refuses a user without the group and the API-key record of a dependency
    addon, and saves into a session the user owns.  The administrator grants and creates them; the calls are setup
    steps between the administrator's and the attacker's sign-in, and the session's id fills the request."""
    from pyspector.verify.adapters.odoo import ADMIN as ADMIN_ACCOUNT

    app, route = granted_app(tmp_path)
    odoo = PreconditionOdoo()
    applied = ADAPTER.apply_preconditions(app, route, odoo, OBSERVED_PRECONDITIONS)
    assert odoo.groups[7] == [1, PreconditionOdoo.CHAT]
    assert odoo.created == [("x.mcp.user", {"user_id": 7, "mcp_api_key_hash": "k"}),
                            ("x.chat.session", {"user_id": 7})]
    assert applied["siblings"] == {"session_id": "102"}
    steps = applied["setup"]
    assert steps[0]["json"]["params"]["login"] == ADMIN_ACCOUNT[0]
    # a replay's database numbers the session anew: the exploit names the one its own setup created
    assert [s.get("result_into") for s in steps if "x.chat.session" in s["path"]] == ["session_id"]
    # the attacker's groups, then the administrator's own (it is no superuser: an addon's models may be restricted to
    # the addon's administrative group), then the records
    assert [s["json"]["params"].get("method") for s in steps[1:-1]] == ["write", "write", "create", "create"]
    assert PreconditionOdoo.CHAT in odoo.groups[2] and PreconditionOdoo.IMPLIES_ADMIN in odoo.groups[2]
    assert steps[-1]["json"]["params"]["login"] == "pyspector-attacker"
    assert "granted the attacker x_mcp.group_ai_conversational" in applied["summary"]
    assert "x.chat.session 102" in applied["summary"] and "session_id=102" in applied["summary"]


def test_preconditions_never_make_the_attacker_an_administrator_nor_touch_odoos_own_models(tmp_path):
    from pyspector.verify.adapters.base import PreconditionRefused

    app, route = granted_app(tmp_path)
    odoo = PreconditionOdoo()
    with pytest.raises(PreconditionRefused, match="administrator"):
        ADAPTER.apply_preconditions(app, route, odoo, {"groups": ["x_mcp.group_ai_settings"], "records": [],
                                                       "siblings_from": {}})
    assert odoo.groups[7] == [1]                                       # the grant was taken back
    with pytest.raises(PreconditionRefused, match="no model"):
        ADAPTER.apply_preconditions(app, route, odoo, {"groups": [], "records": [
            {"model": "res.partner", "values": {"name": "x"}, "as": "p"}], "siblings_from": {}})
    with pytest.raises(PreconditionRefused, match="no group"):
        ADAPTER.apply_preconditions(app, route, odoo, {"groups": ["base.group_system"], "records": [],
                                                       "siblings_from": {}})


def test_a_record_only_its_owner_may_create_is_created_by_the_attacker_itself(tmp_path):
    """The form of an online run: a record rule lets a user create only their own sessions, so the database's
    administrator is refused one for the attacker; the attacker creates it, after its own sign-in, as the application
    lets any of its users."""
    app, route = granted_app(tmp_path)
    odoo = PreconditionOdoo(owner_only=("x.chat.session",))
    applied = ADAPTER.apply_preconditions(app, route, odoo, OBSERVED_PRECONDITIONS)
    assert [m for m, _ in odoo.created] == ["x.mcp.user", "x.chat.session"] and odoo.creators == [2, 7]
    steps = applied["setup"]
    logins = [i for i, s in enumerate(steps) if s["path"] == "/web/session/authenticate"]
    assert steps[logins[-1]]["json"]["params"]["login"] == "pyspector-attacker"
    assert steps[-1]["json"]["params"]["model"] == "x.chat.session" and logins[-1] < len(steps) - 1
    assert applied["summary"] == (
        "the database's administrator granted the attacker x_mcp.group_ai_conversational and created x.mcp.user 101 for "
        "it; the attacker created x.chat.session 102 itself (a record only its owner may create); the request names "
        "session_id=102 (an access the application itself offers, before the attack)")
    assert applied["siblings"] == {"session_id": "102"}


def _sent_by(script: str) -> List[List[str]]:
    """The arguments of every ``curl`` the reproduction ``script`` runs under ``sh`` (``curl`` stubbed: it answers
    each call as Odoo answers a ``create`` of record 41)."""
    import subprocess
    import tempfile

    with tempfile.NamedTemporaryFile() as log:
        stub = ("curl() { for a; do printf '%s\\0' \"$a\"; done >> \"$LOG\"; printf '\\1' >> \"$LOG\"; "
                "printf '{\"jsonrpc\": \"2.0\", \"id\": 1, \"result\": 41}'; }\n")
        subprocess.run(["sh", "-c", stub + script], capture_output=True, check=True, env={"LOG": log.name,
                                                                                            "PATH": "/usr/bin:/bin"})
        out = open(log.name, "rb").read().decode()
    return [call.split("\0")[:-1] for call in out.split("\1")[:-1]]


def test_a_reproduction_sends_the_attackers_own_records_with_its_session_and_writes_a_long_run_short(tmp_path):
    """The form of an online run: the attacker created its own session (a record rule refused the administrator), and
    the ReDoS exploit and its control each carried a run of ~94 000 characters, so the reproduction was 191 000
    characters and the peer review's prompt too large.  The session's creation now follows the attacker's sign-in in
    user.jar, the runs are written ``"$(repeat '<' COUNT)"``, and the script still sends the exact bodies."""
    from pyspector.verify.adapters.odoo import rpc

    app, route = granted_app(tmp_path)
    odoo = PreconditionOdoo(owner_only=("x.chat.session",))
    applied = ADAPTER.apply_preconditions(app, route, odoo, OBSERVED_PRECONDITIONS)
    content = [{"content": "hello " + "<" * 94000 + "! world", "role": "user"}]
    exploit = rpc("/x/sessions/save", {"session_id": 102, "messages": content})
    control = rpc("/x/sessions/save", {"session_id": 102, "messages": [{"content": "a" * 94008, "role": "user"}]})
    plan = ExploitPlan(
        plan_id="p", finding_id="f", family="redos", verifier="redos", framework="odoo",
        sink=SinkTarget(sink_id="s", file="example_addon/models/session.py", line=264, call="re.sub"),
        request=exploit, oracle=OracleSpec(kind="response-time"),
        controls=[ControlSpec(name="negative", kind="negative", request=control)],
        setup=[RequestSpec.from_dict(s) for s in applied["setup"]], shape={"odoo_route_type": "jsonrpc"})
    [script] = ADAPTER.reproduction(app, plan, "http://app:8069")
    assert len(script) < 6000 and script.count("repeat() {") == 1
    lines = script.splitlines()
    session = next(line for line in lines if "x.chat.session" in line)
    # the attacker creates the session after its own sign-in, and the exploit names the id the database answered
    assert session.startswith("SESSION_ID=$(curl -sS -b user.jar ") and session.endswith("| sed -nE "
                                                                                       "'s/.*\"result\": *\\[?([0-9]+).*/\\1/p')")
    assert lines.index(session) > next(i for i, line in enumerate(lines) if "-c user.jar" in line)
    sent = _sent_by(script)
    for request in (exploit, control):
        request.json["params"]["session_id"] = 41
    assert [args[args.index("--data-raw") + 1] for args in sent[-2:]] == [
        json.dumps(exploit.json, separators=(",", ":")), json.dumps(control.json, separators=(",", ":"))]


def test_a_standalone_command_defines_repeat_itself():
    """The negative control's command the proof shows alone (94 000 characters on the online run)."""
    from pyspector.verify.adapters.odoo import rpc

    control = rpc("/x/sessions/save", {"session_id": 102, "messages": [{"content": "a" * 94008, "role": "user"}]})
    command = control.curl("http://app:8069")
    assert len(command) < 600 and command.startswith("repeat() {")
    [args] = _sent_by(command)
    assert args[args.index("--data-raw") + 1] == json.dumps(control.json, separators=(",", ":"))


def test_the_installs_context_is_read_once_per_server(tmp_path, monkeypatch):
    """The form of an online run: each finding read the install's groups and models again, some fifty calls (23 s)."""
    from types import SimpleNamespace

    app, route = granted_app(tmp_path)
    reads = []
    monkeypatch.setattr(ADAPTER, "_read_ai_context", lambda running, modules: reads.append(modules) or {"odoo": {}})
    running, other = SimpleNamespace(), SimpleNamespace()
    assert ADAPTER.ai_context(app, route, running) == ADAPTER.ai_context(app, route, running) == {"odoo": {}}
    ADAPTER.ai_context(app, route, other)
    assert len(reads) == 2


def test_no_session_is_minted_from_route_names_for_a_route_the_adapter_signs_the_attacker_into(tmp_path):
    """The form of an online run: the model asked for a session minted from discovered auth endpoints, a route named
    ``/x/sessions/list`` was taken for a login, and the reproduction sent it credentials; the adapter had signed the
    attacker in through /web/session/authenticate already."""
    from types import SimpleNamespace

    from pyspector.verify.recipes_runtime import OPERATORS, OperatorContext, OperatorRefused, RequestRecipe

    app, public = granted_app(tmp_path)
    route = next(r for r in app.routes if r.path == "/example/read")            # auth='user', like the observed one
    route.extras["odoo_attacker"] = {"login": "pyspector-attacker", "password": "p"}
    descriptor = SimpleNamespace(finding_id="pys1-" + "e" * 16)
    mint = OPERATORS["mint-session-from-discovered-auth-endpoints"]
    with pytest.raises(OperatorRefused, match="signs the attacker in itself"):
        mint(RequestRecipe(), OperatorContext(descriptor=descriptor, app=app, route=route, adapter=ADAPTER), {})
    with pytest.raises(OperatorRefused, match="no authentication endpoint"):     # a public route: the adapter does not
        mint(RequestRecipe(), OperatorContext(descriptor=descriptor, app=app, route=public, adapter=ADAPTER), {})



def test_a_record_the_addon_allows_once_per_user_is_the_attackers_own_when_it_exists(tmp_path):
    """The form of an online run: the lane's follow-up asked again for the attacker's API-key record, which its first
    round had created, and the addon refused a second one ("An MCP record already exists for this user"), so the
    preconditions failed.  The attacker's own record is used, and its creation stays a setup step for a replay."""
    app, route = granted_app(tmp_path)
    odoo = PreconditionOdoo(owner_only=("x.chat.session",), once_per_user=("x.mcp.user",))
    ADAPTER.apply_preconditions(app, route, odoo, OBSERVED_PRECONDITIONS)
    again = ADAPTER.apply_preconditions(app, route, odoo, OBSERVED_PRECONDITIONS)
    assert [m for m, _ in odoo.created] == ["x.mcp.user", "x.chat.session", "x.chat.session"]
    assert "the attacker already had x.mcp.user 101 (the addon allows one)" in again["summary"]
    assert again["siblings"] == {"session_id": "103"}
    assert [s["path"].rsplit("/", 2)[-2] for s in again["setup"] if s["path"].endswith("/create")] == [
        "x.mcp.user", "x.chat.session"]



def test_a_record_with_a_field_its_model_has_not_fails_even_when_the_attacker_has_one(tmp_path):
    """The form of an online run: a suggestion stored the session's history under a field the model has not
    (``messages_data``); the create failed, and the attacker's session another suggestion had made was taken for "the
    one the addon allows", so the reproduction created nothing usable."""
    from pyspector.verify.adapters.odoo import OdooRpcError

    app, route = granted_app(tmp_path)
    odoo = PreconditionOdoo(owner_only=("x.chat.session",), once_per_user=("x.mcp.user",))
    ADAPTER.apply_preconditions(app, route, odoo, OBSERVED_PRECONDITIONS)
    invented = {"records": [{"model": "x.chat.session", "as": "session",
                             "values": {"user_id": "{{ATTACKER}}", "messages_data": "[]"}}],
                "siblings_from": {"session_id": "session"}}
    with pytest.raises(OdooRpcError, match="Invalid field"):
        ADAPTER.apply_preconditions(app, route, odoo, invented)


class ContextOdoo:
    """The administrator's JSON-RPC of an install whose dependency addon created 71 models before the 5 of the addon
    under test (the online run's), and which extends a model of Odoo's own."""

    def __init__(self) -> None:
        self.calls = 0
        mcp = [("x_mcp", "x.mcp.m%02d" % i) for i in range(70)] + [("x_mcp", "x.mcp.user")]
        own = [("example_addon", m) for m in ("x.chat.session", "x.chat.job", "x.chat.page", "x.chat.async",
                                              "x.chat.mixin")]
        self.models = [(400 + i, addon, model) for i, (addon, model) in enumerate(mcp + own)]
        self.data = ([("base", "model_res_partner", "ir.model", 80)]
                     + [(addon, "model_" + model.replace(".", "_"), "ir.model", rid) for rid, addon, model in self.models]
                     + [("example_addon", "model_res_partner", "ir.model", 80),
                        ("x_mcp", "group_ai_conversational", "res.groups", 31)])

    def request(self, spec: Any) -> Any:
        from tests.unit.test_verify_adapter_odoo import answer

        self.calls += 1
        params = (spec.json or {}).get("params") or {}
        if spec.path == "/web/session/authenticate":
            return answer({"jsonrpc": "2.0", "id": 1, "result": {"uid": 2}}, cookie="sid")
        model, method, args = params["model"], params["method"], params["args"]
        if (model, method) == ("ir.model.data", "search_read"):
            rows = [{"module": m, "name": n, "model": t, "res_id": r, "id": i}
                    for i, (m, n, t, r) in enumerate(self.data)]
            for field, op, value in args[0]:
                rows = [r for r in rows if (r[field] in value if op == "in" else r[field] == value)]
            return answer({"jsonrpc": "2.0", "id": 1, "result": rows})
        if (model, method) == ("res.groups", "read"):
            return answer({"jsonrpc": "2.0", "id": 1, "result": [{"id": 31, "name": "Conversational"}]})
        if (model, method) == ("ir.model", "read"):
            found = [{"id": rid, "model": name, "name": name.title()} for rid, _addon, name in self.models
                     if rid in args[0]]
            return answer({"jsonrpc": "2.0", "id": 1, "result": found})
        if (model, method) == ("ir.model.fields", "search_read"):
            names = next(value for field, _op, value in args[0] if field == "model")
            rows = [{"model": m, "name": f, "ttype": "text", "relation": False, "required": False}
                    for m in names for f in (("user_id", "name", "messages") if m == "x.chat.session" else ("name",))]
            return answer({"jsonrpc": "2.0", "id": 1, "result": rows})
        raise AssertionError((model, method))


def test_a_findings_own_addon_comes_first_in_the_installs_context(tmp_path):
    """The form of an online run: the addon under test was installed after a dependency that created 71 models, the
    context kept the first 25, and the model never saw the session model a hint had to create; it guessed its history
    field (``messages_json``) and the preconditions failed."""
    app, route = granted_app(tmp_path)
    odoo = ContextOdoo()
    context = ADAPTER.ai_context(app, route, odoo)["odoo"]
    models = [m["model"] for m in context["models"]]
    assert models[:5] == ["x.chat.session", "x.chat.job", "x.chat.page", "x.chat.async", "x.chat.mixin"]
    assert {"name": "messages", "type": "text", "relation": None} in context["models"][0]["fields"]
    assert len(models) == 25 and "res.partner" not in models                 # extended, not created by the install
    assert len(context["other_models"]) == 51 and "x.mcp.user" in context["other_models"]
    assert odoo.calls <= 7                                                    # not two calls per model


def test_what_a_hint_gave_the_attacker_is_every_later_plans_setup(tmp_path):
    """The form of an online run: one finding's hint had the administrator grant the attacker the addon's group and
    create its API-key record; a later finding's hint asked for a session only and was verified on that access, and
    its reproduction and every fix proof's fresh database lacked it (the app answered that access was denied)."""
    from types import SimpleNamespace

    from pyspector.verify.adapters.odoo import OdooRpcError

    app, _public = granted_app(tmp_path)
    route = next(r for r in app.routes if r.path == "/example/read")
    kept: List[Dict[str, Any]] = []
    route.extras["odoo_attacker"] = {"login": "pyspector-attacker", "password": "p", "prepared": [], "kept": kept,
                                     "kept_notes": []}
    odoo = PreconditionOdoo(owner_only=("x.chat.session",), once_per_user=("x.mcp.user",))
    first = ADAPTER.apply_preconditions(app, route, odoo, OBSERVED_PRECONDITIONS)
    assert [s["path"].rsplit("/", 2)[-2] for s in kept] == ["res.users", "res.users", "x.mcp.user"]
    assert all(s["path"] != "/web/session/authenticate" for s in first["setup"][1:])   # the attacker's own part only
    descriptor = SimpleNamespace(finding_id="pys1-" + "f" * 16)
    later = ADAPTER.setup_requests(app, route, descriptor)
    assert [s.path.rsplit("/", 2)[-2] for s in later[1:-1]] == ["res.users", "res.users", "x.mcp.user"]
    assert later[-1].json["params"]["login"] == "pyspector-attacker"
    session_only = {"records": [{"model": "x.chat.session", "as": "session",
                                 "values": {"user_id": "{{ATTACKER}}", "messages": "[]"}}],
                    "siblings_from": {"session_id": "session"}}
    second = ADAPTER.apply_preconditions(app, route, odoo, session_only)
    assert second["summary"].endswith("the attacker also keeps what earlier hints gave it in this database (the "
                                      "database's administrator granted the attacker x_mcp.group_ai_conversational "
                                      "and created x.mcp.user 101 for it)")
    # a hint that fails after its grant still leaves the grant in the database, and in every later plan's setup
    invented = {"groups": ["x_mcp.group_ai_conversational"],
                "records": [{"model": "x.chat.session", "as": "session",
                             "values": {"user_id": "{{ATTACKER}}", "messages_data": "[]"}}]}
    with pytest.raises(OdooRpcError, match="Invalid field"):
        ADAPTER.apply_preconditions(app, route, odoo, invented)
    assert [s["path"].rsplit("/", 2)[-2] for s in kept][-2:] == ["res.users", "res.users"]
