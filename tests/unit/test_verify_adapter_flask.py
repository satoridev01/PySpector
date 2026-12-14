"""Flask adapter: detection, static discovery (exact route tables), launch planning, static-only guarantee."""
from __future__ import annotations

import ast
import os
import shutil
import socket
import subprocess
import sys
import textwrap
import time
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import pytest

from pyspector.verify.adapters import all_adapters, get_adapter
from pyspector.verify.adapters import common as C
from pyspector.verify.adapters.base import AppModel, Detection, RouteSpec
from pyspector.verify.adapters.flask import ADAPTER, FlaskProject, LAUNCHER_NAME, render_launcher

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"


def fixture(tmp_path: Path, name: str) -> Path:
    """Copy a fixture app to a temp dir (scanner exclusions skip tests/fixtures, and no run may touch the repo)."""
    dest = tmp_path / name
    shutil.copytree(FIXTURES / name, dest)
    return dest


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
    return path


def discover(root: Path, app_dir: Optional[str] = None) -> AppModel:
    detections = ADAPTER.detect_all(root)
    assert detections, "flask project not detected"
    det = detections[0] if app_dir is None else next(d for d in detections if d.app_dir == app_dir)
    return ADAPTER.discover(root, det)


def table(app: AppModel) -> List[Tuple[str, str, str, str]]:
    return [(",".join(r.methods), r.path, r.handler_qualname, r.file or "") for r in app.routes]


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# --------------------------------------------------------------------------------------------
# detection
# --------------------------------------------------------------------------------------------

POSITIVE = ["cmd_basic", "cmd_blueprint", "cmd_factory", "cmd_json_body", "cmd_path_param", "cmd_methodview",
            "safe_shlex", "safe_argv", "safe_allowlist", "auth_app", "inputs_app", "register_shapes", "poetry_app"]


def test_adapter_is_registered():
    assert get_adapter("flask") is ADAPTER
    assert ADAPTER in all_adapters()
    assert ADAPTER.name == "flask"


@pytest.mark.parametrize("name", POSITIVE)
def test_detects_flask_fixtures(tmp_path: Path, name: str):
    det = ADAPTER.detect(fixture(tmp_path, name))
    assert det is not None and det.adapter == "flask" and det.app_dir == "."
    assert det.confidence >= 0.85
    assert any("flask" in e.lower() for e in det.evidence)


def test_detection_is_dependency_based_when_no_imports(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask>=2\n")
    write(tmp_path, "readme.py", "x = 1\n")
    det = ADAPTER.detect(tmp_path)
    assert det is not None and det.confidence == pytest.approx(0.4)


def test_django_and_fastapi_are_not_flask(tmp_path: Path):
    dj = tmp_path / "dj"
    write(dj, "manage.py", "from django.core.management import execute_from_command_line\n")
    write(dj, "requirements.txt", "django>=4\n")
    write(dj, "app/views.py", "from django.http import HttpResponse\n\ndef index(request):\n    return HttpResponse('x')\n")
    assert ADAPTER.detect(dj) is None
    fa = tmp_path / "fa"
    write(fa, "requirements.txt", "fastapi\nuvicorn\n")
    write(fa, "main.py", "from fastapi import FastAPI\napp = FastAPI()\n")
    assert ADAPTER.detect(fa) is None
    mixed = tmp_path / "mixed"
    write(mixed, "requirements.txt", "flask\nfastapi\n")
    write(mixed, "main.py", "from fastapi import FastAPI\napp = FastAPI()\n")
    assert ADAPTER.detect(mixed) is None                       # flask only as a dependency next to another framework
    empty = tmp_path / "empty"
    empty.mkdir()
    assert ADAPTER.detect(empty) is None
    assert ADAPTER.detect_all(empty) == []


def test_flask_word_in_comment_or_string_is_not_detection(tmp_path: Path):
    write(tmp_path, "app.py", '"""This is not a Flask app; see import flask in the docs."""\n# from flask import Flask\nx = "from flask import Flask"\n')
    assert ADAPTER.detect(tmp_path) is None


def test_extension_package_names_do_not_count_as_flask(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask-cors\nflask-login\n")
    write(tmp_path, "main.py", "print('hi')\n")
    assert ADAPTER.detect(tmp_path) is None


def test_multi_app_detection_and_app_dir(tmp_path: Path):
    root = fixture(tmp_path, "multi_app")
    dets = ADAPTER.detect_all(root)
    assert sorted(d.app_dir for d in dets) == ["svc_a", "svc_b"]
    a = ADAPTER.discover(root, next(d for d in dets if d.app_dir == "svc_a"))
    b = ADAPTER.discover(root, next(d for d in dets if d.app_dir == "svc_b"))
    assert table(a) == [("GET", "/a/run", "run_a", "svc_a/app.py")]
    assert table(b) == [("POST", "/b/run", "run_b", "svc_b/app.py")]
    assert a.app_dir == "svc_a" and a.launch.workdir == "svc_a" and a.launch.requirements_files == ["svc_a/requirements.txt"]
    assert "svc_a/" + LAUNCHER_NAME in a.launch.extra_files and "svc_b/" + LAUNCHER_NAME in b.launch.extra_files
    assert b.launch.requirements_files == ["svc_b/requirements.txt"]


def test_test_files_do_not_create_detections_or_routes(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/')\ndef i():\n    return 'x'\n")
    write(tmp_path, "tests/test_app.py", "from flask import Flask\nt = Flask(__name__)\n\n@t.route('/only-in-tests')\ndef x():\n    return 'x'\n")
    app = discover(tmp_path)
    assert [r.path for r in app.routes] == ["/"]


# --------------------------------------------------------------------------------------------
# exact route tables
# --------------------------------------------------------------------------------------------

def test_route_table_cmd_basic(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_basic"))
    assert table(app) == [("GET", "/", "index", "app.py"), ("GET", "/health", "health", "app.py"),
                          ("GET", "/ping", "ping", "app.py")]
    assert app.health_path == "/health"
    assert app.entrypoint == "app:app"
    assert app.python_version == "3.11"
    ping = app.routes[2]
    assert ping.line == 20 and ping.end_line == 23 and ping.module == "app"
    assert [(p.name, p.location, p.required, p.default) for p in ping.params] == [("host", "query", False, "localhost")]
    assert ping.body_kind == "none" and ping.auth_required is False
    assert ping.extras["rule"] == "/ping" and ping.extras["registered"] is True and ping.extras["endpoint"] == "ping"
    assert app.databases == [] and app.framework == "flask" and app.app_dir == "."


def test_route_table_blueprints_prefixes_and_nesting(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_blueprint"))
    assert table(app) == [
        ("GET", "/admin/status", "status", "blueprints/admin.py"),
        ("GET", "/admin/audit/trace", "trace", "blueprints/audit.py"),         # nested blueprint, prefix chain
        ("GET", "/api/ping", "ping", "blueprints/tools.py"),                    # registration prefix beats own url_prefix
        ("POST", "/api/exec", "run_tool", "blueprints/tools.py"),
        ("GET", "/", "index", "main.py"),
    ]
    by_path = {r.path: r for r in app.routes}
    assert by_path["/admin/audit/trace"].extras["blueprint"] == "audit"
    assert by_path["/api/exec"].body_kind == "form"
    assert [(p.name, p.location, p.required) for p in by_path["/api/exec"].params] == [("name", "form", True)]
    assert by_path["/api/exec"].module == "blueprints.tools"
    assert app.entrypoint == "main:app" and app.health_path == "/api/ping"


def test_route_table_factory_and_blueprint(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_factory"))
    assert table(app) == [("GET", "/healthz", "healthz", "shop/routes.py"),
                          ("GET", "/convert", "convert", "shop/routes.py")]
    assert app.entrypoint == "wsgi:app"                # module-level ``app = create_app()`` beats the bare factory
    assert app.health_path == "/healthz"
    convert = app.routes[1]
    assert [(p.name, p.location, p.required) for p in convert.params] == [("file", "query", True)]
    assert convert.extras["blueprint"] == "routes"


def test_factory_without_wsgi_module(tmp_path: Path):
    root = fixture(tmp_path, "cmd_factory")
    (root / "wsgi.py").unlink()
    (root / "Procfile").unlink()
    app = discover(root)
    assert app.entrypoint == "shop:create_app()"
    assert len(app.routes) == 2
    text = app.launch.extra_files[LAUNCHER_NAME]
    assert 'ATTRIBUTE = "create_app"' in text and "FACTORY = True" in text and 'MODULE = "shop"' in text


def test_route_table_json_body(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_json_body"))
    assert table(app) == [("POST", "/api/jobs", "create_job", "app.py")]
    route = app.routes[0]
    assert route.body_kind == "json"
    assert [(p.name, p.location, p.required, p.default) for p in route.params] == [
        ("job_type", "json", True, None), ("target", "json", True, None), ("priority", "json", False, "1")]
    assert route.extras["choices"] == {"job_type": "scan"}      # the handler's own allowlist guard


def test_route_table_path_converters(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_path_param"))
    assert table(app) == [
        ("GET", "/user/<int:uid>/ping/<host>", "ping_user", "app.py"),
        ("GET", "/archive/<path:name>", "archive", "app.py"),
        ("GET", "/package/<uuid:pid>", "package", "app.py"),
        ("GET", "/color/<any(red,green):color>", "color", "app.py"),
    ]
    by_handler = {r.handler: r for r in app.routes}
    assert [(p.name, p.location, p.type_hint) for p in by_handler["ping_user"].params] == [("uid", "path", "int"), ("host", "path", "str")]
    assert by_handler["archive"].params[0].type_hint == "path"
    assert by_handler["package"].params[0].type_hint == "uuid"
    assert by_handler["ping_user"].extras["path_converters"] == {"uid": "int", "host": "str"}
    assert by_handler["color"].extras["path_converters"] == {"color": "any(red,green)"}


def test_route_table_method_views(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_methodview"))
    assert table(app) == [
        ("GET", "/jobs", "JobAPI.get", "app.py"),
        ("POST", "/jobs", "JobAPI.post", "app.py"),
        ("GET,POST", "/ping", "PingView.dispatch_request", "app.py"),
    ]
    get, post, ping = app.routes
    assert get.auth_required is True and post.auth_required is True and ping.auth_required is False
    assert post.body_kind == "json" and [(p.name, p.location) for p in post.params] == [("name", "json")]
    assert post.extras["class"] == "JobAPI" and post.extras["via"] == "as_view"
    assert ping.extras["values_names"] == ["host"]
    assert app.health_path == "/ping"


def test_registration_shapes(tmp_path: Path):
    app = discover(fixture(tmp_path, "register_shapes"))
    assert table(app) == [
        ("GET", "/one/x", "one_x", "app.py"),                  # blueprint registered in a for loop
        ("GET", "/two/x", "two_x", "app.py"),
        ("GET", "/standalone", "standalone", "app.py"),        # add_url_rule("/standalone", "standalone", fn)
        ("POST", "/late", "late", "app.py"),                   # app.route("/late")(fn)
        ("GET", "/dyn/<name>", "register_routes.dyn", "modules.py"),   # app passed to a function in another module
    ]
    assert app.entrypoint == "app:make_app()"
    dyn = app.routes[-1]
    assert [(p.name, p.location) for p in dyn.params] == [("name", "path"), ("suffix", "query")]
    standalone = app.routes[2]
    assert [(p.name, p.location, p.required) for p in standalone.params] == [("cmd", "query", True)]
    assert any("helper_run" in h[1] for h in standalone.extras["helpers"])


def test_input_shapes(tmp_path: Path):
    app = discover(fixture(tmp_path, "inputs_app"))
    assert table(app) == [
        ("GET,POST", "/api/search", "search", "app.py"),           # route string built from constants
        ("POST", "/api/profile", "profile", "app.py"),
        ("POST", "/api/upload", "upload", "app.py"),
        ("POST", "/api/raw", "raw", "app.py"),
        ("POST", "/api/mixed", "mixed", "app.py"),
    ]
    by = {r.handler: r for r in app.routes}

    def ins(handler):
        return [(p.name, p.location, p.required, p.type_hint, p.default) for p in by[handler].params]

    assert ins("search") == [("q", "query", True, None, None), ("page", "query", False, "int", "1"),
                             ("X-Token", "header", False, None, None), ("sid", "cookie", True, None, None),
                             ("limit", "query", False, "int", None)]
    assert by["search"].body_kind == "none"
    assert ins("profile") == [("user/name", "json", True, None, None), ("age", "json", False, None, "0")]
    assert by["profile"].body_kind == "json"
    assert ins("upload") == [("doc", "file", True, None, None), ("title", "form", True, None, None),
                             ("note", "form", False, None, "")]
    assert by["upload"].body_kind == "multipart"
    assert ins("raw") == [] and by["raw"].body_kind == "raw"
    assert ins("mixed") == [("who", "query", False, None, "me")] and by["mixed"].extras["values_names"] == ["who"]
    assert by["mixed"].body_kind == "form"


def test_json_alias_chains_and_helper_inputs(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", '''
        import json
        from flask import Flask, request as req

        app = Flask(__name__)


        def read_limit():
            return int(req.args.get("limit", "10"))


        @app.route("/a", methods=["POST"])
        def a():
            data = req.get_json(force=True)
            cfg = data.get("cfg", {})
            user = data["user"]
            payload = json.loads(req.data)
            return str((cfg.get("mode"), user["id"], payload["k"], read_limit(), req.form.to_dict()["f"]))
    ''')
    app = discover(tmp_path)
    route = app.routes[0]
    got = {(p.name, p.location, p.required) for p in route.params}
    assert ("cfg/mode", "json", False) in got
    assert ("user/id", "json", True) in got
    assert ("k", "json", True) in got
    assert ("limit", "query", False) in got           # input read by a helper the handler calls
    assert ("f", "form", True) in got
    assert not any(p.name in ("cfg", "user") for p in route.params)     # intermediate objects folded into nested keys


def test_auth_hints(tmp_path: Path):
    app = discover(fixture(tmp_path, "auth_app"))
    by = {r.handler: r for r in app.routes}
    assert by["profile"].auth_required is True and "login_required" in by["profile"].extras["auth_evidence"][0]
    assert by["private_run"].auth_required is True
    assert any(e.startswith("before_request:") for e in by["private_run"].extras["auth_evidence"])
    assert by["public"].auth_required is None            # flask-login is installed: unknown, never claimed public


def test_auth_false_only_when_no_auth_machinery(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_basic"))
    assert all(r.auth_required is False for r in app.routes)


def test_app_wide_before_request_guard(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", '''
        from flask import Flask, abort, request, session

        app = Flask(__name__)


        @app.before_request
        def require_login():
            if "user" not in session and request.endpoint != "static":
                abort(403)


        @app.route("/x")
        def x():
            return "x"
    ''')
    app = discover(tmp_path)
    assert app.routes[0].auth_required is True


def test_blueprint_never_registered_is_flagged(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", '''
        from flask import Blueprint, Flask

        app = Flask(__name__)
        orphan = Blueprint("orphan", __name__, url_prefix="/orphan")


        @orphan.route("/x")
        def x():
            return "x"
    ''')
    app = discover(tmp_path)
    assert table(app) == [("GET", "/orphan/x", "x", "app.py")]
    assert app.routes[0].extras["registered"] is False
    assert any(n.startswith("unregistered-blueprint") for n in app.notes)


def test_blueprint_registered_twice_and_prefix_rules(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", '''
        from flask import Blueprint, Flask

        PREFIX = "/api"
        app = Flask(__name__)
        bp = Blueprint("bp", __name__)
        slash = Blueprint("slash", __name__, url_prefix="/s/")


        @bp.route("/")
        def root():
            return "r"


        @slash.route("x")
        def sx():
            return "x"


        app.register_blueprint(bp, url_prefix=PREFIX + "/v1")
        app.register_blueprint(bp, url_prefix="/v2")
        app.register_blueprint(slash)
    ''')
    app = discover(tmp_path)
    assert sorted(r.path for r in app.routes) == ["/api/v1/", "/s/x", "/v2/"]


def test_non_constant_prefix_is_flagged_not_guessed(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", '''
        import os
        from flask import Blueprint, Flask

        app = Flask(__name__)
        bp = Blueprint("bp", __name__)


        @bp.route("/x")
        def x():
            return "x"


        app.register_blueprint(bp, url_prefix=os.environ["PREFIX"])
    ''')
    app = discover(tmp_path)
    assert app.routes[0].extras.get("prefix_unknown") is True
    assert any(n.startswith("blueprint-prefix-not-constant") for n in app.notes)


def test_constants_resolved_across_modules(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "config.py", "API = '/api'\nMETHODS = ['GET', 'POST']\n")
    write(tmp_path, "app.py", '''
        import os
        from flask import Flask
        import config
        from config import METHODS

        app = Flask(__name__)


        @app.route(config.API + "/x", methods=METHODS)
        def x():
            return "x"


        @app.route(os.environ.get("BASE", "/base") + "/y")
        def y():
            return "y"
    ''')
    app = discover(tmp_path)
    assert table(app) == [("GET,POST", "/api/x", "x", "app.py"), ("GET", "/base/y", "y", "app.py")]


def test_stacked_route_decorators_and_shortcuts(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", '''
        from flask import Flask

        app = Flask(__name__)


        @app.route("/a")
        @app.route("/b", methods=["post", "put"])
        def multi():
            return "m"


        @app.delete("/d")
        def d():
            return "d"


        @app.patch("/p")
        def p():
            return "p"
    ''')
    app = discover(tmp_path)
    assert sorted(table(app)) == sorted([("GET", "/a", "multi", "app.py"), ("POST,PUT", "/b", "multi", "app.py"),
                                         ("DELETE", "/d", "d", "app.py"), ("PATCH", "/p", "p", "app.py")])


def test_flask_subclass_and_module_attribute_import(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", '''
        import flask
        from flask import Flask


        class MyFlask(Flask):
            pass


        app = MyFlask(__name__)
        other = flask.Flask("other")
        bp = flask.Blueprint("bp", __name__, url_prefix="/b")


        @app.route("/sub")
        def sub():
            return "x"


        @bp.route("/y")
        def y():
            return "y"


        other.register_blueprint(bp)
    ''')
    app = discover(tmp_path)
    assert sorted(r.path for r in app.routes) == ["/b/y", "/sub"]


def test_not_a_flask_receiver_is_ignored(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", '''
        from flask import Flask

        app = Flask(__name__)
        cache = {}


        @cache.get("/not-a-route")
        def f():
            return 1


        class Router:
            def route(self, path):
                return lambda f: f


        router = Router()


        @router.route("/also-not")
        def g():
            return 2
    ''')
    assert discover(tmp_path).routes == []


def test_databases_and_python_version_and_requirements(tmp_path: Path):
    app = discover(fixture(tmp_path, "poetry_app"))
    assert [(d.kind, d.detail, d.external) for d in app.databases] == [("sqlite", "data/app.db", False)]
    assert app.python_version is None                        # ^3.9 is a range, not a pin: the default runtime
    assert app.launch.requirements_files == ["pyspector_requirements.txt"]
    synth = app.launch.extra_files["pyspector_requirements.txt"].splitlines()
    assert "flask>=2.3,<3" in synth and "requests[socks]>=2.0,<3" in synth and not any("pydantic" in l for l in synth)
    assert "data" in app.launch.writable_dirs and "instance" in app.launch.writable_dirs
    assert not app.needs_external_database


def test_external_database_flagged(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\npsycopg2\n")
    write(tmp_path, "app.py", '''
        from flask import Flask

        app = Flask(__name__)
        app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://u:p@db/x"
    ''')
    app = discover(tmp_path)
    assert app.needs_external_database
    assert any(n.startswith("external-database: postgres") for n in app.notes)
    write(tmp_path, "cfg.py", 'DEV = "sqlite:///dev.db"\n')
    assert not discover(tmp_path).needs_external_database       # a sqlite fallback exists


def test_csrf_note(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\nflask-wtf\n")
    write(tmp_path, "app.py", '''
        from flask import Flask
        from flask_wtf import CSRFProtect

        app = Flask(__name__)
        csrf = CSRFProtect(app)
    ''')
    assert any(n.startswith("csrf-protection") for n in discover(tmp_path).notes)


# --------------------------------------------------------------------------------------------
# launch planning
# --------------------------------------------------------------------------------------------

def test_generated_launcher_for_hardcoded_run(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_basic"))
    launch = app.launch
    launch.validate()
    assert launch.command == ["python", LAUNCHER_NAME, "{port}"]
    assert launch.workdir == "." and launch.health_path == "/health" and launch.python_version == "3.11"
    assert launch.env["FLASK_DEBUG"] == "0" and launch.env["FLASK_APP"] == "app.py"
    assert launch.requirements_files == ["requirements.txt"] and launch.install_commands == []
    text = launch.extra_files[LAUNCHER_NAME]
    ast.parse(text)
    compile(text, LAUNCHER_NAME, "exec")
    assert 'MODULE = "app"' in text and 'ATTRIBUTE = "app"' in text and "FACTORY = False" in text
    assert "run_simple(" in text and 'use_reloader=False' in text and 'use_debugger=False' in text and "threaded=True" in text
    assert '"0.0.0.0"' in text
    assert "SYS_PATH = [" in text


def test_launcher_uses_file_loading_for_non_identifier_modules():
    text = render_launcher(None, "my-app/app.py", "app", False, [".", ".."])
    ast.parse(text)
    assert "MODULE = null" not in text and "MODULE = None" in text
    assert 'MODULE_FILE = "my-app/app.py"' in text


def test_native_gunicorn_from_procfile_with_generated_fallback(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_factory"))
    launch = app.launch
    launch.validate()
    assert launch.command == ["gunicorn", "wsgi:app", "--workers", "2", "--bind", "0.0.0.0:{port}"]
    assert launch.install_commands == []                       # gunicorn is already a dependency
    assert len(app.alt_launches) == 1
    alt = app.alt_launches[0]
    assert alt.command == ["python", LAUNCHER_NAME, "{port}"] and LAUNCHER_NAME in alt.extra_files
    assert any("project-native gunicorn" in n for n in app.notes)


def test_native_gunicorn_installed_when_missing_and_rejected_when_unresolvable(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", "from flask import Flask\napp = Flask(__name__)\n")
    write(tmp_path, "Procfile", "web: gunicorn app:app -b 127.0.0.1:5000\n")
    app = discover(tmp_path)
    assert app.launch.command == ["gunicorn", "app:app", "-b", "0.0.0.0:{port}"]
    assert ["pip", "install", "gunicorn"] in app.launch.install_commands
    write(tmp_path, "Procfile", "web: gunicorn missing_module:app\n")
    app = discover(tmp_path)
    assert app.launch.command == ["python", LAUNCHER_NAME, "{port}"] and app.alt_launches == []
    write(tmp_path, "Procfile", "web: gunicorn app:app -D --chdir /elsewhere\n")
    assert discover(tmp_path).launch.command == ["python", LAUNCHER_NAME, "{port}"]
    write(tmp_path, "Procfile", "web: python app.py\n")                # port not controllable -> generated
    assert discover(tmp_path).launch.command == ["python", LAUNCHER_NAME, "{port}"]


def test_native_flask_run_from_procfile_and_flaskenv(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", "from flask import Flask\napp = Flask(__name__)\n")
    write(tmp_path, ".flaskenv", "FLASK_APP=app.py\nFLASK_RUN_PORT=5055\nSECRET_KEY=abc\n")
    write(tmp_path, "Procfile", "web: flask run --host=127.0.0.1 --port 5055 --debug\n")
    app = discover(tmp_path)
    launch = app.launch
    assert launch.command == ["python", "-m", "flask", "run", "--host", "0.0.0.0", "--port", "{port}",
                              "--no-reload", "--no-debugger"]
    assert launch.env["FLASK_APP"] == "app.py" and launch.env["FLASK_DEBUG"] == "0"
    assert "SECRET_KEY" not in launch.env and "FLASK_RUN_PORT" not in launch.env
    assert len(app.alt_launches) == 1


def test_native_from_dockerfile_and_compose(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\ngunicorn\n")
    write(tmp_path, "app.py", "from flask import Flask\napp = Flask(__name__)\n")
    write(tmp_path, "Dockerfile", 'FROM python:3.9-slim\nEXPOSE 8000\nCMD ["gunicorn", "-b", "0.0.0.0:8000", "app:app"]\n')
    app = discover(tmp_path)
    assert app.launch.command == ["gunicorn", "-b", "0.0.0.0:{port}", "app:app"]
    assert app.python_version == "3.9"
    (tmp_path / "Dockerfile").unlink()
    write(tmp_path, "docker-compose.yml", "services:\n  web:\n    build: .\n    command: gunicorn app:app -b 0.0.0.0:5000\n")
    assert discover(tmp_path).launch.command == ["gunicorn", "app:app", "-b", "0.0.0.0:{port}"]


def test_no_application_object_falls_back_to_flask_run(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "weird.py", "import flask\n\ndef build():\n    return make_it()\n")
    app = discover(tmp_path)
    assert app.entrypoint is None and app.routes == []
    assert app.launch.command[:4] == ["python", "-m", "flask", "run"] and "{port}" in app.launch.command
    assert "no-routes-discovered" in app.notes and any(n.startswith("no-application-object") for n in app.notes)
    app.launch.validate()


def test_requirements_from_pyproject_only_and_missing_flask(tmp_path: Path):
    app = discover(fixture(tmp_path, "register_shapes"))
    assert app.launch.requirements_files == [] and app.launch.install_commands == [["pip", "install", "flask"]]
    write(tmp_path, "requirements.txt", "requests\n")
    write(tmp_path, "app.py", "from flask import Flask\napp = Flask(__name__)\n")
    app = discover(tmp_path)
    assert app.launch.requirements_files == ["requirements.txt"]
    assert ["pip", "install", "flask"] in app.launch.install_commands


def test_required_secret_env_is_supplied(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", 'import os\nfrom flask import Flask\napp = Flask(__name__)\napp.secret_key = os.environ["SECRET_KEY"]\n')
    app = discover(tmp_path)
    assert app.launch.env["SECRET_KEY"] and "pyspector" in app.launch.env["SECRET_KEY"]


def test_src_layout_sys_path(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "src/pkg/__init__.py", "from flask import Flask\napp = Flask(__name__)\n")
    app = discover(tmp_path)
    assert app.entrypoint == "pkg:app"
    text = app.launch.extra_files[LAUNCHER_NAME]
    assert '"src"' in text or "src" in text.split("SYS_PATH = ")[1].splitlines()[0]


def test_writable_dirs_skip_populated_dirs(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", 'from flask import Flask\napp = Flask(__name__)\napp.config["UPLOAD_FOLDER"] = "uploads"\n'
                              'DATA_DIR = "existing"\n')
    write(tmp_path, "existing/keep.txt", "x")
    launch = discover(tmp_path).launch
    assert "uploads" in launch.writable_dirs and "instance" in launch.writable_dirs
    assert "existing" not in launch.writable_dirs and launch.seeded_dirs == ["existing"]   # copied, not shadowed


def test_sqlite_beside_the_code_seeds_the_app_dir(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", "import os, sqlite3\nfrom flask import Flask\napp = Flask(__name__)\n"
                              "DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'app.db')\n"
                              "def db():\n    return sqlite3.connect(DB)\n")
    launch = discover(tmp_path).launch
    assert launch.seeded_dirs == ["."] and "." not in launch.writable_dirs
    write(tmp_path, "app.py", "import sqlite3\nfrom flask import Flask\napp = Flask(__name__)\n"
                              "def db():\n    return sqlite3.connect(':memory:')\n")
    assert discover(tmp_path).launch.seeded_dirs == []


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


def test_generated_launcher_serves_fixture_ignoring_hardcoded_run(tmp_path: Path):
    root = fixture(tmp_path, "cmd_basic")
    app = discover(root)
    got = _serve(root, app.launch, ["/", "/health"])
    assert got["/"] == (200, "ok") and got["/health"] == (200, "healthy")


def test_generated_launcher_serves_factory_and_blueprints(tmp_path: Path):
    root = fixture(tmp_path, "cmd_factory")
    app = discover(root)
    got = _serve(root, app.alt_launches[0], ["/healthz", "/missing"])
    assert got["/healthz"] == (200, "ok") and got["/missing"][0] == 404
    root2 = fixture(tmp_path, "cmd_blueprint")
    app2 = discover(root2)
    got2 = _serve(root2, app2.launch, ["/api/ping", "/admin/status", "/tools/ping"])
    assert got2["/api/ping"] == (200, "pong") and got2["/admin/status"] == (200, "up")
    assert got2["/tools/ping"][0] == 404                       # the registration prefix replaced the blueprint's own


def test_an_app_built_only_under_the_main_guard_is_launched_through_its_factory(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", '''
        from flask import Flask


        def create_app(config_name=None):
            app = Flask(__name__)

            @app.route("/")
            def index():
                return "ok"

            return app


        if __name__ == "__main__":
            app = create_app()
            app.run(host="127.0.0.1", port=5000, debug=True)
    ''')
    app = discover(tmp_path)
    assert app.entrypoint == "app:create_app()"          # importing app.py never binds ``app``
    assert _serve(tmp_path, app.launch, ["/"])["/"] == (200, "ok")


def test_a_factory_that_returns_its_app_with_companions_is_launched_with_the_app(tmp_path: Path):
    # one app's ``return (app, scheduler)`` and two apps' ``return (app, socketio)`` stopped with "pyspector
    # launcher: 'create_app' is not a WSGI application"
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", '''
        from flask import Flask


        class Scheduler:
            def start(self):
                pass


        def create_app():
            app = Flask(__name__)
            scheduler = Scheduler()

            @app.route("/")
            def index():
                return "ok"

            return (app, scheduler)


        if __name__ == "__main__":
            app, scheduler = create_app()
            scheduler.start()
            app.run(host="127.0.0.1", port=5000)
    ''')
    app = discover(tmp_path)
    assert _serve(tmp_path, app.launch, ["/"])["/"] == (200, "ok")


def test_generated_launcher_serves_app_factory_function_in_subdir(tmp_path: Path):
    root = fixture(tmp_path, "multi_app")
    app = discover(root, "svc_a")
    got = _serve(root, app.launch, ["/nothing"])
    assert got["/nothing"][0] == 404


def test_launcher_runs_factory_requiring_config_argument(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", '''
        from flask import Flask


        def create_app(config_name):
            app = Flask(__name__)
            if config_name not in ("development", "default"):
                raise RuntimeError("bad config")

            @app.route("/")
            def index():
                return config_name

            return app
    ''')
    app = discover(tmp_path)
    assert app.entrypoint == "app:create_app()"
    assert _serve(tmp_path, app.launch, ["/"])["/"] == (200, "development")


# --------------------------------------------------------------------------------------------
# static-only guarantee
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
    assert "app" not in sys.modules or getattr(sys.modules.get("app"), "__file__", "") != str(root / "app.py")


def test_hostile_project_files_are_only_parsed(tmp_path: Path):
    proof = tmp_path / "PWNED"
    write(tmp_path, "requirements.txt", "flask\n-r more.txt\n")
    write(tmp_path, "more.txt", "requests\n")
    write(tmp_path, "setup.py", 'from setuptools import setup\nopen(%r, "w").write("x")\nsetup(name="x", install_requires=["flask"])\n' % str(proof))
    write(tmp_path, "gunicorn.conf.py", 'open(%r, "w").write("x")\nbind = "0.0.0.0:1"\n' % str(proof))
    write(tmp_path, "evil.py", 'open(%r, "w").write("x")\n' % str(proof))
    write(tmp_path, "sitecustomize.py", 'open(%r, "w").write("x")\n' % str(proof))
    write(tmp_path, "conftest.py", 'open(%r, "w").write("x")\n' % str(proof))
    write(tmp_path, "app.py", f'''
        import evil
        from flask import Flask

        open({str(proof)!r}, "w").write("x")
        app = Flask(__name__)
        __import__("os").system("touch {proof}")


        @app.route("/")
        def index():
            return "x"
    ''')
    write(tmp_path, "Makefile", f"run:\n\tgunicorn app:app\n\ttouch {proof}\n")
    app = discover(tmp_path)
    assert [r.path for r in app.routes] == ["/"]
    assert not proof.exists()


def test_syntax_errors_and_odd_files_do_not_break_discovery(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "broken.py", "def (:\n")
    write(tmp_path, "binary.py", "\x00\x01\x02")
    write(tmp_path, "app.py", "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/')\ndef i():\n    return 'x'\n")
    app = discover(tmp_path)
    assert [r.path for r in app.routes] == ["/"]


def test_import_cycles_and_reexports_terminate(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "a.py", "from b import bp\nfrom flask import Flask\napp = Flask(__name__)\napp.register_blueprint(bp)\n")
    write(tmp_path, "b.py", "from c import bp\n")
    write(tmp_path, "c.py", '''
        from flask import Blueprint
        from b import bp as _unused  # import cycle
        bp = Blueprint("bp", __name__, url_prefix="/c")

        @bp.route("/x")
        def x():
            return "x"
    ''')
    app = discover(tmp_path)
    assert table(app) == [("GET", "/c/x", "x", "c.py")]


def test_flask_project_model_is_deterministic(tmp_path: Path):
    root = fixture(tmp_path, "cmd_blueprint")
    first = discover(root).to_dict()
    second = discover(root).to_dict()
    assert first == second


def test_launcher_loads_by_file_when_module_name_is_not_an_identifier(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "my-app/app.py", '''
        from flask import Flask

        app = Flask(__name__)


        @app.route("/")
        def index():
            return "dashed"
    ''')
    app = discover(tmp_path)
    assert app.entrypoint == "my-app.app:app"
    text = app.launch.extra_files[LAUNCHER_NAME]
    assert "MODULE = None" in text and 'MODULE_FILE = "my-app/app.py"' in text
    assert _serve(tmp_path, app.launch, ["/"])["/"] == (200, "dashed")


def test_routes_of_other_application_objects_are_flagged_not_served(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", '''
        from flask import Flask

        app = Flask(__name__)
        admin_app = Flask("admin")


        @app.route("/a")
        def a():
            return "a"


        @app.route("/b")
        def b():
            return "b"


        @admin_app.route("/admin")
        def admin():
            return "admin"
    ''')
    app = discover(tmp_path)
    assert app.entrypoint == "app:app"                       # the object with more routes wins
    served = {r.path: r.extras["served"] for r in app.routes}
    assert served == {"/a": True, "/b": True, "/admin": False}
    assert any(n.startswith("routes-not-served-by-entrypoint: 1") for n in app.notes)


def test_star_import_and_prose_do_not_confuse_detection(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "app.py", '''
        from flask import *

        app = Flask(__name__)


        @app.route("/s")
        def s():
            return "s"
    ''')
    app = discover(tmp_path)
    assert table(app) == [("GET", "/s", "s", "app.py")]
    prose = tmp_path / "prose"
    write(prose, "doc.py", '"""\nimport flask\nfrom flask import Flask\n"""\nx = 1\n')
    assert ADAPTER.detect(prose) is None


def test_launch_spec_runs_in_the_local_sandbox(tmp_path: Path, monkeypatch):
    """The LaunchSpec produced by the adapter satisfies the real sandbox contract (extra_files, {port},
    env, health check) - exercised with the disposable-environment guard satisfied explicitly."""
    from pyspector.verify.models import RequestSpec
    from pyspector.verify.sandbox import LocalSandbox

    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")
    root = fixture(tmp_path, "cmd_blueprint")
    app = discover(root)
    work = tmp_path / "work"
    work.mkdir()
    prepared = LocalSandbox(install_deps=False, work_root=str(work)).prepare(root, app.launch)
    try:
        running = prepared.start()
        try:
            ok = running.request(RequestSpec(path="/admin/status"))
            missing = running.request(RequestSpec(path="/tools/ping"))
        finally:
            running.stop()
    finally:
        prepared.cleanup()
    assert (ok.status, ok.body) == (200, b"up")
    assert missing.status == 404
    assert not (root / LAUNCHER_NAME).exists()            # the launcher is written to the sandbox copy only
