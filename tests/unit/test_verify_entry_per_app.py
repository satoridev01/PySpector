"""A directory with several application objects (FastAPI apps of sibling modules: one project has five, another
two; Flask apps of sibling modules): the one launched served only its own routes and answered 404 to every request
for the others, or its own route of the same path.  A finding whose route another object serves is verified on that
object's own launch."""
from __future__ import annotations

import textwrap
from dataclasses import replace
from pathlib import Path

from pyspector.verify.adapters.fastapi import FastAPIAdapter

HUB = '''
from fastapi import FastAPI

hub = FastAPI()


@hub.get("/health")
def health():
    return {"ok": True}
'''

ENGINE = '''
import os

from fastapi import FastAPI

app = FastAPI()


@app.post("/api/ops/commands")
def run(cmd: str):
    os.system("echo " + cmd)
    return {"ok": True}
'''


def project(tmp_path: Path) -> Path:
    (tmp_path / "requirements.txt").write_text("fastapi\nuvicorn\n")
    for rel, text in (("hub/__init__.py", ""), ("hub/app.py", HUB), ("ops/__init__.py", ""), ("ops/engine.py", ENGINE)):
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text))
    return tmp_path


def route(app, path):
    return next(r for r in app.routes if r.path == path)


def test_each_application_object_has_its_entry_and_serves_its_own_routes(tmp_path):
    root = project(tmp_path)
    adapter = FastAPIAdapter()
    detection = adapter.detect(root)
    app = adapter.discover(root, detection)
    assert sorted(app.entries.values()) == ["hub/app.py:hub", "ops/engine.py:app"]
    ops = next(e for e in app.entries.values() if e.startswith("ops/"))
    other = app if app.entry == ops else adapter.discover(root, replace(detection, entry=ops))
    assert other.entry == ops and route(other, "/api/ops/commands").extras["served"] is True
    assert "ops.engine" in "".join(other.launch.extra_files.get("pyspector_launch.py", "").split())


def test_the_engine_verifies_a_route_on_the_entry_that_serves_it(tmp_path):
    from pyspector.verify.engine import VerificationEngine
    from test_report_v2_support import make_descriptor

    root = project(tmp_path)
    adapter = FastAPIAdapter()
    detection = adapter.detect(root)
    assert adapter.discover(root, detection).entry == "hub/app.py:hub"      # the directory's main entry
    line = ENGINE.splitlines().index('    os.system("echo " + cmd)')
    descriptor = make_descriptor(file="ops/engine.py", line=line, framework="fastapi")
    engine = VerificationEngine(root, resolver=lambda d: (adapter, detection))
    groups = {}
    result = engine._classify_and_group(descriptor, groups)
    assert result is None, result
    ((key, group),) = groups.items()
    assert key[2] == "ops/engine.py:app" and group.app.entry == "ops/engine.py:app"


# Flask: two sibling modules each create their own application object and both serve the same path; the project's
# command (its Procfile) serves one of them.

PORTAL = '''
from flask import Flask

portal = Flask(__name__)


@portal.route("/ping")
def ping():
    return "pong"
'''

OPS = '''
import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)
    return "ok"
'''


def flask_project(tmp_path: Path) -> Path:
    (tmp_path / "requirements.txt").write_text("flask\ngunicorn\n")
    (tmp_path / "Procfile").write_text("web: gunicorn portal.app:portal\n")
    for rel, text in (("portal/__init__.py", ""), ("portal/app.py", PORTAL), ("ops/__init__.py", ""),
                      ("ops/app.py", OPS)):
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text))
    return tmp_path


def test_each_flask_application_object_has_its_entry_and_its_own_launch(tmp_path):
    from pyspector.verify.adapters.flask import FlaskAdapter

    root = flask_project(tmp_path)
    adapter = FlaskAdapter()
    detection = adapter.detect(root)
    main = adapter.discover(root, detection)
    assert main.entry == "portal/app.py:portal" and main.launch.command[0] == "gunicorn"
    assert sorted(main.entries.values()) == ["ops/app.py:app", "portal/app.py:portal"]
    ops_route = next(r for r in main.routes if r.file == "ops/app.py")
    assert ops_route.extras["served"] is False
    other = adapter.discover(root, replace(detection, entry="ops/app.py:app"))
    assert other.entry == "ops/app.py:app"
    assert next(r for r in other.routes if r.file == "ops/app.py").extras["served"] is True
    # the Procfile's command serves the portal: the ops entry is served by the generated launcher
    assert other.launch.command[:2] == ["python", "pyspector_launch.py"]
    assert "ops.app" in "".join(other.launch.extra_files.get("pyspector_launch.py", "").split())


def test_the_engine_verifies_a_flask_route_on_the_entry_that_serves_it(tmp_path):
    from pyspector.verify.adapters.flask import FlaskAdapter
    from pyspector.verify.engine import VerificationEngine
    from test_report_v2_support import make_descriptor

    root = flask_project(tmp_path)
    adapter = FlaskAdapter()
    detection = adapter.detect(root)
    line = OPS.splitlines().index('    os.system("ping -c 1 " + host)')
    descriptor = make_descriptor(file="ops/app.py", line=line, framework="flask")
    engine = VerificationEngine(root, resolver=lambda d: (adapter, detection))
    groups = {}
    result = engine._classify_and_group(descriptor, groups)
    assert result is None, result
    ((key, group),) = groups.items()
    assert key[2] == "ops/app.py:app" and group.app.entry == "ops/app.py:app"
