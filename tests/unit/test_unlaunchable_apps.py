"""An application nothing can start is not built: the last-resort commands (``uvicorn main:app``, ``flask run``)
need a module their directory does not have (``Could not import module "main"``, ``Could not locate a Flask
application`` - 44 repositories of run43-30d in two days).  And a route module named ``setup.py`` is no packaging
script: it does not make its directory a project of its own, apart from the app that serves its routes."""
from __future__ import annotations

import textwrap
from pathlib import Path

from pyspector.verify.adapters import common as C


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text))


SETUP_ROUTES = '''
    """First-run setup endpoints."""
    from fastapi import APIRouter

    router = APIRouter(prefix="/api/setup")


    @router.post("/admin")
    def create_admin(payload: dict):
        return payload
'''


def test_a_route_module_named_setup_py_does_not_make_its_directory_a_project(tmp_path):
    write(tmp_path, "requirements.txt", "fastapi\n")
    write(tmp_path, "app/routers/setup.py", SETUP_ROUTES)
    assert C.project_markers(tmp_path / "app/routers") == []
    assert C.find_app_root(tmp_path, "app/routers/setup.py") == "."


def test_a_packaging_setup_py_still_marks_a_project(tmp_path):
    write(tmp_path, "lib/setup.py", 'from setuptools import setup\n\nsetup(name="lib")\n')
    write(tmp_path, "old/setup.py", 'from distutils.core import setup\nsetup(name="old")\n')
    write(tmp_path, "py2/setup.py", 'print "building"\n')                  # does not parse: still a marker
    for rel in ("lib", "old", "py2"):
        assert C.project_markers(tmp_path / rel) == ["setup.py"], rel


def discover(adapter, root: Path):
    detection = adapter.detect(root)
    assert detection is not None
    return adapter.discover(root, detection)


def test_a_fastapi_app_whose_last_resort_has_no_main_module_is_unlaunchable(tmp_path):
    from pyspector.verify.adapters.fastapi import FastAPIAdapter

    write(tmp_path, "requirements.txt", "fastapi\nuvicorn\n")
    write(tmp_path, "routes.py", SETUP_ROUTES)
    app = discover(FastAPIAdapter(), tmp_path)
    assert app.launch.command[:4] == ["python", "-m", "uvicorn", "main:app"]
    assert app.unlaunchable and "main module" in app.unlaunchable
    write(tmp_path, "main.py", "from routes import router\n")              # uvicorn main:app may find it
    assert discover(FastAPIAdapter(), tmp_path).unlaunchable is None


def test_a_flask_app_whose_flask_run_finds_nothing_is_unlaunchable(tmp_path):
    from pyspector.verify.adapters.flask import FlaskAdapter

    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "views.py", '''
        from flask import Blueprint, request

        bp = Blueprint("views", __name__)


        @bp.route("/echo")
        def echo():
            return request.args.get("q", "")
    ''')
    app = discover(FlaskAdapter(), tmp_path)
    assert app.launch.command[:4] == ["python", "-m", "flask", "run"]
    assert app.unlaunchable and "FLASK_APP" in app.unlaunchable
    write(tmp_path, ".env", "FLASK_APP=views:create\n")                    # flask run loads it
    assert discover(FlaskAdapter(), tmp_path).unlaunchable is None


def test_the_engine_reports_an_unlaunchable_app_without_building_it(tmp_path):
    from pyspector.verify.adapters.base import AppModel, Detection
    from pyspector.verify.engine import VerificationEngine
    from pyspector.verify.sandbox.base import LaunchSpec
    from test_report_v2_support import make_descriptor

    class Adapter:
        name = "fastapi"

        def discover(self, root, detection):
            return AppModel(framework="fastapi", project_root=str(root), app_dir=".", routes=[],
                            launch=LaunchSpec(command=["python", "-m", "uvicorn", "main:app"]),
                            unlaunchable="no application object found statically")

    detection = Detection(adapter="fastapi", confidence=0.9, evidence=[], app_dir=".")
    engine = VerificationEngine(tmp_path, resolver=lambda d: (Adapter(), detection))
    groups = {}
    result = engine._classify_and_group(make_descriptor(), groups)
    assert result.outcome == "inconclusive" and result.reason.startswith("no-entry-point: ")
    assert groups == {}
