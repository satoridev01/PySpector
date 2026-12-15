"""Deterministic inference of undeclared dependencies and the engine's start retries."""
from __future__ import annotations

import ast
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

from pyspector.verify.adapters.base import AppModel
from pyspector.verify.adapters.depinfer import (
    IMPORT_TO_DIST,
    _required_imports,
    augment_app_dependencies,
    dist_for_missing_module,
    infer_missing_dependencies,
    missing_module_name,
    with_install,
)
from pyspector.verify.engine import MAX_DEPENDENCY_RETRIES, VerificationEngine
from pyspector.verify.sandbox.base import LaunchSpec, StartError


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text))


def _project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    _write(root, "requirements.txt", "Flask==3.0.3\nFlask-Session==0.8.0\ntelebot==0.0.5\n# comment\n")
    _write(root, "app.py", """
        import os, json
        from flask import Flask
        from flask_session import Session
        from sqlalchemy import create_engine
        from telegram import Update
        import telebot
        import foobarbaz_unknown
        from utils.helpers import x
        from . import sibling
        try:
            import ujson
        except ImportError:
            ujson = None
        from typing import TYPE_CHECKING
        if TYPE_CHECKING:
            import pandas
        app = Flask(__name__)
    """)
    _write(root, "utils/__init__.py", "")
    _write(root, "utils/helpers.py", "x = 1\n")
    _write(root, "tests/test_app.py", "import pytest\nimport hypothesis\n")
    return root


def test_required_imports_skip_optional_relative_and_type_checking():
    tree = ast.parse(textwrap.dedent("""
        import a.b
        from c.d import e
        from . import f
        from .g import h
        try:
            import opt
        except (ImportError, ValueError):
            import fallback
        else:
            import after_try
        if TYPE_CHECKING:
            import typed_only
        else:
            import runtime_branch
        def fn():
            import inner
    """))
    assert _required_imports(tree) == {"a", "c", "after_try", "runtime_branch", "inner"}


def test_infers_curated_undeclared_dependencies_only(tmp_path):
    inferred = infer_missing_dependencies(_project(tmp_path))
    assert inferred.install == ["python-telegram-bot", "SQLAlchemy"]
    assert inferred.modules == {"sqlalchemy": "SQLAlchemy", "telegram": "python-telegram-bot"}
    # unknown names are reported, never installed; test-only imports are ignored
    assert inferred.unknown == ["foobarbaz_unknown"]
    note = inferred.note()
    assert "SQLAlchemy (import sqlalchemy)" in note and "foobarbaz_unknown" in note
    assert inferred.install_command() == ["pip", "install", "python-telegram-bot", "SQLAlchemy"]


def test_nothing_to_install_when_everything_is_declared(tmp_path):
    root = tmp_path / "p"
    _write(root, "requirements.txt", "flask\nPyYAML\nbeautifulsoup4\npython-dateutil\n")
    _write(root, "main.py", "import flask, yaml, bs4, dateutil, werkzeug, jinja2\n")
    inferred = infer_missing_dependencies(root)
    assert inferred.install == [] and inferred.unknown == [] and inferred.note() is None


def test_namespace_packages_are_never_guessed(tmp_path):
    root = tmp_path / "p"
    _write(root, "main.py", "from google.cloud import storage\nimport azure.storage\n")
    inferred = infer_missing_dependencies(root)
    assert inferred.install == [] and inferred.unknown == ["azure", "google"]


def test_missing_module_parsing():
    log = "Traceback...\nModuleNotFoundError: No module named 'sqlalchemy.orm'\n"
    assert missing_module_name(log) == "sqlalchemy"
    assert dist_for_missing_module(log) == "SQLAlchemy"
    assert dist_for_missing_module("ModuleNotFoundError: No module named 'typo_squat_pkg'") is None
    assert dist_for_missing_module("no import problem here") is None


def test_with_install_does_not_duplicate():
    launch = LaunchSpec(command=["python", "app.py"], install_commands=[["pip", "install", "flask"]])
    assert with_install(launch, ["Flask"]) is launch
    new = with_install(launch, ["SQLAlchemy"])
    assert new.install_commands == [["pip", "install", "flask"], ["pip", "install", "SQLAlchemy"]]
    assert launch.install_commands == [["pip", "install", "flask"]]


def test_augment_updates_primary_and_fallback_launches(tmp_path):
    root = _project(tmp_path)
    app = AppModel(framework="flask", project_root=str(root), app_dir=".", routes=[],
                   launch=LaunchSpec(command=["python", "app.py"], requirements_files=["requirements.txt"]),
                   alt_launches=[LaunchSpec(command=["flask", "run"])])
    augment_app_dependencies(app, root)
    expected = ["pip", "install", "python-telegram-bot", "SQLAlchemy"]
    assert app.launch.install_commands[-1] == expected
    assert app.alt_launches[0].install_commands[-1] == expected
    assert any(n.startswith("deps: installing undeclared dependencies") for n in app.notes)


@pytest.mark.parametrize("module, dist", [
    # undeclared imports the online run's apps stopped at (ModuleNotFoundError at start), each one's distribution
    ("dns.resolver", "dnspython"), ("serial", "pyserial"), ("pptx", "python-pptx"), ("yt_dlp", "yt-dlp"), ("pgvector.sqlalchemy", "pgvector"), ("dj_database_url", "dj-database-url"),
    ("asgi_correlation_id", "asgi-correlation-id"), ("feedparser", "feedparser"), ("langgraph.graph", "langgraph"),
    ("pkg_resources", "setuptools"), ("rank_bm25", "rank-bm25"), ("oracledb", "oracledb"),
])
def test_a_module_an_app_stopped_at_is_installed_from_its_distribution(module, dist):
    log = "Traceback (most recent call last):\n  File \"/app/app/main.py\", line 3, in <module>\n" \
          "ModuleNotFoundError: No module named '%s'" % module
    assert dist_for_missing_module(log) == dist


def test_curated_table_has_no_shell_or_url_tokens():
    for mod, dist in IMPORT_TO_DIST.items():
        assert mod.isidentifier()
        assert all(ch.isalnum() or ch in "-_." for ch in dist), (mod, dist)


# --- engine start retries -----------------------------------------------------------------


class _FakePrepared:
    def __init__(self, sandbox, launch):
        self.sandbox, self.launch = sandbox, launch

    def start(self):
        outcome = self.sandbox.script.pop(0)
        if isinstance(outcome, StartError):
            raise outcome
        return SimpleNamespace(launch=self.launch)

    def cleanup(self):
        self.sandbox.cleanups += 1


class _FakeSandbox:
    def __init__(self, script):
        self.script = list(script)
        self.launches = []
        self.cleanups = 0

    def prepare(self, copy_dir, launch, **_kw):
        self.launches.append(launch)
        return _FakePrepared(self, launch)


def _engine_and_app(tmp_path, alts=()):
    engine = VerificationEngine(tmp_path)
    app = AppModel(framework="flask", project_root=str(tmp_path), app_dir=".", routes=[],
                   launch=LaunchSpec(command=["python", "app.py"]), alt_launches=list(alts))
    inst = SimpleNamespace(probe_dir=tmp_path, env={})
    return engine, app, inst


def _start(engine, sandbox, app, inst, tmp_path):
    from pyspector.telemetry import NullEventLog
    return engine._prepare_and_start(sandbox, tmp_path, app, inst, NullEventLog(), "run1")


def test_missing_module_at_start_is_installed_and_retried(tmp_path):
    engine, app, inst = _engine_and_app(tmp_path)
    sandbox = _FakeSandbox([StartError("dependency-install-failed", "ModuleNotFoundError: No module named 'sqlalchemy'"),
                            StartError("dependency-install-failed", "ModuleNotFoundError: No module named 'jwt'"),
                            "ok"])
    _prepared, running = _start(engine, sandbox, app, inst, tmp_path)
    assert running.launch.install_commands == [["pip", "install", "SQLAlchemy"], ["pip", "install", "PyJWT"]]
    assert app.launch is running.launch
    assert sandbox.cleanups == 2
    assert any("installed SQLAlchemy" in n for n in app.notes)


def test_a_postgres_role_or_database_the_app_asks_for_is_created_and_the_start_retried(tmp_path):
    from pyspector.verify.adapters.common import DbInfo
    from pyspector.verify.services import plan_services

    engine, app, inst = _engine_and_app(tmp_path)
    services = plan_services(tmp_path, ".", [DbInfo(kind="postgres", external=True)], [], []).services
    app.launch = LaunchSpec(command=["python", "app.py"], services=services)
    sandbox = _FakeSandbox([
        StartError("needs-external-database", 'peewee.OperationalError: connection to server at "postgres" '
                   '(172.23.0.3), port 5432 failed: FATAL:  role "photos" does not exist'),
        StartError("needs-external-database", 'psycopg2.OperationalError: connection to server at "postgres" '
                   '(172.21.0.3), port 5432 failed: FATAL:  database "ledger" does not exist'),
        "ok"])
    sandbox.kind = "docker"
    _prepared, running = _start(engine, sandbox, app, inst, tmp_path)
    pg = running.launch.services[0]
    assert (pg.roles, pg.databases) == (["photos"], ["ledger"])
    assert any("created" in n and "role photos" in n for n in app.notes)
    # the same refusal again: nothing new to create, so the start fails as before
    again = _FakeSandbox([StartError("needs-external-database", 'FATAL:  role "photos" does not exist')])
    again.kind = "docker"
    app.launch = running.launch
    with pytest.raises(StartError):
        _start(engine, again, app, inst, tmp_path)


def test_retries_are_bounded(tmp_path):
    engine, app, inst = _engine_and_app(tmp_path)
    mods = ["sqlalchemy", "jwt", "yaml", "redis", "celery", "bs4"]
    sandbox = _FakeSandbox([StartError("dependency-install-failed", "No module named '%s'" % m) for m in mods])
    with pytest.raises(StartError):
        _start(engine, sandbox, app, inst, tmp_path)
    assert len(sandbox.launches) == MAX_DEPENDENCY_RETRIES + 1


def test_unknown_missing_module_is_not_installed(tmp_path):
    engine, app, inst = _engine_and_app(tmp_path)
    sandbox = _FakeSandbox([StartError("dependency-install-failed", "No module named 'typo_squat_pkg'")])
    with pytest.raises(StartError) as exc:
        _start(engine, sandbox, app, inst, tmp_path)
    assert "typo_squat_pkg" in exc.value.detail
    assert len(sandbox.launches) == 1 and sandbox.launches[0].install_commands == []


def test_fallback_launch_is_tried_after_a_start_failure(tmp_path):
    alt = LaunchSpec(command=["flask", "run"])
    engine, app, inst = _engine_and_app(tmp_path, alts=[alt])
    sandbox = _FakeSandbox([StartError("start-failed", "Traceback: KeyError 'X'"), "ok"])
    _prepared, running = _start(engine, sandbox, app, inst, tmp_path)
    assert running.launch.command == ["flask", "run"] and app.launch.command == ["flask", "run"]


def test_first_error_is_reported_when_every_launch_fails(tmp_path):
    engine, app, inst = _engine_and_app(tmp_path, alts=[LaunchSpec(command=["flask", "run"])])
    sandbox = _FakeSandbox([StartError("start-failed", "first"), StartError("health-timeout", "second")])
    with pytest.raises(StartError) as exc:
        _start(engine, sandbox, app, inst, tmp_path)
    assert exc.value.reason == "start-failed" and exc.value.detail == "first"


@pytest.mark.parametrize("reason", ["docker-unavailable", "not-disposable", "needs-external-database"])
def test_fatal_reasons_stop_immediately(tmp_path, reason):
    engine, app, inst = _engine_and_app(tmp_path, alts=[LaunchSpec(command=["flask", "run"])])
    sandbox = _FakeSandbox([StartError(reason, "x"), "ok"])
    with pytest.raises(StartError):
        _start(engine, sandbox, app, inst, tmp_path)
    assert len(sandbox.launches) == 1


def test_dependency_install_failure_without_missing_module_skips_fallbacks(tmp_path):
    engine, app, inst = _engine_and_app(tmp_path, alts=[LaunchSpec(command=["flask", "run"])])
    sandbox = _FakeSandbox([StartError("dependency-install-failed", "pip: no matching distribution"), "ok"])
    with pytest.raises(StartError):
        _start(engine, sandbox, app, inst, tmp_path)
    assert len(sandbox.launches) == 1


def test_inferred_install_failure_falls_back_to_the_uninferred_launch(tmp_path):
    root = _project(tmp_path)
    engine = VerificationEngine(root)
    app = AppModel(framework="flask", project_root=str(root), app_dir=".", routes=[],
                   launch=LaunchSpec(command=["python", "app.py"], requirements_files=["requirements.txt"]),
                   alt_launches=[LaunchSpec(command=["flask", "run"])])
    augment_app_dependencies(app, root)
    inst = SimpleNamespace(probe_dir=tmp_path, env={})
    sandbox = _FakeSandbox([StartError("dependency-install-failed", "pip install SQLAlchemy failed"), "ok"])
    _prepared, running = _start(engine, sandbox, app, inst, tmp_path)
    # the fallback sharing the inferred packages is skipped; the discovered launch is used as is
    assert [l.command for l in sandbox.launches] == [["python", "app.py"], ["python", "app.py"]]
    assert running.launch.install_commands == []


def test_a_failed_install_is_retried_only_on_the_runtimes_the_project_declares(tmp_path):
    engine, app, inst = _engine_and_app(tmp_path)
    app.launch = LaunchSpec(command=["python", "app.py"], python_version="3.12", base_image="python:3.12-slim",
                            runtime_source="Dockerfile:1", runtime_alternatives=[
                                {"image": "python:3.10-slim", "python": "3.10", "kind": "ci", "source": "ci.yml:7"},
                                {"image": "python:3.9-slim", "python": "3.9", "kind": "ci", "source": "ci.yml:7"}])
    sandbox = _FakeSandbox([StartError("dependency-install-failed", "pip: numpy==1.19.5 has no wheel for 3.12"),
                            StartError("dependency-install-failed", "pip: still failing on 3.10"), "ok"])
    sandbox.kind = "docker"
    _prepared, running = _start(engine, sandbox, app, inst, tmp_path)
    assert [l.base_image for l in sandbox.launches] == ["python:3.12-slim", "python:3.10-slim", "python:3.9-slim"]
    assert app.launch.base_image == "python:3.9-slim" and running.launch.runtime_source == "ci.yml:7"
    assert [n for n in app.notes if n.startswith("runtime: the dependencies")] == [
        "runtime: the dependencies do not install on python:3.10-slim; retried on python:3.9-slim (declared by ci.yml:7)"]


def test_an_image_that_cannot_be_pulled_is_replaced_by_the_next_declared_runtime(tmp_path):
    # a project declares FROM mcp-runner:latest, an image its compose builds locally
    engine, app, inst = _engine_and_app(tmp_path)
    app.launch = LaunchSpec(command=["python", "app.py"], base_image="mcp-runner:latest", runtime_source="Dockerfile:1",
                            runtime_alternatives=[{"image": "python:3.12-slim", "python": "3.12", "kind": "default",
                                                   "source": ""}])
    sandbox = _FakeSandbox([StartError("build-failed", "ERROR: failed to build: failed to solve: mcp-runner:latest: "
                                       "failed to resolve source metadata for docker.io/library/mcp-runner:latest: "
                                       "pull access denied, repository does not exist or may require authorization: "
                                       "server message: insufficient_scope: authorization failed"), "ok"])
    sandbox.kind = "docker"
    _start(engine, sandbox, app, inst, tmp_path)
    assert [l.base_image for l in sandbox.launches] == ["mcp-runner:latest", "python:3.12-slim"]
    assert any(n.startswith("runtime: the image mcp-runner:latest cannot be pulled") for n in app.notes)


def test_without_another_declared_runtime_the_install_failure_is_reported(tmp_path):
    engine, app, inst = _engine_and_app(tmp_path)
    sandbox = _FakeSandbox([StartError("dependency-install-failed", "pip: numpy==1.19.5 has no wheel for 3.12"),
                            "ok"])
    sandbox.kind = "docker"
    with pytest.raises(StartError):
        _start(engine, sandbox, app, inst, tmp_path)
    assert len(sandbox.launches) == 1


def test_the_local_runtime_never_switches_interpreter(tmp_path):
    engine, app, inst = _engine_and_app(tmp_path)
    app.launch = LaunchSpec(command=["python", "app.py"], python_version="3.12")
    sandbox = _FakeSandbox([StartError("dependency-install-failed", "pip: no matching distribution"), "ok"])
    sandbox.kind = "docker"
    with pytest.raises(StartError):
        _start(engine, sandbox, app, inst, tmp_path)
    engine, app, inst = _engine_and_app(tmp_path)
    local = _FakeSandbox([StartError("dependency-install-failed", "pip: no matching distribution"), "ok"])
    with pytest.raises(StartError):
        _start(engine, local, app, inst, tmp_path)
    assert len(local.launches) == 1
