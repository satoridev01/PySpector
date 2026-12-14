"""Unit tests for pyspector.verify.adapters.common (static discovery utilities)."""
from __future__ import annotations

import ast
import textwrap
from pathlib import Path

import pytest

from pyspector.findings.model import InputSpec
from pyspector.verify.adapters import common as C


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
    return path


# --------------------------------------------------------------------------------------------
# requirements / markers
# --------------------------------------------------------------------------------------------

def test_parse_requirement_line_forms():
    req = C.parse_requirement_line("Flask_SQLAlchemy[async]>=2.0, <3 ; python_version >= '3.8'")
    assert req.name == "flask-sqlalchemy"
    assert req.extras == ["async"]
    assert req.spec == ">=2.0,<3"
    assert req.active is True
    assert C.parse_requirement_line("pywin32 ; sys_platform == 'win32'").active is False
    assert C.parse_requirement_line("# comment") is None
    assert C.parse_requirement_line("-r other.txt") is None
    named = C.parse_requirement_line("mypkg @ https://example.com/mypkg.zip")
    assert named.name == "mypkg" and named.installable is False
    egg = C.parse_requirement_line("git+https://github.com/x/y.git#egg=Some_Pkg")
    assert egg.name == "some-pkg" and egg.installable is False
    assert C.parse_requirement_line("git+https://github.com/x/y.git") is None


def test_parse_requirements_text_includes_markers_and_options(tmp_path: Path):
    write(tmp_path, "requirements/base.txt", """
        flask==2.3.2  # web
        Werkzeug>=2.3 \\
            ,<3
        --hash=sha256:abc
    """)
    write(tmp_path, "requirements/extra.txt", """
        -r base.txt
        requests ; python_version < "3.0"
        gunicorn
    """)
    write(tmp_path, "requirements.txt", """
        --index-url https://example.invalid/simple
        -c constraints.txt
        -r requirements/extra.txt
        -e .
        -e git+https://github.com/a/b.git#egg=edit_me
        celery[redis]~=5.0
    """)
    local: list = []
    text = (tmp_path / "requirements.txt").read_text()
    reqs = C.parse_requirements_text(text, tmp_path, tmp_path, source="requirements.txt", local_installs=local)
    names = [r.name for r in reqs]
    assert names == ["flask", "werkzeug", "requests", "gunicorn", "edit-me", "celery"]
    by = {r.name: r for r in reqs}
    assert by["flask"].spec == "==2.3.2"
    assert by["werkzeug"].spec == ">=2.3,<3"
    assert by["requests"].active is False
    assert by["celery"].extras == ["redis"] and by["celery"].spec == "~=5.0"
    assert local == ["."]
    assert by["flask"].source == "requirements/base.txt"


def test_include_cannot_escape_project_root(tmp_path: Path):
    outer = tmp_path / "outer"
    inner = outer / "proj"
    inner.mkdir(parents=True)
    (outer / "secret.txt").write_text("evilpkg\n")
    reqs = C.parse_requirements_text("-r ../secret.txt\nflask\n", inner, inner)
    assert [r.name for r in reqs] == ["flask"]


def test_include_cycles_terminate(tmp_path: Path):
    write(tmp_path, "a.txt", "-r b.txt\nflask\n")
    write(tmp_path, "b.txt", "-r a.txt\nrequests\n")
    reqs = C.parse_requirements_text((tmp_path / "a.txt").read_text(), tmp_path, tmp_path,
                                     _seen={str((tmp_path / "a.txt").resolve())})
    assert sorted(r.name for r in reqs) == ["flask", "requests"]


@pytest.mark.parametrize("marker,expected", [
    ("python_version >= '3.8'", True),
    ("python_version < '3.8'", False),
    ("sys_platform == 'win32'", False),
    ("sys_platform != 'win32' and python_version >= '3.6'", True),
    ("sys_platform == 'win32' or python_version >= '3.6'", True),
    ("(sys_platform == 'win32' or os_name == 'nt') and python_version > '3.0'", False),
    ("extra == 'dev'", False),
    ("'linux' in sys_platform", True),
    ("platform_system not in 'Windows'", True),
    ("python_full_version >= '3.10.2'", True),
    ("python_version == '%s'" % C.DEFAULT_MARKER_ENV["python_version"], True),
    ("python_version ~= '3.9'", True),
    ("some_unknown_marker == 'x'", True),
    ("this is not a marker ((", True),
    (None, True),
])
def test_evaluate_marker(marker, expected):
    assert C.evaluate_marker(marker) is expected


def test_evaluate_marker_environment_override():
    assert C.evaluate_marker("python_version < '3.9'", {"python_version": "3.8"}) is True
    assert C.evaluate_marker("sys_platform == 'darwin'", {"sys_platform": "darwin"}) is True


def test_poetry_constraint_conversion():
    conv = C._caret_tilde_to_pep440
    assert conv("^1.2.3") == ">=1.2.3,<2"
    assert conv("^0.2.3") == ">=0.2.3,<0.3"
    assert conv("^0.0.3") == ">=0.0.3,<0.0.4"
    assert conv("~1.2.3") == ">=1.2.3,<1.3"
    assert conv("~1") == ">=1,<2"
    assert conv("*") == ""
    assert conv(">=1,<2") == ">=1,<2"
    assert conv("1.2.3") == "==1.2.3"


def test_collect_dependencies_pyproject_pep621_and_poetry(tmp_path: Path):
    write(tmp_path, "pyproject.toml", """
        [project]
        name = "x"
        requires-python = ">=3.8,<3.12"
        dependencies = ["Flask>=2.0", "gunicorn ; sys_platform != 'win32'", "pywin32 ; sys_platform == 'win32'"]
        [project.optional-dependencies]
        dev = ["pytest"]
    """)
    info = C.collect_dependencies(tmp_path)
    assert info.names == {"flask", "gunicorn"}
    assert info.python_requires == ">=3.8,<3.12"
    assert not info.requirement_files
    assert info.has("Flask") and not info.has("pytest")

    poetry = tmp_path / "poetry"
    write(poetry, "pyproject.toml", """
        [tool.poetry.dependencies]
        python = "^3.9"
        flask = "^2.3"
        requests = {version = ">=2,<3", extras = ["socks"]}
        pydantic = {version = "^1.10", optional = true}
        mylib = {git = "https://example.com/mylib.git"}
        [tool.poetry.group.main.dependencies]
        jinja2 = "~3.1"
    """)
    pinfo = C.collect_dependencies(poetry)
    assert pinfo.names == {"flask", "requests", "mylib", "jinja2"}
    assert pinfo.get("flask").spec == ">=2.3,<3"
    assert pinfo.get("requests").extras == ["socks"]
    assert pinfo.get("mylib").installable is False
    assert pinfo.python_requires == ">=3.9,<4"
    synth = C.synthesize_requirements(pinfo, extra=["flask", "gunicorn"])
    assert "flask>=2.3,<3" in synth and "mylib" not in synth and synth.count("flask") == 1
    assert "gunicorn" in synth


def test_collect_dependencies_pipfile_setup_cfg_setup_py(tmp_path: Path):
    write(tmp_path, "Pipfile", """
        [packages]
        flask = "==2.0.1"
        requests = "*"
        private = {git = "https://example.com/p.git", ref = "main"}
        [dev-packages]
        pytest = "*"
        [requires]
        python_version = "3.9"
    """)
    info = C.collect_dependencies(tmp_path)
    assert info.names == {"flask", "requests", "private"}
    assert info.get("flask").spec == "==2.0.1" and info.get("requests").spec == ""
    assert info.python_requires == "==3.9.*"

    cfg = tmp_path / "cfg"
    write(cfg, "setup.cfg", """
        [options]
        python_requires = >=3.7
        install_requires =
            flask>=1.1
            itsdangerous
    """)
    cinfo = C.collect_dependencies(cfg)
    assert cinfo.names == {"flask", "itsdangerous"} and cinfo.python_requires == ">=3.7"

    sp = tmp_path / "sp"
    write(sp, "setup.py", """
        from setuptools import setup
        COMMON = ["flask>=2", "click"]
        setup(name="x", install_requires=COMMON + ["jinja2"], python_requires=">=3.8")
        # nothing here is executed
        raise SystemExit("setup.py must never run")
    """)
    sinfo = C.collect_dependencies(sp)
    assert sinfo.names == {"flask", "click", "jinja2"} and sinfo.python_requires == ">=3.8"


def test_requirement_file_install_set(tmp_path: Path):
    write(tmp_path, "requirements.txt", "flask\n")
    write(tmp_path, "requirements-dev.txt", "pytest\n")
    info = C.collect_dependencies(tmp_path)
    assert info.requirement_files == ["requirements.txt"]
    assert info.has("pytest")                     # parsed for evidence, but not in the install set

    only = tmp_path / "only"
    write(only, "requirements/base.txt", "flask\n")
    write(only, "requirements/dev.txt", "pytest\n")
    assert C.collect_dependencies(only).requirement_files == ["requirements/base.txt"]

    sub = tmp_path / "mono"
    write(sub, "requirements.txt", "flask\n")
    write(sub, "svc/requirements.txt", "django\n")
    assert C.collect_dependencies(sub, "svc").requirement_files == ["svc/requirements.txt"]
    assert C.collect_dependencies(sub, "svc").names == {"django", "flask"}


# --------------------------------------------------------------------------------------------
# python version
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("spec,series", [
    ("<3.10", "3.9"),                 # default outside an upper bound: the highest series below it
    (">=3.13", "3.13"),               # default outside a lower bound: the bound itself
    ("==3.9.*", "3.9"),
    ("==3.10.4", "3.10"),
    (">=3.8,<3.12", "3.11"),          # nearest the default the range allows
    (">=3.14", "3.14"),
    ("", None),
    (">=4", None),
])
def test_a_range_series_is_derived_from_its_own_bounds_nearest_the_default(spec, series):
    from pyspector.verify.adapters.environment import series_from_range

    assert series_from_range(spec, near="3.12") == series


def test_detect_python_version_sources(tmp_path: Path):
    a = tmp_path / "a"
    write(a, ".python-version", "3.10.8\n")
    write(a, "runtime.txt", "python-3.8.1\n")
    assert C.detect_python_version(a) == "3.10"
    b = tmp_path / "b"
    write(b, "runtime.txt", "python-3.9.18\n")
    assert C.detect_python_version(b) == "3.9"
    c = tmp_path / "c"
    write(c, "pyproject.toml", '[project]\nname="x"\nrequires-python = ">=3.12"\n')
    assert C.detect_python_version(c) is None               # a range pins nothing: the default runtime
    d = tmp_path / "d"
    write(d, "Dockerfile", "FROM python:3.10-slim AS base\nCMD [\"python\", \"app.py\"]\n")
    assert C.detect_python_version(d) == "3.10"
    e = tmp_path / "e"
    e.mkdir()
    assert C.detect_python_version(e) is None
    f = tmp_path / "f"
    write(f, ".python-version", "3.9\n")
    write(f, "svc/app.py", "x = 1\n")
    write(f, "svc/.python-version", "3.12\n")
    assert C.detect_python_version(f, "svc") == "3.12"


# --------------------------------------------------------------------------------------------
# launch hints
# --------------------------------------------------------------------------------------------

def test_parse_shell_command_variants():
    cmd = C.parse_shell_command("gunicorn app:app -b 0.0.0.0:$PORT --workers ${WEB_CONCURRENCY:-3}")
    assert cmd.argv == ["gunicorn", "app:app", "-b", "0.0.0.0:{port}", "--workers", "3"]
    cmd = C.parse_shell_command("cd backend && FLASK_APP=app.py flask run --port ${PORT:-5000}")
    assert cmd.workdir == "backend" and cmd.argv == ["flask", "run", "--port", "{port}"]
    assert cmd.env == {"FLASK_APP": "app.py"}
    cmd = C.parse_shell_command("exec gunicorn --workers $UNKNOWN app:app")
    assert cmd.argv == ["gunicorn", "app:app"]
    cmd = C.parse_shell_command("export FLASK_ENV=production && python app.py 2>&1")
    assert cmd.argv == ["python", "app.py"]
    assert C.parse_shell_command("gunicorn app:app | tee log") is None
    assert C.parse_shell_command("python app.py > out.log") is None
    assert C.parse_shell_command("python $(whoami).py") is None
    assert C.parse_shell_command("python `whoami`.py") is None
    assert C.parse_shell_command("gunicorn $APP_MODULE") is None
    assert C.parse_shell_command("a || b") is None
    assert C.parse_shell_command("") is None


def test_a_command_run_through_sh_c_is_the_command_it_runs():
    """A project's Procfile and Dockerfile start ``sh -c "gunicorn src.api.main:app ..."``: read as ``sh``, the
    declared app was never seen and another FastAPI app of the repository was launched."""
    line = ('sh -c "gunicorn src.api.main:app --workers ${GUNICORN_WORKERS:-2} --worker-class '
            'uvicorn.workers.UvicornWorker --bind 0.0.0.0:${PORT:-8000} --forwarded-allow-ips \'*\'"')
    cmd = C.parse_shell_command(line)
    assert cmd.argv == ["gunicorn", "src.api.main:app", "--workers", "2", "--worker-class",
                        "uvicorn.workers.UvicornWorker", "--bind", "0.0.0.0:{port}", "--forwarded-allow-ips", "*"]
    assert C.command_kind(cmd.argv) == "gunicorn"
    exec_form = C.parse_command_value(["sh", "-c", "gunicorn src.api.main:app --bind 0.0.0.0:${PORT:-8000}"])
    assert exec_form.argv == ["gunicorn", "src.api.main:app", "--bind", "0.0.0.0:{port}"]
    # a script the parser refuses stays what it was
    script = C.parse_shell_command('sh -c "gunicorn app:app | tee log"')
    assert script.argv == ["sh", "-c", "gunicorn app:app | tee log"]


def test_parse_procfile_and_dockerfile(tmp_path: Path):
    write(tmp_path, "Procfile", """
        release: python migrate.py
        web: gunicorn -w 2 "pkg.wsgi:application" --bind 0.0.0.0:$PORT
        worker: celery -A pkg worker
    """)
    hints = C.parse_procfile(tmp_path / "Procfile")
    assert len(hints) == 1 and hints[0].kind == "web"
    assert hints[0].argv == ["gunicorn", "-w", "2", "pkg.wsgi:application", "--bind", "0.0.0.0:{port}"]

    write(tmp_path, "Dockerfile", """
        ARG PY=3.11
        FROM python:${PY}-slim AS build
        RUN pip install flask
        FROM python:3.10-alpine
        ENV FLASK_APP=app.py FLASK_RUN_HOST=0.0.0.0
        ENV SECRET_KEY topsecret
        WORKDIR /srv/app
        EXPOSE 8080/tcp 9000
        ENTRYPOINT ["flask"]
        CMD ["run", "--port", "8080"]
    """)
    df = C.parse_dockerfile(tmp_path / "Dockerfile")
    assert df.python_version == "3.10"
    assert df.expose == [8080, 9000]
    assert df.workdir == "/srv/app"
    assert df.env["FLASK_APP"] == "app.py" and df.env["SECRET_KEY"] == "topsecret"
    assert df.command().argv == ["flask", "run", "--port", "8080"]
    assert df.command().port == 8080

    write(tmp_path, "d2/Dockerfile", "FROM python:3.12\nCMD gunicorn app:app -b :$PORT\n")
    assert C.parse_dockerfile(tmp_path / "d2" / "Dockerfile").command().argv == ["gunicorn", "app:app", "-b", ":{port}"]
    assert C.parse_dockerfile(tmp_path / "missing" / "Dockerfile") is None


def test_collect_launch_hints_makefile_compose_manage_gunicorn(tmp_path: Path):
    write(tmp_path, "Makefile", """
        PY ?= python3
        .PHONY: run
        run:
        \t@$(PY) -m flask run --port 5001
        test:
        \tpytest
        serve:
        \techo hi
        \tgunicorn app:app -b 0.0.0.0:8000
    """)
    write(tmp_path, "docker-compose.yml", """
        services:
          db:
            image: postgres:15
          web:
            build: .
            command: gunicorn app:app -b 0.0.0.0:5000
            ports: ["8080:5000"]
            environment:
              FLASK_APP: app.py
              DB_PASSWORD: hunter2
    """)
    write(tmp_path, "manage.py", "print('x')\n")
    write(tmp_path, "gunicorn.conf.py", 'bind = "0.0.0.0:" + "9000"\nworkers = 3\nsecret = open("/etc/passwd")\n')
    hints = C.collect_launch_hints(tmp_path)
    by_source = {(h.source, h.kind): h for h in hints}
    make = [h for h in hints if h.source == "Makefile"]
    assert [h.argv for h in make] == [["python3", "-m", "flask", "run", "--port", "5001"],
                                      ["gunicorn", "app:app", "-b", "0.0.0.0:8000"]]
    compose = by_source[("docker-compose.yml", "compose")]
    assert compose.raw == "web (build)" and compose.argv[:2] == ["gunicorn", "app:app"] and compose.port == 5000
    assert compose.env == {"FLASK_APP": "app.py"}                      # secret-looking names are dropped
    assert not any(h.raw.startswith("db") for h in hints if h.kind == "compose")
    assert ("manage.py", "manage") in by_source
    assert (C.collect_launch_hints(tmp_path)[0].directory) == "."
    cfg = by_source[("gunicorn.conf.py", "gunicorn-config")]
    assert '"workers": 3' in cfg.raw and '"bind": "0.0.0.0:9000"' in cfg.raw


def test_dotenv_and_server_config_hints(tmp_path: Path):
    write(tmp_path, ".flaskenv", "FLASK_APP=app.py\nSECRET_KEY=x\nFLASK_RUN_PORT=5001\n")
    write(tmp_path, "hypercorn.toml", 'bind = "0.0.0.0:7000"\nworkers = 2\n')
    write(tmp_path, "uvicorn.toml", 'host = "127.0.0.1"\nport = 9100\n')
    hints = {h.source: h for h in C.collect_launch_hints(tmp_path)}
    assert hints[".flaskenv"].env == {"FLASK_APP": "app.py", "FLASK_RUN_PORT": "5001"}
    assert hints["hypercorn.toml"].port == 7000 and hints["uvicorn.toml"].port == 9100
    assert '"workers": 2' in hints["hypercorn.toml"].raw
    assert C.parse_server_toml(tmp_path / "missing.toml") == {}


def test_port_from_argv():
    assert C.port_from_argv(["flask", "run", "--port", "8080"]) == 8080
    assert C.port_from_argv(["gunicorn", "-b", "0.0.0.0:8000", "a:a"]) == 8000
    assert C.port_from_argv(["python", "manage.py", "runserver", "0.0.0.0:9000"]) == 9000
    assert C.port_from_argv(["uvicorn", "m:a", "--port={port}"]) is None
    assert C.port_from_argv(["gunicorn", "a:a"]) is None
    assert C.port_from_argv(["x", "--port=5000"]) == 5000


def test_command_kind_and_bind_rewrite():
    assert C.command_kind(["gunicorn", "a:a"]) == "gunicorn"
    assert C.command_kind(["python", "-m", "gunicorn", "a:a"]) == "gunicorn"
    assert C.command_kind(["python3.11", "-m", "flask", "run"]) == "flask"
    assert C.command_kind(["python", "manage.py", "runserver"]) == "manage"
    assert C.command_kind(["python", "app.py"]) == "python-script"
    assert C.command_kind(["/usr/bin/uvicorn", "m:a"]) == "uvicorn"
    assert C.command_kind(["npm", "start"]) == "other"
    assert C.rewrite_bind_host(["gunicorn", "-b", "127.0.0.1:8000", "a:a"]) == ["gunicorn", "-b", "0.0.0.0:8000", "a:a"]
    assert C.rewrite_bind_host(["gunicorn", "--bind=localhost:{port}"]) == ["gunicorn", "--bind=0.0.0.0:{port}"]
    assert C.rewrite_bind_host(["uvicorn", "--host", "::1", "m:a"]) == ["uvicorn", "--host", "0.0.0.0", "m:a"]
    assert C.rewrite_bind_host(["uvicorn", "--host", "10.1.2.3", "m:a"]) == ["uvicorn", "--host", "10.1.2.3", "m:a"]
    assert C.rewrite_bind_host(["uvicorn", "--host", "127.0.0.1", "m:a"]) == ["uvicorn", "--host", "0.0.0.0", "m:a"]
    assert C.has_port_flag(["a", "--port", "{port}"]) and not C.has_port_flag(["a", "--port", "80"])


def test_parse_dotenv_and_secret_names():
    env = C.parse_dotenv("# c\nFLASK_APP=app.py\nexport A='x y'\nB=\"q\"\nC=v # trailing\nbad line\n")
    assert env == {"FLASK_APP": "app.py", "A": "x y", "B": "q", "C": "v"}
    assert C.is_secret_name("DB_PASSWORD") and C.is_secret_name("api_key") and not C.is_secret_name("FLASK_APP")


# --------------------------------------------------------------------------------------------
# health + databases
# --------------------------------------------------------------------------------------------

def test_pick_health_path():
    assert C.pick_health_path([("/", ["GET"]), ("/healthz", ["GET"]), ("/ping", ["GET"])]) == "/healthz"
    assert C.pick_health_path([("/api/status", ["GET"]), ("/ping", ["GET"])]) == "/ping"
    assert C.pick_health_path([("/health", ["POST"]), ("/x/<id>", ["GET"])]) == "/"
    assert C.pick_health_path([("/health/<name>", ["GET"])]) == "/"
    assert C.pick_health_path([]) == "/"
    assert C.pick_health_path([("/health", [])]) == "/health"
    # handler names count when the path itself says nothing; "/" is never promoted that way
    assert C.pick_health_path([("/_ah/x", ["GET"], "ping"), ("/", ["GET"], "health")]) == "/_ah/x"
    assert C.pick_health_path([("/", ["GET"], "health_check")]) == "/"
    assert C.pick_health_path([("/check", ["GET"], "views.health_check")]) == "/check"
    assert C.pick_health_path([("/ping", ["GET"], "other"), ("/x", ["GET"], "healthz")]) == "/ping"


def test_detect_databases_sqlite_vs_external(tmp_path: Path):
    write(tmp_path, "app.py", '''
        import os, sqlite3
        """not a docstring url"""
        conn = sqlite3.connect("data/app.db")
        mem = sqlite3.connect(":memory:")
        URL = os.environ.get("DATABASE_URL", "sqlite:///instance/site.db")
        class Prod:
            SQLALCHEMY_DATABASE_URI = "postgresql+psycopg2://user:pw@db:5432/prod"
        MONGO = f"mongodb://{os.environ.get('MONGO_HOST', 'mongo')}/x"
    ''')
    dbs = C.detect_databases(tmp_path)
    kinds = {(d.kind, d.detail, d.external) for d in dbs}
    assert ("sqlite", "data/app.db", False) in kinds
    assert ("sqlite", "memory", False) in kinds
    assert ("sqlite", "instance/site.db", False) in kinds
    assert ("postgres", "postgresql", True) in kinds


@pytest.mark.parametrize("engine,expected", [
    ("django.db.backends.postgresql_psycopg2", [("postgres", True)]),
    ("django.db.backends.dummy", []),                                     # no database
])
def test_django_backend_names_the_runs_projects_used(tmp_path: Path, engine: str, expected):
    write(tmp_path, "settings.py", """
        DATABASES = {"default": {"ENGINE": "%s", "NAME": "x"}}
    """ % engine)
    assert [(d.kind, d.external) for d in C.detect_databases(tmp_path)] == expected


def test_detect_databases_external_only_and_none(tmp_path: Path):
    a = tmp_path / "a"
    write(a, "settings.py", """
        DATABASES = {"default": {"ENGINE": "django.db.backends.postgresql", "NAME": "x"}}
    """)
    assert [(d.kind, d.external) for d in C.detect_databases(a)] == [("postgres", True)]
    b = tmp_path / "b"
    write(b, "settings.py", """
        DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": "db.sqlite3"}}
    """)
    assert [(d.kind, d.external) for d in C.detect_databases(b)] == [("sqlite", False)]
    c = tmp_path / "c"
    write(c, "app.py", "x = 1\n")
    assert C.detect_databases(c) == []
    d = tmp_path / "d"
    write(d, "app.py", 'import os\nURL = os.environ["DATABASE_URL"]\n')
    write(d, "requirements.txt", "psycopg2-binary\n")
    deps = C.collect_dependencies(d)
    got = C.detect_databases(d, deps=deps)
    assert [(x.kind, x.external) for x in got] == [("postgres", True)]
    e = tmp_path / "e"
    write(e, "app.py", "x = 1\n")
    write(e, "docker-compose.yml", "services:\n  db:\n    image: mysql:8\n  web:\n    build: .\n")
    assert [(x.kind, x.external, x.detail) for x in C.detect_databases(e)] == [("mysql", True, "compose:db")]
    f = tmp_path / "f"
    write(f, "app.py", "x = 1\n")
    write(f, "requirements.txt", "pymongo\nredis\n")
    got = C.detect_databases(f, deps=C.collect_dependencies(f))
    assert [(x.kind, x.external) for x in got] == [("mongo", False)]
    assert got[0].detail.startswith("dependency-only")


def test_detect_databases_ignores_urls_that_are_only_prose(tmp_path: Path):
    write(tmp_path, "app.py", '''
        HELP = "set the database like postgresql://user:pass@host/db"
        print("mysql://root@localhost/x is an example")
        SQLALCHEMY_DATABASE_URI = "mysql://real:cfg@db/app"
    ''')
    assert [(d.kind, d.detail) for d in C.detect_databases(tmp_path)] == [("mysql", "mysql")]
    other = tmp_path / "other"
    write(other, "app.py", 'HELP = "postgresql://user:pass@host/db"\n')
    assert C.detect_databases(other) == []
    third = tmp_path / "third"
    write(third, "app.py", 'engine = create_engine("postgresql://u:p@h/d")\nclient = MongoClient("mongodb://h")\n')
    assert sorted(d.kind for d in C.detect_databases(third)) == ["mongo", "postgres"]


def test_db_from_url():
    assert C.db_from_url("sqlite:///:memory:").detail == "memory"
    assert C.db_from_url("sqlite:////abs/path.db").detail == "/abs/path.db"
    assert C.db_from_url("mysql+pymysql://u:p@h/db").kind == "mysql"
    assert C.db_from_url("mongodb+srv://h/db").kind == "mongo"
    assert C.db_from_url("http://example.com") is None
    assert C.db_from_url("sqlite:///rel.db?mode=ro").detail == "rel.db"


def test_required_secret_env(tmp_path: Path):
    p = write(tmp_path, "app.py", """
        import os
        k = os.environ["SECRET_KEY"]
        j = os.environ["JWT_SECRET"]
        d = os.environ["DATABASE_URL"]
        s = os.environ["STRIPE_SECRET_KEY"]
        ok = os.environ.get("OTHER_SECRET", "x")
    """)
    env = C.required_secret_env([p])
    assert set(env) == {"SECRET_KEY", "JWT_SECRET"}


# --------------------------------------------------------------------------------------------
# safe evaluation
# --------------------------------------------------------------------------------------------

def ev(expr: str, names=None, env=None):
    return C.SafeEval(names=names, env=env).eval(ast.parse(expr, mode="eval").body)


def test_safe_eval_literals_and_concat():
    assert ev("'a' + 'b'") == "ab"
    assert ev("'/api' + '/v' + str(1)") == "/api/v1"
    assert ev("f'/x/{1}/{\"y\"}'") == "/x/1/y"
    assert ev("'%s-%d' % ('a', 2)") == "a-2"
    assert ev("'{}-{}'.format('a', 'b')") == "a-b"
    assert ev("'/api/'.rstrip('/')") == "/api"
    assert ev("'/'.join(['a', 'b'])") == "a/b"
    assert ev("['GET'] + ['POST']") == ["GET", "POST"]
    assert ev("('a', 'b')[1]") == "b"
    assert ev("{'k': 'v'}['k']") == "v"
    assert ev("'ab' * 2") == "abab"
    assert ev("'x' if True else 'y'") == "x"
    assert ev("None or '/default'") == "/default"
    assert ev("os.path.join('a', 'b')") == "a/b"
    assert ev("'a'.removeprefix('a')") == ""


def test_safe_eval_environment_defaults_only():
    assert ev("os.environ.get('X', '/def')") == "/def"
    assert ev("os.getenv('X') or '/fallback'") == "/fallback"
    assert ev("os.environ.get('PREFIX', '')+'/api'") == "/api"
    assert ev("os.environ.get('X', '/def')", env={"X": "/real"}) == "/real"
    assert ev("os.environ['X']") is C.UNKNOWN
    assert ev("os.environ['X']", env={"X": "v"}) == "v"


def test_safe_eval_refuses_everything_else():
    for expr in ("open('/etc/passwd').read()", "__import__('os').system('true')", "eval('1')", "unknown_name",
                 "[x for x in range(3)]", "(lambda: 1)()", "getattr(os, 'sep')", "'a'.__class__", "1/0",
                 "'a' + 1", "f'{unknown}'", "'x' * 10**9", "os.environ['A'] + 'b'"):
        assert ev(expr) is C.UNKNOWN, expr


def test_safe_eval_names_cycles_and_limits():
    tree = ast.parse("A = '/a'\nB = A + '/b'\nC = D\nD = C\nE = 1\nE = 2\nF = F + 'x'\n")
    names = C.module_level_assignments(tree)
    assert set(names) == {"A", "B", "C", "D", "F"}                # E assigned twice -> excluded
    e = C.SafeEval(names=names)
    assert e.eval(ast.parse("B", mode="eval").body) == "/a/b"
    assert e.eval(ast.parse("C", mode="eval").body) is C.UNKNOWN
    assert e.eval(ast.parse("F", mode="eval").body) is C.UNKNOWN
    deep = "'a'" + " + 'a'" * 200
    assert e.eval(ast.parse(deep, mode="eval").body) is C.UNKNOWN or isinstance(e.eval(ast.parse(deep, mode="eval").body), str)


def test_script_only_names_are_those_bound_only_under_the_main_guard():
    tree = ast.parse(textwrap.dedent("""
        import sys
        import tempfile

        from backend import create_app, main

        server = create_app()


        if __name__ == "__main__":
            app = create_app()
            exit_code = main()
            with tempfile.TemporaryDirectory() as tmp:
                scratch = create_app(tmp)
            if len(sys.argv) > 1:
                pass
            else:
                if sys.argv[0] == "serve":
                    served = create_app()
            server.run(host="127.0.0.1", port=5000)
            sys.exit(exit_code)
    """))
    assert C.script_only_names(tree) == {"app", "exit_code", "tmp", "scratch", "served"}
    plain = ast.parse("app = create_app()\n\nif __name__ == '__main__':\n    app.run(port=5000)\n")
    assert C.script_only_names(plain) == set()


def test_project_consts_follow_imports(tmp_path: Path):
    write(tmp_path, "pkg/__init__.py", "")
    write(tmp_path, "pkg/config.py", "API = '/api'\nVERSION = '/v' + '2'\n")
    write(tmp_path, "pkg/routes.py", """
        from .config import API, VERSION
        from . import config
        PREFIX = API + VERSION
        VIA_MODULE = config.API + '/m'
    """)
    index = C.ModuleIndex(tmp_path)
    consts = C.ProjectConsts(index)
    evr = consts.evaluator(tmp_path / "pkg" / "routes.py")
    assert evr.eval(ast.parse("PREFIX", mode="eval").body) == "/api/v2"
    assert evr.eval(ast.parse("VIA_MODULE", mode="eval").body) == "/api/m"
    assert evr.eval(ast.parse("API", mode="eval").body) == "/api"


# --------------------------------------------------------------------------------------------
# module / import resolution
# --------------------------------------------------------------------------------------------

def test_module_index_resolution(tmp_path: Path):
    write(tmp_path, "top.py", "")
    write(tmp_path, "pkg/__init__.py", "from .views import bp\n")
    write(tmp_path, "pkg/views.py", """
        import top
        import pkg.sub.deep as deep
        from . import helpers
        from .sub import deep as deep2
        from .. import nothing_above
        from pkg.helpers import fn, missing_name
        bp = 1
    """)
    write(tmp_path, "pkg/helpers.py", "def fn(): pass\n")
    write(tmp_path, "pkg/sub/__init__.py", "")
    write(tmp_path, "pkg/sub/deep.py", "")
    write(tmp_path, "src/other/__init__.py", "")
    write(tmp_path, "src/other/mod.py", "")
    idx = C.ModuleIndex(tmp_path)
    assert idx.module_name(tmp_path / "pkg" / "views.py") == "pkg.views"
    assert idx.module_name(tmp_path / "pkg" / "__init__.py") == "pkg"
    assert idx.module_name(tmp_path / "src" / "other" / "mod.py") == "other.mod"
    assert idx.file_for_module("pkg.sub.deep") == tmp_path / "pkg" / "sub" / "deep.py"
    assert idx.file_for_module("pkg") == tmp_path / "pkg" / "__init__.py"
    assert idx.file_for_module("other.mod") == tmp_path / "src" / "other" / "mod.py"
    assert idx.file_for_module("nope") is None and idx.file_for_module("../etc") is None
    imports = idx.module_imports(tmp_path / "pkg" / "views.py")
    assert imports["top"].file == tmp_path / "top.py" and imports["top"].is_module
    assert imports["deep"].file == tmp_path / "pkg" / "sub" / "deep.py"
    assert imports["helpers"].is_module and imports["helpers"].file == tmp_path / "pkg" / "helpers.py"
    assert imports["deep2"].file == tmp_path / "pkg" / "sub" / "deep.py"
    assert "nothing_above" not in imports                          # escapes the top package
    assert imports["fn"].name == "fn" and not imports["fn"].is_module
    assert imports["fn"].file == tmp_path / "pkg" / "helpers.py"
    init_imports = idx.module_imports(tmp_path / "pkg" / "__init__.py")
    assert init_imports["bp"].file == tmp_path / "pkg" / "views.py" and init_imports["bp"].name == "bp"
    assert idx.resolve_dotted(imports, "helpers.fn") == (tmp_path / "pkg" / "helpers.py", "fn")
    assert idx.resolve_dotted(imports, "unknown.x") is None


def test_module_index_app_dir_is_preferred_root(tmp_path: Path):
    write(tmp_path, "svc/app.py", "")
    write(tmp_path, "svc/lib/__init__.py", "")
    idx = C.ModuleIndex(tmp_path, "svc")
    assert idx.module_name(tmp_path / "svc" / "app.py") == "app"
    assert idx.module_name(tmp_path / "svc" / "lib" / "__init__.py") == "lib"
    assert idx.file_for_module("lib") == tmp_path / "svc" / "lib" / "__init__.py"


# --------------------------------------------------------------------------------------------
# layout helpers
# --------------------------------------------------------------------------------------------

def test_find_app_root_and_paths(tmp_path: Path):
    write(tmp_path, "requirements.txt", "x\n")
    write(tmp_path, "svc/requirements.txt", "x\n")
    write(tmp_path, "svc/pkg/app.py", "")
    write(tmp_path, "other/app.py", "")
    assert C.find_app_root(tmp_path, "svc/pkg/app.py") == "svc"
    assert C.find_app_root(tmp_path, "other/app.py") == "."
    assert C.find_app_root(tmp_path, "app.py") == "."
    assert C.under_dir("svc/pkg/app.py", "svc") and not C.under_dir("svcx/a.py", "svc") and C.under_dir("a.py", ".")
    assert C.paths_match("pkg/app.py", "repo/pkg/app.py") and C.paths_match("./a.py", "a.py")
    assert not C.paths_match("pkg/app.py", "xpkg/app.py") and not C.paths_match(None, "a.py")
    assert C.safe_join(tmp_path, "svc") is not None and C.safe_join(tmp_path, "../x") is None
    assert C.safe_join(tmp_path, r"G:\python\app\static") is None
    assert C.safe_join(tmp_path, r"\\server\share\static") is None
    assert C.is_test_file("tests/x.py") and C.is_test_file("a/test_x.py") and C.is_test_file("a/x_test.py")
    assert not C.is_test_file("app/contest.py")


def test_iter_python_files_skips_noise(tmp_path: Path):
    write(tmp_path, "app.py", "")
    write(tmp_path, "venv/lib/x.py", "")
    write(tmp_path, ".git/hooks/x.py", "")
    write(tmp_path, "node_modules/x.py", "")
    write(tmp_path, "tests/test_a.py", "")
    write(tmp_path, "pkg/mod.py", "")
    write(tmp_path, "pkg/conftest.py", "")
    got = [C.rel_posix(p, tmp_path) for p in C.iter_python_files(tmp_path)]
    assert got == ["app.py", "pkg/mod.py"]
    assert len(C.iter_python_files(tmp_path, include_tests=True)) == 4


def test_parse_python_is_total_and_cached(tmp_path: Path):
    good = write(tmp_path, "good.py", "x = 1\n")
    bad = write(tmp_path, "bad.py", "def (:\n")
    assert C.parse_python(good) is C.parse_python(good)
    assert C.parse_python(bad) is None
    assert C.parse_python(tmp_path / "missing.py") is None
    assert C.read_text(tmp_path / "missing.txt") is None


# --------------------------------------------------------------------------------------------
# ast helpers
# --------------------------------------------------------------------------------------------

def test_ast_helpers():
    tree = ast.parse(textwrap.dedent('''
        class V:
            def get(self): pass
            def post(self):
                def inner(): pass
        @app.route("/x", methods=["GET"])
        @login_required
        def f(): pass
    '''))
    funcs = {f.qualname: f for f in C.iter_functions(tree)}
    assert set(funcs) == {"V.get", "V.post", "V.post.inner", "f"}
    assert funcs["V.get"].class_name == "V" and funcs["V.post.inner"].parent == "V.post"
    node = funcs["f"].node
    parts = [C.decorator_parts(d) for d in node.decorator_list]
    assert parts[0][0] == "app.route" and parts[0][1] is not None
    assert parts[1] == ("login_required", None)
    call = parts[0][1]
    assert isinstance(C.call_arg(call, 0, "rule"), ast.Constant) and C.call_arg(call, None, "methods") is not None
    assert C.call_arg(call, 5) is None
    assert C.dotted_name(ast.parse("a.b.c", mode="eval").body) == "a.b.c"
    assert C.dotted_name(ast.parse("a().b", mode="eval").body) is None
    src = 'x = app.route("/a")\n'
    assert C.node_source(src, ast.parse(src).body[0].value) == 'app.route("/a")'
    assert C.literal_str_list(["a", 1, "b"]) == ["a", "b"] and C.literal_str_list("a") == []


# --------------------------------------------------------------------------------------------
# generic request helpers
# --------------------------------------------------------------------------------------------

def test_parse_path_params_all_syntaxes():
    flask = C.parse_path_params("/u/<int:id>/<name>/<path:rest>/<any(a,b):kind>/<string(length=2):cc>", "flask")
    assert [(p.name, p.converter) for p in flask] == [("id", "int"), ("name", "str"), ("rest", "path"),
                                                       ("kind", "any(a,b)"), ("cc", "string")]
    star = C.parse_path_params("/u/{id:int}/{name}/{p:path}", "starlette")
    assert [(p.name, p.converter) for p in star] == [("id", "int"), ("name", "str"), ("p", "path")]
    aio = C.parse_path_params(r"/u/{id:\d+}/{name}/{x:[a-z]{2}}", "aiohttp")
    assert [(p.name, p.converter) for p in aio] == [("id", r"regex:\d+"), ("name", "str"), ("x", "regex:[a-z]{2}")]
    dj = C.parse_path_params(r"/u/<int:id>/(?P<slug>[\w-]+)/", "django")
    assert [(p.name, p.converter) for p in dj] == [("id", "int"), ("slug", r"regex:[\w-]+")]


def test_substitute_path_params_encoding():
    assert C.substitute_path_params("/a/<int:i>/<s>", {"i": "7", "s": "x y/z"}) == "/a/7/x%20y%2Fz"
    assert C.substitute_path_params("/a/<path:p>", {"p": "x/y z"}) == "/a/x/y%20z"
    assert C.substitute_path_params("/a/<int:i>/<uuid:u>", {}) == "/a/1/00000000-0000-4000-8000-000000000001"
    assert C.substitute_path_params("/a/{id:int}/{name}", {"name": "n;ls"}, "starlette") == "/a/1/n%3Bls"
    assert C.substitute_path_params("/a/<any(red,green):c>", {}) == "/a/red"
    assert C.substitute_path_params("/a/", {}) == "/a/"


def test_path_param_accepts_text():
    P = C.PathParam
    assert C.path_param_accepts_text(P("a", "str")) and C.path_param_accepts_text(P("a", "path"))
    assert C.path_param_accepts_text(P("a", "any(x,y)"))
    assert not C.path_param_accepts_text(P("a", "int")) and not C.path_param_accepts_text(P("a", "uuid"))
    assert not C.path_param_accepts_text(P("a", r"regex:\d+")) and C.path_param_accepts_text(P("a", "regex:[a-z]+"))


@pytest.mark.parametrize("name,hint,conv,expected", [
    ("id", None, None, "1"), ("anything", "int", None, "1"), ("x", None, "float", "1.5"),
    ("email", None, None, "user@example.com"), ("next", None, None, "/"), ("callback", None, None, "https://example.com/"),
    ("password", None, None, "Sample-pass-1"), ("debug", None, None, "false"), ("is_admin_user", None, None, "true"),
    ("flag", "bool", None, "true"), ("who", None, None, "sample"), ("u", None, "uuid", "00000000-0000-4000-8000-000000000001"),
    ("d", None, r"regex:\d+", "1"), ("x", None, "regex:[a-z]+", "sample"), ("date", None, None, "2024-01-01"),
])
def test_benign_value(name, hint, conv, expected):
    assert C.benign_value(name, hint, conv) == expected


def test_benign_json_value_types():
    assert C.benign_json_value("count") == 1
    assert C.benign_json_value("x", "float") == 1.5
    assert C.benign_json_value("x", "bool") is True
    assert C.benign_json_value("x", "object") == {}
    assert C.benign_json_value("x", "list") == ["sample"]
    assert C.benign_json_value("name") == "sample"
    assert C.benign_json_value("debug") is False


def test_choose_method():
    assert C.choose_method(["GET", "POST"], "query") == "GET"
    assert C.choose_method(["GET", "POST"], "json") == "POST"
    assert C.choose_method(["PUT", "DELETE"], "form") == "PUT"
    assert C.choose_method(["HEAD", "OPTIONS", "PATCH"], "query") == "PATCH"
    assert C.choose_method([], "json") == "POST" and C.choose_method([], "query") == "GET"
    assert C.choose_method(["DELETE"], "query") == "DELETE"


class _Route:
    def __init__(self, path, methods, params=(), body_kind=None, extras=None):
        self.path, self.methods, self.params = path, methods, list(params)
        self.body_kind, self.extras = body_kind, extras or {}


# app modules that import relatively, in the layouts of two projects of the online run (
# backend/src/main.py; a package below src/; a package in a directory whose name is no identifier)
@pytest.mark.parametrize("files,app_dir,module,name,path", [
    ({"backend/requirements.txt": "fastapi\n", "backend/src/__init__.py": "",
      "backend/src/main.py": "from .config import settings\n"}, "backend", "backend/src/main.py", "src.main", "."),
    ({"src/ledger/__init__.py": "__version__ = '1'\n", "src/ledger/api/__init__.py": "",
      "src/ledger/api/main.py": "from .. import __version__, actor, features, geo, telemetry\n"},
     "src/ledger/api", "src/ledger/api/main.py", "ledger.api.main", "../.."),
    ({"photo-app/photo_app/app.py": "from .pipeline import process\n"}, ".",
     "photo-app/photo_app/app.py", "photo_app.app", "photo-app"),
])
def test_a_module_that_imports_relatively_is_launched_as_part_of_its_package(tmp_path, files, app_dir, module, name,
                                                                            path):
    for rel, text in files.items():
        write(tmp_path, rel, text)
    index = C.ModuleIndex(tmp_path, app_dir)
    got, paths = C.launcher_import(index, tmp_path / module, tmp_path / app_dir)
    assert got == name and path in paths


# app modules of the online run's projects whose directory is no package and that import the other files of that
# directory by their bare names (app/app.py in two projects, run by ``gunicorn --chdir app app:app``; code/api.py)
@pytest.mark.parametrize("files,module,name,first", [
    ({"requirements.txt": "flask\n", "app/app.py": "from sicherheit import login_required\nimport webpush\n",
      "app/sicherheit.py": "", "app/webpush.py": ""}, "app/app.py", "app", "app"),
    ({"requirements.txt": "fastapi\n", "code/api.py": "from indexer import build_index\n", "code/indexer.py": ""},
     "code/api.py", "api", "code"),
])
def test_a_module_that_imports_its_sibling_files_by_name_is_launched_from_its_directory(tmp_path, files, module, name,
                                                                                        first):
    for rel, text in files.items():
        write(tmp_path, rel, text)
    index = C.ModuleIndex(tmp_path, ".")
    got, paths = C.launcher_import(index, tmp_path / module, tmp_path)
    assert got == name and paths[0] == first and "." in paths


@pytest.mark.parametrize("files", [
    {"app/__init__.py": "", "app/app.py": "from sicherheit import login_required\n", "app/sicherheit.py": ""},
    {"app/app.py": "from flask import Flask\napp = Flask(__name__)\n", "app/sicherheit.py": ""},
])
def test_a_package_module_or_one_without_sibling_imports_keeps_its_dotted_name(tmp_path, files):
    for rel, text in files.items():
        write(tmp_path, rel, text)
    index = C.ModuleIndex(tmp_path, ".")
    assert C.launcher_import(index, tmp_path / "app/app.py", tmp_path) == ("app.app", ["."])


@pytest.mark.parametrize("folder,stem", [("app", "app"), ("code", "api")])
def test_the_generated_launcher_imports_such_a_module_and_its_siblings(tmp_path, folder, stem):
    """``app.app`` failed with "'app' is not a package" once ``app`` was on the path, and ``code.api`` with "'code' is
    not a package" (the standard library's ``code``)."""
    import subprocess
    import sys

    from pyspector.verify.adapters import flask

    write(tmp_path, "%s/%s.py" % (folder, stem),
          "from helpers import GREETING\n\n\ndef app(environ, start_response):\n    return [GREETING]\n")
    write(tmp_path, "%s/helpers.py" % folder, "GREETING = b'hello'\n")
    index = C.ModuleIndex(tmp_path, ".")
    name, paths = C.launcher_import(index, tmp_path / folder / (stem + ".py"), tmp_path)
    (tmp_path / flask.LAUNCHER_NAME).write_text(
        flask.render_launcher(name, "%s/%s.py" % (folder, stem), "app", False, paths))
    probe = ("import runpy; ns = runpy.run_path(%r, run_name='probe'); app = ns['_load'](); "
             "print(app.__module__, app(None, None)[0].decode())" % flask.LAUNCHER_NAME)
    done = subprocess.run([sys.executable, "-c", probe], cwd=str(tmp_path), capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == [stem, "hello"]


def test_a_module_without_relative_imports_keeps_its_name_and_path(tmp_path):
    write(tmp_path, "backend/src/main.py", "from fastapi import FastAPI\napp = FastAPI()\n")
    index = C.ModuleIndex(tmp_path, "backend")
    assert C.launcher_import(index, tmp_path / "backend/src/main.py", tmp_path / "backend") == (
        index.module_name(tmp_path / "backend/src/main.py"), [".", "..", "src"])


def test_assemble_request_encodings():
    params = [InputSpec("q", "query", True), InputSpec("opt", "query", False, default="x"),
              InputSpec("sid", "cookie", True), InputSpec("X-Token", "header", False),
              InputSpec("k", "json", True, type_hint="int"), InputSpec("nest/leaf", "json", True)]
    route = _Route("/r/<int:n>", ["GET", "POST"], params + [InputSpec("n", "path", True, "int")], "json")
    q = C.assemble_request(route, tainted_name="q", variant="query", value="V", path_syntax="flask")
    assert (q.method, q.path, q.encoding) == ("GET", "/r/1", "query")
    assert q.json is None and q.body is None
    assert q.query == {"q": ["V"]}                                  # optional sibling with default omitted
    assert q.cookies == {"sid": "sample"} and q.headers.get("X-Token") == "sample"
    j = C.assemble_request(route, tainted_name="k", variant="json", value="V", path_syntax="flask")
    assert j.method == "POST" and j.encoding == "json"
    assert j.json == {"k": "V", "nest": {"leaf": "sample"}}
    assert j.headers["Content-Type"] == "application/json"
    assert j.query == {"q": ["sample"]}
    p = C.assemble_request(route, tainted_name="n", variant="path", value="9", path_syntax="flask")
    assert p.path == "/r/9" and p.encoding == "path"
    assert q.route == p.route == "/r/{n}"


def test_a_request_names_the_route_it_targets_even_when_its_path_carries_the_value():
    route = _Route("/api/story/{story_id:path}", ["GET"], [InputSpec("story_id", "path", True)])
    r = C.assemble_request(route, tainted_name="story_id", variant="path", value="/tmp/c/pys7e3005ddc4eabb21_secret",
                           path_syntax="starlette")
    assert r.path == "/api/story//tmp/c/pys7e3005ddc4eabb21_secret"
    assert r.route == "/api/story/{story_id}"


def test_assemble_request_form_multipart_header_cookie_body():
    route = _Route("/u", ["POST"], [InputSpec("a", "form", True), InputSpec("doc", "file", True),
                                    InputSpec("t", "query", True)], "multipart")
    form = C.assemble_request(route, tainted_name="a", variant="form", value="V", path_syntax="flask")
    assert form.method == "POST" and form.encoding == "form"
    assert form.files == {"doc": {"filename": "sample.txt", "content": "sample", "content_type": "text/plain"}}
    assert form.form == {"a": ["V"]} and form.query == {"t": ["sample"]}
    mp = C.assemble_request(route, tainted_name="a", variant="multipart", value="V", path_syntax="flask")
    assert mp.form == {"a": ["V"]} and "doc" in mp.files and mp.encoding == "multipart"
    fn = C.assemble_request(route, tainted_name="doc", variant="multipart", value="../x", path_syntax="flask",
                            tainted_is_filename=True)
    assert fn.files["doc"]["filename"] == "../x"
    content = C.assemble_request(route, tainted_name="doc", variant="multipart", value="DATA", path_syntax="flask")
    assert content.files["doc"]["content"] == "DATA"
    hdr = C.assemble_request(route, tainted_name="X-A", variant="header", value="V", path_syntax="flask")
    assert hdr.headers["X-A"] == "V" and hdr.encoding == "header"
    ck = C.assemble_request(route, tainted_name="c", variant="cookie", value="V", path_syntax="flask")
    assert ck.cookies == {"c": "V"}
    raw = C.assemble_request(_Route("/raw", ["POST"], [], "raw"), tainted_name="body", variant="body", value="RAW",
                             path_syntax="flask")
    assert raw.body == "RAW" and raw.headers["Content-Type"] == "text/plain" and raw.encoding == "body"


def test_assemble_request_no_body_on_get():
    route = _Route("/g", ["GET"], [InputSpec("q", "query", True), InputSpec("j", "json", True)], "json")
    spec = C.assemble_request(route, tainted_name="q", variant="query", value="V", path_syntax="flask")
    assert spec.method == "GET" and spec.json is None and spec.body is None and spec.form is None


def _kinds(root, files=None):
    return [(d.kind, d.detail) for d in C.detect_databases(root, files=files)]


def test_a_database_only_the_tests_use_does_not_make_the_app_need_one(tmp_path: Path):
    write(tmp_path, "app/main.py", "x = 1\n")
    write(tmp_path, "tests/conftest.py", 'import os\nPG_URL = os.environ.get("SHOP_TEST_DATABASE_URL")\n')
    write(tmp_path, "tests/test_db.py", 'ENGINE = create_engine("postgresql://test:test@localhost/test")\n')
    files = sorted(tmp_path.rglob("*.py"))                 # adapters hand their tests over too
    assert _kinds(tmp_path, files) == []


def test_the_kind_of_a_variable_without_a_driver_is_the_one_the_project_declares(tmp_path: Path):
    reads = 'import os\nengine = create_engine(os.environ["DATABASE_URL"])\n'
    example = tmp_path / "example"
    write(example, "app.py", reads)
    write(example, ".env.example", "DATABASE_URL=postgresql://app:app@db:5432/app\nDEBUG=1\n")
    assert _kinds(example) == [("postgres", "env:DATABASE_URL")]
    tested = tmp_path / "tested"
    write(tested, "app.py", reads)
    write(tested, "tests/test_app.py", 'URL = "mysql+pymysql://test:test@localhost/shop"\n')
    assert _kinds(tested, sorted(tested.rglob("*.py"))) == [("mysql", "env:DATABASE_URL")]
    named = tmp_path / "named"
    write(named, "api.py", 'import os\nhost = os.getenv("ACME_POSTGRES_HOST")\n')
    assert _kinds(named) == [("postgres", "env:ACME_POSTGRES_HOST")]
    unsure = tmp_path / "unsure"
    write(unsure, "app.py", reads)
    write(unsure, "tests/test_a.py", 'A = "postgresql://a@x/a"\n')
    write(unsure, "tests/test_b.py", 'B = "mysql://b@x/b"\n')
    assert _kinds(unsure, sorted(unsure.rglob("*.py"))) == [("other", "env:DATABASE_URL")]
