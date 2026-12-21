"""The runtime a project declares is what the sandbox builds on (``pyspector.verify.adapters.environment``):
read from the project's own files, with provenance, in a fixed precedence; ranges constrain but never choose;
alternatives come only from the project's other declarations."""
from __future__ import annotations

import json
import re
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

from pyspector.verify.adapters import environment as E
from pyspector.verify.sandbox.base import LaunchSpec
from pyspector.verify.sandbox.image import DEFAULT_PYTHON, runtime_base_image

DIGEST = "sha256:" + "ab" * 32


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")


def runtime(root: Path, app_dir: str = "."):
    return E.declared_environment(root, app_dir).runtime


def images(root: Path, app_dir: str = "."):
    return [r.image for r in E.declared_environment(root, app_dir).runtimes]


# --------------------------------------------------------------------------------------------
# container definitions
# --------------------------------------------------------------------------------------------

def test_the_apps_own_dockerfile_base_image_is_used_verbatim_with_its_line(tmp_path):
    write(tmp_path, "svc/Dockerfile", """
        # build
        FROM python:3.10-slim-bookworm
        ENV APP_MODE=production
        CMD ["python", "main.py"]
        """)
    rt = runtime(tmp_path, "svc")
    assert (rt.image, rt.python, rt.declared.kind, rt.declared.source) == (
        "python:3.10-slim-bookworm", "3.10", E.CONTAINER, "svc/Dockerfile:2")


def test_multi_stage_aliases_arg_defaults_and_digests_are_resolved(tmp_path):
    write(tmp_path, "a/Dockerfile", """
        ARG PY=3.11
        FROM python:${PY}-slim AS base
        RUN pip install build
        FROM base AS final
        CMD ["gunicorn", "app:app"]
        """)
    write(tmp_path, "b/Dockerfile", "FROM --platform=linux/amd64 python:3.9-slim@%s\n" % DIGEST)
    rt = runtime(tmp_path, "a")
    assert (rt.image, rt.declared.source) == ("python:3.11-slim", "a/Dockerfile:2")
    assert runtime(tmp_path, "b").image == "python:3.9-slim@%s" % DIGEST


# the Dockerfile of a pygoat lab, verbatim (satoridev04/pygoat dockerized_labs/command_injection_lab)
PYGOAT_LAB = """
    FROM python:3.9-alpine

    WORKDIR /app

    RUN apk add --no-cache bind-tools

    COPY requirements.txt .
    RUN pip install --no-cache-dir -r requirements.txt

    COPY . .

    EXPOSE 5013

    CMD ["python", "app.py"]
    """


def test_a_declared_image_is_used_as_declared_with_the_packages_its_definition_installs(tmp_path):
    write(tmp_path, "lab/Dockerfile", PYGOAT_LAB)
    env = E.declared_environment(tmp_path, "lab")
    rt = env.runtime
    assert (rt.image, rt.python, rt.packages, rt.package_tool) == ("python:3.9-alpine", "3.9", ("bind-tools",), "apk")
    # when the dependencies do not install on it, the official image of the Python it names is next, without them
    assert [(a.image, a.packages) for a in env.alternatives] == [("python:3.9-slim", ())]
    assert any("python:3.9-alpine (lab/Dockerfile:1) is used as declared" in n for n in env.notes)


def test_a_stage_built_on_another_has_what_that_stage_installed(tmp_path):
    write(tmp_path, "Dockerfile", """
        FROM python:3.9-alpine AS base
        RUN apk add --no-cache bind-tools
        FROM base
        CMD ["python", "app.py"]
        """)
    rt = runtime(tmp_path)
    assert (rt.image, rt.packages, rt.package_tool) == ("python:3.9-alpine", ("bind-tools",), "apk")


def test_an_image_that_names_no_python_is_followed_by_the_default_runtime(tmp_path):
    write(tmp_path, "Dockerfile", "FROM mcp-runner:latest\n")         # an image its compose builds
    env = E.declared_environment(tmp_path)
    assert env.runtime.image == "mcp-runner:latest"
    assert [a.image for a in env.alternatives] == ["python:%s-slim" % DEFAULT_PYTHON]


def test_an_image_of_any_distribution_is_used_and_only_unusable_declarations_are_skipped(tmp_path):
    write(tmp_path, "Dockerfile", "FROM ubuntu:24.04\n")
    write(tmp_path, ".python-version", "3.6.15\n")
    write(tmp_path, ".tool-versions", "nodejs 22.1.0\npython 3.11.9\n")
    env = E.declared_environment(tmp_path)
    assert (env.runtime.image, env.runtime.python) == ("ubuntu:24.04", "")
    assert [(a.image, a.declared.source) for a in env.alternatives] == [("python:3.11-slim", ".tool-versions:2")]
    assert any("3.6" in s and "older than the sandbox probe supports" in s for s in env.skipped)
    write(tmp_path, "Dockerfile", "FROM scratch\n")
    assert any("scratch" in s and "no interpreter" in s for s in E.declared_environment(tmp_path).skipped)


# RUN lines of the online run's projects, verbatim (satoridev04/pygoat and others)
@pytest.mark.parametrize("command,expected", [
    ("apk add --no-cache bind-tools", ("apk", ["bind-tools"])),
    ("apk add --no-cache --virtual .git git", ("apk", ["git"])),
    ("apk upgrade --no-cache && apk add --no-cache 'zlib>=1.4-r0'", ("apk", ["zlib"])),
    ("apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config "
     "default-libmysqlclient-dev && rm -rf /var/lib/apt/lists/*",
     ("apt-get", ["build-essential", "pkg-config", "default-libmysqlclient-dev"])),
    ("apt-get update && apt-get install -y postgresql-client chromium fonts-liberation fonts-dejavu-core "
     "fonts-freefont-ttf && (apt-get install -y fonts-inter || true) && rm -rf /var/lib/apt/lists/*",
     ("apt-get", ["postgresql-client", "chromium", "fonts-liberation", "fonts-dejavu-core", "fonts-freefont-ttf",
                  "fonts-inter"])),
    ("DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --no-remove "
     "/tmp/native-backports/*.deb", ("", [])),
    ("apt-get update     && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends        "
     "--only-upgrade zlib1g=1:1.3.dfsg+really1.3.1-1+deb13u1 libzstd1=1.5.7+dfsg-1+deb13u1        "
     "libssl3t64=3.5.10-1~deb13u1 openssl=3.5.10-1~deb13u1        openssl-provider-legacy=3.5.10-1~deb13u1     "
     "&& rm -rf /var/lib/apt/lists/*", ("", [])),
])
def test_the_system_packages_a_run_line_installs(command, expected):
    assert E.installed_packages(command) == expected


def test_a_compose_service_that_builds_the_app_directory_declares_its_dockerfile(tmp_path):
    write(tmp_path, "docker-compose.yml", """
        services:
          api:
            build:
              context: ./services/api
              dockerfile: docker/Dockerfile.prod
          worker:
            build: ./services/worker
        """)
    write(tmp_path, "services/api/docker/Dockerfile.prod", "FROM python:3.11-slim\n")
    write(tmp_path, "services/worker/Dockerfile", "FROM python:3.9-slim\n")
    assert runtime(tmp_path, "services/api").declared.source == "services/api/docker/Dockerfile.prod:1"
    assert runtime(tmp_path, "services/worker").image == "python:3.9-slim"


# --------------------------------------------------------------------------------------------
# version files and CI
# --------------------------------------------------------------------------------------------

def test_version_files_nearest_directory_first(tmp_path):
    write(tmp_path, "runtime.txt", "python-3.9.18\n")
    write(tmp_path, "app/.python-version", "3.11.4\n")
    write(tmp_path, "app/Pipfile", '[packages]\nflask = "*"\n\n[requires]\npython_version = "3.10"\n')
    env = E.declared_environment(tmp_path, "app")
    assert [(r.python, r.declared.source) for r in env.runtimes] == [
        ("3.11", "app/.python-version:1"), ("3.10", "app/Pipfile:5"), ("3.9", "runtime.txt:1")]


def test_ci_versions_are_read_from_the_workflows_matrix_newest_first(tmp_path):
    write(tmp_path, ".github/workflows/test.yml", """
        jobs:
          lint:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/setup-python@v5
                with:
                  python-version: "3.x"
          test:
            strategy:
              matrix:
                python-version: ["3.9", "3.10", "3.11"]
                include:
                  - python-version: "3.12"
            steps:
              - uses: actions/checkout@v4
              - uses: actions/setup-python@v5
                with:
                  python-version: ${{ matrix.python-version }}
        """)
    assert [r.python for r in E.declared_environment(tmp_path).runtimes] == ["3.12", "3.11", "3.10", "3.9"]
    assert runtime(tmp_path).declared.kind == E.CI


def test_precedence_own_container_then_version_files_then_ci_then_enclosing_container(tmp_path):
    write(tmp_path, "Dockerfile", "FROM python:3.9-slim\n")                       # another app, enclosing
    write(tmp_path, ".github/workflows/ci.yml", """
        jobs:
          t:
            steps:
              - uses: actions/setup-python@v5
                with: {python-version: "3.10"}
        """)
    write(tmp_path, "web/.python-version", "3.11\n")
    write(tmp_path, "web/Dockerfile", "FROM python:3.12-slim\n")
    env = E.declared_environment(tmp_path, "web")
    assert [(r.image, r.declared.kind) for r in env.runtimes] == [
        ("python:3.12-slim", E.CONTAINER), ("python:3.11-slim", E.VERSION_FILE), ("python:3.10-slim", E.CI),
        ("python:3.9-slim", E.ENCLOSING)]


def test_a_project_that_declares_nothing_gets_the_single_default(tmp_path):
    write(tmp_path, "app.py", "x = 1\n")
    env = E.declared_environment(tmp_path)
    assert [(r.image, r.declared.kind) for r in env.runtimes] == [("python:%s-slim" % DEFAULT_PYTHON, E.DEFAULT)]


# --------------------------------------------------------------------------------------------
# ranges constrain, never choose
# --------------------------------------------------------------------------------------------

def test_a_range_that_admits_the_default_chooses_nothing(tmp_path):
    write(tmp_path, "pyproject.toml", '[project]\nname = "x"\nrequires-python = ">=3.8"\n')
    env = E.declared_environment(tmp_path)
    assert env.runtime.declared.kind == E.DEFAULT
    assert env.ranges[0].value == ">=3.8" and env.ranges[0].source == "pyproject.toml"


def test_a_range_that_excludes_the_default_yields_its_nearest_series(tmp_path):
    write(tmp_path, "setup.py", 'from setuptools import setup\nsetup(name="x", python_requires="<3.10")\n')
    env = E.declared_environment(tmp_path)
    assert (env.runtime.python, env.runtime.declared.kind, env.runtime.declared.source) == ("3.9", E.RANGE, "setup.py")


def test_a_pin_outside_the_range_is_used_as_declared_with_the_range_as_alternative(tmp_path):
    write(tmp_path, "pyproject.toml", '[project]\nname = "x"\nrequires-python = ">=3.11"\n')
    write(tmp_path, "Dockerfile", "FROM python:3.9-slim\n")
    env = E.declared_environment(tmp_path)
    # the range's alternative is what an unpinned project would get: the default, which the range admits
    assert [r.image for r in env.runtimes] == ["python:3.9-slim", "python:%s-slim" % DEFAULT_PYTHON]
    assert any("outside the declared range >=3.11" in n for n in env.notes)


# --------------------------------------------------------------------------------------------
# applied to an application model
# --------------------------------------------------------------------------------------------

def _app(root: Path, app_dir: str = ".", env=None):
    primary = LaunchSpec(command=["python", "app.py"], env=dict(env or {}))
    fallback = LaunchSpec(command=["flask", "run"])
    return SimpleNamespace(app_dir=app_dir, launch=primary, alt_launches=[fallback], notes=["launch: x"],
                           python_version=None, environment=None)


def test_the_launch_installs_the_declared_packages_and_an_alternative_runs_without_them(tmp_path):
    write(tmp_path, "Dockerfile", PYGOAT_LAB)
    app = _app(tmp_path)
    E.apply_declared_environment(app, tmp_path)
    for launch in (app.launch, app.alt_launches[0]):
        assert (launch.base_image, launch.base_packages, launch.base_package_tool) == (
            "python:3.9-alpine", ["bind-tools"], "apk")
        launch.validate()
    choice = E.runtime_choice(app.launch.runtime_alternatives[0])
    assert (choice["base_image"], choice["base_packages"], choice["base_package_tool"]) == ("python:3.9-slim", [], "")


def test_the_launch_kept_without_inferred_dependencies_builds_on_the_same_runtime(tmp_path):
    from pyspector.verify.adapters.depinfer import UNINFERRED_LAUNCH_ATTR, with_install

    # the Dockerfile of a project's hgapi app, as the online run read it
    write(tmp_path, "hgapi/Dockerfile", """
        FROM python:3.9-slim

        RUN apt-get update && apt-get install -y --no-install-recommends \\
            gcc g++ make \\
            libhdf5-dev \\
            pkg-config \\
            && rm -rf /var/lib/apt/lists/*
        """)
    app = _app(tmp_path, "hgapi")
    setattr(app, UNINFERRED_LAUNCH_ATTR, app.launch)
    app.launch = with_install(app.launch, ["numpy"])
    E.apply_declared_environment(app, tmp_path)
    for launch in (app.launch, getattr(app, UNINFERRED_LAUNCH_ATTR)):
        assert (launch.base_image, launch.base_package_tool, launch.base_packages) == (
            "python:3.9-slim", "apt-get", ["gcc", "g++", "make", "libhdf5-dev", "pkg-config"])


def test_declared_packages_must_be_package_names_installed_with_a_known_tool():
    with pytest.raises(ValueError):
        LaunchSpec(command=["x"], base_packages=["/tmp/native-backports/*.deb"], base_package_tool="apt-get").validate()
    with pytest.raises(ValueError):
        LaunchSpec(command=["x"], base_packages=["bind-tools"]).validate()


def test_applying_puts_the_runtime_on_every_launch_and_records_it(tmp_path):
    write(tmp_path, "Dockerfile", "FROM python:3.10-slim\nENV APP_MODE=production API_TOKEN=abc LOG_LEVEL=info\n")
    write(tmp_path, ".python-version", "3.11\n")
    app = _app(tmp_path, env={"LOG_LEVEL": "debug"})
    E.apply_declared_environment(app, tmp_path)
    for launch in (app.launch, app.alt_launches[0]):
        assert (launch.base_image, launch.python_version, launch.runtime_source) == (
            "python:3.10-slim", "3.10", "Dockerfile:1")
        assert [a["image"] for a in launch.runtime_alternatives] == ["python:3.11-slim"]
    # the image's ENV fills what the launch leaves unset; a secret-looking name is never copied
    assert app.launch.env == {"LOG_LEVEL": "debug", "APP_MODE": "production"}
    assert app.python_version == "3.10" and app.environment["runtime"]["source"] == "Dockerfile:1"
    assert "runtime: python:3.10-slim (container declared by Dockerfile:1)" in app.notes


def test_the_storage_the_declared_image_writes_to_is_mounted(tmp_path):
    write(tmp_path, "Dockerfile", """
        FROM python:3.12-slim
        ENV STORE_URL=sqlite+aiosqlite:////srv/store/app.db CACHE_DB=sqlite:///var-data/cache.db
        RUN mkdir -p /data /srv/store
        VOLUME ["/data", "/var/lib/app"]
        """)
    write(tmp_path, "app.py", "x = 1\n")
    app = _app(tmp_path)
    E.apply_declared_environment(app, tmp_path)
    launch = app.launch
    # the image's VOLUME (the app's own /var/lib/app included) and the directory of its absolute SQLite file become
    # empty scratch directories; a relative SQLite directory becomes writable inside the project
    assert launch.scratch_dirs == ["/data", "/var/lib/app", "/srv/store"]
    assert launch.env["STORE_URL"] == "sqlite+aiosqlite:////srv/store/app.db"
    assert launch.writable_dirs == ["var-data"]
    assert not any("is not mounted" in n for n in app.notes)


def test_a_sqlite_file_in_a_system_location_moves_to_the_working_directory(tmp_path):
    write(tmp_path, "Dockerfile", "FROM python:3.12-slim\nENV DATABASE_URL=sqlite:////var/lib/svc.db?mode=rwc\n")
    write(tmp_path, "app.py", "x = 1\n")
    app = _app(tmp_path, env={"OTHER_DB": "sqlite+aiosqlite:////opt/state/other.db", "TMP_DB": "sqlite:////tmp/t.db",
                              "OWN_DB": "sqlite:////var/lib/svc/svc.db"})
    E.apply_declared_environment(app, tmp_path)
    launch = app.launch
    # the file name, the driver and the options are kept; only the directory changes
    assert launch.env["DATABASE_URL"] == "sqlite:///./svc.db?mode=rwc"
    # the app's own directory under /var/lib is mounted where the project puts its database
    assert launch.env["OWN_DB"] == "sqlite:////var/lib/svc/svc.db"
    assert launch.seeded_dirs == ["."] and launch.scratch_dirs == ["/opt/state", "/var/lib/svc"]
    assert launch.env["TMP_DB"] == "sqlite:////tmp/t.db"                     # /tmp is already writable
    assert any("DATABASE_URL puts SQLite in /var/lib," in n for n in app.notes)


def test_the_launch_image_follows_the_declaration():
    assert runtime_base_image(LaunchSpec(command=["x"], base_image="python:3.10-slim@%s" % DIGEST)) == \
        "python:3.10-slim@%s" % DIGEST
    assert runtime_base_image(LaunchSpec(command=["x"], python_version="3.9")) == "python:3.9-slim"
    assert runtime_base_image(LaunchSpec(command=["x"])) == "python:%s-slim" % DEFAULT_PYTHON


def test_the_evidence_names_the_declaration_and_the_base_image_digest(tmp_path):
    from pyspector.telemetry import NullEventLog
    from pyspector.verify.sandbox.docker import DockerPreparedApp
    from pyspector.verify.sandbox.image import ImageInfo
    from pyspector.verify.sandbox.limits import ResourceLimits

    calls = []

    class Cli:
        def run(self, args, **kw):
            calls.append(list(args))
            return SimpleNamespace(returncode=0, stdout=json.dumps(["python@" + DIGEST]).encode(), stderr=b"")

    launch = LaunchSpec(command=["python", "app.py"], base_image="python:3.10-slim", runtime_source="Dockerfile:1")
    prepared = DockerPreparedApp(Cli(), "run1", tmp_path, tmp_path, launch, ResourceLimits(), NullEventLog(),
                                 probe_dir=None, probe_env={}, cancelled=None)
    prepared.image = ImageInfo("pyspector-verify:abc", "abc", "python:3.10-slim", True)
    env = prepared.environment()
    assert env == {"runtime": "docker", "base_image": "python:3.10-slim", "declared_by": "Dockerfile:1",
                   "image": "pyspector-verify:abc", "base_image_digest": "python@" + DIGEST}
    prepared.environment()
    assert len(calls) == 1                                           # inspected once per prepared app
    # what the launch took from outside the project (an addon another repository holds) is named too
    prepared.launch = LaunchSpec(command=["odoo"], base_image="odoo:20.0", runtime_source="x_app/__manifest__.py:3",
                                 fetched=["the addon x_base from https://github.com/example/x_base, branch 20.0"])
    assert prepared.environment()["fetched"] == "the addon x_base from https://github.com/example/x_base, branch 20.0"


@pytest.mark.parametrize("image,series", [
    ("python:3.11", "3.11"),
    ("docker.io/library/python:3.11-slim", "3.11"),
    ("python:slim", ""),
    ("tiangolo/uvicorn-gunicorn-fastapi:python3.9", "3.9"),
    ("ghcr.io/astral-sh/uv:python3.12-bookworm-slim", "3.12"),
    ("ghcr.io/astral-sh/uv:alpine", ""),
    ("debian:trixie-slim", ""),
])
def test_declared_images_are_used_verbatim(image, series):
    rt, reason = E.runtime_for_image(image, E.Declaration(E.CONTAINER, image, "Dockerfile:1"))
    assert reason is None and (rt.image, rt.python) == (image, series)


# --------------------------------------------------------------------------------------------
# the environment the project declares for Compose is read as Compose runs it
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text,expected", [
    ("$$HOME", "$HOME"),
    ("${SET}", "x"),
    ("$SET/b", "x/b"),
    ("${UNSET:-d}", "d"),
    ("${EMPTY:-d}", "d"),
    ("${EMPTY-d}", ""),
    ("${UNSET:+alt}", ""),
    ("${SET:+alt}", "alt"),
    ("${UNSET:-${SET}}", "x"),
    ("${SELF}", "dflt"),
    ("${UNSET:?Set it in .env}", "pyspector"),
    ("${DB_PORT:?}", "8080"),
    ("${unbalanced", "${unbalanced"),
])
def test_compose_interpolation(text, expected):
    from pyspector.verify.adapters.common import compose_interpolate

    assert compose_interpolate(text, {"SET": "x", "EMPTY": "", "SELF": "${SELF:-dflt}"}) == expected


def test_compose_settings_are_interpolated_the_same_for_the_app_and_its_database(tmp_path):
    from pyspector.verify.adapters.common import collect_launch_hints
    from pyspector.verify.services import plan_services

    write(tmp_path, "docker-compose.yml", """
        services:
          db:
            image: postgres:16
            environment:
              POSTGRES_USER: app
              POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?Set POSTGRES_PASSWORD in .env}
          web:
            build: .
            command: gunicorn app:app --bind 0.0.0.0:${WEB_PORT:-8000}
            environment:
              DATABASE_URL: postgresql://app:${POSTGRES_PASSWORD:?Set POSTGRES_PASSWORD in .env}@db:5432/app
              APP_LABEL: ${APP_LABEL:-shop}
        """)
    write(tmp_path, ".env.example", "APP_LABEL=from-template\n")
    write(tmp_path, "app.py", "from flask import Flask\napp = Flask(__name__)\n")
    web = [h for h in collect_launch_hints(tmp_path) if h.kind == "compose" and h.argv][0]
    assert web.env["APP_LABEL"] == "from-template"
    assert web.argv == ["gunicorn", "app:app", "--bind", "0.0.0.0:8000"]          # the declared default port
    plan = plan_services(tmp_path, ".")
    db = [s for s in plan.services if s.kind == "postgres"][0]
    password = db.env["POSTGRES_PASSWORD"]
    assert web.env["DATABASE_URL"] == "postgresql://app:%s@db:5432/app" % password   # the same stand-in in both
    assert re.fullmatch(r"[0-9a-f]{64}", password)


def test_a_required_secret_the_project_leaves_unset_gets_a_strong_stand_in():
    """``UPLOADS_SIGNING_SECRET: ${UPLOADS_SIGNING_SECRET:?Set UPLOADS_SIGNING_SECRET}`` stood in as ``pyspector``,
    which the app refuses: ``must be set (>= 32 characters) in production/staging``."""
    from pyspector.verify.adapters.common import compose_interpolate

    value = compose_interpolate("${UPLOADS_SIGNING_SECRET:?Set UPLOADS_SIGNING_SECRET}", {})
    assert re.fullmatch(r"[0-9a-f]{64}", value)
    assert compose_interpolate("${UPLOADS_SIGNING_SECRET:?}", {}) == value               # the same in every service
    assert compose_interpolate("${UPLOADS_TURNSTILE_SECRET:?}", {}) != value
    # a third party's credential is never made up; a setting that is no secret keeps the plain stand-in
    assert compose_interpolate("${OPENAI_API_KEY:?Set it}", {}) == "pyspector"
    assert compose_interpolate("${CHMABAPAY_RUNTIME:?}", {}) == "pyspector"
    # a _FILE variable holds a path, never the secret (an app's API_BEARER_TOKEN_FILE)
    assert compose_interpolate("${API_BEARER_TOKEN_FILE:?}", {}) == "pyspector"


# ---- the init steps the project runs before its server -----------------------------------------------------------

COMPOSE_WITH_INIT = """
x-app: &app
  build: ./api
  environment:
    MODE: local
services:
  db:
    image: postgres:16
  migrate:
    <<: *app
    restart: "no"
    command: [sh, -c, "python -m api.migrate && python -m api.seed"]
    depends_on:
      db: {condition: service_healthy}
  fixtures:
    <<: *app
    command: ["python", "load.py", "--all"]
  web:
    <<: *app
    command: [uvicorn, api.main:app]
    depends_on:
      migrate: {condition: service_completed_successfully}
      fixtures: {condition: service_completed_successfully}
      db: {condition: service_healthy}
  other:
    build: ./other
    command: [python, other.py]
  admin:
    build: ./admin
    depends_on:
      other: {condition: service_completed_successfully}
"""


def test_the_one_shot_services_the_app_waits_for_run_before_its_server(tmp_path):
    write(tmp_path, "docker-compose.yml", COMPOSE_WITH_INIT)
    write(tmp_path, "api/main.py", "app = None\n")
    assert E.declared_init_commands(tmp_path, "api") == [
        ("python -m api.migrate && python -m api.seed", "docker-compose.yml:migrate"),
        ("python load.py --all", "docker-compose.yml:fixtures")]
    # a service the app does not wait for, or one built from another directory, is not an init step
    assert E.declared_init_commands(tmp_path, "admin") == []
    app = _app(tmp_path, "api")
    app.launch.command = ["python", "-m", "uvicorn", "api.main:app", "--port", "{port}"]
    assert E.apply_declared_init(app, tmp_path) == ["docker-compose.yml:migrate", "docker-compose.yml:fixtures"]
    assert app.launch.command == ["sh", "-c", "(python -m api.migrate && python -m api.seed); (python load.py --all); "
                                  "exec python -m uvicorn api.main:app --port '{port}'"]
    assert app.launch.health_timeout_s > 60
    assert any("runs the project's init steps" in n for n in app.notes)


def test_a_launch_already_run_through_a_shell_is_left_alone(tmp_path):
    write(tmp_path, "docker-compose.yml", COMPOSE_WITH_INIT)
    app = _app(tmp_path, "api")
    app.launch.command = ["sh", "-c", "alembic upgrade head; exec uvicorn api.main:app"]
    app.alt_launches = []
    E.apply_declared_init(app, tmp_path)
    assert app.launch.command == ["sh", "-c", "alembic upgrade head; exec uvicorn api.main:app"]


ALEMBIC_INI = """\
[alembic]
script_location = alembic
"""


def test_the_alembic_migrations_a_project_declares_run_from_its_directory(tmp_path):
    write(tmp_path, "backend/alembic.ini", ALEMBIC_INI)
    write(tmp_path, "backend/app/main.py", "app = None\n")
    assert E.declared_migrations(tmp_path, "backend") == [("alembic upgrade head", "backend/alembic.ini")]
    assert E.declared_migrations(tmp_path, "backend/app") == [("cd .. && alembic upgrade head", "backend/alembic.ini")]
    assert E.declared_migrations(tmp_path, ".") == []                 # not on the root's chain
    app = _app(tmp_path, "backend")
    app.launch.command = ["python", "pyspector_launch.py", "{port}"]
    assert E.apply_declared_init(app, tmp_path) == ["backend/alembic.ini"]
    assert app.launch.command == ["sh", "-c", "(alembic upgrade head); exec python pyspector_launch.py '{port}'"]
    assert app.launch.health_timeout_s > 60


def test_compose_init_services_come_before_a_bare_alembic_declaration(tmp_path):
    write(tmp_path, "docker-compose.yml", COMPOSE_WITH_INIT)
    write(tmp_path, "api/alembic.ini", ALEMBIC_INI)
    app = _app(tmp_path, "api")
    app.launch.command = ["python", "-m", "uvicorn", "api.main:app"]
    assert E.apply_declared_init(app, tmp_path) == ["docker-compose.yml:migrate", "docker-compose.yml:fixtures"]


INIT_DB = '''
import os


def init_db():
    admin_username = os.getenv("ADMIN_USERNAME", "root")
    admin_password = os.getenv("ADMIN_PASSWORD", "secret")
    return admin_username, admin_password


if __name__ == "__main__":
    init_db()
'''

SEED_IN_MAIN = '''
import asyncio
import os

from app.auth import create_admin

if __name__ == "__main__":
    asyncio.run(create_admin(os.getenv("ADMIN_EMAIL", ""), os.getenv("ADMIN_PASSWORD", "")))
'''

SERVER_MAIN = '''
import os
import uvicorn

PASSWORD = os.getenv("ADMIN_PASSWORD")

if __name__ == "__main__":
    uvicorn.run("main:app")
'''


def test_the_scripts_that_create_the_seeded_account_run_before_the_server(tmp_path):
    write(tmp_path, "backend/init_db.py", INIT_DB)
    write(tmp_path, "backend/app/__init__.py", "")
    write(tmp_path, "backend/app/seed_admin.py", SEED_IN_MAIN)
    write(tmp_path, "backend/main.py", SERVER_MAIN)                   # the app itself: never run before the server
    write(tmp_path, "backend/tests/seed_test.py", INIT_DB)
    settings = ["ADMIN_USERNAME", "ADMIN_PASSWORD", "ADMIN_EMAIL"]
    assert sorted(E.declared_seed_scripts(tmp_path, "backend", settings)) == [
        ("timeout 120 python -m app.seed_admin", "backend/app/seed_admin.py"),
        ("timeout 120 python -m init_db", "backend/init_db.py")]
    assert E.declared_seed_scripts(tmp_path, "backend", ["OTHER_PASSWORD"]) == []
    write(tmp_path, "backend/alembic.ini", ALEMBIC_INI)
    app = _app(tmp_path, "backend")
    app.seeded_settings = settings
    app.launch.command = ["python", "pyspector_launch.py", "{port}"]
    E.apply_declared_init(app, tmp_path)
    command = app.launch.command
    assert command[:2] == ["sh", "-c"] and command[2].startswith("(alembic upgrade head); (timeout 120 python -m ")
    assert "(timeout 120 python -m init_db)" in command[2] and "(timeout 120 python -m app.seed_admin)" in command[2]
    assert command[2].endswith("exec python pyspector_launch.py '{port}'")


def test_a_seeding_script_of_an_enclosing_directory_runs_beside_the_app(tmp_path):
    # an init_db.py at the repository root imports backend.app.db and opens ./notes.db: it runs
    # from the app's working directory (the database the app opens) with the root on the path
    write(tmp_path, "init_db.py", INIT_DB)
    write(tmp_path, "backend/app/__init__.py", "")
    assert E.declared_seed_scripts(tmp_path, "backend", ["ADMIN_USERNAME", "ADMIN_PASSWORD"]) == [
        ("PYTHONPATH=..:$PYTHONPATH timeout 120 python -m init_db", "init_db.py")]
