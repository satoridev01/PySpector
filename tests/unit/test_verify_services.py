"""Backing services (``pyspector.verify.services``): what the repository's Compose files and the detected engines
ask for, only official images, the app's environment completed by convention, the Docker arguments, the Django
settings redirect, and the engine no longer skipping apps whose database the sandbox provides."""
from __future__ import annotations

from pathlib import Path

from pyspector.verify.adapters.base import AppModel
from pyspector.verify.adapters.common import DbInfo
from pyspector.verify.sandbox import docker as docker_mod
from pyspector.verify.sandbox.base import LaunchSpec
from pyspector.verify.services import (
    ServiceSpec, add_services, attach_services, complete_env, env_reads, image_engine, plan_services,
    services_for_failure,
)

COMPOSE = """
services:
  web:
    build: .
    env_file: [web.env]
    environment:
      DATABASE_URL: postgresql://app:${DB_PASS:-secret}@db:5432/shop
      PORT: "8000"
    depends_on: [db, cache]
  db:
    image: postgres:${PG_VERSION}-alpine
    environment:
      POSTGRES_USER: app
      POSTGRES_PASSWORD: ${DB_PASS:-secret}
      POSTGRES_DB: shop
    volumes:
      - ./initdb/01-schema.sql:/docker-entrypoint-initdb.d/01-schema.sql:ro
      - /etc/passwd:/docker-entrypoint-initdb.d/evil.sql
      - pgdata:/var/lib/postgresql/data
  cache:
    image: redis:7
  worker:
    image: ghcr.io/acme/worker:latest
  admin:
    image: myorg/postgres-admin
"""


def project(tmp_path: Path) -> Path:
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    (tmp_path / ".env").write_text("PG_VERSION=15\n")
    (tmp_path / "web.env.example").write_text("SECRET_KEY=from-template\n")
    (tmp_path / "initdb").mkdir()
    (tmp_path / "initdb" / "01-schema.sql").write_text("CREATE TABLE t (id int);\n")
    (tmp_path / "app.py").write_text("import os\nURL = os.environ.get('APP_DATABASE_URL')\nH = os.getenv('PGHOST')\n")
    return tmp_path


def test_compose_services_are_planned_with_the_projects_images_env_and_init_scripts(tmp_path: Path):
    plan = plan_services(project(tmp_path), ".", [], [], ["APP_DATABASE_URL"])
    assert plan.source == "compose:docker-compose.yml"
    pg, redis = plan.services
    assert (pg.kind, pg.image) == ("postgres", "postgres:15-alpine") and pg.aliases[0] == "db"
    assert (pg.user, pg.password, pg.database) == ("app", "secret", "shop")
    assert pg.env["POSTGRES_HOST_AUTH_METHOD"] == "trust"
    assert pg.files == {"/docker-entrypoint-initdb.d/01-schema.sql": "initdb/01-schema.sql"}   # never /etc/passwd
    assert (redis.kind, redis.image, redis.aliases[0]) == ("redis", "redis:7", "cache")
    env = plan.app_env
    assert env["DATABASE_URL"] == "postgresql://app:secret@db:5432/shop"        # the project's own value wins
    assert env["SECRET_KEY"] == "from-template" and "PORT" not in env            # env_file template; sandbox owns PORT
    assert env["REDIS_URL"] == "redis://cache:6379/0" and env["PGHOST"] == "db"
    assert env["APP_DATABASE_URL"] == env["SQLALCHEMY_DATABASE_URI"]           # read by another name: by suffix
    assert env["PYSPECTOR_SQL_KIND"] == "postgres" and env["PYSPECTOR_SQL_NAME"] == "shop"


def test_only_official_images_are_ever_started():
    assert image_engine("postgres:14") == "postgres" and image_engine("docker.io/library/mysql:8") == "mysql"
    assert image_engine("mariadb") == "mysql" and image_engine("postgis/postgis:16-3.4") == "postgres"
    assert image_engine("mongo:7") == "mongo" and image_engine("valkey/valkey:8") == "redis"
    assert image_engine("pgvector/pgvector:pg16") == "postgres"      # the pgvector project's own image
    for image in ("myorg/postgres-admin", "ghcr.io/acme/worker", "bitnami/postgresql:16", "evil/redis"):
        assert image_engine(image) is None


def test_detected_engines_and_drivers_get_default_services_when_no_compose_names_them(tmp_path: Path):
    dbs = [DbInfo(kind="postgres", detail="django:postgresql", external=True)]
    plan = plan_services(tmp_path, ".", dbs, ["Flask", "asyncpg", "celery", "redis"], [])
    assert [s.kind for s in plan.services] == ["postgres", "redis"] and plan.source == "detected"
    assert plan.app_env["DATABASE_URL"] == "postgresql+asyncpg://postgres:pyspector@postgres:5432/postgres"
    assert plan.app_env["CELERY_BROKER_URL"] == "redis://redis:6379/0"
    assert plan_services(tmp_path, ".", [], ["flask"], []).services == []


def test_mysql_and_mongo_get_working_credentials_without_auth_surprises():
    plan = plan_services(Path("/nonexistent"), ".", [DbInfo(kind="mysql", external=True),
                                                    DbInfo(kind="mongo", external=True)], ["pymysql"], [])
    mysql, mongo = plan.services
    assert mysql.env["MYSQL_ROOT_PASSWORD"] == "pyspector" and mysql.user == "root"
    assert plan.app_env["DATABASE_URL"] == "mysql+pymysql://root:pyspector@mysql:3306/pyspector"
    assert plan.app_env["MONGODB_URI"] == "mongodb://mongo:27017/pyspector" and mongo.data_dir() == "/data/db"


def test_the_postgres_data_dir_follows_the_image_major():
    assert ServiceSpec("postgres", "postgres:16-alpine").data_dir() == "/var/lib/postgresql/data"
    assert ServiceSpec("postgres", "postgres:18").data_dir() == "/var/lib/postgresql"
    assert ServiceSpec("postgres", "postgres:latest").data_dir() == "/var/lib/postgresql"
    # pgvector tags the PostgreSQL major after its own version (tags declared by projects of an online run)
    for tag in ("0.8.7-pg18", "0.8.7-pg18-bookworm", "0.8.7-pg18-trixie", "0.8.7-pg19"):
        assert ServiceSpec("postgres", "pgvector/pgvector:" + tag).data_dir() == "/var/lib/postgresql", tag
    digest = "pgvector/pgvector:0.8.7-pg18-bookworm@sha256:" + "c2" * 32
    assert ServiceSpec("postgres", digest).data_dir() == "/var/lib/postgresql"
    assert ServiceSpec("postgres", "pgvector/pgvector:pg17").data_dir() == "/var/lib/postgresql/data"
    assert ServiceSpec("postgres", "postgis/postgis:16-3.4-alpine").data_dir() == "/var/lib/postgresql/data"


def test_a_password_the_compose_file_reads_from_a_secret_file_is_set_instead(tmp_path: Path):
    # as an online run's projects declare it: the secret file is mounted from outside the repository
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n"
        "  api:\n"
        "    build: .\n"
        "    environment:\n"
        "      POSTGRES_PASSWORD_FILE: /run/secrets/postgres_password\n"
        "    depends_on: [db]\n"
        "  db:\n"
        "    image: postgres:16-alpine\n"
        "    environment:\n"
        "      POSTGRES_USER: civic\n"
        "      POSTGRES_PASSWORD_FILE: /run/secrets/postgres_password\n"
        "    volumes:\n"
        "      - ./secrets/postgres_password:/run/secrets/postgres_password:ro\n")
    (tmp_path / "app.py").write_text("import os\nP = os.environ.get('POSTGRES_PASSWORD')\n")
    plan = plan_services(tmp_path, ".", [], [], ["POSTGRES_PASSWORD"])
    pg = plan.services[0]
    assert "POSTGRES_PASSWORD_FILE" not in pg.env and pg.env["POSTGRES_PASSWORD"] == pg.password
    assert pg.env["POSTGRES_USER"] == pg.user == "civic" and pg.env["POSTGRES_HOST_AUTH_METHOD"] == "trust"
    assert plan.app_env["POSTGRES_PASSWORD"] == pg.password      # what the app falls back to without the file


def test_the_build_time_setup_gets_the_apps_settings_but_never_the_running_sandboxs_services():
    from pyspector.verify.sandbox import image as image_mod
    from pyspector.verify.services import setup_environment

    # declared as an online run's Django project does: .env.example + compose, DEBUG off requires SECRET_KEY
    env = {"SECRET_KEY": "change-me-to-a-long-random-string", "DEBUG": "False",
           "DATABASE_URL": "postgresql://app:pw@db:5432/app", "REDIS_URL": "redis://cache:6379/0", "PGHOST": "db",
           "PYSPECTOR_SQL_KIND": "postgres", "PYSPECTOR_SQL_HOST": "db", "PORT": "{port}", "PATH": "/usr/bin"}
    launch = LaunchSpec(command=["python", "manage.py", "runserver"], env=env,
                        setup_commands=[["python", "manage.py", "migrate", "--noinput"]],
                        services=[ServiceSpec("postgres", "postgres:16-alpine", aliases=["db"]),
                                  ServiceSpec("redis", "redis:7", aliases=["cache"])])
    assert setup_environment(launch) == {"SECRET_KEY": "change-me-to-a-long-random-string", "DEBUG": "False"}
    run = [line for line in image_mod.render_dockerfile(launch, "python:3.12-slim").splitlines() if "migrate" in line]
    assert run == ['RUN ["env", "DEBUG=False", "SECRET_KEY=change-me-to-a-long-random-string", "python", "manage.py", '
                   '"migrate", "--noinput"]']
    assert "env" not in image_mod.render_dockerfile(LaunchSpec(command=["x"], env=env), "python:3.12-slim")


def test_startup_logs_name_the_services_the_app_still_needs():
    log = "redis.exceptions.ConnectionError: Error 111 connecting to redis:6379. Connection refused."
    assert services_for_failure(log, set()) == ["redis"]
    assert services_for_failure(log, {"redis"}) == []
    assert services_for_failure("psycopg2.OperationalError: could not connect to server", set()) == ["postgres"]
    launch = add_services(LaunchSpec(command=["python", "app.py"], env={"REDIS_URL": "redis://mine:1/0"}), ["redis"])
    assert [s.kind for s in launch.services] == ["redis"] and launch.env["REDIS_URL"] == "redis://mine:1/0"


def test_env_reads_and_attach_services_mark_the_database_as_provided(tmp_path: Path):
    project(tmp_path)
    assert {"APP_DATABASE_URL", "PGHOST"} <= set(env_reads(tmp_path))
    app = AppModel(framework="flask", project_root=str(tmp_path), app_dir=".", routes=[],
                   launch=LaunchSpec(command=["python", "app.py"], env={"FLASK_DEBUG": "0"}),
                   databases=[DbInfo(kind="postgres", detail="postgresql", external=True)])
    assert app.needs_external_database
    attach_services(app, tmp_path)
    assert not app.needs_external_database and app.services_provided == ["postgres", "redis"]
    assert [s.kind for s in app.launch.services] == ["postgres", "redis"]
    assert app.launch.env["FLASK_DEBUG"] == "0" and app.launch.env["DATABASE_URL"].startswith("postgresql://app:")
    other = AppModel(framework="flask", project_root=str(tmp_path), app_dir=".", routes=[], launch=LaunchSpec(
        command=["x"]), databases=[DbInfo(kind="other", external=True)])
    assert other.needs_external_database                     # an engine the sandbox cannot provide still skips


def test_a_django_launch_on_a_sql_service_migrates_first(tmp_path: Path):
    (tmp_path / "docker-compose.yml").write_text("services:\n  db:\n    image: postgres:16\n")
    app = AppModel(framework="django", project_root=str(tmp_path), app_dir=".", routes=[],
                   launch=LaunchSpec(command=["python", "manage.py", "runserver", "--noreload", "0.0.0.0:{port}"]),
                   databases=[DbInfo(kind="postgres", external=True)])
    attach_services(app, tmp_path)
    assert app.launch.command[:2] == ["sh", "-c"]
    script = app.launch.command[2]
    assert script.startswith("python manage.py migrate --noinput --run-syncdb; exec python manage.py runserver")
    assert "{port}" in script                                # still substituted by the sandbox


def test_the_django_override_points_sql_aliases_at_the_service(monkeypatch):
    from pyspector.verify.adapters import _django_launch as dl

    ns: dict = {}
    code = dl.render_settings_override("proj.settings", secret_default=False)
    start = code.index("def _pyspector_databases")
    end = code.index("\n\n\nif globals().get(\"DATABASES\")")
    exec("import os as _os\n" + code[start:end], ns)
    monkeypatch.setenv("PYSPECTOR_SQL_KIND", "postgres")
    for key, value in {"HOST": "db", "PORT": "5432", "NAME": "shop", "USER": "app", "PASSWORD": "x"}.items():
        monkeypatch.setenv("PYSPECTOR_SQL_" + key, value)
    out = ns["_pyspector_databases"]({"default": {"ENGINE": "django.db.backends.postgresql", "HOST": "localhost"},
                                      "legacy": {"ENGINE": "django.db.backends.mysql", "HOST": "m"},
                                      "files": {"ENGINE": "django.db.backends.sqlite3", "NAME": "x"}}, "/tmp/d")
    assert out["default"]["HOST"] == "db" and out["default"]["NAME"] == "shop"
    assert out["legacy"]["HOST"] == "m" and out["files"]["NAME"] == "/tmp/d/files.sqlite3"


def test_service_containers_are_capped_unprivileged_and_leave_nothing_behind():
    spec = plan_services(Path("/nonexistent"), ".", [DbInfo(kind="postgres", external=True)], [], []).services[0]
    args = docker_mod.service_run_args("aaaa1111", "net", "postgres:16-alpine", spec, 0)
    assert args[:4] == ["run", "-d", "--name", "pyspector-svca-aaaa1111"]
    assert "--network-alias" in args and args[args.index("--network-alias") + 1] == "postgres"
    assert "/var/lib/postgresql/data:rw,size=1024m" in args                 # data on a tmpfs: no volume left
    assert args[args.index("--cap-drop") + 1] == "ALL" and "no-new-privileges" in args
    assert args[args.index("--memory") + 1] == "768m" and args[-1] == "postgres:16-alpine"
    assert "POSTGRES_HOST_AUTH_METHOD=trust" in args


def test_compose_interpolation_resolves_self_referencing_templates():
    from pyspector.verify.services import _interpolate

    assert _interpolate("${DB_USER:-koel}", {"DB_USER": "${DB_USER:-koel}"}) == "koel"
    assert _interpolate("${A}", {"A": "${B:-x}", "B": ""}) == "x"
    assert _interpolate("postgres://${U:-u}:${P:-p}@db/${D:-app}", {}) == "postgres://u:p@db/app"


def test_an_example_env_files_inline_comments_are_not_part_of_the_values(tmp_path):
    # a .env.example of the run: the app refused APP_ENV 'dev   # dev | staging | prod' and EMBEDDING_DIM
    # '1024   # must match ...', values its own dotenv loader reads as 'dev', '1024' and ''
    from pyspector.verify.services import _read_env_file

    (tmp_path / ".env.example").write_text(
        "# Copy to .env. Secrets come ONLY from the environment; never commit .env.\n"
        "APP_ENV=dev                      # dev | staging | prod\n"
        "EMBEDDING_MODEL=               # LiteLLM embedding model id; empty disables semantic cache\n"
        "EMBEDDING_DIM=1024             # must match the kb_chunks.embedding column\n", encoding="utf-8")
    assert _read_env_file(tmp_path / ".env.example") == {"APP_ENV": "dev", "EMBEDDING_MODEL": "",
                                                         "EMBEDDING_DIM": "1024"}
