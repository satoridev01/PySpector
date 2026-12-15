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


def test_the_build_time_setup_gets_the_apps_settings_but_never_the_sandboxs_own_variables():
    from pyspector.verify.sandbox import image as image_mod
    from pyspector.verify.services import setup_environment

    # declared as an online run's Django projects do: .env.example + compose, DEBUG off requires SECRET_KEY and
    # DATABASE_URL (the build settings migrate into sqlite, so the URL of the service is never reached there)
    env = {"SECRET_KEY": "change-me-to-a-long-random-string", "DEBUG": "False",
           "DATABASE_URL": "postgresql://app:pw@db:5432/app", "POSTGRES_DB": "postgres", "PORT": "{port}",
           "LISTEN": "0.0.0.0:{port}", "PATH": "/usr/bin"}
    launch = LaunchSpec(command=["python", "manage.py", "runserver"], env=env,
                        setup_commands=[["python", "manage.py", "migrate", "--noinput"]],
                        services=[ServiceSpec("postgres", "postgres:16-alpine", aliases=["db", "postgres"])])
    assert setup_environment(launch) == {"SECRET_KEY": "change-me-to-a-long-random-string", "DEBUG": "False",
                                         "DATABASE_URL": "postgresql://app:pw@db:5432/app", "POSTGRES_DB": "postgres"}
    run = [line for line in image_mod.render_dockerfile(launch, "python:3.12-slim").splitlines() if "migrate" in line]
    assert len(run) == 1 and '"DATABASE_URL=postgresql://app:pw@db:5432/app"' in run[0] and "PATH=" not in run[0]
    plain = image_mod.render_dockerfile(LaunchSpec(command=["x"], env=env), "python:3.12-slim")
    assert '["env"' not in plain and "SECRET_KEY" not in plain        # no setup command: no settings in the image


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


def test_a_database_url_read_from_the_environment_is_provided_once_the_sandbox_sets_it():
    # psycopg declared, Postgres started and DATABASE_URL set, yet an unnamed server read from DATABASE_URL kept the
    # app skipped as needing an external database
    unnamed = DbInfo(kind="other", detail="env:DATABASE_URL", external=True)

    def app(env, provided):
        return AppModel(framework="fastapi", project_root=".", app_dir=".", routes=[],
                        launch=LaunchSpec(command=["x"], env=env), databases=[unnamed], services_provided=provided)

    assert not app({"DATABASE_URL": "postgresql://pyspector:pyspector@postgres:5432/pyspector"},
                   ["postgres"]).needs_external_database
    assert app({}, ["postgres"]).needs_external_database                 # nothing pointed it at the sandbox's server
    assert app({"DATABASE_URL": "postgresql://hosted.example:5432/x"}, []).needs_external_database


def test_a_django_launch_on_a_sql_service_migrates_first(tmp_path: Path):
    (tmp_path / "docker-compose.yml").write_text("services:\n  db:\n    image: postgres:16\n")
    build_migrate = ["python", "manage.py", "migrate", "--noinput", "--run-syncdb", "--settings=pyspector_build_settings"]
    app = AppModel(framework="django", project_root=str(tmp_path), app_dir=".", routes=[],
                   launch=LaunchSpec(command=["python", "manage.py", "runserver", "--noreload", "0.0.0.0:{port}"],
                                     setup_commands=[list(build_migrate)]),
                   databases=[DbInfo(kind="postgres", external=True)])
    attach_services(app, tmp_path)
    # the schema goes to the service at start; the build-time sqlite migrate goes (an online run's project migrates
    # with "CREATE EXTENSION", which no sqlite stand-in runs)
    assert app.launch.setup_commands == []
    assert app.launch.command[:2] == ["sh", "-c"]
    script = app.launch.command[2]
    assert script.startswith("python manage.py migrate --noinput --run-syncdb; python manage.py shell -c ")
    # the sandbox's ordinary account, created in the service's schema before the server starts
    account, _, server = script.partition("; exec ")
    assert "create_user" in account and server.startswith("python manage.py runserver")
    assert "{port}" in script                                # still substituted by the sandbox


def test_a_launch_on_a_sql_service_runs_the_projects_alembic_migrations_first(tmp_path: Path):
    """Two projects' sandbox-only sign-in failed on ``UndefinedTable``; the projects ship alembic.ini and their
    migrations, which their deployment runs before the server."""
    (tmp_path / "docker-compose.yml").write_text("services:\n  db:\n    image: postgres:16\n")
    (tmp_path / "backend" / "alembic" / "versions").mkdir(parents=True)
    (tmp_path / "backend" / "alembic.ini").write_text("[alembic]\nscript_location = %(here)s/alembic\n")
    (tmp_path / "backend" / "alembic" / "versions" / "0001_init.py").write_text("revision = '0001'\n")

    def app(command, workdir="backend"):
        return AppModel(framework="fastapi", project_root=str(tmp_path), app_dir="backend", routes=[],
                        launch=LaunchSpec(command=list(command), workdir=workdir),
                        databases=[DbInfo(kind="postgres", external=True)])

    first = app(["python", "pyspector_launch.py", "{port}"])
    attach_services(first, tmp_path)
    assert first.launch.command == ["sh", "-c", "alembic upgrade head; exec python pyspector_launch.py '{port}'"]
    # from the project root, Alembic runs where its configuration is, the app where it was
    root = app(["python", "backend/pyspector_launch.py", "{port}"], workdir=".")
    attach_services(root, tmp_path)
    assert root.launch.command[2].startswith("cd /app/backend && alembic upgrade head; cd /app && exec python")
    # a project's own declared init step wins; no migrations, nothing to run
    declared = app(["sh", "-c", "python -m api.migrate; exec uvicorn main:app"])
    attach_services(declared, tmp_path)
    assert declared.launch.command[2] == "python -m api.migrate; exec uvicorn main:app"
    (tmp_path / "backend" / "alembic" / "versions" / "0001_init.py").unlink()
    bare = app(["python", "pyspector_launch.py", "{port}"])
    attach_services(bare, tmp_path)
    assert bare.launch.command == ["python", "pyspector_launch.py", "{port}"]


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
    # only what the official entrypoints use to drop to their own user; redis 8 applies its bounding set with
    # setpriv, which needs SETPCAP (an app's redis:latest: "setpriv: apply bounding set: Operation not permitted")
    assert [args[i + 1] for i, a in enumerate(args) if a == "--cap-add"] == [
        "CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE", "FOWNER", "SETPCAP"]
    assert args[args.index("--memory") + 1] == "768m"
    # Postgres also speaks TLS (an app's sslmode=require: "server does not support SSL, but SSL was required")
    image = args.index("postgres:16-alpine")
    assert args[image + 1:] == ["postgres", "-c", "ssl=on", "-c", "ssl_cert_file=/etc/pyspector-ssl/server.crt",
                                "-c", "ssl_key_file=/etc/pyspector-ssl/server.key"]
    redis = plan_services(Path("/nonexistent"), ".", [DbInfo(kind="redis", external=True)], [], []).services[0]
    assert docker_mod.service_run_args("aaaa1111", "net", "redis:7-alpine", redis, 1)[-1] == "redis:7-alpine"
    assert "POSTGRES_HOST_AUTH_METHOD=trust" in args


def test_a_required_variable_the_app_and_its_database_both_read_gets_one_value(tmp_path: Path):
    (tmp_path / "docker-compose.yml").write_text("""
services:
  mysql:
    image: mysql:8.0
    environment:
      MYSQL_DATABASE: ${PORTAL_DB_NAME:-news_crawler}
      MYSQL_USER: ${PORTAL_DB_USER:-portal}
      MYSQL_PASSWORD: ${PORTAL_DB_PASSWORD:?set PORTAL_DB_PASSWORD in .env}
      MYSQL_ROOT_PASSWORD: ${PORTAL_MYSQL_ROOT_PASSWORD:?set PORTAL_MYSQL_ROOT_PASSWORD in .env}
  backend:
    build:
      context: .
    depends_on:
      mysql:
        condition: service_healthy
    environment:
      PORTAL_DB_HOST: mysql
      PORTAL_DB_USER: ${PORTAL_DB_USER:-portal}
      PORTAL_DB_PASSWORD: ${PORTAL_DB_PASSWORD:?set PORTAL_DB_PASSWORD in .env}
      PORTAL_DB_NAME: ${PORTAL_DB_NAME:-news_crawler}
""")
    (tmp_path / "app.py").write_text("import os\nPASSWORD = os.environ.get('PORTAL_DB_PASSWORD')\n")
    for dotenv in ("PORTAL_DB_USER=portal\nPORTAL_DB_PASSWORD=replace-with-a-strong-database-password\n", None):
        if dotenv is None:
            (tmp_path / ".env.example").unlink()
        else:
            (tmp_path / ".env.example").write_text(dotenv)
        plan = plan_services(tmp_path, ".", [], ["pymysql"], ["PORTAL_DB_PASSWORD"])
        mysql, = plan.services
        assert (mysql.user, mysql.database) == ("portal", "news_crawler")
        assert plan.app_env["PORTAL_DB_USER"] == "portal"
        assert plan.app_env["PORTAL_DB_PASSWORD"] == mysql.env["MYSQL_PASSWORD"] == mysql.password


def test_an_account_whose_template_leaves_the_password_empty_is_created_with_the_apps_password(tmp_path: Path):
    (tmp_path / "docker-compose.yml").write_text("""
services:
  mysql:
    image: mysql:8.4
    env_file:
      - backend/.env
    environment:
      MYSQL_RANDOM_ROOT_PASSWORD: "yes"
  app:
    build:
      context: .
    env_file:
      - backend/.env
    environment:
      MYSQL_HOST: mysql
      MYSQL_PORT: "3306"
    depends_on:
      mysql:
        condition: service_healthy
""")
    (tmp_path / "backend").mkdir()
    (tmp_path / "backend" / ".env.example").write_text(
        "MYSQL_HOST=127.0.0.1\nMYSQL_PORT=3306\nMYSQL_USER=teae\nMYSQL_PASSWORD=\nMYSQL_DATABASE=teae\n")
    (tmp_path / "app.py").write_text("import os\nPASSWORD = os.environ['MYSQL_PASSWORD']\n")
    plan = plan_services(tmp_path, ".", [], ["pymysql"], ["MYSQL_PASSWORD"])
    mysql, = plan.services
    assert (mysql.user, mysql.database) == ("teae", "teae")
    assert mysql.env["MYSQL_USER"] == "teae" and mysql.env["MYSQL_PASSWORD"] == mysql.password
    assert plan.app_env["MYSQL_USER"] == "teae" and plan.app_env["MYSQL_PASSWORD"] == mysql.password


def test_a_password_left_empty_for_the_database_reaches_the_app_through_the_variable_it_shares(tmp_path: Path):
    (tmp_path / "docker-compose.yml").write_text("""
name: stock
services:
  app:
    build: .
    environment:
      DATABASE_URL: mysql+pymysql://stock:${MYSQL_PASSWORD}@mysql:3306/stock?charset=utf8mb4
    depends_on:
      - mysql
  mysql:
    image: mysql:8.0
    environment:
      MYSQL_ROOT_PASSWORD: ${MYSQL_ROOT_PASSWORD}
      MYSQL_DATABASE: stock
      MYSQL_USER: stock
      MYSQL_PASSWORD: ${MYSQL_PASSWORD}
""")
    (tmp_path / ".env.example").write_text("MYSQL_ROOT_PASSWORD=\nMYSQL_PASSWORD=\n")
    (tmp_path / "app.py").write_text("import os\nURL = os.environ['DATABASE_URL']\n")
    plan = plan_services(tmp_path, ".", [], ["pymysql"], ["DATABASE_URL"])
    mysql, = plan.services
    assert (mysql.user, mysql.database) == ("stock", "stock") and mysql.env["MYSQL_PASSWORD"] == mysql.password
    assert plan.app_env["DATABASE_URL"] == "mysql+pymysql://stock:%s@mysql:3306/stock?charset=utf8mb4" % mysql.password


def test_the_database_the_compose_file_names_by_a_variable_is_the_one_created_and_given_to_the_app(tmp_path: Path):
    (tmp_path / "docker-compose.yml").write_text("""
services:
  mysql:
    image: mysql:8.0
    environment:
      MYSQL_ROOT_PASSWORD: ${MYSQL_ROOT_PASSWORD}
      MYSQL_DATABASE: ${MYSQL_DATABASE}
      MYSQL_USER: ${MYSQL_USER}
      MYSQL_PASSWORD: ${MYSQL_PASSWORD}
""")
    (tmp_path / ".env.example").write_text("MYSQL_ROOT_PASSWORD=root_dev_password\nMYSQL_DATABASE=local_agent_tracker\n"
                                           "MYSQL_USER=lat_user\nMYSQL_PASSWORD=lat_dev_password\n")
    plan = plan_services(tmp_path, "backend", [], ["pymysql"], [])
    mysql, = plan.services
    assert (mysql.user, mysql.password, mysql.database) == ("lat_user", "lat_dev_password", "local_agent_tracker")
    assert mysql.env["MYSQL_DATABASE"] == "local_agent_tracker"
    assert plan.app_env["MYSQL_DATABASE"] == plan.app_env["DB_NAME"] == "local_agent_tracker"


def test_a_database_name_left_unset_is_created_under_the_name_the_app_is_given(tmp_path: Path):
    (tmp_path / "docker-compose.yml").write_text("""
services:
  api:
    build: .
    env_file:
      - .env
    depends_on:
      mysql:
        condition: service_healthy
  mysql:
    image: mysql:9
    environment:
      MYSQL_ROOT_PASSWORD: ${MYSQL_PASSWORD}
      MYSQL_DATABASE: ${MYSQL_DB}
""")
    (tmp_path / "main.py").write_text("import os\nNAME = os.getenv('DB_NAME', os.environ.get('MYSQL_DB'))\n")
    plan = plan_services(tmp_path, ".", [], ["mysql-connector-python"], ["DB_NAME", "MYSQL_DB"])
    mysql, = plan.services
    assert mysql.env["MYSQL_DATABASE"] == mysql.database
    assert mysql.env["MYSQL_ROOT_PASSWORD"] == mysql.password and mysql.user == "root"
    assert plan.app_env["DB_NAME"] == plan.app_env["MYSQL_DB"] == plan.app_env["MYSQL_DATABASE"] == mysql.database


def test_the_postgres_roles_and_databases_the_app_asks_for_are_created_once():
    from pyspector.verify.services import postgres_init_sql, postgres_objects_for_failure

    plan = plan_services(Path("/nonexistent"), ".", [DbInfo(kind="postgres", external=True)], ["psycopg"], [])
    services = plan.services
    # the messages of the run: psycopg, asyncpg, pony
    psycopg = ('psycopg.OperationalError: connection failed: connection to server at "172.22.0.3", port 5432 failed: '
               'FATAL:  role "shop" does not exist')
    asyncpg = ('sqlalchemy.exc.OperationalError: (sqlalchemy.dialects.postgresql.asyncpg.OperationalError) role '
               '"notes" does not exist')
    pony = ('pony.orm.dbapiprovider.OperationalError: connection to server at "postgres" (172.27.0.3), port 5432 '
            'failed: FATAL:  database "audit_db" does not exist')
    services, added = postgres_objects_for_failure(psycopg, services)
    assert added == ["role shop"] and services[0].roles == ["shop"]
    assert postgres_objects_for_failure(psycopg, services) is None                 # already asked for: no new retry
    services, added = postgres_objects_for_failure(asyncpg + "\n" + pony, services)
    assert added == ["role notes", "database audit_db"]
    pg = services[0]
    assert (pg.roles, pg.databases) == (["shop", "notes"], ["audit_db"])
    assert (pg.user, pg.password, pg.database) == (plan.services[0].user, plan.services[0].password,
                                                   plan.services[0].database)
    sql = postgres_init_sql(pg)
    assert 'CREATE ROLE "shop" LOGIN SUPERUSER; EXCEPTION WHEN duplicate_object THEN NULL;' in sql
    assert "SELECT 'CREATE DATABASE \"audit_db\"' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'audit_db')" in sql
    assert ServiceSpec.from_dict(pg.to_dict()).roles == ["shop", "notes"]
    # a name that is not a plain identifier is never written into SQL; nothing to create without a Postgres service
    assert postgres_objects_for_failure('FATAL:  role "x\'; DROP" does not exist', services) is None
    assert postgres_objects_for_failure(psycopg, []) is None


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
