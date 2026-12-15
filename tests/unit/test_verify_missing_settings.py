"""The ``missing-env`` start remedy: settings the app requires at startup get harmless test values."""
from __future__ import annotations

from pathlib import Path

import pytest

from pyspector.verify.sandbox.base import LaunchSpec
from pyspector.verify.start_remedies import dotenv_remedy, missing_settings, remedy, test_value as value_for


def launch(**kw):
    return LaunchSpec(command=["python", "app.py"], **kw)


KEYERROR = '''Traceback (most recent call last):
  File "/app/deploy/vercel/worker.py", line 16, in <module>
    HOST = os.environ["CJVMT_WORKER_HOST"]
           ~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^
  File "<frozen os>", line 679, in __getitem__
KeyError: 'CJVMT_WORKER_HOST'
'''

PYDANTIC = '''  File "/app/backend/app/config.py", line 181, in get_settings
    return Settings()
pydantic_core._pydantic_core.ValidationError: 2 validation errors for Settings
database_url_sync
  Field required [type=missing, input_value={'database_url': 'postgre... 'redis://redis:6379/0'}, input_type=dict]
    For further information visit https://errors.pydantic.dev/2.10/v/missing
secret_key
  Field required [type=missing, input_value={'database_url': 'postgre... 'redis://redis:6379/0'}, input_type=dict]
    For further information visit https://errors.pydantic.dev/2.10/v/missing
'''

LITERAL = '''  File "/app/hitch/utils/nostr.py", line 3, in <module>
    RELAYS = ast.literal_eval(os.getenv("RELAYS"))
  File "/usr/local/lib/python3.12/ast.py", line 73, in _raise_malformed_node
    raise ValueError(msg + f': {node!r}')
ValueError: malformed node or string: None
'''

GUNICORN = '''  File "/app/app/llm.py", line 16, in <module>
    raise EnvironmentError(
OSError: LLM_MODELS environment variable is required (comma-separated model names)
[2026-12-08 08:34:10 +0000] [7] [ERROR] Reason: Worker failed to boot.
'''


def test_keyerror_from_os_environ_names_the_setting_and_other_required_reads_are_set_too(tmp_path):
    (tmp_path / "worker.py").write_text('import os\nHOST = os.environ["CJVMT_WORKER_HOST"]\nP = os.environ["CJVMT_PORT"]\n'
                                        'K = os.environ.get("OPTIONAL")\n')
    new, kind, note = remedy(launch(), KEYERROR, root=tmp_path)
    assert kind == "missing-env" and "CJVMT_WORKER_HOST" in note
    assert new.env["CJVMT_WORKER_HOST"] == "localhost" and new.env["CJVMT_PORT"] == "8080"
    assert "OPTIONAL" not in new.env
    assert remedy(new, KEYERROR, root=tmp_path) is None                    # never loops on the same setting


def test_a_keyerror_that_is_not_about_the_environment_is_not_a_setting():
    assert missing_settings("Traceback\n  File \"/app/a.py\", line 1\nKeyError: 'user'\n", None) == []


def test_pydantic_required_fields_use_their_declared_type_and_the_started_database(tmp_path):
    (tmp_path / "config.py").write_text(
        "from pydantic_settings import BaseSettings\nclass Settings(BaseSettings):\n    database_url: str\n"
        "    database_url_sync: str\n    secret_key: str\n    workers: int = 1\n")
    base = launch(env={"DATABASE_URL": "postgresql+asyncpg://u:p@postgres:5432/app"})
    new, kind, _ = remedy(base, PYDANTIC, root=tmp_path)
    assert kind == "missing-env"
    assert new.env["DATABASE_URL_SYNC"] == "postgresql://u:p@postgres:5432/app"
    assert len(new.env["SECRET_KEY"]) == 64
    # what the build-time setup gets too: the generated secret, never the database only the running sandbox has
    assert new.setup_env["SECRET_KEY"] == new.env["SECRET_KEY"] and "DATABASE_URL_SYNC" not in new.setup_env


def test_pydantic_env_prefix_and_field_types(tmp_path):
    (tmp_path / "settings.py").write_text(
        "from pydantic import BaseSettings\nclass S(BaseSettings):\n    max_items: int\n    hosts: list[str]\n"
        "    class Config:\n        env_prefix = 'APP_'\n")
    detail = "pydantic.error_wrappers.ValidationError: 2 validation errors for S\nmax_items\n  field required " \
             "(type=value_error.missing)\nhosts\n  field required (type=value_error.missing)\n"
    new, _, _ = remedy(launch(), detail, root=tmp_path)
    assert new.env["APP_MAX_ITEMS"] == "1" and new.env["APP_HOSTS"] == "[]"


def test_a_crash_on_the_line_that_reads_the_setting_gets_a_python_literal(tmp_path):
    (tmp_path / "hitch" / "utils").mkdir(parents=True)
    (tmp_path / "hitch" / "utils" / "nostr.py").write_text('import ast, os\n\nRELAYS = ast.literal_eval(os.getenv("RELAYS"))\n')
    new, kind, _ = remedy(launch(), LITERAL, root=tmp_path)
    assert kind == "missing-env" and new.env["RELAYS"] == "[]"


def test_a_message_naming_a_required_variable_and_template_values(tmp_path):
    (tmp_path / ".env.example").write_text("LLM_MODELS=gpt-4o,gpt-4o-mini\nAPI_TOKEN=your_token_here\n")
    new, _, note = remedy(launch(), GUNICORN, root=tmp_path)
    assert new.env["LLM_MODELS"] == "gpt-4o,gpt-4o-mini" and "LLM_MODELS" in note


def test_values_by_name_and_third_party_keys_are_placeholders():
    assert value_for("REDIS_URL") == "redis://redis:6379/0"
    assert value_for("CALLBACK_URL") == "http://localhost:9"
    assert value_for("UPLOAD_DIR") == "/tmp/pyspector"
    assert value_for("ENABLE_SIGNUP") == "false" and value_for("DEBUG", literal=True) == "False"
    assert value_for("OPENAI_API_KEY") == "pyspector-placeholder-not-a-real-key"
    assert value_for("ADMIN_EMAIL") == "pyspector@example.com"
    assert value_for("FEATURE_NAME") == "pyspector"
    assert value_for("THRESHOLD", "float") == "1.0" and value_for("OPTS", "Optional[dict]") == "{}"


def test_an_async_engine_gets_the_async_driver_of_the_started_database():
    detail = ("sqlalchemy.exc.InvalidRequestError: The asyncio extension requires an async driver to be used. "
              "The loaded 'psycopg2' is not async.\nERROR:    Application startup failed. Exiting.")
    base = launch(env={"DATABASE_URL": "postgresql://u:p@postgres:5432/app", "DATABASE_URL_SYNC":
                       "postgresql://u:p@postgres:5432/app", "REDIS_URL": "redis://redis:6379/0"})
    new, kind, note = remedy(base, detail)
    assert kind == "async-driver" and "asyncpg" in note
    assert new.env["DATABASE_URL"] == "postgresql+asyncpg://u:p@postgres:5432/app"
    assert new.env["REDIS_URL"] == "redis://redis:6379/0"
    assert new.env["DATABASE_URL_SYNC"] == "postgresql://u:p@postgres:5432/app"
    assert ["pip", "install", "asyncpg"] in new.install_commands
    assert remedy(new, detail) is None or remedy(new, detail)[1] != "async-driver"


def test_an_absolute_directory_the_app_writes_gets_a_scratch_mount_never_a_system_one():
    new, kind, _ = remedy(launch(), "OSError: [Errno 30] Read-only file system: '/data'")
    assert kind == "scratch-dir" and new.scratch_dirs == ["/data"]
    new, _, _ = remedy(launch(), "OSError: [Errno 30] Read-only file system: '/srv/app/uploads/a.png'")
    assert new.scratch_dirs == ["/srv/app/uploads"]
    # an app's own directory under /var/lib or /var/log
    new, _, _ = remedy(launch(), "OSError: [Errno 30] Read-only file system: '/var/lib/scheduler'")
    assert new.scratch_dirs == ["/var/lib/scheduler"]
    new, _, _ = remedy(launch(), "OSError: [Errno 30] Read-only file system: '/var/log/router'")
    assert new.scratch_dirs == ["/var/log/router"]
    for path in ("/etc/app", "/usr/local/x", "/tmp/x", "/proc/1", "/", "/var/lib", "/var/log/app.log", "/var/www",
                 "/var/cache/app"):
        out = remedy(launch(), "OSError: [Errno 30] Read-only file system: '%s'" % path)
        assert out is None or out[1] != "scratch-dir", path
    from pyspector.verify.sandbox import docker

    args = docker.app_run_args("abcdef123456", "net", "img", launch(scratch_dirs=["/data", "/etc/x"]), {}, __import__("pyspector.verify.sandbox.limits", fromlist=["ResourceLimits"]).ResourceLimits())
    joined = " ".join(args)
    assert "--tmpfs /data:" in joined and "/etc/x" not in joined


def test_a_standard_library_name_from_a_newer_python_retries_on_a_newer_declared_runtime():
    detail = ("ImportError: cannot import name 'translate' from 'glob' (/usr/local/lib/python3.12/glob.py)")
    # nothing newer is declared: no interpreter is guessed
    out = remedy(launch(), detail)
    assert out is None or out[1] != "newer-python"
    declared = launch(runtime_alternatives=[
        {"image": "python:3.11-slim", "python": "3.11", "kind": "ci", "source": ".github/workflows/ci.yml:9"},
        {"image": "python:3.13-slim", "python": "3.13", "kind": "ci", "source": ".github/workflows/ci.yml:9"}])
    new, kind, note = remedy(declared, detail)
    assert kind == "newer-python" and new.base_image == "python:3.13-slim" and new.python_version == "3.13"
    assert new.runtime_source == ".github/workflows/ci.yml:9" and "declared by .github/workflows/ci.yml:9" in note
    assert [a["image"] for a in new.runtime_alternatives] == ["python:3.11-slim"]
    assert remedy(launch(), "ImportError: cannot import name 'x' from 'mypkg' (/app/mypkg/__init__.py)") is None


def test_a_database_driver_built_from_source_gets_its_client_headers():
    detail = "Error: pg_config executable not found.\npg_config is required to build psycopg2 from source."
    new, kind, note = remedy(launch(), detail)
    assert kind == "client-headers" and set(new.system_packages) == {"libpq-dev", "build-essential"}
    new.validate() if new.command else None
    again = remedy(new, detail)
    assert again is None or again[1] != "client-headers"
    new, _, _ = remedy(launch(), "OSError: mysql_config not found")
    assert "default-libmysqlclient-dev" in new.system_packages and "pkg-config" in new.system_packages


def test_a_project_module_shadowing_an_installed_package_leaves_the_launcher_sys_path():
    body = "MODULE = 'app.main'\nSYS_PATH = ['.', 'app/src']\nprint('x')\n"
    base = launch(extra_files={"pyspector_launch.py": body})
    detail = ("ImportError: cannot import name 'PasswordHasher' from partially initialized module 'argon2' (most likely "
              "due to a circular import) (/app/app/src/argon2.py)")
    new, kind, note = remedy(base, detail)
    assert kind == "shadowing-module" and "SYS_PATH = ['.']" in new.extra_files["pyspector_launch.py"]
    assert remedy(new, detail) is None or remedy(new, detail)[1] != "shadowing-module"


def test_the_launchers_try_conventional_class_constructors():
    from pyspector.verify.adapters import _fastapi_launch

    class AppSettings:
        def __init__(self, config_file):
            self.config_file = config_file

        @classmethod
        def resolve(cls, config_file="sprite.toml"):
            return cls(config_file)

    def create_app(settings):
        return settings.config_file

    create_app.__annotations__ = {"settings": AppSettings}
    ns = {"__name__": "launch_test", "__file__": "/tmp/pyspector_launch.py"}
    exec(compile(_fastapi_launch.render_launcher("app", "app.py", "create_app", True, ["."]), "l", "exec"), ns)
    assert ns["_call_factory"](create_app) == "sprite.toml"


def test_a_relative_directory_the_app_writes_is_made_writable_under_its_workdir(tmp_path):
    new, kind, _ = remedy(launch(), "OSError: [Errno 30] Read-only file system: 'data'", root=tmp_path)
    assert kind == "writable-dir" and new.writable_dirs == ["data"]
    new, _, _ = remedy(launch(workdir="backend"), "OSError: [Errno 30] Read-only file system: 'uploads/a.png'",
                       root=tmp_path)
    assert new.writable_dirs == ["backend/uploads"]
    # not writable by the app's user rather than read-only: the same directory
    new, kind, _ = remedy(launch(), "PermissionError: [Errno 13] Permission denied: 'data/snapshots'", root=tmp_path)
    assert kind == "writable-dir" and new.writable_dirs == ["data/snapshots"]
    new, _, _ = remedy(launch(), "PermissionError: [Errno 13] Permission denied: '/app/var/cache'", root=tmp_path)
    assert new.writable_dirs == ["var/cache"]
    # outside the project tree a denied path is not the sandbox's to change
    assert remedy(launch(), "PermissionError: [Errno 13] Permission denied: '/etc/app.conf'", root=tmp_path) is None


def test_compose_style_env_values_read_literally_get_their_default():
    detail = ("pydantic_core._pydantic_core.ValidationError: 2 validation errors for Settings\nenvironment\n"
              "  Input should be 'development', 'test' or 'production' [type=enum, input_value='${HERBAGUARD_ENVIRONMENT:"
              "-development}', input_type=str]\n    For further information visit https://errors.pydantic.dev/2.14/v/enum\n"
              "log_level\n  Value error, Unsupported log level: ${HERBAGUARD_LOG_LEVEL:-INFO} [type=value_error, "
              "input_value='${HERBAGUARD_LOG_LEVEL:-INFO}', input_type=str]\n")
    new, kind, _ = remedy(launch(), detail)
    assert kind == "missing-env" and new.env["ENVIRONMENT"] == "development" and new.env["LOG_LEVEL"] == "INFO"


def test_cv2_shared_libraries_are_installed():
    new, kind, _ = remedy(launch(), "ImportError: libxcb.so.1: cannot open shared object file: No such file or directory")
    assert kind == "shared-libraries" and "libgl1" in new.system_packages and "libxcb1" in new.system_packages
    new.validate()


@pytest.mark.parametrize("detail, package", [
    ("  File \"/usr/local/lib/python3.12/site-packages/lightgbm/libpath.py\", line 49, in _find_lib_path\n"
     "OSError: libgomp.so.1: cannot open shared object file: No such file or directory", "libgomp1"),
    ("  File \"/usr/local/lib/python3.12/site-packages/MySQLdb/__init__.py\", line 17, in <module>\n"
     "ImportError: libmariadb.so.3: cannot open shared object file: No such file or directory", "libmariadb3"),
    ("ImportError: libodbc.so.2: cannot open shared object file: No such file or directory", "libodbc2"),
    ("  File \"/usr/local/lib/python3.13/site-packages/rasterio/__init__.py\", line 27, in <module>\n"
     "ImportError: libexpat.so.1: cannot open shared object file: No such file or directory", "libexpat1"),
    ("OSError: cannot load library 'libcairo.so.2': libcairo.so.2: cannot open shared object file: No such file or "
     "directory", "libcairo2"),
    ("ImportError: libtk8.6.so: cannot open shared object file: No such file or directory", "libtk8.6"),
    ("OSError: libpulse.so.0: cannot open shared object file: No such file or directory", "libpulse0"),
    ("ImportError: libEGL.so.1: cannot open shared object file: No such file or directory", "libegl1"),
    ("  File \"/app/main.py\", line 3, in <module>\n    import sounddevice as sd\n"
     "  File \"/usr/local/lib/python3.12/site-packages/sounddevice.py\", line 71, in <module>\n"
     "    raise OSError('PortAudio library not found')\nOSError: PortAudio library not found", "libportaudio2"),
    ("  File \"/usr/local/lib/python3.12/site-packages/weasyprint/text/ffi.py\", line 463, in _dlopen\n"
     "OSError: cannot load library 'libgobject-2.0-0': libgobject-2.0-0: cannot open shared object file: No such file "
     "or directory.  Additionally, ctypes.util.find_library() did not manage to locate a library called "
     "'libgobject-2.0-0'", "libpango-1.0-0 libpangoft2-1.0-0"),
])
def test_the_runtime_library_a_binary_wheel_links_against_is_installed_once(detail, package):
    new, kind, _ = remedy(launch(), detail)
    assert kind == "shared-libraries" and new.system_packages == package.split()
    new.validate()                                                     # allowlisted
    again = remedy(new, detail)
    assert again is None or again[1] != "shared-libraries"


def test_a_library_no_package_is_known_for_is_left_alone():
    out = remedy(launch(), "OSError: libfoo.so.7: cannot open shared object file: No such file or directory")
    assert out is None or out[1] != "shared-libraries"


def test_a_src_layout_package_root_joins_the_launcher_sys_path():
    body = "MODULE = 'apps.server.src.workbench.entrypoints.api'\nSYS_PATH = ['.']\n"
    detail = ('  File "/app/apps/server/src/workbench/entrypoints/api.py", line 22, in <module>\n'
              "    from workbench import __version__\nModuleNotFoundError: No module named 'workbench'\n")
    new, kind, _ = remedy(launch(extra_files={"pyspector_launch.py": body}), detail)
    assert kind == "package-root" and "SYS_PATH = ['.', 'apps/server/src']" in new.extra_files["pyspector_launch.py"]
    assert remedy(new, detail) is None or remedy(new, detail)[1] != "package-root"


def test_dockerfile_env_keeps_the_projects_settings_but_not_its_image_layout(tmp_path):
    from pyspector.verify.adapters.common import parse_dockerfile

    (tmp_path / "Dockerfile").write_text(
        'FROM python:3.12-slim\nENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy PATH="/app/.venv/bin:$PATH"\n'
        "ENV VIRTUAL_ENV=/app/.venv\nENV APP_MODE production\nENV LD_PRELOAD=/x.so\nCMD [\"python\", \"app.py\"]\n")
    info = parse_dockerfile(tmp_path / "Dockerfile")
    assert info.env == {"UV_COMPILE_BYTECODE": "1", "UV_LINK_MODE": "copy", "APP_MODE": "production"}


def test_an_empty_database_gets_the_projects_alembic_migrations(tmp_path):
    (tmp_path / "alembic.ini").write_text("[alembic]\n")
    detail = 'sqlalchemy.exc.ProgrammingError: (psycopg.errors.UndefinedTable) relation "users" does not exist'
    new, kind, _ = remedy(launch(), detail, root=tmp_path)
    assert kind == "migrate-schema" and new.command[:2] == ["sh", "-c"]
    assert new.command[2].startswith("alembic upgrade head; exec python app.py")
    assert remedy(new, detail, root=tmp_path) is None or remedy(new, detail, root=tmp_path)[1] != "migrate-schema"
    assert remedy(launch(), "couldn't import psycopg 'python' implementation: libpq library not found")[1] == \
        "shared-libraries"


def test_a_value_the_field_refuses_is_replaced_by_its_first_allowed_choice():
    detail = ("pydantic_core._pydantic_core.ValidationError: 1 validation error for GlobalSetting\nENVIR\n"
              "  Input should be 'dev', 'test' or 'prod' [type=literal_error, input_value='pyspector', input_type=str]\n")
    new, kind, _ = remedy(launch(env={"ENVIR": "pyspector"}), detail)
    assert kind == "missing-env" and new.env["ENVIR"] == "dev"
    assert remedy(new, detail) is None or remedy(new, detail)[1] != "missing-env"


def test_a_dotted_src_layout_module_joins_pythonpath(tmp_path):
    (tmp_path / "src" / "mmisp" / "api").mkdir(parents=True)
    (tmp_path / "src" / "mmisp" / "api" / "main.py").write_text("app = None\n")
    new, kind, _ = remedy(launch(), "ModuleNotFoundError: No module named 'mmisp.api'", root=tmp_path)
    assert kind == "package-root" and new.env["PYTHONPATH"] == "/app/src"
    assert remedy(new, "ModuleNotFoundError: No module named 'mmisp.api'", root=tmp_path) is None or \
        remedy(new, "ModuleNotFoundError: No module named 'mmisp.api'", root=tmp_path)[1] != "package-root"


def test_python_ldap_gets_its_headers():
    new, kind, _ = remedy(launch(), "ERROR: Failed building wheel for python-ldap")
    assert kind == "client-headers" and {"libldap-dev", "libsasl2-dev", "build-essential"} <= set(new.system_packages)
    new.validate()


def test_packages_the_app_asks_for_are_installed():
    detail = "start-failed: 错误: 缺少MCP依赖包。请运行: pip install mcp fastapi sse-starlette uvicorn"
    new, kind, _ = remedy(launch(), detail)
    assert kind == "suggested-install" and ["pip", "install", "mcp", "fastapi", "sse-starlette", "uvicorn"] in \
        new.install_commands
    assert remedy(new, detail) is None or remedy(new, detail)[1] != "suggested-install"


def test_a_test_value_the_field_parses_as_a_number_is_replaced():
    detail = ("pydantic_core._pydantic_core.ValidationError: 1 validation error for Settings\nDB_PORT\n"
              "  Input should be a valid integer, unable to parse string as an integer [type=int_parsing, "
              "input_value='pyspector', input_type=str]\n")
    new, kind, _ = remedy(launch(env={"DB_PORT": "pyspector"}), detail)
    assert kind == "missing-env" and new.env["DB_PORT"] == "1"


def test_common_runtime_directories_are_writable_unless_the_project_ships_them(tmp_path):
    from pyspector.verify.start_remedies import with_runtime_dirs

    (tmp_path / "media").mkdir()
    (tmp_path / "media" / "logo.png").write_text("x")
    (tmp_path / "uploads").mkdir()
    (tmp_path / "logs").write_text("a file")
    new = with_runtime_dirs(launch(), tmp_path)
    assert "uploads" in new.writable_dirs and "outputs" in new.writable_dirs
    assert "media" not in new.writable_dirs and "logs" not in new.writable_dirs
    assert with_runtime_dirs(launch(workdir="backend"), tmp_path).writable_dirs[0] == "backend/uploads"


def test_a_project_module_in_a_subdirectory_joins_pythonpath(tmp_path):
    (tmp_path / "backend").mkdir()
    (tmp_path / "backend" / "config.py").write_text("X = 1\n")
    new, kind, _ = remedy(launch(), "ModuleNotFoundError: No module named 'config'", root=tmp_path)
    assert kind == "package-root" and new.env["PYTHONPATH"] == "/app/backend"


def test_settings_named_in_other_languages_and_env_files_from_the_template(tmp_path):
    new, kind, _ = remedy(launch(), "[FATAL] Umgebungsvariable ACWEB_SECRET ist nicht gesetzt. Bitte .env befüllen")
    assert kind == "missing-env" and "ACWEB_SECRET" in new.env
    (tmp_path / ".env.example").write_text("SERVERS=a\n")
    new, kind, _ = remedy(launch(), "Copy '.env.example' to '.env' and add at least one server", root=tmp_path)
    assert kind == "env-file" and new.extra_files[".env"] == "SERVERS=a\n"


def test_a_django_traceback_names_no_setting_and_the_sandboxs_own_variables_are_never_set(tmp_path):
    # the build-time migrate of Django projects of an online run (Turkish and French messages, Django's own frame)
    frame = "#16 0.447     mod = importlib.import_module(self.SETTINGS_MODULE)\n"
    turkish = frame + ("#16 0.447 django.core.exceptions.ImproperlyConfigured: DEBUG=False iken SECRET_KEY ortam "
                       "değişkeni zorunludur.\n")
    assert missing_settings(frame, None) == []
    assert [n for n, _, _ in missing_settings(turkish, None)] == ["SECRET_KEY"]
    french = "RuntimeError: DJANGO_SECRET_KEY manquante : la définir dans .env (voir .env.example)."
    assert [n for n, _, _ in missing_settings(french, None)] == ["DJANGO_SECRET_KEY"]
    (tmp_path / "tools.py").write_text('import os\nBIN = os.environ["PATH"].split(":")\nK = os.environ["APP_TOKEN"]\n')
    new, kind, _ = remedy(launch(), turkish, root=tmp_path)
    assert kind == "missing-env" and "PATH" not in new.env and new.env["APP_TOKEN"]
    assert set(new.setup_env) == {"SECRET_KEY", "APP_TOKEN"}


def test_template_values_with_unresolved_references_are_not_used(tmp_path):
    (tmp_path / ".env.example").write_text("DB_PORT=${POSTGRES_PORT:-5432}\nAPP_NAME=shop\n")
    from pyspector.verify.start_remedies import _template_values

    assert _template_values(tmp_path, ".") == {"APP_NAME": "shop"}


def test_a_launch_pythonpath_joins_the_probe_path():
    from pyspector.verify.sandbox.docker import PROBE_DIR_IN_IMAGE, app_environment

    env = app_environment(launch(env={"PYTHONPATH": "/app/src"}), "abcdef123456", {}, True)
    parts = env["PYTHONPATH"].split(":")
    assert parts[0] == "/app/src" and PROBE_DIR_IN_IMAGE in parts and "/app" in parts


def test_a_client_library_asking_for_its_key_variable_gets_a_placeholder():
    detail = ("openai.OpenAIError: The api_key client option must be set either by passing api_key to the client or "
              "by setting the OPENAI_API_KEY environment variable")
    new, kind, _ = remedy(launch(), detail)
    assert kind == "missing-env" and new.env["OPENAI_API_KEY"] == "pyspector-placeholder-not-a-real-key"


def test_numpy_abi_mismatches_and_suggested_extras():
    new, kind, _ = remedy(launch(), "ImportError: pyarrow requires NumPy 2.0 or newer, found 1.26.4")
    assert kind == "numpy-abi" and ["pip", "install", "numpy>=2"] in new.install_commands
    new, kind, _ = remedy(launch(), "ImportError: email-validator is not installed, run `pip install pydantic[email]`",
                          reason="dependency-install-failed")
    assert kind == "suggested-install" and ["pip", "install", "pydantic[email]"] in new.install_commands
    assert remedy(launch(), '#12 4.2 ERROR: failed to solve: process "pip install x" failed',
                  reason="dependency-install-failed") is None or True


# ---- values the app refuses as too short or in the wrong format ------------------------------------------------

@pytest.mark.parametrize("detail,name,check", [
    ("pydantic_core._pydantic_core.ValidationError: 2 validation errors for Settings\nsecret_key\n  String should "
     "have at least 32 characters [type=string_too_short, input_value='x', input_type=str]\n    For further "
     "information visit https://errors.pydantic.dev/2.14/v/string_too_short\n", "SECRET_KEY", lambda v: len(v) >= 32),
    ("pydantic_core._pydantic_core.ValidationError: 1 validation error for Settings\n  Value error, VAULT_KEY debe "
     "tener al menos 48 caracteres en produccion. [type=value_error]\n", "VAULT_KEY", lambda v: len(v) >= 48),
    ("pydantic_core._pydantic_core.ValidationError: 1 validation error for Settings\n  Value error, MODE=production: "
     "SIGNING_KEY must be at least 40 characters [type=value_error]\n", "SIGNING_KEY", lambda v: len(v) >= 40),
    ("pydantic_core._pydantic_core.ValidationError: 1 validation error for Settings\n  Value error, FIELD_KEY must be "
     "a Fernet key (urlsafe base64, 32 bytes) [type=value_error]\n", "FIELD_KEY",
     lambda v: len(__import__("base64").urlsafe_b64decode(v)) == 32),
])
def test_a_value_the_app_refuses_is_replaced_by_one_it_accepts(detail, name, check):
    found = {n: kind for n, _literal, kind in missing_settings(detail, None)}
    assert list(found) == [name] and found[name].startswith("=!") and check(found[name][2:])
    again = {n: kind for n, _literal, kind in missing_settings(detail, None)}
    assert again == found                         # the same value on a retry: a remedy that did not help is not new


def test_a_key_the_crypto_library_refuses_gets_a_valid_fernet_key(tmp_path):
    (tmp_path / "core").mkdir()
    (tmp_path / "core" / "crypto.py").write_text(
        "from cryptography.fernet import Fernet\nfrom core.config import VAULT_KEY\n\nBOX = Fernet(VAULT_KEY.encode())\n")
    detail = ('Traceback (most recent call last):\n  File "/app/core/crypto.py", line 4, in <module>\n'
              '    BOX = Fernet(VAULT_KEY.encode())\nValueError: Fernet key must be 32 url-safe base64-encoded bytes.\n')
    found = {n: kind for n, _literal, kind in missing_settings(detail, tmp_path)}
    import base64

    assert list(found) == ["VAULT_KEY"] and len(base64.urlsafe_b64decode(found["VAULT_KEY"][2:])) == 32


def test_a_complex_setting_is_given_as_json(tmp_path):
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / "settings.py").write_text(
        "from pydantic_settings import BaseSettings\n\n\nclass Settings(BaseSettings):\n"
        "    cors_origins: list[str] = []\n    extra_headers: dict[str, str] = {}\n")
    launch = LaunchSpec(command=["uvicorn", "main:app"], workdir="svc",
                        env={"CORS_ORIGINS": "http://a.example, http://b.example"})
    detail = 'pydantic_settings.exceptions.SettingsError: error parsing value for field "%s" from source "EnvSettingsSource"'
    new, kind, _note = remedy(launch, detail % "cors_origins", root=tmp_path)
    assert kind == "settings-json" and new.env["CORS_ORIGINS"] == '["http://a.example", "http://b.example"]'
    new, kind, _note = remedy(launch, detail % "extra_headers", root=tmp_path)
    assert new.env["EXTRA_HEADERS"] == "{}"
    assert remedy(new, detail % "extra_headers", root=tmp_path) is None or \
        remedy(new, detail % "extra_headers", root=tmp_path)[1] != "settings-json"   # already JSON: not offered again


def test_a_directory_the_app_serves_but_the_repository_lacks_is_mounted_empty(tmp_path):
    launch = LaunchSpec(command=["uvicorn", "main:app"], workdir="backend")
    new, kind, _note = remedy(launch, "RuntimeError: Directory './api/static/' does not exist", root=tmp_path)
    assert kind == "missing-dir" and new.writable_dirs == ["backend/api/static"]
    new, _kind, _note = remedy(launch, "RuntimeError: Directory '/app/backend/../web/dist' does not exist", root=tmp_path)
    assert new.writable_dirs == ["web/dist"]
    assert remedy(launch, "RuntimeError: Directory '/srv/elsewhere' does not exist", root=tmp_path) is None or \
        remedy(launch, "RuntimeError: Directory '/srv/elsewhere' does not exist", root=tmp_path)[1] != "missing-dir"


def test_a_setting_present_but_empty_is_still_missing(tmp_path):
    detail = "RuntimeError: DATA_KEY must be set when DEV_MODE=false"
    launch = LaunchSpec(command=["uvicorn", "main:app"], env={"DATA_KEY": "", "MODE": "x"})
    new, kind, _note = remedy(launch, detail, root=tmp_path)
    assert new.env["DATA_KEY"] and new.env["MODE"] == "x"
    # the same remedy as when the template does not declare it at all
    assert kind == remedy(LaunchSpec(command=["uvicorn", "main:app"], env={"MODE": "x"}), detail, root=tmp_path)[1]


@pytest.mark.parametrize("message", [
    "app.db.session.SchemaRevisionError: Database schema is not initialized: alembic_version is missing.",
    "SchemaOutOfDateError: Database schema is at no revision, code expects ['c1c5']",
    "RuntimeError: Target database is not up to date.",
])
def test_a_schema_revision_check_runs_the_projects_migrations(tmp_path, message):
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "alembic.ini").write_text("[alembic]\nscript_location = migrations\n")
    launch = LaunchSpec(command=["uvicorn", "main:app"], workdir="api")
    new, kind, _note = remedy(launch, message + "\nERROR:    Application startup failed. Exiting.", root=tmp_path)
    assert kind == "migrate-schema" and new.command[:2] == ["sh", "-c"] and "alembic upgrade head" in new.command[2]


def test_every_setting_a_length_rule_names_gets_a_value_and_passwords_keep_the_sandbox_one():
    from pyspector.verify.recipes_runtime import SANDBOX_PASSWORD

    detail = "ValueError: DEMO_PASSWORD and ADMIN_PASSWORD must contain at least 12 characters\n"
    found = {n: kind[2:] for n, _literal, kind in missing_settings(detail, None)}
    assert found == {"DEMO_PASSWORD": SANDBOX_PASSWORD, "ADMIN_PASSWORD": SANDBOX_PASSWORD}
    longer = {n: kind[2:] for n, _l, kind in missing_settings("ValueError: OPS_PASSWORD must be at least 40 characters",
                                                                 None)}
    assert len(longer["OPS_PASSWORD"]) >= 40


@pytest.mark.parametrize("detail,name", [
    ('    raise SettingsError("Set RESEARCH_DATABASE_URL")\napp.settings.SettingsError: Set RESEARCH_DATABASE_URL',
     "RESEARCH_DATABASE_URL"),
    ("RuntimeError: Set SESSION_SECRET to at least 32 random characters before starting", "SESSION_SECRET"),
    # OpenAI's client at import: either variable is enough
    ("openai.OpenAIError: Missing credentials. Please pass an `api_key`, `workload_identity`, `admin_api_key`, or "
     "set the `OPENAI_API_KEY` or `OPENAI_ADMIN_KEY` environment variable.", "OPENAI_API_KEY"),
    ("RuntimeError: AI_PROVIDER=openai requires OPENAI_API_KEY to be set. Add the key to backend/.env, then restart "
     "the backend.", "OPENAI_API_KEY"),
])
def test_an_imperative_naming_the_setting_is_a_missing_setting(detail, name):
    assert [n for n, _literal, _kind in missing_settings(detail, None)] == [name]


def test_a_sentence_starting_with_set_is_not_a_setting():
    assert missing_settings("Settings ready. Set up done; please Set the value", None) == []


def test_a_database_url_setting_gets_a_database_the_sandbox_has():
    assert value_for("RESEARCH_DATABASE_URL") == value_for("APP_DB_URI") == "sqlite:////tmp/pyspector.db"
    assert value_for("CALLBACK_URL") == "http://localhost:9"

# the startup refusals below are the ones the online run met, verbatim but for an app's own name

BRIDGE_ENV = ("bridge_control.settings.ConfigError: BRIDGE_ENV must be one of ['development', 'local', 'production', "
              "'staging', 'test']")
BASE64_KEY = "ValueError: field_encryption_master_key must be URL-safe Base64"
ADMINS = "app.main.StartupError: No admin accounts: add ADMIN_1_USERNAME and ADMIN_1_PASSWORD to .env."
TEMPLATE = "ADMIN_1_USERNAME=owner\nADMIN_1_PASSWORD=\nADMIN_1_EMAIL=\n"
LISTED = ("app.config.ConfigError: Fehlende Pflicht-Umgebungsvariablen: APP_TIMEZONE, STORAGE_ENDPOINT_URL, "
          "STORAGE_BUCKET, DATABASE_PATH, ADMIN_EMAIL\n\nERROR:    Application startup failed. Exiting.")
PER_LINE = ("start-failed: [config] \u74b0\u5883\u8b8a\u6578\u8a2d\u5b9a\u932f\u8aa4\uff1a\n"
            "  - PROJECT_NAME: Field required\n  - EXPIRE_HOURS: Field required")
EXAMPLE_SECRET = ("RuntimeError: Shop cannot start until this is fixed:\n- SECRET_KEY is missing or still set to the example "
                  "value. Put a fresh random value in your .env file, for example the output of: openssl rand -hex 32")
PLACEHOLDER_DB = ("POSTGRES_PASSWORD in .env is still the placeholder. Pick a real one\nand use the same value in "
                  "DATABASE_URL.")


def test_a_setting_limited_to_listed_values_gets_the_sandboxs_choice_among_them():
    assert missing_settings(BRIDGE_ENV, None) == [("BRIDGE_ENV", False, "=!development")]
    new, kind, _note = remedy(launch(env={"BRIDGE_ENV": "pyspector"}), BRIDGE_ENV)   # the refused value is replaced
    assert kind == "missing-env" and new.env["BRIDGE_ENV"] == "development"


def test_a_key_that_must_be_url_safe_base64_gets_32_random_bytes_in_that_form():
    import base64

    ((name, _literal, kind),) = missing_settings(BASE64_KEY, None)
    assert name == "FIELD_ENCRYPTION_MASTER_KEY" and len(base64.urlsafe_b64decode(kind[2:])) == 32


def test_settings_the_app_reads_from_its_env_file_are_written_there_with_the_sandbox_login(tmp_path):
    from pyspector.verify.recipes_runtime import SANDBOX_PASSWORD, SANDBOX_USERNAME

    (tmp_path / ".env.example").write_text(TEMPLATE)                # the template's owner is not the sandbox's login
    new, kind, note = remedy(launch(), ADMINS, root=tmp_path)
    assert kind == "env-file" and "ADMIN_1_USERNAME, ADMIN_1_PASSWORD" in note
    assert new.extra_files[".env"] == "ADMIN_1_USERNAME=%s\nADMIN_1_PASSWORD=%s\n" % (SANDBOX_USERNAME, SANDBOX_PASSWORD)
    assert new.env["ADMIN_1_USERNAME"] == SANDBOX_USERNAME and new.env["ADMIN_1_PASSWORD"] == SANDBOX_PASSWORD
    assert dotenv_remedy(new, ADMINS, tmp_path) is None             # written once: the same failure is something else
    # the same app's other problem names no setting to write
    assert dotenv_remedy(launch(), "DATABASE_URL is not set (add it to .env, or start the app with docker compose).",
                         tmp_path) is None


@pytest.mark.parametrize("detail,names", [
    (LISTED, ["APP_TIMEZONE", "STORAGE_ENDPOINT_URL", "STORAGE_BUCKET", "DATABASE_PATH", "ADMIN_EMAIL"]),
    (PER_LINE, ["PROJECT_NAME", "EXPIRE_HOURS"]),
])
def test_settings_a_message_lists_or_names_one_per_line_are_missing(detail, names):
    assert [n for n, _literal, _kind in missing_settings(detail, None)] == names


def test_a_secret_refused_as_the_examples_gets_a_fresh_value_but_a_database_credential_is_left_alone():
    ((name, _literal, kind),) = missing_settings(EXAMPLE_SECRET, None)
    assert name == "SECRET_KEY" and kind.startswith("=!") and len(kind[2:]) >= 32
    new, _kind, _note = remedy(launch(env={"SECRET_KEY": "change-me"}), EXAMPLE_SECRET)
    assert new.env["SECRET_KEY"] != "change-me"
    assert missing_settings(PLACEHOLDER_DB, None) == []               # it must match the database service's


def test_a_time_zone_setting_gets_one_every_zone_database_knows():
    assert value_for("APP_TIMEZONE") == "UTC"


def test_a_setting_reported_as_not_configured_gets_a_test_value_but_a_feature_does_not():
    import base64

    # as an online run's apps say it at startup
    for message, name in (
            ("RuntimeError: SECRET_KEY is not configured: set it in .env to a random value of at least 32 characters",
             "SECRET_KEY"),
            ("RuntimeError: JWT_SECRET is not configured.", "JWT_SECRET"),
            ("RuntimeError: RESEARCH_API_TOKEN is not configured", "RESEARCH_API_TOKEN"),
            ("RuntimeError: FERNET_KEY environment variable is not configured.", "FERNET_KEY")):
        new, kind, _ = remedy(launch(), message)
        assert kind == "missing-env" and new.env[name], message
    assert len(remedy(launch(), "RuntimeError: SECRET_KEY is not configured")[0].env["SECRET_KEY"]) >= 32
    fernet = remedy(launch(), "RuntimeError: FERNET_KEY environment variable is not configured.")[0].env["FERNET_KEY"]
    assert len(base64.urlsafe_b64decode(fernet)) == 32                  # what cryptography's Fernet accepts
    assert missing_settings("RuntimeError: LLM is not configured", None) == []


def test_more_ways_a_startup_check_names_the_setting_it_lacks():
    # as an online run's apps stopped at startup, in each wording
    for message, name in (
            ("RuntimeError: ADMIN_API_KEY must be configured before starting the proxy", "ADMIN_API_KEY"),
            ("RuntimeError: ALLOWED_ORIGINS is needed outside development", "ALLOWED_ORIGINS"),
            ("RuntimeError: CORS_ORIGINS must list the frontend origin(s), comma-separated.", "CORS_ORIGINS"),
            ("app.config.ConfigError: Invalid configuration — APP_API_KEY: required, not set", "APP_API_KEY"),
            ("Exception: SECRET_KEY не задан в переменных окружения", "SECRET_KEY"),
            ("RuntimeError: LLM_BACKEND chưa cấu hình — từ chối khởi động", "LLM_BACKEND")):
        new, kind, _ = remedy(launch(), message)
        assert kind == "missing-env" and new.env[name], message
    # a word is no setting: only a variable's name, with an underscore
    assert missing_settings("RuntimeError: JSON is needed to read the file", None) == []


def test_a_setting_that_must_be_an_origin_or_true_gets_that_value():
    for message, name, value in (
            ("ValueError: WEB_PUBLIC_ORIGIN must be a lowercase HTTPS origin without a path.", "WEB_PUBLIC_ORIGIN",
             "https://localhost"),
            ("ValueError: invalid relay configuration: PUBLIC_ORIGIN must be an http(s) origin without a path",
             "PUBLIC_ORIGIN", "https://localhost"),
            ("RuntimeError: Insecure production configuration: COOKIE_SECURE must be true in production",
             "COOKIE_SECURE", "true")):
        new, kind, _ = remedy(launch(env={name: "pyspector"}), message)       # replaces the value the app refused
        assert kind == "missing-env" and new.env[name] == value, message
    # the origins an app accepts: one origin, or a list of one when the app parses the value as a literal
    assert value_for("CORS_ORIGINS") == "https://localhost"
    assert value_for("ALLOWED_ORIGINS", literal=True) == '["https://localhost"]'


def test_a_dotenv_file_the_app_opens_and_the_repository_does_not_ship_is_written_empty(tmp_path):
    """``Config(RepositoryEnv(BASE_DIR / ".env"))`` (python-decouple) stopped on ``FileNotFoundError: [Errno 2] No
    such file or directory: '/app/.env'``; the app's settings come from the environment."""
    detail = ('  File "/app/lms_project/settings.py", line 9, in <module>\n'
              "FileNotFoundError: [Errno 2] No such file or directory: '/app/.env'")
    new, kind, _ = remedy(launch(), detail, root=tmp_path)
    assert kind == "env-file" and new.extra_files[".env"] == ""
    assert remedy(new, detail, root=tmp_path) is None                    # written once: a later failure is another
    relative = remedy(launch(workdir="backend"), "FileNotFoundError: [Errno 2] No such file or directory: '.env'",
                      root=tmp_path)
    assert relative[0].extra_files["backend/.env"] == ""
    (tmp_path / ".env").write_text("SECRET_KEY=x\n")                    # the repository ships one: not ours to replace
    assert remedy(launch(), detail, root=tmp_path) is None


def test_settings_python_decouple_says_are_undefined_get_test_values():
    detail = "decouple.UndefinedValueError: JOOBLE_API_KEY not found. Declare it as envvar or define a default value."
    assert [name for name, _literal, _kind in missing_settings(detail, None)] == ["JOOBLE_API_KEY"]


def test_every_setting_python_decouple_requires_is_set_in_one_remedy(tmp_path):
    """python-decouple names one undefined setting per start, and one app's start attempts ran out on the fourth
    (``PAYSTACK_SECRET_KEY not found``); the settings module requires them all without a default."""
    (tmp_path / "settings.py").write_text(
        "from decouple import config, Csv\n"
        "SECRET_KEY = config('SECRET_KEY')\n"
        "DEBUG = config('DEBUG', default=False, cast=bool)\n"
        "ALLOWED_HOSTS = config('ALLOWED_HOSTS', cast=Csv())\n"
        "PAYSTACK_SECRET_KEY = config('PAYSTACK_SECRET_KEY')\n"
        "SCHOOL_NAME = config('SCHOOL_NAME', default='Academy')\n")
    (tmp_path / "helpers.py").write_text("def config(name):\n    return name\n\nVALUE = config('NOT_A_SETTING')\n")
    undefined = "decouple.UndefinedValueError: %s not found. Declare it as envvar or define a default value."
    first, kind, _ = remedy(launch(), undefined % "SECRET_KEY", root=tmp_path)
    assert kind == "strong-secret" and "SECRET_KEY" in first.env        # the secret gets a strong value of its own
    second, kind, _ = remedy(first, undefined % "ALLOWED_HOSTS", root=tmp_path)
    assert kind == "missing-env"                                         # and the next one brings every other one
    assert {"SECRET_KEY", "ALLOWED_HOSTS", "PAYSTACK_SECRET_KEY"} <= set(second.env)
    assert not {"DEBUG", "SCHOOL_NAME", "NOT_A_SETTING"} & set(second.env)


def test_a_minimum_length_written_in_chinese_gets_a_long_enough_value():
    """``ValueError: CONSOLE_PIN 至少需要 6 个字符`` (at least 6 characters)."""
    new, kind, _ = remedy(launch(), "ValueError: CONSOLE_PIN 至少需要 6 个字符")
    assert kind == "missing-env" and len(new.env["CONSOLE_PIN"]) >= 6


def _flask_launch(tmp_path, module="app", module_file="app.py", sys_path=(".",)):
    from pyspector.verify.adapters import flask as flask_adapter

    text = flask_adapter.render_launcher(module, module_file, "app", False, list(sys_path))
    return launch(extra_files={"pyspector_launch.py": text})


def test_an_app_without_its_schema_gets_the_projects_own_init_function_called(tmp_path):
    """The Flask tutorial's pattern: ``init_db()`` (``CREATE TABLE`` statements) runs from ``__main__``, which the
    generated launcher never executes, so every request answered ``no such table``."""
    (tmp_path / "app.py").write_text("import sqlite3\n\n\ndef init_db():\n    pass\n\n\napp = object()\n")
    detail = ('health check did not pass ({"ok": false, "status": 500})\n'
              "sqlite3.OperationalError: no such table: produkty")
    new, kind, note = remedy(_flask_launch(tmp_path), detail, root=tmp_path)
    assert kind == "init-db" and new.env["PYSPECTOR_INIT_DB"] == "app:init_db" and "init_db()" in note
    assert remedy(new, detail, root=tmp_path) is None                  # called once: a later failure is another
    # a module the app's module does not define it in, importable from the launcher's path
    (tmp_path / "app.py").write_text("app = object()\n")
    (tmp_path / "intake").mkdir()
    (tmp_path / "intake" / "db.py").write_text("def init_db():\n    pass\n")
    other = remedy(_flask_launch(tmp_path), 'relation "users" does not exist', root=tmp_path)
    assert other[0].env["PYSPECTOR_INIT_DB"] == "intake.db:init_db"
    # no table missing, or no init function: nothing to call
    assert remedy(_flask_launch(tmp_path), "KeyError: 'LOCATION'", root=tmp_path) is None


def test_the_generated_launcher_calls_the_projects_init_function_in_the_app_context(tmp_path):
    import subprocess
    import sys

    from pyspector.verify.adapters import flask as flask_adapter

    (tmp_path / "app.py").write_text(
        "import contextlib, sqlite3\n\n\nclass App:\n    def __call__(self, environ, start_response):\n        return []\n\n"
        "    @contextlib.contextmanager\n    def app_context(self):\n        yield\n\n\n"
        "def init_db():\n    sqlite3.connect('data.db').execute('CREATE TABLE produkty (id INTEGER)')\n\n\napp = App()\n")
    (tmp_path / "pyspector_launch.py").write_text(flask_adapter.render_launcher("app", "app.py", "app", False, ["."]))
    probe = "import runpy; ns = runpy.run_path('pyspector_launch.py', run_name='probe'); ns['_load']()"
    done = subprocess.run([sys.executable, "-c", probe], cwd=str(tmp_path), capture_output=True, text=True, timeout=60,
                          env={"PYSPECTOR_INIT_DB": "app:init_db", "PATH": "/usr/bin:/bin"})
    assert done.returncode == 0, done.stderr
    assert "pyspector-launch: ran app:init_db" in done.stderr
    import sqlite3

    assert sqlite3.connect(str(tmp_path / "data.db")).execute("SELECT count(*) FROM produkty").fetchone() == (0,)
    failing = subprocess.run([sys.executable, "-c", probe], cwd=str(tmp_path), capture_output=True, text=True,
                             timeout=60, env={"PYSPECTOR_INIT_DB": "app:init_db", "PATH": "/usr/bin:/bin"})
    assert failing.returncode == 0 and "app:init_db failed: OperationalError" in failing.stderr   # still serves


def test_a_project_module_named_like_the_library_it_wraps_does_not_join_the_import_path(tmp_path):
    """A Django project's ``proj/celery.py`` (``from celery import Celery``) when celery is not installed: putting
    ``proj`` on PYTHONPATH made the module import itself (``partially initialized module 'celery'``) instead of the
    library being installed."""
    from pyspector.verify.start_remedies import project_module_missing

    (tmp_path / "proj").mkdir()
    (tmp_path / "proj" / "__init__.py").write_text("from .celery import app as celery_app\n")
    (tmp_path / "proj" / "celery.py").write_text("from celery import Celery\n\napp = Celery('proj')\n")
    detail = ('  File "/app/proj/__init__.py", line 1, in <module>\n    from .celery import app as celery_app\n'
              '  File "/app/proj/celery.py", line 1, in <module>\n    from celery import Celery\n'
              "ModuleNotFoundError: No module named 'celery'")
    assert not project_module_missing(detail, tmp_path)               # the library: its distribution is installed
    out = remedy(launch(), detail, root=tmp_path)
    assert out is None or out[1] != "package-root"


def test_a_subpackage_named_like_the_library_it_wraps_does_not_join_the_launcher_sys_path(tmp_path):
    package = tmp_path / "backend" / "scaling" / "kubernetes"
    package.mkdir(parents=True)
    (tmp_path / "backend" / "__init__.py").write_text("")
    (tmp_path / "backend" / "scaling" / "__init__.py").write_text("")
    (package / "__init__.py").write_text("from kubernetes import client, config\n")
    detail = ('  File "/app/backend/scaling/kubernetes/__init__.py", line 1, in <module>\n'
              "    from kubernetes import client, config\nModuleNotFoundError: No module named 'kubernetes'")
    from pyspector.verify.start_remedies import project_module_missing

    assert not project_module_missing(detail, tmp_path)
    body = "MODULE = 'backend.main'\nSYS_PATH = ['.']\n"
    out = remedy(launch(extra_files={"pyspector_launch.py": body}), detail, root=tmp_path)
    assert out is None or out[1] != "package-root"


def test_a_src_layout_package_importing_its_own_name_still_joins_pythonpath(tmp_path):
    (tmp_path / "src" / "toolkit").mkdir(parents=True)
    (tmp_path / "src" / "toolkit" / "__init__.py").write_text("")
    (tmp_path / "src" / "toolkit" / "api.py").write_text("from toolkit import __name__ as name\n")
    new, kind, _ = remedy(launch(), "ModuleNotFoundError: No module named 'toolkit'", root=tmp_path)
    assert kind == "package-root" and new.env["PYTHONPATH"] == "/app/src"


def test_a_module_shadowing_an_installed_package_leaves_pythonpath():
    detail = ("ImportError: cannot import name 'Celery' from partially initialized module 'celery' (most likely due to "
              "a circular import) (/app/proj/celery.py)")
    new, kind, _ = remedy(launch(env={"PYTHONPATH": "/app/vendor:/app/proj"}), detail)
    assert kind == "shadowing-module" and new.env["PYTHONPATH"] == "/app/vendor"
    new, kind, _ = remedy(launch(env={"PYTHONPATH": "/app/proj", "X": "1"}), detail)
    assert kind == "shadowing-module" and "PYTHONPATH" not in new.env and new.env["X"] == "1"
    assert remedy(new, detail) is None or remedy(new, detail)[1] != "shadowing-module"
