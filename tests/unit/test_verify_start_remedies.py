"""Start remedies (``pyspector.verify.start_remedies``) for failures seen on real repositories: a directory the app
writes at startup, a dependency that compiles from source, a package-index hiccup; and their engine integration."""
from __future__ import annotations

from pathlib import Path

import pytest

from pyspector.verify.sandbox import image as image_mod
from pyspector.verify.sandbox.base import LaunchSpec, StartError
from pyspector.verify.start_remedies import remedy
from test_verify_depinfer import _FakeSandbox, _engine_and_app, _start

RO = ("  File \"<frozen os>\", line 225, in makedirs\nOSError: [Errno 30] Read-only file system: '/app/blobs'\n"
      "ERROR:    Application startup failed. Exiting.")
EVDEV = "89.70 Failed to build evdev\n89.70 ERROR: Failed to build installable wheels for some pyproject.toml based projects (evdev)"
INDEX = "ERROR: Could not find a version that satisfies the requirement pydantic>=2.12.5 (from versions: none)"


def test_a_directory_written_at_startup_becomes_writable(tmp_path: Path):
    launch = LaunchSpec(command=["python", "app.py"])
    new, kind, note = remedy(launch, RO, root=tmp_path)
    assert kind == "writable-dir" and new.writable_dirs == ["blobs"] and "blobs" in note
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "seed.json").write_text("{}")
    new, kind, _ = remedy(launch, "Read-only file system: '/app/data/app.db'", root=tmp_path)
    assert new.seeded_dirs == ["data"]                                  # holds files: a seeded copy, not a tmpfs
    new, _, _ = remedy(launch, "Read-only file system: '/app/app.db'", root=tmp_path)
    assert new.seeded_dirs == ["."]
    assert remedy(LaunchSpec(command=["x"], writable_dirs=["blobs"]), RO, root=tmp_path) is None   # already tried
    assert remedy(launch, "Read-only file system: '/app/../etc'", root=tmp_path) is None


def test_compilation_failures_install_build_tools_once_from_the_allowlist():
    launch = LaunchSpec(command=["python", "app.py"])
    new, kind, _ = remedy(launch, EVDEV)
    assert kind == "build-tools" and new.system_packages == ["build-essential"]
    new.validate()
    assert remedy(new, EVDEV) is None
    assert remedy(launch, "error: command '/usr/bin/gcc' failed with exit code 1")[1] == "build-tools"
    with pytest.raises(ValueError, match="allowlist"):
        LaunchSpec(command=["x"], system_packages=["curl; rm -rf /"]).validate()


def test_an_index_hiccup_is_retried_once():
    launch = LaunchSpec(command=["python", "app.py"])
    new, kind, _ = remedy(launch, INDEX)
    assert kind == "index-retry" and new == launch and new is not launch
    assert remedy(launch, INDEX, index_retried=True) is None
    assert remedy(launch, "ERROR: No matching distribution found for nonexistent-pkg==9") is None


def test_the_dockerfile_installs_allowlisted_system_packages_before_the_dependencies():
    launch = LaunchSpec(command=["python", "app.py"], requirements_files=["requirements.txt"],
                        system_packages=["build-essential"])
    lines = image_mod.render_dockerfile(launch, "python:3.12-slim").splitlines()
    apt = next(i for i, l in enumerate(lines) if "apt-get install" in l)
    pip = next(i for i, l in enumerate(lines) if '"pip", "install", "-r"' in l)
    assert apt < pip and "build-essential" in lines[apt]
    assert "apt-get" not in image_mod.render_dockerfile(LaunchSpec(command=["x"]), "python:3.12-slim")


def test_the_dockerfile_installs_the_declared_packages_with_their_own_tool_then_checks_the_interpreter():
    launch = LaunchSpec(command=["python", "app.py"], requirements_files=["requirements.txt"],
                        base_packages=["bind-tools"], base_package_tool="apk")
    lines = image_mod.render_dockerfile(launch, "python:3.9-alpine").splitlines()
    apk = next(i for i, l in enumerate(lines) if "apk add --no-cache bind-tools ||" in l)
    check = lines.index('RUN ["python", "-c", "import sys"]')
    pip = next(i for i, l in enumerate(lines) if '"pip", "install", "-r"' in l)
    assert apk < check < pip
    # the runtime user is written into the account files, which any base image with a shell takes
    assert any("pyspector:x:10001:10001" in l and "/etc/passwd" in l for l in lines)
    assert not any("apt-get" in l or "useradd" in l for l in lines)


def test_declared_packages_install_as_far_as_the_distribution_has_them_and_remedies_must_install():
    # a project declares libgl1-mesa-glx, which bookworm dropped; on python:3.9.0-slim-buster none installs
    launch = LaunchSpec(command=["python", "app.py"], base_package_tool="apt-get",
                        base_packages=["libsm6", "libxext6", "libgl1-mesa-glx"],
                        system_packages=["libpq-dev", "libsm6"])
    declared, remedy = image_mod.system_install_commands(launch)
    assert declared[:2] == ["sh", "-c"] and "apt-get install -y -qq --no-install-recommends libsm6 libxext6 " \
        "libgl1-mesa-glx || for p in libsm6 libxext6 libgl1-mesa-glx; do" in declared[2]
    assert 'echo "pyspector: the declared package $p did not install"' in declared[2]
    # a remedy's packages must install, also one the declared step could not install
    assert remedy[2] == ("apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "
                         "--no-install-recommends libpq-dev libsm6 && rm -rf /var/lib/apt/lists/*")


def test_an_image_that_installs_python3_only_gets_the_python_its_definition_makes():
    # as a definition declares it on a node bookworm image: python3 and python3-venv, then its own /opt/venv
    launch = LaunchSpec(command=["python", "app.py"], requirements_files=["requirements.txt"],
                        base_packages=["ca-certificates", "openssl", "python3", "python3-venv"],
                        base_package_tool="apt-get")
    lines = image_mod.render_dockerfile(launch, "node:22-bookworm-slim").splitlines()
    apt = next(i for i, l in enumerate(lines) if "openssl python3 python3-venv ||" in l)
    provide = next(i for i, l in enumerate(lines) if "python3 -m venv /opt/pyspector-python" in l)
    path = lines.index("ENV PATH=/opt/pyspector-python/bin:$PATH PIP_BREAK_SYSTEM_PACKAGES=1")
    check = lines.index('RUN ["python", "-c", "import sys"]')
    pip = next(i for i, l in enumerate(lines) if '"pip", "install", "-r"' in l)
    assert apt < provide < path < check < pip
    # the step prepares the image: when it fails, the image cannot host the app
    assert " ".join(image_mod.python_provide_step()) in image_mod.environment_markers(launch)


def _provide(tmp_path: Path, tools: dict) -> tuple:
    """Run the provide step with only ``tools`` (name -> shell body), ``rm``, ``ln`` and ``mkdir`` on PATH."""
    import os
    import shutil
    import subprocess

    bins, venv, links = tmp_path / "bin", tmp_path / "venv", tmp_path / "links"
    for directory in (bins, venv, links):
        shutil.rmtree(directory, ignore_errors=True)
    bins.mkdir()
    links.mkdir()
    for name in ("rm", "ln", "mkdir"):
        os.symlink(shutil.which(name), bins / name)
    for name, body in tools.items():
        (bins / name).write_text("#!/bin/sh\n%s\n" % body)
        (bins / name).chmod(0o755)
    argv = image_mod.python_provide_step(str(venv), str(links))
    done = subprocess.run(["/bin/sh"] + argv[1:], env={"PATH": str(bins)}, capture_output=True, text=True)
    return done.returncode, venv, links / "python", bins


@pytest.mark.skipif(not Path("/bin/sh").exists(), reason="needs /bin/sh")
def test_the_provide_step_makes_a_venv_of_python3_or_links_it_and_leaves_other_images_alone(tmp_path: Path):
    makes_venv = 'if [ "$1 $2" = "-m venv" ]; then mkdir -p "$3/bin" && : > "$3/bin/python"; fi'
    no_ensurepip = 'echo "The virtual environment was not created successfully because ensurepip is not available"' \
                   ' >&2; exit 1'
    # python3 with python3-venv: its virtual environment
    code, venv, link, _ = _provide(tmp_path, {"python3": makes_venv})
    assert code == 0 and (venv / "bin" / "python").is_file() and not link.is_symlink()
    # python3 with pip but without venv: python is python3 itself
    code, venv, link, bins = _provide(tmp_path, {"python3": no_ensurepip})
    assert code == 0 and not venv.exists() and link.is_symlink() and link.resolve() == (bins / "python3").resolve()
    # an image with python, or without python3: nothing is made
    for tools in ({"python": "exit 0", "python3": makes_venv}, {}):
        code, venv, link, _ = _provide(tmp_path, tools)
        assert code == 0 and not venv.exists() and not link.is_symlink()


def test_a_base_image_that_cannot_host_the_app_fails_as_a_dependency_install():
    launch = LaunchSpec(command=["python", "app.py"], base_packages=["bind-tools"], base_package_tool="apk")
    # as BuildKit reported it for an image without python (alpine:3.20, on the PGX)
    output = ('#7 0.305 runc run failed: unable to start container process: error during container init: exec: '
              '"python": executable file not found in $PATH\n'
              '#7 ERROR: process "python -c import sys" did not complete successfully: exit code: 1')
    assert image_mod.classify_build_failure(output, image_mod.environment_markers(launch)) == \
        "dependency-install-failed"
    assert image_mod.classify_build_failure(output) == "build-failed"


def test_the_engine_applies_remedies_one_after_another(tmp_path: Path):
    engine, app, inst = _engine_and_app(tmp_path)
    sandbox = _FakeSandbox([StartError("dependency-install-failed", INDEX),
                            StartError("dependency-install-failed", EVDEV),
                            StartError("start-failed", RO), "ok"])
    _prepared, running = _start(engine, sandbox, app, inst, tmp_path)
    assert len(sandbox.launches) == 4
    final = sandbox.launches[-1]
    assert final.system_packages == ["build-essential"] and final.writable_dirs == ["blobs"]
    assert app.launch is final and running.launch is final
    assert any(n.startswith("deps: the package index") for n in app.notes)
    assert any(n.startswith("start: the app writes blobs") for n in app.notes)


def test_an_app_that_needs_its_own_package_metadata_gets_the_project_installed(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text("[project]\nname = 'conductor-cli'\n")
    launch = LaunchSpec(command=["python", "app.py"])
    detail = "importlib.metadata.PackageNotFoundError: No package metadata was found for conductor-cli"
    new, kind, _ = remedy(launch, detail, root=tmp_path)
    assert kind == "install-project"
    assert new.install_commands[-1] == ["env", "SETUPTOOLS_SCM_PRETEND_VERSION=0.0.0", "pip", "install",
                                        "--no-deps", "/app"]
    assert remedy(new, detail, root=tmp_path) is None                      # once
    assert remedy(launch, "ModuleNotFoundError: No module named 'zarr._version'", root=tmp_path)[1] == \
        "install-project"
    bare = tmp_path / "bare"
    bare.mkdir()
    assert remedy(launch, detail, root=bare) is None                       # nothing to install


def test_a_missing_dependency_the_launch_installs_itself_is_not_the_project(tmp_path: Path):
    """An Odoo addon repository of an online run: Odoo looked up the metadata of a package its manifest declares, which
    the launch installs; the repository's ``pyproject.toml`` configures tools and installing it failed the build."""
    (tmp_path / "pyproject.toml").write_text("[tool.ruff]\nline-length = 120\n")
    launch = LaunchSpec(command=["sh", "-c", "odoo"], install_commands=[[
        "sh", "-c", "/usr/bin/python3 -m pip install --break-system-packages --ignore-installed mcp-types || "
        "echo 'not installed: mcp-types'"]])
    detail = ("odoo.exceptions.UserError: Unable to install module \"plm_mcp\" because an external dependency is not "
              "met: mcp-types\nimportlib.metadata.PackageNotFoundError: No package metadata was found for mcp-types")
    assert remedy(launch, detail, root=tmp_path) is None
    own = "importlib.metadata.PackageNotFoundError: No package metadata was found for conductor-cli"
    assert remedy(launch, own, root=tmp_path)[1] == "install-project"


def test_a_setting_the_build_time_setup_refused_to_load_without_reaches_the_setup_too():
    # the build-time migrate of Django projects of an online run: their settings refuse to load without these
    observed = {
        "#16 0.475 django.core.exceptions.ImproperlyConfigured: Set the SECRET_KEY environment variable": "SECRET_KEY",
        "0.526 django.core.exceptions.ImproperlyConfigured: DJANGO_SECRET_KEY is not set. Add it to your .env file or "
        "environment variables (see .env.example).": "DJANGO_SECRET_KEY",
        "#18 2.310 RuntimeError: SECRET_KEY is required when DEBUG is False": "SECRET_KEY",
    }
    migrate = ["python", "manage.py", "migrate", "--noinput", "--run-syncdb", "--settings=pyspector_build_settings"]
    for detail, name in observed.items():
        launch = LaunchSpec(command=["python", "manage.py", "runserver"], setup_commands=[list(migrate)])
        new, _, _ = remedy(launch, detail, reason="build-failed")
        assert new.setup_env == {name: new.env[name]}, detail
        run = [line for line in image_mod.render_dockerfile(new, "python:3.12-slim", build_probe=True).splitlines()
               if "migrate" in line]
        assert run == ['RUN ["env", "PYTHONPATH=/pyspector-build-probe", "%s=%s", %s]' % (
            name, new.env[name], ", ".join('"%s"' % a for a in migrate))], detail
        assert remedy(new, detail, reason="build-failed") is None          # set once: never again
    plain = image_mod.render_dockerfile(LaunchSpec(command=["x"], setup_commands=[list(migrate)]), "python:3.12-slim")
    assert 'RUN ["python", "manage.py", "migrate"' in plain                 # nothing to add: the command as it was


def test_a_refused_secret_gets_a_strong_random_value_but_service_credentials_are_never_invented():
    launch = LaunchSpec(command=["python", "app.py"])
    detail = ("RuntimeError: SECRET_KEY (or JWT_SECRET) is set to a known-weak default value. Set a strong "
              "random value before running in production.")
    new, kind, note = remedy(launch, detail)
    assert kind == "strong-secret" and set(new.env) == {"SECRET_KEY", "JWT_SECRET"}
    assert all(len(v) == 64 for v in new.env.values()) and new.env["SECRET_KEY"] != new.env["JWT_SECRET"]
    assert remedy(new, detail) is None                                     # already set: not again
    assert remedy(launch, "KeyError: 'OPENAI_API_KEY'") is None
    assert remedy(launch, "KeyError: 'STRIPE_SECRET'") is None


def test_a_secret_its_template_leaves_empty_gets_a_strong_value_when_the_app_refuses_it():
    """A project's .env.example declares ``STREAM_SIGNING_KEY=`` and the app refuses to start with ``ValueError:
    STREAM_SIGNING_KEY no puede estar vacia.``"""
    launch = LaunchSpec(command=["python", "app.py"], env={"STREAM_SIGNING_KEY": "", "APP_ENV": "dev"})
    detail = ('  File "/app/src/player/adapters/outgoing/stream_token_service.py", line 38, in __init__\n'
              '    raise ValueError("STREAM_SIGNING_KEY no puede estar vacia.")\n'
              "ValueError: STREAM_SIGNING_KEY no puede estar vacia.")
    new, kind, note = remedy(launch, detail)
    assert kind == "strong-secret" and len(new.env["STREAM_SIGNING_KEY"]) == 64 and new.env["APP_ENV"] == "dev"
    assert remedy(new, detail) is None                                     # set once: never again
    # its next refusal, of the SECRET_KEY the same template leaves empty
    after = LaunchSpec(command=["python", "app.py"], env={**new.env, "SECRET_KEY": ""})
    newer, kind, _ = remedy(after, "ValueError: SECRET_KEY falta o usa el valor por defecto de desarrollo. Define "
                                   "SECRET_KEY en el entorno antes de arrancar.")
    assert kind == "strong-secret" and len(newer.env["SECRET_KEY"]) == 64
    assert newer.env["STREAM_SIGNING_KEY"] == new.env["STREAM_SIGNING_KEY"]
    # a .env.example's "SECRET_KEY=replace-with-openssl-rand-hex-32", which the app refuses
    example = LaunchSpec(command=["python", "app.py"], env={"SECRET_KEY": "replace-with-openssl-rand-hex-32"})
    new, kind, _ = remedy(example, "RuntimeError: Shop cannot start until this is fixed:\n- SECRET_KEY is missing or "
                                   "still set to the example value. Put a fresh random value in your .env file")
    assert kind == "strong-secret" and len(new.env["SECRET_KEY"]) == 64
    # a value the project set is the project's own: only a template's placeholder is replaced
    assert remedy(LaunchSpec(command=["python", "app.py"], env={"STREAM_SIGNING_KEY": "k" * 64}), detail) is None


def test_a_secret_named_by_the_exception_the_app_stops_with_gets_a_strong_value_over_the_templates_example(
        tmp_path: Path):
    """A project's .env.example gives ``DJANGO_SECRET_KEY=cambie-esto`` and the app stops with
    ``RuntimeError: DJANGO_SECRET_KEY es la de ejemplo o es muy corta``: the exception names the secret, whatever the
    language, and its value is the template's own example."""
    (tmp_path / ".env.example").write_text("DJANGO_SECRET_KEY=cambie-esto\nDEBUG=0\n")
    detail = ('  File "/app/config/settings.py", line 30, in <module>\n    raise RuntimeError(\n'
              "RuntimeError: DJANGO_SECRET_KEY es la de ejemplo o es muy corta. Genere una con: python -c "
              '"import secrets; print(secrets.token_urlsafe(50))"')
    launch = LaunchSpec(command=["python", "manage.py", "runserver"], env={"DJANGO_SECRET_KEY": "cambie-esto"})
    new, kind, _ = remedy(launch, detail, root=tmp_path)
    assert kind == "strong-secret" and len(new.env["DJANGO_SECRET_KEY"]) == 64
    assert remedy(new, detail, root=tmp_path) is None                     # set once
    # a value of the project's own, not its template's example, is never replaced
    own = LaunchSpec(command=["python", "manage.py", "runserver"], env={"DJANGO_SECRET_KEY": "set-by-the-project-1"})
    assert remedy(own, detail, root=tmp_path) is None


def test_a_configuration_file_the_project_ships_only_as_its_example_is_copied(tmp_path: Path):
    """One project's db/oracle/config.py does ``import settings`` and the repository ships settings.example.py
    (settings.py is git-ignored).  Another app reads /app/config.ini and says to copy config.example.ini to it."""
    from pyspector.verify.start_remedies import project_module_missing

    backend = tmp_path / "kiosk" / "kiosk-backend-python"
    (backend / "db" / "oracle").mkdir(parents=True)
    (backend / "settings.example.py").write_text("ORACLE_ACTIVE = 'prod'\n")
    detail = ('  File "/app/kiosk/kiosk-backend-python/db/oracle/config.py", line 25, in <module>\n'
              "    import settings\nModuleNotFoundError: No module named 'settings'")
    assert project_module_missing(detail, tmp_path)                      # never looked up on the package index
    launch = LaunchSpec(command=["python", "kiosk/kiosk-backend-python/pyspector_launch.py", "{port}"])
    new, kind, note = remedy(launch, detail, root=tmp_path)
    assert kind == "example-config" and "settings.example.py" in note
    assert new.extra_files["kiosk/kiosk-backend-python/settings.py"] == "ORACLE_ACTIVE = 'prod'\n"
    again = remedy(new, detail, root=tmp_path)
    assert again is None or again[1] != "example-config"                  # copied once

    (tmp_path / "config.example.ini").write_text("[db]\nurl = sqlite:///x.db\n")
    detail = ("FileNotFoundError: Arquivo de configuração não encontrado: /app/config.ini\n"
              "Copie config.example.ini para config.ini e preencha os dados.")
    new, kind, _ = remedy(LaunchSpec(command=["python", "wsgi.py"]), detail, root=tmp_path)
    assert kind == "example-config" and new.extra_files["config.ini"].startswith("[db]")
    # a package the project does not ship an example of is still the package index's
    assert not project_module_missing("ModuleNotFoundError: No module named 'requests'", tmp_path)
    # a file the repository ships is never overwritten
    (tmp_path / "config.ini").write_text("[db]\n")
    out = remedy(LaunchSpec(command=["python", "wsgi.py"]), detail, root=tmp_path)
    assert out is None or out[1] != "example-config"


def test_a_key_file_a_script_of_the_project_writes_is_made_by_that_script_when_the_image_is_built(tmp_path: Path):
    """A backend's util/cert.py reads rsa_public_key.pem at import; the repository ships generate_key.sh, which
    writes it (and the private key, and aes_key.txt) in the backend's directory."""
    backend = tmp_path / "kiosk" / "kiosk-backend-python"
    backend.mkdir(parents=True)
    (backend / "generate_key.sh").write_text(
        "#!/usr/bin/env bash\nset -euo pipefail\n\numask 077\n"
        "openssl genrsa -out rsa_private_key.pem 2048 && openssl rsa -in rsa_private_key.pem -pubout -out "
        "rsa_public_key.pem\nopenssl rand -hex 32 > aes_key.txt\n")
    detail = ('  File "/app/kiosk/kiosk-backend-python/util/cert.py", line 117, in <module>\n'
              "FileNotFoundError: [Errno 2] No such file or directory: "
              "'/app/kiosk/kiosk-backend-python/rsa_public_key.pem'")
    new, kind, note = remedy(LaunchSpec(command=["python", "app.py"]), detail, root=tmp_path)
    assert kind == "key-script" and "generate_key.sh" in note
    assert new.setup_commands == [["sh", "-c", "cd /app/kiosk/kiosk-backend-python && bash ./generate_key.sh"]]
    again = remedy(new, detail, root=tmp_path)
    assert again is None or again[1] != "key-script"                       # run once
    # a script that writes the name somewhere else than where the app reads it is not that file's
    elsewhere = detail.replace("/app/kiosk/kiosk-backend-python/rsa_public_key.pem", "/app/keys/rsa_public_key.pem")
    out = remedy(LaunchSpec(command=["python", "app.py"]), elsewhere, root=tmp_path)
    assert out is None or out[1] != "key-script"


def test_a_secret_the_app_reads_from_a_file_gets_a_file_never_a_value():
    """``VAULT_PASSWORD_PEPPER_FILE points at '58e4...', which cannot be read``: a
    ``_FILE`` variable names the file holding the secret (Docker's convention)."""
    detail = ("passwords.MissingPepperError: VAULT_PASSWORD_PEPPER_FILE points at '58e4b1ffc26ac5dbd5d4', which "
              "cannot be read (FileNotFoundError).")
    launch = LaunchSpec(command=["python", "app.py"], env={"VAULT_PASSWORD_PEPPER_FILE": "58e4b1ffc26ac5dbd5d4"})
    new, kind, _ = remedy(launch, detail)
    assert kind == "strong-secret"
    assert new.env["VAULT_PASSWORD_PEPPER_FILE"] == "/app/.pyspector-secrets/VAULT_PASSWORD_PEPPER"
    assert len(new.extra_files[".pyspector-secrets/VAULT_PASSWORD_PEPPER"]) == 64
    assert remedy(new, detail) is None                                     # provided once


def test_a_secret_file_the_error_names_only_by_its_path_is_provided_for_the_variable_naming_it():
    """``MEMO_DATABASE_PASSWORD_FILE: /data/db-password`` (an app's Compose file), read at startup with
    ``Path(password_file).read_text()``, which fails naming the path alone."""
    detail = ("  File \"/app/memo/store.py\", line 143, in database_url\n"
              "    return psycopg.conninfo.make_conninfo(url, password=Path(password_file).read_text().strip())\n"
              "FileNotFoundError: [Errno 2] No such file or directory: '/data/db-password'")
    launch = LaunchSpec(command=["python", "-m", "memo"],
                        env={"MEMO_DATABASE_URL": "postgresql://memo@db:5432/memo",
                             "MEMO_DATABASE_PASSWORD_FILE": "/data/db-password", "MEMO_DATA": "/data"})
    new, kind, _ = remedy(launch, detail)
    assert kind == "strong-secret"
    assert new.env["MEMO_DATABASE_PASSWORD_FILE"] == "/app/.pyspector-secrets/MEMO_DATABASE_PASSWORD"
    assert len(new.extra_files[".pyspector-secrets/MEMO_DATABASE_PASSWORD"]) == 64
    assert new.env["MEMO_DATA"] == "/data"
    assert remedy(new, detail) is None or remedy(new, detail)[1] != "strong-secret"      # provided once
    other = detail.replace("/data/db-password", "/data/config.json")
    out = remedy(launch, other)
    assert out is None or out[1] != "strong-secret"                       # a file no _FILE variable names


def test_a_fernet_key_a_pydantic_field_validates_is_set_where_the_settings_read_it():
    """``mfa_encryption_key``, read from ``SHOP_MFA_ENCRYPTION_KEY``, which the strong-secret remedy had filled with
    hex, and another app's ``encryption_key``."""
    import base64

    detail = ("pydantic_core._pydantic_core.ValidationError: 1 validation error for Settings\nmfa_encryption_key\n"
              "  Value error, mfa_encryption_key must be a urlsafe-base64 32-byte key [type=value_error, input_value="
              "'c3fc7b6cbd0cd00ec265ccf5...8d193672fa325bba9dcc8fb', input_type=str]\n")
    hexed = "c3fc7b6cbd0cd00ec265ccf5" + "0" * 40
    launch = LaunchSpec(command=["python", "app.py"], env={"SHOP_MFA_ENCRYPTION_KEY": hexed,
                                                            "SHOP_JWT_SIGNING_KEY": hexed})
    new, kind, _ = remedy(launch, detail)
    assert kind == "fernet-key"
    assert len(base64.urlsafe_b64decode(new.env["SHOP_MFA_ENCRYPTION_KEY"])) == 32
    assert new.env["SHOP_JWT_SIGNING_KEY"] == hexed                       # a setting the error does not name stays
    assert remedy(new, detail) is None or remedy(new, detail)[1] != "fernet-key"
    plain = ("pydantic_core._pydantic_core.ValidationError: 1 validation error for Settings\nencryption_key\n"
             "  Value error, encryption_key must be a valid Fernet key (32 url-safe base64-encoded bytes) "
             "[type=value_error]\n")
    new, kind, _ = remedy(LaunchSpec(command=["python", "app.py"]), plain)
    assert kind == "fernet-key" and len(base64.urlsafe_b64decode(new.env["ENCRYPTION_KEY"])) == 32


def test_an_app_whose_gitpython_finds_no_git_gets_git_in_the_image():
    # two apps import GitPython, which looks for git when it loads
    for last in ("ImportError: Bad git executable.", "ImportError: Failed to initialize: Bad git executable."):
        detail = ('  File "/usr/local/lib/python3.12/site-packages/git/cmd.py", line 926, in refresh\n'
                  "    raise ImportError(err)\n%s\nThe git executable must be specified in one of the following "
                  "ways:\n    - be included in your $PATH\n" % last)
        new, kind, note = remedy(LaunchSpec(command=["python", "app.py"]), detail)
        assert kind == "git" and new.system_packages == ["git"] and "GitPython" in note
        new.validate()                                                    # git is an allowed system package
        again = remedy(new, detail)
        assert again is None or again[1] != "git"


def test_a_requirement_installed_from_a_git_repository_gets_git_in_the_image():
    # a requirements.txt installs git+https://github.com/example/backend-core.git: the image had no git and the
    # build stopped
    detail = ("#10 1.022 Collecting git+https://github.com/example/backend-core.git (from -r /app/requirements.txt "
              "(line 5))\n#10 1.022   Cloning https://github.com/example/backend-core.git to /tmp/pip-req-build-y_b1d2ml\n"
              "#10 1.023   ERROR: Error [Errno 2] No such file or directory: 'git' while executing command git version\n"
              "#10 1.023 ERROR: Cannot find command 'git' - do you have 'git' installed and in your PATH?\n")
    launch = LaunchSpec(command=["python", "app.py"], requirements_files=["requirements.txt"])
    new, kind, note = remedy(launch, detail)
    assert kind == "git" and new.system_packages == ["git"] and "Git repository" in note
    new.validate()                                              # a package the sandbox may install
    again = remedy(new, detail)
    assert again is None or again[1] != "git"


def test_a_requirement_with_no_distribution_for_the_platform_is_left_out_once_the_index_retry_is_spent(tmp_path: Path):
    # three projects list pywin32>=306 without a platform marker and import it inside the functions that run on
    # Windows
    (tmp_path / "requirements.txt").write_text("fastapi>=0.110\n# windows\npywin32>=306\nuvicorn[standard]\n")
    detail = ("#10 3.987 ERROR: Could not find a version that satisfies the requirement pywin32>=306 (from versions: "
              "none)\n#10 3.988 ERROR: No matching distribution found for pywin32>=306\n")
    launch = LaunchSpec(command=["python", "app.py"], requirements_files=["requirements.txt"])
    assert remedy(launch, detail, root=tmp_path)[1] == "index-retry"          # the index may only have hiccuped
    new, kind, note = remedy(launch, detail, root=tmp_path, index_retried=True)
    assert kind == "unavailable-requirement" and "pywin32" in note
    assert new.extra_files["requirements.txt"] == "fastapi>=0.110\n# windows\nuvicorn[standard]\n"
    assert remedy(new, detail, root=tmp_path, index_retried=True) is None       # nothing left to leave out


@pytest.mark.parametrize("detail", [
    # the probe image's build, a second after the project image was built
    "ERROR: failed to build: failed to solve: pyspector-verify:f5d8d387c782640be221: failed to resolve source metadata "
    "for docker.io/library/pyspector-verify:f5d8d387c782640be221: pull access denied, repository does not exist or "
    "may require authorization",
    # the run, nine seconds after the probe image was built
    "docker run failed (exit 125): Unable to find image 'pyspector-probe:1a13a059122f' locally\ndocker: Error response "
    "from daemon: pull access denied for pyspector-probe, repository does not exist or may require 'docker login'",
])
def test_a_work_image_gone_before_its_use_is_built_again_once(detail):
    launch = LaunchSpec(command=["python", "app.py"])
    new, kind, _note = remedy(launch, detail)
    assert kind == "image-retry" and new == launch
    assert remedy(launch, detail, image_retried=True) is None


def test_the_directories_of_the_sqlite_files_the_project_names_become_writable(tmp_path: Path):
    """``sqlite3.OperationalError: unable to open database file`` names no path; the project names its files:
    ``os.environ.get("DB_PATH", "/opt/backups/backup-manager.db")``, ``os.environ.get("DASHBOARD_DB_PATH",
    "/data/dashboard.sqlite3")``."""
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text(
        'import os, sqlite3\nDB_PATH = os.environ.get("DB_PATH", "/opt/backups/backup-manager.db")\n'
        'def get_db():\n    return sqlite3.connect(DB_PATH)\n')
    (tmp_path / "app" / "db.py").write_text(
        'from pathlib import Path\nimport os\ndb_path = Path(os.environ.get("DASHBOARD_DB_PATH", '
        '"/data/dashboard.sqlite3"))\nENGINE = "sqlite:///./instance/app.db"\n')
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_db.py").write_text('DB = "/tmp/testing/only.db"\n')
    detail = ('  File "/app/app/main.py", line 48, in get_db\n    conn = sqlite3.connect(DB_PATH)\n'
              "sqlite3.OperationalError: unable to open database file")
    new, kind, note = remedy(LaunchSpec(command=["python", "app/main.py"]), detail, root=tmp_path)
    assert kind == "sqlite-dir"
    assert sorted(new.scratch_dirs) == ["/data", "/opt/backups"]            # outside the project: empty scratch dirs
    assert new.writable_dirs == ["instance"]                                # inside it, unshipped: writable
    # every directory it names is writable and SQLite still cannot open its file: the whole project becomes writable
    new, kind, _ = remedy(new, detail, root=tmp_path)
    assert kind == "sqlite-dir" and new.seeded_dirs == ["."]
    assert remedy(new, detail, root=tmp_path) is None
    # a database file the app's settings name is taken too
    settings = LaunchSpec(command=["python", "x.py"], env={"STORE": "sqlite:////srv/store/app.db"})
    (tmp_path / "app" / "main.py").write_text("x = 1\n")
    (tmp_path / "app" / "db.py").write_text("y = 2\n")
    assert remedy(settings, detail, root=tmp_path)[0].scratch_dirs == ["/srv/store"]


def test_a_sqlite_file_built_where_no_literal_says_gets_a_writable_copy_of_the_project(tmp_path: Path):
    """``os.path.join(ROOT, "data", "reports.db")`` and ``Path(__file__).resolve().parents[3] / "data" / "app.db"``:
    the file's own name says no directory, and the app's directory was writable already - the start stopped with no
    remedy."""
    (tmp_path / "backend").mkdir()
    (tmp_path / "backend" / "reports.py").write_text(
        'import os, sqlite3\nROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))\n'
        'DB_PATH = os.getenv("REPORTS_DB", os.path.join(ROOT, "data", "reports.db"))\n'
        'def connect():\n    return sqlite3.connect(DB_PATH, timeout=10)\n')
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "README.md").write_text("reports land here\n")
    detail = ('  File "/app/backend/reports.py", line 58, in connect\n    db = sqlite3.connect(self.path, timeout=10)\n'
              "sqlite3.OperationalError: unable to open database file")
    launch = LaunchSpec(command=["python", "-m", "uvicorn", "service:app"], workdir="backend", seeded_dirs=["backend"])
    new, kind, note = remedy(launch, detail, root=tmp_path)
    assert kind == "sqlite-dir" and new.seeded_dirs == ["backend", "."]
    assert "the project directory" in note
    assert image_mod.seeded_dirs(new) == ["backend", "."]                  # mounted as a per-container copy of /app
    assert remedy(new, detail, root=tmp_path) is None


@pytest.mark.parametrize("env,detail,name", [
    # a module constant read from the environment
    ({"FERNET_KEY": "a" * 64}, '  File "/app/backend/app/core/security.py", line 40, in <module>\n'
     "    fernet = Fernet(FERNET_KEY.encode())\nValueError: Fernet key must be 32 url-safe base64-encoded bytes.",
     "FERNET_KEY"),
    # a settings attribute, read from the prefixed variable the environment holds
    ({"LEDGER_ENCRYPTION_KEY": "b" * 64}, '  File "/app/backend/ledger/plaid.py", line 20, in __init__\n'
     "    self.cipher = Fernet(settings.encryption_key.get_secret_value())\n"
     "ValueError: Fernet key must be 32 url-safe base64-encoded bytes.", "LEDGER_ENCRYPTION_KEY"),
    # a pydantic validator that names it
    ({"BUSINESS_NUMBER_KEY": "c" * 64}, "pydantic_core._pydantic_core.ValidationError: 1 validation error for "
     "Settings\n  Value error, BUSINESS_NUMBER_KEY must be a Fernet key (urlsafe base64, 32 bytes) [type=value_error]",
     "BUSINESS_NUMBER_KEY"),
])
def test_a_key_the_app_needs_as_a_fernet_key_gets_one(env, detail, name):
    import base64

    new, kind, _ = remedy(LaunchSpec(command=["python", "app.py"], env=dict(env)), detail)
    assert kind == "fernet-key" and len(base64.urlsafe_b64decode(new.env[name])) == 32
    assert new.setup_env[name] == new.env[name]
    again = remedy(new, detail)
    assert again is None or again[1] != "fernet-key"                         # a valid key is never replaced


def test_the_data_directory_a_project_builds_its_sqlite_path_from_becomes_writable(tmp_path: Path):
    """``data_dir: str = "data"`` + ``os.path.join(self.data_dir, "kali.db")``; ``DATA_DIR = _env("IPAM_DATA_DIR",
    "/var/lib/ipam")`` + ``f"{DATA_DIR}/ipam.db"``."""
    (tmp_path / "backend" / "kali" / "config").mkdir(parents=True)
    (tmp_path / "backend" / "kali" / "config" / "settings.py").write_text(
        "import os\nclass Settings:\n    data_dir: str = \"data\"\n\n    @property\n    def db_path(self):\n"
        "        return os.path.join(self.data_dir, \"kali.db\")\n")
    (tmp_path / "ipam").mkdir()
    (tmp_path / "ipam" / "config.py").write_text(
        "DATA_DIR = _env(\"IPAM_DATA_DIR\", \"/var/lib/ipam\")\nDB_PATH = _env(\"IPAM_DB\", f\"{DATA_DIR}/ipam.db\")\n")
    detail = "sqlite3.OperationalError: unable to open database file"
    new, kind, _ = remedy(LaunchSpec(command=["python", "app.py"]), detail, root=tmp_path)
    assert kind == "sqlite-dir"
    assert "/var/lib/ipam" in new.scratch_dirs and "data" in new.writable_dirs


def test_a_setting_the_line_asking_for_a_fernet_key_names_gets_one():
    """``Defina APP_CHAVE_MESTRA (chave Fernet em base64) no ambiente``."""
    import base64

    detail = ("RuntimeError: Defina APP_CHAVE_MESTRA (chave Fernet em base64) no ambiente ou no .env. Sem ela a "
              "API não sobe.")
    new, kind, _ = remedy(LaunchSpec(command=["python", "app.py"]), detail)
    assert kind == "fernet-key" and len(base64.urlsafe_b64decode(new.env["APP_CHAVE_MESTRA"])) == 32


def test_only_plain_directory_names_are_ever_mounted(tmp_path: Path):
    from pyspector.verify.adapters.common import runtime_dirs
    from pyspector.verify.sandbox import docker as docker_mod

    writable, seeded = runtime_dirs(tmp_path, ".", ["uploads", "v1:rw", "x,y", "a b", "==null ? '' : val"], [])
    assert writable == ["uploads"] and seeded == []
    spec = LaunchSpec(command=["python", "app.py"], writable_dirs=["ok", "bad:rw"], seeded_dirs=["data", "x,y"])
    args = docker_mod.app_run_args("aaaa1111", "net", "img", spec, {}, docker_mod.ResourceLimits())
    tmpfs = [args[i + 1] for i, a in enumerate(args) if a == "--tmpfs"]
    assert any(t.startswith("/app/ok:") for t in tmpfs) and not any("bad" in t for t in tmpfs)
    mounts = [args[i + 1] for i, a in enumerate(args) if a == "--mount"]
    assert mounts == ["type=volume,dst=/app/data"]


#: what the MCP SDK 2.x answers a server written for its v1 (as a fresh install of ``mcp[cli]>=1.10`` printed it)
MCP_V2 = ('  File "/app/server.py", line 3, in <module>\n    from mcp.server.fastmcp import FastMCP\n'
          '  File "/usr/local/lib/python3.12/site-packages/mcp/server/fastmcp.py", line 16, in <module>\n'
          "    raise ModuleNotFoundError(_MESSAGE, name=__name__)\nModuleNotFoundError: No module named "
          "'mcp.server.fastmcp'. This is mcp 2.x, where FastMCP was renamed to MCPServer (from mcp.server.mcpserver "
          "import MCPServer) and other APIs changed; see the migration guide at "
          "https://py.sdk.modelcontextprotocol.io/v2/migration/#fastmcp-renamed-to-mcpserver or pin 'mcp<2' to keep "
          "running v1 code.")


def test_an_mcp_server_written_for_the_sdks_v1_gets_the_pin_the_sdk_names():
    launch = LaunchSpec(command=["python", "server.py"], requirements_files=["requirements.txt"])
    new, kind, note = remedy(launch, MCP_V2)
    assert kind == "mcp-v1" and new.install_commands == [["pip", "install", "mcp<2"]] and "mcp<2" in note
    again = remedy(new, MCP_V2)
    assert again is None or again[1] != "mcp-v1"                       # the pin is installed once
    other = remedy(launch, "ModuleNotFoundError: No module named 'mcp'")
    assert other is None or other[1] != "mcp-v1"
