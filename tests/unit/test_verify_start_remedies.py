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
    # firas122/TicketOCR declares libgl1-mesa-glx, which bookworm dropped; on python:3.9.0-slim-buster none installs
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
