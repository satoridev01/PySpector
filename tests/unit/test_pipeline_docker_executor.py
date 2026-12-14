"""``DockerCommandExecutor`` (project tests inside a locked-down container) with a recording fake Docker CLI."""
from __future__ import annotations

from pathlib import Path
from typing import Any, List, Sequence

import pytest

from pyspector.verify.pipeline import DockerCommandExecutor
from pyspector.verify.sandbox import image as image_module
from pyspector.verify.sandbox.limits import ResourceLimits
from pyspector.verify.sandbox.base import VerificationCancelled
from pyspector.verify.sandbox.network import CliResult, DockerError


class FakeCLI:
    def __init__(self, result: Any = None) -> None:
        self.calls: List[List[str]] = []
        self.result = result or CliResult(0, b"3 passed\n", b"")

    def run(self, args: Sequence[str], *, timeout: float = 60.0, input: Any = None, check: bool = True):
        self.calls.append([str(a) for a in args])
        if args[0] == "run" and isinstance(self.result, Exception):
            raise self.result
        if args[0] == "run":
            return self.result
        return CliResult(0, b"", b"")


@pytest.fixture()
def tree(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text("x = 1\n")
    (root / ".env").write_text("SECRET=1\n")
    return root


@pytest.fixture()
def fake_image(monkeypatch):
    seen = {}

    def ensure(cli, context, launch, limits, run_id, events=None):
        seen["context"] = Path(context)
        seen["app_files"] = sorted(p.name for p in (Path(context) / "app").iterdir())
        seen["launch"] = launch
        return image_module.ImageInfo("pyspector-verify:test", "h", "python:3.12-slim", True)

    monkeypatch.setattr(image_module, "ensure_project_image", ensure)
    return seen


def test_container_python_replaces_host_interpreters():
    f = DockerCommandExecutor.container_python
    assert f(["/usr/bin/python3.11", "-m", "pytest"]) == ["python", "-m", "pytest"]
    assert f(["python", "-c", "x"]) == ["python", "-c", "x"]
    assert f(["pytest", "-q"]) == ["pytest", "-q"] and f([]) == []


def test_runs_in_a_locked_down_container_and_cleans_up(tree, fake_image):
    cli = FakeCLI()
    executor = DockerCommandExecutor(ResourceLimits(cpus=0.5, memory_mb=300, pids=40), cli=cli)
    res = executor.run(["/host/python", "-m", "pytest", "-q"], tree, {"HOME": "/host/home", "AWS_SECRET": "x"}, 30.0)
    assert res.returncode == 0 and "3 passed" in res.output and not res.timed_out
    run = [c for c in cli.calls if c[0] == "run"][0]
    assert run[run.index("--network") + 1] == "none"
    for flag in ("--read-only", "--rm", "--init"):
        assert flag in run
    assert run[run.index("--cap-drop") + 1] == "ALL" and run[run.index("--security-opt") + 1] == "no-new-privileges"
    assert run[run.index("--pids-limit") + 1] == "40" and run[run.index("--memory") + 1] == "300m"
    assert run[run.index("--cpus") + 1] == "0.5" and run[run.index("--user") + 1].startswith("10001:")
    assert run[run.index("--name") + 1].startswith("pyspector-tests-")
    assert "pyspector-verify:test" in run and run[-4:] == ["python", "-m", "pytest", "-q"]
    environment = [run[i + 1] for i, a in enumerate(run) if a == "-e"]
    assert not any("AWS_SECRET" in e or "/host/home" in e for e in environment)      # nothing host-side is forwarded
    assert "HOME=/tmp" in environment and "PYTHONDONTWRITEBYTECODE=1" in environment
    assert "PYTHONPYCACHEPREFIX=/tmp/pyspector-pycache" in environment               # compileall on a read-only tree
    assert "--mount" not in run                                                       # nothing to seed here
    assert not any(a == "-v" or a == "--volume" for a in run) and "/var/run/docker.sock" not in " ".join(run)
    name = run[run.index("--name") + 1]
    assert ["rm", "-f", "--volumes", name] in cli.calls                               # always removed
    assert not fake_image["context"].exists()                                         # temp build context removed
    assert ".env" not in fake_image["app_files"] and "app.py" in fake_image["app_files"]   # scrubbed copy


def test_test_image_never_starts_the_app(tree, fake_image):
    DockerCommandExecutor(cli=FakeCLI()).run(["python", "-c", "pass"], tree, {}, 5)
    launch = fake_image["launch"]
    assert launch.command == ["python", "-c", "pass"]


def test_the_apps_seeded_and_writable_dirs_follow_into_the_test_container(tree, fake_image):
    (tree / "requirements.txt").write_text("flask\n")
    (tree / "app.py").write_text("import sqlite3\nfrom flask import Flask\napp = Flask(__name__)\n"
                                 "def db():\n    return sqlite3.connect('app.db')\n")
    cli = FakeCLI()
    DockerCommandExecutor(cli=cli).run(["python", "-m", "pytest"], tree, {}, 5)
    assert fake_image["launch"].seeded_dirs == ["."] and "instance" in fake_image["launch"].writable_dirs
    run = [c for c in cli.calls if c[0] == "run"][0]
    assert run[run.index("--mount") + 1] == "type=volume,dst=/app"
    assert any(a.startswith("/app/instance:") and "uid=10001" in a for a in run)


def test_failing_tests_report_the_exit_code(tree, fake_image):
    res = DockerCommandExecutor(cli=FakeCLI(CliResult(1, b"1 failed\n", b"err\n"))).run(["python", "-m", "pytest"], tree, {}, 5)
    assert res.returncode == 1 and "1 failed" in res.output and "err" in res.output


def test_timeout_is_reported_and_the_container_removed(tree, fake_image):
    cli = FakeCLI(DockerError("docker run timed out", timed_out=True))
    res = DockerCommandExecutor(cli=cli).run(["python", "-m", "pytest"], tree, {}, 5)
    assert res.timed_out is True and res.returncode is None
    assert sum(1 for c in cli.calls if c[:2] == ["rm", "-f"]) >= 1


def test_docker_failure_is_a_result_not_an_exception(tree, fake_image):
    res = DockerCommandExecutor(cli=FakeCLI(DockerError("daemon exploded"))).run(["python", "-c", "x"], tree, {}, 5)
    assert res.returncode is None and "daemon exploded" in res.output and not res.timed_out


def test_image_build_failure_is_a_result(tree, monkeypatch):
    from pyspector.verify.sandbox.base import StartError

    def boom(*args, **kwargs):
        raise StartError("dependency-install-failed", "pip said no")

    monkeypatch.setattr(image_module, "ensure_project_image", boom)
    cli = FakeCLI()
    res = DockerCommandExecutor(cli=cli).run(["python", "-c", "x"], tree, {}, 5)
    assert res.returncode is None and "dependency-install-failed" in res.output and "pip said no" in res.output
    assert not any(c[0] == "run" for c in cli.calls)


def test_cancellation_stops_fix_tests_before_copy_or_build(tree, tmp_path):
    cli = FakeCLI()
    executor = DockerCommandExecutor(cli=cli, work_root=str(tmp_path), cancelled=lambda: True)
    with pytest.raises(VerificationCancelled):
        executor.run(["python", "-m", "pytest"], tree, {}, 30)
    assert not any(call[0] in ("build", "run") for call in cli.calls)


def test_the_test_image_context_holds_the_files_the_launch_generates(tmp_path, fake_image):
    """The test image's Dockerfile installed /app/pyspector_requirements.txt, the adapter's requirements for a
    pyproject.toml dependency list, which the test build context lacked."""
    root = tmp_path / "svc"
    root.mkdir()
    (root / "pyproject.toml").write_text('[project]\nname = "svc"\nversion = "0.1"\n'
                                         'dependencies = ["fastapi", "uvicorn", "httpx"]\n')
    (root / "main.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n")
    DockerCommandExecutor(cli=FakeCLI()).run(["python", "-m", "compileall", "-q", "-f", "main.py"], root, {}, 5)
    assert fake_image["launch"].requirements_files == ["pyspector_requirements.txt"]
    assert "pyspector_requirements.txt" in fake_image["app_files"]


def test_the_test_image_keeps_the_declared_runtime_and_walks_its_alternatives(tmp_path, monkeypatch):
    """A project declares debian:12-slim plus python3 packages: without the packages the test image had no
    interpreter ("python -c import sys did not complete"); a runtime that does not install falls back to the
    alternative the project declares, as the app's own start does."""
    from pyspector.verify.sandbox.base import LaunchSpec, StartError

    declared = LaunchSpec(command=["python", "app.py"], base_image="debian:12-slim", base_package_tool="apt-get",
                          base_packages=["python3", "python3-venv", "python3-pip"], runtime_source="Dockerfile:1",
                          runtime_alternatives=[{"image": "python:3.11-slim", "python": "3.11", "source": "Dockerfile:7",
                                                 "kind": "dockerfile"}])
    monkeypatch.setattr(DockerCommandExecutor, "_launch", lambda self, tree: __import__("dataclasses").replace(
        declared, command=["python", "-c", "pass"]))
    tried = []

    def ensure(cli, context, launch, limits, run_id, events=None):
        tried.append((launch.base_image, list(launch.base_packages)))
        if launch.base_image == "debian:12-slim":
            raise StartError("dependency-install-failed", 'process "python -c import sys" did not complete')
        return image_module.ImageInfo("pyspector-verify:test", "h", launch.base_image, True)

    monkeypatch.setattr(image_module, "ensure_project_image", ensure)
    tree = tmp_path / "box"
    tree.mkdir()
    (tree / "app.py").write_text("x = 1\n")
    res = DockerCommandExecutor(cli=FakeCLI()).run(["python", "-c", "pass"], tree, {}, 5)
    assert res.returncode == 0
    assert tried[0] == ("debian:12-slim", ["python3", "python3-venv", "python3-pip"])     # the packages stay
    assert tried[1][0] == "python:3.11-slim"                                               # then the alternative


def test_the_test_image_never_runs_the_apps_setup(tmp_path, monkeypatch):
    # the build-time migrate that seeds the app ran in the test image without the app's environment, failed, and
    # each of one project's five fix proofs stopped at "a modified file does not compile"
    from types import SimpleNamespace

    from pyspector.verify.adapters import detect as detect_module
    from pyspector.verify.adapters import depinfer, environment
    from pyspector.verify.sandbox.base import LaunchSpec

    migrate = ["python", "manage.py", "migrate", "--noinput", "--run-syncdb", "--settings=pyspector_build_settings"]
    launch = LaunchSpec(command=["python", "manage.py", "runserver"], env={"DJANGO_SECRET_KEY": "x"},
                        setup_commands=[migrate], requirements_files=["requirements.txt"])
    adapter = SimpleNamespace(discover=lambda tree, detection: SimpleNamespace(launch=launch))
    monkeypatch.setattr(detect_module, "detect_framework", lambda tree: (adapter, None))
    monkeypatch.setattr(depinfer, "augment_app_dependencies", lambda app, tree: None)
    monkeypatch.setattr(environment, "apply_declared_environment", lambda app, tree: None)
    scoped = DockerCommandExecutor()._launch(tmp_path)
    assert scoped.setup_commands == [] and scoped.requirements_files == ["requirements.txt"]


def test_a_scoped_test_launch_keeps_every_runtime_field(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from pyspector.verify.adapters import detect as detect_module
    from pyspector.verify.adapters import depinfer, environment
    from pyspector.verify.sandbox.base import LaunchSpec

    launch = LaunchSpec(command=["python", "app.py"], base_image="debian:12-slim", base_package_tool="apt-get",
                        base_packages=["python3"], system_packages=["libpq5"], env={"SECRET": "x"},
                        runtime_alternatives=[{"image": "python:3.11-slim"}])
    adapter = SimpleNamespace(discover=lambda tree, detection: SimpleNamespace(launch=launch))
    monkeypatch.setattr(detect_module, "detect_framework", lambda tree: (adapter, None))
    monkeypatch.setattr(depinfer, "augment_app_dependencies", lambda app, tree: None)
    monkeypatch.setattr(environment, "apply_declared_environment", lambda app, tree: None)
    scoped = DockerCommandExecutor()._launch(tmp_path)
    assert scoped.command == ["python", "-c", "pass"] and scoped.env == {} and scoped.services == []
    assert (scoped.base_image, scoped.base_package_tool, scoped.base_packages, scoped.system_packages) == (
        "debian:12-slim", "apt-get", ["python3"], ["libpq5"])
    assert scoped.runtime_alternatives == [{"image": "python:3.11-slim"}]
