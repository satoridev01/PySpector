"""A FastAPI factory that takes what only the project's own program builds (``create_app(ctx: AppContext)`` with an
``AppContext(settings, store)``) is started, after the generated launcher, by the program the project declares to
start itself with - its Dockerfile's command - with uvicorn serving on the sandbox's host and port."""
from __future__ import annotations

import json
import subprocess
import sys
import textwrap
from pathlib import Path

from pyspector.verify.adapters._fastapi_launch import PROGRAM_LAUNCHER_NAME, render_program_launcher
from pyspector.verify.adapters.fastapi import ADAPTER, LAUNCHER_NAME

CONTEXT = """\
class AppContext:
    def __init__(self, settings, store):
        self.settings = settings
        self.store = store
"""
WEB = """\
import os

from fastapi import FastAPI

from .context import AppContext


def create_app(ctx: AppContext) -> FastAPI:
    app = FastAPI()

    @app.get("/ping")
    def ping(host: str):
        os.system("ping -c 1 " + host)
        return {"ok": True}

    return app
"""
CLI = """\
import sys

import uvicorn

from .context import AppContext
from .web import create_app


def main():
    if sys.argv[1:] != ["serve"]:
        return 2
    uvicorn.run(create_app(AppContext({"mode": "local"}, {})), host="127.0.0.1", port=8765, reload=True, workers=4)
    return 0
"""


def project(root: Path, files: dict) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text))
    return root


def discover(root: Path):
    detections = ADAPTER.detect_all(root)
    assert detections, "fastapi project not detected"
    return ADAPTER.discover(root, detections[0])


def test_a_factory_needing_what_its_console_script_builds_falls_back_to_that_script(tmp_path: Path):
    # as declared: a console script, run under tini, that builds the context and calls uvicorn.run itself
    root = project(tmp_path, {
        "pyproject.toml": '[project]\nname = "tasks"\nversion = "0.1.0"\ndependencies = ["fastapi", "uvicorn"]\n\n'
                          '[project.scripts]\ntasks = "tasks.cli:main"\n',
        "src/tasks/__init__.py": "", "src/tasks/context.py": CONTEXT, "src/tasks/web.py": WEB, "src/tasks/cli.py": CLI,
        "Dockerfile": 'FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nRUN pip install .\n'
                      'ENTRYPOINT ["/sbin/tini", "--"]\nCMD ["tasks", "serve"]\n'})
    app = discover(root)
    assert app.launch.command == ["python", LAUNCHER_NAME, "{port}"]         # the factory first, as before
    program = app.alt_launches[-1]
    assert program.command == ["python", PROGRAM_LAUNCHER_NAME, "{port}"]
    text = program.extra_files[PROGRAM_LAUNCHER_NAME]
    assert 'KIND = "function"' in text and 'TARGET = "tasks.cli:main"' in text and 'ARGV = ["tasks", "serve"]' in text
    assert '"src"' in text.split("SYS_PATH = ", 1)[1].splitlines()[0]
    assert any("create_app() needs arguments its program builds" in n for n in app.notes)
    program.validate()


def test_a_factory_needing_what_its_module_builds_falls_back_to_python_dash_m(tmp_path: Path):
    root = project(tmp_path, {
        "requirements.txt": "fastapi\nuvicorn\n",
        "tasks/__init__.py": "", "tasks/context.py": CONTEXT, "tasks/web.py": WEB, "tasks/cli.py": CLI,
        "tasks/__main__.py": "import sys\n\nfrom .cli import main\n\nsys.exit(main())\n",
        "Dockerfile": 'FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nCMD ["python", "-m", "tasks"]\n'})
    app = discover(root)
    text = app.alt_launches[-1].extra_files[PROGRAM_LAUNCHER_NAME]
    assert 'KIND = "module"' in text and 'TARGET = "tasks"' in text and 'ARGV = ["tasks"]' in text


def test_a_factory_without_required_parameters_keeps_the_generated_launcher_only(tmp_path: Path):
    web = WEB.replace("def create_app(ctx: AppContext) -> FastAPI:", "def create_app(ctx: AppContext = None) -> FastAPI:")
    root = project(tmp_path, {
        "requirements.txt": "fastapi\nuvicorn\n",
        "tasks/__init__.py": "", "tasks/context.py": CONTEXT, "tasks/web.py": web, "tasks/cli.py": CLI,
        "tasks/__main__.py": "import sys\n\nfrom .cli import main\n\nsys.exit(main())\n",
        "Dockerfile": 'FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nCMD ["python", "-m", "tasks"]\n'})
    app = discover(root)
    assert not any(PROGRAM_LAUNCHER_NAME in launch.extra_files for launch in [app.launch] + list(app.alt_launches))


FAKE_UVICORN = {
    "fakeuv/uvicorn/__init__.py": """\
        import json
        import os
        import sys

        from .config import Config


        def run(app, **kwargs):
            config = Config(app, **kwargs)
            with open(os.environ["SERVED"], "w") as out:
                json.dump({"host": config.host, "port": config.port, "reload": config.reload,
                           "workers": config.workers, "argv": sys.argv}, out)
        """,
    "fakeuv/uvicorn/config.py": """\
        class Config:
            def __init__(self, app, host="127.0.0.1", port=8000, reload=False, workers=None, uds=None, fd=None):
                self.app, self.host, self.port, self.reload = app, host, port, reload
                self.workers, self.uds, self.fd = workers or 1, uds, fd
        """,
}


def _served(tmp_path: Path, kind: str, target: str, argv: list) -> dict:
    root = project(tmp_path, dict(FAKE_UVICORN, **{
        "src/tasks/__init__.py": "", "src/tasks/context.py": CONTEXT, "src/tasks/cli.py": CLI.replace(
            "from .web import create_app", "create_app = lambda ctx: object()"),
        "src/tasks/__main__.py": "import sys\n\nfrom .cli import main\n\nsys.exit(main())\n"}))
    launcher = root / PROGRAM_LAUNCHER_NAME
    launcher.write_text(render_program_launcher(kind, target, argv, ["src", "fakeuv"]))
    served = tmp_path / "served.json"
    if kind == "module":                     # python -m tasks: the module's own argv after its name
        (root / "src/tasks/cli.py").write_text((root / "src/tasks/cli.py").read_text().replace(
            'sys.argv[1:] != ["serve"]', 'sys.argv[1:] != []'))
    done = subprocess.run([sys.executable, str(launcher), "9123"], cwd=str(tmp_path), capture_output=True, text=True,
                          env={"SERVED": str(served), "PATH": "/usr/bin:/bin"}, timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(served.read_text())


def test_the_program_launcher_serves_on_the_sandbox_port_once_whatever_the_program_asks(tmp_path: Path):
    got = _served(tmp_path, "function", "tasks.cli:main", ["tasks", "serve"])
    assert (got["host"], got["port"], got["reload"], got["workers"]) == ("0.0.0.0", 9123, False, 1)
    assert got["argv"] == ["tasks", "serve"]                     # the program's own arguments, not the port


def test_the_program_launcher_runs_a_declared_module_as_main(tmp_path: Path):
    got = _served(tmp_path, "module", "tasks", ["tasks"])
    assert (got["host"], got["port"], got["reload"], got["workers"]) == ("0.0.0.0", 9123, False, 1)
    assert got["argv"][0].endswith("tasks/__main__.py") and got["argv"][1:] == []
