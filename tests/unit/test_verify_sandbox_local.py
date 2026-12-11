"""LocalSandbox end to end with a tiny stdlib HTTP app (no network, no Docker)."""
from __future__ import annotations

import json
import os
import socket
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest

from pyspector.telemetry import EventLog
from pyspector.verify.models import RequestSpec
from pyspector.verify.sandbox import (
    LaunchSpec,
    LocalSandbox,
    ResourceLimits,
    StartError,
    select_sandbox,
)
from pyspector.verify.sandbox import base as sandbox_base

APP = r'''
import json, os, subprocess, sys, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

print("app starting pid=%d" % os.getpid(), flush=True)

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        sys.stderr.write("req %s\n" % self.path); sys.stderr.flush()
    def _send(self, obj, status=200, headers=None):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        u = urlsplit(self.path); q = parse_qs(u.query)
        if u.path == "/env":
            return self._send({"env": dict(os.environ), "cwd": os.getcwd(), "sys_path": sys.path, "prefix": sys.prefix})
        if u.path == "/write":
            with open(os.path.join(os.environ["PYSPECTOR_CANARY_DIR"], q["name"][0]), "w") as fh:
                fh.write(q.get("data", ["x"])[0])
            return self._send({"ok": True})
        if u.path == "/probe":
            ev = {"sink_id": "s1", "file": "srv.py", "line": 9, "n": int(q.get("n", ["1"])[0])}
            with open(os.environ["PYSPECTOR_PROBE_OUT"], "a") as fh:
                fh.write(json.dumps(ev) + "\n")
            if q.get("sink"):
                req = urllib.request.Request(os.environ["PYSPECTOR_PROBE_URL"], data=json.dumps(ev).encode(), method="POST")
                urllib.request.urlopen(req, timeout=5).read()
            return self._send({"ok": True})
        if u.path == "/callback":
            body = urllib.request.urlopen(os.environ["PYSPECTOR_ORACLE_URL"] + "/cb/" + q["token"][0], timeout=5).read()
            return self._send({"oracle": body.decode()})
        if u.path == "/spawn":
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"])
            return self._send({"child": child.pid})
        if u.path == "/redir":
            return self._send({}, 302, {"Location": "/env"})
        if u.path == "/slow":
            import time; time.sleep(5)
        if u.path == "/fail":
            return self._send({"err": 1}, 500)
        return self._send({"path": self.path, "port": int(sys.argv[1]) if len(sys.argv) > 1 else None})
    do_POST = do_GET

port = int(sys.argv[1])
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
'''

ALLOWED_ENV = {"PYSPECTOR_BIND_HOST", "PATH", "HOME", "LANG", "TMPDIR", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE", "PYTHONPATH", "PORT",
               "PYSPECTOR_RUN_ID", "PYSPECTOR_ORACLE_URL", "PYSPECTOR_CANARY_DIR", "PYSPECTOR_PROBE_OUT",
               "PYSPECTOR_PROBE_URL", "PYSPECTOR_PROBE_PLAN", "PYSPECTOR_PROBE_ROOT", "MY_SETTING", "MY_PORT", "LC_CTYPE", "__CF_USER_TEXT_ENCODING"}


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    (root / "srv.py").write_text(APP)
    (root / ".env").write_text("DB_PASSWORD=hunter2\n")
    (root / "server.pem").write_text("-----BEGIN PRIVATE KEY-----")
    return root


@pytest.fixture()
def sandbox(tmp_path: Path) -> LocalSandbox:
    (tmp_path / "work").mkdir()
    return LocalSandbox(python=sys.executable, install_deps=False, allow_unsafe=True, work_root=str(tmp_path / "work"))


def launch(**kw: Any) -> LaunchSpec:
    base: Dict[str, Any] = dict(command=["python", "srv.py", "{port}"], health_path="/healthz", health_timeout_s=20)
    base.update(kw)
    return LaunchSpec(**base)


def get(app: Any, path: str, **kw: Any) -> Any:
    return app.request(RequestSpec(path=path, **kw))


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # zombie children of a killed group are reaped by init quickly; treat state Z as dead
    try:
        import subprocess

        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
        return bool(state) and not state.startswith("Z")
    except OSError:
        return True


def test_start_request_logs_and_cleanup(project: Path, sandbox: LocalSandbox, tmp_path: Path) -> None:
    events = EventLog()
    before = sorted(p.name for p in project.iterdir())
    with sandbox.prepare(project, launch(), events=events) as prepared:
        work = prepared.work
        assert prepared.runtime == "local" and prepared.manifest is not None
        with prepared.start() as app:
            assert app.is_running()
            assert app.base_url.startswith("http://127.0.0.1:") and app.oracle_url.startswith("http://127.0.0.1:")
            res = get(app, "/hello", query={"a": ["1"]})
            assert res.status == 200 and res.json()["path"] == "/hello?a=1"
            assert res.json()["port"] == int(app.base_url.rsplit(":", 1)[1])      # {port} substituted
            assert get(app, "/fail").status == 500 and get(app, "/fail").error is None   # 5xx is a result, not an error
            assert "app starting" in app.logs() and "req /hello?a=1" in app.logs()
            red = get(app, "/redir")
            assert red.status == 302 and red.header("location") == "/env"           # not followed by default
            assert get(app, "/redir", follow_redirects=True).status == 200
            slow = get(app, "/slow", timeout_s=0.5)
            assert slow.status == 0 and slow.error.startswith("timeout")
        assert not app.is_running()
        names = {e["event"] for e in events.events}
        assert {"sandbox.copy.start", "sandbox.start.end"} <= names
        assert work.exists()
    assert not work.exists()                                     # cleanup removed the temp tree
    assert sorted(p.name for p in project.iterdir()) == before   # original untouched (no pycache, no files)


def test_host_environment_never_leaks(project: Path, sandbox: LocalSandbox, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYSPECTOR_FAKE_SECRET", "s3cr3t-value")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret-value")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_notreal")
    spec = launch(env={"MY_SETTING": "on", "MY_PORT": "{port}"})
    with sandbox.prepare(project, spec) as prepared, prepared.start() as app:
        data = get(app, "/env").json()
        raw = json.dumps(data)
        for leaked in ("s3cr3t-value", "aws-secret-value", "ghp_notreal", "PYSPECTOR_FAKE_SECRET", "GITHUB_TOKEN"):
            assert leaked not in raw
        assert set(data["env"]) <= ALLOWED_ENV, sorted(set(data["env"]) - ALLOWED_ENV)
        assert data["env"]["HOME"] == str(prepared.work)
        assert data["env"]["TMPDIR"] == str(prepared.work / "tmp") and os.path.isdir(data["env"]["TMPDIR"])
        assert data["env"]["MY_SETTING"] == "on" and data["env"]["MY_PORT"] == data["env"]["PORT"]
        assert data["env"]["PYTHONDONTWRITEBYTECODE"] == "1" and data["env"]["PYTHONUNBUFFERED"] == "1"
        assert data["cwd"] == str(prepared.app_root)
        assert str(prepared.app_root) in data["env"]["PYTHONPATH"].split(os.pathsep)


def test_secrets_in_project_are_not_in_the_copy(project: Path, sandbox: LocalSandbox) -> None:
    with sandbox.prepare(project, launch()) as prepared, prepared.start() as app:
        assert app.file_exists("srv.py") and app.read_file("srv.py").startswith(b"\nimport json")
        assert not app.file_exists(".env") and not app.file_exists("server.pem")
        assert app.read_file(".env") is None


def test_canary_dir_oracle_and_state(project: Path, sandbox: LocalSandbox) -> None:
    with sandbox.prepare(project, launch()) as prepared, prepared.start() as app:
        assert os.path.isabs(app.canary_dir)
        assert not app.file_exists(app.canary_dir + "/marker")
        assert get(app, "/write", query={"name": ["marker"], "data": ["CANARY-123"]}).status == 200
        assert app.file_exists(app.canary_dir + "/marker")
        assert app.read_canary("marker") == b"CANARY-123"
        assert app.read_file(app.canary_dir + "/missing") is None
        # oracle callback reachable from the app at oracle_url
        assert get(app, "/callback", query={"token": ["tok-1"]}).json()["oracle"] == "ok"
        hits = app.oracle_hits("tok-1")
        assert len(hits) == 1 and hits[0]["path"] == "/cb/tok-1" and app.oracle_hits("nope") == []
        app.oracle_clear()
        assert app.oracle_hits() == []
        app.oracle_put("k", "v")
        assert app.oracle_get("k") == "v" and app.oracle_get("missing") is None
        with pytest.raises(ValueError):
            app.oracle_put("bad name", "v")


def test_probe_dir_env_and_events(project: Path, sandbox: LocalSandbox, tmp_path: Path) -> None:
    probe_dir = tmp_path / "probe"
    probe_dir.mkdir()
    (probe_dir / "plan.json").write_text("{}")
    probe_env = {"PYSPECTOR_PROBE_PLAN": str(probe_dir / "plan.json"), "PYSPECTOR_PROBE_OUT": "/should/be/overwritten",
                 "PYSPECTOR_RUN_ID": "run-abc", "PYSPECTOR_PROBE_ROOT": "/host/tree"}
    with sandbox.prepare(project, launch(), probe_dir=probe_dir, probe_env=probe_env) as prepared, prepared.start() as app:
        env = get(app, "/env").json()
        assert env["env"]["PYTHONPATH"].split(os.pathsep)[0] == str(probe_dir.resolve())
        assert str(probe_dir.resolve()) in env["sys_path"]
        assert env["env"]["PYSPECTOR_PROBE_PLAN"] == str(probe_dir.resolve() / "plan.json") or \
            env["env"]["PYSPECTOR_PROBE_PLAN"] == str(probe_dir / "plan.json")
        assert env["env"]["PYSPECTOR_RUN_ID"] == "run-abc"
        assert env["env"]["PYSPECTOR_PROBE_OUT"] != "/should/be/overwritten"
        assert env["env"]["PYSPECTOR_PROBE_ROOT"] == str(prepared.app_root)
        assert env["env"]["PYSPECTOR_PROBE_URL"] == app.oracle_url + "/probe"
        assert app.probe_events() == []
        get(app, "/probe", query={"n": ["1"]})
        get(app, "/probe", query={"n": ["2"]})
        assert [e["n"] for e in app.probe_events()] == [1, 2]
        # an event reported both to the file and to the oracle sink is returned once
        get(app, "/probe", query={"n": ["3"], "sink": ["1"]})
        events = app.probe_events()
        assert [e["n"] for e in events] == [1, 2, 3]
        # an event only the oracle saw is still included
        app.oracle.add_event({"sink_id": "s1", "n": 99})
        assert [e["n"] for e in app.probe_events()] == [1, 2, 3, 99]


def test_stop_kills_the_whole_process_group(project: Path, sandbox: LocalSandbox) -> None:
    with sandbox.prepare(project, launch()) as prepared:
        app = prepared.start()
        child = get(app, "/spawn").json()["child"]
        assert pid_alive(child) and pid_alive(app.proc.pid)
        app.stop()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and (pid_alive(child) or pid_alive(app.proc.pid)):
            time.sleep(0.05)
        assert not pid_alive(app.proc.pid) and not pid_alive(child)
        app.stop()  # idempotent
        # the oracle is down too
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", int(app.oracle_url.rsplit(":", 1)[1])), timeout=1)


def test_extra_files_setup_commands_and_workdir(project: Path, sandbox: LocalSandbox) -> None:
    (project / "sub").mkdir()
    spec = launch(
        command=["python", "../srv.py", "{port}"], workdir="sub",
        extra_files={"sub/generated.txt": "GEN", "conf/settings.cfg": "a=1"},
        setup_commands=[["python", "-c", "open('made-by-setup.txt','w').write('ok')"]],
    )
    with sandbox.prepare(project, spec) as prepared, prepared.start() as app:
        assert app.read_file("sub/generated.txt") == b"GEN" and app.read_file("conf/settings.cfg") == b"a=1"
        assert app.read_file("sub/made-by-setup.txt") == b"ok"          # setup ran in the workdir
        env = get(app, "/env").json()
        assert env["cwd"] == str(prepared.app_root / "sub")
        assert not (project / "conf").exists() and not (project / "sub" / "generated.txt").exists()


def test_setup_commands_get_the_settings_they_need(project: Path, sandbox: LocalSandbox) -> None:
    record = "import os; open('setup-saw.txt', 'w').write(os.environ.get('SECRET_KEY', 'unset'))"
    spec = launch(command=["python", "srv.py", "{port}"], setup_commands=[["python", "-c", record]],
                  setup_env={"SECRET_KEY": "from-a-remedy"})
    with sandbox.prepare(project, spec) as prepared, prepared.start() as app:
        assert app.read_file("setup-saw.txt") == b"from-a-remedy"


def test_fixed_port_used_when_no_placeholder_and_free(project: Path, sandbox: LocalSandbox) -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    spec = launch(command=["python", "srv.py", str(port)], port=port)
    with sandbox.prepare(project, spec) as prepared, prepared.start() as app:
        assert app.base_url == "http://127.0.0.1:%d" % port
        assert get(app, "/x").status == 200


@pytest.mark.parametrize("code,reason", [
    ("import sys; print('boom'); sys.exit(3)", "start-failed"),
    ("import nonexistent_module_xyz", "dependency-install-failed"),
    ("raise RuntimeError('psycopg2.OperationalError: could not connect to server: Connection refused')", "needs-external-database"),
])
def test_start_failures_are_classified_with_log_tail(project: Path, sandbox: LocalSandbox, code: str, reason: str) -> None:
    prepared = sandbox.prepare(project, launch(command=["python", "-c", code], health_timeout_s=10))
    try:
        t0 = time.monotonic()
        with pytest.raises(StartError) as exc:
            prepared.start()
        assert exc.value.reason == reason
        assert time.monotonic() - t0 < 8            # failed fast, did not wait for the health timeout
        assert exc.value.detail
    finally:
        prepared.cleanup()


def test_exit_detail_contains_log(project: Path, sandbox: LocalSandbox) -> None:
    prepared = sandbox.prepare(project, launch(command=["python", "-c", "import sys; print('BOOM-LINE'); sys.exit(4)"]))
    try:
        with pytest.raises(StartError) as exc:
            prepared.start()
        assert "BOOM-LINE" in exc.value.detail and "code 4" in exc.value.detail
    finally:
        prepared.cleanup()


def test_health_timeout_kills_the_process(project: Path, sandbox: LocalSandbox) -> None:
    (project / "idle.py").write_text("import time, os; print(os.getpid(), flush=True); time.sleep(600)")
    prepared = sandbox.prepare(project, launch(command=["python", "idle.py"], health_timeout_s=1))
    try:
        with pytest.raises(StartError) as exc:
            prepared.start()
        assert exc.value.reason == "health-timeout"
        running = prepared._running[0]
        assert running.proc.poll() is not None           # process group was killed on failure
    finally:
        prepared.cleanup()


def test_command_not_found_is_start_failed(project: Path, sandbox: LocalSandbox) -> None:
    prepared = sandbox.prepare(project, launch(command=["definitely-not-a-binary-xyz"]))
    try:
        with pytest.raises(StartError) as exc:
            prepared.start()
        assert exc.value.reason == "start-failed"
    finally:
        prepared.cleanup()


def test_prepare_failures_clean_up_and_classify(project: Path, tmp_path: Path) -> None:
    work_root = tmp_path / "wr"
    work_root.mkdir()
    sb = LocalSandbox(python=sys.executable, install_deps=False, allow_unsafe=True, work_root=str(work_root))
    with pytest.raises(StartError) as exc:
        sb.prepare(project, launch(setup_commands=[["python", "-c", "import sys; sys.exit(2)"]]))
    assert exc.value.reason == "build-failed"
    assert list(work_root.iterdir()) == []
    big = tmp_path / "big"
    big.mkdir()
    (big / "x.bin").write_bytes(b"0" * 2_000_000)
    with pytest.raises(StartError) as exc2:
        sb.prepare(big, launch(), limits=ResourceLimits(max_copy_mb=1))
    assert exc2.value.reason == "copy-failed" and list(work_root.iterdir()) == []
    with pytest.raises(ValueError):
        sb.prepare(project, LaunchSpec(command=[]))
    with pytest.raises(ValueError):
        sb.prepare(project, launch(extra_files={"../escape.txt": "x"}))
    assert list(work_root.iterdir()) == [] and not (tmp_path / "escape.txt").exists()


def test_venv_install_flow(project: Path, tmp_path: Path) -> None:
    work_root = tmp_path / "w2"
    work_root.mkdir()
    sb = LocalSandbox(python=sys.executable, install_deps=True, allow_unsafe=True, work_root=str(work_root))
    # a failing dependency install (offline, nothing to resolve) is classified, and cleaned up
    with pytest.raises(StartError) as exc:
        sb.prepare(project, launch(install_commands=[["pip", "install", "--no-index", "--disable-pip-version-check",
                                                         "pyspector-surely-missing-pkg"]]))
    assert exc.value.reason == "dependency-install-failed" and list(work_root.iterdir()) == []
    with sb.prepare(project, launch()) as prepared, prepared.start() as app:
        assert prepared.venv is not None and prepared.python_exe.startswith(str(prepared.venv))
        assert get(app, "/env").json()["prefix"] == str(prepared.venv)       # app runs in the venv


# ---------------------------------------------------------------------------------------------
# guard behaviour
# ---------------------------------------------------------------------------------------------

def test_local_refuses_when_not_disposable(project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PYSPECTOR_DISPOSABLE", raising=False)
    monkeypatch.setattr(sandbox_base, "DOCKERENV_PATH", str(tmp_path / "no-dockerenv"))
    assert sandbox_base.require_disposable() is False
    with pytest.raises(StartError) as exc:
        LocalSandbox(install_deps=False).prepare(project, launch())
    assert exc.value.reason == "not-disposable"
    with pytest.raises(StartError) as exc2:
        select_sandbox("local")
    assert exc2.value.reason == "not-disposable"


def test_disposable_env_var_or_dockerenv_enables_local(project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sandbox_base, "DOCKERENV_PATH", str(tmp_path / "no-dockerenv"))
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")
    assert sandbox_base.require_disposable() is True
    assert isinstance(select_sandbox("local", install_deps=False), LocalSandbox)
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "0")
    assert sandbox_base.require_disposable() is False
    marker = tmp_path / "dockerenv"
    marker.write_text("")
    monkeypatch.setattr(sandbox_base, "DOCKERENV_PATH", str(marker))
    assert sandbox_base.require_disposable() is True
    with LocalSandbox(python=sys.executable, install_deps=False).prepare(project, launch()) as prepared:
        assert prepared.work.exists()



def test_the_standalone_binary_creates_venvs_with_the_systems_python(monkeypatch):
    """In the standalone binary sys.executable is PySpector itself: ``<it> -m venv`` printed PySpector's usage and
    every finding of a scan ended "build-failed: venv creation failed".  The app's interpreter is the system's."""
    import shutil as _shutil

    from pyspector.verify.sandbox import local as local_module

    assert local_module.host_python() == sys.executable                     # a normal install: this interpreter
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", "/opt/pyspector/bin/pyspector")
    monkeypatch.setattr(_shutil, "which", lambda name: "/usr/bin/python3" if name == "python3" else None)
    assert local_module.host_python() == "/usr/bin/python3"
