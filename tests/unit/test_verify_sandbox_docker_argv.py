"""DockerSandbox with a mocked docker CLI: asserts every hardening flag, the internal network,
naming/labels, request routing through the oracle container, cleanup and failure classification."""
from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import pytest

from pyspector.verify.models import RequestSpec
from pyspector.verify.sandbox import (
    DockerSandbox,
    LaunchSpec,
    ResourceLimits,
    StartError,
    cleanup_stale,
    select_sandbox,
)
from pyspector.verify.sandbox.base import VerificationCancelled
from pyspector.verify.sandbox import base as sandbox_base
from pyspector.verify.sandbox import docker as docker_mod
from pyspector.verify.sandbox import image as image_mod
from pyspector.verify.sandbox import network as network_mod
from pyspector.verify.sandbox.local import LocalSandbox
from pyspector.verify.sandbox.network import DockerCLI, DockerError
from pyspector.telemetry import EventLog


def _cp(argv: List[str], rc: int = 0, out: str = "", err: str = "") -> "subprocess.CompletedProcess[bytes]":
    return subprocess.CompletedProcess(argv, rc, out.encode(), err.encode())


class FakeDocker:
    """Records every invocation and answers like a healthy Docker daemon."""

    def __init__(self) -> None:
        self.calls: List[List[str]] = []
        self.inputs: List[Optional[bytes]] = []
        self.images: set = set()
        self.running = True
        self.logs_text = "app log line\n"
        self.build_failure: Optional[str] = None
        self.version_rc = 0
        self.exec_files: Dict[str, bytes] = {}
        self.exec_hook: Optional[Callable[[List[str], Optional[bytes]], Optional["subprocess.CompletedProcess[bytes]"]]] = None
        self.table: Dict[str, Any] = {}       # kind -> {id: inspect dict} for the janitor tests
        self.raise_on: Optional[Exception] = None

    def __call__(self, argv: List[str], input: Optional[bytes] = None, **kw: Any) -> "subprocess.CompletedProcess[bytes]":
        assert kw.get("shell") is False and isinstance(argv, list) and all(isinstance(a, str) for a in argv)
        assert argv[0] == "docker" and kw.get("timeout")
        if self.raise_on:
            raise self.raise_on
        self.calls.append(argv)
        self.inputs.append(input)
        sub = argv[1:]
        if sub[0] == "version":
            return _cp(argv, self.version_rc, "29.0.0\n" if not self.version_rc else "", "" if not self.version_rc else "Cannot connect")
        if sub[:2] == ["image", "inspect"] and not self.table.get("image"):
            return _cp(argv, 0 if sub[-1] in self.images else 1, "sha256:abc\n")
        if sub[0] == "build":
            if self.build_failure:
                return _cp(argv, 1, "", self.build_failure)
            self.images.add(sub[sub.index("--tag") + 1])
            return _cp(argv, 0)
        if sub[0] in ("network", "container", "image") and "inspect" in sub[:2]:
            return self._inspect(argv, sub)
        if sub[0] == "inspect":
            return _cp(argv, 0, json.dumps([{"State": {"Running": self.running}}]))
        if sub[0] == "exec":
            return self._exec(argv, sub, input)
        if sub[0] == "logs":
            return _cp(argv, 0, self.logs_text)
        if sub[0] == "ps":
            return _cp(argv, 0, "\n".join(self.table.get("container", {})))
        if sub[:2] == ["network", "ls"]:
            return _cp(argv, 0, "\n".join(self.table.get("network", {})))
        if sub[:2] == ["image", "ls"]:
            return _cp(argv, 0, "\n".join(self.table.get("image", {})))
        return _cp(argv, 0, "container-id\n")

    def _inspect(self, argv: List[str], sub: List[str]) -> "subprocess.CompletedProcess[bytes]":
        if sub[0] == "container" and not self.table.get("container"):
            return _cp(argv, 0, json.dumps([{"State": {"Running": self.running}}]))
        data = self.table.get(sub[0], {}).get(sub[-1])
        return _cp(argv, 0 if data else 1, json.dumps([data]) if data else "")

    def _exec(self, argv: List[str], sub: List[str], input: Optional[bytes]) -> "subprocess.CompletedProcess[bytes]":
        if self.exec_hook:
            res = self.exec_hook(sub, input)
            if res is not None:
                return res
        if "wait-health" in sub:
            return _cp(argv, 0, json.dumps({"ok": True, "status": 200}) + "\n")
        if "request" in sub:
            body = base64.b64encode(b"hello").decode()
            return _cp(argv, 0, json.dumps({"status": 200, "headers": {"content-type": "text/plain"},
                                            "header_list": [["Content-Type", "text/plain"]], "body_b64": body,
                                            "elapsed_s": 0.01, "error": None, "final_url": "http://app:8000/x"}) + "\n")
        if sub[2:4] == ["test", "-e"]:
            return _cp(argv, 0 if sub[4] in self.exec_files else 1)
        if sub[2] == "head":
            data = self.exec_files.get(sub[-1])
            return _cp(argv, 0, data.decode()) if data is not None else _cp(argv, 1)
        if sub[2] == "cat":
            data = self.exec_files.get(sub[3])
            return _cp(argv, 0, data.decode()) if data is not None else _cp(argv, 1)
        return _cp(argv, 0)

    # -- helpers -------------------------------------------------------------------------------
    def find(self, *prefix: str) -> List[List[str]]:
        n = len(prefix)
        return [c[1:1 + n] and c for c in self.calls if tuple(c[1:1 + n]) == prefix]

    def only(self, *prefix: str) -> List[str]:
        found = self.find(*prefix)
        assert len(found) == 1, (prefix, found)
        return found[0]


def pair(argv: List[str], flag: str) -> str:
    return argv[argv.index(flag) + 1]


def pairs(argv: List[str], flag: str) -> List[str]:
    return [argv[i + 1] for i, a in enumerate(argv) if a == flag]


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "app.py").write_text("print('x')")
    (root / "requirements.txt").write_text("flask\n")
    (root / ".env").write_text("TOKEN=abc")
    return root


def make(fake: FakeDocker, tmp_path: Path) -> DockerSandbox:
    (tmp_path / "work").mkdir(exist_ok=True)
    return DockerSandbox(DockerCLI(runner=fake, env={}), work_root=str(tmp_path / "work"))


def spec(**kw: Any) -> LaunchSpec:
    base: Dict[str, Any] = dict(command=["python", "app.py", "{port}"], port=8000, health_path="/health",
                                requirements_files=["requirements.txt"], python_version="3.11.4",
                                env={"APP_MODE": "test", "LISTEN": "0.0.0.0:{port}"})
    base.update(kw)
    return LaunchSpec(**base)


def test_full_flow_hardening_flags_network_names_and_labels(project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYSPECTOR_FAKE_SECRET", "host-secret-value")
    fake = FakeDocker()
    prepared = make(fake, tmp_path).prepare(project, spec(), run_id="abc123def456")
    app = prepared.start()
    rid = "abc123def456"

    # --- per-run internal network -----------------------------------------------------------
    net = fake.only("network", "create")
    assert "--internal" in net and net[-1] == "pyspector-net-" + rid
    assert "pyspector.run=" + rid in pairs(net, "--label") and "pyspector.kind=net" in pairs(net, "--label")

    # --- app container ------------------------------------------------------------------------
    run_calls = fake.find("run")
    assert len(run_calls) == 2
    oracle, appc = run_calls
    assert pair(appc, "--name") == "pyspector-app-" + rid
    assert pair(appc, "--network") == "pyspector-net-" + rid and pair(appc, "--network-alias") == "app"
    assert "--read-only" in appc
    assert pair(appc, "--cap-drop") == "ALL"
    assert "no-new-privileges" in pairs(appc, "--security-opt")
    assert pair(appc, "--pids-limit") == "256"
    assert pair(appc, "--memory") == "1024m" and pair(appc, "--memory-swap") == "1024m"
    assert pair(appc, "--cpus") == "1"
    assert pair(appc, "--user") == "10001:10001" and "--init" in appc
    tmpfs = pairs(appc, "--tmpfs")
    assert any(t.startswith("/tmp:") for t in tmpfs)
    canary = [t for t in tmpfs if t.startswith("/pyspector-canary:")][0]
    assert "uid=10001" in canary and "gid=10001" in canary and "nosuid" in canary
    assert "pyspector.run=" + rid in pairs(appc, "--label") and "pyspector.kind=app" in pairs(appc, "--label")
    assert pair(appc, "--workdir") == "/app"
    image = [a for a in appc if a.startswith("pyspector-verify:")][0]
    assert appc[appc.index(image) + 1:] == ["python", "app.py", "8000"]          # {port} substituted, argv kept as is

    # --- oracle container ---------------------------------------------------------------------
    assert pair(oracle, "--name") == "pyspector-oracle-" + rid and pair(oracle, "--network-alias") == "oracle"
    assert pairs(oracle, "--network-alias") == ["oracle", docker_mod.ORACLE_REBIND_HOST]
    assert pair(oracle, "--network") == "pyspector-net-" + rid and "--read-only" in oracle
    assert pair(oracle, "--cap-drop") == "ALL" and "no-new-privileges" in pairs(oracle, "--security-opt")
    assert oracle[-8:] == ["python", "/oracle/server.py", "--host", "0.0.0.0", "--port", "9000", "--state-dir", "/state"]
    assert oracle[-9].startswith("pyspector-oracle:")

    # --- never present, in ANY docker invocation -------------------------------------------------
    forbidden = {"-v", "--volume", "--mount", "-p", "--publish", "-P", "--publish-all", "--privileged",
                 "--pid", "--ipc", "--userns", "--env-file", "--device", "--cap-add", "--add-host"}
    for call in fake.calls:
        assert not (forbidden & set(call)), call
        assert not any("docker.sock" in a or "/var/run" in a for a in call), call
        assert not any("host-secret-value" in a for a in call), call
        assert "host" not in pairs(call, "--network") and "bridge" not in pairs(call, "--network")
        assert not any(str(tmp_path / "proj") in a for a in call if call[1] == "run"), call   # no host path in run args
    # --- environment: explicit only --------------------------------------------------------------
    env = dict(e.split("=", 1) for e in pairs(appc, "-e"))
    assert env["APP_MODE"] == "test" and env["LISTEN"] == "0.0.0.0:8000" and env["PORT"] == "8000"
    assert env["HOME"] == "/tmp" and env["PYTHONDONTWRITEBYTECODE"] == "1"
    assert set(env) == {"HOME", "TMPDIR", "LANG", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE", "PYTHONPATH", "PORT",
                        "PYSPECTOR_RUN_ID", "PYSPECTOR_ORACLE_URL", "PYSPECTOR_CANARY_DIR", "APP_MODE", "LISTEN"}
    assert env["PYSPECTOR_ORACLE_URL"] == "http://oracle:9000" and env["PYSPECTOR_CANARY_DIR"] == "/pyspector-canary"

    # --- views --------------------------------------------------------------------------------------
    assert app.base_url == "http://app:8000" and app.oracle_url == "http://oracle:9000"
    assert app.canary_dir == "/pyspector-canary"

    # --- image build ----------------------------------------------------------------------------------
    builds = fake.find("build")
    assert len(builds) == 2                                                   # project image + oracle image
    pb = [b for b in builds if pair(b, "--tag").startswith("pyspector-verify:")][0]
    assert "pyspector.kind=verify-image" in pairs(pb, "--label") and "pyspector.run=" + rid in pairs(pb, "--label")
    ob = [b for b in builds if pair(b, "--tag").startswith("pyspector-oracle:")][0]
    assert "pyspector.kind=oracle-image" in pairs(ob, "--label")

    # --- wait-health goes through the oracle container --------------------------------------------------
    waits = [c for c in fake.calls if "wait-health" in c]
    assert waits and all(c[1:5] == ["exec", "-i", "pyspector-oracle-" + rid, "python"] for c in waits)
    assert any(pair(c, "--url") == "http://app:8000/health" for c in waits)

    # --- requests reach the app only through `docker exec <oracle> python /oracle/client.py` -----------------
    res = app.request(RequestSpec(method="POST", path="/x", json={"a": 1}, timeout_s=7))
    assert res.status == 200 and res.text() == "hello" and res.header("content-type") == "text/plain"
    req = [c for c in fake.calls if "request" in c and "/oracle/client.py" in c][-1]
    assert req[1:8] == ["exec", "-i", "pyspector-oracle-" + rid, "python", "/oracle/client.py", "request", "--base-url"]
    assert pair(req, "--base-url") == "http://app:8000"
    sent = json.loads(fake.inputs[fake.calls.index(req)])
    assert sent["method"] == "POST" and sent["json"] == {"a": 1} and sent["path"] == "/x"

    # --- stop(): containers + network removed, idempotent ------------------------------------------------
    n_before = len(fake.calls)
    app.stop()
    after = fake.calls[n_before:]
    assert [c[1:4] for c in after[:2]] == [["rm", "-f", "--volumes"]] * 2
    assert {c[-1] for c in after[:2]} == {"pyspector-app-" + rid, "pyspector-oracle-" + rid}
    assert after[2][1:4] == ["network", "rm", "pyspector-net-" + rid]
    app.stop()
    assert len(fake.calls) == n_before + 3
    work = prepared.work
    prepared.cleanup()
    assert not work.exists()


def test_dockerfile_is_exec_form_nonroot_and_build_only(project: Path, tmp_path: Path) -> None:
    fake = FakeDocker()
    seen: Dict[str, str] = {}
    real_call = fake.__call__

    def capture(argv: List[str], input: Optional[bytes] = None, **kw: Any) -> Any:
        if argv[1] == "build":
            seen[pair(argv, "--tag")] = (Path(argv[-1]) / "Dockerfile").read_text()
            if Path(argv[-1]).name == "context":
                seen["tree"] = "\n".join(sorted(str(p.relative_to(argv[-1])) for p in Path(argv[-1], "app").rglob("*")))
        return real_call(argv, input, **kw)

    sandbox = DockerSandbox(DockerCLI(runner=capture, env={}), work_root=str(tmp_path))
    launch = spec(install_commands=[["pip", "install", "gunicorn==22.0.0"]], setup_commands=[["python", "setup_db.py", "$(evil)"]],
                  workdir="src", extra_files={"src/settings_local.py": "X = 1"})
    (project / "src").mkdir()
    prepared = sandbox.prepare(project, launch)
    try:
        df = [v for k, v in seen.items() if k.startswith("pyspector-verify:")][0]
        assert df.startswith("FROM python:3.11-slim\n")
        cache = "RUN --mount=type=cache,id=pyspector-pip-3.11-slim,target=/root/.cache/pip,sharing=locked "
        assert cache + '["pip", "install", "-r", "/app/requirements.txt"]' in df        # pip's cache, build-time only
        assert cache + '["pip", "install", "gunicorn==22.0.0"]' in df
        req_copy = 'COPY ["app/requirements.txt", "/app/requirements.txt"]'
        assert df.index(req_copy) < df.index('pip", "install", "-r"') < df.index("COPY app/ /app/")
        assert df.index('pip", "install", "gunicorn') < df.index("COPY app/ /app/")
        assert 'RUN ["env", "APP_MODE=test", "python", "setup_db.py", "$(evil)"]' in df   # exec form: no shell
        # interpolation; the app's settings but not LISTEN, whose port exists only once the app starts
        assert df.index("COPY app/ /app/") < df.index('RUN ["env", "APP_MODE=test", "python", "setup_db.py"')
        assert "WORKDIR /app/src" in df and df.strip().endswith("USER 10001:10001")
        assert "COPY app/ /app/" in df
        tree = seen["tree"]
        assert "app/app.py" in tree.split("\n") and "app/src/settings_local.py" in tree.split("\n")
        assert "app/.env" not in tree.split("\n")                                          # secrets scrubbed from the build context
        od = [v for k, v in seen.items() if k.startswith("pyspector-oracle:")][0]
        assert "FROM python:3.12-slim" in od and "USER 10001:10001" in od and "--state-dir" in od
    finally:
        prepared.cleanup()


def test_only_external_requirements_are_layered_before_source(tmp_path: Path) -> None:
    app = tmp_path / "app"
    app.mkdir()
    (app / "requirements.txt").write_text("flask\n-r more.txt\n")
    (app / "more.txt").write_text("requests>=2\n")
    assert image_mod._requirements_can_be_layered(app, ["requirements.txt", "more.txt"])

    (app / "more.txt").write_text("-e .\n")
    assert not image_mod._requirements_can_be_layered(app, ["requirements.txt", "more.txt"])

    (app / "more.txt").write_text("--find-links ../wheels\nexample\n")
    assert not image_mod._requirements_can_be_layered(app, ["requirements.txt", "more.txt"])

    # the project itself, as an adapter's pyspector_requirements.txt lists it ("Directory '.' is not installable"
    # before the project was copied)
    for line in (".", ".[server]"):
        (app / "more.txt").write_text("fastapi\n%s\n" % line)
        assert not image_mod._requirements_can_be_layered(app, ["requirements.txt", "more.txt"]), line


def test_local_pip_installs_stay_after_the_source_copy() -> None:
    launch = LaunchSpec(command=["python", "app.py"], install_commands=[
        ["python", "-m", "pip", "install", "pytest"],
        ["pip", "install", "-e", "."],
    ])
    df = image_mod.render_dockerfile(launch, "python:3.12-slim", layer_requirements=True)
    copied = df.index("COPY app/ /app/")
    assert df.index('"python", "-m", "pip", "install", "pytest"') < copied
    assert df.index('"pip", "install", "-e", "."') > copied


def test_image_cache_reuses_existing_tag(project: Path, tmp_path: Path) -> None:
    fake = FakeDocker()
    sb = make(fake, tmp_path)
    p1 = sb.prepare(project, spec())
    tag = p1.image.tag
    assert not p1.image.cached and len(fake.find("build")) == 2
    p1.cleanup()
    p2 = sb.prepare(project, spec())
    assert p2.image.cached and p2.image.tag == tag and len(fake.find("build")) == 2     # no rebuild
    p2.cleanup()
    (project / "app.py").write_text("print('changed')")
    p3 = sb.prepare(project, spec())
    assert p3.image.tag != tag and not p3.image.cached
    p3.cleanup()
    p4 = sb.prepare(project, spec(install_commands=[["pip", "install", "x"]]))
    assert p4.image.tag not in (tag, p3.image.tag)
    p4.cleanup()


def test_probe_image_is_baked_not_mounted_and_removed(project: Path, tmp_path: Path) -> None:
    fake = FakeDocker()
    probe_dir = tmp_path / "probe"
    probe_dir.mkdir()
    (probe_dir / "plan.json").write_text("{}")
    (probe_dir / "sitecustomize.py").write_text("# probe")
    seen: Dict[str, str] = {}
    real = fake.__call__

    def capture(argv: List[str], input: Optional[bytes] = None, **kw: Any) -> Any:
        if argv[1] == "build" and pair(argv, "--tag").startswith("pyspector-probe:"):
            seen["df"] = (Path(argv[-1]) / "Dockerfile").read_text()
            seen["files"] = ",".join(sorted(p.name for p in (Path(argv[-1]) / "probe").iterdir()))
        return real(argv, input, **kw)

    sb = DockerSandbox(DockerCLI(runner=capture, env={}), work_root=str(tmp_path))
    env = {"PYSPECTOR_PROBE_PLAN": str(probe_dir / "plan.json"), "PYSPECTOR_PROBE_OUT": "/host/path", "PYSPECTOR_RUN_ID": "r-1",
           "PYSPECTOR_PROBE_ROOT": str(tmp_path / "host-tree")}
    events = EventLog()
    prepared = sb.prepare(project, spec(), probe_dir=probe_dir, probe_env=env, run_id="aaaa1111", events=events)
    fake.exec_files[docker_mod.PROBE_OUT_FILE] = b'{"sink_id": "s1", "n": 1}\n{"sink_id": "s1", "n": 2}\n'
    app = prepared.start()
    try:
        assert "COPY probe/ /pyspector-probe/" in seen["df"] and seen["files"] == "plan.json,sitecustomize.py"
        appc = fake.find("run")[-1]
        assert "pyspector-probe:aaaa1111" in appc and not any(a.startswith("pyspector-verify:") for a in appc)
        e = dict(x.split("=", 1) for x in pairs(appc, "-e"))
        assert e["PYTHONPATH"].split(":")[0] == "/pyspector-probe"
        assert e["PYSPECTOR_PROBE_PLAN"] == "/pyspector-probe/plan.json"           # remapped into the sandbox
        assert e["PYSPECTOR_PROBE_OUT"] == "/pyspector-out/probe-events.jsonl"     # sandbox-chosen path wins
        assert e["PYSPECTOR_PROBE_URL"] == "http://oracle:9000/probe" and e["PYSPECTOR_RUN_ID"] == "r-1"
        assert e["PYSPECTOR_PROBE_ROOT"] == "/app"
        assert not any(str(probe_dir) in a for a in appc)
        tmpfs = pairs(appc, "--tmpfs")
        assert any(t.startswith("/pyspector-out:") and "uid=10001" in t for t in tmpfs)
        assert [ev["n"] for ev in app.probe_events()] == [1, 2]
    finally:
        prepared.cleanup()
    assert fake.only("rmi", "--force", "pyspector-probe:aaaa1111")
    assert any(e["event"] == "sandbox.probe_image.build.end" and e["ok"] for e in events.events)
    slots = [e for e in events.events if e["event"] == "sandbox.build.slot"]
    assert {e["kind"] for e in slots} == {"project", "oracle", "probe"}


def test_build_slot_is_released_when_telemetry_fails(tmp_path: Path) -> None:
    class BrokenEvents(EventLog):
        def emit(self, event: str, **fields: Any) -> Dict[str, Any]:
            raise OSError("disk full")

    slots = __import__("threading").BoundedSemaphore(1)
    with pytest.raises(OSError, match="disk full"):
        image_mod.build_image(DockerCLI(runner=FakeDocker(), env={}), "pyspector-test:x", tmp_path, [], 1,
                              slots=slots, events=BrokenEvents())
    assert slots.acquire(blocking=False)
    slots.release()


def test_build_slot_checks_cancellation_before_and_after_acquire() -> None:
    import threading

    cancelled = threading.Event()
    cancelled.set()
    slots = threading.BoundedSemaphore(1)
    with pytest.raises(VerificationCancelled):
        with image_mod.build_slot(slots=slots, cancelled=cancelled.is_set):
            pytest.fail("cancelled work entered the slot")
    assert slots.acquire(blocking=False)
    slots.release()

    class CancelOnAcquire:
        released = False

        def acquire(self, timeout=None):
            cancelled.set()
            return True

        def release(self):
            self.released = True

    cancelled.clear()
    boundary = CancelOnAcquire()
    with pytest.raises(VerificationCancelled):
        with image_mod.build_slot(slots=boundary, cancelled=cancelled.is_set):
            pytest.fail("cancelled work entered the slot")
    assert boundary.released


def test_global_build_gate_is_fifo_and_removes_cancelled_waiters() -> None:
    import threading
    import time

    gate = image_mod._FairBuildGate(1)
    gate.acquire()
    acquired: List[int] = []
    cancelled = threading.Event()

    def wait(number: int, stop: Optional[threading.Event] = None) -> None:
        try:
            with image_mod.build_slot(slots=gate, cancelled=stop.is_set if stop else None):
                acquired.append(number)
        except VerificationCancelled:
            acquired.append(-number)

    threads = []
    for number, stop in ((1, None), (2, cancelled), (3, None)):
        thread = threading.Thread(target=wait, args=(number, stop))
        thread.start()
        threads.append(thread)
        deadline = time.monotonic() + 1
        while len(gate._waiting) < number:
            assert time.monotonic() < deadline
            time.sleep(0.005)

    cancelled.set()
    deadline = time.monotonic() + 1
    while -2 not in acquired:
        assert time.monotonic() < deadline
        time.sleep(0.005)
    gate.release()
    for thread in threads:
        thread.join(1)
        assert not thread.is_alive()
    assert acquired == [-2, 1, 3]


@pytest.mark.parametrize(("cpus", "expected"), [(1, 2), (4, 2), (8, 4), (20, 10), (64, 16)])
def test_default_build_concurrency_scales_with_a_large_host(cpus, expected):
    assert image_mod.default_build_concurrency(cpus) == expected


def test_image_lock_checks_cancellation_before_and_after_acquire(monkeypatch: pytest.MonkeyPatch) -> None:
    import threading

    cancelled = threading.Event()
    cancelled.set()
    with pytest.raises(VerificationCancelled):
        with image_mod.image_lock("pyspector-test:cancelled", cancelled=cancelled.is_set):
            pytest.fail("cancelled work acquired the image lock")
    with image_mod.image_lock("pyspector-test:cancelled"):
        pass

    class CancelOnAcquire:
        released = False

        def acquire(self, timeout=None):
            cancelled.set()
            return True

        def release(self):
            self.released = True

    cancelled.clear()
    boundary = CancelOnAcquire()
    monkeypatch.setattr(image_mod, "_lock_for", lambda _tag: boundary)
    with pytest.raises(VerificationCancelled):
        with image_mod.image_lock("pyspector-test:boundary", cancelled=cancelled.is_set):
            pytest.fail("cancelled work entered the image lock")
    assert boundary.released


def test_docker_cli_terminates_a_running_process_when_cancelled() -> None:
    import threading

    cancelled = threading.Event()
    timer = threading.Timer(0.1, cancelled.set)
    timer.start()
    started = __import__("time").monotonic()
    try:
        with pytest.raises(VerificationCancelled):
            DockerCLI(binary="/bin/sh").run(["-c", "sleep 30"], timeout=10, cancelled=cancelled.is_set)
    finally:
        timer.cancel()
    assert __import__("time").monotonic() - started < 3


def test_running_app_passes_cancellation_to_oracle_exec() -> None:
    import threading

    cancelled = threading.Event()
    cancelled.set()
    app = docker_mod.DockerRunningApp(DockerCLI(binary="/bin/sh"), "abcd1234",
                                      spec(), ResourceLimits(), EventLog(), cancelled.is_set)
    with pytest.raises(VerificationCancelled):
        app.request(RequestSpec(path="/"))


def test_writable_dirs_workdir_and_custom_limits(project: Path, tmp_path: Path) -> None:
    fake = FakeDocker()
    (project / "web").mkdir()
    limits = ResourceLimits(cpus=0.5, memory_mb=512, pids=64)
    prepared = make(fake, tmp_path).prepare(project, spec(workdir="web", writable_dirs=["web/instance", "data"]),
                                            limits=limits, run_id="bbbb2222")
    app = prepared.start()
    try:
        appc = fake.find("run")[-1]
        assert pair(appc, "--workdir") == "/app/web"
        tmpfs = pairs(appc, "--tmpfs")
        assert any(t.startswith("/app/web/instance:") for t in tmpfs) and any(t.startswith("/app/data:") for t in tmpfs)
        assert (pair(appc, "--cpus"), pair(appc, "--memory"), pair(appc, "--pids-limit")) == ("0.5", "512m", "64")
        env = dict(x.split("=", 1) for x in pairs(appc, "-e"))
        assert env["PYTHONPATH"] == "/app:/app/web"
    finally:
        prepared.cleanup()
        app.stop()


def test_seeded_dirs_get_a_copied_volume_owned_by_the_app_user(project: Path, tmp_path: Path) -> None:
    fake = FakeDocker()
    prepared = make(fake, tmp_path).prepare(project, spec(seeded_dirs=[".", "a,b"], writable_dirs=["instance"]),
                                            run_id="dddd4444")
    app = prepared.start()
    try:
        appc = fake.find("run")[-1]
        assert "--read-only" in appc
        assert pairs(appc, "--mount") == ["type=volume,dst=/app"]          # no source: anonymous, per container
        assert any(t.startswith("/app/instance:") for t in pairs(appc, "--tmpfs"))
        dockerfile = image_mod.render_dockerfile(spec(seeded_dirs=[".", "data", "a,b"]), "python:3.12-slim")
        lines = dockerfile.splitlines()
        assert 'RUN ["chown", "-R", "10001:10001", "/app"]' in lines
        assert 'RUN ["chown", "-R", "10001:10001", "/app/data"]' in lines
        assert lines.index('RUN ["chown", "-R", "10001:10001", "/app"]') < lines.index("USER 10001:10001")
        assert "a,b" not in dockerfile
        assert "chown" not in image_mod.render_dockerfile(spec(), "python:3.12-slim")
    finally:
        prepared.cleanup()
        app.stop()
    assert fake.find("rm", "-f", "--volumes")


def test_directories_named_with_spaces_accents_or_parentheses_are_mounted(project: Path, tmp_path: Path) -> None:
    """The names the projects use, which Docker mounts as given (an app creates ``cleaned data`` at import;
    ``exit-exam-trainer (1)/uploads``, ``CapaPresentación/datos``, ``通用AI Agent构建/workspace``); only a name
    Docker's arguments cannot carry (``:``, ``,``, ``"``) is left out."""
    fake = FakeDocker()
    for shipped in ("exit-exam-trainer (1)", "通用AI Agent构建", "CapaPresentación/datos"):
        (project / shipped).mkdir(parents=True)
        (project / shipped / "README.md").write_text("x")
    writable = ["cleaned data", "exit-exam-trainer (1)/uploads", "通用AI Agent构建/workspace", "a:b", "c,d"]
    prepared = make(fake, tmp_path).prepare(project, spec(writable_dirs=writable,
                                                          seeded_dirs=["CapaPresentación/datos", 'e"f']),
                                            run_id="eeee5555")
    app = prepared.start()
    try:
        appc = fake.find("run")[-1]
        assert [t.split(":", 1)[0] for t in pairs(appc, "--tmpfs") if t.startswith("/app/")] == [
            "/app/cleaned data", "/app/exit-exam-trainer (1)/uploads", "/app/通用AI Agent构建/workspace"]
        assert pairs(appc, "--mount") == ["type=volume,dst=/app/CapaPresentación/datos"]
    finally:
        prepared.cleanup()
        app.stop()
    dockerfile = image_mod.render_dockerfile(spec(seeded_dirs=["CapaPresentación/datos", 'e"f']), "python:3.12-slim")
    # exec form is JSON, which Docker decodes (``\\u00f3`` is the ``ó`` of the directory's name)
    assert "RUN " + json.dumps(["chown", "-R", "10001:10001", "/app/CapaPresentación/datos"]) in dockerfile.splitlines()
    assert 'e\\"f' not in dockerfile and "e\"f" not in dockerfile


def test_the_postgres_service_image_carries_a_self_signed_tls_certificate(project: Path, tmp_path: Path) -> None:
    """46 repositories of run43-30d connect with sslmode=require and were refused ("server does not support SSL, but
    SSL was required"): the service image the sandbox derives makes one at build time, for Alpine and Debian."""
    from pyspector.verify.adapters.base import DbInfo
    from pyspector.verify.services import plan_services

    fake = FakeDocker()
    service = plan_services(Path("/nonexistent"), ".", [DbInfo(kind="postgres", external=True)], [], []).services[0]
    prepared = make(fake, tmp_path).prepare(project, spec(services=[service]), run_id="ffff6666")
    try:
        builds = [c for c in fake.calls if c[1] == "build" and pair(c, "--tag").startswith("pyspector-svc:")]
        assert len(builds) == 1
        dockerfile = (Path(builds[0][-1]) / "Dockerfile").read_text()
        assert dockerfile.startswith("FROM postgres:16-alpine\nUSER root\nRUN ")
        assert "apk add --no-cache openssl" in dockerfile and "chmod 600 /etc/pyspector-ssl/server.key" in dockerfile
        assert prepared.service_images == [pair(builds[0], "--tag")]
    finally:
        prepared.cleanup()


def test_the_postgres_service_image_creates_the_roles_and_databases_the_app_asked_for(project: Path,
                                                                                     tmp_path: Path) -> None:
    from pyspector.verify.adapters.base import DbInfo
    from pyspector.verify.services import plan_services, postgres_objects_for_failure

    fake = FakeDocker()
    services = plan_services(Path("/nonexistent"), ".", [DbInfo(kind="postgres", external=True)], [], []).services
    services, _ = postgres_objects_for_failure('FATAL:  role "photos" does not exist', services)
    prepared = make(fake, tmp_path).prepare(project, spec(services=services), run_id="ffff7777")
    try:
        builds = [c for c in fake.calls if c[1] == "build" and pair(c, "--tag").startswith("pyspector-svc:")]
        context = Path(builds[0][-1])
        dockerfile = (context / "Dockerfile").read_text()
        assert dockerfile.splitlines()[-1] == ('COPY pyspector-objects.sql '
                                               '"/docker-entrypoint-initdb.d/zz-pyspector-objects.sql"')
        assert 'CREATE ROLE "photos" LOGIN SUPERUSER' in (context / "pyspector-objects.sql").read_text()
    finally:
        prepared.cleanup()


def test_file_and_oracle_helpers_use_exec(project: Path, tmp_path: Path) -> None:
    fake = FakeDocker()
    fake.exec_files.update({"/pyspector-canary/marker": b"CANARY", "/app/app.py": b"print('x')"})
    prepared = make(fake, tmp_path).prepare(project, spec(), run_id="cccc3333")

    def hook(sub: List[str], inp: Optional[bytes]) -> Optional["subprocess.CompletedProcess[bytes]"]:
        if "request" in sub:
            req = json.loads(inp)
            assert pair(sub, "--base-url") == "http://127.0.0.1:9000"
            if req["method"] == "GET" and req["path"] == "/hits":
                out = {"hits": [{"token": req["query"].get("token", ["?"])[0], "path": "/cb/t"}]}
            elif req["method"] == "GET" and req["path"] == "/canary/k":
                out = "v1"
            elif req["method"] == "PUT":
                assert req["body"] == "val"
                out = {"ok": True}
            else:
                out = {}
            body = base64.b64encode((out if isinstance(out, str) else json.dumps(out)).encode()).decode()
            return _cp(["docker"], 0, json.dumps({"status": 200, "headers": {}, "header_list": [], "body_b64": body,
                                                 "elapsed_s": 0.0, "error": None, "final_url": None}) + "\n")
        return None

    app = prepared.start()
    fake.exec_hook = hook
    try:
        assert app.file_exists("/pyspector-canary/marker") and not app.file_exists("/pyspector-canary/other")
        assert app.file_exists("app.py")                                   # relative -> /app/app.py
        assert app.read_canary("marker") == b"CANARY" and app.read_file("/nope") is None
        head = [c for c in fake.calls if c[3:5] == ["head", "-c"]]
        assert head and head[-1][-2] == "--"
        assert app.oracle_hits("tok")[0]["token"] == "tok" and app.oracle_get("k") == "v1"
        app.oracle_put("k", "val")
        with pytest.raises(ValueError):
            app.oracle_put("../evil", "x")
        assert app.oracle_get("../evil") is None
        app.oracle_clear()
        assert any(c for c in fake.calls if "request" in c)
        assert app.logs() == "app log line\n"
    finally:
        prepared.cleanup()


def test_request_errors_become_http_result_errors(project: Path, tmp_path: Path) -> None:
    fake = FakeDocker()
    prepared = make(fake, tmp_path).prepare(project, spec())
    app = prepared.start()
    try:
        fake.exec_hook = lambda sub, inp: _cp(["docker"], 1, "", "Error response from daemon: container is not running") if "request" in sub else None
        res = app.request(RequestSpec())
        assert res.status == 0 and res.error.startswith("driver-error") and not res.ok
        fake.exec_hook = lambda sub, inp: _cp(["docker"], 0, "garbage\n") if "request" in sub else None
        assert app.request(RequestSpec()).error.startswith("driver-error")
        def boom(sub: List[str], inp: Optional[bytes]) -> Any:
            if "request" in sub:
                raise subprocess.TimeoutExpired(["docker"], 1)
        fake.exec_hook = boom
        assert "timed out" in app.request(RequestSpec()).error
    finally:
        prepared.cleanup()


# ---------------------------------------------------------------------------------------------
# failures
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("stderr,reason", [
    ('#7 ERROR: process "pip install -r /app/requirements.txt" did not complete successfully: exit code: 1', "dependency-install-failed"),
    ('ERROR: process "pip install gunicorn" did not complete successfully: exit code: 1', "dependency-install-failed"),
    ('ERROR: process "python setup_db.py" did not complete successfully: exit code: 1', "build-failed"),
    ("failed to resolve source metadata for docker.io/library/python:2.7-slim: not found", "build-failed"),
])
def test_build_failures_are_classified_and_clean_up(project: Path, tmp_path: Path, stderr: str, reason: str) -> None:
    fake = FakeDocker()
    fake.build_failure = stderr
    sb = make(fake, tmp_path)
    with pytest.raises(StartError) as exc:
        sb.prepare(project, spec())
    assert exc.value.reason == reason and stderr[:30] in exc.value.detail
    assert list((tmp_path / "work").iterdir()) == []                  # temp dir removed
    assert not fake.find("run") and not fake.find("network", "create")


def test_build_timeout_is_build_failed(project: Path, tmp_path: Path) -> None:
    fake = FakeDocker()
    real = fake.__call__

    def slow(argv: List[str], input: Optional[bytes] = None, **kw: Any) -> Any:
        if argv[1] == "build":
            raise subprocess.TimeoutExpired(argv, kw["timeout"])
        return real(argv, input, **kw)

    with pytest.raises(StartError) as exc:
        DockerSandbox(DockerCLI(runner=slow, env={}), work_root=str(tmp_path)).prepare(project, spec())
    assert exc.value.reason == "build-failed" and "timed out" in exc.value.detail


def test_docker_unavailable(project: Path, tmp_path: Path) -> None:
    fake = FakeDocker()
    fake.version_rc = 1
    with pytest.raises(StartError) as exc:
        make(fake, tmp_path).prepare(project, spec())
    assert exc.value.reason == "docker-unavailable"
    fake2 = FakeDocker()
    fake2.raise_on = FileNotFoundError("docker")
    with pytest.raises(StartError) as exc2:
        make(fake2, tmp_path).prepare(project, spec())
    assert exc2.value.reason == "docker-unavailable"
    assert network_mod.docker_available(DockerCLI(runner=fake2, env={})) is False


@pytest.mark.parametrize("logs,reason", [
    ("Traceback...\npsycopg2.OperationalError: could not connect to server: Connection refused", "needs-external-database"),
    ("ModuleNotFoundError: No module named 'flask'", "dependency-install-failed"),
    ("Traceback... KeyError: 'X'", "start-failed"),
])
def test_container_exit_is_classified_and_everything_removed(project: Path, tmp_path: Path, logs: str, reason: str) -> None:
    fake = FakeDocker()
    fake.running = False
    fake.logs_text = logs
    prepared = make(fake, tmp_path).prepare(project, spec(), run_id="dddd4444")
    with pytest.raises(StartError) as exc:
        prepared.start()
    assert exc.value.reason == reason and logs.splitlines()[-1] in exc.value.detail
    removed = {c[-1] for c in fake.calls if c[1] == "rm"}
    assert removed == {"pyspector-app-dddd4444", "pyspector-oracle-dddd4444"}
    assert any(c[1:3] == ["network", "rm"] and c[-1] == "pyspector-net-dddd4444" for c in fake.calls)
    prepared.cleanup()


def test_health_timeout_removes_resources(project: Path, tmp_path: Path) -> None:
    fake = FakeDocker()
    fake.exec_hook = lambda sub, inp: (_cp(["docker"], 1, json.dumps({"ok": False, "detail": "timeout"}) + "\n")
                                       if "wait-health" in sub and any("app:" in a for a in sub) else None)
    prepared = make(fake, tmp_path).prepare(project, spec(health_timeout_s=1), run_id="eeee5555")
    with pytest.raises(StartError) as exc:
        prepared.start()
    assert exc.value.reason == "health-timeout"
    assert any(c[1:3] == ["network", "rm"] for c in fake.calls)
    assert sum(1 for c in fake.calls if c[1] == "rm") == 2
    prepared.cleanup()


# ---------------------------------------------------------------------------------------------
# janitor, naming, selection
# ---------------------------------------------------------------------------------------------

def test_cleanup_stale_only_touches_old_labelled_pyspector_resources() -> None:
    fake = FakeDocker()
    old, new = "2020-01-01T00:00:00.123456789Z", "2030-01-01T00:00:00Z"
    lab = {"pyspector.run": "r1"}
    fake.table = {
        "container": {
            "c-old": {"Name": "/pyspector-app-r1", "Created": old, "Config": {"Labels": lab}},
            "c-new": {"Name": "/pyspector-app-r2", "Created": new, "Config": {"Labels": lab}},
            "c-foreign": {"Name": "/someone-elses", "Created": old, "Config": {"Labels": lab}},
            "c-nolabel": {"Name": "/pyspector-app-r3", "Created": old, "Config": {"Labels": {}}},
        },
        "network": {
            "n-old": {"Name": "pyspector-net-r1", "Created": old, "Labels": lab},
            "n-foreign": {"Name": "bridge", "Created": old, "Labels": lab},
        },
        "image": {
            "i-probe": {"RepoTags": ["pyspector-probe:r1"], "Created": old, "Config": {"Labels": lab}},
            "i-cache": {"RepoTags": ["pyspector-verify:abc"], "Created": old, "Config": {"Labels": lab}},
        },
    }
    removed = cleanup_stale(3600, DockerCLI(runner=fake, env={}), now=1_700_000_000.0)
    assert removed == {"containers": ["pyspector-app-r1"], "networks": ["pyspector-net-r1"], "images": ["pyspector-probe:r1"]}
    rms = [c[-1] for c in fake.calls if c[1] == "rm"]
    assert rms == ["c-old"]
    assert [c[-1] for c in fake.calls if c[1:3] == ["network", "rm"]] == ["n-old"]
    assert [c[-1] for c in fake.calls if c[1] == "rmi"] == ["pyspector-probe:r1"]
    assert not any("prune" in c for c in fake.calls)
    # filters always restrict to the pyspector labels
    assert all(any("label=pyspector" in a for a in c) for c in fake.calls if c[1] in ("ps",) or c[1:3] in (["network", "ls"], ["image", "ls"]))


def test_cleanup_stale_removes_a_recent_container_that_never_ran() -> None:
    """A container created and never started (a start that failed half-way) keeps its image from being removed: it
    goes after minutes; a running one keeps the long grace that protects other live runs."""
    fake = FakeDocker()
    now = 1_700_000_000.0
    recent = "2023-11-14T21:33:20Z"           # 20 minutes before ``now``
    lab = {"pyspector.run": "r1"}
    fake.table = {
        "container": {
            "c-created": {"Name": "/pyspector-oracle-r1", "Created": recent, "Config": {"Labels": lab},
                          "State": {"Status": "created"}},
            "c-running": {"Name": "/pyspector-app-r1", "Created": recent, "Config": {"Labels": lab},
                          "State": {"Status": "running"}},
        },
        "network": {}, "image": {},
    }
    removed = cleanup_stale(6 * 3600, DockerCLI(runner=fake, env={}), now=now)
    assert removed["containers"] == ["pyspector-oracle-r1"]
    assert [c[-1] for c in fake.calls if c[1] == "rm"] == ["c-created"]


def test_parse_docker_time() -> None:
    assert docker_mod.parse_docker_time("1970-01-01T00:00:10Z") == 10.0
    assert docker_mod.parse_docker_time("1970-01-01T01:00:00+01:00") == 0.0
    assert abs(docker_mod.parse_docker_time("1970-01-01T00:00:01.5000000Z") - 1.5) < 1e-6
    assert docker_mod.parse_docker_time("garbage") is None


def test_naming_and_refusals() -> None:
    assert network_mod.resource_name("app", "abc123") == "pyspector-app-abc123"
    for bad in ("../x", "UPPER", "a b", "", "x" * 40):
        with pytest.raises(ValueError):
            network_mod.resource_name("app", bad)
    fake = FakeDocker()
    cli = DockerCLI(runner=fake, env={})
    with pytest.raises(ValueError):
        network_mod.remove_network(cli, "bridge")
    with pytest.raises(ValueError):
        image_mod.remove_probe_image(cli, "python:3.12-slim")
    assert fake.calls == []
    with pytest.raises(TypeError):
        cli.run(["ps", 1])  # type: ignore[list-item]
    with pytest.raises(DockerError):
        DockerCLI(runner=lambda *a, **k: _cp(["docker"], 2, "", "bad")).run(["ps"])


def test_python_base_image_and_hash_stability(tmp_path: Path) -> None:
    assert image_mod.python_base_image(None) == "python:3.12-slim"
    assert image_mod.python_base_image("3.9.18") == "python:3.9-slim"
    assert image_mod.python_base_image("3.11") == "python:3.11-slim"
    assert image_mod.python_base_image("garbage; rm -rf /") == "python:3.12-slim"
    a = tmp_path / "a"
    b = tmp_path / "b"
    for root in (a, b):
        (root / "d").mkdir(parents=True)
        (root / "d" / "f.py").write_text("x")
        (root / "g.txt").write_text("y")
    assert image_mod.tree_hash(a) == image_mod.tree_hash(b)
    (b / "g.txt").write_text("z")
    assert image_mod.tree_hash(a) != image_mod.tree_hash(b)


def test_select_sandbox_runtime_policy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import pyspector.verify.sandbox as pkg

    fake = FakeDocker()
    cli = DockerCLI(runner=fake, env={})
    assert isinstance(select_sandbox("docker", cli=cli), DockerSandbox)
    assert isinstance(select_sandbox("auto", cli=cli), DockerSandbox)
    fake.version_rc = 1
    monkeypatch.delenv("PYSPECTOR_DISPOSABLE", raising=False)
    monkeypatch.setattr(sandbox_base, "DOCKERENV_PATH", str(tmp_path / "none"))
    with pytest.raises(StartError) as e1:
        select_sandbox("docker", cli=cli)
    assert e1.value.reason == "docker-unavailable"
    with pytest.raises(StartError) as e2:
        select_sandbox("auto", cli=cli)                                   # docker down + not disposable -> refuse
    assert e2.value.reason == "docker-unavailable"
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")
    assert isinstance(select_sandbox("auto", cli=cli, install_deps=False), LocalSandbox)
    with pytest.raises(ValueError):
        select_sandbox("vm")
    with pytest.raises(TypeError):
        select_sandbox("auto", bogus=1)
    assert pkg.require_disposable() is True


def test_setup_commands_see_the_inert_probe_runtime_when_instrumented(project: Path, tmp_path: Path) -> None:
    """An instrumented tree imports ``pyspector_probe``; build-time setup (Django ``migrate``) must resolve it."""
    fake = FakeDocker()
    seen: Dict[str, Any] = {}
    real_call = fake.__call__

    def capture(argv: List[str], input: Optional[bytes] = None, **kw: Any) -> Any:
        if argv[1] == "build" and Path(argv[-1]).name == "context":
            ctx = Path(argv[-1])
            seen["df"] = (ctx / "Dockerfile").read_text()
            seen["probe"] = sorted(p.name for p in (ctx / "build-probe").glob("*")) if (ctx / "build-probe").is_dir() else None
        return real_call(argv, input, **kw)

    probe = tmp_path / "probe"
    probe.mkdir()
    for name in ("pyspector_probe.py", "sitecustomize.py", "plan.json"):
        (probe / name).write_text("# %s\n" % name)
    sandbox = DockerSandbox(DockerCLI(runner=capture, env={}), work_root=str(tmp_path))
    launch = spec(setup_commands=[["python", "manage.py", "migrate", "--noinput"]])
    prepared = sandbox.prepare(project, launch, probe_dir=probe)
    try:
        assert seen["probe"] == ["pyspector_probe.py"]                     # runtime only: no sitecustomize, no plan
        assert "COPY build-probe/ /pyspector-build-probe/" in seen["df"]
        assert ('RUN ["env", "PYTHONPATH=/pyspector-build-probe", "APP_MODE=test", "python", "manage.py", "migrate", '
                '"--noinput"]' in seen["df"])
    finally:
        prepared.cleanup()
    seen.clear()
    prepared = sandbox.prepare(project, launch)                              # not instrumented: unchanged Dockerfile
    try:
        assert seen["probe"] is None and "build-probe" not in seen["df"]
        assert 'RUN ["env", "APP_MODE=test", "python", "manage.py", "migrate", "--noinput"]' in seen["df"]
    finally:
        prepared.cleanup()


def test_with_a_registered_satori_callback_the_oracle_answers_under_that_host_too(project: Path,
                                                                                 tmp_path: Path) -> None:
    """Payloads name the registered public host (``pyspector.verify.callbacks``); inside the isolated network it is
    the oracle, so the application never reaches the internet."""
    from pyspector.verify import callbacks

    host = "0123456789abcdef0123456789abcdef.callback.satori.ci"
    fake = FakeDocker()
    callbacks.install(callbacks.CallbackLeases(lambda: (host, 10.0 ** 12)))
    try:
        app = make(fake, tmp_path).prepare(project, spec(), run_id="cbcb1234cbcb").start()
    finally:
        callbacks.install(None)
    oracle = fake.find("run")[0]
    assert pairs(oracle, "--network-alias") == ["oracle", host, docker_mod.ORACLE_REBIND_HOST]
    assert app.oracle_url == "http://%s:9000" % host and app.base_url == "http://app:8000"

    plain = FakeDocker()
    other = make(plain, tmp_path).prepare(project, spec(), run_id="dddd1234dddd").start()
    assert pairs(plain.find("run")[0], "--network-alias") == ["oracle", docker_mod.ORACLE_REBIND_HOST]
    assert other.oracle_url == "http://oracle:9000"


def test_the_oracle_answers_a_public_looking_name_and_reports_its_private_address(project: Path,
                                                                                tmp_path: Path) -> None:
    """The SSRF fix proof's variants (JSSpector's): a public-looking name the isolated network's DNS resolves to the
    oracle (DNS rebinding) and the oracle's private address written as an IP literal."""
    rid = "eeee1234eeee"
    fake = FakeDocker()
    fake.table["container"] = {
        "pyspector-app-" + rid: {"State": {"Running": True}},
        "pyspector-oracle-" + rid: {"NetworkSettings": {"Networks": {
            "pyspector-net-" + rid: {"IPAddress": "172.30.0.2"}, "bridge": {"IPAddress": "172.17.0.9"}}}}}
    app = make(fake, tmp_path).prepare(project, spec(), run_id=rid).start()
    assert docker_mod.ORACLE_REBIND_HOST == "rebind.callback.satori.ci"
    assert app.rebinding_host == docker_mod.ORACLE_REBIND_HOST
    assert app.oracle_address() == "172.30.0.2"                     # on the run's own network, not another one
    inspected = len(fake.find("container", "inspect"))
    assert app.oracle_address() == "172.30.0.2" and len(fake.find("container", "inspect")) == inspected   # cached

    unknown = FakeDocker()
    unknown.table["container"] = {"pyspector-app-ffff1234ffff": {"State": {"Running": True}},
                                  "pyspector-oracle-ffff1234ffff": {"NetworkSettings": {"Networks": {}}}}
    other = make(unknown, tmp_path).prepare(project, spec(), run_id="ffff1234ffff").start()
    assert other.oracle_address() is None


def test_a_writable_dir_whose_parent_the_project_does_not_ship_is_mounted_at_that_parent(project: Path,
                                                                                          tmp_path: Path) -> None:
    """Docker creates a tmpfs mount point's missing parents as root: with ``data/images`` mounted and no ``data/`` in
    the project, its app could not create ``data/snapshots`` (``Permission denied``), its tree writable."""
    lift = docker_mod.lift_unshipped_writable_dirs
    assert lift(spec(writable_dirs=["data/images", "data/snapshots", "uploads"]), project).writable_dirs == [
        "data", "uploads"]
    (project / "data").mkdir()
    assert lift(spec(writable_dirs=["data/images"]), project).writable_dirs == ["data/images"]   # hides nothing
    fake = FakeDocker()
    make(fake, tmp_path).prepare(project, spec(writable_dirs=["cache/sessions"]), run_id="eeee5555eeee").start()
    tmpfs = pairs(fake.find("run")[1], "--tmpfs")
    assert any(t.startswith("/app/cache:") for t in tmpfs) and not any(t.startswith("/app/cache/") for t in tmpfs)


def test_requirements_written_in_utf16_or_with_inner_byte_order_marks_install(tmp_path: Path) -> None:
    # lines appended in UTF-16 by PowerShell from line 13, a whole file in UTF-16, a byte order mark at line 56:
    # "Invalid requirement"
    from pyspector.verify.sandbox.base import LaunchSpec

    app = tmp_path / "app"
    (app / "requirements").mkdir(parents=True)
    (app / "requirements.txt").write_bytes(b"flask==3.0.0\r\n" + "numpy\r\n".encode("utf-16-le")
                                           + b"\xef\xbb\xbfaiohappyeyeballs==2.6.1\n")
    (app / "requirements" / "prod.txt").write_bytes("\ufeff-r base.txt\r\n".encode("utf-16"))
    (app / "plain.txt").write_bytes(b"\xef\xbb\xbfrequests\n")                  # pip reads a leading mark itself
    launch = LaunchSpec(command=["python", "app.py"],
                        requirements_files=["requirements.txt", "requirements/prod.txt", "plain.txt"])
    image_mod.write_launch_files(app, launch)
    assert (app / "requirements.txt").read_text().splitlines() == [
        "flask==3.0.0", "numpy", "aiohappyeyeballs==2.6.1"]
    assert (app / "requirements" / "prod.txt").read_text().splitlines() == ["-r base.txt"]
    assert (app / "plain.txt").read_bytes() == b"\xef\xbb\xbfrequests\n"
