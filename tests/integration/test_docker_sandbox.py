"""Real-Docker integration test for DockerSandbox (skips cleanly without Docker / the python base image).

Creates only ``pyspector-*`` resources and removes every one of them (containers, network, probe
image, and the project/oracle images when this test created them).  Never prunes anything.
"""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Iterator, List

import pytest

from pyspector.verify.models import RequestSpec
from pyspector.verify.sandbox import DockerSandbox, LaunchSpec, ResourceLimits
from pyspector.verify.sandbox.network import DockerCLI, docker_available

BASE_IMAGE = "python:3.12-slim"
CLI = DockerCLI()


def _docker_ok() -> bool:
    try:
        return docker_available(CLI) and CLI.run(["image", "inspect", BASE_IMAGE], timeout=30, check=False).returncode == 0
    except Exception:  # pragma: no cover - any CLI trouble means "no docker"
        return False


pytestmark = pytest.mark.skipif(not _docker_ok(), reason="Docker daemon or %s not available" % BASE_IMAGE)

APP = r'''
import json, os, socket, sys, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

def try_connect(host, port, timeout=3):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError as exc:
        return False

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        sys.stderr.write("req %s\n" % self.path); sys.stderr.flush()
    def _send(self, obj, status=200):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        u = urlsplit(self.path); q = parse_qs(u.query)
        if u.path == "/internet":
            return self._send({"ip": try_connect("1.1.1.1", 443), "dns": try_connect("example.com", 443)})
        if u.path == "/host":
            return self._send({"host_docker_internal": try_connect("host.docker.internal", 80),
                               "gateway_guess": try_connect("192.168.65.254", 80)})
        if u.path == "/oracle":
            body = urllib.request.urlopen(os.environ["PYSPECTOR_ORACLE_URL"] + "/cb/" + q["token"][0], timeout=5).read()
            return self._send({"oracle": body.decode(), "port9000": try_connect("oracle", 9000)})
        if u.path == "/write":
            with open(os.path.join(os.environ["PYSPECTOR_CANARY_DIR"], q["name"][0]), "w") as fh:
                fh.write(q["data"][0])
            return self._send({"ok": True})
        if u.path == "/probe":
            with open(os.environ["PYSPECTOR_PROBE_OUT"], "a") as fh:
                fh.write(json.dumps({"sink_id": "s1", "n": 1, "plan": open(os.environ["PYSPECTOR_PROBE_PLAN"]).read()}) + "\n")
            return self._send({"ok": True})
        if u.path == "/ro":
            res = {}
            for p in ("/app/x.txt", "/etc/x.txt", "/usr/x.txt"):
                try:
                    open(p, "w").write("x"); res[p] = True
                except OSError:
                    res[p] = False
            return self._send(res)
        if u.path == "/id":
            status = open("/proc/self/status").read()
            fields = dict(l.split(":\t", 1) for l in status.splitlines() if ":\t" in l)
            return self._send({"uid": os.getuid(), "gid": os.getgid(), "cap_eff": fields["CapEff"].strip(),
                               "no_new_privs": fields["NoNewPrivs"].strip(), "env": dict(os.environ),
                               "probe_on_path": "/pyspector-probe" in sys.path})
        return self._send({"path": self.path})

print("integration app up", flush=True)
ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), H).serve_forever()
'''

SECRET = "PYSPECTOR_TEST_HOST_SECRET_%s" % uuid.uuid4().hex[:8]


def _images_with_prefix() -> List[str]:
    out = CLI.run(["image", "ls", "--format", "{{.Repository}}:{{.Tag}}"], timeout=30).out.split()
    return [i for i in out if i.startswith(("pyspector-verify:", "pyspector-oracle:", "pyspector-probe:"))]


def _leftovers(run_id: str) -> Dict[str, List[str]]:
    flt = "label=pyspector.run=%s" % run_id
    return {
        "containers": CLI.run(["ps", "-a", "--filter", flt, "--format", "{{.Names}}"], timeout=30).out.split(),
        "networks": CLI.run(["network", "ls", "--filter", flt, "--format", "{{.Name}}"], timeout=30).out.split(),
        "probe_images": [i for i in _images_with_prefix() if i == "pyspector-probe:%s" % run_id],
    }


@pytest.fixture(scope="module")
def stack(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Dict[str, Any]]:
    mp = pytest.MonkeyPatch()
    mp.setenv("PYSPECTOR_TEST_SECRET_NAME", SECRET)           # a host env var that must never reach containers
    mp.setenv(SECRET, "host-secret-value-123")
    tmp = tmp_path_factory.mktemp("docker-sbx")
    project = tmp / "project"
    project.mkdir()
    (project / "srv.py").write_text(APP)
    (project / ".env").write_text("DB_PASSWORD=hunter2")
    probe = tmp / "probe"
    probe.mkdir()
    (probe / "plan.json").write_text('{"plan": "ok"}')
    run_id = "it" + uuid.uuid4().hex[:8]
    pre_existing = set(_images_with_prefix())
    sandbox = DockerSandbox(work_root=str(tmp))
    launch = LaunchSpec(command=["python", "srv.py", "{port}"], port=8000, health_path="/", health_timeout_s=60,
                        python_version="3.12")
    probe_env = {"PYSPECTOR_PROBE_PLAN": str(probe / "plan.json"), "PYSPECTOR_RUN_ID": "run-%s" % run_id}
    limits = ResourceLimits(cpus=1.0, memory_mb=512, pids=128, start_timeout_s=60)
    prepared = None
    app = None
    t0 = time.perf_counter()
    try:
        prepared = sandbox.prepare(project, launch, probe_dir=probe, probe_env=probe_env, limits=limits, run_id=run_id)
        t_prepare = time.perf_counter() - t0
        t1 = time.perf_counter()
        app = prepared.start()
        t_start = time.perf_counter() - t1
        yield {"app": app, "prepared": prepared, "run_id": run_id, "tmp": tmp, "timing": {"prepare_s": t_prepare, "start_s": t_start},
               "project": project}
    finally:
        if app is not None:
            app.stop()
        if prepared is not None:
            created = [t for t in (prepared.image.tag if prepared.image else None,
                                   prepared.oracle_image.tag if prepared.oracle_image else None) if t]
            prepared.cleanup()
            for tag in created:
                if tag not in pre_existing:              # only remove images this test created
                    CLI.run(["rmi", tag], timeout=60, check=False)
        mp.undo()


def inspect(name: str) -> Dict[str, Any]:
    return json.loads(CLI.run(["inspect", name], timeout=30).out)[0]


def get(stack: Dict[str, Any], path: str, **kw: Any) -> Any:
    return stack["app"].request(RequestSpec(path=path, **kw))


def test_app_reachable_only_through_driver_and_latency(stack: Dict[str, Any], record_property: Any) -> None:
    app = stack["app"]
    info = inspect("pyspector-app-%s" % stack["run_id"])
    assert info["NetworkSettings"]["Ports"] in ({}, None) or all(v is None for v in info["NetworkSettings"]["Ports"].values())
    assert not info["HostConfig"].get("PortBindings")
    nets = info["NetworkSettings"]["Networks"]
    assert list(nets) == ["pyspector-net-%s" % stack["run_id"]]
    assert "app" in nets[list(nets)[0]]["Aliases"]
    # the internal network has no route out of Docker
    net = json.loads(CLI.run(["network", "inspect", "pyspector-net-%s" % stack["run_id"]], timeout=30).out)[0]
    assert net["Internal"] is True and net["Labels"]["pyspector.run"] == stack["run_id"]
    # nothing is published (above) and the network is internal; whether the host itself reaches the container IP is
    # the Docker host's own matter: a Linux host does (the bridge is one of its interfaces), Docker Desktop's VM not
    res = get(stack, "/hello")
    assert res.status == 200 and res.json()["path"] == "/hello" and app.base_url == "http://app:8000"
    samples: List[float] = []
    for _ in range(8):
        t = time.perf_counter()
        assert get(stack, "/x").status == 200
        samples.append(time.perf_counter() - t)
    samples.sort()
    p50, worst = samples[len(samples) // 2], samples[-1]
    print("\n[docker latency] request via docker exec: p50=%.0f ms max=%.0f ms; prepare=%.1fs start=%.1fs"
          % (p50 * 1000, worst * 1000, stack["timing"]["prepare_s"], stack["timing"]["start_s"]))
    record_property("request_latency_p50_ms", round(p50 * 1000))
    assert worst < 5.0
    assert "integration app up" in app.logs()


def test_app_has_no_internet_or_host_access(stack: Dict[str, Any]) -> None:
    assert get(stack, "/internet", timeout_s=20).json() == {"ip": False, "dns": False}
    assert get(stack, "/host", timeout_s=20).json() == {"host_docker_internal": False, "gateway_guess": False}


def test_app_can_reach_oracle_and_oracle_records_hits(stack: Dict[str, Any]) -> None:
    app = stack["app"]
    assert app.oracle_url == "http://oracle:9000"
    out = get(stack, "/oracle", query={"token": ["tok-integration"]}).json()
    assert out == {"oracle": "ok", "port9000": True}
    hits = app.oracle_hits("tok-integration")
    assert len(hits) == 1 and hits[0]["path"] == "/cb/tok-integration" and hits[0]["method"] == "GET"
    app.oracle_clear()
    assert app.oracle_hits() == []
    app.oracle_put("note", "hello")
    assert app.oracle_get("note") == "hello" and app.oracle_get("absent") is None


def test_hardening_in_docker_inspect(stack: Dict[str, Any]) -> None:
    rid = stack["run_id"]
    for name in ("pyspector-app-%s" % rid, "pyspector-oracle-%s" % rid):
        info = inspect(name)
        hc = info["HostConfig"]
        assert hc["CapDrop"] == ["ALL"] and not hc.get("CapAdd")
        assert hc["ReadonlyRootfs"] is True
        assert any(o.startswith("no-new-privileges") for o in hc["SecurityOpt"])
        assert hc["Privileged"] is False
        assert not hc.get("Binds")
        assert hc["PidsLimit"] and hc["Memory"] > 0
        assert not any("docker.sock" in json.dumps(m) for m in info["Mounts"]) and "docker.sock" not in json.dumps(info["Config"])
        assert all(m["Type"] == "tmpfs" for m in info["Mounts"]), info["Mounts"]
        assert info["Config"]["Labels"]["pyspector.run"] == rid
        assert hc["NetworkMode"] == "pyspector-net-%s" % rid
    app = inspect("pyspector-app-%s" % rid)
    hc = app["HostConfig"]
    assert hc["Memory"] == 512 * 1024 * 1024 and hc["MemorySwap"] == 512 * 1024 * 1024
    assert hc["PidsLimit"] == 128 and hc["NanoCpus"] == 1_000_000_000
    assert app["Config"]["User"] == "10001:10001"
    env = app["Config"]["Env"]
    assert not any(SECRET in e or "host-secret-value-123" in e for e in env)
    assert not any(e.startswith(("HOME=/Users", "USER=", "SSH_AUTH_SOCK")) for e in env)


def test_runtime_is_nonroot_capless_readonly_and_env_scrubbed(stack: Dict[str, Any]) -> None:
    ident = get(stack, "/id").json()
    assert ident["uid"] == 10001 and ident["gid"] == 10001
    assert int(ident["cap_eff"], 16) == 0 and ident["no_new_privs"] == "1"
    assert SECRET not in ident["env"] and "host-secret-value-123" not in json.dumps(ident["env"])
    assert ident["env"]["PYSPECTOR_CANARY_DIR"] == "/pyspector-canary" and ident["probe_on_path"] is True
    assert get(stack, "/ro").json() == {"/app/x.txt": False, "/etc/x.txt": False, "/usr/x.txt": False}


def test_canary_files_and_secret_scrubbing(stack: Dict[str, Any]) -> None:
    app = stack["app"]
    assert app.canary_dir == "/pyspector-canary" and not app.file_exists("/pyspector-canary/marker")
    assert get(stack, "/write", query={"name": ["marker"], "data": ["CANARY-42"]}).status == 200
    assert app.file_exists("/pyspector-canary/marker") and app.read_canary("marker") == b"CANARY-42"
    assert app.read_file("/pyspector-canary/none") is None
    assert app.file_exists("srv.py") and not app.file_exists(".env")       # .env scrubbed from the image


def test_probe_events_and_baked_probe_dir(stack: Dict[str, Any]) -> None:
    app = stack["app"]
    assert app.probe_events() == []
    assert get(stack, "/probe").status == 200
    events = app.probe_events()
    assert len(events) == 1 and events[0]["sink_id"] == "s1" and json.loads(events[0]["plan"]) == {"plan": "ok"}  # plan.json remapped + readable
    info = inspect("pyspector-app-%s" % stack["run_id"])
    assert info["Config"]["Image"] == "pyspector-probe:%s" % stack["run_id"]            # baked in, not bind-mounted


def test_resources_are_gone_after_stop(stack: Dict[str, Any]) -> None:
    # runs last (definition order): stop the shared app and check nothing is left behind
    rid = stack["run_id"]
    before = _leftovers(rid)
    assert before["containers"] and before["networks"] and before["probe_images"]
    stack["app"].stop()
    after = _leftovers(rid)
    assert after["containers"] == [] and after["networks"] == []
    assert not stack["app"].is_running()
    stack["prepared"].cleanup()
    assert _leftovers(rid) == {"containers": [], "networks": [], "probe_images": []}
    assert not stack["prepared"].work.exists()


def test_crashing_app_is_start_failed_and_cleans_up(tmp_path: Path) -> None:
    from pyspector.verify.sandbox import StartError

    project = tmp_path / "crash"
    project.mkdir()
    (project / "srv.py").write_text("import sys\nprint('CRASH-MARKER psycopg2.OperationalError: could not connect to server', flush=True)\nsys.exit(3)\n")
    run_id = "cr" + uuid.uuid4().hex[:8]
    pre_existing = set(_images_with_prefix())
    sandbox = DockerSandbox(work_root=str(tmp_path))
    prepared = sandbox.prepare(project, LaunchSpec(command=["python", "srv.py"], health_timeout_s=30), run_id=run_id)
    created = [prepared.image.tag, prepared.oracle_image.tag]
    try:
        with pytest.raises(StartError) as exc:
            prepared.start()
        assert exc.value.reason == "needs-external-database" and "CRASH-MARKER" in exc.value.detail
        assert _leftovers(run_id) == {"containers": [], "networks": [], "probe_images": []}
    finally:
        prepared.cleanup()
        for tag in created:
            if tag not in pre_existing:
                CLI.run(["rmi", tag], timeout=60, check=False)


def test_dependency_install_failure_is_classified(tmp_path: Path) -> None:
    from pyspector.verify.sandbox import StartError

    project = tmp_path / "baddeps"
    project.mkdir()
    (project / "srv.py").write_text("print('x')\n")
    (project / "requirements.txt").write_text("pyspector-this-package-does-not-exist-xyz==9.9.9\n")
    sandbox = DockerSandbox(work_root=str(tmp_path))
    before = set(_images_with_prefix())
    with pytest.raises(StartError) as exc:
        sandbox.prepare(project, LaunchSpec(command=["python", "srv.py"], requirements_files=["requirements.txt"]),
                        limits=ResourceLimits(build_timeout_s=240))
    assert exc.value.reason == "dependency-install-failed"
    for tag in set(_images_with_prefix()) - before:
        CLI.run(["rmi", tag], timeout=60, check=False)
