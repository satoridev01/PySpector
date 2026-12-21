"""Local (host process) verification sandbox - ONLY for already-disposable environments.

``LocalSandbox`` copies the project (scrubbed, see ``copytree``) into a temp work dir, optionally
creates a venv and installs dependencies, then runs the server as a child process on loopback next
to an in-process :class:`~pyspector.verify.oracle.server.OracleServer`.  There is **no** isolation
from the host filesystem or network: it refuses to run unless the environment is disposable
(``PYSPECTOR_DISPOSABLE=1`` or ``/.dockerenv``) or ``allow_unsafe=True`` is passed explicitly (tests
only; never exposed through the CLI).

Invariants
----------
* The app process gets a minimal scrubbed environment built from scratch (``PATH``, ``HOME`` = work
  dir, ``LANG``, ``TMPDIR``, ``PYTHONUNBUFFERED``, ``PYTHONDONTWRITEBYTECODE``, ``PYTHONPATH``,
  ``PORT``, the launch env and probe env); the host environment is never inherited, so host secrets
  cannot leak into the repository's code.
* The server runs in its own process group/session; :meth:`LocalRunningApp.stop` kills the whole
  group (TERM, then KILL) and the oracle; :meth:`LocalPreparedApp.cleanup` always removes the temp
  tree.
* The original project tree is never written to.

Python 3.9 compatible; Windows can import the module (POSIX-only calls are guarded).
"""
from __future__ import annotations

import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from pyspector.telemetry import EventLog, NullEventLog
from pyspector.verify.models import RequestSpec
from pyspector.verify.oracle import client as oracle_client
from pyspector.verify.oracle.server import OracleServer
from pyspector.verify.sandbox import base as _base
from pyspector.verify.sandbox.base import (
    CANARY_DIR_ENV,
    HttpResult,
    LaunchSpec,
    PreparedApp,
    RunningApp,
    Sandbox,
    StartError,
    classify_start_failure,
    merge_probe_events,
    parse_jsonl,
    safe_relative,
    substitute_port,
    tail_text,
)
from pyspector.verify.sandbox.copytree import CopyManifest, safe_copy_project
from pyspector.verify.sandbox.limits import ResourceLimits

MAX_READ_BYTES = 4 * 1024 * 1024
_POSIX = os.name == "posix"
_PYTHON_NAMES = re.compile(r"^python(3(\.\d+)?)?(\.exe)?$")


def _bin_dir(venv: Path) -> Path:
    return venv / ("Scripts" if os.name == "nt" else "bin")


def _venv_python(venv: Path) -> Path:
    return _bin_dir(venv) / ("python.exe" if os.name == "nt" else "python")


def scrubbed_env(work: Path, *, path_dirs: List[str], pythonpath: List[str], port: Optional[int] = None,
                 extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Build the minimal environment for repository code (never derived from ``os.environ``)."""
    system_path = os.pathsep.join(["/usr/local/bin", "/usr/bin", "/bin"]) if _POSIX else r"C:\Windows\System32"
    env: Dict[str, str] = {
        "PATH": os.pathsep.join(path_dirs + [system_path]),
        "HOME": str(work),
        "LANG": "C.UTF-8",
        "TMPDIR": str(work / "tmp"),
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": os.pathsep.join(pythonpath),
    }
    if os.name == "nt":  # Windows cannot start processes without these (neither is a secret)
        for key in ("SYSTEMROOT", "COMSPEC", "PATHEXT"):
            if key in os.environ:
                env[key] = os.environ[key]
        env["TEMP"] = env["TMP"] = env["TMPDIR"]
    if port is not None:
        env["PORT"] = str(port)
    env.update(extra or {})
    return env


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


STALE_PREFIXES = ("pyspector-local-", "pyspector-verify-", "pyspector-probe-", "pyspector-docker-")
PID_FILE = "app.pid"


def sweep_stale_workdirs(older_than_s: float = 6 * 3600, tmp_root: Optional[str] = None,
                         now: Optional[float] = None) -> List[str]:
    """Remove ``pyspector-*`` per-run temp dirs (and kill the app they started) left behind by a run that was
    killed without running its cleanup (SIGKILL, power loss).  Only directories with a pyspector prefix,
    owned by the current user and older than ``older_than_s`` are touched; a recorded pid is signalled only
    when its command line still mentions the directory (no pid-reuse accidents)."""
    root = Path(tmp_root or tempfile.gettempdir())
    now = time.time() if now is None else now
    removed: List[str] = []
    try:
        entries = list(root.iterdir())
    except OSError:
        return removed
    uid = os.getuid() if hasattr(os, "getuid") else None
    for entry in entries:
        if not entry.name.startswith(STALE_PREFIXES) or entry.is_symlink() or not entry.is_dir():
            continue
        try:
            st = entry.stat()
        except OSError:
            continue
        if now - st.st_mtime < older_than_s or (uid is not None and st.st_uid != uid):
            continue
        pidfile = entry / PID_FILE
        try:
            pid = int(pidfile.read_text().strip()) if pidfile.is_file() else 0
        except (OSError, ValueError):
            pid = 0
        if pid > 1 and _POSIX:
            try:
                cmd = subprocess.run(["ps", "-o", "command=", "-p", str(pid)], capture_output=True, text=True,
                                     timeout=5).stdout
            except (OSError, subprocess.SubprocessError):
                cmd = ""
            if cmd and (str(entry) in cmd or str(entry.resolve()) in cmd):
                try:
                    os.killpg(pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    pass
        _rmtree(entry)
        removed.append(entry.name)
    return removed


def _kill_group(proc: "subprocess.Popen[bytes]", grace_s: float = 3.0) -> None:
    if proc.poll() is not None and not _POSIX:
        return
    try:
        if _POSIX:
            os.killpg(proc.pid, signal.SIGTERM)
        else:
            proc.terminate()
    except (ProcessLookupError, PermissionError, OSError):
        pass
    deadline = time.monotonic() + grace_s
    while time.monotonic() < deadline and proc.poll() is None:
        time.sleep(0.05)
    try:
        if _POSIX:
            os.killpg(proc.pid, signal.SIGKILL)  # also reaps children that ignored TERM
        elif proc.poll() is None:
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def host_python() -> str:
    """The Python interpreter that runs a project's code on this host: this interpreter, or, in the standalone
    binary (whose ``sys.executable`` is the binary itself, so ``-m venv`` would run PySpector), the system's."""
    if not getattr(sys, "frozen", False) and sys.executable:
        return sys.executable
    return shutil.which("python3") or shutil.which("python") or "python3"


class LocalSandbox(Sandbox):
    kind = "local"

    def __init__(
        self,
        *,
        python: Optional[str] = None,
        install_deps: bool = True,
        allow_unsafe: bool = False,
        work_root: Optional[str] = None,
        install_env: Optional[Dict[str, str]] = None,
    ) -> None:
        """``python``: interpreter for the app (default: this interpreter; with ``install_deps`` it
        creates the venv).  ``install_env``: extra variables for dependency installs only (e.g.
        ``PIP_INDEX_URL``/proxy settings) - the host env is otherwise never forwarded."""
        self.python = python or host_python()
        self.install_deps = install_deps
        self.allow_unsafe = allow_unsafe
        self.work_root = work_root
        self.install_env = dict(install_env or {})

    def prepare(
        self,
        project_root: Path,
        launch: LaunchSpec,
        *,
        probe_dir: Optional[Path] = None,
        probe_env: Optional[Dict[str, str]] = None,
        limits: Optional[ResourceLimits] = None,
        events: Optional[EventLog] = None,
        run_id: Optional[str] = None,
        cancelled: Optional[Callable[[], bool]] = None,
    ) -> "LocalPreparedApp":
        if not (self.allow_unsafe or _base.require_disposable()):
            raise StartError(
                "not-disposable",
                "the local sandbox runs repository code on this host; set PYSPECTOR_DISPOSABLE=1 inside a "
                "disposable VM/container, or use the Docker sandbox",
            )
        limits = limits or ResourceLimits()
        events = events or NullEventLog()
        launch.validate()
        work = Path(tempfile.mkdtemp(prefix="pyspector-local-", dir=self.work_root)).resolve()
        prepared = LocalPreparedApp(self, work, launch, limits, events,
                                    probe_dir=Path(probe_dir).resolve() if probe_dir else None,
                                    probe_env=dict(probe_env or {}),
                                    run_id=run_id or ("%x" % int(time.time() * 1000)))
        try:
            prepared._build(Path(project_root))
        except BaseException:
            prepared.cleanup()
            raise
        return prepared


class LocalPreparedApp(PreparedApp):
    runtime = "local"

    def __init__(self, sandbox: LocalSandbox, work: Path, launch: LaunchSpec, limits: ResourceLimits,
                 events: EventLog, *, probe_dir: Optional[Path], probe_env: Dict[str, str], run_id: str) -> None:
        self.sandbox = sandbox
        self.work = work
        self.app_root = work / "app"
        self.launch = launch
        self.limits = limits
        self.events = events
        self.probe_dir = probe_dir
        self.probe_env = probe_env
        self.run_id = run_id
        self.manifest: Optional[CopyManifest] = None
        self.python_exe = sandbox.python
        self.venv: Optional[Path] = None
        self.timing: Dict[str, float] = {}
        self._running: List[LocalRunningApp] = []

    # -- build -------------------------------------------------------------------------------
    @property
    def workdir(self) -> Path:
        return self.app_root / safe_relative(self.launch.workdir)

    def _path_dirs(self) -> List[str]:
        dirs = []
        if self.venv is not None:
            dirs.append(str(_bin_dir(self.venv)))
        dirs.append(str(Path(self.python_exe).parent))
        return dirs

    def _env(self, port: Optional[int] = None, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        pythonpath: List[str] = []
        if self.probe_dir is not None:
            pythonpath.append(str(self.probe_dir))
        if self.workdir != self.app_root:
            pythonpath.append(str(self.workdir))
        pythonpath.append(str(self.app_root))
        return scrubbed_env(self.work, path_dirs=self._path_dirs(), pythonpath=pythonpath, port=port, extra=extra)

    def _resolve_argv(self, argv: List[str]) -> List[str]:
        head = argv[0]
        if _PYTHON_NAMES.match(head):
            return [self.python_exe] + argv[1:]
        if head in ("pip", "pip3"):
            return [self.python_exe, "-m", "pip"] + argv[1:]
        if self.venv is not None:
            candidate = _bin_dir(self.venv) / head
            if candidate.exists():
                return [str(candidate)] + argv[1:]
        return list(argv)

    def _run_build_step(self, argv: List[str], reason: str, what: str,
                        settings: Optional[Dict[str, str]] = None) -> None:
        env = self._env(extra={"PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_INPUT": "1", **self.sandbox.install_env,
                               **(settings or {})})
        try:
            proc = subprocess.run(self._resolve_argv(argv), cwd=str(self.workdir), env=env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  timeout=self.limits.build_timeout_s, shell=False)
        except subprocess.TimeoutExpired:
            raise StartError(reason, "%s timed out after %ds" % (what, self.limits.build_timeout_s))
        except OSError as exc:
            raise StartError(reason, "%s could not run: %s" % (what, exc))
        if proc.returncode != 0:
            raise StartError(reason, "%s failed (exit %d)\n%s" % (
                what, proc.returncode, tail_text(proc.stdout.decode("utf-8", "replace").strip())))

    def _build(self, project_root: Path) -> None:
        (self.work / "tmp").mkdir()
        (self.work / "canary").mkdir()
        (self.work / "probe-out").mkdir()
        (self.work / "logs").mkdir()
        (self.work / "oracle-state").mkdir()
        started = time.monotonic()
        with self.events.phase("sandbox.copy", run=self.run_id):
            self.manifest = safe_copy_project(project_root, self.app_root, max_mb=self.limits.max_copy_mb)
        for rel, content in self.launch.extra_files.items():
            target = self.app_root / safe_relative(rel)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.timing["copy_s"] = round(time.monotonic() - started, 4)
        started = time.monotonic()
        if self.sandbox.install_deps:
            self.venv = self.work / "venv"
            with self.events.phase("sandbox.venv", run=self.run_id):
                try:
                    proc = subprocess.run([self.sandbox.python, "-m", "venv", str(self.venv)],
                                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                          timeout=self.limits.build_timeout_s, shell=False,
                                          env=scrubbed_env(self.work, path_dirs=[str(Path(self.sandbox.python).parent)],
                                                           pythonpath=[]))
                except (subprocess.TimeoutExpired, OSError) as exc:
                    raise StartError("build-failed", "venv creation failed: %s" % exc)
                if proc.returncode != 0:
                    raise StartError("build-failed", "venv creation failed\n" + proc.stdout.decode("utf-8", "replace")[-1500:])
            self.python_exe = str(_venv_python(self.venv))
            with self.events.phase("sandbox.install", run=self.run_id):
                for req in self.launch.requirements_files:
                    self._run_build_step(["pip", "install", "-r", str(self.app_root / safe_relative(req))],
                                         "dependency-install-failed", "pip install -r %s" % req)
                for argv in self.launch.install_commands:
                    self._run_build_step(argv, "dependency-install-failed", " ".join(argv))
        from pyspector.verify.services import setup_environment

        for argv in self.launch.setup_commands:
            self._run_build_step(argv, "build-failed", " ".join(argv), settings=setup_environment(self.launch))
        self.timing["build_s"] = round(time.monotonic() - started, 4)

    def environment(self) -> Dict[str, str]:
        # public facts only: the host interpreter path would put a username/path into the report
        env = {"runtime": "local"}
        if getattr(self.launch, "fetched", None):
            env["fetched"] = "; ".join(self.launch.fetched)
        if self.python_exe == sys.executable:
            env["python_version"] = "%d.%d.%d" % tuple(sys.version_info[:3])
        return env

    # -- start -------------------------------------------------------------------------------
    def start(self) -> "LocalRunningApp":
        running = LocalRunningApp(self)
        self._running.append(running)
        started = time.monotonic()
        try:
            with self.events.phase("sandbox.start", run=self.run_id):
                running._start()
        except BaseException:
            running.stop()
            raise
        self.timing["start_s"] = round(time.monotonic() - started, 4)
        return running

    def cleanup(self) -> None:
        for running in list(self._running):
            running.stop()
        self._running.clear()
        _rmtree(self.work)


def _rmtree(path: Path) -> None:
    def _onerror(func: Any, p: str, _exc: Any) -> None:
        try:
            os.chmod(p, 0o700)
            func(p)
        except OSError:
            pass

    shutil.rmtree(path, onerror=_onerror)


class LocalRunningApp(RunningApp):
    def __init__(self, prepared: LocalPreparedApp) -> None:
        self.prepared = prepared
        self.launch = prepared.launch
        self.proc: Optional["subprocess.Popen[bytes]"] = None
        self.oracle: Optional[OracleServer] = None
        self.port = 0
        self._log_path = prepared.work / "logs" / "app.log"
        self._log_fh: Optional[Any] = None
        self._stopped = False
        self._probe_out = prepared.work / "probe-out" / "probe-events.jsonl"
        self._lock = threading.Lock()

    # -- views ---------------------------------------------------------------------------------
    @property
    def base_url(self) -> str:
        return "http://127.0.0.1:%d" % self.port

    @property
    def oracle_url(self) -> str:
        return self.oracle.base_url if self.oracle else ""

    @property
    def canary_dir(self) -> str:
        return str(self.prepared.work / "canary")

    # -- lifecycle -----------------------------------------------------------------------------
    def _start(self) -> None:
        p = self.prepared
        launch = self.launch
        self.oracle = OracleServer("127.0.0.1", 0, str(p.work / "oracle-state")).start()
        text_parts = list(launch.command) + list(launch.env.values())
        if any("{port}" in t for t in text_parts) or not _port_is_free(launch.port):
            self.port = _free_port()
        else:
            self.port = launch.port
        self._probe_out.touch()
        extra: Dict[str, str] = {k: str(v).replace("{port}", str(self.port)) for k, v in launch.env.items()}
        probe_env = dict(p.probe_env)
        extra.update(probe_env)
        extra.setdefault("PYSPECTOR_RUN_ID", p.run_id)
        extra["PYSPECTOR_ORACLE_URL"] = self.oracle.base_url
        extra[CANARY_DIR_ENV] = self.canary_dir
        extra["PYSPECTOR_BIND_HOST"] = "127.0.0.1"      # the exploited app must never listen on the LAN
        if p.probe_dir is not None or probe_env:
            extra["PYSPECTOR_PROBE_OUT"] = str(self._probe_out)
            extra["PYSPECTOR_PROBE_URL"] = self.oracle.base_url + "/probe"
            extra["PYSPECTOR_PROBE_ROOT"] = str(p.app_root)       # project root as the app sees it
        env = p._env(port=self.port, extra=extra)
        argv = p._resolve_argv(substitute_port(launch.command, self.port))
        argv = [a.replace("0.0.0.0", "127.0.0.1") if isinstance(a, str) else a for a in argv]
        self._log_fh = open(self._log_path, "wb")
        kwargs: Dict[str, Any] = {}
        if _POSIX:
            kwargs["start_new_session"] = True
        else:  # pragma: no cover - Windows
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        try:
            self.proc = subprocess.Popen(argv, cwd=str(p.workdir), env=env, stdin=subprocess.DEVNULL,
                                         stdout=self._log_fh, stderr=subprocess.STDOUT, shell=False, **kwargs)
        except OSError as exc:
            raise StartError("start-failed", "could not execute %r: %s" % (argv[0], exc))
        try:   # lets sweep_stale_workdirs() find the app of a run that was killed before its cleanup
            (p.work / PID_FILE).write_text(str(self.proc.pid))
        except OSError:
            pass
        timeout = max(1, min(launch.health_timeout_s, p.limits.start_timeout_s))
        url = self.base_url + launch.health_path
        result = oracle_client.wait_health(
            url, timeout, interval_s=0.1, alive=lambda: self.proc is not None and self.proc.poll() is None)
        if not result["ok"]:
            log = self.logs()
            if result.get("exited"):
                code = self.proc.poll() if self.proc else None
                raise StartError(classify_start_failure(log, exited=True),
                                 "process exited (code %s) before becoming healthy\n%s" % (code, tail_text(log.strip())))
            raise StartError(classify_start_failure(log, exited=False),
                             "health check on %s did not pass within %ds (%s)\n%s" % (
                                 launch.health_path, timeout, result.get("detail"), tail_text(log.strip())))

    def is_running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def stop(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
        if self.proc is not None:
            _kill_group(self.proc)
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except OSError:
                pass
        if self.oracle is not None:
            self.oracle.stop()

    # -- traffic -------------------------------------------------------------------------------
    def request(self, spec: RequestSpec) -> HttpResult:
        cap = max(float(spec.timeout_s), 0.1)
        data = oracle_client.perform_request(spec.to_dict(), self.base_url, timeout_s=min(cap, float(self.prepared.limits.request_timeout_s)))
        return HttpResult.from_client_dict(data)

    def logs(self, max_bytes: int = 256 * 1024) -> str:
        try:
            if self._log_fh is not None:
                self._log_fh.flush()
            size = self._log_path.stat().st_size
            with open(self._log_path, "rb") as fh:
                if size > max_bytes:
                    fh.seek(size - max_bytes)
                return fh.read().decode("utf-8", "replace")
        except OSError:
            return ""

    def probe_events(self) -> List[Dict[str, Any]]:
        try:
            from_file = parse_jsonl(self._probe_out.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            from_file = []
        from_oracle = self.oracle.events() if self.oracle else []
        return merge_probe_events(from_file, from_oracle)

    # -- files / oracle ------------------------------------------------------------------------
    def _abs(self, path: str) -> str:
        return path if os.path.isabs(path) else str(self.prepared.app_root / path)

    def file_exists(self, path: str) -> bool:
        return os.path.lexists(self._abs(path))

    def read_file(self, path: str) -> Optional[bytes]:
        try:
            with open(self._abs(path), "rb") as fh:
                return fh.read(MAX_READ_BYTES)
        except OSError:
            return None

    def oracle_hits(self, token: Optional[str] = None) -> List[Dict[str, Any]]:
        return self.oracle.hits(token) if self.oracle else []

    def oracle_put(self, name: str, value: str) -> None:
        if self.oracle is None or not self.oracle.put_canary(name, value):
            raise ValueError("oracle rejected canary %r" % (name,))

    def oracle_get(self, name: str) -> Optional[str]:
        return self.oracle.get_canary(name) if self.oracle else None

    def oracle_clear(self) -> None:
        if self.oracle:
            self.oracle.clear_hits()
