"""Docker verification sandbox: the default isolation boundary for untrusted repository code.

Flow: scrubbed project copy -> per-project image (cached) -> per run an ``--internal`` network
``pyspector-net-<run>`` holding an *oracle* container (alias ``oracle``) and the *app* container
(alias ``app``).  The host never talks to the app: HTTP requests are executed by
``docker exec <oracle> python /oracle/client.py request ...`` from inside the network.

Hardening applied to the app container (asserted by tests): ``--read-only`` root filesystem with
tmpfs for ``/tmp``, the canary dir and the probe output dir (plus a per-container volume copied from
each ``seeded_dirs`` entry, removed with the container); ``--cap-drop ALL``;
``--security-opt no-new-privileges``; ``--pids-limit``/``--memory``/``--memory-swap``/``--cpus``;
``--user 10001:10001``; ``--init``; a minimal explicit environment (never the host environment);
no published ports, no host mounts (the project and the probe runtime are baked into images), no
Docker socket.  Runtime offline-ness is guaranteed by the ``--internal`` network; image *builds*
need network access (dependency installs only).

Invariants
----------
* All docker calls are argv lists through :class:`DockerCLI` (no shell, timeouts everywhere).
* Resources are named ``pyspector-<kind>-<run>`` and labelled ``pyspector.run=<run>``;
  :meth:`DockerRunningApp.stop` removes containers and the network in ``finally`` semantics;
  :func:`cleanup_stale` only touches resources with both the name prefix and the run label.
* Infrastructure problems surface as :class:`StartError`; request-level problems as
  ``HttpResult.error``.

Python 3.9 compatible, standard library only.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from pyspector.telemetry import EventLog, NullEventLog
from pyspector.verify import callbacks
from pyspector.verify.models import RequestSpec
from pyspector.verify.sandbox.base import (
    CANARY_DIR_ENV,
    mountable,
    safe_hidden_dir,
    safe_scratch_dir,
    HttpResult,
    LaunchSpec,
    PreparedApp,
    RunningApp,
    Sandbox,
    StartError,
    VerificationCancelled,
    classify_start_failure,
    merge_probe_events,
    parse_jsonl,
    remap_probe_env,
    safe_relative,
    substitute_port,
    tail_text,
)
from pyspector.verify.sandbox.copytree import CopyManifest, safe_copy_project
from pyspector.verify.sandbox.image import (
    APP_UID,
    BUILD_PROBE_CONTEXT,
    PROBE_DIR_IN_IMAGE,
    ImageInfo,
    build_image,
    build_probe_image,
    build_slot,
    ensure_oracle_image,
    ensure_project_image,
    image_exists,
    image_lock,
    note_work_image,
    runtime_base_image,
    base_image_digest,
    remove_probe_image,
    seeded_dirs,
    write_launch_files,
)
from pyspector.verify.sandbox.limits import ResourceLimits
from pyspector.verify.sandbox.network import (
    NETWORK_PREFIX,
    RUN_LABEL,
    CliResult,
    DockerCLI,
    DockerError,
    create_internal_network,
    docker_available,
    label_args,
    new_run_id,
    remove_network,
    resource_name,
)

ORACLE_PORT = 9000
#: A public-looking name the oracle also answers to inside the isolated network (JSSpector's DNS-rebinding control):
#: an SSRF fix that judges how a host is written, rather than the addresses it resolves to, lets it through.  The
#: name is resolved only by the network's own DNS; nothing leaves the ``--internal`` network.
ORACLE_REBIND_HOST = "rebind.callback.satori.ci"
CANARY_DIR = "/pyspector-canary"
OUT_DIR = "/pyspector-out"
PROBE_OUT_FILE = OUT_DIR + "/probe-events.jsonl"
PROBE_CANARIES_FILE = OUT_DIR + "/probe-canaries.json"     # live canary overlay (the baked plan.json is read-only)
MAX_READ_BYTES = 4 * 1024 * 1024
_LOG_OPTS = ["--log-driver", "json-file", "--log-opt", "max-size=5m", "--log-opt", "max-file=1"]




def _tmpfs(path: str, size_mb: int, *, owned: bool, mode: str = "1777") -> List[str]:
    opts = "rw,nosuid,nodev,size=%dm,mode=%s" % (size_mb, mode)
    if owned:
        opts += ",uid=%d,gid=%d" % (APP_UID, APP_UID)
    return ["--tmpfs", "%s:%s" % (path, opts)]


# --------------------------------------------------------------------------------------------
# Pure argv builders (unit-tested with a mocked docker runner)
# --------------------------------------------------------------------------------------------

def oracle_run_args(run_id: str, network: str, image: str, callback_host: Optional[str] = None) -> List[str]:
    """``docker run`` of the oracle container: ``oracle`` on the run's network, the registered Satori callback
    host too when there is one (``pyspector.verify.callbacks``), so payloads can name that public host, and the
    rebinding name the fix proof's SSRF variant names (:data:`ORACLE_REBIND_HOST`)."""
    aliases = ["--network-alias", "oracle"] + (["--network-alias", callback_host] if callback_host else [])
    aliases += ["--network-alias", ORACLE_REBIND_HOST]
    return (
        ["run", "-d", "--name", resource_name("oracle", run_id)]
        + label_args("oracle", run_id)
        + ["--network", network] + aliases + ["--read-only"]
        + _tmpfs("/state", 64, owned=True)
        + _tmpfs("/tmp", 16, owned=False)
        + ["--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           "--pids-limit", "128", "--memory", "256m", "--memory-swap", "256m", "--cpus", "0.5",
           "--user", "%d:%d" % (APP_UID, APP_UID)]
        + _LOG_OPTS
        + [image, "python", "/oracle/server.py", "--host", "0.0.0.0", "--port", str(ORACLE_PORT),
           "--state-dir", "/state"]
    )


SERVICE_REPO = "pyspector-svc"
#: Postgres in the sandbox also speaks TLS, with a self-signed certificate baked into its image: an app that connects
#: with ``sslmode=require`` (the settings of a hosted database) is refused otherwise - "server does not support SSL,
#: but SSL was required" (46 repositories of run43-30d).  Plain connections are unaffected.
POSTGRES_TLS_DIR = "/etc/pyspector-ssl"
POSTGRES_TLS_BUILD = ("(command -v openssl >/dev/null || apk add --no-cache openssl >/dev/null) && mkdir -p %(d)s && "
                      "openssl req -new -x509 -days 3650 -nodes -subj /CN=postgres -keyout %(d)s/server.key "
                      "-out %(d)s/server.crt 2>/dev/null && chown -R postgres:postgres %(d)s && "
                      "chmod 600 %(d)s/server.key" % {"d": POSTGRES_TLS_DIR})
POSTGRES_TLS_COMMAND = ["postgres", "-c", "ssl=on", "-c", "ssl_cert_file=%s/server.crt" % POSTGRES_TLS_DIR,
                        "-c", "ssl_key_file=%s/server.key" % POSTGRES_TLS_DIR]
#: Linux capabilities the official database entrypoints need (chown the data dir, drop to their own user).  redis 8
#: drops to its user with ``setpriv --bounding-set=-all``, which needs SETPCAP (one of Docker's default
#: capabilities); the server then runs with no effective capability at all.
_SERVICE_CAPS = ("CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE", "FOWNER", "SETPCAP")
_WAIT_TCP = ("import socket, sys, time\n"
             "host, port, deadline = sys.argv[1], int(sys.argv[2]), time.time() + float(sys.argv[3])\n"
             "while time.time() < deadline:\n"
             "    try:\n"
             "        socket.create_connection((host, port), 2).close(); sys.exit(0)\n"
             "    except OSError:\n"
             "        time.sleep(0.5)\n"
             "sys.exit(1)\n")


def service_name(run_id: str, index: int) -> str:
    return resource_name("svc" + "abcdefghij"[index % 10], run_id)


def service_run_args(run_id: str, network: str, image: str, spec: Any, index: int) -> List[str]:
    """A backing service (an official database image) on the sandbox network: its data on a tmpfs, the
    project's own environment, the aliases the app's configuration uses; capped and without new privileges."""
    args = (["run", "-d", "--name", service_name(run_id, index)] + label_args("svc", run_id)
            + ["--network", network])
    for alias in spec.aliases:
        if re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$", alias):
            args += ["--network-alias", alias]
    args += ["--tmpfs", "%s:rw,size=1024m" % spec.data_dir(), "--tmpfs", "/tmp:rw,nosuid,size=64m",
             "--cap-drop", "ALL"]
    for cap in _SERVICE_CAPS:
        args += ["--cap-add", cap]
    args += ["--security-opt", "no-new-privileges", "--pids-limit", "512", "--memory", "768m",
             "--memory-swap", "768m", "--cpus", "1"] + _LOG_OPTS
    for key in sorted(spec.env):
        args += ["-e", "%s=%s" % (key, spec.env[key])]
    return args + [image] + (list(POSTGRES_TLS_COMMAND) if postgres_tls(spec) else [])


def postgres_tls(spec: Any) -> bool:
    """Whether a service is a Postgres that also speaks TLS (its certificate baked into a derived image): every one but a
    service whose runtime declares a connection without TLS (``ServiceSpec.tls``)."""
    return getattr(spec, "kind", "") == "postgres" and bool(getattr(spec, "tls", True))


def app_environment(launch: LaunchSpec, run_id: str, probe_env: Dict[str, str], have_probe: bool) -> Dict[str, str]:
    """The complete, explicit environment of the app container (nothing is inherited)."""
    workdir = safe_relative(launch.workdir)
    pythonpath = ["/app"] + (["/app/" + workdir] if workdir != "." else [])
    if have_probe:
        pythonpath.insert(0, PROBE_DIR_IN_IMAGE)
    env: Dict[str, str] = {
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "LANG": "C.UTF-8",
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": ":".join(pythonpath),
        "PORT": str(launch.port),
        "PYSPECTOR_RUN_ID": run_id,
        "PYSPECTOR_ORACLE_URL": "http://oracle:%d" % ORACLE_PORT,
        CANARY_DIR_ENV: CANARY_DIR,
    }
    for key, value in launch.env.items():
        value = str(value).replace("{port}", str(launch.port))
        if key == "PYTHONPATH":
            # the app's own entries join ours (the probe and /app must stay importable), they never replace them
            value = ":".join([p for p in value.split(":") if p] + [p for p in pythonpath if p not in value.split(":")])
        env[str(key)] = value
    for key, value in probe_env.items():
        env[str(key)] = str(value)
    if have_probe or probe_env:
        env["PYSPECTOR_PROBE_OUT"] = PROBE_OUT_FILE
        env["PYSPECTOR_PROBE_CANARIES"] = PROBE_CANARIES_FILE
        env["PYSPECTOR_PROBE_URL"] = "http://oracle:%d/probe" % ORACLE_PORT
        env["PYSPECTOR_PROBE_ROOT"] = "/app"                     # project root as the app sees it
    return env


def lift_unshipped_writable_dirs(launch: LaunchSpec, project_root: Path) -> LaunchSpec:
    """``launch`` with each writable directory whose ancestor the project does not ship mounted at that top-most
    unshipped ancestor (``data/images`` without ``data/``: ``data``).  Docker creates a mount point's missing
    parents as root, so the app could create nothing beside it (one app, its whole tree writable, stopped on
    ``PermissionError: [Errno 13] Permission denied: 'data/snapshots'``); an unshipped ancestor hides nothing."""
    lifted: List[str] = []
    for entry in launch.writable_dirs:
        try:
            rel = safe_relative(entry)
        except ValueError:
            continue
        parts = [p for p in rel.split("/") if p]
        top = rel
        for depth in range(1, len(parts)):
            ancestor = "/".join(parts[:depth])
            if not (Path(project_root) / ancestor).exists():
                top = ancestor
                break
        if top not in lifted:
            lifted.append(top)
    final = [d for d in lifted if not any(d != other and d.startswith(other + "/") for other in lifted)]
    if final == list(launch.writable_dirs):
        return launch
    from dataclasses import replace as _replace
    return _replace(launch, writable_dirs=final)


def app_run_args(run_id: str, network: str, image: str, launch: LaunchSpec, env: Dict[str, str],
                 limits: ResourceLimits) -> List[str]:
    workdir = safe_relative(launch.workdir)
    args = (
        ["run", "-d", "--name", resource_name("app", run_id)]
        + label_args("app", run_id)
        + ["--network", network, "--network-alias", "app", "--read-only"]
        + _tmpfs("/tmp", 128, owned=False)
        + _tmpfs(CANARY_DIR, 32, owned=True)
        + _tmpfs(OUT_DIR, 64, owned=True)
    )
    for rel in seeded_dirs(launch):
        # an anonymous volume starts as a copy of the image directory (owned by the app user) and is
        # removed with the container (``rm --volumes``): writable, per run, nothing shadowed
        args += ["--mount", "type=volume,dst=/app" + ("" if rel == "." else "/" + rel)]
    for d in launch.writable_dirs:
        rel = safe_relative(d)
        if not mountable(rel):                 # ':' would end the --tmpfs path; never mount a malformed name
            continue
        args += _tmpfs("/app/" + rel if rel != "." else "/app", 64, owned=True, mode="0777")
    for path in launch.scratch_dirs:
        try:
            args += _tmpfs(safe_scratch_dir(path), 64, owned=True, mode="0777")
        except ValueError:
            continue
    for path in getattr(launch, "hidden_dirs", None) or []:
        # an empty read-only tmpfs: what the image holds there is gone for the app, nothing is added
        try:
            args += ["--tmpfs", "%s:ro,nosuid,nodev,noexec,size=1m,mode=0555" % safe_hidden_dir(path)]
        except ValueError:
            continue
    args += [
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", str(int(limits.pids)),
        "--memory", "%dm" % int(limits.memory_mb),
        "--memory-swap", "%dm" % int(limits.memory_mb),
        "--cpus", "%g" % float(limits.cpus),
        "--user", "%d:%d" % (APP_UID, APP_UID),
        "--init",
        "--workdir", "/app" + ("" if workdir == "." else "/" + workdir),
    ]
    args += _LOG_OPTS
    for key in sorted(env):
        args += ["-e", "%s=%s" % (key, env[key])]
    args.append(image)
    args += substitute_port(launch.command, launch.port)
    return args


# --------------------------------------------------------------------------------------------
# Sandbox
# --------------------------------------------------------------------------------------------

class DockerSandbox(Sandbox):
    kind = "docker"

    def __init__(self, cli: Optional[DockerCLI] = None, *, work_root: Optional[str] = None) -> None:
        self.cli = cli or DockerCLI()
        self.work_root = work_root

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
    ) -> "DockerPreparedApp":
        limits = limits or ResourceLimits()
        events = events or NullEventLog()
        launch = lift_unshipped_writable_dirs(launch, Path(project_root))
        launch.validate()
        if not docker_available(self.cli, cancelled=cancelled):
            raise StartError("docker-unavailable", "no Docker daemon reachable")
        run_id = run_id or new_run_id()
        work = Path(tempfile.mkdtemp(prefix="pyspector-docker-", dir=self.work_root))
        prepared = DockerPreparedApp(self.cli, run_id, work, Path(project_root), launch, limits, events,
                                     probe_dir=Path(probe_dir) if probe_dir else None,
                                     probe_env=dict(probe_env or {}), cancelled=cancelled)
        try:
            prepared._build()
        except BaseException:
            prepared.cleanup()
            raise
        return prepared


class DockerPreparedApp(PreparedApp):
    runtime = "docker"

    def __init__(self, cli: DockerCLI, run_id: str, work: Path, project_root: Path, launch: LaunchSpec,
                 limits: ResourceLimits, events: EventLog, *, probe_dir: Optional[Path],
                 probe_env: Dict[str, str], cancelled: Optional[Callable[[], bool]]) -> None:
        self.cli = cli
        self._project_root = Path(project_root)
        self.run_id = run_id
        self.work = work
        self.launch = launch
        self.limits = limits
        self.events = events
        self.probe_dir = probe_dir
        self.probe_env = probe_env
        self.cancelled = cancelled
        self.manifest: Optional[CopyManifest] = None
        self.image: Optional[ImageInfo] = None
        self.oracle_image: Optional[ImageInfo] = None
        self.probe_image: Optional[str] = None
        self.service_images: List[str] = []
        self.timing: Dict[str, float] = {}
        self._running: List[DockerRunningApp] = []
        self._starts = 0
        self._base_digest: Optional[str] = None

    # -- prepare -----------------------------------------------------------------------------
    def _build(self) -> None:
        context = self.work / "context"
        started = time.monotonic()
        with self.events.phase("sandbox.copy", run=self.run_id):
            self.manifest = safe_copy_project(self._project_root, context / "app", max_mb=self.limits.max_copy_mb)
        write_launch_files(context / "app", self.launch)
        runtime = self.probe_dir / "pyspector_probe.py" if self.probe_dir is not None else None
        if self.launch.setup_commands and runtime is not None and runtime.is_file():
            (context / BUILD_PROBE_CONTEXT).mkdir(parents=True, exist_ok=True)
            shutil.copyfile(runtime, context / BUILD_PROBE_CONTEXT / "pyspector_probe.py")
        self.timing["copy_s"] = round(time.monotonic() - started, 4)
        started = time.monotonic()
        self.image = ensure_project_image(self.cli, context, self.launch, self.limits, self.run_id, self.events,
                                          self.cancelled)
        self._base_digest = None
        self.oracle_image = ensure_oracle_image(self.cli, self.limits, self.run_id, self.work, self.events,
                                                self.cancelled)
        if self.probe_dir is not None:
            self.probe_image = build_probe_image(self.cli, self.image.tag, self.probe_dir, self.run_id,
                                                 self.limits, self.work, self.events, self.cancelled)
        self.service_images = [self._service_image(i, spec) for i, spec in enumerate(self.launch.services)]
        self.timing["build_s"] = round(time.monotonic() - started, 4)
        shutil.rmtree(context, ignore_errors=True)  # the image holds the copy now

    def _service_image(self, index: int, spec: Any) -> str:
        """The image to run for a backing service: the official image (pulled now, while the build has network
        access), or a derived one that bakes the project's init scripts in (no host mount) and, for Postgres, a
        self-signed TLS certificate."""
        with image_lock(spec.image, cancelled=self.cancelled):
            if not image_exists(self.cli, spec.image, self.cancelled):
                with build_slot(events=self.events, kind="service-pull", cancelled=self.cancelled):
                    res = self.cli.run(["pull", "--quiet", spec.image], timeout=900, check=False,
                                       cancelled=self.cancelled)
                if res.returncode != 0:
                    raise StartError("start-failed", "cannot pull service image %s: %s" % (
                        spec.image, res.err.strip()[-300:]))
        tls = postgres_tls(spec)
        objects = getattr(spec, "kind", "") == "postgres" and bool(getattr(spec, "roles", None)
                                                                   or getattr(spec, "databases", None))
        if not spec.files and not tls and not objects:
            return spec.image
        context = self.work / ("svc%d" % index)
        context.mkdir(parents=True, exist_ok=True)
        lines = ["FROM %s" % spec.image]
        digest = hashlib.sha256(spec.image.encode("utf-8"))
        if tls:
            lines += ["USER root", "RUN " + POSTGRES_TLS_BUILD]
            digest.update(b"\0tls\0" + POSTGRES_TLS_BUILD.encode("utf-8"))
        for n, (dest, rel) in enumerate(sorted(spec.files.items())):
            source = self._project_root / safe_relative(rel)
            if not source.is_file():
                continue
            data = source.read_bytes()
            (context / ("f%d" % n)).write_bytes(data)
            digest.update(dest.encode("utf-8") + b"\0" + data)
            lines.append("COPY f%d %s" % (n, json.dumps(dest)))
        if objects:
            # the roles and databases the app's own settings name (verify.services.postgres_objects_for_failure),
            # after the project's own init scripts
            from pyspector.verify.services import postgres_init_sql

            init_sql = postgres_init_sql(spec)
            if init_sql:
                (context / "pyspector-objects.sql").write_text(init_sql, encoding="utf-8")
                digest.update(b"\0objects\0" + init_sql.encode("utf-8"))
                lines.append('COPY pyspector-objects.sql "/docker-entrypoint-initdb.d/zz-pyspector-objects.sql"')
        (context / "Dockerfile").write_text("\n".join(lines) + "\n", encoding="utf-8")
        tag = "%s:%s" % (SERVICE_REPO, digest.hexdigest()[:20])
        with image_lock(tag, cancelled=self.cancelled):
            if not image_exists(self.cli, tag, self.cancelled):
                build_image(self.cli, tag, context, label_args("svc", self.run_id), 600,
                            events=self.events, kind="service", cancelled=self.cancelled)
        return note_work_image(tag)

    def environment(self) -> Dict[str, str]:
        env = {"runtime": "docker", "base_image": runtime_base_image(self.launch)}
        if getattr(self.launch, "runtime_source", ""):
            env["declared_by"] = self.launch.runtime_source
        if getattr(self.launch, "fetched", None):
            # a reproduction needs it too (an addon another repository holds, see ``FrameworkAdapter.repair_start``)
            env["fetched"] = "; ".join(self.launch.fetched)
        if self.image is not None:
            env["image"] = self.image.tag
            if self._base_digest is None:
                # The official Odoo tag was resolved before the work image was
                # hashed and built.  Report that pinned base, not the digest the
                # mutable tag happens to point to when evidence is assembled.
                pinned = self.image.base_image
                self._base_digest = (pinned if pinned != env["base_image"] else
                                     base_image_digest(self.cli, env["base_image"]) or "")
            if self._base_digest:
                env["base_image_digest"] = self._base_digest
        return env

    # -- start -------------------------------------------------------------------------------
    def start(self) -> "DockerRunningApp":
        self._starts += 1
        rid = self.run_id if self._starts == 1 else "%s%d" % (self.run_id, self._starts)
        running = DockerRunningApp(self.cli, rid, self.launch, self.limits, self.events, self.cancelled)
        self._running.append(running)
        started = time.monotonic()
        try:
            with self.events.phase("sandbox.start", run=rid):
                running._start(self.image.tag if self.image else "",
                               self.oracle_image.tag if self.oracle_image else "",
                               self.probe_image,
                               remap_probe_env(self.probe_env, self.probe_dir, PROBE_DIR_IN_IMAGE),
                               self.service_images)
        except BaseException:
            running.stop()
            raise
        self.timing["start_s"] = round(time.monotonic() - started, 4)
        return running

    def cleanup(self) -> None:
        for running in list(self._running):
            running.stop()
        self._running.clear()
        if self.probe_image:
            try:
                remove_probe_image(self.cli, self.probe_image)
            except (DockerError, ValueError):
                pass
            self.probe_image = None
        shutil.rmtree(self.work, ignore_errors=True)


class DockerRunningApp(RunningApp):
    def __init__(self, cli: DockerCLI, run_id: str, launch: LaunchSpec, limits: ResourceLimits,
                 events: EventLog, cancelled: Optional[Callable[[], bool]] = None) -> None:
        self.cli = cli
        self.run_id = run_id
        self.launch = launch
        self.limits = limits
        self.events = events
        self.cancelled = cancelled
        self.network = NETWORK_PREFIX + run_id
        self.app_name = resource_name("app", run_id)
        self.oracle_name = resource_name("oracle", run_id)
        self._services: List[str] = []
        self._browser: Any = None
        self._stopped = False
        self._created_network = False
        self._oracle_address: Optional[str] = None
        self.callback_host: Optional[str] = None     # the oracle's public name (a registered Satori callback)
        #: a public-looking name the network's DNS resolves to the oracle (the SSRF fix proof's rebinding variant)
        self.rebinding_host: str = ORACLE_REBIND_HOST

    def _check_cancelled(self) -> None:
        if self.cancelled is not None and self.cancelled():
            raise VerificationCancelled("verification cancelled")

    def _run(self, args: Sequence[str], **kwargs: Any) -> CliResult:
        if self.cancelled is not None:
            kwargs["cancelled"] = self.cancelled
        return self.cli.run(args, **kwargs)

    # -- RunningApp views ----------------------------------------------------------------------
    @property
    def base_url(self) -> str:
        return "http://app:%d" % self.launch.port

    @property
    def oracle_url(self) -> str:
        """The oracle as payloads name it: the registered Satori callback host when the sandbox has one (the oracle
        answers under that name inside the isolated network), else its private name."""
        return "http://%s:%d" % (self.callback_host or "oracle", ORACLE_PORT)

    @property
    def canary_dir(self) -> str:
        return CANARY_DIR

    def oracle_address(self) -> Optional[str]:
        """The oracle's IPv4 address on the run's network: the private-address literal of the SSRF fix proof's
        variants (JSSpector's control for a fix that blocks one name rather than private destinations).  ``None``
        when Docker does not report one."""
        if self._oracle_address is None:
            info = self.cli.inspect(self.oracle_name, "container", cancelled=self.cancelled) or {}
            networks = (info.get("NetworkSettings") or {}).get("Networks") or {}
            address = str((networks.get(self.network) or {}).get("IPAddress") or "")
            self._oracle_address = address if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", address) else ""
        return self._oracle_address or None

    # -- lifecycle -----------------------------------------------------------------------------
    def _start(self, image: str, oracle_image: str, probe_image: Optional[str], probe_env: Dict[str, str],
               service_images: Sequence[str] = ()) -> None:
        try:
            self._check_cancelled()
            create_internal_network(self.cli, self.run_id, self.cancelled)
            self._created_network = True
            self.callback_host = callbacks.current_host()
            if self.callback_host:
                self.events.emit("sandbox.oracle.callback", run=self.run_id, host=self.callback_host)
            self._run(oracle_run_args(self.run_id, self.network, oracle_image, self.callback_host), timeout=120)
            self._wait_oracle()
            self._start_services(service_images)
            env = app_environment(self.launch, self.run_id, probe_env, probe_image is not None)
            self._run(app_run_args(self.run_id, self.network, probe_image or image, self.launch, env, self.limits),
                      timeout=120)
            self._wait_app_healthy()
        except DockerError as exc:
            if exc.missing_binary:
                raise StartError("docker-unavailable", str(exc))
            raise StartError("start-failed", tail_text(str(exc) + "\n" + exc.stderr))

    def _start_services(self, images: Sequence[str]) -> None:
        """Start the backing services and wait until each accepts TCP connections on its port (the official
        images only listen on TCP once their initialisation is complete)."""
        for index, spec in enumerate(self.launch.services):
            self._check_cancelled()
            image = images[index] if index < len(images) else spec.image
            self._run(service_run_args(self.run_id, self.network, image, spec, index), timeout=120)
            self._services.append(service_name(self.run_id, index))
        for index, spec in enumerate(self.launch.services):
            self._check_cancelled()
            res = self._run(["exec", self.oracle_name, "python", "-c", _WAIT_TCP, spec.host, str(spec.port), "90"],
                            timeout=120, check=False)
            if res.returncode != 0:
                log = self._run(["logs", "--tail", "40", service_name(self.run_id, index)], timeout=30,
                                check=False)
                raise StartError("start-failed", "the %s service (%s) did not accept connections:\n%s" % (
                    spec.kind, spec.image, tail_text((log.out + log.err).strip(), 1500)))
            self.events.emit("sandbox.service.ready", run=self.run_id, kind=spec.kind, image=spec.image)

    def _wait_oracle(self) -> None:
        res = self._exec_oracle(["wait-health", "--url", "http://127.0.0.1:%d/healthz" % ORACLE_PORT,
                                 "--timeout", "20"], timeout=40)
        if res.returncode != 0:
            raise StartError("start-failed", "oracle container did not become healthy: " + res.out.strip()[-300:])

    def _wait_app_healthy(self) -> None:
        deadline = time.monotonic() + max(1, min(self.launch.health_timeout_s, self.limits.start_timeout_s))
        url = "http://app:%d%s" % (self.launch.port, self.launch.health_path)
        last = ""
        while True:
            self._check_cancelled()
            if not self.is_running():
                log = self.logs()
                raise StartError(classify_start_failure(log, exited=True), tail_text(log.strip() or "container exited"))
            remaining = deadline - time.monotonic()
            res = self._exec_oracle(["wait-health", "--url", url, "--timeout", "%.1f" % max(0.5, min(3.0, remaining)),
                                     "--interval", "0.2"], timeout=30)
            last = res.out.strip()[-300:]
            if res.returncode == 0:
                return
            if self.launch.health_path != "/" and re.search(r'"status":\s*5\d\d', last):
                # the server answers HTTP but its health route fails (a "/ping" that shells out to a binary the
                # slim image lacks): the app is up when another route answers below 500
                root = self._exec_oracle(["wait-health", "--url", "http://app:%d/" % self.launch.port,
                                          "--timeout", "2", "--interval", "0.2"], timeout=20)
                if root.returncode == 0:
                    self.events.emit("sandbox.health.fallback", run=self.run_id, path=self.launch.health_path)
                    return
            if time.monotonic() >= deadline:
                log = self.logs()
                reason = classify_start_failure(log, exited=False)
                raise StartError(reason, "health check did not pass (%s)\n%s" % (last, tail_text(log.strip())))
            time.sleep(0.2)

    def sandbox_browser(self) -> Any:
        """The XSS browser oracle for this app: Chromium in a container on the sandbox network (started lazily
        on the first visit, removed with the app)."""
        if self._browser is None:
            from pyspector.verify.oracle.docker_browser import DockerBrowser

            self._browser = DockerBrowser(self.cli, name=resource_name("browser", self.run_id), network=self.network,
                                          labels=label_args("browser", self.run_id), events=self.events,
                                          cancelled=self.cancelled)
        return self._browser

    def is_running(self) -> bool:
        self._check_cancelled()
        info = self.cli.inspect(self.app_name, "container", cancelled=self.cancelled)
        return bool(info and info.get("State", {}).get("Running"))

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        if self._browser is not None:
            try:
                self._browser.close()
            except Exception:  # noqa: BLE001 - best effort, the name is removed below anyway
                pass
        for name in [self.app_name, self.oracle_name] + list(self._services):
            try:
                self.cli.run(["rm", "-f", "--volumes", name], timeout=60, check=False)
            except DockerError:
                pass
        if self._created_network:
            try:
                remove_network(self.cli, self.network)
            except (DockerError, ValueError):
                pass

    # -- exec helpers --------------------------------------------------------------------------
    def _exec_oracle(self, client_args: List[str], *, timeout: float, input: Optional[bytes] = None) -> CliResult:
        return self._run(["exec", "-i", self.oracle_name, "python", "/oracle/client.py"] + client_args,
                         timeout=timeout, input=input, check=False)

    def _client_request(self, base_url: str, spec: Dict[str, Any], timeout_s: float) -> HttpResult:
        started = time.monotonic()
        try:
            res = self._exec_oracle(["request", "--base-url", base_url, "--timeout", "%g" % timeout_s],
                                    timeout=timeout_s + 20, input=json.dumps(spec).encode("utf-8"))
        except DockerError as exc:
            return HttpResult(error="driver-error: %s" % exc, elapsed_s=time.monotonic() - started)
        lines = [ln for ln in res.out.splitlines() if ln.strip()]
        if res.returncode != 0 or not lines:
            return HttpResult(error="driver-error: exit %d: %s" % (res.returncode, (res.err or res.out).strip()[-300:]),
                              elapsed_s=time.monotonic() - started)
        try:
            return HttpResult.from_client_dict(json.loads(lines[-1]))
        except ValueError:
            return HttpResult(error="driver-error: unparsable output", elapsed_s=time.monotonic() - started)

    def request(self, spec: RequestSpec) -> HttpResult:
        return self._client_request(self.base_url, spec.to_dict(), spec.timeout_s)

    def _oracle_call(self, method: str, path: str, query: Optional[Dict[str, List[str]]] = None,
                     body: Optional[str] = None) -> HttpResult:
        spec: Dict[str, Any] = {"method": method, "path": path, "query": query or {}}
        if body is not None:
            spec["body"] = body
        return self._client_request("http://127.0.0.1:%d" % ORACLE_PORT, spec, 15.0)

    # -- oracle state ----------------------------------------------------------------------------
    def oracle_hits(self, token: Optional[str] = None) -> List[Dict[str, Any]]:
        res = self._oracle_call("GET", "/hits", {"token": [token]} if token else None)
        try:
            return list(res.json().get("hits", [])) if res.status == 200 else []
        except ValueError:
            return []

    def oracle_put(self, name: str, value: str) -> None:
        if not re.match(r"^[A-Za-z0-9_.\-]{1,128}$", name):
            raise ValueError("invalid canary name %r" % (name,))
        res = self._oracle_call("PUT", "/canary/" + name, body=value)
        if res.status != 200:
            raise RuntimeError("oracle rejected canary %r: %s" % (name, res.error or res.status))

    def oracle_get(self, name: str) -> Optional[str]:
        if not re.match(r"^[A-Za-z0-9_.\-]{1,128}$", name):
            return None
        res = self._oracle_call("GET", "/canary/" + name)
        return res.text() if res.status == 200 else None

    def oracle_clear(self) -> None:
        self._oracle_call("DELETE", "/hits")

    # -- app state -------------------------------------------------------------------------------
    @staticmethod
    def _abs(path: str) -> str:
        return path if path.startswith("/") else "/app/" + path

    def file_exists(self, path: str) -> bool:
        res = self._run(["exec", self.app_name, "test", "-e", self._abs(path)], timeout=30, check=False)
        return res.returncode == 0

    def read_file(self, path: str) -> Optional[bytes]:
        res = self._run(["exec", self.app_name, "head", "-c", str(MAX_READ_BYTES), "--", self._abs(path)],
                        timeout=60, check=False)
        return res.stdout if res.returncode == 0 else None

    def logs(self) -> str:
        try:
            res = self._run(["logs", "--tail", "5000", self.app_name], timeout=30, check=False)
        except DockerError:
            return ""
        return res.out + res.err

    def push_canaries(self, tokens: Sequence[str]) -> None:
        """Write ``tokens`` to the live overlay file inside the app container (atomic replace); the probe
        re-reads it, so tokens minted after the container started still count as "this run's canary"."""
        payload = json.dumps([str(t) for t in tokens if str(t)]).encode("utf-8")
        script = ("import os, sys; p = %r; open(p + '.tmp', 'wb').write(sys.stdin.buffer.read()); "
                  "os.replace(p + '.tmp', p)" % PROBE_CANARIES_FILE)
        res = self._run(["exec", "-i", self.app_name, "python", "-c", script], timeout=30, input=payload,
                        check=False)
        if res.returncode != 0:
            raise RuntimeError("cannot push canaries into the app container: %s" % (res.err or res.out).strip()[-300:])

    #: Each probe read is two ``docker exec`` (one starts Python in the oracle container): polling every 50 ms
    #: kept the Docker VM's CPUs busy and the governor shed slots; a delayed effect still shows within 0.5 s.
    poll_interval_s = 0.5

    def probe_events(self) -> List[Dict[str, Any]]:
        from_file: List[Dict[str, Any]] = []
        res = self._run(["exec", self.app_name, "cat", PROBE_OUT_FILE], timeout=30, check=False)
        if res.returncode == 0:
            from_file = parse_jsonl(res.out)
        sink = self._oracle_call("GET", "/events")
        from_oracle: List[Dict[str, Any]] = []
        if sink.status == 200:
            try:
                from_oracle = [e for e in sink.json().get("events", []) if isinstance(e, dict)]
            except ValueError:
                pass
        return merge_probe_events(from_file, from_oracle)


# --------------------------------------------------------------------------------------------
# Janitor
# --------------------------------------------------------------------------------------------

_TIME_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})?$")


def parse_docker_time(value: str) -> Optional[float]:
    """Docker ``Created`` timestamp (RFC 3339, nanoseconds) -> epoch seconds."""
    match = _TIME_RE.match((value or "").strip())
    if not match:
        return None
    base = datetime.strptime(match.group(1), "%Y-%m-%dT%H:%M:%S")
    frac = float("0" + match.group(2)) if match.group(2) else 0.0
    zone = match.group(3) or "Z"
    offset = timedelta(0)
    if zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        offset = sign * timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))
    return (base.replace(tzinfo=timezone.utc) - offset).timestamp() + frac


def cleanup_stale(older_than_s: float = 6 * 3600, cli: Optional[DockerCLI] = None,
                  now: Optional[float] = None, idle_after_s: float = 15 * 60) -> Dict[str, List[str]]:
    """Remove ``pyspector-*`` containers, networks and probe images carrying the ``pyspector.run``
    label that are older than ``older_than_s``; a container that is not running (created and never started, or
    stopped) goes after ``idle_after_s`` - a live sandbox starts its containers as soon as it creates them, and a
    left-over one keeps its image from being removed.  Nothing without both the name prefix and the label is ever
    touched."""
    cli = cli or DockerCLI()
    now = time.time() if now is None else now
    removed: Dict[str, List[str]] = {"containers": [], "networks": [], "images": []}

    def old(created: Optional[str]) -> bool:
        ts = parse_docker_time(created or "")
        return ts is not None and now - ts >= older_than_s

    for cid in cli.run(["ps", "-a", "-q", "--no-trunc", "--filter", "label=" + RUN_LABEL], timeout=30, check=False).out.split():
        info = cli.inspect(cid, "container")
        if not info:
            continue
        name = str(info.get("Name", "")).lstrip("/")
        labels = (info.get("Config") or {}).get("Labels") or {}
        state = str(((info.get("State") or {}).get("Status")) or "")
        created = parse_docker_time(str(info.get("Created") or ""))
        idle = state in ("created", "exited", "dead") and created is not None and now - created >= idle_after_s
        if name.startswith("pyspector-") and RUN_LABEL in labels and (old(info.get("Created")) or idle):
            if cli.run(["rm", "-f", "--volumes", cid], timeout=60, check=False).returncode == 0:
                removed["containers"].append(name)
    for nid in cli.run(["network", "ls", "-q", "--no-trunc", "--filter", "label=" + RUN_LABEL], timeout=30, check=False).out.split():
        info = cli.inspect(nid, "network")
        if not info:
            continue
        name = str(info.get("Name", ""))
        if name.startswith(NETWORK_PREFIX) and RUN_LABEL in (info.get("Labels") or {}) and old(info.get("Created")):
            if cli.run(["network", "rm", nid], timeout=30, check=False).returncode == 0:
                removed["networks"].append(name)
    seen = set()
    for iid in cli.run(["image", "ls", "-q", "--no-trunc", "--filter", "label=pyspector.kind=probe-image"], timeout=30, check=False).out.split():
        if iid in seen:
            continue
        seen.add(iid)
        info = cli.inspect(iid, "image")
        if not info:
            continue
        tags = [t for t in (info.get("RepoTags") or []) if t.startswith("pyspector-probe:")]
        if tags and RUN_LABEL in ((info.get("Config") or {}).get("Labels") or {}) and old(info.get("Created")):
            for tag in tags:
                if remove_probe_image(cli, tag):
                    removed["images"].append(tag)
    return removed
