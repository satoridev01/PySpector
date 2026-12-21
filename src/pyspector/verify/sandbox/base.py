"""Sandbox abstractions shared by the local and Docker verification sandboxes.

A :class:`Sandbox` turns *(project root, LaunchSpec)* into a :class:`PreparedApp` (copy made, image
built or venv created, setup run) and a prepared app into a :class:`RunningApp` (server process or
containers up and healthy).  The verification engine only uses these interfaces.

Invariants
----------
* Untrusted repository code never runs on the host outside an isolation boundary (see
  ``sandbox.__init__``); the original project tree is never modified - a scrubbed copy is used.
* Infrastructure failures are :class:`StartError` with one of :data:`START_ERROR_REASONS`; the
  engine maps every one of them to the ``inconclusive``/``skipped`` outcomes, never to a security
  result.
* ``HttpResult.status == 0`` and ``error`` set means *no HTTP response was received*; an HTTP
  4xx/5xx is a normal result and is never an error here.
* Response header names in :attr:`HttpResult.headers` are lower-cased.

Python 3.9 compatible, standard library only.
"""
from __future__ import annotations

import json
import os
import re
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from pyspector.telemetry import EventLog
from pyspector.verify.models import RequestSpec
from pyspector.verify.sandbox.limits import ResourceLimits

START_ERROR_REASONS = (
    "build-failed",
    "dependency-install-failed",
    "start-failed",
    "health-timeout",
    "needs-external-database",
    "docker-unavailable",
    "not-disposable",
    "copy-failed",
)


DOCKERENV_PATH = "/.dockerenv"
#: The variable that gives the app under test (and every process it starts) the canary directory, as the app sees it.
CANARY_DIR_ENV = "PYSPECTOR_CANARY_DIR"


def require_disposable() -> bool:
    """True iff running in an environment already meant to be thrown away
    (``PYSPECTOR_DISPOSABLE=1`` or inside a Docker container)."""
    return os.environ.get("PYSPECTOR_DISPOSABLE") == "1" or os.path.exists(DOCKERENV_PATH)


class StartError(Exception):
    """The application could not be built/started/health-checked (infrastructure, not security)."""

    def __init__(self, reason: str, detail: str = "") -> None:
        if reason not in START_ERROR_REASONS:
            raise ValueError("unknown StartError reason %r" % (reason,))
        super().__init__("%s: %s" % (reason, detail) if detail else reason)
        self.reason = reason
        self.detail = detail


class VerificationCancelled(BaseException):
    """The online controller cancelled this repository.

    This is process-level control flow, not a failed verification.  It deliberately sits outside
    ``Exception`` so failure-containment boundaries cannot turn a deadline into an inconclusive
    finding or an unproven fix and continue doing work.
    """


# --------------------------------------------------------------------------------------------
# Data classes
# --------------------------------------------------------------------------------------------

@dataclass
class HttpResult:
    status: int = 0
    headers: Dict[str, str] = field(default_factory=dict)   # lower-cased names; repeated names joined by ", "
    body: bytes = b""
    elapsed_s: float = 0.0
    error: Optional[str] = None
    final_url: Optional[str] = None
    header_list: List[Tuple[str, str]] = field(default_factory=list)  # raw (name, value) pairs in order
    truncated: bool = False                                  # body was cut at the size cap

    @property
    def ok(self) -> bool:
        return self.error is None and self.status > 0

    def header(self, name: str, default: Optional[str] = None) -> Optional[str]:
        return self.headers.get(name.lower(), default)

    def text(self, errors: str = "replace") -> str:
        charset = "utf-8"
        match = re.search(r"charset=([\w.\-]+)", self.headers.get("content-type", ""), re.I)
        if match:
            charset = match.group(1)
        try:
            return self.body.decode(charset, errors)
        except LookupError:
            return self.body.decode("utf-8", errors)

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8", "replace"))

    @classmethod
    def from_client_dict(cls, data: Dict[str, Any]) -> "HttpResult":
        """Build from the JSON object printed by ``oracle/client.py request``."""
        import base64

        raw = data.get("body_b64") or ""
        try:
            body = base64.b64decode(raw) if raw else b""
        except ValueError:
            body = b""
        pairs = [(str(n), str(v)) for n, v in (data.get("header_list") or [])]
        headers = {str(k).lower(): str(v) for k, v in (data.get("headers") or {}).items()}
        return cls(
            status=int(data.get("status") or 0),
            headers=headers,
            body=body,
            elapsed_s=float(data.get("elapsed_s") or 0.0),
            error=data.get("error"),
            final_url=data.get("final_url"),
            header_list=pairs,
            truncated=bool(data.get("truncated", False)),
        )


#: System packages a start remedy may add to the image on its own (apt, at build time): a fixed allowlist.  The packages
#: the project's own container definition installs are taken as it declares them (``LaunchSpec.base_packages``).
ALLOWED_SYSTEM_PACKAGES = frozenset({
    "build-essential",
    "libpq-dev",                          # pg_config: psycopg2 built from source
    "libpq5",                             # libpq at runtime: psycopg 3 without its binary wheel
    "default-libmysqlclient-dev", "pkg-config",   # mysql_config: mysqlclient built from source
    "libgl1", "libglib2.0-0", "libxcb1", "libsm6", "libxext6", "libxrender1",   # shared libraries cv2 loads
    "libldap-dev", "libsasl2-dev",        # python-ldap built from source
    # runtime libraries binary wheels link against (verify.start_remedies._RUNTIME_LIBRARIES)
    "libmariadb3", "libgomp1", "libodbc2", "libexpat1", "libcairo2", "libtk8.6", "libpulse0", "libegl1",
    "libportaudio2",                      # PortAudio, which sounddevice loads at import
    "libpango-1.0-0", "libpangoft2-1.0-0",    # Pango and GObject, which WeasyPrint loads at import
    "git",                                # pip installing a requirement the project declares as a git+ URL
})
#: A system package name as apt and apk spell one; nothing else reaches an install command.
SYSTEM_PACKAGE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]*$")
#: The package tools a declared container definition installs with, as the sandbox runs them.
PACKAGE_TOOLS = ("apk", "apt-get")


@dataclass
class LaunchSpec:
    """How to build and start the target application inside a sandbox.

    * ``command``: argv; ``{port}`` is replaced by the port the app must listen on (ephemeral in
      the local sandbox, ``port`` inside Docker).  A leading ``python``/``python3`` resolves to the
      sandbox interpreter, ``pip`` to that interpreter's pip.
    * ``workdir``: directory (relative to the project root) used as cwd for all commands.
    * ``requirements_files``: paths relative to the project root, installed with ``pip install -r``.
    * ``install_commands`` / ``setup_commands``: argv lists run (cwd=workdir) at build time.  Docker
      runs them as root *during the image build only* (network allowed); the runtime is offline.
    * ``extra_files``: relative path (under the project root) -> text content written into the copy.
    * ``writable_dirs``: directories (relative to the project root) that must be writable at runtime;
      Docker mounts an empty tmpfs there (the root filesystem is read-only), local ignores them.
    * ``seeded_dirs``: directories holding project files that must also be writable at runtime (a
      sqlite database beside the code); Docker mounts a per-container volume that starts as a copy of
      the directory and is removed with the container, local ignores them (its copy is writable).
    * ``base_image`` / ``python_version``: the runtime the project declares (see
      :mod:`pyspector.verify.adapters.environment`); ``runtime_alternatives`` are its other declared
      runtimes, tried in order when the dependencies do not install on this one.
    * ``base_packages`` / ``base_package_tool``: the system packages the declared image's own definition
      installs, and the tool it installs them with (``apk`` or ``apt-get``); installed first.
    * ``setup_env``: settings the ``setup_commands`` need besides the app's own ``env`` (see
      :func:`pyspector.verify.services.setup_environment`): what a start remedy set for them.
    * ``hidden_dirs``: absolute directories of the runtime image the app must not see; Docker covers each with an
      empty read-only tmpfs (the official Odoo image's own Odoo, which would otherwise shadow the scanned tree's
      addons), local has no image and ignores them.
    """

    command: List[str] = field(default_factory=list)
    env: Dict[str, str] = field(default_factory=dict)
    workdir: str = "."
    port: int = 8000
    health_path: str = "/"
    health_timeout_s: int = 60
    python_version: Optional[str] = None
    install_commands: List[List[str]] = field(default_factory=list)
    requirements_files: List[str] = field(default_factory=list)
    setup_commands: List[List[str]] = field(default_factory=list)
    extra_files: Dict[str, str] = field(default_factory=dict)
    writable_dirs: List[str] = field(default_factory=list)
    seeded_dirs: List[str] = field(default_factory=list)
    system_packages: List[str] = field(default_factory=list)   # from ALLOWED_SYSTEM_PACKAGES, before the deps
    services: List[Any] = field(default_factory=list)          # verify.services.ServiceSpec (Docker sidecars)
    scratch_dirs: List[str] = field(default_factory=list)      # absolute dirs outside /app the app writes (tmpfs)
    base_image: Optional[str] = None                           # the declared runtime image (adapters.environment)
    runtime_source: str = ""                                   # where it was declared ("path:line" or "default")
    runtime_alternatives: List[Dict[str, Any]] = field(default_factory=list)   # other declared runtimes, in order
    base_packages: List[str] = field(default_factory=list)     # what the declared image's definition installs
    base_package_tool: str = ""                                # and with which tool (PACKAGE_TOOLS)
    setup_env: Dict[str, str] = field(default_factory=dict)    # settings setup_commands need too (see above)
    hidden_dirs: List[str] = field(default_factory=list)       # image dirs covered by an empty read-only tmpfs
    fetched: List[str] = field(default_factory=list)           # what it takes from outside the project, and whence

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def validate(self) -> None:
        """Raise :class:`ValueError` for an unusable spec (empty command, escaping paths, ...)."""
        if not self.command or not all(isinstance(c, str) and c for c in self.command):
            raise ValueError("LaunchSpec.command must be a non-empty list of non-empty strings")
        if not (1 <= int(self.port) <= 65535):
            raise ValueError("LaunchSpec.port out of range")
        if not self.health_path.startswith("/"):
            raise ValueError("LaunchSpec.health_path must start with '/'")
        for argv in list(self.install_commands) + list(self.setup_commands):
            if not argv or not all(isinstance(c, str) and c for c in argv):
                raise ValueError("install/setup commands must be non-empty argv lists")
        for rel in [self.workdir] + list(self.requirements_files) + list(self.extra_files) + list(self.writable_dirs) \
                + list(self.seeded_dirs):
            safe_relative(rel)
        for key, value in list(self.env.items()) + list(self.setup_env.items()):
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", str(key)) or "\x00" in str(value):
                raise ValueError("invalid environment variable %r" % (key,))
        for path in self.scratch_dirs:
            safe_scratch_dir(path)
        for path in self.hidden_dirs:
            safe_hidden_dir(path)
        unknown = [p for p in self.system_packages if p not in ALLOWED_SYSTEM_PACKAGES]
        if unknown:
            raise ValueError("system packages outside the allowlist: %s" % ", ".join(map(repr, unknown)))
        if self.base_packages and self.base_package_tool not in PACKAGE_TOOLS:
            raise ValueError("unknown package tool %r" % (self.base_package_tool,))
        malformed = [p for p in self.base_packages if not SYSTEM_PACKAGE_NAME.match(str(p))]
        if malformed:
            raise ValueError("malformed system package names: %s" % ", ".join(map(repr, malformed)))


#: System locations a scratch directory may never cover (they hold the interpreter, the project or the sandbox).
_SYSTEM_ROOTS = frozenset({"", "app", "bin", "boot", "dev", "etc", "lib", "lib32", "lib64", "libx32", "proc", "root",
                           "run", "sbin", "sys", "usr", "var", "oracle", "state", "canary", "pyspector", "tmp"})
_SCRATCH = re.compile(r"^(?:/[A-Za-z0-9_.@+-]+){1,4}$")
#: an image directory the app must not see: two to eight plain path components (``/usr/lib/python3/dist-packages/x``)
_HIDDEN = re.compile(r"^(?:/[A-Za-z0-9_.@+-]+){2,8}$")
#: System directories whose subdirectories belong to the applications that create them (``/var/lib/<app>``,
#: ``/var/log/<app>``): an app's own one may be a scratch directory, never the system directory itself.
_APP_SUBDIR_PARENTS = frozenset({("var", "lib"), ("var", "log")})
#: What breaks Docker's mount arguments: ``:`` ends a ``--tmpfs`` path, ``,`` and ``"`` are ``--mount`` syntax.
_UNMOUNTABLE = re.compile(r'[:,"\x00-\x1f\x7f]')


def mountable(rel: str) -> bool:
    """Whether a normalised project-relative directory can be named in Docker's ``--tmpfs`` and ``--mount``
    arguments: any name the project uses (``cleaned data``, ``exit-exam-trainer (1)/uploads``, non-ASCII letters),
    but none with ``:``, ``,``, ``"`` or a control character."""
    return bool(rel) and not _UNMOUNTABLE.search(rel)


def safe_scratch_dir(path: str) -> str:
    """``path`` normalised if it is an absolute directory outside the system and sandbox locations (``/data``,
    ``/srv/app/uploads``, an app's own ``/var/lib/<app>`` or ``/var/log/<app>``; ``/var/lib`` itself is refused);
    raises :class:`ValueError` otherwise."""
    import posixpath

    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError("scratch directory must be absolute: %r" % (path,))
    norm = posixpath.normpath(path)
    if not _SCRATCH.match(norm) or ".." in norm.split("/"):
        raise ValueError("invalid scratch directory %r" % (path,))
    parts = norm.split("/")[1:]
    if parts[0] in _SYSTEM_ROOTS and not (len(parts) >= 3 and tuple(parts[:2]) in _APP_SUBDIR_PARENTS):
        raise ValueError("scratch directory under a system location: %r" % (path,))
    return norm


def safe_hidden_dir(path: str) -> str:
    """``path`` normalised if it is an absolute directory below the root of the image (``/usr/lib/python3/...``),
    never the root itself, the app's ``/app`` or the sandbox's own mounts; raises :class:`ValueError` otherwise.  An
    empty read-only tmpfs over it only takes content away."""
    import posixpath

    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError("hidden directory must be absolute: %r" % (path,))
    norm = posixpath.normpath(path)
    if not _HIDDEN.match(norm) or ".." in norm.split("/"):
        raise ValueError("invalid hidden directory %r" % (path,))
    top = norm.split("/")[1]
    if top in ("app", "dev", "proc", "sys", "tmp") or top.startswith("pyspector"):
        raise ValueError("hidden directory over the app or the sandbox: %r" % (path,))
    return norm


def safe_relative(rel: str) -> str:
    """Return ``rel`` normalised (POSIX) if it is a relative path that stays inside the root."""
    if not isinstance(rel, str) or "\x00" in rel:
        raise ValueError("invalid path %r" % (rel,))
    norm = rel.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        raise ValueError("path must be relative: %r" % (rel,))
    parts: List[str] = []
    for part in norm.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise ValueError("path escapes the project root: %r" % (rel,))
        parts.append(part)
    return "/".join(parts) or "."


def substitute_port(values: Iterable[str], port: int) -> List[str]:
    return [v.replace("{port}", str(port)) for v in values]


# --------------------------------------------------------------------------------------------
# Failure classification and log helpers
# --------------------------------------------------------------------------------------------

_DB_PATTERNS = re.compile(
    r"(psycopg2?\.OperationalError|could not connect to server|connection to server at .* failed"
    r"|OperationalError: \(20(02|03)|Can't connect to (local )?MySQL|MySQLdb\.OperationalError"
    r"|pymysql\.err\.OperationalError|redis\.exceptions\.ConnectionError|Error 111 connecting to"
    r"|pymongo\.errors\.ServerSelectionTimeoutError|ORA-12541|asyncpg\.exceptions\.CannotConnect"
    r"|Name or service not known.*(postgres|mysql|mariadb|mongo|redis|db)\b"
    r"|django\.db\.utils\.OperationalError: .*(connect|could not translate host))",
    re.I,
)
_MISSING_MODULE = re.compile(r"(ModuleNotFoundError|ImportError: No module named|No module named ')")


def classify_start_failure(log: str, *, exited: bool = True) -> str:
    """Map an application log to a :class:`StartError` reason (best effort, deterministic)."""
    if _DB_PATTERNS.search(log or ""):
        return "needs-external-database"
    if _MISSING_MODULE.search(log or ""):
        return "dependency-install-failed"
    return "start-failed" if exited else "health-timeout"


def tail_text(text: str, limit: int = 4000) -> str:
    return text if len(text) <= limit else "...[truncated]...\n" + text[-limit:]


def parse_jsonl(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def merge_probe_events(primary: Sequence[Dict[str, Any]], secondary: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """``primary`` events followed by the ``secondary`` ones that are not duplicates of a primary
    event (multiset semantics: a probe that reports to both the file and the oracle yields each
    event once, while two genuinely identical events in one source are both kept)."""
    pool: Dict[str, int] = {}
    for ev in primary:
        key = json.dumps(ev, sort_keys=True, default=str)
        pool[key] = pool.get(key, 0) + 1
    merged = list(primary)
    for ev in secondary:
        key = json.dumps(ev, sort_keys=True, default=str)
        if pool.get(key, 0) > 0:
            pool[key] -= 1
            continue
        merged.append(ev)
    return merged


def remap_probe_env(probe_env: Optional[Dict[str, str]], probe_dir: Optional[Path], sandbox_probe_dir: str) -> Dict[str, str]:
    """Translate host paths under ``probe_dir`` inside probe env values to ``sandbox_probe_dir``."""
    out: Dict[str, str] = {}
    for key, value in (probe_env or {}).items():
        value = str(value)
        if probe_dir is not None:
            value = value.replace(str(probe_dir), sandbox_probe_dir)
            resolved = str(Path(probe_dir).resolve())
            if resolved != str(probe_dir):
                value = value.replace(resolved, sandbox_probe_dir)
        out[str(key)] = value
    return out


# --------------------------------------------------------------------------------------------
# ABCs
# --------------------------------------------------------------------------------------------

class RunningApp(ABC):
    """A started application plus its oracle service.  All paths given to ``file_exists`` /
    ``read_file`` are as the *app* sees them (relative paths are relative to the project root)."""

    #: The sandbox account this instance signed in, ``(session, the requests that minted it)`` (the engine's
    #: ``_run_plan``): later plans send their requests with it rather than registering and logging in again.
    sandbox_sign_in: Any = None

    @property
    @abstractmethod
    def base_url(self) -> str:
        """URL of the app as the verification driver sees it."""

    @property
    @abstractmethod
    def oracle_url(self) -> str:
        """URL of the oracle as the *app* sees it (what payloads must contain)."""

    @property
    @abstractmethod
    def canary_dir(self) -> str:
        """Absolute path (app view) of a directory the app may write to; used for marker files."""

    @abstractmethod
    def request(self, spec: RequestSpec) -> HttpResult: ...

    @abstractmethod
    def logs(self) -> str: ...

    @abstractmethod
    def probe_events(self) -> List[Dict[str, Any]]: ...

    @abstractmethod
    def file_exists(self, path: str) -> bool: ...

    @abstractmethod
    def read_file(self, path: str) -> Optional[bytes]: ...

    @abstractmethod
    def oracle_hits(self, token: Optional[str] = None) -> List[Dict[str, Any]]: ...

    @abstractmethod
    def oracle_put(self, name: str, value: str) -> None: ...

    @abstractmethod
    def oracle_get(self, name: str) -> Optional[str]: ...

    @abstractmethod
    def oracle_clear(self) -> None:
        """Forget recorded oracle hits (between attempts)."""

    @abstractmethod
    def is_running(self) -> bool: ...

    @abstractmethod
    def stop(self) -> None:
        """Stop and remove everything started for this run.  Idempotent."""

    #: Seconds between two reads of the probe events while waiting for a delayed effect.  Cheap locally; a
    #: sandbox whose read costs processes (Docker: two ``docker exec``) polls less often.
    poll_interval_s: float = 0.05

    def read_canary(self, name: str) -> Optional[bytes]:
        return self.read_file(self.canary_dir.rstrip("/") + "/" + name.lstrip("/"))

    def push_canaries(self, tokens: Sequence[str]) -> None:
        """Make ``tokens`` known to the in-app probe while it runs.  The default does nothing: a sandbox
        whose probe reads the host's ``plan.json`` live (local) needs no push; the Docker sandbox bakes the
        plan into a read-only image and overrides this."""
        return None

    def __enter__(self) -> "RunningApp":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.stop()


class PreparedApp(ABC):
    """A project copy that is ready to start (image built / venv created / setup commands run)."""

    runtime: str = ""

    @abstractmethod
    def start(self) -> RunningApp: ...

    @abstractmethod
    def cleanup(self) -> None:
        """Stop anything still running and delete temp dirs/images created by ``prepare``."""

    def environment(self) -> Dict[str, str]:
        """Facts for the reproduction record (runtime, python, image...)."""
        return {"runtime": self.runtime}

    def __enter__(self) -> "PreparedApp":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.cleanup()


class Sandbox(ABC):
    kind: str = ""

    @abstractmethod
    def prepare(
        self,
        project_root: Path,
        launch: LaunchSpec,
        *,
        probe_dir: Optional[Path] = None,
        probe_env: Optional[Dict[str, str]] = None,
        limits: Optional[ResourceLimits] = None,
        events: Optional[EventLog] = None,
        cancelled: Optional[Callable[[], bool]] = None,
    ) -> PreparedApp: ...
