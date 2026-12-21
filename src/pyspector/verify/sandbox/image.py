"""Docker image generation for the verification sandbox.

Three images, all built through the ``docker build`` CLI from generated Dockerfiles:

* ``pyspector-verify:<hash>`` - the scrubbed project copy (``/app``, root-owned, world-readable) on
  the base image the project declares (else ``python:<major.minor>-slim``), with the system packages
  its container definition installs and the dependencies installed.  Dependency installs and the
  project's setup commands run **only at build time** (network allowed); the image is cached by a
  content hash of the Dockerfile plus the project tree.
* ``pyspector-oracle:<hash>`` - stdlib-only oracle service + HTTP driver (``/oracle``), cached.
* ``pyspector-probe:<run id>`` - a thin layer on top of the project image that bakes the probe
  runtime directory into ``/pyspector-probe`` (no host bind mount); removed when the run ends.

Invariants
----------
* Build commands are written in exec (JSON array) form - no shell interpolation of repository data.
* The runtime user is the non-root uid/gid ``10001``; ``/app`` is never writable by it, except the
  ``seeded_dirs`` of the LaunchSpec (owned by it, so the per-container volume copied from them is).
* Image tags and labels (``pyspector.kind``/``pyspector.run``/``pyspector.hash``) identify what this
  package created; only ``pyspector-probe:*`` images are ever removed by a run.
* Build failures raise ``StartError('build-failed' | 'dependency-install-failed')``.

Python 3.9 compatible, standard library only.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import threading
import time
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Iterator, List, Optional, Sequence

from pyspector.telemetry import EventLog, NullEventLog
from pyspector.verify.sandbox.base import (ALLOWED_SYSTEM_PACKAGES, SYSTEM_PACKAGE_NAME, LaunchSpec, StartError,
                                           VerificationCancelled, mountable, safe_relative, tail_text)
from pyspector.verify.sandbox.limits import ResourceLimits
from pyspector.verify.sandbox.network import DockerCLI, DockerError, label_args

DEFAULT_PYTHON = "3.12"
ORACLE_BASE_PYTHON = "3.12"
APP_UID = 10001
#: Work images: what a run builds (or reuses) to do its work - the project, probe, service, oracle and browser
#: images.  They are removed when the run exits (``remove_work_images``); official base images it pulls stay.
WORK_IMAGE_REPOS = ("pyspector-verify", "pyspector-probe", "pyspector-svc", "pyspector-oracle", "pyspector-browser")
_WORK_IMAGES: set = set()
_WORK_LOCK = __import__("threading").Lock()
_WORK_ATEXIT = [False]


def note_work_image(tag: str) -> str:
    """Record ``tag`` as one of this process's work images (removed at exit); returns it."""
    if isinstance(tag, str) and tag.split(":", 1)[0] in WORK_IMAGE_REPOS:
        with _WORK_LOCK:
            _WORK_IMAGES.add(tag)
            if not _WORK_ATEXIT[0]:
                __import__("atexit").register(remove_work_images)
                _WORK_ATEXIT[0] = True
    return tag


def remove_work_images(docker: str = "docker") -> List[str]:
    """Remove every work image this process recorded (``docker rmi`` without force: an image a container still uses
    - another run's live sandbox - stays) and forget them.  Returns the tags that were removed."""
    import subprocess as _subprocess

    with _WORK_LOCK:
        tags = sorted(_WORK_IMAGES)
        _WORK_IMAGES.clear()
    removed: List[str] = []
    for start in range(0, len(tags), 20):
        batch = tags[start:start + 20]
        try:
            res = _subprocess.run([docker, "rmi"] + batch, capture_output=True, text=True, timeout=300, check=False)
        except (OSError, _subprocess.SubprocessError):
            continue
        removed.extend(t for t in batch if ("Untagged: %s" % t) in (res.stdout or ""))
    return removed


VERIFY_REPO = "pyspector-verify"
ORACLE_REPO = "pyspector-oracle"
PROBE_REPO = "pyspector-probe"
PROBE_DIR_IN_IMAGE = "/pyspector-probe"
# Build-time setup commands (e.g. Django ``migrate``) import the instrumented project, whose modules
# ``import pyspector_probe``.  The probe runtime (alone: no sitecustomize, no plan, no output env) is
# copied here so those imports resolve; without PYSPECTOR_PROBE_OUT/URL the runtime only delegates.
BUILD_PROBE_CONTEXT = "build-probe"
BUILD_PROBE_DIR_IN_IMAGE = "/pyspector-build-probe"
_SCHEMA = "v2"
_ODOO_OFFICIAL_TAG = re.compile(r"^odoo:(?:19|20)\.0$")
_ODOO_OFFICIAL_DIGEST = re.compile(r"^(?:docker\.io/(?:library/)?)?odoo@sha256:[0-9a-f]{64}$")
_build_locks: Dict[str, threading.Lock] = {}
_build_locks_guard = threading.Lock()


class _FairBuildGate:
    """A bounded gate that admits dependency builds in arrival order."""

    def __init__(self, capacity: int) -> None:
        if capacity < 1:
            raise ValueError("Docker build capacity must be positive")
        self.capacity = capacity
        self._active = 0
        self._waiting: Deque[object] = deque()
        self._condition = threading.Condition()

    def acquire(self, cancelled: Optional[Callable[[], bool]] = None) -> None:
        ticket = object()
        with self._condition:
            self._waiting.append(ticket)
            try:
                while True:
                    if cancelled is not None and cancelled():
                        raise VerificationCancelled("verification cancelled while waiting for a Docker build slot")
                    if self._waiting[0] is ticket and self._active < self.capacity:
                        self._waiting.popleft()
                        self._active += 1
                        return
                    self._condition.wait(0.25)
            except BaseException:
                self._waiting.remove(ticket)
                self._condition.notify_all()
                raise

    def release(self) -> None:
        with self._condition:
            if self._active <= 0:
                raise ValueError("Docker build slot released too many times")
            self._active -= 1
            self._condition.notify_all()


@dataclass
class ImageInfo:
    tag: str
    content_hash: str
    base_image: str
    cached: bool


def runtime_base_image(launch: LaunchSpec) -> str:
    """The image a launch builds on: the runtime the project declares (``launch.base_image``), else the official
    image of its interpreter series, else the default."""
    return getattr(launch, "base_image", None) or python_base_image(launch.python_version)


def base_image_digest(cli: DockerCLI, image: str) -> Optional[str]:
    """``name@sha256:...`` of a local base image (what was actually built on), ``None`` when unknown."""
    try:
        done = cli.run(["image", "inspect", "--format", "{{json .RepoDigests}}", image], timeout=30, check=False)
    except Exception:  # noqa: BLE001 - evidence is best effort
        return None
    try:
        digests = json.loads((done.stdout or b"").decode("utf-8", "replace") if isinstance(done.stdout, bytes)
                             else (done.stdout or ""))
    except ValueError:
        return None
    return str(digests[0]) if isinstance(digests, list) and digests else None


def _pinned_odoo_base(cli: DockerCLI, base: str, events: EventLog,
                      cancelled: Optional[Callable[[], bool]]) -> str:
    """Resolve an official Odoo tag before hashing/building its work image.

    A cached ``pyspector-verify`` image must not silently outlive a change to
    ``odoo:19.0`` or ``odoo:20.0``.  ``FROM`` gets the immutable reference, so
    the work-image hash and the evidence describe the same base.
    """
    if not _ODOO_OFFICIAL_TAG.fullmatch(base):
        return base
    with image_lock(base, cancelled=cancelled):
        pinned = base_image_digest(cli, base)
        if pinned is None:
            with build_slot(events=events, kind="project-base-pull", cancelled=cancelled):
                try:
                    pulled = cli.run(["pull", "--quiet", base], timeout=900, check=False,
                                     cancelled=cancelled)
                except DockerError as exc:
                    raise StartError("build-failed", "cannot pull official Odoo image %s: %s" % (base, exc)) from exc
            if pulled.returncode != 0:
                raise StartError("build-failed", "cannot pull official Odoo image %s: %s" % (
                    base, pulled.err.strip()[-300:]))
            pinned = base_image_digest(cli, base)
        if pinned is None or not _ODOO_OFFICIAL_DIGEST.fullmatch(pinned):
            raise StartError("build-failed", "official Odoo image %s has no usable immutable digest" % base)
        events.emit("sandbox.base.pinned", image=base, digest=pinned)
        return pinned


def python_base_image(version: Optional[str]) -> str:
    match = re.match(r"^\s*(\d+)(?:\.(\d+))?", version or "")
    if not match:
        return "python:%s-slim" % DEFAULT_PYTHON
    return "python:%s-slim" % (match.group(1) + ("." + match.group(2) if match.group(2) else ""))


def _exec_form(argv: Sequence[str], mount: Optional[str] = None) -> str:
    return "RUN " + ("%s " % mount if mount else "") + json.dumps(list(argv))


def _pip_cache_mount(base_image: str) -> str:
    """A BuildKit cache for pip, kept between image builds (one per interpreter): a wheel one repository compiled or
    downloaded is reused by the next instead of being built again - image builds are most of a run's CPU.  The cache
    lives only in the build environment (never in an image or a running container) and holds pip's own files."""
    tag = re.sub(r"[^A-Za-z0-9_.-]", "-", base_image.split(":", 1)[-1])
    return "--mount=type=cache,id=pyspector-pip-%s,target=/root/.cache/pip,sharing=locked" % tag


def _suffix(rel: str) -> str:
    return "" if rel == "." else "/" + rel


def write_launch_files(app_dir: Path, launch: LaunchSpec) -> None:
    """The files the launch generates (``extra_files``: an adapter's ``pyspector_requirements.txt``, the Django build
    settings, a copied example configuration), written into a build context's copy of the project: every image that
    installs the launch's requirements needs them."""
    for rel, content in (getattr(launch, "extra_files", None) or {}).items():
        target = Path(app_dir) / safe_relative(rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    _clean_requirement_files(app_dir, launch)


#: what a shell leaves in a requirements file and pip cannot read: UTF-16 text - PowerShell's ``pip freeze >`` or the
#: lines it appends with ``>>`` (``-\x00r\x00 \x00r\x00e\x00q``, ``n\x00u\x00m\x00p\x00y`` from line 13) - and
#: byte order marks inside the file (at line 56): "Invalid requirement" stopped the install
_REQUIREMENT_NOISE = (b"\x00", b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf")


def _clean_requirement_files(app_dir: Path, launch: LaunchSpec) -> None:
    """The launch's requirements files in a build context's copy of the project, without NUL bytes and byte order
    marks (requirement lines are ASCII; never a byte of UTF-8 text): nothing else changes, the project never."""
    for rel in getattr(launch, "requirements_files", None) or []:
        try:
            path = Path(app_dir) / safe_relative(rel)
            data = path.read_bytes()
        except (OSError, ValueError):
            continue
        if b"\x00" not in data and b"\xff\xfe" not in data and b"\xfe\xff" not in data \
                and b"\xef\xbb\xbf" not in data[3:]:
            continue
        for noise in _REQUIREMENT_NOISE:
            data = data.replace(noise, b"")
        try:
            path.write_bytes(data.decode("utf-8", errors="replace").encode("utf-8"))
        except OSError:
            continue


def seeded_dirs(launch: LaunchSpec) -> List[str]:
    """The LaunchSpec's ``seeded_dirs``, normalised; ones Docker's ``--mount`` cannot name are dropped."""
    out: List[str] = []
    for d in launch.seeded_dirs:
        rel = safe_relative(d)
        if mountable(rel) and rel not in out:
            out.append(rel)
    return out


def _requirements_can_be_layered(app_dir: Path, requirements: Sequence[str]) -> bool:
    """Return whether requirement manifests can be installed before the project source is copied.

    A requirements file that refers to the checkout itself needs the complete tree.  Ordinary package
    requirements, including nested requirement/constraint files that the adapter already discovered, do not.
    Keeping those manifests in their own Docker layer lets repair proofs reuse the expensive dependency layer
    when only application source changed.
    """
    if not requirements:
        return False
    try:
        known = {safe_relative(rel) for rel in requirements}
    except ValueError:
        return False
    for rel in known:
        path = app_dir / rel
        if not path.is_file() or path.is_symlink():
            return False
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError):
            return False
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            try:
                words = shlex.split(line, comments=True)
            except ValueError:
                return False
            if not words:
                continue
            first = words[0]
            if first in ("-r", "--requirement", "-c", "--constraint"):
                if len(words) != 2:
                    return False
                try:
                    nested = safe_relative(str(Path(rel).parent / words[1]))
                except ValueError:
                    return False
                if nested not in known:
                    return False
                continue
            for prefix in ("--requirement=", "--constraint="):
                if first.startswith(prefix):
                    try:
                        nested = safe_relative(str(Path(rel).parent / first[len(prefix):]))
                    except ValueError:
                        return False
                    if nested not in known:
                        return False
                    break
            else:
                low = line.lower()
                if (first in ("-e", "--editable") or first.startswith(("-e=", "--editable="))
                        or "file:" in low or re.search(r"(^|\s)\.{0,2}/", line)
                        or re.search(r"(^|\s)~(?:/|$)", line)
                        # the project itself, ``.`` or ``.[extra]``, as the adapters' pyspector_requirements.txt lists
                        # it: installed before the project is copied, pip found nothing there ("Directory '.' is not
                        # installable" in two repositories)
                        or re.match(r"\.{1,2}(?:\[|$)", first)):
                    return False
                if any((word.startswith(("/", "~/", "./", "../"))
                        or ("/" in word and "://" not in word)) for word in words):
                    return False
                direct = re.search(r"@\s*([^\s;]+)", line)
                if direct and not re.match(r"(?:https?|git\+https?|git\+ssh)://", direct.group(1), re.I):
                    return False
    return True


def _source_independent_pip_install(argv: Sequence[str]) -> bool:
    """Whether a pip install command names packages only and can precede ``COPY app/``."""
    args = list(argv)
    if len(args) >= 2 and args[:2] == ["pip", "install"]:
        packages = args[2:]
    elif len(args) >= 4 and args[1:4] == ["-m", "pip", "install"] and args[0] in ("python", "python3"):
        packages = args[4:]
    else:
        return False
    if not packages:
        return False
    for arg in packages:
        low = arg.lower()
        if (arg in (".", "..", "-e", "--editable", "-r", "--requirement", "-c", "--constraint")
                or arg.startswith(("./", "../", "/", "~/", "-e=", "--editable=", "-r=", "--requirement=",
                                   "-c=", "--constraint="))
                or low.startswith("file:") or ("/" in arg and "://" not in arg)):
            return False
    return True


#: The runtime user, written straight into the account files: any base image with a shell takes it (Debian's
#: ``useradd`` and Alpine's ``adduser`` differ).
_USER_STEP = ["sh", "-c", "echo 'pyspector:x:%d:' >> /etc/group && echo 'pyspector:x:%d:%d::/nonexistent:"
              "/usr/sbin/nologin' >> /etc/passwd" % (APP_UID, APP_UID, APP_UID)]
#: The interpreter the dependency installs, the app and the sandbox's own steps run: a base image without it cannot
#: host the app.
_PYTHON_CHECK = ["python", "-c", "import sys"]
#: Where the sandbox puts the ``python`` of a declared image that installs Python as ``python3`` only (Debian's and
#: Ubuntu's ``python3`` package has no ``python``): such a definition makes a virtual environment of that ``python3``
#: and puts it first on ``PATH`` (``python3 -m venv /opt/venv``), and the sandbox does the same.  In five days, 30
#: builds of the online run stopped at the missing ``python``; 12 of them on node, debian, ubuntu or postgres images
#: whose definitions install ``python3`` that way.
PYTHON_VENV = "/opt/pyspector-python"


def python_provide_step(venv: str = PYTHON_VENV, bin_dir: str = "/usr/local/bin") -> List[str]:
    """The build command that gives an image without ``python`` the one its ``python3`` makes: a virtual environment
    (with its ``pip``, as ``python3-venv`` provides), else a ``python`` link to ``python3`` itself, whose ``pip``
    then installs into the distribution's Python (``PIP_BREAK_SYSTEM_PACKAGES``).  An image with ``python``, or
    without ``python3``, is left as it is: the interpreter check that follows says whether it can host the app."""
    return ["sh", "-c", "command -v python >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1 || "
            "python3 -m venv %s || { rm -rf %s; ln -s \"$(command -v python3)\" %s/python; }" % (venv, venv, bin_dir)]


_APK_ADD = "apk add --no-cache"
_APT_INSTALL = "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends"


def system_install_commands(launch: LaunchSpec) -> List[List[str]]:
    """The build commands that install ``launch``'s system packages: those its declared image's definition installs,
    with that definition's own tool, then the allowlisted ones a start remedy added (apt).

    The declared ones are installed as far as the distribution still has them: a definition written for an older
    release names packages its successor dropped (``libgl1-mesa-glx`` on bookworm) or a release whose archive is gone
    (``python:3.9.0-slim-buster``) - its own build fails there too.  The whole list is tried first, then each package
    alone; one that does not install is left out with a line in the build log.  A remedy's packages must install."""
    declared = [p for p in dict.fromkeys(launch.base_packages) if SYSTEM_PACKAGE_NAME.match(str(p))]
    tool = launch.base_package_tool if declared else ""
    commands: List[List[str]] = []
    if tool in ("apk", "apt-get"):
        names = " ".join(declared)
        install, prepare, clean = ((_APK_ADD, "", "") if tool == "apk" else
                                   (_APT_INSTALL, "apt-get update -qq; ", "; rm -rf /var/lib/apt/lists/*"))
        commands.append(["sh", "-c", "%s%s %s || for p in %s; do %s \"$p\" || echo \"pyspector: the declared "
                         "package $p did not install\"; done%s" % (prepare, install, names, names, install, clean)])
    remedies = sorted(p for p in set(launch.system_packages) if p in ALLOWED_SYSTEM_PACKAGES)
    if remedies:
        commands.append(["sh", "-c", "apt-get update -qq && %s %s && rm -rf /var/lib/apt/lists/*"
                         % (_APT_INSTALL, " ".join(remedies))])
    return commands


def environment_markers(launch: LaunchSpec) -> List[str]:
    """The build steps that prepare the base image itself (its system packages, the interpreter check), as a failing
    build names them: a failure there means the dependencies cannot be installed on that image."""
    return [" ".join(argv) for argv in system_install_commands(launch) + [python_provide_step(), _PYTHON_CHECK]]


def render_dockerfile(launch: LaunchSpec, base_image: str, build_probe: bool = False,
                      layer_requirements: bool = False) -> str:
    """The project image Dockerfile (deterministic for a given LaunchSpec build section).

    ``build_probe``: the context holds ``build-probe/`` (the inert probe runtime); setup commands run
    with it on ``PYTHONPATH`` so an instrumented project still imports at build time."""
    workdir = safe_relative(launch.workdir)
    lines = [
        "FROM %s" % base_image,
        "USER root",              # the build steps install as root, whatever user the declared image ends with
        "ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1 "
        "PIP_ROOT_USER_ACTION=ignore",
        _exec_form(_USER_STEP),
        "WORKDIR /app",
    ]
    for argv in system_install_commands(launch):
        lines.append(_exec_form(argv))
    lines.append(_exec_form(python_provide_step()))
    lines.append("ENV PATH=%s/bin:$PATH PIP_BREAK_SYSTEM_PACKAGES=1" % PYTHON_VENV)
    lines.append(_exec_form(_PYTHON_CHECK))
    cache = _pip_cache_mount(base_image)
    if layer_requirements:
        for req in launch.requirements_files:
            rel = safe_relative(req)
            lines.append("COPY " + json.dumps(["app/" + rel, "/app/" + rel]))
        for req in launch.requirements_files:
            lines.append(_exec_form(["pip", "install", "-r", "/app/" + safe_relative(req)], mount=cache))
    early_installs = [argv for argv in launch.install_commands if _source_independent_pip_install(argv)]
    for argv in early_installs:
        lines.append(_exec_form(argv, mount=cache if argv and "pip" in argv[:3] else None))
    lines += ["COPY app/ /app/", "RUN chmod -R a+rX /app",
              "WORKDIR /app" + ("" if workdir == "." else "/" + workdir)]
    if not layer_requirements:
        for req in launch.requirements_files:
            lines.append(_exec_form(["pip", "install", "-r", "/app/" + safe_relative(req)], mount=cache))
    for argv in launch.install_commands:
        if argv in early_installs:
            continue
        lines.append(_exec_form(argv, mount=cache if argv and "pip" in argv[:3] else None))
    if build_probe and launch.setup_commands:
        lines.append("COPY %s/ %s/" % (BUILD_PROBE_CONTEXT, BUILD_PROBE_DIR_IN_IMAGE))
        lines.append("RUN chmod -R a+rX %s" % BUILD_PROBE_DIR_IN_IMAGE)
    from pyspector.verify.services import setup_environment

    setup_env = ["%s=%s" % item for item in sorted(setup_environment(launch).items())] if launch.setup_commands else []
    for argv in launch.setup_commands:
        assignments = (["PYTHONPATH=" + BUILD_PROBE_DIR_IN_IMAGE] if build_probe else []) + setup_env
        if assignments:
            argv = ["env"] + assignments + list(argv)
        lines.append(_exec_form(argv))
    lines.append("RUN chmod -R a+rX /app")
    for rel in seeded_dirs(launch):
        lines.append(_exec_form(["chown", "-R", "%d:%d" % (APP_UID, APP_UID), "/app" + _suffix(rel)]))
    lines += ["USER %d:%d" % (APP_UID, APP_UID), ""]
    return "\n".join(lines)


def tree_hash(root: Path) -> str:
    """sha256 over relative paths, exec bits, symlink targets and file contents (sorted, stable)."""
    h = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        rel_dir = os.path.relpath(dirpath, root)
        for name in sorted(filenames + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]):
            full = os.path.join(dirpath, name)
            rel = os.path.normpath(os.path.join(rel_dir, name)).replace(os.sep, "/")
            h.update(rel.encode("utf-8", "replace") + b"\0")
            if os.path.islink(full):
                h.update(b"L" + os.readlink(full).encode("utf-8", "replace") + b"\0")
                continue
            h.update(b"X" if os.access(full, os.X_OK) else b"-")
            with open(full, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            h.update(b"\0")
    return h.hexdigest()


def classify_build_failure(output: str, install_markers: Sequence[str] = ()) -> str:
    """``dependency-install-failed`` when the failing build step was a dependency install."""
    failing = ""
    for line in output.splitlines():
        if "did not complete successfully" in line or "returned a non-zero code" in line:
            failing = line
    if not failing:
        return "build-failed"
    low = failing.lower()
    if "pip" in low and "install" in low:
        return "dependency-install-failed"
    for marker in install_markers:
        if marker and marker in failing:
            return "dependency-install-failed"
    return "build-failed"


def _lock_for(tag: str) -> threading.Lock:
    with _build_locks_guard:
        return _build_locks.setdefault(tag, threading.Lock())


@contextmanager
def image_lock(tag: str, *, cancelled: Optional[Callable[[], bool]] = None) -> Iterator[None]:
    """Serialize a cache miss for ``tag`` without making cancellation wait behind another long build."""
    lock = _lock_for(tag)
    while True:
        if cancelled is not None and cancelled():
            raise VerificationCancelled("verification cancelled while waiting for image %s" % tag)
        if lock.acquire(timeout=0.25):
            break
    try:
        if cancelled is not None and cancelled():
            raise VerificationCancelled("verification cancelled after acquiring image %s" % tag)
        yield
    finally:
        lock.release()


def image_exists(cli: DockerCLI, tag: str, cancelled: Optional[Callable[[], bool]] = None) -> bool:
    cancel_kw = {"cancelled": cancelled} if cancelled is not None else {}
    return cli.run(["image", "inspect", "--format", "{{.Id}}", tag], timeout=30, check=False,
                   **cancel_kw).returncode == 0


#: Dependency image builds running at once in this process.  They are network/disk bound: one per CPU caused 20
#: simultaneous package installs on the PGX, low CPU use, and no completed proofs.  Keep enough parallelism to
#: hide registry latency without dividing package bandwidth into unusable fragments.
_CPUS = os.cpu_count() or 4


def default_build_concurrency(cpus: int) -> int:
    """Keep dependency builds busy without serialising a large verification host."""
    return max(2, min(16, (max(1, int(cpus)) + 1) // 2))


BUILD_CONCURRENCY = (int(os.environ.get("PYSPECTOR_BUILD_CONCURRENCY", "0") or 0)
                     or default_build_concurrency(_CPUS))
_BUILD_SLOTS = _FairBuildGate(BUILD_CONCURRENCY)
_AUX_BUILD_CONCURRENCY = int(os.environ.get("PYSPECTOR_AUX_BUILD_CONCURRENCY", "0") or 0) or min(4, BUILD_CONCURRENCY)
_AUX_BUILD_SLOTS = _FairBuildGate(_AUX_BUILD_CONCURRENCY)


@contextmanager
def build_slot(*, slots: Any = _BUILD_SLOTS, events: Optional[EventLog] = None, kind: str = "project",
               cancelled: Optional[Callable[[], bool]] = None) -> Iterator[None]:
    """One shared, observable slot for bandwidth-heavy Docker image work."""
    events = events or NullEventLog()
    wait_started = time.monotonic()
    if isinstance(slots, _FairBuildGate):
        slots.acquire(cancelled)
    else:
        while True:
            if cancelled is not None and cancelled():
                raise VerificationCancelled("verification cancelled while waiting for a Docker build slot")
            if slots.acquire(timeout=0.25):
                break
    try:
        if cancelled is not None and cancelled():
            raise VerificationCancelled("verification cancelled after acquiring a Docker build slot")
        events.emit("sandbox.build.slot", kind=kind,
                    wait_s=round(time.monotonic() - wait_started, 6), limit=(
                        _AUX_BUILD_CONCURRENCY if slots is _AUX_BUILD_SLOTS else BUILD_CONCURRENCY))
        yield
    finally:
        slots.release()


def build_image(cli: DockerCLI, tag: str, context: Path, labels: List[str], timeout_s: float,
                install_markers: Sequence[str] = (), *, slots: Any = _BUILD_SLOTS,
                events: Optional[EventLog] = None, kind: str = "project",
                cancelled: Optional[Callable[[], bool]] = None) -> None:
    args = ["build", "--tag", tag, "--progress=plain"] + labels + [str(context)]
    with build_slot(slots=slots, events=events, kind=kind, cancelled=cancelled):
        try:
            cancel_kw = {"cancelled": cancelled} if cancelled is not None else {}
            res = cli.run(args, timeout=timeout_s, check=False, **cancel_kw)
        except DockerError as exc:
            if exc.timed_out:
                raise StartError("build-failed", "docker build timed out after %ds" % timeout_s)
            if exc.missing_binary:
                raise StartError("docker-unavailable", str(exc))
            raise StartError("build-failed", str(exc))
    if res.returncode != 0:
        output = res.err + "\n" + res.out
        raise StartError(classify_build_failure(output, install_markers), tail_text(output.strip()))


def ensure_project_image(
    cli: DockerCLI,
    context_dir: Path,
    launch: LaunchSpec,
    limits: ResourceLimits,
    run_id: str,
    events: Optional[EventLog] = None,
    cancelled: Optional[Callable[[], bool]] = None,
) -> ImageInfo:
    """Build (or reuse) ``pyspector-verify:<hash>`` from ``context_dir/app``.  ``context_dir`` gets a
    ``Dockerfile`` written next to ``app/``."""
    events = events or NullEventLog()
    base = _pinned_odoo_base(cli, runtime_base_image(launch), events, cancelled)
    build_probe = (context_dir / BUILD_PROBE_CONTEXT).is_dir()
    dockerfile = render_dockerfile(
        launch,
        base,
        build_probe=build_probe,
        layer_requirements=_requirements_can_be_layered(context_dir / "app", launch.requirements_files),
    )
    (context_dir / "Dockerfile").write_text(dockerfile, encoding="utf-8")
    hashed = _SCHEMA + "\0" + dockerfile + "\0" + tree_hash(context_dir / "app")
    if build_probe:
        hashed += "\0" + tree_hash(context_dir / BUILD_PROBE_CONTEXT)
    digest = hashlib.sha256(hashed.encode("utf-8")).hexdigest()
    tag = "%s:%s" % (VERIFY_REPO, digest[:20])
    markers = [" ".join(a) for a in launch.install_commands] + environment_markers(launch)
    with image_lock(tag, cancelled=cancelled):
        if image_exists(cli, tag, cancelled):
            events.emit("sandbox.image.cached", tag=tag)
            return ImageInfo(note_work_image(tag), digest, base, True)
        with events.phase("sandbox.image.build", tag=tag, base=base):
            build_image(cli, tag, context_dir,
                        label_args("verify-image", run_id, {"pyspector.hash": digest}),
                        limits.build_timeout_s, markers, events=events, kind="project", cancelled=cancelled)
        return ImageInfo(note_work_image(tag), digest, base, False)


def oracle_sources() -> Dict[str, bytes]:
    here = Path(__file__).resolve().parent.parent / "oracle"
    return {name: (here / name).read_bytes() for name in ("server.py", "client.py")}


def render_oracle_dockerfile() -> str:
    return "\n".join([
        "FROM python:%s-slim" % ORACLE_BASE_PYTHON,
        "ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1",
        "COPY oracle/ /oracle/",
        "RUN chmod -R a+rX /oracle",
        "WORKDIR /oracle",
        "USER %d:%d" % (APP_UID, APP_UID),
        'CMD ["python", "/oracle/server.py", "--host", "0.0.0.0", "--port", "9000", "--state-dir", "/state"]',
        "",
    ])


def ensure_oracle_image(cli: DockerCLI, limits: ResourceLimits, run_id: str, workdir: Path,
                        events: Optional[EventLog] = None,
                        cancelled: Optional[Callable[[], bool]] = None) -> ImageInfo:
    """Build (or reuse) ``pyspector-oracle:<hash>`` from the stdlib-only oracle sources."""
    events = events or NullEventLog()
    sources = oracle_sources()
    dockerfile = render_oracle_dockerfile()
    h = hashlib.sha256((_SCHEMA + "\0" + dockerfile).encode("utf-8"))
    for name in sorted(sources):
        h.update(name.encode() + b"\0" + sources[name] + b"\0")
    digest = h.hexdigest()
    tag = "%s:%s" % (ORACLE_REPO, digest[:20])
    with image_lock(tag, cancelled=cancelled):
        if image_exists(cli, tag, cancelled):
            return ImageInfo(note_work_image(tag), digest, "python:%s-slim" % ORACLE_BASE_PYTHON, True)
        ctx = workdir / "oracle-context"
        (ctx / "oracle").mkdir(parents=True, exist_ok=True)
        for name, data in sources.items():
            (ctx / "oracle" / name).write_bytes(data)
        (ctx / "Dockerfile").write_text(dockerfile, encoding="utf-8")
        with events.phase("sandbox.oracle_image.build", tag=tag):
            build_image(cli, tag, ctx, label_args("oracle-image", run_id, {"pyspector.hash": digest}),
                        limits.build_timeout_s, events=events, kind="oracle", cancelled=cancelled)
        return ImageInfo(note_work_image(tag), digest, "python:%s-slim" % ORACLE_BASE_PYTHON, False)


def build_probe_image(cli: DockerCLI, base_tag: str, probe_dir: Path, run_id: str, limits: ResourceLimits,
                      workdir: Path, events: Optional[EventLog] = None,
                      cancelled: Optional[Callable[[], bool]] = None) -> str:
    """Bake ``probe_dir`` into ``/pyspector-probe`` on top of ``base_tag``; returns the image tag."""
    ctx = workdir / "probe-context"
    if ctx.exists():
        shutil.rmtree(ctx)
    ctx.mkdir(parents=True)
    shutil.copytree(probe_dir, ctx / "probe", symlinks=False, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    dockerfile = "\n".join([
        "FROM %s" % base_tag,
        "USER 0:0",
        "COPY probe/ %s/" % PROBE_DIR_IN_IMAGE,
        "RUN chmod -R a+rX %s" % PROBE_DIR_IN_IMAGE,
        "USER %d:%d" % (APP_UID, APP_UID),
        "",
    ])
    (ctx / "Dockerfile").write_text(dockerfile, encoding="utf-8")
    tag = "%s:%s" % (PROBE_REPO, run_id)
    events = events or NullEventLog()
    with events.phase("sandbox.probe_image.build", tag=tag):
        build_image(cli, tag, ctx, label_args("probe-image", run_id), limits.build_timeout_s,
                    slots=_AUX_BUILD_SLOTS, events=events, kind="probe", cancelled=cancelled)
    return note_work_image(tag)


def remove_probe_image(cli: DockerCLI, tag: str) -> bool:
    """Remove a ``pyspector-probe:*`` image created for one run (never anything else)."""
    if not tag.startswith(PROBE_REPO + ":"):
        raise ValueError("refusing to remove image %r" % (tag,))
    return cli.run(["rmi", "--force", tag], timeout=60, check=False).returncode == 0
