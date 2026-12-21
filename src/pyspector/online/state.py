"""Durable on-disk state of one ``pyspector online`` run directory (``--state-dir``).

Layout::

    <state-dir>/online.lock        exclusive instance lock (JSON metadata: pid, host, run id, heartbeat)
    <state-dir>/state.json         run state + config snapshot (atomic writes)
    <state-dir>/queue.sqlite       durable repository queue (see ``queue.py``)
    <state-dir>/events.jsonl       structured timing/outcome events
    <state-dir>/stop.flag          graceful-stop request (created by ``request_stop``)
    <state-dir>/runs/<owner>__<repo>/   per-repository artifacts

Invariants:
* Every JSON file is written with tmp file + fsync + ``os.replace`` so readers never see a torn file.
* ``InstanceLock`` is exclusive across processes.  On POSIX it holds ``flock`` on the lock file, on
  Windows ``msvcrt.locking`` on a far byte, and otherwise falls back to ``O_EXCL`` creation with
  stale detection (dead pid on the same host, or a heartbeat older than ``stale_after``).  The
  OS-level backends release automatically when the holder dies, so a ``kill -9`` never wedges a run.
* Repository directory names are derived by ``repo_dirname`` and can never escape ``runs/``: only
  ``[A-Za-z0-9._-]`` survive, dots never lead, and any altered name gets a hash suffix so distinct
  hostile names cannot collide with benign ones.
* The module imports on every platform (``fcntl`` / ``msvcrt`` are imported lazily).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import socket
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Union

LOCK_NAME = "online.lock"
STATE_NAME = "state.json"
QUEUE_NAME = "queue.sqlite"
EVENTS_NAME = "events.jsonl"
STOP_NAME = "stop.flag"
RUNS_DIR = "runs"
STATE_VERSION = 1
DEFAULT_STALE_AFTER = 300.0

PathLike = Union[str, os.PathLike]


class LockHeldError(RuntimeError):
    """Another live process holds the instance lock."""

    def __init__(self, path: Path, holder: Optional[Dict[str, Any]]) -> None:
        self.path = path
        self.holder = holder or {}
        who = ""
        if holder:
            who = " (pid %s on %s, run %s)" % (holder.get("pid"), holder.get("host"), holder.get("run_id"))
        super().__init__("online state directory is locked by another process%s: %s" % (who, path))


# ---------------------------------------------------------------------------- atomic JSON

def _fsync_dir(directory: Path) -> None:
    if os.name == "nt":
        return
    try:
        fd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def atomic_write_bytes(path: PathLike, data: bytes) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(".%s.%d.%s.tmp" % (target.name, os.getpid(), secrets.token_hex(4)))
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp), str(target))
    except BaseException:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise
    _fsync_dir(target.parent)


def atomic_write_json(path: PathLike, obj: Any) -> None:
    atomic_write_bytes(path, (json.dumps(obj, indent=2, sort_keys=True, default=str) + "\n").encode("utf-8"))


def read_json(path: PathLike, default: Any = None) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


# ---------------------------------------------------------------------------- naming

_SAFE = re.compile(r"[^A-Za-z0-9._-]")


def repo_dirname(full_name: str) -> str:
    """Filesystem-safe ``owner__repo`` directory name (one path component, never ``.`` / ``..``).

    Benign GitHub names map to exactly ``owner__repo``; anything that had to be altered (hostile
    characters, leading dots, over-long parts, an embedded ``__``) gets an 8-hex hash suffix of the
    original so distinct inputs cannot collide.
    """
    text = str(full_name)
    owner, sep, repo = text.partition("/")
    if not sep:
        owner, repo = "_", text
    cleaned = []
    altered = False
    for part in (owner, repo):
        c = _SAFE.sub("_", part)
        c = re.sub(r"^\.+", lambda m: "_" * len(m.group(0)), c)
        c = c[:80]
        if c != part or not c or "__" in c:
            altered = True
        cleaned.append(c or "_")
    name = "%s__%s" % (cleaned[0], cleaned[1])
    if altered:
        digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:8]
        name = "%s-%s" % (name, digest)
    return name


def new_run_id(now: Optional[datetime] = None) -> str:
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return "%s-%s" % (moment.strftime("%Y%m%dT%H%M%SZ"), uuid.uuid4().hex[:8])


# ---------------------------------------------------------------------------- liveness

def pid_alive(pid: int) -> bool:
    """Whether ``pid`` is a live process (never signals it)."""
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
            if not handle:
                return False
            try:
                code = ctypes.c_ulong()
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return code.value == 259  # STILL_ACTIVE
                return True
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


# ---------------------------------------------------------------------------- lock

def _backend_default() -> str:
    try:
        import fcntl  # noqa: F401

        return "flock"
    except ImportError:
        pass
    try:
        import msvcrt  # noqa: F401

        return "msvcrt"
    except ImportError:
        return "excl"


_WIN_LOCK_OFFSET = 1 << 30


class InstanceLock:
    """Exclusive lock on ``online.lock``.  Use as a context manager or via ``acquire``/``release``."""

    def __init__(self, path: PathLike, *, run_id: str = "", stale_after: float = DEFAULT_STALE_AFTER,
                 backend: Optional[str] = None, clock=time.time) -> None:
        self.path = Path(path)
        self.run_id = run_id
        self.stale_after = stale_after
        self.backend = backend or _backend_default()
        if self.backend not in ("flock", "msvcrt", "excl"):
            raise ValueError("unknown lock backend %r" % self.backend)
        self._clock = clock
        self._fd: Optional[int] = None
        self._held = False

    # -- metadata
    def _meta(self) -> Dict[str, Any]:
        return {"pid": os.getpid(), "host": socket.gethostname(), "run_id": self.run_id,
                "acquired_at": self._acquired, "heartbeat": self._clock()}

    def read_holder(self) -> Optional[Dict[str, Any]]:
        data = read_json(self.path)
        return data if isinstance(data, dict) else None

    def is_stale(self, holder: Optional[Dict[str, Any]]) -> bool:
        """Metadata-only staleness (used by the ``excl`` backend and for reporting)."""
        if not holder:
            return True
        try:
            pid = int(holder.get("pid"))
            beat = float(holder.get("heartbeat", 0))
        except (TypeError, ValueError):
            return True
        if holder.get("host") == socket.gethostname() and not pid_alive(pid):
            return True
        return (self._clock() - beat) > self.stale_after

    # -- acquisition
    def acquire(self) -> "InstanceLock":
        if self._held:
            return self
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._acquired = self._clock()
        if self.backend == "excl":
            self._acquire_excl()
        else:
            self._acquire_os()
        self._held = True
        return self

    def _write_meta_fd(self) -> None:
        assert self._fd is not None
        data = (json.dumps(self._meta()) + "\n").encode("utf-8")
        os.lseek(self._fd, 0, os.SEEK_SET)
        os.ftruncate(self._fd, 0)
        os.write(self._fd, data)
        try:
            os.fsync(self._fd)
        except OSError:
            pass

    def _acquire_os(self) -> None:
        fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if self.backend == "flock":
                import fcntl

                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except (BlockingIOError, PermissionError, OSError):
                    raise LockHeldError(self.path, self.read_holder()) from None
            else:
                import msvcrt  # type: ignore[import-not-found]

                os.lseek(fd, _WIN_LOCK_OFFSET, os.SEEK_SET)
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
                except OSError:
                    raise LockHeldError(self.path, self.read_holder()) from None
            self._fd = fd
            self._write_meta_fd()
        except BaseException:
            if self._fd is None:
                os.close(fd)
            raise

    def _acquire_excl(self) -> None:
        for _ in range(5):
            try:
                fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                holder = self.read_holder()
                if not self.is_stale(holder):
                    raise LockHeldError(self.path, holder) from None
                # Break the stale lock: only one contender wins the rename.
                grave = self.path.with_name("%s.stale.%d.%s" % (self.path.name, os.getpid(), secrets.token_hex(3)))
                try:
                    os.rename(str(self.path), str(grave))
                except OSError:
                    continue
                try:
                    os.unlink(str(grave))
                except OSError:
                    pass
                continue
            self._fd = fd
            self._write_meta_fd()
            return
        raise LockHeldError(self.path, self.read_holder())

    def heartbeat(self) -> None:
        """Refresh the metadata timestamp (needed by the ``excl`` backend's staleness test)."""
        if self._held and self._fd is not None:
            self._write_meta_fd()

    def release(self) -> None:
        if not self._held or self._fd is None:
            return
        fd, self._fd, self._held = self._fd, None, False
        try:
            if self.backend == "excl":
                try:
                    os.unlink(str(self.path))
                except OSError:
                    pass
            else:
                # Empty the metadata while still holding the lock so a later reader sees no holder.
                try:
                    os.ftruncate(fd, 0)
                except OSError:
                    pass
                if self.backend == "flock":
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_UN)
                else:
                    import msvcrt  # type: ignore[import-not-found]

                    os.lseek(fd, _WIN_LOCK_OFFSET, os.SEEK_SET)
                    try:
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
                    except OSError:
                        pass
        finally:
            os.close(fd)

    @property
    def held(self) -> bool:
        return self._held

    def __enter__(self) -> "InstanceLock":
        return self.acquire()

    def __exit__(self, *exc: Any) -> None:
        self.release()


def lock_is_held(path: PathLike, *, backend: Optional[str] = None, stale_after: float = DEFAULT_STALE_AFTER) -> bool:
    """Whether a live process holds ``path`` (probes by trying to take and drop the lock)."""
    p = Path(path)
    if not p.exists():
        return False
    probe = InstanceLock(p, stale_after=stale_after, backend=backend)
    if probe.backend == "excl":
        return not probe.is_stale(probe.read_holder())
    try:
        probe.acquire()
    except LockHeldError:
        return True
    except OSError:
        return False
    probe.release()
    return False


# ---------------------------------------------------------------------------- run dir

class RunDir:
    """Handle to a state directory.  Creating the object creates the directory skeleton."""

    def __init__(self, root: PathLike, *, run_id: Optional[str] = None, stale_after: float = DEFAULT_STALE_AFTER,
                 lock_backend: Optional[str] = None) -> None:
        self.root = Path(root).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.runs_dir = self.root / RUNS_DIR
        self.runs_dir.mkdir(exist_ok=True)
        self.run_id = run_id or new_run_id()
        self.lock = InstanceLock(self.lock_path, run_id=self.run_id, stale_after=stale_after, backend=lock_backend)

    # -- paths
    @property
    def lock_path(self) -> Path:
        return self.root / LOCK_NAME

    @property
    def state_path(self) -> Path:
        return self.root / STATE_NAME

    @property
    def queue_path(self) -> Path:
        return self.root / QUEUE_NAME

    @property
    def events_path(self) -> Path:
        return self.root / EVENTS_NAME

    @property
    def stop_path(self) -> Path:
        return self.root / STOP_NAME

    def repo_dir(self, full_name: str, *, create: bool = False) -> Path:
        path = self.runs_dir / repo_dirname(full_name)
        # Defence in depth: the sanitised name must be a direct child of runs/.
        if path.parent != self.runs_dir:
            raise ValueError("unsafe repository name: %r" % (full_name,))
        if create:
            path.mkdir(parents=True, exist_ok=True)
        return path

    def source_dir(self, full_name: str, revision: str = "", source_kind: str = "git",
                   *, create: bool = False) -> Path:
        """Evidence directory for a source revision; legacy Git paths stay unchanged.

        Marketplace listing URLs are stable across ZIP updates.  A full archive digest
        in the directory name keeps the earlier release's evidence available for
        independent review and benchmark hydration.
        """
        if source_kind == "git":
            return self.repo_dir(full_name, create=create)
        if source_kind != "odoo_apps" or not re.fullmatch(r"sha256:[0-9a-f]{64}", revision):
            raise ValueError("unsafe artifact source identity")
        path = self.runs_dir / (repo_dirname(full_name) + "__sha256_" + revision[7:])
        if path.parent != self.runs_dir:
            raise ValueError("unsafe artifact source path")
        if create:
            path.mkdir(parents=True, exist_ok=True)
        return path

    # -- state
    def read_state(self) -> Dict[str, Any]:
        data = read_json(self.state_path, None)
        return data if isinstance(data, dict) else {}

    def write_state(self, **updates: Any) -> Dict[str, Any]:
        state = self.read_state()
        state.setdefault("version", STATE_VERSION)
        state.update(updates)
        state["updated_at"] = _iso_now()
        atomic_write_json(self.state_path, state)
        return state

    def start_run(self, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Record the start of this run with a config snapshot (the previous run id is kept)."""
        previous = self.read_state()
        extra: Dict[str, Any] = {}
        if previous.get("run_id") and previous.get("run_id") != self.run_id:
            extra["previous_run_id"] = previous["run_id"]
            extra["resumed"] = True
        snapshot = snapshot_config(config or {})
        return self.write_state(run_id=self.run_id, started_at=_iso_now(), status="running", config=snapshot,
                                pid=os.getpid(), **extra)

    def finish_run(self, status: str = "finished", **extra: Any) -> Dict[str, Any]:
        return self.write_state(status=status, finished_at=_iso_now(), **extra)

    # -- graceful stop
    def request_stop(self, reason: str = "requested") -> None:
        atomic_write_json(self.stop_path, {"reason": reason, "at": _iso_now(), "pid": os.getpid()})

    def stop_requested(self) -> bool:
        return self.stop_path.exists()

    def clear_stop(self) -> None:
        try:
            self.stop_path.unlink()
        except FileNotFoundError:
            pass


def _iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


_SECRET_KEY = re.compile(r"token|secret|password|passwd|credential|api[_-]?key|authorization", re.I)


def snapshot_config(config: Dict[str, Any]) -> Dict[str, Any]:
    """JSON-safe copy of ``config`` with secret-looking values redacted and paths stringified."""
    def clean(value: Any, key: str = "") -> Any:
        if _SECRET_KEY.search(key) and value not in (None, "", False):
            return "***"
        if isinstance(value, dict):
            return {str(k): clean(v, str(k)) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
        if isinstance(value, (list, tuple, set, frozenset)):
            items = sorted(value, key=str) if isinstance(value, (set, frozenset)) else value
            return [clean(v, key) for v in items]
        if isinstance(value, (str, int, float, bool)) or value is None:
            return value
        return str(value)

    return clean(dict(config))
