"""Host resource detection, concurrency planning, Docker limits, wall-clock budgets and job slots.

Invariants:
* ``plan_resources`` is pure given a ``HostInfo``: concurrency = min(CPU-bound, memory-bound),
  never below 1, never above ``max_concurrency``; an explicit ``--concurrency`` overrides the
  automatic value (but is still reported with the auto value for transparency).
* ``Budget`` uses an injectable monotonic clock; ``remaining()`` never goes negative, an unbounded
  budget (``total_s=None``) reports ``inf`` and is never expired.  The last ``drain_s`` seconds are
  reserved: ``accepting_work()`` turns false once only the drain window is left.
* ``JobSlots`` is a bounded semaphore with an in-use counter; releasing more than acquired raises.
"""
from __future__ import annotations

import math
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, Iterator, Optional, Tuple

GIB = 1024 ** 3
DEFAULT_UTILIZATION = 0.8
DEFAULT_DOCKER_CPUS = 1.0
DEFAULT_DOCKER_MEMORY = "2g"
DEFAULT_PIDS_LIMIT = 512
DEFAULT_DRAIN_MINUTES = 15
DEFAULT_MAX_CONCURRENCY = 16
RESERVED_MEMORY_GIB = 1.0

#: Per-phase wall-clock timeouts (seconds), option names mirror the CLI (``--clone-timeout`` ...).  ``verify_extended``
#: replaces ``verify`` once a finding of the repository reached its sink (``--verify-extended-timeout``).
DEFAULT_PHASE_TIMEOUTS: Dict[str, int] = {
    "clone": 120, "scan": 600, "startup": 180, "verify": 900, "verify_extended": 1800, "fix": 1200,
}

_MEM_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([kmgt]?)(?:i?b)?\s*$", re.I)


def parse_memory(text: Any) -> int:
    """``'2g'``, ``'512m'``, ``'1.5GiB'`` or a plain byte count -> bytes (strictly positive)."""
    if isinstance(text, (int, float)) and not isinstance(text, bool):
        value = int(text)
    else:
        m = _MEM_RE.match(str(text))
        if not m:
            raise ValueError("invalid memory size %r (expected e.g. 512m, 2g)" % (text,))
        factor = {"": 1, "k": 1024, "m": 1024 ** 2, "g": GIB, "t": 1024 ** 4}[m.group(2).lower()]
        value = int(float(m.group(1)) * factor)
    if value <= 0:
        raise ValueError("memory must be positive: %r" % (text,))
    return value


def format_memory(num_bytes: int) -> str:
    """Docker ``--memory`` spelling (``2g`` / ``512m``)."""
    if num_bytes % GIB == 0:
        return "%dg" % (num_bytes // GIB)
    if num_bytes % (1024 ** 2) == 0:
        return "%dm" % (num_bytes // (1024 ** 2))
    return "%db" % num_bytes


@dataclass
class HostInfo:
    cpus: int
    memory_gib: float
    memory_available_gib: Optional[float] = None
    platform: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _read_text(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


def _cgroup_cpu_limit() -> Optional[float]:
    text = _read_text("/sys/fs/cgroup/cpu.max")
    if text:
        quota, _, period = text.strip().partition(" ")
        if quota != "max" and quota.isdigit() and period.isdigit() and int(period) > 0:
            return int(quota) / int(period)
    return None


def _cgroup_mem_limit() -> Optional[int]:
    text = _read_text("/sys/fs/cgroup/memory.max")
    if text and text.strip().isdigit():
        return int(text.strip())
    return None


def _total_memory_bytes() -> Optional[int]:
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError, AttributeError):
        pass
    if sys.platform == "win32":  # pragma: no cover - Windows only
        try:
            import ctypes

            class _Mem(ctypes.Structure):
                _fields_ = [("l", ctypes.c_ulong), ("p", ctypes.c_ulong), ("total", ctypes.c_ulonglong),
                            ("avail", ctypes.c_ulonglong), ("a", ctypes.c_ulonglong), ("b", ctypes.c_ulonglong),
                            ("c", ctypes.c_ulonglong), ("d", ctypes.c_ulonglong), ("e", ctypes.c_ulonglong)]

            st = _Mem()
            st.l = ctypes.sizeof(_Mem)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st))  # type: ignore[attr-defined]
            return int(st.total)
        except Exception:
            return None
    return None


def _available_memory_bytes() -> Optional[int]:
    text = _read_text("/proc/meminfo")
    if text:
        m = re.search(r"^MemAvailable:\s+(\d+)\s+kB", text, re.M)
        if m:
            return int(m.group(1)) * 1024
    if sys.platform == "darwin":
        try:
            out = subprocess.run(["vm_stat"], capture_output=True, text=True, timeout=5).stdout
            page = re.search(r"page size of (\d+) bytes", out)
            size = int(page.group(1)) if page else 4096
            free = 0
            for label in ("Pages free", "Pages inactive", "Pages speculative"):
                m = re.search(r"%s:\s+(\d+)\." % label, out)
                if m:
                    free += int(m.group(1))
            return free * size or None
        except (OSError, subprocess.SubprocessError, ValueError):
            return None
    return None


def docker_capacity(timeout: float = 10.0) -> Optional[Tuple[int, int]]:
    """``(cpus, memory bytes)`` the Docker daemon can give containers (Docker Desktop runs them in a VM smaller
    than the host), or ``None`` when Docker does not answer."""
    try:
        out = subprocess.run(["docker", "info", "--format", "{{.NCPU}} {{.MemTotal}}"], capture_output=True,
                             text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    parts = (out.stdout or "").split()
    if out.returncode != 0 or len(parts) != 2 or not all(p.isdigit() for p in parts):
        return None
    cpus, memory = int(parts[0]), int(parts[1])
    return (cpus, memory) if cpus > 0 and memory > 0 else None


def docker_root_dir(timeout: float = 10.0) -> Optional[str]:
    """Docker's data root (images, containers, build cache: ``/var/lib/docker`` by default), or ``None`` when Docker
    does not answer.  Under Docker Desktop the path is inside its VM, not on this host."""
    try:
        out = subprocess.run(["docker", "info", "--format", "{{.DockerRootDir}}"], capture_output=True, text=True,
                             timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    root = (out.stdout or "").strip()
    return root if out.returncode == 0 and root.startswith("/") else None


def detect_host(docker: bool = False) -> HostInfo:
    """Best-effort host CPU/memory (honours Linux cgroup limits and CPU affinity).  With ``docker``, capped by what
    the Docker daemon can give containers (the Docker Desktop VM)."""
    try:
        cpus = len(os.sched_getaffinity(0))  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        cpus = os.cpu_count() or 1
    limit = _cgroup_cpu_limit()
    if limit is not None:
        cpus = max(1, min(cpus, int(math.floor(limit))))
    total = _total_memory_bytes()
    cg = _cgroup_mem_limit()
    if cg is not None and (total is None or cg < total):
        total = cg
    avail = _available_memory_bytes()
    if avail is not None and total is not None:
        avail = min(avail, total)
    platform = sys.platform
    if docker:
        capacity = docker_capacity()
        if capacity is not None:
            d_cpus, d_mem = capacity
            if d_cpus < cpus or total is None or d_mem < total:
                platform += "+docker-vm"
            cpus = min(cpus, d_cpus)
            total = d_mem if total is None else min(total, d_mem)
            if avail is not None:
                avail = min(avail, total)
    return HostInfo(cpus=max(1, cpus), memory_gib=round((total or 4 * GIB) / GIB, 2),
                    memory_available_gib=round(avail / GIB, 2) if avail else None, platform=platform)


@dataclass
class DockerLimits:
    cpus: float = DEFAULT_DOCKER_CPUS
    memory: str = DEFAULT_DOCKER_MEMORY
    pids: int = DEFAULT_PIDS_LIMIT

    def validate(self) -> "DockerLimits":
        if self.cpus <= 0:
            raise ValueError("docker cpus must be positive")
        if self.pids < 16:
            raise ValueError("pids limit must be at least 16")
        parse_memory(self.memory)
        return self

    @property
    def memory_bytes(self) -> int:
        return parse_memory(self.memory)

    def to_args(self) -> list:
        return ["--cpus", ("%g" % self.cpus), "--memory", self.memory, "--pids-limit", str(self.pids)]


@dataclass
class ResourcePlan:
    host: HostInfo
    utilization: float
    concurrency: int
    auto_concurrency: int
    limits: DockerLimits
    run_minutes: Optional[float] = None
    drain_minutes: float = DEFAULT_DRAIN_MINUTES
    phase_timeouts: Dict[str, int] = field(default_factory=lambda: dict(DEFAULT_PHASE_TIMEOUTS))
    notes: list = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"host": self.host.to_dict(), "utilization": self.utilization, "concurrency": self.concurrency,
                "auto_concurrency": self.auto_concurrency, "limits": asdict(self.limits),
                "run_minutes": self.run_minutes, "drain_minutes": self.drain_minutes,
                "phase_timeouts": dict(self.phase_timeouts), "notes": list(self.notes)}

    def budget(self, clock: Callable[[], float] = time.monotonic) -> "Budget":
        return Budget(None if self.run_minutes is None else self.run_minutes * 60.0,
                      drain_s=self.drain_minutes * 60.0, clock=clock)

    def slots(self) -> "JobSlots":
        return JobSlots(self.concurrency)

    def render(self) -> str:
        lines = ["host: %d CPUs, %.1f GiB RAM (%.1f GiB available)" % (
                    self.host.cpus, self.host.memory_gib,
                    self.host.memory_available_gib if self.host.memory_available_gib is not None else float("nan")),
                 "utilization cap: %d%%" % round(self.utilization * 100),
                 "concurrency: %d (auto %d)" % (self.concurrency, self.auto_concurrency),
                 "per-job docker limits: --cpus %g --memory %s --pids-limit %d" % (
                     self.limits.cpus, self.limits.memory, self.limits.pids)]
        if self.run_minutes is not None:
            lines.append("run budget: %g min (last %g min reserved for draining)" % (self.run_minutes,
                                                                                    self.drain_minutes))
        lines.append("phase timeouts (s): " + ", ".join("%s=%d" % kv for kv in sorted(self.phase_timeouts.items())))
        lines.extend("note: " + n for n in self.notes)
        return "\n".join(lines)


def auto_concurrency(host: HostInfo, limits: DockerLimits, utilization: float = DEFAULT_UTILIZATION,
                     max_concurrency: int = DEFAULT_MAX_CONCURRENCY) -> int:
    """How many jobs fit: CPU share and memory share (after a fixed host reserve) each bound the count."""
    if not 0 < utilization <= 1:
        raise ValueError("utilization must be in (0, 1]")
    by_cpu = int(math.floor(host.cpus * utilization / limits.cpus))
    usable_mem = max(0.0, host.memory_gib * utilization - RESERVED_MEMORY_GIB)
    by_mem = int(math.floor(usable_mem * GIB / limits.memory_bytes))
    return max(1, min(by_cpu, by_mem, max_concurrency))


def plan_resources(host: Optional[HostInfo] = None, *, utilization: float = DEFAULT_UTILIZATION,
                   concurrency: Optional[int] = None, limits: Optional[DockerLimits] = None,
                   run_minutes: Optional[float] = None, drain_minutes: float = DEFAULT_DRAIN_MINUTES,
                   phase_timeouts: Optional[Dict[str, int]] = None,
                   max_concurrency: int = DEFAULT_MAX_CONCURRENCY) -> ResourcePlan:
    host = host or detect_host()
    limits = (limits or DockerLimits()).validate()
    auto = auto_concurrency(host, limits, utilization, max_concurrency)
    notes = []
    chosen = auto
    if concurrency is not None:
        if concurrency < 1:
            raise ValueError("concurrency must be >= 1")
        chosen = concurrency
        if concurrency > auto:
            notes.append("requested concurrency %d exceeds the host-supported %d at %d%% utilization"
                         % (concurrency, auto, round(utilization * 100)))
    if run_minutes is not None:
        if run_minutes <= 0:
            raise ValueError("run_minutes must be positive")
        if drain_minutes >= run_minutes:
            drain_minutes = run_minutes / 4.0
            notes.append("drain window clamped to a quarter of the run budget")
    timeouts = dict(DEFAULT_PHASE_TIMEOUTS)
    for k, v in (phase_timeouts or {}).items():
        if v <= 0:
            raise ValueError("timeout for %s must be positive" % k)
        timeouts[k] = int(v)
    return ResourcePlan(host, utilization, chosen, auto, limits, run_minutes, drain_minutes, timeouts, notes)


class Budget:
    """Wall-clock budget with a reserved drain window; the clock is injectable (monotonic seconds)."""

    def __init__(self, total_s: Optional[float], *, drain_s: float = 0.0,
                 clock: Callable[[], float] = time.monotonic) -> None:
        if total_s is not None and total_s <= 0:
            raise ValueError("budget must be positive")
        if drain_s < 0 or (total_s is not None and drain_s > total_s):
            raise ValueError("drain window must be within the budget")
        self.total_s = total_s
        self.drain_s = drain_s
        self._clock = clock
        self._start = clock()

    def elapsed(self) -> float:
        return max(0.0, self._clock() - self._start)

    def remaining(self) -> float:
        if self.total_s is None:
            return math.inf
        return max(0.0, self.total_s - self.elapsed())

    def expired(self) -> bool:
        return self.total_s is not None and self.remaining() <= 0.0

    def accepting_work(self) -> bool:
        """False once only the drain window is left (no new repositories should start)."""
        if self.total_s is None:
            return True
        return self.remaining() > self.drain_s

    def phase_timeout(self, configured: float, *, floor: float = 1.0) -> float:
        """``configured`` capped to the time left (but at least ``floor`` seconds)."""
        return max(floor, min(float(configured), self.remaining()))

    def to_dict(self) -> Dict[str, Any]:
        rem = self.remaining()
        return {"total_s": self.total_s, "drain_s": self.drain_s, "elapsed_s": round(self.elapsed(), 3),
                "remaining_s": None if math.isinf(rem) else round(rem, 3)}


class JobSlots:
    """Counting semaphore for concurrent jobs, with introspection and a live limit.

    ``size`` is the hard maximum (the number of workers); ``limit`` (1..size, default ``size``) is how many may run
    at once right now.  Lowering the limit never interrupts a running job: new acquisitions wait until enough
    jobs have finished."""

    def __init__(self, size: int) -> None:
        if size < 1:
            raise ValueError("slots must be >= 1")
        self.size = size
        self._limit = size
        self._cond = threading.Condition()
        self._in_use = 0

    @property
    def in_use(self) -> int:
        with self._cond:
            return self._in_use

    @property
    def limit(self) -> int:
        with self._cond:
            return self._limit

    @property
    def free(self) -> int:
        with self._cond:
            return max(0, self._limit - self._in_use)

    def set_limit(self, limit: Optional[int]) -> int:
        """Set the live limit (``None``: back to ``size``), clamped to 1..size; returns the applied limit."""
        with self._cond:
            self._limit = self.size if limit is None else max(1, min(self.size, int(limit)))
            self._cond.notify_all()
            return self._limit

    def acquire(self, blocking: bool = True, timeout: Optional[float] = None) -> bool:
        with self._cond:
            if not blocking:
                if self._in_use >= self._limit:
                    return False
            elif not self._cond.wait_for(lambda: self._in_use < self._limit, timeout):
                return False
            self._in_use += 1
            return True

    def release(self) -> None:
        with self._cond:
            if self._in_use <= 0:
                raise ValueError("released more slots than acquired")
            self._in_use -= 1
            self._cond.notify_all()

    @contextmanager
    def slot(self, timeout: Optional[float] = None) -> Iterator[None]:
        if not self.acquire(True, timeout):
            raise TimeoutError("no job slot available")
        try:
            yield
        finally:
            self.release()


def free_disk_gib(path: str) -> Optional[float]:
    try:
        return shutil.disk_usage(path).free / GIB
    except OSError:
        return None
