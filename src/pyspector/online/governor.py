"""Live CPU, memory and disk monitoring that keeps the whole machine near a utilization target (as JSSpector).

The plan sizes the job pool once, from what one container *may* use (its ``--cpus`` and ``--memory`` caps); a
verification uses far less most of the time (a build burst, then mostly idle probing), so the planned pool
leaves the machine idle.  While the run works, :class:`Governor` samples the machine every few seconds and moves
the live job limit between a floor and a ceiling:

* **memory** first: at or above ``target + 7%`` (or under Linux memory pressure) a quarter of the slots are shed,
  because exhausting memory kills containers;
* **CPU** above ``target + 8%`` (averaged over two minutes) sheds one slot;
* **disk**: below ``min_free_gib`` free on the state directory's volume no slot is added and one is shed per
  cooldown (nothing is ever deleted: Docker resources other than PySpector's own are never touched);
* one slot is **added** only when CPU and memory both have headroom (``target - 10%``), every slot is busy, work
  is waiting and the previous change has had time to show in the samples.

What is measured: on Linux ``/proc/stat`` (CPU), ``/proc/meminfo`` and PSI (memory); on macOS ``top`` (CPU
usage) and, when containers run in the Docker Desktop VM, ``docker stats`` (memory used in the VM), since the
VM's memory is what containers exhaust.  A manual limit from the dashboard (``+``/``-``) turns the governor off
until ``a`` (auto) hands the limit back.

The **Docker verification slots** (how many repositories build and verify at once, at most the controller's
ceiling) are governed from the same samples with JSSpector's rule for its Docker slots
(:func:`govern_verification`): memory over the band or memory stalls shed a quarter, CPU over the band sheds one,
I/O stalls (PSI ``io full``, averaged over two minutes) at or above :data:`IO_PRESSURE_STOP` shed one while every
slot is busy (never below :data:`IO_MIN_CEILING_SHARE` of the ceiling), and one slot comes back only when CPU and
memory have headroom, I/O is under its set point, downloads are under the link's ceiling, every slot is busy with
work waiting and the last change has had time to show.  The band (shed above ``target + 7/8%``, add below
``target - 10%``), the two-minute averages and the cooldowns (a slot is added at most every 150 s, after any
change) are its hysteresis.  Without pressure stall information (macOS, a kernel without PSI) the slots stay
fixed at the ceiling, as before.  A manual limit (``control.json`` ``verify_slots``, the dashboard's ``[``/``]``)
holds until ``a``; only the memory guard may still lower it.

:class:`DiskFloor` is the free-disk floor (``--min-free-gb``) of the state directory's volume and of Docker's data
root: below it no new clone, image build or verification starts; work waits and resumes above it.  The BuildKit
cache is only measured (:func:`buildkit_cache_usage`): its records carry no labels, so it cannot be limited to
PySpector's own and the run never prunes it (the daemon may be shared with other tools).

Python 3.9 compatible; stdlib only.
"""
from __future__ import annotations

import math
import os
import re
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from pyspector.online.resources import GIB, free_disk_gib

SAMPLE_INTERVAL_S = 5.0
CPU_WINDOW_S = 120.0
INCREASE_COOLDOWN_S = 150.0          # a new verification needs this long to reach its build burst
CPU_DECREASE_COOLDOWN_S = 60.0
MEMORY_DECREASE_COOLDOWN_S = 30.0
DISK_DECREASE_COOLDOWN_S = 60.0
CPU_HIGH_MARGIN = 0.08
CPU_LOW_MARGIN = 0.10
MEMORY_HIGH_MARGIN = 0.07
MEMORY_LOW_MARGIN = 0.10
MEMORY_PRESSURE_STOP = 10.0          # PSI "full avg10" percent: tasks stalled on memory
MEMORY_PRESSURE_MIN_USED = 0.5       # ... counted only with at least half the memory in use
VM_RESERVE_GIB = 1.0                 # the Docker VM's own kernel and daemons
DEFAULT_MIN_FREE_GIB = 10.0
MAX_GOVERNED_SLOTS = 64
#: JSSpector's I/O set point: PSI ``io full`` percent (every non-idle task stalled on storage), averaged over the CPU
#: window.  Image builds and dependency installs write hundreds of thousands of small files; past it each added build
#: only stretches every build while the CPUs sit idle (the PGX ran at 22-26% with a load average of 15-25).  No
#: verification slot is added at or above it, and one is shed while every slot is busy.
IO_PRESSURE_STOP = 25.0
#: I/O alone sheds no further than this share of the ceiling: other work on a shared host holds the pressure up on
#: its own, and shedding slots frees none of it (JSSpector saw one or two verifications at 10-40%).
IO_MIN_CEILING_SHARE = 0.25
#: A verification slot is added only while downloads stay below this share of the link's ceiling.
NETWORK_HEADROOM = 0.9
#: Seconds a free-disk reading of :class:`DiskFloor` is reused (one ``statvfs`` per watched volume).
DISK_CHECK_INTERVAL_S = 5.0
#: The phase of a job held by the free-disk floor (the controller does not count it against the job's timeout).
DISK_WAIT_PHASE = "waiting for disk"
PSI_RESOURCES = ("cpu", "memory", "io")
_PSI_FIELD = re.compile(r"\b(avg10|avg60)=([0-9.]+)")

_SIZE = re.compile(r"([0-9.]+)\s*([KMGT]?i?B)", re.I)
_SCALE = {"b": 1, "kb": 1e3, "kib": 1024, "mb": 1e6, "mib": 1024 ** 2, "gb": 1e9, "gib": GIB, "tb": 1e12,
          "tib": 1024 ** 4}


def _run(argv: List[str], timeout: float = 15.0) -> Optional[str]:
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def _read(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


def parse_size_gib(text: str) -> float:
    match = _SIZE.search(text or "")
    if not match:
        return 0.0
    return float(match.group(1)) * _SCALE.get(match.group(2).lower(), 1) / GIB


def darwin_busy_fraction(sample_s: int = 1, run: Callable[..., Optional[str]] = _run) -> Optional[float]:
    """Fresh CPU use from macOS ``top`` (its second sample: the first is cumulative since boot)."""
    out = run(["top", "-l", "2", "-n", "0", "-s", str(max(1, int(sample_s)))], timeout=10.0 + 2 * sample_s)
    found = re.findall(r"CPU usage:.*?([0-9]+(?:\.[0-9]+)?)% idle", out or "")
    if not found:
        return None
    return 1.0 - min(100.0, max(0.0, float(found[-1]))) / 100.0


def proc_cpu_times(text: Optional[str]) -> Optional[Tuple[int, int]]:
    """``(total, idle)`` jiffies from ``/proc/stat``."""
    for line in (text or "").splitlines():
        if line.startswith("cpu "):
            values = [int(v) for v in line.split()[1:] if v.isdigit()]
            if len(values) >= 4:
                idle = values[3] + (values[4] if len(values) > 4 else 0)
                return sum(values), idle
    return None


def busy_between(before: Optional[Tuple[int, int]], after: Optional[Tuple[int, int]]) -> Optional[float]:
    if before is None or after is None:
        return None
    total, idle = after[0] - before[0], after[1] - before[1]
    if total <= 0:
        return None
    return min(1.0, max(0.0, 1.0 - idle / total))


def linux_memory(meminfo: Optional[str]) -> Optional[Tuple[float, float]]:
    """``(total, available)`` GiB from ``/proc/meminfo``."""
    info: Dict[str, int] = {}
    for line in (meminfo or "").splitlines():
        key, _, rest = line.partition(":")
        parts = rest.split()
        if parts and parts[0].isdigit():
            info[key] = int(parts[0]) * 1024
    if not info.get("MemTotal"):
        return None
    return info["MemTotal"] / GIB, info.get("MemAvailable", info.get("MemFree", 0)) / GIB


def psi(text: Optional[str], kind: str) -> Optional[float]:
    for line in (text or "").splitlines():
        if line.startswith(kind + " "):
            match = re.search(r"avg10=([0-9.]+)", line)
            return float(match.group(1)) if match else None
    return None


def psi_values(text: Optional[str]) -> Dict[str, Dict[str, float]]:
    """``{"some": {"avg10": .., "avg60": ..}, "full": {...}}`` from one ``/proc/pressure/*`` file (empty when the
    kernel exposes no pressure stall information)."""
    out: Dict[str, Dict[str, float]] = {}
    for line in (text or "").splitlines():
        kind, _, rest = line.partition(" ")
        if kind in ("some", "full"):
            values = {key: float(value) for key, value in _PSI_FIELD.findall(rest)}
            if values:
                out[kind] = values
    return out


@dataclass
class Sample:
    t: float
    cpu_fraction: float                      # whole machine, 0..1
    mem_fraction: float                      # of the memory containers use (the Docker VM's when there is one)
    mem_used_gib: float
    mem_total_gib: float
    disk_free_gib: Optional[float]           # the fullest watched volume (state directory, Docker's data root)
    mem_pressure: Optional[float] = None
    limit: int = 0
    in_use: int = 0
    waiting: int = 0
    # the inputs of the verification governor (JSSpector's): stalls, downloads and the Docker verification slots
    io_pressure: Optional[float] = None      # PSI io "full" avg10
    cpu_pressure: Optional[float] = None     # PSI cpu "some" avg10
    net_rx_mbps: Optional[float] = None      # MB/s received on physical interfaces
    verify_limit: int = 0
    verify_in_use: int = 0
    verify_waiting: int = 0                  # jobs waiting for a verification slot
    pressure: Dict[str, Dict[str, Dict[str, float]]] = field(default_factory=dict)   # resource -> some/full -> avg
    disk_free: Dict[str, float] = field(default_factory=dict)                       # GiB free per watched volume

    @property
    def saturated(self) -> bool:
        """Every slot is busy and work is waiting: more slots would help."""
        return self.limit > 0 and self.in_use >= self.limit and self.waiting > 0

    @property
    def verify_saturated(self) -> bool:
        """Every verification slot is busy and a job waits for one."""
        return self.verify_limit > 0 and self.verify_in_use >= self.verify_limit and self.verify_waiting > 0

    def to_dict(self) -> Dict[str, Any]:
        out = asdict(self)
        for key in ("cpu_fraction", "mem_fraction", "mem_used_gib", "mem_total_gib", "disk_free_gib", "net_rx_mbps"):
            if isinstance(out.get(key), float):
                out[key] = round(out[key], 3)
        return out


class UsageReader:
    """Whole-machine CPU and memory use between calls (Linux ``/proc``; macOS ``top`` + the Docker VM), plus the
    Linux pressure stall information and the download rate the verification governor reads."""

    def __init__(self, *, docker_vm: bool, vm_memory_gib: float, platform: str = sys.platform,
                 run: Callable[..., Optional[str]] = _run, read: Callable[[str], Optional[str]] = _read,
                 exists: Callable[[str], bool] = os.path.exists, clock: Callable[[], float] = time.monotonic) -> None:
        self.docker_vm = docker_vm
        self.vm_memory_gib = vm_memory_gib
        self.platform = platform
        self._run = run
        self._read = read
        self._exists = exists
        self._clock = clock
        self._last = proc_cpu_times(read("/proc/stat")) if platform.startswith("linux") else None
        self._last_cpu = 0.0
        self._net_last = self._received_bytes()
        self._net_time = clock()

    def pressure(self) -> Dict[str, Dict[str, Dict[str, float]]]:
        """PSI of ``cpu``, ``memory`` and ``io`` (``some``/``full`` avg10/avg60); empty off Linux or on a kernel
        without pressure stall information."""
        if not self.platform.startswith("linux"):
            return {}
        out: Dict[str, Dict[str, Dict[str, float]]] = {}
        for resource in PSI_RESOURCES:
            values = psi_values(self._read("/proc/pressure/" + resource))
            if values:
                out[resource] = values
        return out

    def _received_bytes(self) -> Optional[int]:
        """Bytes received so far on physical interfaces (bridges, veths and lo have no ``device``), as JSSpector."""
        if not self.platform.startswith("linux"):
            return None
        total, found = 0, False
        for line in (self._read("/proc/net/dev") or "").splitlines()[2:]:
            name, _, data = line.partition(":")
            fields = data.split()
            if not fields or not self._exists("/sys/class/net/%s/device" % name.strip()):
                continue
            try:
                total += int(fields[0])
            except ValueError:
                continue
            found = True
        return total if found else None

    def network(self) -> Optional[float]:
        """MB/s received on physical interfaces since the previous call (``None`` without two readings)."""
        current = self._received_bytes()
        now = self._clock()
        last, last_time = self._net_last, self._net_time
        self._net_last, self._net_time = current, now
        if current is None or last is None or now <= last_time:
            return None
        return max(0.0, (current - last) / (now - last_time) / 1e6)

    def _vm_memory_used(self) -> Optional[float]:
        out = self._run(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}"], timeout=20.0)
        if out is None:
            return None
        return sum(parse_size_gib(line.split("/")[0]) for line in out.splitlines() if line.strip()) + VM_RESERVE_GIB

    def read(self) -> Tuple[float, float, float, Optional[float]]:
        """``(cpu fraction, memory used GiB, memory total GiB, memory pressure)``."""
        pressure: Optional[float] = None
        if self.platform.startswith("linux"):
            current = proc_cpu_times(self._read("/proc/stat"))
            cpu = busy_between(self._last, current)
            self._last = current
            memory = linux_memory(self._read("/proc/meminfo"))
            pressure = psi(self._read("/proc/pressure/memory"), "full")
        else:
            cpu = darwin_busy_fraction(run=self._run) if self.platform == "darwin" else None
            memory = None
        if cpu is not None:
            self._last_cpu = cpu
        if self.docker_vm or memory is None:
            used = self._vm_memory_used()
            total = self.vm_memory_gib
            if used is None and memory is not None:
                total, available = memory
                used = total - available
            return self._last_cpu, used or 0.0, total, pressure
        total, available = memory
        return self._last_cpu, max(0.0, total - available), total, pressure


@dataclass
class GovernorState:
    limit: int
    floor: int
    ceiling: int
    last_increase: float = -math.inf
    last_decrease: float = -math.inf
    started: float = 0.0
    network_ceiling: float = 0.0             # MB/s the link levels off at (0: unknown); verification slots only


def govern(state: GovernorState, window: List[Sample], *, target: float, now: float,
           min_free_gib: float = DEFAULT_MIN_FREE_GIB) -> Tuple[int, Optional[str]]:
    """The next job limit and why, from recent samples (see the module docstring)."""
    if not window:
        return state.limit, None
    latest = window[-1]
    recent = [s for s in window if s.t >= now - CPU_WINDOW_S] or [latest]
    cpu = sum(s.cpu_fraction for s in recent) / len(recent)
    memory = latest.mem_fraction
    history = now - window[0].t
    # PSI also counts stalls from page-cache reclaim under heavy disk I/O (clones, image builds) on a host with plenty
    # of free memory: pressure only counts when memory is actually filling up
    stalled = (latest.mem_pressure or 0.0) >= MEMORY_PRESSURE_STOP and memory >= MEMORY_PRESSURE_MIN_USED
    if ((memory >= target + MEMORY_HIGH_MARGIN or stalled) and state.limit > state.floor
            and now - state.last_decrease >= MEMORY_DECREASE_COOLDOWN_S):
        reason = "memory pressure" if stalled else "memory %.0f%%" % (memory * 100)
        return max(state.floor, state.limit - max(1, state.limit // 4)), reason
    disk_low = latest.disk_free_gib is not None and latest.disk_free_gib < min_free_gib
    if disk_low and state.limit > state.floor and now - state.last_decrease >= DISK_DECREASE_COOLDOWN_S:
        return state.limit - 1, "disk %.1f GiB free" % latest.disk_free_gib
    if (cpu >= target + CPU_HIGH_MARGIN and state.limit > state.floor and history >= CPU_DECREASE_COOLDOWN_S
            and now - state.last_decrease >= CPU_DECREASE_COOLDOWN_S):
        return state.limit - 1, "cpu %.0f%%" % (cpu * 100)
    if (not disk_low and not stalled and cpu <= target - CPU_LOW_MARGIN and memory <= target - MEMORY_LOW_MARGIN
            and latest.saturated and state.limit < state.ceiling and history >= CPU_WINDOW_S
            and now - max(state.last_increase, state.last_decrease) >= INCREASE_COOLDOWN_S):
        step = 1
        if cpu <= target - 0.3 and memory <= target - 0.3:
            # far below the target (a run that was held down by a passing burst): ramp a quarter of the way up
            step = max(1, (state.ceiling - state.limit) // 4)
        return min(state.ceiling, state.limit + step), "headroom: cpu %.0f%%, memory %.0f%%" % (cpu * 100,
                                                                                               memory * 100)
    return state.limit, None


def govern_verification(state: GovernorState, window: List[Sample], *, target: float,
                        now: float) -> Tuple[int, Optional[str]]:
    """The next Docker verification slot limit and why: JSSpector's governor of its Docker slots.

    Memory is guarded first and cut by a quarter, because exhausting it kills containers (stalls count only once used
    memory nears the target: reclaim with RAM to spare is I/O); CPU above the band, or storage so busy that every task
    stalls on I/O while every slot is in use (down to :data:`IO_MIN_CEILING_SHARE` of the ceiling), sheds one slot;
    one slot is added only when CPU and memory have headroom, I/O is under its set point, downloads are below the
    link's ceiling, every slot is busy with work waiting, and the previous change has had time to show."""
    if not window:
        return state.limit, None
    latest = window[-1]
    recent = [s for s in window if s.t >= now - CPU_WINDOW_S] or [latest]
    cpu = sum(s.cpu_fraction for s in recent) / len(recent)
    memory = latest.mem_fraction
    history = now - window[0].t
    memory_stalled = (latest.mem_pressure or 0.0) >= MEMORY_PRESSURE_STOP and memory >= target - MEMORY_LOW_MARGIN
    if ((memory >= target + MEMORY_HIGH_MARGIN or memory_stalled) and state.limit > state.floor
            and now - state.last_decrease >= MEMORY_DECREASE_COOLDOWN_S):
        reason = "memory pressure" if memory_stalled else "memory %.0f%%" % (memory * 100)
        return max(state.floor, state.limit - max(1, state.limit // 4)), reason
    if (cpu >= target + CPU_HIGH_MARGIN and state.limit > state.floor and history >= CPU_DECREASE_COOLDOWN_S
            and now - state.last_decrease >= CPU_DECREASE_COOLDOWN_S):
        return state.limit - 1, "cpu %.0f%%" % (cpu * 100)
    io_samples = [s.io_pressure for s in recent if s.io_pressure is not None]
    io = sum(io_samples) / len(io_samples) if io_samples else None
    io_floor = max(state.floor, int(math.ceil(state.ceiling * IO_MIN_CEILING_SHARE)))
    if (io is not None and io >= IO_PRESSURE_STOP and latest.verify_in_use >= state.limit and state.limit > io_floor
            and history >= CPU_DECREASE_COOLDOWN_S and now - state.last_decrease >= CPU_DECREASE_COOLDOWN_S):
        return state.limit - 1, "io pressure %.0f%%" % io
    network = [s.net_rx_mbps for s in recent if s.net_rx_mbps is not None]
    network_mean = sum(network) / len(network) if network else 0.0
    network_ok = not state.network_ceiling or network_mean < NETWORK_HEADROOM * state.network_ceiling
    if (cpu <= target - CPU_LOW_MARGIN and memory <= target - MEMORY_LOW_MARGIN and network_ok
            and (io is None or io < IO_PRESSURE_STOP) and latest.verify_saturated and state.limit < state.ceiling
            and history >= CPU_WINDOW_S and now - max(state.last_increase, state.last_decrease) >= INCREASE_COOLDOWN_S):
        return state.limit + 1, ("headroom: cpu %.0f%%, memory %.0f%%" % (cpu * 100, memory * 100)
                                 + (", network %.1f MB/s" % network_mean if network else ""))
    return state.limit, None


def signal_of(reason: Optional[str]) -> Optional[str]:
    """The input behind a governor decision (``memory``, ``cpu``, ``io``, ``disk`` or ``headroom``)."""
    return reason.split()[0].rstrip(":") if reason else None


class DiskFloor:
    """The free-disk floor of a run (``--min-free-gb``) over the watched volumes: the state directory's (checkouts
    and verification work directories) and Docker's data root (images, build cache).

    While one of them has less free space than ``floor_gib``, :meth:`below` is true: no new clone, image build or
    verification starts (workers stop leasing, jobs wait before their clone and before their verification), and work
    resumes once every volume is back at or above the floor.  Nothing is requeued or lost.  A volume that cannot be
    read is left out; ``floor_gib`` 0 turns the floor off.  Readings are reused for ``interval`` seconds (default
    :data:`DISK_CHECK_INTERVAL_S`), and each crossing of the floor is reported once through ``on_change``."""

    def __init__(self, floor_gib: float, paths: Dict[str, str], *,
                 free: Callable[[str], Optional[float]] = free_disk_gib, clock: Callable[[], float] = time.monotonic,
                 interval: Optional[float] = None,
                 on_change: Optional[Callable[[Dict[str, Any]], None]] = None) -> None:
        self.floor_gib = max(0.0, float(floor_gib))
        self.paths = {label: str(path) for label, path in paths.items() if path}
        self.on_change = on_change
        self._free = free
        self._clock = clock
        self._interval = DISK_CHECK_INTERVAL_S if interval is None else float(interval)
        self._lock = threading.Lock()
        self._read_at = -math.inf
        self._values: Dict[str, float] = {}
        self._below = False
        self._since: Optional[float] = None
        self._below_s = 0.0
        self.engaged = 0                     # times the floor held new work back
        self.jobs_waited = 0                 # jobs that waited for it before a clone or a verification
        self.lowest_gib: Optional[float] = None

    def measure(self) -> Dict[str, float]:
        """GiB free per watched volume (read again at most every ``interval`` seconds)."""
        change: Optional[Dict[str, Any]] = None
        with self._lock:
            now = self._clock()
            if now - self._read_at >= self._interval:
                self._read_at = now
                values: Dict[str, float] = {}
                for label, path in self.paths.items():
                    free = self._free(path)
                    if free is not None:
                        values[label] = round(float(free), 3)
                self._values = values
                change = self._update(now)
            values = dict(self._values)
        if change is not None and self.on_change is not None:
            self.on_change(change)
        return values

    def _update(self, now: float) -> Optional[Dict[str, Any]]:
        free = min(self._values.values()) if self._values else None
        if free is not None:
            self.lowest_gib = free if self.lowest_gib is None else min(self.lowest_gib, free)
        below = bool(self.floor_gib) and free is not None and free < self.floor_gib
        if below == self._below:
            return None
        self._below = below
        if below:
            self.engaged += 1
            self._since = now
        elif self._since is not None:
            self._below_s += now - self._since
            self._since = None
        return {"below": below, "free_gib": round(free, 1) if free is not None else None,
                "floor_gib": self.floor_gib, "free": dict(self._values)}

    def free_gib(self) -> Optional[float]:
        """Free GiB of the fullest watched volume."""
        values = self.measure()
        return min(values.values()) if values else None

    def below(self) -> bool:
        """True while new clones, builds and verifications must wait."""
        self.measure()
        return self._below

    def note_wait(self) -> None:
        with self._lock:
            self.jobs_waited += 1

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            below_s = self._below_s + (self._clock() - self._since if self._since is not None else 0.0)
            return {"floor_gib": self.floor_gib, "below": self._below, "engaged": self.engaged,
                    "below_s": round(below_s, 1), "jobs_waited": self.jobs_waited, "free": dict(self._values),
                    "lowest_free_gib": None if self.lowest_gib is None else round(self.lowest_gib, 1)}


class VerificationControl:
    """The Docker verification slots as the governor and the operator move them.

    ``slots`` is a :class:`~pyspector.online.resources.JobSlots` whose size is the ceiling; ``waiting()`` counts the
    jobs waiting for a slot.  ``manual`` is the operator's hold (``control.json`` ``verify_slots``), ``governed``
    whether pressure stall information drives the slots (``None`` until the first sample), ``limited_by`` the decision
    that keeps them under the ceiling."""

    def __init__(self, slots: Any, waiting: Callable[[], int]) -> None:
        self.slots = slots
        self.waiting = waiting
        self.manual = False
        self.governed: Optional[bool] = None
        self.limited_by: Optional[str] = None

    def occupancy(self) -> Tuple[int, int, int]:
        return int(self.slots.limit), int(self.slots.in_use), max(0, int(self.waiting()))

    def set_manual(self, limit: Optional[int]) -> int:
        """Hold the slots at ``limit`` (clamped to 1..ceiling); ``None`` hands them back: the governor goes on from the
        current limit, and without one they return to the ceiling.  Returns the limit now in force."""
        if limit is not None:
            self.manual = True
            self.limited_by = "manual"
            return int(self.slots.set_limit(int(limit)))
        self.manual = False
        if self.governed:
            if self.limited_by == "manual" or self.slots.limit >= self.slots.size:
                self.limited_by = None
            return int(self.slots.limit)
        self.limited_by = None
        return int(self.slots.set_limit(None))

    def to_dict(self) -> Dict[str, Any]:
        limit, in_use, waiting = self.occupancy()
        return {"limit": limit, "ceiling": int(self.slots.size), "in_use": in_use, "waiting": waiting,
                "governed": bool(self.governed), "manual": self.manual, "limited_by": self.limited_by}


class Governor(threading.Thread):
    """Samples the machine every ``interval`` seconds, applies :func:`govern` through ``apply(limit)`` while
    ``enabled()`` and reports every sample (and each decision) through ``report``.  With ``verification`` it also
    moves the Docker verification slots by :func:`govern_verification` whenever the kernel reports pressure stall
    information; with ``disk`` the free disk comes from the :class:`DiskFloor`'s volumes."""

    def __init__(self, reader: UsageReader, *, floor: int, ceiling: int, initial: int, target: float,
                 disk_path: str, apply: Callable[[int], int], occupancy: Callable[[], Tuple[int, int, int]],
                 enabled: Callable[[], bool], report: Callable[[Dict[str, Any]], None],
                 stop: threading.Event, interval: float = SAMPLE_INTERVAL_S,
                 min_free_gib: float = DEFAULT_MIN_FREE_GIB, clock: Callable[[], float] = time.monotonic,
                 verification: Optional[VerificationControl] = None, network_ceiling: float = 0.0,
                 disk: Optional[DiskFloor] = None) -> None:
        super().__init__(name="online-governor", daemon=True)
        self.reader = reader
        self.state = GovernorState(limit=initial, floor=max(1, floor), ceiling=max(initial, ceiling))
        self.target = target
        self.disk_path = disk_path
        self.apply = apply
        self.occupancy = occupancy
        self.enabled = enabled
        self.report = report
        self.stop_event = stop
        self.interval = interval
        self.min_free_gib = min_free_gib
        self.clock = clock
        self.verification = verification
        self.disk = disk
        self.verify_state: Optional[GovernorState] = None
        if verification is not None:
            size = int(verification.slots.size)
            self.verify_state = GovernorState(limit=int(verification.slots.limit), floor=1, ceiling=size,
                                              network_ceiling=float(network_ceiling or 0.0))
        self.window: Deque[Sample] = deque()
        self.last: Optional[Sample] = None

    def sample(self) -> Sample:
        cpu, used, total, pressure = self.reader.read()
        limit, in_use, waiting = self.occupancy()
        stalls = self.reader.pressure() if hasattr(self.reader, "pressure") else {}
        network = self.reader.network() if hasattr(self.reader, "network") else None
        if self.disk is not None:
            disk_free = self.disk.measure()
        else:
            free = free_disk_gib(self.disk_path)
            disk_free = {} if free is None else {"state": free}
        v_limit, v_in_use, v_waiting = self.verification.occupancy() if self.verification is not None else (0, 0, 0)
        return Sample(t=self.clock(), cpu_fraction=cpu, mem_fraction=(used / total) if total else 0.0,
                      mem_used_gib=used, mem_total_gib=total,
                      disk_free_gib=min(disk_free.values()) if disk_free else None,
                      mem_pressure=pressure, limit=limit, in_use=in_use, waiting=waiting,
                      io_pressure=(stalls.get("io") or {}).get("full", {}).get("avg10"),
                      cpu_pressure=(stalls.get("cpu") or {}).get("some", {}).get("avg10"),
                      net_rx_mbps=network, verify_limit=v_limit, verify_in_use=v_in_use, verify_waiting=v_waiting,
                      pressure=stalls, disk_free=disk_free)

    def step(self) -> Optional[Tuple[int, str]]:
        """One sample and, when governing, one decision; returns ``(limit, reason)`` when the limit changed."""
        sample = self.sample()
        self.last = sample
        self.window.append(sample)
        while self.window and self.window[0].t < sample.t - 2 * CPU_WINDOW_S:
            self.window.popleft()
        change: Optional[Tuple[int, str]] = None
        governed = self.enabled()
        if governed:
            self.state.limit = sample.limit or self.state.limit
            wanted, reason = govern(self.state, list(self.window), target=self.target, now=sample.t,
                                    min_free_gib=self.min_free_gib)
            if reason and wanted != self.state.limit:
                applied = self.apply(wanted)
                if applied > self.state.limit:
                    self.state.last_increase = sample.t
                elif applied < self.state.limit:
                    self.state.last_decrease = sample.t
                self.state.limit = applied
                change = (applied, reason)
        payload = sample.to_dict()
        payload.update(governed=governed, floor=self.state.floor, ceiling=self.state.ceiling,
                       target=self.target)
        if change is not None:
            payload.update(new_limit=change[0], reason=change[1])
        if self.verification is not None:
            payload["verification"] = self._step_verification(sample)
        self.report(payload)
        return change

    def _step_verification(self, sample: Sample) -> Dict[str, Any]:
        """Move the verification slots by :func:`govern_verification` (pressure stall information only: without it
        they stay as they are); an operator's hold gives way to the memory guard alone, as in JSSpector."""
        control, state = self.verification, self.verify_state
        assert control is not None and state is not None
        control.governed = bool(sample.pressure)
        state.limit = sample.verify_limit or state.limit
        out: Dict[str, Any] = {}
        if control.governed:
            wanted, reason = govern_verification(state, list(self.window), target=self.target, now=sample.t)
            if control.manual and not (wanted < state.limit and signal_of(reason) == "memory"):
                wanted, reason = state.limit, None
            if reason and wanted != state.limit:
                applied = int(control.slots.set_limit(wanted))
                if applied > state.limit:
                    state.last_increase = sample.t
                elif applied < state.limit:
                    state.last_decrease = sample.t
                    control.limited_by = reason
                state.limit = applied
                if applied >= state.ceiling:
                    control.limited_by = None
                out.update(new_limit=applied, reason=reason, signal=signal_of(reason))
        out.update(control.to_dict(), floor=state.floor,
                   io_floor=max(state.floor, int(math.ceil(state.ceiling * IO_MIN_CEILING_SHARE))))
        return out

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.step()
            except Exception:  # noqa: BLE001 - monitoring must never stop the run
                pass
            self.stop_event.wait(self.interval)


_BUILDX_DU_TOTAL = re.compile(r"^(Shared|Private|Reclaimable|Total):\s+([0-9.]+\s*[KMGT]?i?B)\s*$", re.M)


def buildkit_cache_usage(run: Callable[..., Optional[str]] = _run) -> Optional[Dict[str, float]]:
    """GiB the BuildKit cache holds (``total``, ``reclaimable``, ``shared``, ``private``: the closing lines of
    ``docker buildx du``), or ``None`` when Docker does not answer.  Only measured: cache records carry no labels, so
    Docker cannot limit a prune to PySpector's own, and the daemon may be shared with other tools."""
    out = run(["docker", "buildx", "du"], timeout=60.0)
    found = {name.lower() + "_gib": round(parse_size_gib(size), 2)
             for name, size in _BUILDX_DU_TOTAL.findall(out or "")}
    return found if "total_gib" in found else None


def governed_ceiling(cpus: int, container_cpus: float, concurrency: int) -> int:
    """Most slots the governor may open: three per CPU (a job mostly waits - on clones, image pulls, the app and the
    oracle - so on the PGX 28 busy slots used 3% of 20 CPUs), never below the planned concurrency and never above
    :data:`MAX_GOVERNED_SLOTS`; the CPU, memory and disk guards still shed slots."""
    by_cpu = int(math.floor(max(1, cpus) * 3 / max(0.1, container_cpus)))
    return max(concurrency, min(MAX_GOVERNED_SLOTS, by_cpu))


__all__ = ["DISK_WAIT_PHASE", "DiskFloor", "Governor", "GovernorState", "Sample", "UsageReader",
           "VerificationControl", "buildkit_cache_usage", "govern", "govern_verification", "governed_ceiling",
           "parse_size_gib", "psi_values", "signal_of"]
