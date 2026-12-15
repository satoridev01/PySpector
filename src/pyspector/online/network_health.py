"""Run-wide health of the network the clones of ``pyspector online`` use.

A clone that runs out of its time while the run's other clones succeed says something about the repository or its
host.  While a good share of the run's clones run out of theirs, it says nothing about the repository: the network is
degraded, and the repository is retried later without spending one of its attempts (``RepoResult.retry_after_s``,
which the controller turns into ``RepoQueue.defer``).  On a long run, outside network trouble at most 4% of the clones
that ended in any ten minutes had timed out; while the link was degraded (packet loss, tens of KB/s), 11 to 39% had,
and the repositories that met it spent their three attempts within minutes and were failed for good.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any, Callable, Deque, Dict, Optional, Tuple

#: The clones that ended in the last ``CLONE_WINDOW_S`` seconds are judged together.
CLONE_WINDOW_S = 600.0
#: The network is degraded while at least this many of those clones timed out ...
DEGRADED_MIN_TIMEOUTS = 5
#: ... and they are at least this share of them.
DEGRADED_TIMEOUT_SHARE = 0.10
#: Once degraded, the network is healthy again only when the timeouts of the window fall under this share of its
#: clones (or there are none).  While it is degraded small repositories go first, and they finish even on a lossy
#: link: with a single threshold the verdict healed at 30 timeouts out of 337 clones (8.9%) under 20% packet loss,
#: large repositories were taken again and ran out of their time, spending their attempts.  Outside network trouble
#: at most 4% of the clones of any ten minutes timed out, so the run does not enter the degraded state on its own.
HEALED_TIMEOUT_SHARE = 0.02
#: A clone that timed out while the network is degraded is retried after this wait, its attempt not spent.
NETWORK_RETRY_S = 900.0
#: While the network is degraded a clone gets this long instead of the clone phase's own timeout.  On a degraded link
#: each clone received 40 to 60 KB/s: the repositories being cloned held 2 to 5 MB when their 120 seconds ran out, a
#: timed-out clone keeps nothing of what it received, and its retry starts again from zero.  At that rate this is
#: enough for a shallow clone of the largest repository an online run takes (``--max-size-kb``, 30 MB by default).
DEGRADED_CLONE_TIMEOUT_S = 600.0
#: While the network is degraded, workers take the repositories GitHub sizes at this many KiB or less first (and
#: the others only when none of those is ready).  On a degraded link the clones of 5 to 30 MB repositories held the
#: run's clone slots until they ran out of even 600 seconds, while 57% of the pending queue was 1 MB or less: a
#: small repository finishes on that link, a large one does not.
DEGRADED_LEASE_MAX_KB = 1000
#: The job phase of a clone given :data:`DEGRADED_CLONE_TIMEOUT_S` (the controller does not count it against the
#: repository's own time, as it does not count the wait for disk).
SLOW_CLONE_PHASE = "clone (slow network)"


class CloneHealth:
    """The clones of a pass that ended recently, and whether they say the network is degraded (see the module).

    ``record`` takes every network clone that ended, successful or timed out (other clone failures, such as a
    repository that no longer exists, are left out: the network answered them).  A clone that succeeded only because
    the degraded network gave it more time counts as timed out: under the clone phase's own timeout it would have
    run out, so the verdict holds while the link is slow instead of flipping back as soon as longer clones succeed.
    The verdict enters the degraded state at :data:`DEGRADED_TIMEOUT_SHARE` and leaves it only under
    :data:`HEALED_TIMEOUT_SHARE`.  Each change of the verdict is reported once through ``on_change``.  Thread-safe:
    every job of the pass shares one."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic, window_s: float = CLONE_WINDOW_S,
                 min_timeouts: int = DEGRADED_MIN_TIMEOUTS, share: float = DEGRADED_TIMEOUT_SHARE,
                 heal_share: float = HEALED_TIMEOUT_SHARE,
                 on_change: Optional[Callable[[Dict[str, Any]], None]] = None) -> None:
        self.window_s = float(window_s)
        self.min_timeouts = int(min_timeouts)
        self.share = float(share)
        self.heal_share = float(heal_share)
        self.on_change = on_change
        self._clock = clock
        self._lock = threading.Lock()
        self._ends: Deque[Tuple[float, bool]] = deque()
        self._degraded = False
        self._since: Optional[float] = None
        self._degraded_s = 0.0
        self.clones = 0                      # network clones that ended in the pass
        self.timeouts = 0                    # ... of which timed out
        self.episodes = 0                    # times the network was judged degraded
        self.deferred = 0                    # timed-out clones retried later without spending an attempt

    def record(self, timed_out: bool) -> bool:
        """Record a network clone that ended (``timed_out``: it ran out of its time); returns whether the network
        is degraded now, this clone counted."""
        with self._lock:
            now = self._clock()
            self._ends.append((now, bool(timed_out)))
            self.clones += 1
            self.timeouts += int(bool(timed_out))
            change = self._update(now)
            degraded = self._degraded
        self._report(change)
        return degraded

    def degraded(self) -> bool:
        """Whether the clones of the last ``window_s`` seconds say the network is degraded."""
        with self._lock:
            change = self._update(self._clock())
            degraded = self._degraded
        self._report(change)
        return degraded

    def note_deferred(self) -> None:
        with self._lock:
            self.deferred += 1

    def _window(self, now: float) -> Tuple[int, int]:
        cutoff = now - self.window_s
        while self._ends and self._ends[0][0] < cutoff:
            self._ends.popleft()
        return len(self._ends), sum(1 for _, timed_out in self._ends if timed_out)

    def _update(self, now: float) -> Optional[Dict[str, Any]]:
        clones, timeouts = self._window(now)
        if self._degraded:
            # healed only once the window is clearly healthy (see HEALED_TIMEOUT_SHARE)
            degraded = timeouts > 0 and timeouts >= self.heal_share * clones
        else:
            degraded = timeouts >= self.min_timeouts and timeouts >= self.share * clones
        if degraded == self._degraded:
            return None
        self._degraded = degraded
        if degraded:
            self.episodes += 1
            self._since = now
        elif self._since is not None:
            self._degraded_s += now - self._since
            self._since = None
        return {"degraded": degraded, "timeouts": timeouts, "clones": clones, "window_s": self.window_s,
                "retry_s": NETWORK_RETRY_S}

    def _report(self, change: Optional[Dict[str, Any]]) -> None:
        if change is not None and self.on_change is not None:
            self.on_change(change)

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            now = self._clock()
            clones, timeouts = self._window(now)
            degraded_s = self._degraded_s + (now - self._since if self._since is not None else 0.0)
            return {"degraded": self._degraded, "episodes": self.episodes, "degraded_s": round(degraded_s, 1),
                    "deferred": self.deferred, "clones": self.clones, "timeouts": self.timeouts,
                    "window": {"clones": clones, "timeouts": timeouts, "seconds": self.window_s}}
