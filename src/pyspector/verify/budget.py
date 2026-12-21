"""The time budgets of one finding's exploit attempts: when its plans stop, and what a stop means for its verdict.

Purpose
    :class:`ExploitClock` is JSSpector's probe clock for PySpector's plans.  The engine starts one per finding when
    the finding's app is ready to serve it (building and starting the app never count), asks it before every plan
    whether a budget refuses the plan, shows it every attempt, and lets it qualify the verdict.

Budgets
    * Each run of plans has its own budget: the native and recipe plans ``exploit_timeout_s`` (``--verify-timeout``)
      from the clock's start, each AI lane ``ai_attempt_timeout_s`` from when its plans are ready.
    * While no attempt of the finding showed a sink signal (the planned sink reached, with or without this run's
      canary), no plan of the finding is tried, and no AI lane asked, past ``hard_s``
      (``--verify-candidate-hard-timeout``) from the start.
    * The first sink signal that does not complete the proof extends the running budget once, to
      :data:`SIGNAL_BUDGETS` budgets after the signal, and lifts the no-signal limit.  Later signals extend nothing:
      a sink the app runs on every request signals on every request.

Verdict
    A finding whose plans a budget refused did not try them all, so its negative result is not evidence: it is
    ``skipped`` with a reason naming the budget, never ``not-reproduced`` (:meth:`ExploitClock.qualify`).  Its
    ``timing`` records when the first sink signal came (``signal_s``), the deadline that signal extended the running
    budget to (``extended_s``) and when a budget first refused a plan (``cut_s``), in seconds after the app was ready.

Python 3.9 compatible.
"""
from __future__ import annotations

import time
from typing import Any, Callable, Dict, List, Optional, Tuple

__all__ = ["DEFAULT_CANDIDATE_HARD_TIMEOUT_S", "EXPLOIT", "NO_SIGNAL", "SIGNAL", "SIGNAL_BUDGETS", "ExploitClock"]

#: How many budgets a finding gets from its first sink signal (JSSpector's ``PROBE_SIGNAL_BUDGETS``).  Of 230 timed
#: verified exploits of JSSpector's online runs, 95% reproduced within 10 s of the first signal and the slowest within
#: 241 s; a sink the app runs on every request, whatever the payload, signals on every request too, and once let one
#: candidate probe until its whole repository's time ran out.
SIGNAL_BUDGETS = 2

#: Seconds a finding may keep trying plans while none of its attempts reached the planned sink (JSSpector's
#: ``--verify-candidate-hard-timeout`` default).  Every verified exploit of JSSpector's online runs showed its first
#: sink hit within about a minute, and the 105 findings the completed PySpector online runs on record verified were
#: all proven within 22 s of their app being ready, the AI lanes' wins included.
DEFAULT_CANDIDATE_HARD_TIMEOUT_S = 180.0

#: The budgets that refuse a plan: the native and recipe plans' own, the extended one after the first sink signal,
#: and the limit of a finding with no sink signal (an AI lane's own budget is named ``ai-<lane>``).
EXPLOIT, SIGNAL, NO_SIGNAL = "exploit", "signal", "no-signal"


class ExploitClock:
    """The exploit deadlines of one finding (see the module docstring).  ``clock`` is injectable (monotonic seconds)."""

    def __init__(self, hard_s: Optional[float] = None, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._now = clock
        self.started = clock()
        self.hard_s = float(hard_s) if hard_s else None
        self.signal_at: Optional[float] = None          # the first sink signal (clock time)
        self.extended_to: Optional[float] = None        # the deadline that signal extended the running budget to
        self.cuts: List[Tuple[str, float, float]] = []  # (budget, its seconds, clock time) of each budget that refused
        self._run: Optional[List[Any]] = None           # [name, budget_s, deadline, extended] of the running plans

    def elapsed(self, at: Optional[float] = None) -> float:
        """Seconds from the start to ``at`` (default: now)."""
        return round(max(0.0, (self._now() if at is None else at) - self.started), 4)

    # -- runs -------------------------------------------------------------------------------
    def begin(self, name: str, budget_s: float, *, from_start: bool = False) -> None:
        """Start the run ``name`` (``exploit``, ``ai-<lane>``): ``budget_s`` seconds from the clock's start or now."""
        start = self.started if from_start else self._now()
        self._run = [name, float(budget_s), start + float(budget_s), False]

    def observe(self, attempt: Any) -> bool:
        """Note ``attempt``; True when it shows the finding's first sink signal."""
        if self.signal_at is not None or not (getattr(attempt, "sink_observed", False)
                                              or getattr(attempt, "carries_canary", False)):
            return False
        self.signal_at = self._now()
        return True

    def extend(self) -> Optional[float]:
        """Extend the running budget once, after the first sink signal: :data:`SIGNAL_BUDGETS` budgets from the signal,
        never shorter than it was.  Returns the new deadline in seconds after the start (``None``: none extended)."""
        if self._run is None or self.signal_at is None or self.extended_to is not None:
            return None
        self._run[2] = max(self._run[2], self.signal_at + SIGNAL_BUDGETS * self._run[1])
        self._run[3] = True
        self.extended_to = self._run[2]
        return self.elapsed(self.extended_to)

    def unsignaled_spent(self) -> bool:
        """Whether the limit of a finding with no sink signal has passed: no further plan, no further AI lane."""
        return self.signal_at is None and self.hard_s is not None and self._now() > self.started + self.hard_s

    def unsignaled_left(self) -> Optional[float]:
        """Seconds left before the limit of a finding with no sink signal; ``None`` after a signal, or with no limit."""
        if self.signal_at is not None or self.hard_s is None:
            return None
        return self.started + self.hard_s - self._now()

    def refusal(self) -> Optional[Tuple[str, float]]:
        """``(budget, seconds)`` of the budget that refuses the next plan now; ``None`` when it may be tried."""
        if self.unsignaled_spent():
            return NO_SIGNAL, float(self.hard_s or 0.0)
        if self._run is not None and self._now() > self._run[2]:
            name, budget_s, _deadline, extended = self._run
            return (SIGNAL, SIGNAL_BUDGETS * budget_s) if extended else (name, budget_s)
        return None

    def cut(self, budget: str, seconds: float) -> bool:
        """Remember that ``budget`` (``seconds`` long) refused a plan; False when it already had."""
        if any(b == budget for b, _s, _at in self.cuts):
            return False
        self.cuts.append((budget, float(seconds), self._now()))
        return True

    # -- verdict ----------------------------------------------------------------------------
    def timing(self) -> Dict[str, float]:
        """``signal_s`` / ``extended_s`` / ``cut_s`` of the finding's ``timing``, for what happened."""
        out: Dict[str, float] = {}
        if self.signal_at is not None:
            out["signal_s"] = self.elapsed(self.signal_at)
        if self.extended_to is not None:
            out["extended_s"] = self.elapsed(self.extended_to)
        if self.cuts:
            out["cut_s"] = self.elapsed(self.cuts[0][2])
        return out

    def reason(self) -> str:
        """Why the finding's plans were not all tried, naming each budget that stopped them."""
        parts = []
        for budget, seconds, _at in self.cuts:
            if budget == EXPLOIT:
                parts.append("the plans stopped at the %gs exploit time budget with no sink signal" % seconds)
            elif budget == NO_SIGNAL:
                parts.append("the plans stopped at the %gs limit of a finding with no sink signal" % seconds)
            elif budget == SIGNAL:
                parts.append("the plans stopped %gs after the first sink signal without reproducing it" % seconds)
            else:
                parts.append("the AI %s lane stopped at its %gs time budget" % (budget.split("-", 1)[-1], seconds))
        return "; ".join(parts + ["the remaining plans were not tried"])

    def qualify(self, result: Any) -> None:
        """Record the clock in ``result.timing``; when a budget refused one of its plans, a negative verdict becomes
        ``skipped`` with the budget named (a verified, partially proven or infrastructure-inconclusive one stays)."""
        result.timing = {**dict(result.timing or {}), **self.timing()}
        if self.cuts and result.outcome in ("not-reproduced", "skipped"):
            result.outcome = "skipped"
            result.reason = self.reason()
