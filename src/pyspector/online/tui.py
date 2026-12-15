"""Interactive terminal dashboard for ``pyspector online`` (the counterpart of JSSpector's online view).

The dashboard never runs repository work itself.  It either starts the online controller as a child process
(``pyspector online ... --no-tui``) or, with ``--watch``, attaches to a run that is already going, and in both
cases reads the run's ``events.jsonl`` (plus the child's own output lines).  Everything shown is derived by
:class:`DashboardState` from those events, so the view and its tests share one model:

* run state, elapsed time and the ``--run-minutes`` budget;
* the two lanes (Sonnet exploit lanes / deterministic): repositories, findings, causal, verified, fixed and
  Docker minutes for each;
* totals: verified and fixed issues per hour, peer-review decisions, Satori syncs (those resumed from an earlier
  attempt included), and why Satori refused the account when it did;
* the deliveries: peer reviews retried after a transient failure and Satori syncs resumed, with what was pending
  when the pass started;
* "where to improve": why findings ended inconclusive, Docker minutes per verified issue, and the bottleneck
  (all slots busy with work queued, discovery, draining, ...);
* the recipes: the corpus the run learns into by kind and maturity (guidance, candidate, stable, quarantined) with
  what changed since the pass started, how many findings consulted a recipe, how many verified exploits and proven
  fixes a recipe enabled or sped up, and what the run learned (staged, promoted, refused);
* the machine: CPU, memory, I/O stalls (Linux PSI), downloads, free disk and its floor, the BuildKit cache, and
  the Docker verification slots with the signal that limits them (the governor's decisions, the disk floor's
  waits);
* the active jobs (repository, lane, phase, time) and the recent activity.

Keys: ``q`` stops safely (the controller drains; every repository stays resumable) and, once the run has ended,
closes the view; ``+``/``-`` change the live job limit, ``]``/``[`` the Docker verification slots, and ``a`` hands
both back to the governors (through ``control.json``); ``h``/``?`` toggles the help.  In ``--watch`` mode ``q``
only closes the view and ``s`` asks the run to stop.
"""
from __future__ import annotations

import json
import os
import queue as queue_mod
import signal
import subprocess
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Sequence

#: Activity lines kept in memory.
MAX_ACTIVITY = 500
#: The issue rate is shown only after this long: one early finding would otherwise read as an absurd average.
RATE_WARMUP_S = 300.0
CONTROL_NAME = "control.json"
STOP_NAME = "stop.flag"
#: ``write_control`` leaves a limit as it is when given this.
KEEP: Any = object()

HELP = """[b]Keys[/b]
  q        stop safely: the controller drains, every repository stays resumable
           (when the run has ended the dashboard stays; q closes it)
  + / -    raise or lower the live job limit by hand (turns the governor off)
  ] / \\[    raise or lower the Docker verification slots by hand (holds them; only the memory guard may lower them)
  a        auto: the governors move the job limit from CPU, memory and disk use, and the verification slots
           from memory, CPU and I/O pressure (Linux; fixed without pressure stall information)
  h / ?    show or hide this help
  watch mode: q closes the view only, s asks the run to stop

[b]Panels[/b]
  Lanes        repositories, causal findings, verified and fixed issues and Docker minutes per lane
               (ai: the Sonnet/Opus exploit lanes; deterministic: native plans and recipes only)
  Improve      why findings ended inconclusive, what the time budgets decided (findings a sink signal gave
               more time, findings stopped before all their plans ran), Docker minutes per verified issue,
               and the bottleneck:
               verification = every slot busy with work queued (more slots help); discovery = GitHub
               search; draining = nothing left to start
               machine = CPU, memory (the Docker VM's when there is one), I/O stalls, downloads, free disk
               (and its floor: under it no new clone, build or verification starts) and the BuildKit cache
               (measured, never pruned), sampled every 5 s
               verification slots = Docker verifications at once, and the signal that holds them under the ceiling
               satori/deliveries = why Satori refused the account (no sync until it is fixed), peer reviews
               retried after a transient failure, Satori syncs resumed, and what was pending at the start
  Recipes      the corpus the run learns into, by kind and maturity (+ what this pass added), the findings
               that consulted a recipe, the exploits and fixes a recipe won, and what was learned
  Active       the running jobs with their lane, phase and time"""


def _fmt_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    return "%d:%02d:%02d" % (hours, minutes, secs) if hours else "%d:%02d" % (minutes, secs)


@dataclass
class LaneStats:
    repos: int = 0
    failed: int = 0
    findings: int = 0
    causal: int = 0
    verified: int = 0
    fixed: int = 0
    docker_s: float = 0.0


@dataclass
class DashboardState:
    """Everything the dashboard shows, derived from the run's events (pure: no I/O)."""

    run_id: str = ""
    started_ts: Optional[float] = None
    run_minutes: Optional[float] = None
    phase: str = "starting"                 # starting | discovering | running | stopping | ended
    end_status: str = ""
    stop_reason: str = ""
    discovered: Optional[int] = None
    lanes_size: Dict[str, int] = field(default_factory=dict)
    lanes: Dict[str, LaneStats] = field(default_factory=dict)
    outcomes: Counter = field(default_factory=Counter)
    inconclusive: Counter = field(default_factory=Counter)
    reviews: Counter = field(default_factory=Counter)
    fix_failed: Counter = field(default_factory=Counter)        # unproven fixes by the proof step that failed
    attempt_statuses: Counter = field(default_factory=Counter)   # not-reproduced attempts by HTTP status
    sink_reached: int = 0
    canary_at_sink: int = 0
    budget_decisions: Counter = field(default_factory=Counter)   # what the time budgets decided (verify.budget)
    synced: int = 0
    resumed: int = 0                                              # ... of them completed from an earlier attempt
    satori_refused: str = ""                                      # why Satori refused the account in this pass
    retries: Counter = field(default_factory=Counter)             # review retries by outcome, failed resumed syncs
    pending: Dict[str, int] = field(default_factory=dict)         # deliveries pending when the pass started
    slots: Dict[str, int] = field(default_factory=dict)
    verification_slots: Dict[str, int] = field(default_factory=dict)
    queue: Dict[str, int] = field(default_factory=dict)
    active: List[Dict[str, Any]] = field(default_factory=list)
    activity: Deque[str] = field(default_factory=lambda: deque(maxlen=MAX_ACTIVITY))
    last_ts: Optional[float] = None
    slot_request: Optional[Dict[str, Any]] = None   # the last control.json written, until confirmed
    verify_request: Optional[Dict[str, Any]] = None  # ... for the verification slots
    resources: Dict[str, Any] = field(default_factory=dict)   # the governor's last sample (online.resources)
    disk_floor: Dict[str, Any] = field(default_factory=dict)  # the free-disk floor (online.status / online.disk_floor)
    network: Dict[str, Any] = field(default_factory=dict)     # the clones' verdict on the network (online.network)
    build_cache: Dict[str, Any] = field(default_factory=dict)  # the BuildKit cache size (online.docker_cache)
    stop_requested: bool = False
    recipes_consulted: Counter = field(default_factory=Counter)   # recipe uses by kind this pass
    recipe_wins: Counter = field(default_factory=Counter)         # verified exploits / proven fixes a recipe won
    learned: Counter = field(default_factory=Counter)             # candidates, staged, promoted, refused
    corpus_dir: Optional[str] = None                              # the corpus the run learns into (its config)
    corpus: Dict[str, Dict[str, int]] = field(default_factory=dict)        # kind -> maturity -> recipes, now
    corpus_start: Optional[Dict[str, Dict[str, int]]] = None              # ... when the pass started

    # -- feeding ------------------------------------------------------------------------------
    def note(self, line: str) -> None:
        line = line.rstrip()
        if line:
            self.activity.append(line)

    def _start_run(self, event: Dict[str, Any]) -> None:
        """Discard metrics from earlier passes when a state directory is resumed."""
        self.run_id = str(event.get("run") or "")
        self.started_ts = self.last_ts
        self.run_minutes = event.get("run_minutes")
        self.phase = "discovering"
        self.end_status = ""
        self.stop_reason = ""
        self.discovered = None
        self.lanes_size.clear()
        self.lanes.clear()
        self.outcomes.clear()
        self.inconclusive.clear()
        self.reviews.clear()
        self.fix_failed.clear()
        self.attempt_statuses.clear()
        self.sink_reached = 0
        self.canary_at_sink = 0
        self.budget_decisions.clear()
        self.synced = 0
        self.resumed = 0
        self.satori_refused = ""
        self.retries.clear()
        self.pending.clear()
        self.slots.clear()
        self.verification_slots.clear()
        self.queue.clear()
        self.active.clear()
        self.activity.clear()
        self.slot_request = None
        self.verify_request = None
        self.resources.clear()
        self.disk_floor.clear()
        self.network.clear()
        self.build_cache.clear()
        self.stop_requested = False
        self.recipes_consulted.clear()
        self.recipe_wins.clear()
        self.learned.clear()
        config = event.get("config") if isinstance(event.get("config"), dict) else {}
        self.corpus_dir = str(config["corpus"]) if config.get("corpus") else None
        self.corpus_start = None
        self.note("run %s started (%s, concurrency %s)" % (self.run_id, event.get("runtime"),
                                                            event.get("concurrency")))

    def apply(self, event: Dict[str, Any]) -> None:
        kind = str(event.get("event") or "")
        ts = event.get("ts")
        if isinstance(ts, (int, float)):
            self.last_ts = float(ts)
        if kind == "run.start":
            self._start_run(event)
        elif kind == "discover.end":
            self.discovered = int(event.get("discovered") or 0)
            if self.phase in ("starting", "discovering"):
                self.phase = "running"
            self.note("discovered %d repositories (%s new)" % (self.discovered, event.get("enqueued")))
        elif kind == "discover.batch":
            self.discovered = int(event.get("total") or 0)
            if event.get("enqueued"):
                self.note("discovery: +%s repositories queued (%s so far)" % (event.get("enqueued"),
                                                                              event.get("total")))
        elif kind == "online.lanes":
            self.lanes_size = {"ai": int(event.get("ai") or 0), "deterministic": int(event.get("deterministic") or 0)}
            if self.phase in ("starting", "discovering"):
                self.phase = "running"
        elif kind == "online.status":
            self.slots = dict(event.get("slots") or {})
            self.verification_slots = dict(event.get("verification_slots") or {})
            self.queue = dict(event.get("queue") or {})
            self.active = list(event.get("active") or [])
            if isinstance(event.get("disk_floor"), dict):
                self.disk_floor = dict(event["disk_floor"])
        elif kind == "online.verification_slots":
            self._verification_change(event)
        elif kind == "online.network":
            self.network = {k: event.get(k) for k in ("degraded", "timeouts", "clones", "window_s", "retry_s")}
            if event.get("degraded"):
                self.note("network degraded: %s of %s recent clones ran out of time; timed-out repositories are "
                          "retried later without spending an attempt" % (event.get("timeouts"), event.get("clones")))
            else:
                self.note("network healthy again")
        elif kind == "online.disk_floor":
            self.disk_floor = {**self.disk_floor,
                               **{k: event.get(k) for k in ("below", "free_gib", "floor_gib", "free")}}
            if event.get("below"):
                self.note("disk floor: %s GiB free, under %s GiB: no new clone, build or verification starts"
                          % (event.get("free_gib"), event.get("floor_gib")))
            else:
                self.note("disk floor: %s GiB free again; work resumes" % event.get("free_gib"))
        elif kind == "online.docker_cache":
            self.build_cache = {k: v for k, v in event.items() if k.endswith("_gib")}
        elif kind == "online.slots":
            self.slots = {**self.slots, "limit": event.get("limit"), "size": event.get("size")}
            if self.slot_request is not None and event.get("id") == self.slot_request.get("id"):
                self.slot_request = None
            why = " (%s)" % event["reason"] if event.get("reason") else ""
            who = "governor: " if event.get("requested") == "governor" else ""
            self.note("%sjob limit now %s of %s%s" % (who, event.get("limit"), event.get("size"), why))
        elif kind == "online.resources":
            self.resources = dict(event)
        elif kind == "repo.start":
            self.note("→ %s (%s lane)" % (event.get("repo"), event.get("lane") or "?"))
        elif kind == "repo.end":
            self._repo_end(event)
        elif kind == "evolve.promoted":
            self.note("★ recipes promoted: %s (%s)" % (event.get("recipes"), event.get("tier") or "corpus"))
        elif kind == "online.deliveries":
            self.pending = {k: int(v or 0) for k, v in event.items() if k.endswith("_pending")}
            if any(self.pending.values()):
                self.note("pending from earlier: %d peer review(s), %d Satori sync(s)" % (
                    self.pending.get("reviews_pending", 0), self.pending.get("syncs_pending", 0)))
        elif kind == "satori.account_refused":
            self.satori_refused = str(event.get("reason") or "refused")
            self.note("⚠ Satori refused the account (%s): no further sync in this pass" % self.satori_refused)
        elif kind == "satori.sync":
            self._sync(event)
        elif kind == "peer_review.retry":
            outcome = str(event.get("outcome") or "?")
            self.retries[outcome] += 1
            self.note("↻ %s: peer review retried: %s%s" % (event.get("repo"), outcome,
                                                          " (%s)" % event["decision"] if event.get("decision") else ""))
        elif kind == "run.error":
            self.note("run error: %s" % event.get("error"))
        elif kind == "run.stop_requested":
            self.stop_requested = True
            self.stop_reason = str(event.get("reason") or "requested")
            self.note("stopping safely: %s" % self.stop_reason)
        elif kind == "run.end":
            self.phase = "ended"
            self.end_status = str(event.get("status") or "")
            self.stop_reason = str(event.get("stop_reason") or "")
            # ``online.status`` is periodic and may have been emitted while the final repository was still
            # disposing.  ``run.end`` is authoritative: no job remains active once the controller emits it.
            self.active = []
            if self.slots:
                self.slots["in_use"] = 0
            if self.verification_slots:
                self.verification_slots["in_use"] = 0
            self.note("run ended: %s%s" % (self.end_status, " (%s)" % self.stop_reason if self.stop_reason else ""))

    def _verification_change(self, event: Dict[str, Any]) -> None:
        """A new verification slot limit: the governor's (with the signal behind it), an operator's or the start."""
        self.verification_slots = {**self.verification_slots, "limit": event.get("limit"), "size": event.get("size")}
        if event.get("reason"):
            self.verification_slots["limited_by"] = (None if (event.get("limit") or 0) >= (event.get("size") or 0)
                                                     else event.get("reason"))
            self.note("governor: verification slots now %s of %s (%s)" % (event.get("limit"), event.get("size"),
                                                                         event.get("reason")))
        elif "requested" in event:
            manual = bool(event.get("manual"))
            self.verification_slots.update(manual=manual, limited_by="manual" if manual else None)
            if self.verify_request is not None and event.get("id") == self.verify_request.get("id"):
                self.verify_request = None
            self.note("verification slots now %s of %s (%s)" % (event.get("limit"), event.get("size"),
                                                               "by hand" if manual else "back to the governor"))

    def _repo_end(self, event: Dict[str, Any]) -> None:
        lane = str(event.get("lane") or "(no lane)")
        stats = self.lanes.setdefault(lane, LaneStats())
        outcome = str(event.get("outcome") or "")
        self.outcomes[outcome] += 1
        stats.repos += 1
        if outcome in ("failed", "timeout"):
            stats.failed += 1
        stats.findings += int(event.get("findings") or 0)
        stats.causal += int(event.get("causal") or 0)
        stats.verified += int(event.get("verified") or 0)
        stats.fixed += int(event.get("fixed") or 0)
        stats.docker_s += float(event.get("docker_s") or 0.0)
        for reason, n in (event.get("inconclusive_reasons") or {}).items():
            self.inconclusive[str(reason)] += int(n or 0)
        for step, n in (event.get("fix_failed_steps") or {}).items():
            self.fix_failed[str(step)] += int(n or 0)
        for decision, n in (event.get("peer_review") or {}).items():
            self.reviews[str(decision)] += int(n or 0)
        for status, n in (event.get("attempt_statuses") or {}).items():
            self.attempt_statuses[str(status)] += int(n or 0)
        self.sink_reached += int(event.get("attempts_sink_reached") or 0)
        self.canary_at_sink += int(event.get("attempts_canary_at_sink") or 0)
        for name, target in (("recipes_consulted", self.recipes_consulted), ("recipe_wins", self.recipe_wins),
                             ("evolution", self.learned), ("budget_decisions", self.budget_decisions)):
            for key, n in (event.get(name) or {}).items():
                if isinstance(n, (int, float)):
                    target[str(key)] += int(n)
        if event.get("satori"):
            self.synced += 1
        repo = event.get("repo")
        if event.get("verified"):
            self.note("✓ %s: %s verified, %s fixed" % (repo, event.get("verified"), event.get("fixed") or 0))
        elif outcome == "done":
            self.note("· %s: %s findings, %s causal, none verified" % (repo, event.get("findings") or 0,
                                                                      event.get("causal") or 0))
        else:
            self.note("✗ %s %s: %s" % (repo, outcome, str(event.get("reason") or "")[:120]))

    def _sync(self, event: Dict[str, Any]) -> None:
        """A Satori sync outside a job: a pending one resumed, or the findings a retried review approved."""
        repo, origin = event.get("repo"), str(event.get("origin") or "")
        if event.get("success"):
            if not event.get("duplicate"):
                self.synced += 1
                self.resumed += int(origin == "resume")
            self.note("↻ %s: synced to Satori (%s)" % (repo, origin))
        elif event.get("skipped"):
            self.note("· %s: Satori sync waits for the next pass (account refused)" % repo)
        else:
            self.retries["sync_failed"] += 1
            self.note("✗ %s: Satori sync failed again (%s)%s" % (repo, str(event.get("error") or "")[:120],
                                                                  ", given up" if event.get("gave_up") else ""))

    def delivery_lines(self) -> List[str]:
        lines: List[str] = []
        if self.satori_refused:
            lines.append("satori: account refused (%s): no sync until it is fixed; the approved findings wait in "
                         "satori-sync.json" % self.satori_refused)
        reviews = {k: n for k, n in self.retries.items() if k != "sync_failed"}
        if reviews or self.resumed or self.retries.get("sync_failed") or any(self.pending.values()):
            lines.append("deliveries: reviews retried %s; syncs resumed %d, failed %d; pending at start: %d review(s), "
                         "%d sync(s)" % (", ".join("%s %d" % kv for kv in sorted(reviews.items())) or "none",
                                         self.resumed, self.retries.get("sync_failed", 0),
                                         self.pending.get("reviews_pending", 0), self.pending.get("syncs_pending", 0)))
        return lines

    def set_corpus(self, counts: Dict[str, Dict[str, int]]) -> None:
        """The corpus counts read now (:func:`corpus_counts`); the first ones of a pass are its baseline."""
        self.corpus = {k: dict(v) for k, v in counts.items()}
        if self.corpus_start is None and self.run_id:
            self.corpus_start = {k: dict(v) for k, v in counts.items()}

    def recipe_lines(self) -> List[str]:
        lines: List[str] = []
        kinds = [k for k in ("exploit", "fix", "detection") if k in self.corpus] + sorted(
            k for k in self.corpus if k not in ("exploit", "fix", "detection"))
        for kind in kinds:
            by = self.corpus[kind]
            start = (self.corpus_start or {}).get(kind, {})
            parts = []
            for maturity in MATURITIES:
                n = int(by.get(maturity, 0))
                delta = n - int(start.get(maturity, 0)) if self.corpus_start is not None else 0
                parts.append("%s %d%s" % (maturity, n, (" (%+d)" % delta) if delta else ""))
            lines.append("%-9s %s" % (kind, "  ".join(parts)))
        if not kinds:
            lines.append("corpus: no recipes yet" if self.corpus_dir or self.corpus is not None else "corpus: unknown")
        consulted = sum(self.recipes_consulted.values())
        lines.append("this pass: %d recipe use(s)%s; won %d exploit(s), %d fix(es)" % (
            consulted, (" (%s)" % ", ".join("%s %d" % (k, n) for k, n in sorted(self.recipes_consulted.items())))
            if consulted else "", self.recipe_wins.get("exploit", 0), self.recipe_wins.get("fix", 0)))
        lines.append("learned: %d candidate(s), %d staged, %d promoted, %d refused" % tuple(
            self.learned.get(k, 0) for k in ("candidates", "staged", "promoted", "refused")))
        return lines

    # -- derived ------------------------------------------------------------------------------
    def elapsed(self, now: Optional[float] = None) -> float:
        if self.started_ts is None:
            return 0.0
        end = self.last_ts if self.phase == "ended" and self.last_ts else (now if now is not None else time.time())
        return max(0.0, end - self.started_ts)

    def totals(self) -> LaneStats:
        out = LaneStats()
        for s in self.lanes.values():
            out.repos += s.repos
            out.failed += s.failed
            out.findings += s.findings
            out.causal += s.causal
            out.verified += s.verified
            out.fixed += s.fixed
            out.docker_s += s.docker_s
        return out

    def rate(self, now: Optional[float] = None) -> str:
        elapsed = self.elapsed(now)
        if elapsed < RATE_WARMUP_S:
            return "warming up"
        t = self.totals()
        return "%.1f verified/h, %.1f fixed/h" % (t.verified * 3600.0 / elapsed, t.fixed * 3600.0 / elapsed)

    def bottleneck(self) -> str:
        if self.phase in ("starting", "discovering"):
            return "discovery: searching GitHub before any repository can start"
        if self.phase == "ended":
            return "the run has ended"
        remaining = int(self.queue.get("remaining") or 0)
        active = len(self.active)
        limit = int(self.slots.get("limit") or 0)
        waiting = max(0, remaining - active)
        if self.stop_requested:
            return "draining: %d job(s) finishing; no new repositories start" % active
        if self.disk_floor.get("below"):
            held = sum(1 for a in self.active if a.get("phase") == "waiting for disk")
            return ("disk: %s GiB free, under the %s GiB floor (--min-free-gb): no new clone, build or verification "
                    "starts until disk is freed (%d job(s) waiting)" % (self.disk_floor.get("free_gib"),
                                                                       self.disk_floor.get("floor_gib"), held))
        if self.network.get("degraded"):
            return ("network: %s of the %s clones of the last %.0f minutes ran out of time; timed-out repositories "
                    "are retried in %.0f minutes without spending an attempt"
                    % (self.network.get("timeouts"), self.network.get("clones"),
                       float(self.network.get("window_s") or 0) / 60, float(self.network.get("retry_s") or 0) / 60))
        if limit and active >= limit and waiting:
            if self.resources.get("governed"):
                return ("verification: every slot is busy and %d repositories wait; the governor adds slots while "
                        "CPU and memory have headroom" % waiting)
            return "verification: every slot is busy and %d repositories wait; more slots (+) help" % waiting
        if waiting == 0 and active:
            return "draining: nothing left to start, %d job(s) finishing" % active
        if waiting and active < limit:
            return "leasing: %d repositories wait for their retry back-off" % waiting
        return "balanced"

    def improvement_lines(self) -> List[str]:
        lines: List[str] = []
        t = self.totals()
        if self.inconclusive:
            total = sum(self.inconclusive.values())
            top = ", ".join("%s %d" % (k, n) for k, n in self.inconclusive.most_common(5))
            lines.append("inconclusive findings: %d (%s)" % (total, top))
        if self.attempt_statuses:
            total = sum(self.attempt_statuses.values())
            top = ", ".join("%s ×%d" % (k, n) for k, n in self.attempt_statuses.most_common(5))
            lines.append("not reproduced: %d attempts (%s); sink reached %d, with the payload %d"
                         % (total, top, self.sink_reached, self.canary_at_sink))
        budgets = self.budget_line()
        if budgets:
            lines.append(budgets)
        docker_min = t.docker_s / 60.0
        if t.verified:
            lines.append("Docker: %.0f min, %.1f min per verified issue" % (docker_min, docker_min / t.verified))
        else:
            lines.append("Docker: %.0f min, nothing verified yet" % docker_min)
        if t.verified:
            reviewed = sum(self.reviews.values())
            approved = int(self.reviews.get("publish_fixed") or 0)
            accepted = approved if reviewed else t.fixed
            share = 100.0 * accepted / t.verified
            lost = ", ".join("%s %d" % (k, n) for k, n in self.fix_failed.most_common(4))
            label = "peer-approved" if reviewed else "proven"
            rejected = t.fixed - approved if reviewed else 0
            detail = "; %d engine-proven rejected by review" % rejected if rejected > 0 else ""
            lines.append("fixes: %d %s of %d verified (%.0f%%; goal 80%%)%s%s" % (
                accepted, label, t.verified, share, detail, ("; lost at " + lost) if lost else ""))
        outcomes = ", ".join("%s %d" % (k, n) for k, n in sorted(self.outcomes.items()))
        if outcomes:
            lines.append("repositories: %s" % outcomes)
        lines.extend(self.delivery_lines())
        lines.append("bottleneck: %s" % self.bottleneck())
        verification = self.verification_line()
        if verification:
            lines.append(verification)
        resources = self.resource_line()
        if resources:
            lines.append(resources)
        return lines

    def verification_line(self) -> str:
        """``verification slots: 3 of 10 (governor: io pressure 27%) · 3 busy, 5 waiting``."""
        v = self.verification_slots
        if not v.get("size"):
            return ""
        if v.get("manual"):
            why = "held by hand; a = auto"
        elif v.get("limited_by"):
            why = "governor: %s" % v["limited_by"]
        elif v.get("governed"):
            why = "governor: at the ceiling"
        elif "governed" in v:
            why = "fixed: no pressure stall information"
        else:
            why = ""
        busy = ""
        if v.get("in_use") is not None:
            busy = " · %s busy, %s waiting" % (v.get("in_use"), v.get("waiting") or 0)
        return "verification slots: %s of %s%s%s" % (v.get("limit"), v.get("size"), " (%s)" % why if why else "", busy)

    def budget_line(self) -> str:
        """``time budgets: findings extended by a sink signal 3 (1 verified), stopped with no sink signal 5, stopped
        after one 1; repositories on the extended budget 2`` ('' while the budgets decided nothing)."""
        b = self.budget_decisions
        if not any(b.values()):
            return ""
        return ("time budgets: findings extended by a sink signal %d (%d verified), stopped with no sink signal %d, "
                "stopped after one %d; repositories on the extended budget %d" % (
                    b.get("extended", 0), b.get("extended-verified", 0), b.get("cut-no-signal", 0),
                    b.get("cut-after-signal", 0), b.get("repository-extended", 0)))

    def resource_line(self) -> str:
        """``machine: cpu 41% · memory 6.2/15.6 GiB (40%) · disk 151 GiB free · governor auto (target 80%)``."""
        r = self.resources
        if not r:
            return ""
        parts = ["cpu %.0f%%" % (100 * float(r.get("cpu_fraction") or 0.0))]
        if r.get("mem_total_gib"):
            parts.append("memory %.1f/%.1f GiB (%.0f%%)" % (float(r.get("mem_used_gib") or 0.0),
                                                            float(r["mem_total_gib"]),
                                                            100 * float(r.get("mem_fraction") or 0.0)))
        stalls = r.get("pressure") if isinstance(r.get("pressure"), dict) else {}
        io = (stalls.get("io") or {}).get("full") or {}
        if io.get("avg10") is not None:
            parts.append("io stalls %.0f%% (1 min %.0f%%)" % (float(io["avg10"]), float(io.get("avg60") or 0.0)))
        memory = (stalls.get("memory") or {}).get("full") or {}
        if float(memory.get("avg10") or 0.0) >= 1.0:
            parts.append("memory stalls %.0f%%" % float(memory["avg10"]))
        if r.get("net_rx_mbps") is not None:
            parts.append("downloads %.1f MB/s" % float(r["net_rx_mbps"]))
        if r.get("disk_free_gib") is not None:
            floor = self.disk_floor.get("floor_gib")
            parts.append("disk %.0f GiB free%s" % (float(r["disk_free_gib"]), " (floor %g)" % float(floor) if floor
                                                   else ""))
        if self.build_cache.get("total_gib") is not None:
            parts.append("build cache %.1f GiB" % float(self.build_cache["total_gib"]))
        if r.get("governed"):
            parts.append("governor auto %s-%s (target %.0f%%)" % (r.get("floor"), r.get("ceiling"),
                                                                  100 * float(r.get("target") or 0.0)))
        else:
            parts.append("governor off (manual limit; a = auto)")
        return "machine: " + " · ".join(parts)

    def header(self, now: Optional[float] = None) -> str:
        elapsed = self.elapsed(now)
        budget = ""
        if self.run_minutes:
            left = max(0.0, float(self.run_minutes) * 60.0 - elapsed)
            budget = " · budget %s left" % _fmt_duration(left) if self.phase != "ended" else ""
        state = self.phase if self.phase != "ended" else "ended: %s%s" % (
            self.end_status, " (%s)" % self.stop_reason if self.stop_reason else "")
        if self.stop_requested and self.phase != "ended":
            state = "stopping (draining)"
        slots = ""
        if self.slots:
            slots = " · jobs %s/%s (max %s)" % (self.slots.get("in_use", len(self.active)), self.slots.get("limit"),
                                                 self.slots.get("size"))
            if self.slot_request is not None:
                slots += " → %s requested" % (self.slot_request.get("slots") or "auto")
        if self.verification_slots:
            v = self.verification_slots
            slots += " · verify %s/%s" % (v.get("in_use"), v.get("limit"))
            if v.get("size") and v.get("limit") is not None and int(v["limit"]) < int(v["size"]):
                slots += " (max %s)" % v["size"]
            if self.verify_request is not None and "verify_slots" in self.verify_request:
                slots += " → %s requested" % (self.verify_request.get("verify_slots") or "auto")
        if self.disk_floor.get("below") and self.phase != "ended":
            slots += " · held by the disk floor"
        q = " · queue %s left" % self.queue.get("remaining") if self.queue else ""
        if self.discovered is not None:
            q += " · discovered %d" % self.discovered
        return "run %s · %s · %s%s%s%s" % (self.run_id or "-", state, _fmt_duration(elapsed), budget, slots, q)

    def summary_line(self, now: Optional[float] = None) -> str:
        t = self.totals()
        reviews = ", ".join("%s %d" % (k, n) for k, n in sorted(self.reviews.items())) or "none"
        synced = "synced %d%s" % (self.synced, " (%d resumed)" % self.resumed if self.resumed else "")
        if self.satori_refused:
            synced += " · Satori account refused"
        return ("repositories %d · findings %d · causal %d · verified %d · fixed %d · %s · peer review: %s · %s"
                % (t.repos, t.findings, t.causal, t.verified, t.fixed, self.rate(now), reviews, synced))

    def lane_rows(self) -> List[List[str]]:
        rows = []
        known = ("ai", "deterministic")
        for lane in list(known) + sorted(k for k in self.lanes if k not in known):
            if lane not in self.lanes and lane not in self.lanes_size:
                continue
            s = self.lanes.get(lane, LaneStats())
            workers: Any = self.lanes_size.get(lane, "-")
            if lane == "deterministic" and self.slots.get("limit") is not None:
                workers = max(0, int(self.slots["limit"]) - int(self.lanes_size.get("ai", 0)))
            rows.append([lane, str(workers), str(s.repos), str(s.failed), str(s.causal),
                         str(s.verified), str(s.fixed), "%.0f" % (s.docker_s / 60.0)])
        return rows

    def active_rows(self) -> List[List[str]]:
        return [[str(a.get("repo")), str(a.get("lane") or "?"), str(a.get("phase") or "?"),
                 _fmt_duration(float(a.get("elapsed_s") or 0.0))]
                for a in sorted(self.active, key=lambda a: -float(a.get("elapsed_s") or 0.0))]


MATURITIES = ("guidance", "candidate", "stable", "quarantined")


def corpus_counts(corpus_dir: Optional[str] = None) -> Dict[str, Dict[str, int]]:
    """Recipes of a corpus by kind and maturity (the recipe files' own ``kind`` and ``maturity``); ``corpus_dir``
    ``None`` is the packaged corpus.  Unreadable files are skipped."""
    root = Path(corpus_dir) if corpus_dir else Path(__file__).resolve().parent.parent / "corpus"
    out: Dict[str, Dict[str, int]] = {}
    for path in sorted(root.glob("*-recipes/recipes/*/*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        kind = str(data.get("kind") or path.parts[-4].split("-")[0])
        maturity = str(data.get("maturity") or "guidance")
        out.setdefault(kind, {})
        out[kind][maturity] = out[kind].get(maturity, 0) + 1
    return out


class EventTail:
    """Incremental reader of an ``events.jsonl`` that may not exist yet (only complete lines are parsed)."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._offset = 0
        self._partial = b""

    def read(self) -> List[Dict[str, Any]]:
        try:
            size = self.path.stat().st_size
        except OSError:
            return []
        if size < self._offset:               # the file was replaced
            self._offset, self._partial = 0, b""
        if size == self._offset:
            return []
        with self.path.open("rb") as fh:
            fh.seek(self._offset)
            data = fh.read(size - self._offset)
        self._offset = size
        data = self._partial + data
        lines = data.split(b"\n")
        self._partial = lines.pop()
        out = []
        for raw in lines:
            try:
                value = json.loads(raw)
            except ValueError:
                continue
            if isinstance(value, dict):
                out.append(value)
        return out


def write_control(state_dir: Path, slots: Any, request_id: int, *, verify_slots: Any = KEEP) -> Dict[str, Any]:
    """Ask the controller for a job limit (``None``: the plan's concurrency) and/or a Docker verification slot limit
    (``verify_slots``; ``None``: back to the governor); :data:`KEEP` leaves that limit as it is.  Returns what was
    written."""
    value: Dict[str, Any] = {"id": request_id}
    if slots is not KEEP:
        value["slots"] = slots
    if verify_slots is not KEEP:
        value["verify_slots"] = verify_slots
    path = Path(state_dir) / CONTROL_NAME
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(value), encoding="utf-8")
    os.replace(str(tmp), str(path))
    return value


def request_stop(state_dir: Path) -> None:
    """The controller's own stop flag: it stops leasing, drains the running jobs and keeps the queue resumable."""
    path = Path(state_dir) / STOP_NAME
    path.write_text(json.dumps({"reason": "dashboard", "at": time.time(), "pid": os.getpid()}), encoding="utf-8")


# --------------------------------------------------------------------------------------------
# the Textual application
# --------------------------------------------------------------------------------------------

def _build_app(state_dir: Path, child_argv: Optional[Sequence[str]], watch: bool) -> Any:
    from textual.app import App, ComposeResult
    from textual.binding import Binding
    from textual.containers import Horizontal, Vertical
    from textual.widgets import DataTable, Footer, RichLog, Static

    class OnlineDashboard(App):
        CSS = """
        Screen { layout: vertical; }
        #header { height: 1; background: $boost; color: $text; padding: 0 1; }
        #summary { height: auto; padding: 0 1; color: $success; }
        #middle { height: 12; }
        #lanes { width: 78; height: 100%; border: round $primary; }
        #improve { width: 1fr; height: 100%; border: round $warning; padding: 0 1; }
        #recipes { height: auto; max-height: 8; border: round $success; padding: 0 1; }
        #active { height: 1fr; min-height: 5; border: round $secondary; }
        #activity { height: 1fr; border: round $primary; }
        #help { display: none; layer: overlay; border: thick $accent; background: $panel; padding: 1 2;
                width: 100; height: auto; offset: 4 2; }
        """
        BINDINGS = [
            Binding("q", "quit_or_stop", "stop / close"),
            Binding("s", "stop_run", "stop the run", show=watch),
            Binding("plus,equals_sign", "slots(1)", "+ slot"),
            Binding("minus", "slots(-1)", "- slot"),
            Binding("right_square_bracket", "verify_slots(1)", "+ verify"),
            Binding("left_square_bracket", "verify_slots(-1)", "- verify"),
            Binding("a", "slots_auto", "auto slots"),
            Binding("h,question_mark", "toggle_help", "help"),
        ]

        def __init__(self) -> None:
            super().__init__()
            self.state = DashboardState()
            self.state_dir = Path(state_dir)
            self.tail = EventTail(self.state_dir / "events.jsonl")
            self.child: Optional[subprocess.Popen] = None
            self.child_exit: Optional[int] = None
            self.lines: "queue_mod.Queue[str]" = queue_mod.Queue()
            self.request_id = int(time.time())

        def compose(self) -> ComposeResult:
            yield Static("", id="header")
            yield Static("", id="summary")
            with Horizontal(id="middle"):
                yield DataTable(id="lanes", show_cursor=False)
                yield Static("", id="improve")
            yield Static("", id="recipes")
            yield DataTable(id="active", show_cursor=False)
            yield RichLog(id="activity", max_lines=MAX_ACTIVITY, wrap=False, markup=False)
            yield Static(HELP, id="help")
            yield Footer()

        def on_mount(self) -> None:
            self.title = "pyspector online"
            lanes = self.query_one("#lanes", DataTable)
            lanes.add_columns("lane", "workers", "repos", "failed", "causal", "verified", "fixed", "docker m")
            lanes.border_title = "Lanes"
            active = self.query_one("#active", DataTable)
            active.add_columns("repository", "lane", "phase", "time")
            active.border_title = "Active"
            self.query_one("#improve", Static).border_title = "Where to improve"
            self.query_one("#recipes", Static).border_title = "Recipes"
            self.query_one("#activity", RichLog).border_title = "Activity"
            if child_argv:
                self.child = subprocess.Popen(list(child_argv), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                              stdin=subprocess.DEVNULL, text=True, bufsize=1,
                                              start_new_session=True)
                threading.Thread(target=self._read_child, daemon=True).start()
                self.state.note("started the online controller (pid %d)" % self.child.pid)
            else:
                self.state.note("watching %s" % self.state_dir)
            self.set_interval(0.5, self.refresh_view)
            self.set_interval(30.0, self.refresh_corpus)
            self.refresh_corpus()

        def refresh_corpus(self) -> None:
            """Read the corpus the run learns into (its ``--corpus``, else the packaged one) off the UI thread."""
            def read() -> None:
                try:
                    counts = corpus_counts(self.state.corpus_dir)
                except Exception:  # noqa: BLE001 - the panel keeps its last counts
                    return
                self.call_from_thread(self.state.set_corpus, counts)

            threading.Thread(target=read, daemon=True).start()

        def _read_child(self) -> None:
            assert self.child is not None and self.child.stdout is not None
            for line in self.child.stdout:
                self.lines.put(line)

        def refresh_view(self) -> None:
            seen = len(self.state.activity)
            for event in self.tail.read():
                self.state.apply(event)
            while True:
                try:
                    self.state.note(self.lines.get_nowait())
                except queue_mod.Empty:
                    break
            if self.child is not None and self.child_exit is None and self.child.poll() is not None:
                self.child_exit = self.child.returncode
                self.state.note("controller exited with code %d" % self.child_exit)
                if self.state.phase != "ended":
                    self.state.phase, self.state.end_status = "ended", "exited %d" % self.child_exit
            self.query_one("#header", Static).update(self.state.header())
            self.query_one("#summary", Static).update(self.state.summary_line())
            self.query_one("#improve", Static).update("\n".join(self.state.improvement_lines()))
            self.query_one("#recipes", Static).update("\n".join(self.state.recipe_lines()))
            lanes = self.query_one("#lanes", DataTable)
            lanes.clear()
            for row in self.state.lane_rows():
                lanes.add_row(*row)
            active = self.query_one("#active", DataTable)
            active.clear()
            for row in self.state.active_rows():
                active.add_row(*row)
            log = self.query_one("#activity", RichLog)
            new = list(self.state.activity)[seen:] if len(self.state.activity) > seen else []
            for line in new:
                log.write(line)

        # -- actions ----------------------------------------------------------------------
        def action_quit_or_stop(self) -> None:
            if watch or self.state.phase == "ended":
                self.exit(self.child_exit)
                return
            if not self.state.stop_requested:
                request_stop(self.state_dir)
                self.state.stop_requested = True
                self.state.note("stop requested: the controller drains the running jobs (q again after it ends)")

        def action_stop_run(self) -> None:
            if not self.state.stop_requested and self.state.phase != "ended":
                request_stop(self.state_dir)
                self.state.stop_requested = True
                self.state.note("stop requested")

        def action_slots(self, delta: int) -> None:
            size = int(self.state.slots.get("size") or 0)
            if not size:
                self.state.note("the job limit is not known yet")
                return
            current = int((self.state.slot_request or {}).get("slots") or self.state.slots.get("limit") or size)
            wanted = max(1, min(size, current + int(delta)))
            self.request_id += 1
            self.state.slot_request = write_control(self.state_dir, wanted, self.request_id)

        def action_verify_slots(self, delta: int) -> None:
            size = int(self.state.verification_slots.get("size") or 0)
            if not size:
                self.state.note("the verification slots are not known yet")
                return
            current = int((self.state.verify_request or {}).get("verify_slots")
                          or self.state.verification_slots.get("limit") or size)
            wanted = max(1, min(size, current + int(delta)))
            self.request_id += 1
            self.state.verify_request = write_control(self.state_dir, KEEP, self.request_id, verify_slots=wanted)

        def action_slots_auto(self) -> None:
            self.request_id += 1
            self.state.slot_request = write_control(self.state_dir, None, self.request_id, verify_slots=None)
            self.state.verify_request = self.state.slot_request

        def action_toggle_help(self) -> None:
            help_panel = self.query_one("#help", Static)
            help_panel.display = not help_panel.display

        def on_unmount(self) -> None:
            if self.child is not None and self.child.poll() is None:
                request_stop(self.state_dir)          # closing the view never kills work abruptly

    return OnlineDashboard()


def run_dashboard(state_dir: Path, child_argv: Optional[Sequence[str]] = None, *, watch: bool = False) -> int:
    """Run the dashboard (blocking); returns the controller's exit code (0 in watch mode)."""
    app = _build_app(Path(state_dir), child_argv, watch)
    try:
        result = app.run()
    except KeyboardInterrupt:
        result = None
    child = getattr(app, "child", None)
    if child is not None:
        if child.poll() is None:
            try:
                os.killpg(child.pid, signal.SIGINT)        # the controller drains on SIGINT as well
            except OSError:
                child.send_signal(signal.SIGINT)
            try:
                child.wait(timeout=600)
            except subprocess.TimeoutExpired:
                child.kill()
        state: DashboardState = app.state
        print(state.header())
        print(state.summary_line())
        return int(child.returncode or 0)
    return int(result or 0)


__all__ = ["DashboardState", "EventTail", "HELP", "KEEP", "request_stop", "run_dashboard", "write_control"]
