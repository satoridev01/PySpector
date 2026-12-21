"""Result types, metrics and the final summary of a ``pyspector online`` pass.

This module is the small, **stable API** shared by the online controller (``controller.py``), the
per-repository pipeline (``pipeline.py``) and the experiment harness (``evolve/experiment.py``):

* :class:`RepoResult` - everything one repository produced (counts, timings, histograms); written as
  ``runs/<owner>__<repo>/result.json`` and summarised in the ``repo.end`` event.
* :class:`Metrics` / :func:`compute_metrics` / :func:`metrics_from_events` - the measurements of the
  evaluation protocol (verified findings/hour, proven fixes/hour, time-to-proof, time-to-fix,
  Docker minutes, startup failures, inconclusive reasons, p50/p95 runtime).
* :class:`OnlineSummary` - the final summary of a pass (text via :meth:`OnlineSummary.render`, JSON via
  :meth:`OnlineSummary.to_json`).
* :func:`write_repo_result` / :func:`read_repo_result` / :func:`iter_repo_results` - per-repository
  result files.

Invariants
    * Pure data + arithmetic: no network, no subprocesses, no imports of the controller or pipeline.
    * All rates are per *wall-clock* hour of the pass (``wall_s``); a zero or unknown wall clock gives
      ``0.0``, never a division error.  Percentiles of an empty sample are ``None`` in JSON (``0.0``
      attributes would read as "instant").
    * ``RepoResult.outcome`` is one of :data:`OUTCOMES`; only ``done`` counts as *processed*.
      ``failed``/``timeout`` are failures, ``skipped`` is a deliberate non-attempt, ``stopped`` is work
      interrupted by a graceful stop or the hard budget (it is requeued, never counted as failed).
    * Result files hold PRIVATE run data (repository identity, evidence paths).  They live under the
      repository's own run directory and nowhere else.
    * Serialisation is deterministic (sorted keys) and tolerant on read: unknown keys are ignored,
      missing keys take defaults, so older result files stay readable.

Python 3.9 compatible.
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Union

from pyspector.online.estimate import quantile
from pyspector.online.state import RUNS_DIR, atomic_write_json, read_json

RESULT_FILE = "result.json"
SUMMARY_FILE = "summary.json"
SUMMARY_VERSION = 1
OUTCOMES = ("done", "failed", "skipped", "timeout", "stopped")

#: ``StartError`` reasons that mean "the application could not be built/started" (infrastructure,
#: counted as *startup failures*).  ``needs-external-database`` is a documented limitation, not a failure.
STARTUP_REASONS = (
    "build-failed", "dependency-install-failed", "start-failed", "health-timeout", "docker-unavailable",
    "not-disposable", "copy-failed",
)

__all__ = [
    "OUTCOMES", "STARTUP_REASONS", "RESULT_FILE", "SUMMARY_FILE", "RepoResult", "Metrics", "OnlineSummary",
    "reason_code", "is_startup_reason", "percentile", "per_hour", "compute_metrics", "metrics_from_events",
    "write_repo_result", "read_repo_result", "iter_repo_results", "format_duration", "resource_lines",
]


# --------------------------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------------------------

def reason_code(text: Any) -> str:
    """A short, stable histogram key of a free-text reason: the text before the first ``:`` / ``;`` /
    ``(``, lower-cased, digits collapsed to ``N`` and cut to 48 characters (``''`` -> ``'unknown'``)."""
    raw = str(text or "").strip()
    head = re.split(r"[:;(]", raw, maxsplit=1)[0].strip().lower()
    head = re.sub(r"\d+", "N", re.sub(r"\s+", " ", head))
    return head[:48].strip() or "unknown"


def is_startup_reason(text: Any) -> bool:
    """Whether a verification ``reason`` is a build/start/health failure of the application."""
    return reason_code(text) in STARTUP_REASONS


def percentile(values: Sequence[float], q: float) -> Optional[float]:
    """Linear-interpolated quantile ``q`` (0..1) or ``None`` for an empty sample."""
    clean = [float(v) for v in values if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)]
    if not clean:
        return None
    return float(quantile(clean, max(0.0, min(1.0, q))))


def per_hour(count: float, wall_s: float) -> float:
    """``count`` per wall-clock hour; ``0.0`` when the wall clock is not positive."""
    if not wall_s or wall_s <= 0 or not math.isfinite(wall_s):
        return 0.0
    return float(count) * 3600.0 / float(wall_s)


def format_duration(seconds: Optional[float]) -> str:
    if seconds is None:
        return "n/a"
    seconds = max(0.0, float(seconds))
    if seconds < 90:
        return "%.1fs" % seconds
    if seconds < 5400:
        return "%.1fmin" % (seconds / 60.0)
    return "%.2fh" % (seconds / 3600.0)


def _add_counts(target: Dict[str, int], source: Mapping[str, Any]) -> None:
    for key, value in (source or {}).items():
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            target[str(key)] = target.get(str(key), 0) + int(value)


def _num(value: Any, default: float = 0.0) -> float:
    """``value`` as a finite float (numeric strings accepted); ``default`` for anything else."""
    if isinstance(value, bool):
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return number if math.isfinite(number) else default


# --------------------------------------------------------------------------------------------
# per-repository result
# --------------------------------------------------------------------------------------------

@dataclass
class RepoResult:
    """The outcome of processing one repository (see the module docstring for the invariants)."""

    repo: str
    outcome: str = "done"                 # one of OUTCOMES
    reason: str = ""                      # why failed/skipped/timeout/stopped (never a secret)
    retryable: bool = False               # failed/timeout only: may be attempted again
    retry_after_s: float = 0.0            # failed only: retried after this wait without spending an attempt
    attempt: int = 1
    lane: str = ""                        # "ai" (Sonnet exploit lanes) or "deterministic"
    revision: str = ""                    # the commit actually analysed
    source_kind: str = "git"               # git or odoo_apps
    source_url: str = ""                   # private source provenance; never included in a recipe
    publisher_id: str = ""                 # private publisher independence key for Apps artifacts
    artifact_path: str = ""                # immutable ZIP in this run's private state
    duration_s: float = 0.0               # wall clock of the whole job
    docker_s: float = 0.0                 # verify + fix time spent in Docker sandboxes
    timings: Dict[str, float] = field(default_factory=dict)       # clone_s, scan_s, verify_s, fix_s, evolve_s
    framework: Optional[str] = None
    shape: Optional[str] = None           # anonymous repository shape (never the name)
    files: int = 0                        # python files scanned
    findings: int = 0
    causal: int = 0                       # findings the catalog classifies as causal (verifiable)
    verified: int = 0
    fixes_attempted: int = 0
    fixes_proven: int = 0
    verification_outcomes: Dict[str, int] = field(default_factory=dict)
    fix_outcomes: Dict[str, int] = field(default_factory=dict)
    fix_failed_steps: Dict[str, int] = field(default_factory=dict)   # unproven fixes by the proof step that failed
    inconclusive_reasons: Dict[str, int] = field(default_factory=dict)
    startup_failures: int = 0
    infrastructure_errors: List[str] = field(default_factory=list)
    time_to_proof_s: List[float] = field(default_factory=list)    # per verified finding, from job start
    time_to_fix_s: List[float] = field(default_factory=list)      # per proven fix, from job start
    recipes_consulted: Dict[str, int] = field(default_factory=dict)   # kind -> count of recipe uses
    recipe_wins: Dict[str, int] = field(default_factory=dict)   # verified exploits / proven fixes a recipe enabled or sped up
    evolution: Dict[str, Any] = field(default_factory=dict)       # {candidates, staged, promoted, ...}
    peer_review: Dict[str, int] = field(default_factory=dict)     # verified findings by peer-review decision
    satori: Dict[str, Any] = field(default_factory=dict)          # the Satori sync of the approved findings
    contacts: Dict[str, Any] = field(default_factory=dict)        # how to reach the maintainers (verified high/crit)
    attempt_statuses: Dict[str, int] = field(default_factory=dict)  # not-reproduced attempts by HTTP status
    attempts_sink_reached: int = 0        # ... that reached the planned sink
    attempts_canary_at_sink: int = 0      # ... that reached it carrying this run's payload
    # what the time budgets decided (verify.budget): findings extended by a sink signal (extended, extended-verified),
    # stopped before their plans were all tried (cut-no-signal, cut-after-signal), the phase's extended budget
    budget_decisions: Dict[str, int] = field(default_factory=dict)
    result_path: Optional[str] = None     # the report.json (JSON v2) with the full evidence

    def __post_init__(self) -> None:
        if self.outcome not in OUTCOMES:
            raise ValueError("outcome must be one of %s, got %r" % (", ".join(OUTCOMES), self.outcome))

    # -- derived -----------------------------------------------------------------------------
    @property
    def processed(self) -> bool:
        return self.outcome == "done"

    @property
    def failed(self) -> bool:
        return self.outcome in ("failed", "timeout")

    @property
    def inconclusive(self) -> int:
        return int(self.verification_outcomes.get("inconclusive", 0))

    # -- (de)serialisation -------------------------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {}
        for f in fields(self):
            value = getattr(self, f.name)
            if isinstance(value, dict):
                value = {str(k): v for k, v in sorted(value.items())}
            elif isinstance(value, list):
                value = list(value)
            data[f.name] = value
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RepoResult":
        known = {f.name: f for f in fields(cls)}
        kwargs: Dict[str, Any] = {}
        for key, value in data.items():
            if key in known:
                kwargs[key] = value
        kwargs["repo"] = str(kwargs.get("repo", ""))
        if kwargs.get("outcome") not in OUTCOMES:
            kwargs["outcome"] = "failed"
        for name in ("duration_s", "docker_s"):
            kwargs[name] = _num(kwargs.get(name))
        for name in ("files", "findings", "causal", "verified", "fixes_attempted", "fixes_proven", "startup_failures",
                     "attempt", "attempts_sink_reached", "attempts_canary_at_sink"):
            if name in kwargs:
                kwargs[name] = int(_num(kwargs[name]))
        for name in ("timings", "verification_outcomes", "fix_outcomes", "fix_failed_steps", "inconclusive_reasons",
                     "recipes_consulted", "recipe_wins",
                     "evolution", "peer_review", "satori", "contacts", "attempt_statuses", "budget_decisions"):
            if not isinstance(kwargs.get(name, {}), dict):
                kwargs[name] = {}
        for name in ("infrastructure_errors", "time_to_proof_s", "time_to_fix_s"):
            if not isinstance(kwargs.get(name, []), list):
                kwargs[name] = []
        return cls(**kwargs)

    def to_event_fields(self) -> Dict[str, Any]:
        """The fields of the ``repo.end`` event (the shape ``online.estimate`` reads, plus the counters the
        experiment harness aggregates)."""
        return {
            "repo": self.repo, "outcome": self.outcome, "duration_s": round(self.duration_s, 3),
            "docker_s": round(self.docker_s, 3), "verified": self.verified, "fixed": self.fixes_proven,
            "fix_failed_steps": dict(sorted(self.fix_failed_steps.items())),
            "findings": self.findings, "causal": self.causal, "fixes_attempted": self.fixes_attempted,
            "inconclusive": self.inconclusive, "startup_failures": self.startup_failures,
            "inconclusive_reasons": dict(sorted(self.inconclusive_reasons.items())),
            "time_to_proof_s": [round(v, 3) for v in self.time_to_proof_s],
            "time_to_fix_s": [round(v, 3) for v in self.time_to_fix_s],
            "reason": self.reason, "attempt": self.attempt, "revision": self.revision,
            "lane": self.lane, "peer_review": dict(sorted(self.peer_review.items())),
            "satori": bool(self.satori.get("success")) if self.satori else None,
            "reachable": bool(self.contacts.get("reachable")) if self.contacts else None,
            "attempt_statuses": dict(sorted(self.attempt_statuses.items())),
            "attempts_sink_reached": self.attempts_sink_reached,
            "attempts_canary_at_sink": self.attempts_canary_at_sink,
            "budget_decisions": dict(sorted(self.budget_decisions.items())),
            # what the recipes did for this repository, and what the run learned from it (the dashboard's Recipes)
            "recipes_consulted": dict(sorted(self.recipes_consulted.items())),
            "recipe_wins": dict(sorted(self.recipe_wins.items())),
            "evolution": _evolution_counts(self.evolution),
        }


def _evolution_counts(evolution: Mapping[str, Any]) -> Dict[str, int]:
    """The counts of an evolution summary (lists become their length): candidates, staged, promoted, refused."""
    out: Dict[str, int] = {}
    for key in ("candidates", "staged", "promoted", "refused"):
        value = evolution.get(key) if isinstance(evolution, Mapping) else None
        n = len(value) if isinstance(value, (list, tuple)) else (int(value) if isinstance(value, (int, float)) else 0)
        if n:
            out[key] = n
    return out


# --------------------------------------------------------------------------------------------
# metrics
# --------------------------------------------------------------------------------------------

@dataclass
class Metrics:
    """Aggregate measurements of a set of repository results over ``wall_s`` seconds."""

    wall_s: float = 0.0
    repos_total: int = 0
    repos_processed: int = 0
    repos_failed: int = 0
    repos_skipped: int = 0
    repos_stopped: int = 0
    findings: int = 0
    causal: int = 0
    verified: int = 0
    fixes_attempted: int = 0
    fixes_proven: int = 0
    inconclusive: int = 0
    inconclusive_reasons: Dict[str, int] = field(default_factory=dict)
    startup_failures: int = 0
    docker_minutes: float = 0.0
    job_seconds: float = 0.0                       # summed per-repository wall clock
    verified_per_hour: float = 0.0
    proven_fixes_per_hour: float = 0.0
    time_to_proof_p50_s: Optional[float] = None
    time_to_proof_p95_s: Optional[float] = None
    time_to_fix_p50_s: Optional[float] = None
    time_to_fix_p95_s: Optional[float] = None
    repo_duration_p50_s: Optional[float] = None
    repo_duration_p95_s: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        data = {f.name: getattr(self, f.name) for f in fields(self)}
        data["inconclusive_reasons"] = dict(sorted(self.inconclusive_reasons.items()))
        for key in ("wall_s", "docker_minutes", "job_seconds", "verified_per_hour", "proven_fixes_per_hour"):
            data[key] = round(float(data[key]), 4)
        for key in ("time_to_proof_p50_s", "time_to_proof_p95_s", "time_to_fix_p50_s", "time_to_fix_p95_s",
                    "repo_duration_p50_s", "repo_duration_p95_s"):
            if data[key] is not None:
                data[key] = round(float(data[key]), 4)
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Metrics":
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in known})


def compute_metrics(results: Iterable[Union[RepoResult, Mapping[str, Any]]], wall_s: float) -> Metrics:
    """Aggregate ``results`` (``RepoResult`` objects or their dicts) measured over ``wall_s`` seconds.

    ``repos_processed`` counts ``done`` results; ``repos_failed`` counts ``failed`` + ``timeout``;
    the p50/p95 repository duration is taken over every result that actually ran (not ``skipped``)."""
    m = Metrics(wall_s=max(0.0, float(wall_s or 0.0)))
    proof: List[float] = []
    fixed: List[float] = []
    durations: List[float] = []
    docker_s = 0.0
    for item in results:
        r = item if isinstance(item, RepoResult) else RepoResult.from_dict(item)
        m.repos_total += 1
        if r.outcome == "done":
            m.repos_processed += 1
        elif r.outcome in ("failed", "timeout"):
            m.repos_failed += 1
        elif r.outcome == "skipped":
            m.repos_skipped += 1
        else:
            m.repos_stopped += 1
        m.findings += r.findings
        m.causal += r.causal
        m.verified += r.verified
        m.fixes_attempted += r.fixes_attempted
        m.fixes_proven += r.fixes_proven
        m.inconclusive += r.inconclusive
        m.startup_failures += r.startup_failures
        _add_counts(m.inconclusive_reasons, r.inconclusive_reasons)
        docker_s += max(0.0, r.docker_s)
        if r.outcome != "skipped" and r.duration_s > 0:
            durations.append(r.duration_s)
            m.job_seconds += r.duration_s
        proof.extend(float(v) for v in r.time_to_proof_s)
        fixed.extend(float(v) for v in r.time_to_fix_s)
    m.docker_minutes = docker_s / 60.0
    m.verified_per_hour = per_hour(m.verified, m.wall_s)
    m.proven_fixes_per_hour = per_hour(m.fixes_proven, m.wall_s)
    m.time_to_proof_p50_s, m.time_to_proof_p95_s = percentile(proof, 0.5), percentile(proof, 0.95)
    m.time_to_fix_p50_s, m.time_to_fix_p95_s = percentile(fixed, 0.5), percentile(fixed, 0.95)
    m.repo_duration_p50_s, m.repo_duration_p95_s = percentile(durations, 0.5), percentile(durations, 0.95)
    return m


def metrics_from_events(events: Iterable[Mapping[str, Any]], wall_s: Optional[float] = None) -> Metrics:
    """The same metrics from ``repo.end`` events (``events.jsonl``).  ``wall_s`` defaults to the span between
    the first and last event timestamps (``ts``) that are present, else ``0``."""
    rows: List[Mapping[str, Any]] = []
    stamps: List[float] = []
    for event in events:
        if not isinstance(event, Mapping):
            continue
        ts = event.get("ts")
        if isinstance(ts, (int, float)) and not isinstance(ts, bool):
            stamps.append(float(ts))
        if event.get("event") == "repo.end":
            rows.append(event)
    if wall_s is None:
        wall_s = (max(stamps) - min(stamps)) if len(stamps) >= 2 else 0.0
    results = []
    for event in rows:
        proven = event.get("fixed", event.get("fixes_proven", 0))
        results.append(RepoResult.from_dict({
            "repo": event.get("repo", ""), "outcome": event.get("outcome", "done"),
            "duration_s": event.get("duration_s", 0.0), "docker_s": event.get("docker_s", 0.0),
            "verified": event.get("verified", 0), "fixes_proven": proven, "findings": event.get("findings", 0),
            "causal": event.get("causal", 0), "fixes_attempted": event.get("fixes_attempted", 0),
            "startup_failures": event.get("startup_failures", 0),
            "inconclusive_reasons": event.get("inconclusive_reasons") or {},
            "verification_outcomes": {"inconclusive": event.get("inconclusive", 0)},
            "time_to_proof_s": event.get("time_to_proof_s") or [], "time_to_fix_s": event.get("time_to_fix_s") or [],
        }))
    return compute_metrics(results, float(wall_s or 0.0))


# --------------------------------------------------------------------------------------------
# summary
# --------------------------------------------------------------------------------------------

def resource_lines(resources: Mapping[str, Any]) -> List[str]:
    """What the verification governor, the free-disk floor, the clones' network verdict and the BuildKit cache
    measurement did in a pass."""
    lines: List[str] = []
    slots = resources.get("verification_slots") or {}
    if slots:
        low, high = slots.get("min"), slots.get("max")
        span = str(high) if low == high else "%s-%s" % (low, high)
        if slots.get("manual"):
            how = "held by hand"
        elif slots.get("governed"):
            how = "governed by pressure stall information"
        else:
            how = "fixed: no pressure stall information"
        changes = slots.get("changes") or {}
        if changes:
            how += "; %d change(s): %s" % (sum(changes.values()),
                                          ", ".join("%s %d" % kv for kv in sorted(changes.items())))
        if slots.get("last_reason"):
            how += "; last: %s" % slots["last_reason"]
        lines.append("verification slots: %s of %s, %s at the end (%s)" % (span, slots.get("ceiling"),
                                                                           slots.get("final"), how))
    floor = resources.get("disk_floor") or {}
    if floor:
        lowest = floor.get("lowest_free_gib")
        lowest_text = "lowest %.1f GiB free" % lowest if isinstance(lowest, (int, float)) else "free disk unknown"
        if floor.get("engaged"):
            lines.append("disk floor %g GiB: held new work %d time(s), %s in all, %d job(s) waited; %s"
                         % (_num(floor.get("floor_gib")), int(floor.get("engaged") or 0),
                            format_duration(_num(floor.get("below_s"))), int(floor.get("jobs_waited") or 0),
                            lowest_text))
        else:
            lines.append("disk floor %g GiB: never reached (%s)" % (_num(floor.get("floor_gib")), lowest_text))
    network = resources.get("network") or {}
    if network:
        clones = "%d of %d clones timed out" % (int(network.get("timeouts") or 0), int(network.get("clones") or 0))
        if network.get("episodes"):
            lines.append("network: degraded %d time(s), %s in all; %d clone timeout(s) retried later without spending "
                         "an attempt (%s)" % (int(network["episodes"]), format_duration(_num(network.get("degraded_s"))),
                                              int(network.get("deferred") or 0), clones))
        else:
            lines.append("network: never degraded (%s)" % clones)
    cache = resources.get("build_cache") or {}
    if cache:
        lines.append("BuildKit cache: %.1f GiB (%.1f GiB reclaimable); measured only, never pruned"
                     % (_num(cache.get("total_gib")), _num(cache.get("reclaimable_gib"))))
    return lines


@dataclass
class OnlineSummary:
    """The final summary of one pass.  ``status`` is ``finished`` (queue drained), ``stopped`` (graceful stop,
    run budget or signal), ``dry-run`` (discovery only) or ``failed`` (the controller itself crashed)."""

    run_id: str = ""
    status: str = "finished"
    stop_reason: str = ""
    started_at: str = ""
    finished_at: str = ""
    wall_s: float = 0.0
    resumed: bool = False
    state_dir: str = ""
    counts: Dict[str, int] = field(default_factory=dict)     # discovered/enqueued/new/recovered/leased ...
    queue: Dict[str, int] = field(default_factory=dict)      # RepoQueue.stats() at the end
    metrics: Metrics = field(default_factory=Metrics)
    repos: List[Dict[str, Any]] = field(default_factory=list)   # compact per-repository rows of THIS pass
    evolution: Dict[str, Any] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)
    config: Dict[str, Any] = field(default_factory=dict)
    resources: Dict[str, Any] = field(default_factory=dict)   # verification slots, disk floor, BuildKit cache
    # the Satori syncs ("satori": synced, resumed, failed, skipped, gave_up, pending, account_refused) and the peer
    # reviews retried after a transient failure ("peer_review_retries") of the pass
    delivery: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary_version": SUMMARY_VERSION, "run_id": self.run_id, "status": self.status,
            "stop_reason": self.stop_reason, "started_at": self.started_at, "finished_at": self.finished_at,
            "wall_s": round(self.wall_s, 3), "resumed": self.resumed, "state_dir": self.state_dir,
            "counts": dict(sorted(self.counts.items())), "queue": dict(sorted(self.queue.items())),
            "metrics": self.metrics.to_dict(), "repos": list(self.repos), "evolution": self.evolution,
            "notes": list(self.notes), "config": self.config, "resources": self.resources,
            "delivery": self.delivery,
        }

    def to_json(self, indent: Optional[int] = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True, default=str)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "OnlineSummary":
        return cls(
            run_id=str(data.get("run_id", "")), status=str(data.get("status", "finished")),
            stop_reason=str(data.get("stop_reason", "")), started_at=str(data.get("started_at", "")),
            finished_at=str(data.get("finished_at", "")), wall_s=_num(data.get("wall_s")),
            resumed=bool(data.get("resumed")), state_dir=str(data.get("state_dir", "")),
            counts={str(k): int(v) for k, v in (data.get("counts") or {}).items()},
            queue={str(k): int(v) for k, v in (data.get("queue") or {}).items()},
            metrics=Metrics.from_dict(data.get("metrics") or {}), repos=list(data.get("repos") or []),
            evolution=dict(data.get("evolution") or {}), notes=[str(n) for n in (data.get("notes") or [])],
            config=dict(data.get("config") or {}), resources=dict(data.get("resources") or {}),
            delivery=dict(data.get("delivery") or {}))

    def render(self) -> str:
        m = self.metrics
        head = "pyspector online: %s" % self.status
        if self.stop_reason:
            head += " (%s)" % self.stop_reason
        lines = [head,
                 "  run %s%s, wall clock %s" % (self.run_id, " (resumed)" if self.resumed else "",
                                                format_duration(self.wall_s))]
        if self.counts:
            lines.append("  queue: " + ", ".join("%s %d" % (k, v) for k, v in sorted(self.counts.items())))
        lines.append("  repositories: %d processed, %d failed, %d skipped, %d interrupted"
                     % (m.repos_processed, m.repos_failed, m.repos_skipped, m.repos_stopped))
        lines.append("  findings: %d (causal %d), verified %d, fixes proven %d of %d attempted"
                     % (m.findings, m.causal, m.verified, m.fixes_proven, m.fixes_attempted))
        lines.append("  inconclusive: %d, startup failures: %d" % (m.inconclusive, m.startup_failures))
        if m.inconclusive_reasons:
            top = sorted(m.inconclusive_reasons.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
            lines.append("    reasons: " + ", ".join("%s x%d" % kv for kv in top))
        lines.append("  verified findings/hour: %.2f, proven fixes/hour: %.2f"
                     % (m.verified_per_hour, m.proven_fixes_per_hour))
        lines.append("  time to proof p50/p95: %s / %s; time to fix p50/p95: %s / %s"
                     % (format_duration(m.time_to_proof_p50_s), format_duration(m.time_to_proof_p95_s),
                        format_duration(m.time_to_fix_p50_s), format_duration(m.time_to_fix_p95_s)))
        lines.append("  repository runtime p50/p95: %s / %s; Docker time: %.1f min"
                     % (format_duration(m.repo_duration_p50_s), format_duration(m.repo_duration_p95_s),
                        m.docker_minutes))
        if self.evolution:
            ev = self.evolution
            if ev.get("enabled"):
                lines.append("  evolution: %d candidate(s) staged, %d recipe(s) written to %s"
                             % (int(ev.get("staged", 0)), int(ev.get("promoted", 0)), ev.get("corpus", "the corpus")))
                pub = ev.get("publish")
                if isinstance(pub, Mapping):
                    lines.append("  publish: %s" % ("pushed %s" % pub.get("commit_sha", "")[:12] if pub.get("pushed")
                                                    else "not pushed (%s)" % pub.get("code", pub.get("error", "n/a"))))
                    if pub.get("attestation"):
                        lines.append("  publish: once `pyspector evolve gate` promotes this corpus: `pyspector recipes "
                                     "publish --repo <checkout> --attestation %s --no-dry-run`" % pub["attestation"])
            else:
                lines.append("  evolution: disabled (%s)" % ev.get("reason", "n/a"))
        lines.extend("  " + line for line in resource_lines(self.resources))
        lines.extend(_delivery_lines(self.delivery))
        lines.extend("  note: " + n for n in self.notes)
        return "\n".join(lines)


def _delivery_lines(delivery: Mapping[str, Any]) -> List[str]:
    lines: List[str] = []
    sync = delivery.get("satori") if isinstance(delivery, Mapping) else None
    if isinstance(sync, Mapping):
        n = {k: int(_num(sync.get(k))) for k in ("synced", "resumed", "failed", "skipped", "gave_up", "pending")}
        lines.append("  satori: %d synced (%d resumed), %d failed, %d skipped, %d given up; %d pending"
                     % (n["synced"], n["resumed"], n["failed"], n["skipped"], n["gave_up"], n["pending"]))
        if sync.get("account_refused"):
            lines.append("  satori: the account was refused (%s): no further sync was attempted in this pass; the "
                         "approved findings wait in satori-sync.json for the next one" % sync["account_refused"])
    reviews = delivery.get("peer_review_retries") if isinstance(delivery, Mapping) else None
    if isinstance(reviews, Mapping):
        n = {k: int(_num(reviews.get(k))) for k in ("deferred", "approved", "reviewed", "failed", "gave_up",
                                                     "obsolete", "pending")}
        lines.append("  peer-review retries: %d deferred, %d approved, %d reviewed otherwise, %d failed again, "
                     "%d given up, %d obsolete; %d pending" % (n["deferred"], n["approved"], n["reviewed"],
                                                               n["failed"], n["gave_up"], n["obsolete"],
                                                               n["pending"]))
    return lines


# --------------------------------------------------------------------------------------------
# result files
# --------------------------------------------------------------------------------------------

def write_repo_result(repo_dir: Union[str, Path], result: RepoResult) -> Path:
    """Atomically write ``<repo_dir>/result.json`` (private run data)."""
    path = Path(repo_dir) / RESULT_FILE
    atomic_write_json(path, result.to_dict())
    return path


def read_repo_result(path: Union[str, Path]) -> Optional[RepoResult]:
    """Read a result file (a file or its directory); ``None`` when absent or unreadable."""
    p = Path(path)
    if p.is_dir():
        p = p / RESULT_FILE
    data = read_json(p, None)
    if not isinstance(data, dict) or "repo" not in data:
        return None
    try:
        return RepoResult.from_dict(data)
    except (TypeError, ValueError):
        return None


def iter_repo_results(state_dir: Union[str, Path]) -> Iterator[RepoResult]:
    """Every readable ``runs/*/result.json`` of a state directory, in directory-name order."""
    runs = Path(state_dir) / RUNS_DIR
    if not runs.is_dir():
        return
    for child in sorted(runs.iterdir()):
        if child.is_dir():
            result = read_repo_result(child)
            if result is not None:
                yield result
