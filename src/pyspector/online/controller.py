"""The ``pyspector online`` controller: discovery -> durable queue -> worker pool -> summary.

:class:`OnlineController` runs one *pass* over a state directory:

1. acquire the exclusive :class:`~pyspector.online.state.RunDir` lock (a second controller on the same
   directory fails fast with :class:`~pyspector.online.state.LockHeldError`);
2. preflight (unless skipped), record the run in ``state.json``, install SIGINT/SIGTERM handlers (main thread
   only), run the Docker janitor (``cleanup_stale``) when Docker is used;
3. resume support: orphaned ``leased``/``running`` rows of a crashed pass are requeued
   (``RepoQueue.recover_inflight``); with ``--no-resume`` the previous queue is archived first;
4. discover (GitHub search through the injectable client, or the ``--repos`` file) and enqueue idempotently;
5. a pool of ``--concurrency`` worker threads leases one repository at a time (heartbeats keep the lease alive),
   bounded by the :class:`~pyspector.online.resources.ResourcePlan` job slots, and runs
   :func:`pyspector.online.pipeline.process_repo`;
6. the wall-clock :class:`~pyspector.online.resources.Budget`: ``--run-minutes`` stops *leasing* when only the
   ``--run-drain-minutes`` window is left, in-flight work may finish until the budget is spent, then a hard stop;
7. final summary (counts + metrics), ``summary.json``, ``state.json``, and (``--publish``) the guarded
   recipe-only push at the very end.

Deliveries: beside the workers, one thread retries the peer reviews deferred by a transient model failure
(``peer-review-retries.json``) and one resumes the Satori syncs that did not complete (``satori-sync.json``): every
pending one at the start of the pass, those whose backoff has passed every :data:`DELIVERY_POLL_S` while the pass
runs and once more when its workers are done; no new one starts once the pass stops.  Each is bounded (see
:mod:`pyspector.online.delivery`).  One :class:`~pyspector.online.delivery.AccountRefusal` is shared by every job,
lane and delivery of the pass: once Satori refuses the account, no further sync is attempted in the pass.

Invariants
    * **Failure isolation**: an exception or timeout inside one repository is recorded (``repo.end``,
      ``result.json``, queue ``fail``) and never stops the pass.  A job that overruns its repository timeout
      is cancelled cooperatively (``RepoContext.cancel``) and abandoned; its late result is ignored.
    * **Crash safety**: every queue transition is a durable SQLite transaction and every state write is atomic,
      so ``kill -9`` at any point leaves a resumable directory; the next pass requeues the interrupted rows
      without backoff.  Leases are owner-checked: a worker that lost its lease can neither complete nor fail
      the row.
    * **Graceful stop** = ``stop.flag`` file, SIGINT/SIGTERM (first signal: stop leasing and drain; second:
      hard stop) or :meth:`OnlineController.request_stop`.  Signal handlers are installed only in the main
      thread and always restored.  Work cut short by a stop is requeued (``stopped``), never marked failed.
    * Concurrency never exceeds ``plan.concurrency`` (``JobSlots``), whatever the number of idle workers.
    * Docker verifications never exceed the verification slots: at most :func:`_verification_concurrency`, and fewer
      while the governor sheds them under memory, CPU or I/O pressure (Linux PSI; fixed without it) or an operator
      holds them (``control.json`` ``verify_slots``).
    * The free-disk floor (``--min-free-gb``): while the state directory's volume or Docker's data root has less free
      space, workers lease nothing and jobs wait before their clone and their verification (not counted against
      their timeout); work resumes above it and no repository is lost.  The BuildKit cache is only measured
      (``online.docker_cache``), never pruned.
    * ``--local-only``: no GitHub API, no network clone (only local ``--repos`` paths), no publish.
    * Events (``events.jsonl``): ``run.start``, ``discover.end``, ``docker.janitor``, ``repo.start``,
      ``repo.end`` (``duration_s``, ``docker_s``, ``outcome``, ``verified``, ``fixed`` ...: the shape
      :mod:`pyspector.online.estimate` reads), ``online.deliveries`` (what is pending when the pass starts),
      ``peer_review.retry``, ``satori.sync`` (a sync outside a job), ``satori.account_refused``,
      ``run.stop_requested``, ``publish.end``, ``run.end`` (with the summary's ``delivery``); while the workers run
      ``online.status``, ``online.resources`` (every governor sample: CPU, memory, PSI, downloads, free disk, both
      slot pools), ``online.slots`` / ``online.verification_slots`` (each change and the signal behind it),
      ``online.disk_floor`` (each crossing of the floor) and ``online.docker_cache``.  They hold counters,
      names and timings only - never payloads, routes or code.

Python 3.9 compatible.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import threading
import re
import time
from collections import Counter
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from pyspector.online.delivery import AccountRefusal
from pyspector.online.discover import (Coverage, DiscoveryOptions, RepoCandidate, discover_github, discovery_query,
                                       import_repos_file)
from pyspector.online.odoo_apps import (AppsSourceError, acquire as acquire_odoo_app,
                                        import_urls as import_odoo_urls, parse_download_url)
from pyspector.online.estimate import Estimate, estimate, load_history
from pyspector.online.github import GitHubClient, get_token, terminate_live_commands
from pyspector.online.pipeline import (REVIEW_RETRIES, SYNC_STATE, VERIFICATION_WAIT_PHASES, EvolutionPlan,
                                       Evolver, OnlineOptions, OnlineOptionsError, RepoContext, plan_evolution,
                                       process_repo, scan_path_hazards)
from pyspector.online.preflight import FAIL, OK, WARN, Check, PreflightReport, Probes, run_preflight
from pyspector.online.queue import DONE, SKIPPED, RepoQueue, RepoRow
from pyspector.online.report import OnlineSummary, RepoResult, SUMMARY_FILE, compute_metrics, read_repo_result, write_repo_result
from pyspector.online.network_health import DEGRADED_LEASE_MAX_KB, SLOW_CLONE_PHASE, CloneHealth
from pyspector.online.governor import (DISK_WAIT_PHASE, DiskFloor, Governor, UsageReader, VerificationControl,
                                       buildkit_cache_usage, governed_ceiling)
from pyspector.online.resources import HostInfo, JobSlots, ResourcePlan, docker_root_dir, free_disk_gib
from pyspector.online.state import (EVENTS_NAME, LockHeldError, QUEUE_NAME, RunDir, atomic_write_json, read_json,
                                    snapshot_config)
from pyspector.online.timeparse import parse_since, parse_timestamp
from pyspector.telemetry import EventLog

__all__ = [
    "OnlineController", "PreflightFailed", "OnlineOptions", "OnlineOptionsError", "LockHeldError",
    "online_preflight", "online_estimate", "EXIT_OK", "EXIT_FAILURE", "EXIT_LOCKED", "EXIT_USAGE",
]

EXIT_OK, EXIT_FAILURE, EXIT_USAGE, EXIT_LOCKED = 0, 1, 2, 3
POLL_S = 0.2
JOB_GRACE_S = 2.0
#: Every this often, verify/probe images older than :data:`IMAGE_MAX_AGE_S` are removed (whatever built them).
IMAGE_SWEEP_S = 600.0
#: Every this often while a pass runs, the deferred reviews and pending syncs whose backoff has passed are retried.
DELIVERY_POLL_S = 60.0
#: The GitHub ``pushed:`` windows discovery has walked (:class:`~pyspector.online.discover.Coverage`).
DISCOVERY_COVERAGE = "discovery.json"
IMAGE_MAX_AGE_S = 3600.0
#: Seconds an idle worker waits before it looks at the free-disk floor again.
DISK_LEASE_POLL_S = 1.0
#: While Satori's first listing of the repositories it already holds fails, the pass waits this long before it
#: lists again, doubling up to :data:`REPORTED_RETRY_CAP_S`.
REPORTED_RETRY_S = 60.0
REPORTED_RETRY_CAP_S = 600.0


def _verification_concurrency(plan: ResourcePlan, worker_ceiling: int) -> int:
    """Bound expensive Docker pipelines independently from cheap clone/scan workers: the ceiling of the verification
    slots.

    Dependency installation is mostly network and disk bound.  Treating low CPU use as spare verification
    capacity made the governor admit dozens of builds at once, which reduced completed proofs to zero.  Half a
    host's CPUs keeps the PGX's build cache and network moving while clone/scan may still use the wider pool.  The
    verification governor (:func:`pyspector.online.governor.govern_verification`) only moves the live limit below
    this ceiling - on memory, CPU or I/O pressure - and back up to it, never past it.
    """
    configured = int(os.environ.get("PYSPECTOR_ONLINE_VERIFY_CONCURRENCY", "0") or 0)
    wanted = configured or max(2, plan.host.cpus // 2)
    return max(1, min(int(worker_ceiling), wanted))


def sweep_old_images(max_age_s: float = IMAGE_MAX_AGE_S, now: Optional[float] = None) -> List[str]:
    """Remove ``pyspector-verify`` / ``pyspector-probe`` images older than ``max_age_s`` (``docker rmi`` without
    force: an image a container still uses stays).  Each repository's job removes its own images when it ends; this
    catches any image no job claimed, so a long run keeps a flat disk.  Nothing else is ever touched."""
    import subprocess as _sp
    from datetime import datetime as _dt

    def parse_docker_time(text: str) -> Optional[float]:
        """``docker images`` ``CreatedAt`` (``2026-12-08 12:23:46 -0300 -03``) -> epoch seconds."""
        match = re.match(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) ([+-]\d{4})", text)
        if not match:
            return None
        try:
            return _dt.strptime(match.group(1) + " " + match.group(2), "%Y-%m-%d %H:%M:%S %z").timestamp()
        except ValueError:
            return None

    now = time.time() if now is None else now
    try:
        out = _sp.run(["docker", "images", "--format", "{{.Repository}}:{{.Tag}}\t{{.CreatedAt}}"],
                      capture_output=True, text=True, timeout=60, check=False).stdout
    except (OSError, _sp.SubprocessError):
        return []
    old: List[str] = []
    for line in out.splitlines():
        tag, _, created = line.partition("\t")
        if not tag.startswith(("pyspector-verify:", "pyspector-probe:")):
            continue
        ts = parse_docker_time(created.strip())
        if ts is not None and now - ts >= max_age_s:
            old.append(tag)
    for start in range(0, len(old), 20):
        try:
            _sp.run(["docker", "rmi"] + old[start:start + 20], capture_output=True, text=True, timeout=120,
                    check=False)
        except (OSError, _sp.SubprocessError):
            break
    return old


#: ``control.json`` in the state directory: the dashboard writes ``{"id": n, "slots": k | null}`` to change the
#: live job limit (``null``: back to the plan's concurrency); the controller confirms with ``online.slots``.
CONTROL_NAME = "control.json"
#: Seconds between two ``online.status`` events.
STATUS_INTERVAL_S = 3.0
MAX_STATE_REPOS = 200


class PreflightFailed(RuntimeError):
    """The pre-run preflight reported a failing check (``report`` has the details)."""

    def __init__(self, report: PreflightReport) -> None:
        self.report = report
        super().__init__("preflight failed: " + "; ".join("%s: %s" % (c.name, c.detail) for c in report.failures))


# --------------------------------------------------------------------------------------------
# preflight / estimate (no side effects, no network unless the probes do it)
# --------------------------------------------------------------------------------------------

DOCKERENV_PATH = "/.dockerenv"


def _disposable(env: Mapping[str, str]) -> bool:
    return env.get("PYSPECTOR_DISPOSABLE") == "1" or os.path.exists(DOCKERENV_PATH)


def online_preflight(options: OnlineOptions, probes: Optional[Probes] = None, *, plan: Optional[ResourcePlan] = None,
                     evolution: Optional[EvolutionPlan] = None, check_lock: bool = True,
                     host: Optional[HostInfo] = None) -> PreflightReport:
    """The generic environment checks (:func:`run_preflight`) plus the ones specific to this pass: an isolation
    boundary for untrusted code, the scan path hazards, the corpus and the publish prerequisites."""
    probes = probes or Probes()
    plan = plan or options.plan(host)
    report = run_preflight({
        "state_dir": options.state_dir, "local_only": options.local_only, "verify": options.runtime == "docker",
        "docker_cpus": plan.limits.cpus, "docker_memory": plan.limits.memory, "concurrency": plan.concurrency,
        "check_network": not options.local_only, "check_lock": check_lock,
    }, probes)
    add = report.checks.append
    env = probes.env()
    if not options.local_only and not options.analyze_uncontactable \
            and not options.odoo_apps_file and options.odoo_app_url is None:
        add(Check("contacts", OK, "repositories whose maintainers publish no contact channel are skipped")
            if get_token(env) else
            Check("contacts", FAIL, "the contact check of each repository needs a GitHub token (GraphQL)",
                  "export GITHUB_TOKEN, or pass --analyze-uncontactable"))
    docker = probes.docker_version() is not None if options.runtime != "local" else False
    if options.runtime == "docker":
        pass  # the generic docker check already fails when the daemon is unreachable
    elif docker and options.runtime == "auto":
        add(Check("isolation", OK, "verification runs in Docker containers"))
    elif _disposable(env):
        add(Check("isolation", OK, "disposable environment: the local runtime may execute project code"))
    else:
        add(Check("isolation", FAIL, "no isolation boundary for untrusted project code: Docker is %s and this is "
                                     "not a disposable environment" % ("unreachable" if options.runtime == "auto"
                                                                       else "not selected"),
                  "start Docker, or - only in a throw-away VM/container - set PYSPECTOR_DISPOSABLE=1"))
    hazards = scan_path_hazards(Path(options.state_dir).expanduser().resolve())
    if hazards:
        add(Check("scan-path", WARN, "the state directory path contains components the scanner excludes by default "
                                     "(%s); repositories checked out below it would be scanned as empty"
                  % ", ".join(hazards[:4]), "choose a --state-dir without those path components"))
    if evolution is not None:
        if evolution.enabled:
            add(Check("corpus", OK, "recipes are learned into %s" % evolution.write_dir))
        elif options.publish:
            add(Check("corpus", FAIL, "--publish needs a writable corpus checkout: %s" % evolution.reason,
                      "run from a source checkout or pass --corpus DIR"))
        else:
            add(Check("corpus", WARN, "evolution is off: %s" % (evolution.reason or "n/a")))
    exploit_lane = options.ai_wanted() and options.exploit_advisor is None
    fix_lane = options.fix_ai_wanted() and options.fix_advisor is None
    review_lane = options.peer_review_wanted() and options.peer_reviewer is None
    if exploit_lane or fix_lane or review_lane:
        import shutil

        lanes = ", ".join(n for n, on in (("exploit", exploit_lane), ("fix", fix_lane), ("peer review", review_lane))
                          if on)
        if shutil.which("claude"):
            add(Check("ai", OK, "AI lanes on: %s (claude CLI found; every model output is validated, exploits and "
                      "fixes are proved)" % lanes))
        elif options.ai_exploit or options.ai_fix or options.peer_review:
            flag = "--ai-exploit" if options.ai_exploit else ("--ai-fix" if options.ai_fix else "--peer-review")
            add(Check("ai", FAIL, "%s needs the claude CLI (Claude Code) on PATH" % flag,
                      "install Claude Code or pass --no-ai-exploit --no-ai-fix --no-peer-review"))
        else:
            add(Check("ai", WARN, "AI lanes off (%s): the claude CLI is not on PATH" % lanes,
                      "install Claude Code to enable them, or pass --no-ai-exploit --no-ai-fix --no-peer-review"))
    if options.satori_sync:
        from pyspector.online.satori import SatoriError

        client = options.satori()
        profile = options.satori_profile or env.get("SATORI_PROFILE") or "default"
        try:
            account = client.whoami()
            # the paging options go after the subcommand: before it the CLI ignores them and lists every issue,
            # which outgrew the query's 90 s once the organization held a few hundred
            client.query(["issues", "--page", "1", "--quantity", "1"])
        except SatoriError as exc:
            add(Check("satori", FAIL, "profile %s: %s" % (profile, exc),
                      "authenticate %s (a CLI token under the profile) or pass --satori-profile" % options.satori_cli))
        else:
            add(Check("satori", OK, "profile %s as %s; peer-approved findings sync as private executions"
                      % (profile, account)))
    if options.publish and evolution is not None and evolution.enabled and evolution.write_dir is not None:
        from pyspector.evolve.gitpush import REQUIRED_BRANCH
        from pyspector.online.pipeline import _git, _git_toplevel

        top = _git_toplevel(evolution.write_dir)
        if top is None:
            add(Check("publish", FAIL, "the corpus is not inside a git work tree", "publish from a satori checkout"))
        else:
            try:
                branch = _git(top, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
            except Exception:  # noqa: BLE001
                branch = ""
            add(Check("publish", OK if branch == REQUIRED_BRANCH else FAIL,
                      "checked-out branch is %s" % (branch or "unknown"),
                      "" if branch == REQUIRED_BRANCH else "git checkout %s" % REQUIRED_BRANCH))
    return report


def online_estimate(options: OnlineOptions, *, plan: Optional[ResourcePlan] = None,
                    host: Optional[HostInfo] = None) -> Tuple[Estimate, ResourcePlan]:
    """The run-time estimate for the current state directory: pending rows from the durable queue (or the entries
    of ``--repos`` not yet done), history from ``events.jsonl``.  Reads only; creates nothing."""
    plan = plan or options.plan(host)
    root = Path(options.state_dir).expanduser()
    stats: Optional[Dict[str, int]] = None
    queue_path = root / QUEUE_NAME
    queue: Optional[RepoQueue] = None
    try:
        if queue_path.exists():
            queue = RepoQueue(queue_path)
            stats = queue.stats()
        if options.odoo_apps_file and (stats is None or stats.get("remaining", 0) == 0):
            listings, _ = import_odoo_urls(Path(options.odoo_apps_file))
            stats = {"remaining": min(len(listings), options.limit) if options.limit else len(listings)}
        if options.odoo_app_url is not None and (stats is None or stats.get("remaining", 0) == 0):
            stats = {"remaining": 1}
        if options.repos_file and (stats is None or stats.get("remaining", 0) == 0):
            parsed = import_repos_file(options.repos_file, allow_local=options.local_only)
            todo = 0
            for cand in parsed.candidates:
                row = queue.find(cand.full_name, cand.revision) if queue is not None else None
                if row is None or row.status not in ("done", "skipped", "failed"):
                    todo += 1
            stats = {"remaining": min(todo, options.limit) if options.limit else todo}
    finally:
        if queue is not None:
            queue.close()
    history = load_history(root / EVENTS_NAME)
    ns = SimpleNamespace(limit=options.limit, concurrency=plan.concurrency, run_minutes=options.run_minutes)
    est = estimate(ns, stats, history)
    if options.repos_file and stats is not None and int(stats.get("remaining", 0)) == 0:
        # every --repos entry is already done/skipped/failed: nothing is left to run
        est = replace(est, repos=0, est_minutes_p50=0.0, est_minutes_p95=0.0, docker_minutes=0.0,
                      notes=["every repository of --repos is already processed; nothing left to run"]
                      + [n for n in est.notes if "history" in n or "defaults" in n])
    return est, plan


# --------------------------------------------------------------------------------------------
# controller
# --------------------------------------------------------------------------------------------

@dataclass
class _Job:
    row: RepoRow
    owner: str
    ctx: RepoContext
    started: float
    reason: str = ""


class OnlineController:
    """One pass of ``pyspector online``.  See the module docstring.

    Seams (all optional; production leaves them ``None``): ``process`` (``process_repo``), ``github_client``,
    ``probes`` (preflight), ``janitor`` (``cleanup_stale``), ``docker_probe``, ``context_hooks`` (overrides for the
    :class:`RepoContext` fields ``clone`` / ``scan`` / ``pipeline`` / ``runner``), ``host`` (a
    :class:`~pyspector.online.resources.HostInfo`), ``clock`` / ``sleep``, ``governor`` (force the live
    CPU/memory/disk governor on or off; by default it runs only without test seams), ``disk_free`` (path -> free
    GiB: the free-disk floor reads it; by default the floor, like the governor, runs only without test seams)."""

    def __init__(self, options: OnlineOptions, *, process: Optional[Callable[[RepoRow, RepoContext], RepoResult]] = None,
                 github_client: Optional[GitHubClient] = None, probes: Optional[Probes] = None,
                 janitor: Optional[Callable[[], Mapping[str, Any]]] = None,
                 docker_probe: Optional[Callable[[], bool]] = None,
                 context_hooks: Optional[Mapping[str, Any]] = None, host: Optional[HostInfo] = None,
                 install_signals: bool = True, progress: Optional[Callable[[str], None]] = None,
                 run_id: Optional[str] = None, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep, governor: Optional[bool] = None,
                 disk_free: Optional[Callable[[str], Optional[float]]] = None) -> None:
        self.options = options
        self.governor_enabled = governor
        self.disk_free = disk_free
        self.process = process or process_repo
        self.github_client = github_client
        self.probes = probes
        self.janitor = janitor
        self.docker_probe = docker_probe
        self.context_hooks = dict(context_hooks or {})
        self.host = host
        self.install_signals = install_signals
        self.progress = progress or (lambda _msg: None)
        self.run_id = run_id
        self.clock = clock
        self.sleep = sleep
        self.poll_s = POLL_S
        self.delivery_poll_s = DELIVERY_POLL_S
        # runtime state of the current pass
        self._stop = threading.Event()
        self._hard = threading.Event()
        self._discovering = threading.Event()      # GitHub discovery still streaming into the queue
        self._streamed = 0                          # repositories the streaming discovery enqueued so far
        self._stop_reason = ""
        self._stop_at: Optional[float] = None
        self._stop_announced = False
        self._lock = threading.Lock()
        self._active: Dict[int, _Job] = {}
        self._lost: set = set()
        self._attempts: List[RepoResult] = []
        self._latest: Dict[str, RepoResult] = {}
        self._source_trees: Dict[str, str] = {}
        self._source_trees_lock = threading.Lock()
        self._reported: Optional[Any] = None             # repositories Satori already holds (not analyzed again)
        self._satori_refusal = AccountRefusal()          # one for the pass: every job, lane and delivery shares it
        self._clone_health = CloneHealth(clock=clock)    # the pass's clones: is the network degraded?
        self._delivery: Counter = Counter()              # syncs and review retries of the pass (the summary's)
        self._max_active = 0
        self._resources: Dict[str, Any] = {}           # what the governors and the disk floor did (the summary's)
        self.summary: Optional[OnlineSummary] = None

    # -- stop control -----------------------------------------------------------------------
    def request_stop(self, reason: str = "requested") -> None:
        """Graceful stop: no new repositories are leased; in-flight work may drain for ``--run-drain-minutes``."""
        with self._lock:
            if self._stop_at is None:
                self._stop_at = self.clock()
                self._stop_reason = reason
        self._stop.set()

    def hard_stop(self, reason: str = "hard stop") -> None:
        self.request_stop(reason)
        self._hard.set()

    @property
    def max_concurrent_jobs(self) -> int:
        """Highest number of simultaneously running jobs observed (tests assert it never exceeds the plan)."""
        return self._max_active

    def _poll_stop(self, run_dir: RunDir, budget: Any, events: EventLog) -> bool:
        """True once leasing must stop (stop flag, signal, request or the budget's drain window)."""
        if not self._stop.is_set() and run_dir.stop_requested():
            self.request_stop("stop flag")
        if not self._stop.is_set() and not budget.accepting_work():
            self.request_stop("run budget (--run-minutes)")
        reason = ""
        with self._lock:
            if self._stop.is_set() and not self._stop_announced:
                self._stop_announced = True
                reason = self._stop_reason
        if reason:
            events.emit("run.stop_requested", reason=reason)
        return self._stop.is_set()

    def _hard_deadline_passed(self, budget: Any, drain_s: float) -> bool:
        if self._hard.is_set() or budget.expired():
            return True
        if self._stop_at is not None and self._stop_reason != "run budget (--run-minutes)":
            return self.clock() - self._stop_at >= drain_s
        return False

    # -- public actions ---------------------------------------------------------------------
    def preflight_report(self, *, check_lock: bool = True) -> PreflightReport:
        plan = self.options.plan(self.host)
        return online_preflight(self.options, self.probes, plan=plan, evolution=plan_evolution(self.options),
                                check_lock=check_lock, host=self.host)

    def run(self) -> OnlineSummary:
        """Run one pass; returns the final :class:`OnlineSummary` (also stored in ``self.summary``).

        Raises :class:`OnlineOptionsError` (bad options), :class:`LockHeldError` (another controller owns the state
        directory) and :class:`PreflightFailed`; every other trouble is isolated per repository."""
        opts = self.options.validate()
        plan = opts.plan(self.host)
        evolution = plan_evolution(opts)
        if opts.publish and not evolution.enabled:
            raise OnlineOptionsError("--publish needs an evolution-enabled corpus checkout (%s)" % evolution.reason)
        run_dir = RunDir(opts.state_dir, run_id=self.run_id)
        run_dir.lock.acquire()
        previous_handlers: Dict[int, Any] = {}
        events: Optional[EventLog] = None
        try:
            if not opts.skip_preflight and not opts.dry_run:
                report = online_preflight(opts, self.probes, plan=plan, evolution=evolution, check_lock=False,
                                          host=self.host)
                if not report.ok:
                    raise PreflightFailed(report)
            self._reset_pass(run_dir)
            events = EventLog(run_dir.events_path, component="pyspector.online", base_fields={"run": run_dir.run_id})
            if not opts.resume:
                self._archive_queue(run_dir, events)
            if self.install_signals:
                previous_handlers = self._install_signal_handlers()
            return self._run_locked(run_dir, plan, evolution, events)
        finally:
            for signum, handler in previous_handlers.items():
                try:
                    signal.signal(signum, handler)
                except (ValueError, OSError):
                    pass
            if not opts.local_only:
                # the pass is over: its work images go with it (an image another live run still uses stays)
                from pyspector.verify.sandbox.image import remove_work_images

                removed = remove_work_images()
                if events is not None and removed:
                    events.emit("docker.images.removed", count=len(removed))
            if events is not None:
                events.close()
            run_dir.lock.release()

    # -- pass -------------------------------------------------------------------------------
    def _reset_pass(self, run_dir: RunDir) -> None:
        self._stop.clear()
        self._hard.clear()
        self._stop_reason = ""
        self._stop_at = None
        self._stop_announced = False
        self._active.clear()
        self._lost.clear()
        self._attempts = []
        self._latest = {}
        self._source_trees = {}
        self._satori_refusal = AccountRefusal()
        self._clone_health = CloneHealth(clock=self.clock)
        self._delivery = Counter()
        self._max_active = 0
        self._resources = {}
        run_dir.clear_stop()           # we hold the lock: a stop flag found now is stale

    def _reported_repositories(self, events: EventLog, run_dir: Optional[RunDir] = None) -> Optional[Any]:
        """The repositories Satori already holds an issue or advisory for, listed before the first job: a run that
        synchronizes with Satori does not analyze them again (``--analyze-reported`` does).  The listing is
        mandatory, as JSSpector's: no repository starts before it succeeded (it would report those repositories
        twice).  While it fails, the pass waits and lists again (after :data:`REPORTED_RETRY_S`, doubling up to
        :data:`REPORTED_RETRY_CAP_S`) instead of failing: on a slow or unreachable Satori a failed pass was relaunched
        only to fail the same way.  A stop request ends the wait (the pass then starts nothing); a later refresh that
        fails keeps the last set."""
        opts = self.options
        if not opts.satori_sync or opts.analyze_reported or opts.dry_run or opts.local_only:
            return None
        client = opts.satori()
        if client is None:
            return None
        from pyspector.online.satori import ReportedRepositories

        reported = ReportedRepositories(client)
        wait = REPORTED_RETRY_S
        while True:
            count = reported.load()
            if count is not None:
                events.emit("satori.reported", ok=True, repositories=count)
                return reported
            events.emit("satori.reported", ok=False, error=reported.error, retry_s=wait)
            self.progress("Satori's listing of the repositories it already holds failed (%s): no repository starts "
                          "until it succeeds; listing again in %.0fs" % (reported.error, wait))
            if self._stop_while_waiting(wait, run_dir):
                return None
            wait = min(wait * 2, REPORTED_RETRY_CAP_S)

    def _stop_while_waiting(self, seconds: float, run_dir: Optional[RunDir]) -> bool:
        """Wait ``seconds`` before work starts; ``True`` as soon as the pass is asked to stop (a signal, a request or
        the stop flag, which is then requested)."""
        deadline = time.monotonic() + max(0.0, seconds)
        while True:
            if not self._stop.is_set() and run_dir is not None and run_dir.stop_requested():
                self.request_stop("stop flag")
            if self._stop.is_set() or self._hard.is_set():
                return True
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            self._stop.wait(min(1.0, left))

    def _install_signal_handlers(self) -> Dict[int, Any]:
        if threading.current_thread() is not threading.main_thread():
            return {}
        previous: Dict[int, Any] = {}

        def handler(signum: int, _frame: Any) -> None:
            name = signal.Signals(signum).name
            if self._stop.is_set():
                self.hard_stop("second signal %s" % name)
            else:
                self.request_stop("signal %s" % name)

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                previous[sig] = signal.signal(sig, handler)
            except (ValueError, OSError):
                pass
        return previous

    def _archive_queue(self, run_dir: RunDir, events: EventLog) -> None:
        """``--no-resume``: move the previous queue aside (kept, never deleted) so every repository is new again."""
        queue = run_dir.queue_path
        if not queue.exists():
            return
        archive = run_dir.root / "archive"
        archive.mkdir(exist_ok=True)
        stamp = time.strftime("%Y%m%dT%H%M%S")
        for suffix in ("", "-wal", "-shm"):
            src = Path(str(queue) + suffix)
            if src.exists():
                shutil.move(str(src), str(archive / ("queue-%s.sqlite%s" % (stamp, suffix))))
        walked = run_dir.root / DISCOVERY_COVERAGE          # the windows walked for that queue go with it
        if walked.exists():
            shutil.move(str(walked), str(archive / ("discovery-%s.json" % stamp)))
        events.emit("queue.archived", archive=str(archive))

    def _docker_in_use(self) -> bool:
        if self.options.runtime == "local":
            return False
        if self.options.runtime == "docker":
            return True
        if self.docker_probe is not None:
            return bool(self.docker_probe())
        return (self.probes or Probes()).docker_version() is not None

    def _run_janitor(self, events: EventLog) -> None:
        try:
            if self.janitor is not None:
                removed = dict(self.janitor())
            else:
                from pyspector.verify.sandbox import cleanup_stale

                removed = cleanup_stale()
            events.emit("docker.janitor", removed={k: len(v) if isinstance(v, (list, tuple)) else v
                                                   for k, v in removed.items()})
        except Exception as exc:  # noqa: BLE001 - the janitor is housekeeping, never fatal
            events.emit("docker.janitor", error="%s: %s" % (type(exc).__name__, str(exc)[:200]))

    def _run_locked(self, run_dir: RunDir, plan: ResourcePlan, evolution: EvolutionPlan,
                    events: EventLog) -> OnlineSummary:
        opts = self.options
        wall_start = self.clock()
        state = run_dir.start_run(opts.to_config())
        resumed = bool(state.get("resumed"))
        started_at = str(state.get("started_at", ""))
        notes: List[str] = list(plan.notes)
        status, error = "finished", ""
        counts: Dict[str, int] = {}
        evolver: Optional[Evolver] = None
        queue: Optional[RepoQueue] = None
        try:
            backoff = opts.retry_backoff_s
            queue = RepoQueue(run_dir.queue_path, max_attempts=opts.repo_attempts,
                              **({"backoff_base": backoff, "backoff_cap": max(backoff, 1.0)} if backoff is not None else {}))
            events.emit("run.start", resumed=resumed, concurrency=plan.concurrency, local_only=opts.local_only,
                        evolve=evolution.enabled, dry_run=opts.dry_run, runtime=opts.runtime,
                        run_minutes=opts.run_minutes, config=snapshot_config(opts.to_config()))
            self._satori_refusal.on_refused = lambda reason, status, repo: self._account_refused(
                events, reason, status, repo)
            self._clone_health.on_change = lambda change: self._network_changed(events, change)
            if opts.satori_sync and not opts.dry_run:
                self._install_callbacks(events)
            self._reported = self._reported_repositories(events, run_dir)
            if opts.resume:
                counts["recovered"] = queue.recover_inflight()
                if counts["recovered"]:
                    events.emit("queue.recovered", rows=counts["recovered"])
            budget = plan.budget(self.clock)
            hazards = scan_path_hazards(run_dir.runs_dir)
            if hazards:
                notes.append("state directory path contains scanner-excluded components (%s): repositories may scan "
                             "as empty" % ", ".join(hazards[:4]))
            if not opts.dry_run and self._docker_in_use():
                self._run_janitor(events)
            discovery: Optional[threading.Thread] = None
            box: Dict[str, Any] = {}
            if opts.dry_run or opts.repos_file or opts.odoo_apps_file or opts.odoo_app_url is not None:
                counts.update(self._discover_and_enqueue(queue, events, notes))
            else:
                # GitHub discovery can take many minutes: it streams into the queue while the workers run
                def discover() -> None:
                    try:
                        box["counts"] = self._discover_and_enqueue(queue, events, notes, stream=True)
                    except BaseException as exc:  # noqa: BLE001 - re-raised on the main thread
                        box["error"] = exc
                    finally:
                        self._discovering.clear()

                self._discovering.set()
                discovery = threading.Thread(target=discover, name="online-discovery", daemon=True)
                discovery.start()
            if opts.dry_run:
                status = "dry-run"
            else:
                if evolution.enabled:
                    evolver = Evolver(evolution.write_dir, run_dir.root, events=events,
                                      regression_check=opts.regression_check)
                events.emit("evolve.mode", enabled=evolution.enabled, reason=evolution.reason)
                self._work(queue, run_dir, plan, budget, events, evolution, evolver)
                if discovery is not None:
                    discovery.join(timeout=60.0)     # it stops at its next query once the pass stops
                    if "error" in box and not self._streamed:
                        raise box["error"]
                    counts.update(box.get("counts") or {"discovered": self._streamed, "enqueued": self._streamed,
                                                         "already_known": 0})
                    if "error" in box:
                        notes.append("discovery failed after enqueueing %d repositories: %s"
                                     % (self._streamed, box["error"]))
                # whatever a hard stop left behind goes back to pending (no attempt is lost, no backoff)
                counts["interrupted"] = queue.recover_inflight()
            if self._stop.is_set() and not counts.get("discovered"):
                notes.append("stopped during discovery")
        except BaseException as exc:
            status, error = "failed", "%s: %s" % (type(exc).__name__, str(exc)[:300])
            events.emit("run.error", error=error)
            self._finish(run_dir, events, queue, plan, evolution, evolver, status, error, wall_start, started_at,
                         resumed, counts, notes)
            raise
        if status != "dry-run" and self._stop.is_set():
            status = "stopped"
        publish = None
        if evolver is not None and opts.publish and not self._hard.is_set() and status in ("finished", "stopped"):
            def show_plan(plan: Mapping[str, Any]) -> None:
                self.progress("publish plan (dry run, nothing committed yet): %s recipe(s) -> %s/%s\n%s" % (
                    len(plan.get("recipe_ids", [])), plan.get("remote"), plan.get("branch"), plan.get("diff_stat", "")))

            publish = evolver.publish(remote=opts.publish_remote, expected_remote_sha=opts.publish_expected_sha,
                                      allow_local_remote=opts.allow_local_remote, on_plan=show_plan)
            events.emit("publish.end", pushed=bool(publish.get("pushed")), code=publish.get("code", ""),
                        recipes=len(publish.get("recipes", [])))
        return self._finish(run_dir, events, queue, plan, evolution, evolver, status, "", wall_start, started_at,
                            resumed, counts, notes, publish)

    # -- discovery --------------------------------------------------------------------------
    def _discover_and_enqueue(self, queue: RepoQueue, events: EventLog, notes: List[str],
                              stream: bool = False) -> Dict[str, int]:
        """Discover and enqueue.  With ``stream`` (GitHub discovery), each search window's candidates are
        enqueued as soon as they arrive, so workers running meanwhile start on them (as JSSpector does)."""
        opts = self.options
        streamed = {"enqueued": 0, "batches": 0}

        def on_batch(batch: List[RepoCandidate]) -> None:
            n = queue.enqueue_many(batch)
            streamed["enqueued"] += n
            self._streamed += n
            streamed["batches"] += 1
            events.emit("discover.batch", found=len(batch), enqueued=n, total=streamed["enqueued"])
        candidates: List[RepoCandidate] = []
        detail: Dict[str, Any] = {}
        if opts.odoo_app_url is not None:
            listing = parse_download_url(opts.odoo_app_url)
            try:
                artifact = acquire_odoo_app(
                    listing, Path(opts.state_dir).expanduser() / "artifacts" / "odoo-apps",
                    archive_path=Path(opts.odoo_archive))
            except AppsSourceError as exc:
                raise OnlineOptionsError("Odoo Apps archive acquisition failed: %s" % exc) from exc
            if opts.odoo_archive_sha256 and artifact.sha256 != opts.odoo_archive_sha256:
                raise OnlineOptionsError("the supplied Odoo ZIP changed while PySpector was acquiring it")
            if artifact.size_kb > opts.max_size_kb:
                raise OnlineOptionsError("Odoo Apps archive exceeds --max-size-kb")
            candidates.append(RepoCandidate(
                full_name=listing.full_name, url=listing.url, revision=artifact.revision,
                size_kb=artifact.size_kb, language="Python", web_hint=3, source_kind="odoo_apps"))
            detail = {"source": "odoo-app-url", "errors": 0, "blocked": 0}
        elif opts.odoo_apps_file:
            listings, errors = import_odoo_urls(Path(opts.odoo_apps_file))
            for number, reason in errors:
                notes.append("Odoo Apps file line %d ignored: %s" % (number, reason))
            blocked = 0
            for listing in listings[:opts.limit or None]:
                try:
                    artifact = acquire_odoo_app(
                        listing, Path(opts.state_dir).expanduser() / "artifacts" / "odoo-apps",
                        archive_dir=Path(opts.odoo_archive_dir) if opts.odoo_archive_dir else None)
                except AppsSourceError as exc:
                    blocked += 1
                    notes.append("Odoo Apps %s acquisition %s: %s" % (
                        listing.url, "blocked" if exc.blocked else "failed", exc))
                    events.emit("discover.odoo_app_blocked", url=listing.url, blocked=exc.blocked,
                                reason=str(exc)[:200])
                    continue
                if artifact.size_kb > opts.max_size_kb:
                    blocked += 1
                    notes.append("Odoo Apps %s archive exceeds --max-size-kb" % listing.url)
                    continue
                candidates.append(RepoCandidate(
                    full_name=listing.full_name, url=listing.url, revision=artifact.revision,
                    size_kb=artifact.size_kb, language="Python", web_hint=3, source_kind="odoo_apps"))
            if blocked and not candidates:
                raise OnlineOptionsError("all Odoo Apps acquisitions failed or require the browser/account "
                                         "download; supply authorized ZIPs with --odoo-archive-dir")
            detail = {"source": "odoo-apps", "errors": len(errors), "blocked": blocked}
        elif opts.repos_file:
            parsed = import_repos_file(opts.repos_file, allow_local=opts.local_only)
            candidates = list(parsed.candidates)
            for number, text, reason in parsed.errors:
                notes.append("repos file line %d ignored: %s" % (number, reason))
            if opts.local_only:
                remote = [c for c in candidates if not c.is_local]
                if remote:
                    notes.append("%d remote repositories ignored under --local-only" % len(remote))
                candidates = [c for c in candidates if c.is_local]
            if opts.limit:
                candidates = candidates[:opts.limit]
            detail = {"source": "repos-file", "errors": len(parsed.errors), "duplicates": parsed.duplicates}
        else:
            client = self.github_client or GitHubClient(token=get_token(), should_stop=self._stop.is_set)
            wanted = DiscoveryOptions(
                language=opts.language, since=parse_since(opts.since),
                until=parse_timestamp(opts.until) if opts.until else None, min_stars=opts.min_stars,
                max_size_kb=opts.max_size_kb, limit=opts.limit)
            # streamed windows are in the queue once walked: the next pass goes on from where this one stops
            coverage, coverage_path = None, Path(opts.state_dir).expanduser() / DISCOVERY_COVERAGE
            if stream and not opts.limit and wanted.since is not None:
                coverage = Coverage.load(coverage_path, discovery_query(wanted), wanted.since)
            found = discover_github(
                client, wanted, should_stop=self._stop.is_set, on_batch=on_batch if stream else None,
                coverage=coverage, on_covered=lambda walked: walked.save(coverage_path))
            candidates = list(found.candidates)
            notes.extend(found.notes)
            detail = {"source": "github", "queries": found.queries, "raw": found.raw, "rejected": found.rejected,
                      "truncated": found.truncated}
            if coverage is not None and wanted.since is not None:
                until = wanted.until or datetime.now(timezone.utc)
                detail["walked_hours"] = round(coverage.walked_within(wanted.since, until).total_seconds() / 3600, 1)
                detail["window_hours"] = round((until - wanted.since).total_seconds() / 3600, 1)
        new = (queue.enqueue_many(candidates) if candidates else 0) + streamed["enqueued"]
        events.emit("discover.end", discovered=len(candidates), enqueued=new, **detail)
        self.progress("discovered %d repositories (%d new)" % (len(candidates), new))
        return {"discovered": len(candidates), "enqueued": new, "already_known": len(candidates) - new}

    # -- workers ----------------------------------------------------------------------------
    def _work(self, queue: RepoQueue, run_dir: RunDir, plan: ResourcePlan, budget: Any, events: EventLog,
              evolution: EvolutionPlan, evolver: Optional[Evolver]) -> None:
        opts = self.options
        ttl = float(opts.lease_ttl_s)
        drain_s = plan.drain_minutes * 60.0
        repo_timeout = opts.repo_timeout(plan)
        done = threading.Event()

        def heartbeat() -> None:
            """Renew the leases of the repositories in progress, and nothing else: a Docker call of the housekeeping
            that hangs on a busy daemon (an image sweep took over five minutes while two Odoo sandboxes built and ran)
            let every lease expire, and another worker started the same repositories over theirs."""
            interval = max(0.05, ttl / 3.0)
            while not done.wait(interval):
                for repo_id, job in list(self._active.items()):
                    try:
                        if not queue.heartbeat(repo_id, job.owner, ttl):
                            self._lost.add(repo_id)
                    except Exception:  # noqa: BLE001
                        pass
                try:
                    run_dir.lock.heartbeat()
                except Exception:  # noqa: BLE001
                    pass

        def housekeeping() -> None:
            """Old images swept and the BuildKit cache measured, beside the leases' heartbeat."""
            interval = max(0.05, ttl / 3.0)
            next_sweep = self.clock() + IMAGE_SWEEP_S
            next_cache = self.clock()                # measured at the first beat, then as often as the sweep runs
            while not done.wait(interval):
                if governing and self.clock() >= next_sweep:
                    next_sweep = self.clock() + IMAGE_SWEEP_S
                    try:
                        removed = sweep_old_images()
                        if removed:
                            events.emit("online.images.removed", count=len(removed))
                    except Exception:  # noqa: BLE001 - housekeeping never stops the run
                        pass
                if docker_here and self.clock() >= next_cache:
                    next_cache = self.clock() + IMAGE_SWEEP_S
                    try:
                        cache = buildkit_cache_usage()
                    except Exception:  # noqa: BLE001 - a measurement never stops the run
                        cache = None
                    if cache is not None:
                        with record_lock:
                            record["build_cache"] = dict(cache)
                        events.emit("online.docker_cache", **cache)

        ai_workers, deterministic_workers = self.options.lanes(plan.concurrency)
        # The AI lane keeps its fixed workers; the deterministic lane is the pool the governor (or the dashboard's
        # +/-) moves.  Governed runs (no explicit size) may grow up to the ceiling; an explicit size is a ceiling.
        governing = self._governing(plan)
        docker_here = governing and self._docker_in_use()     # BuildKit cache and data root are this host's Docker
        ceiling = plan.concurrency
        if governing and opts.concurrency is None and opts.parallel_no_ai is None:
            ceiling = governed_ceiling(plan.host.cpus, plan.limits.cpus, plan.concurrency)
        ai_slots = JobSlots(ai_workers) if ai_workers else None
        slots = JobSlots(max(1, ceiling - ai_workers))
        slots.set_limit(deterministic_workers)
        # Docker verifications: at most the ceiling; the governor moves the live limit under it (Linux PSI)
        verification_slots = JobSlots(_verification_concurrency(plan, ceiling))
        verification = VerificationControl(verification_slots, waiting=lambda: sum(
            1 for job in list(self._active.values()) if job.ctx.phase in VERIFICATION_WAIT_PHASES))
        disk_floor = self._disk_floor(run_dir, plan, events, docker_root=docker_here)
        record: Dict[str, Any] = {"changes": {}, "min": verification_slots.limit, "max": verification_slots.limit,
                                  "last_reason": None}
        record_lock = threading.Lock()
        events.emit("online.lanes", ai=ai_workers, deterministic=deterministic_workers,
                    deterministic_max=slots.size)
        events.emit("online.verification_slots", limit=verification_slots.limit,
                    size=verification_slots.size)
        control_path = run_dir.root / CONTROL_NAME

        applied: Dict[str, Any] = {"id": object(), "manual": False}

        def total_limit() -> int:
            return ai_workers + slots.limit

        def set_total(limit: Optional[int]) -> int:
            slots.set_limit(deterministic_workers if limit is None else max(1, int(limit) - ai_workers))
            return total_limit()

        def occupancy() -> Tuple[int, int, int]:
            in_use = slots.in_use + (ai_slots.in_use if ai_slots is not None else 0)
            try:
                waiting = int(queue.stats().get("remaining", 0)) - in_use
            except Exception:  # noqa: BLE001
                waiting = 0
            return total_limit(), in_use, max(0, waiting)

        def note_verification(limit: int, signal: Optional[str] = None, reason: Optional[str] = None) -> None:
            """What the summary tells of the verification slots: their range and what moved them."""
            with record_lock:
                record["min"] = min(record["min"], int(limit))
                record["max"] = max(record["max"], int(limit))
                if signal:
                    record["changes"][signal] = record["changes"].get(signal, 0) + 1
                if reason:
                    record["last_reason"] = reason

        def apply_control() -> None:
            try:
                control = json.loads(control_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return
            if not isinstance(control, dict) or control.get("id") == applied["id"]:
                return
            applied["id"] = control.get("id")
            if "slots" in control:
                wanted = control.get("slots")
                manual = isinstance(wanted, int) and not isinstance(wanted, bool)
                limit = set_total(wanted if manual else None)
                applied["manual"] = manual           # a manual limit holds until "auto" hands it back
                events.emit("online.slots", limit=limit, size=ai_workers + slots.size, requested=wanted,
                            id=applied["id"], governed=governing and not manual)
            if "verify_slots" in control:
                wanted = control.get("verify_slots")
                manual = isinstance(wanted, int) and not isinstance(wanted, bool)
                limit = verification.set_manual(wanted if manual else None)
                note_verification(limit, "manual" if manual else None)
                events.emit("online.verification_slots", limit=limit, size=verification_slots.size,
                            requested=wanted, id=applied["id"], manual=manual,
                            governed=bool(verification.governed) and not manual)

        apply_control()                          # a limit asked for before the pass started holds from the start

        def status() -> None:
            """Live view for the dashboard: apply ``control.json`` (slots) every second and emit
            ``online.status`` (slots, queue, active jobs with lane and phase) every few seconds."""
            last_status = 0.0
            while not done.wait(1.0):
                apply_control()
                now = self.clock()
                if now - last_status >= STATUS_INTERVAL_S:
                    last_status = now
                    try:
                        q = queue.stats()
                    except Exception:  # noqa: BLE001
                        q = {}
                    active = [{"repo": job.row.full_name, "lane": job.ctx.lane, "phase": job.ctx.phase,
                               "elapsed_s": round(max(0.0, now - job.started), 1)}
                              for job in list(self._active.values())]
                    limit, in_use, _waiting = occupancy()
                    floor: Dict[str, Any] = {}
                    if disk_floor is not None:
                        disk_floor.measure()
                        floor["disk_floor"] = disk_floor.to_dict()
                    events.emit("online.status", slots={"limit": limit, "size": ai_workers + slots.size,
                                                        "in_use": in_use},
                                verification_slots={"size": verification_slots.size, **verification.to_dict()},
                                queue={k: q.get(k, 0) for k in ("remaining", "pending", "done", "failed", "total")},
                                active=active, **floor)

        def worker(index: int) -> None:
            owner = "%s-w%d" % (run_dir.run_id, index)
            lane = "ai" if index < ai_workers else "deterministic"
            pool = ai_slots if lane == "ai" and ai_slots is not None else slots
            while True:
                if self._poll_stop(run_dir, budget, events) or self._hard.is_set():
                    return
                if disk_floor is not None and disk_floor.below():
                    # under the free-disk floor no new clone starts: every repository stays queued until disk is freed
                    if queue.stats()["remaining"] == 0 and not self._discovering.is_set():
                        return
                    self._stop.wait(DISK_LEASE_POLL_S)
                    continue
                if not pool.acquire(True, self.poll_s):
                    continue
                try:
                    # a degraded network clones small repositories first: a large one would hold a clone slot and
                    # run out of time
                    rows = queue.lease(1, owner, ttl, prefer_max_size_kb=(
                        DEGRADED_LEASE_MAX_KB if self._clone_health.degraded() else None))
                    if not rows:
                        if queue.stats()["remaining"] == 0 and not self._discovering.is_set():
                            return
                        ready_in = queue.next_ready_in()
                        self._stop.wait(min(self.poll_s, ready_in) if ready_in else self.poll_s)
                        continue
                    self._run_job(rows[0], owner, queue, run_dir, plan, budget, events, evolution, evolver,
                                  repo_timeout, drain_s, lane, verification_slots, disk_floor)
                finally:
                    pool.release()

        hb = threading.Thread(target=heartbeat, name="online-heartbeat", daemon=True)
        hb.start()
        hk = threading.Thread(target=housekeeping, name="online-housekeeping", daemon=True)
        hk.start()
        st = threading.Thread(target=status, name="online-status", daemon=True)
        st.start()
        deliveries = self._start_deliveries(run_dir, events, budget, drain_s, done)
        governor: Optional[Governor] = None
        if governing:
            def report(payload: Dict[str, Any]) -> None:
                events.emit("online.resources", **payload)
                if payload.get("reason"):
                    events.emit("online.slots", limit=payload.get("new_limit"), size=ai_workers + slots.size,
                                requested="governor", reason=payload.get("reason"), governed=True)
                decision = payload.get("verification") or {}
                if decision.get("reason"):
                    note_verification(decision["new_limit"], decision.get("signal"), decision["reason"])
                    events.emit("online.verification_slots", limit=decision["new_limit"],
                                size=verification_slots.size, requested="governor", reason=decision["reason"],
                                signal=decision.get("signal"), governed=True)
                    self.progress("governor: verification slots now %s of %s (%s)" % (
                        decision["new_limit"], verification_slots.size, decision["reason"]))

            governor = Governor(
                UsageReader(docker_vm="+docker-vm" in plan.host.platform, vm_memory_gib=plan.host.memory_gib),
                floor=ai_workers + 1, ceiling=ai_workers + slots.size, initial=total_limit(),
                target=float(opts.utilization), disk_path=str(run_dir.root), apply=set_total, occupancy=occupancy,
                enabled=lambda: not applied["manual"], report=report, stop=done, min_free_gib=float(opts.min_free_gb),
                verification=verification, network_ceiling=float(opts.network_ceiling_mbps or 0.0), disk=disk_floor)
            governor.start()
        # no deterministic worker when every repository goes through the AI lane (``--parallel-no-ai 0``)
        workers = [threading.Thread(target=worker, args=(i,), name="online-worker-%d" % i, daemon=True)
                   for i in range(ai_workers + (slots.size if deterministic_workers else 0))]
        for t in workers:
            t.start()
        try:
            for t in workers:
                while t.is_alive():
                    t.join(0.2)
        finally:
            done.set()
            # a delivery in flight finishes (its own timeouts bound it) unless the pass is cut short
            for t in deliveries:
                while t.is_alive() and not self._hard_deadline_passed(budget, drain_s):
                    t.join(0.2)
            hb.join(timeout=2.0)
            hk.join(timeout=2.0)
            st.join(timeout=2.0)
            if governor is not None:
                governor.join(timeout=2.0)
            # a clone of a job the pass gave up on would go on downloading once this process is gone
            killed = terminate_live_commands()
            if killed:
                events.emit("online.commands_killed", count=killed)
            note_verification(verification_slots.limit)
            self._resources = {"verification_slots": {
                "ceiling": verification_slots.size, "final": verification_slots.limit, "min": record["min"],
                "max": record["max"], "governed": bool(verification.governed), "manual": verification.manual,
                "changes": dict(sorted(record["changes"].items())), "last_reason": record["last_reason"]}}
            if disk_floor is not None:
                self._resources["disk_floor"] = disk_floor.to_dict()
            if self._clone_health.clones:
                self._resources["network"] = self._clone_health.to_dict()
            if record.get("build_cache"):
                self._resources["build_cache"] = record["build_cache"]

    def _network_changed(self, events: EventLog, change: Dict[str, Any]) -> None:
        """Each change of the clones' verdict on the network (``online.network``): while it is degraded, a clone that
        times out is retried later without spending the repository's attempt."""
        events.emit("online.network", **change)
        if change.get("degraded"):
            self.progress("network degraded: %d of the %d clones of the last %.0f minutes ran out of time; a clone "
                          "that times out is retried in %.0f minutes without spending an attempt"
                          % (change.get("timeouts", 0), change.get("clones", 0), float(change.get("window_s") or 0) / 60,
                             float(change.get("retry_s") or 0) / 60))
        else:
            self.progress("network healthy again: clone timeouts count against the repository's attempts")

    def _disk_floor(self, run_dir: RunDir, plan: ResourcePlan, events: EventLog, *,
                    docker_root: bool = False) -> Optional[DiskFloor]:
        """The free-disk floor (``--min-free-gb``) over the state directory's volume (checkouts, verification work
        directories) and, with ``docker_root`` when containers run on this host, Docker's data root.  Production runs
        only, as the governor, unless a test passes ``disk_free``; ``--min-free-gb 0`` turns it off."""
        floor = float(self.options.min_free_gb or 0.0)
        if not floor or (self.disk_free is None and not self._governing(plan)):
            return None
        paths = {"state": str(run_dir.root)}
        if docker_root and self.disk_free is None and "+docker-vm" not in plan.host.platform:
            root = docker_root_dir()
            if root:
                paths["docker"] = root

        def crossed(change: Dict[str, Any]) -> None:
            events.emit("online.disk_floor", **change)
            free = float(change.get("free_gib") or 0.0)
            if change.get("below"):
                self.progress("disk floor: %.1f GiB free, under the %g GiB floor (--min-free-gb): no new clone, build "
                              "or verification starts until disk is freed" % (free, floor))
            else:
                self.progress("disk floor: %.1f GiB free again; work resumes" % free)

        return DiskFloor(floor, paths, free=self.disk_free or free_disk_gib, clock=self.clock, on_change=crossed)

    def _governing(self, plan: ResourcePlan) -> bool:
        """Live CPU/memory/disk governing: production runs only (test seams and a dry run never sample the
        machine), unless the governor seam says otherwise."""
        if self.governor_enabled is not None:
            return bool(self.governor_enabled)
        return (self.process is process_repo and not self.context_hooks and self.host is None
                and not self.options.dry_run)

    def _run_job(self, row: RepoRow, owner: str, queue: RepoQueue, run_dir: RunDir, plan: ResourcePlan, budget: Any,
                 events: EventLog, evolution: EvolutionPlan, evolver: Optional[Evolver], repo_timeout: float,
                 drain_s: float, lane: str = "deterministic",
                 verification_slots: Optional[JobSlots] = None, disk_floor: Optional[DiskFloor] = None) -> None:
        opts = self.options
        # GitHub lookups of the maintainers' contacts: remote GitHub repositories only, and never with test seams
        github = None
        if str(row.url).startswith("https://github.com/"):
            github = self.github_client if self.github_client is not None else (
                None if self.context_hooks else GitHubClient(token=get_token(), should_stop=self._stop.is_set))
        ctx = RepoContext(options=opts, run_dir=run_dir, events=events, plan=plan, budget=budget, github=github,
                          run_id=run_dir.run_id, evolution=evolution, evolver=evolver, attempt=row.attempts, lane=lane,
                          verification_slots=verification_slots, disk_floor=disk_floor, reported=self._reported,
                          satori_refused=self._satori_refusal,
                          clone_health=self._clone_health,
                          source_trees=self._source_trees, source_trees_lock=self._source_trees_lock,
                          **{k: v for k, v in self.context_hooks.items()
                             if k in ("clone", "scan", "pipeline", "runner", "keep_checkout")})
        job = _Job(row, owner, ctx, self.clock())
        queue.mark_running(row.id, owner)
        with self._lock:
            self._active[row.id] = job
            self._max_active = max(self._max_active, len(self._active))
        events.emit("repo.start", repo=row.full_name, attempt=row.attempts, revision=row.revision,
                    size_kb=row.size_kb, lane=lane)
        box: Dict[str, Any] = {}

        def target() -> None:
            try:
                box["result"] = self.process(row, ctx)
            except BaseException as exc:  # noqa: BLE001 - failure isolation
                box["error"] = exc

        thread = threading.Thread(target=target, name="online-job", daemon=True)
        thread.start()
        normal, extended = opts.verify_budgets(plan)
        waited = 0.0
        last = job.started

        def timeout() -> float:
            # a finding that reached its sink gives the verification phase its extended budget: the job's too
            return repo_timeout + (extended - normal if ctx.verify_extended.is_set() else 0)

        try:
            while thread.is_alive():
                thread.join(0.05)
                if not thread.is_alive():
                    break
                now = self.clock()
                if ctx.phase in (DISK_WAIT_PHASE, SLOW_CLONE_PHASE):
                    waited += now - last            # held by the free-disk floor or a slow network: not the
                                                    # repository's time
                last = now
                self._poll_stop(run_dir, budget, events)
                if row.id in self._lost:
                    job.reason = "lease lost"
                elif self._hard_deadline_passed(budget, drain_s):
                    job.reason = "hard stop"
                elif self.clock() >= job.started + waited + timeout():
                    job.reason = "timeout"
                if job.reason:
                    ctx.cancel.set()
                    thread.join(JOB_GRACE_S)
                    break
            result = self._result_of(row, job, box, thread, timeout())
            if job.reason or "error" in box or not isinstance(box.get("result"), RepoResult):
                self._persist_result(run_dir, row, result)        # the job could not write its own result.json
            self._dispose(queue, row, owner, result, events)
        finally:
            with self._lock:
                self._active.pop(row.id, None)

    @staticmethod
    def _persist_result(run_dir: RunDir, row: RepoRow, result: RepoResult) -> None:
        try:
            write_repo_result(run_dir.source_dir(row.full_name, row.revision, row.source_kind, create=True), result)
        except (OSError, ValueError):
            pass

    def _result_of(self, row: RepoRow, job: _Job, box: Dict[str, Any], thread: threading.Thread,
                   repo_timeout: float) -> RepoResult:
        elapsed = max(0.0, self.clock() - job.started)
        if job.reason:
            # cancelled by us: whatever the abandoned thread returns later is ignored
            if job.reason == "timeout":
                return RepoResult(repo=row.full_name, outcome="timeout", retryable=True, attempt=row.attempts,
                                  duration_s=elapsed, reason="repository timeout after %.0fs" % repo_timeout)
            return RepoResult(repo=row.full_name, outcome="stopped", retryable=True, attempt=row.attempts,
                              duration_s=elapsed, reason=job.reason)
        if "error" in box:
            err = box["error"]
            return RepoResult(repo=row.full_name, outcome="failed", retryable=True, attempt=row.attempts,
                              duration_s=elapsed, reason="crash: %s: %s" % (type(err).__name__, str(err)[:200]))
        result = box.get("result")
        if not isinstance(result, RepoResult):
            return RepoResult(repo=row.full_name, outcome="failed", retryable=True, attempt=row.attempts,
                              duration_s=elapsed, reason="the repository job returned no result")
        if result.duration_s <= 0:
            result.duration_s = elapsed
        return result

    def _dispose(self, queue: RepoQueue, row: RepoRow, owner: str, result: RepoResult, events: EventLog) -> None:
        """Record the result in the queue (owner-checked), the metrics and the event log."""
        after = ""
        if result.outcome == "done":
            ok = queue.complete(row.id, owner, result_path=result.result_path, resolved_revision=result.revision or None,
                                shape_hint=result.shape)
            after = DONE if ok else "lease-lost"
        elif result.outcome == "skipped":
            ok = queue.skip(row.id, owner, result.reason or "skipped", resolved_revision=result.revision or None)
            after = SKIPPED if ok else "lease-lost"
        elif result.outcome == "failed" and result.retryable and result.retry_after_s > 0:
            ok = queue.defer(row.id, owner, result.reason, until=queue.clock() + result.retry_after_s)
            after = "deferred" if ok else "lease-lost"
        elif result.outcome in ("failed", "timeout"):
            status = queue.fail(row.id, owner, result.reason or result.outcome, retryable=result.retryable)
            after = status or "lease-lost"
        else:
            after = "requeue"               # stopped: recover_inflight() returns it to pending at the end
        self._count_sync(result.satori, "job")
        with self._lock:
            self._attempts.append(result)
            self._latest[result.repo] = result
            self._delivery["review_deferred"] += int(result.peer_review.get("deferred") or 0)
        events.emit("repo.end", queue_status=after, **result.to_event_fields())
        self.progress("%s: %s (verified %d, fixed %d, %.1fs)%s" % (
            result.repo, result.outcome, result.verified, result.fixes_proven, result.duration_s,
            (" - " + result.reason) if result.reason and result.outcome != "done" else ""))

    # -- deliveries -------------------------------------------------------------------------
    def _start_deliveries(self, run_dir: RunDir, events: EventLog, budget: Any, drain_s: float,
                          done: threading.Event) -> List[threading.Thread]:
        """The threads that retry the deferred peer reviews and resume the pending Satori syncs (see the module
        docstring): a round at the start of the pass, one every ``delivery_poll_s`` while it runs and a last one
        once its workers are done.  No round starts once the pass stops; a hard stop or the end of the drain window
        cancels the one in flight (it stays pending)."""
        from pyspector.online.peer_review import DeferredReviews
        from pyspector.online.satori import SyncState

        opts = self.options
        rounds: List[Tuple[str, Callable[..., None]]] = []
        pending: Dict[str, int] = {}
        if opts.peer_review_wanted():
            rounds.append(("online-review-retries", self._review_round))
            pending["reviews_pending"] = DeferredReviews(run_dir.root / REVIEW_RETRIES).counts()["pending"]
        if opts.satori_sync:
            rounds.append(("online-satori-resume", self._sync_round))
            pending["syncs_pending"] = SyncState(run_dir.root / SYNC_STATE).counts()["pending"]
        if not rounds:
            return []
        events.emit("online.deliveries", **pending)

        def cancelled() -> bool:
            return self._hard_deadline_passed(budget, drain_s)

        def stop() -> bool:
            return self._stop.is_set() or cancelled()

        def loop(round_fn: Callable[..., None]) -> None:
            due_only = False                       # the first round, at the start of the pass, retries every one
            while not stop():
                ended = done.is_set()
                try:
                    round_fn(run_dir, events, due_only=due_only, stop=stop, cancelled=cancelled)
                except Exception as exc:  # noqa: BLE001 - a delivery failure never stops the pass
                    events.emit("online.deliveries.error", error="%s: %s" % (type(exc).__name__, str(exc)[:200]))
                due_only = True
                if ended:
                    return
                done.wait(self.delivery_poll_s)

        threads = [threading.Thread(target=loop, args=(fn,), name=name, daemon=True) for name, fn in rounds]
        for t in threads:
            t.start()
        return threads

    def _repository_active(self, name: str) -> bool:
        with self._lock:
            return any(job.row.full_name == name for job in self._active.values())

    def _sync_round(self, run_dir: RunDir, events: EventLog, *, due_only: bool, stop: Callable[[], bool],
                    cancelled: Callable[[], bool]) -> None:
        """Resume the Satori syncs that did not complete (``satori.resume_pending``)."""
        from pyspector.online.satori import SyncState, resume_pending

        opts = self.options
        state = SyncState(run_dir.root / SYNC_STATE, backoff_s=opts.retry_backoff_s)
        if not state.due(due_only=due_only):
            return
        client = opts.satori()
        if client is None:
            return
        for _key, entry, result in resume_pending(state, client, due_only=due_only, refusal=self._satori_refusal,
                                                  cancelled=cancelled, stop=stop):
            name = str(entry.get("repository") or "")
            if result.success and self._reported is not None and entry.get("source_kind", "git") == "git":
                self._reported.add(name)
            self._note_sync(events, name, result, "resume")

    def _review_round(self, run_dir: RunDir, events: EventLog, *, due_only: bool, stop: Callable[[], bool],
                      cancelled: Callable[[], bool]) -> None:
        """Ask again for the verdicts the jobs deferred (``peer_review.rerun_review``), record them in their
        repository's evidence and synchronize what they approve."""
        from pyspector.online.peer_review import DeferredReviews, PrecedentStore, ReviewCache, rerun_review
        from pyspector.online.pipeline import apply_deferred_review, sync_approved

        opts = self.options
        ledger = DeferredReviews(run_dir.root / REVIEW_RETRIES, backoff_s=opts.retry_backoff_s)
        due = ledger.due(due_only=due_only)
        if not due:
            return
        reviewer = opts.reviewer()
        if reviewer is None:                 # no model in this pass: they wait for a pass that has one
            return
        config = opts.peer_review_config()
        for key, entry in due:
            if stop():
                return
            name = str(entry.get("repository") or "")
            if self._repository_active(name):        # a job is processing it again: it reviews its own evidence
                continue
            payload = ledger.payload(key) or {}
            try:
                run = rerun_review(payload, key, reviewer=reviewer, config=config,
                                   cache=ReviewCache(run_dir.root / "peer-reviews.json"), precedents=PrecedentStore())
            except ValueError as exc:                # the staged evidence is gone or altered: nothing to ask
                left = ledger.failed_attempt(key, str(exc), final=True)
                self._note_review(events, name, "gave_up", attempts=left.get("attempts"), error=str(exc))
                continue
            except Exception as exc:  # noqa: BLE001 - counted: retried a bounded number of times
                error = "%s: %s" % (type(exc).__name__, str(exc)[:200])
                left = ledger.failed_attempt(key, error)
                self._note_review(events, name, "gave_up" if left.get("gave_up") else "failed",
                                  attempts=left.get("attempts"), error=error)
                continue
            if run.verdict is None:
                error = run.error or "peer-review-failed"
                left = ledger.failed_attempt(key, error, counted=run.retry_at is None, retry_at=run.retry_at,
                                             final=not run.transient)
                self._note_review(events, name, "gave_up" if left.get("gave_up") else "failed",
                                  attempts=left.get("attempts"), error=error)
                continue
            if self._repository_active(name):        # the verdict is cached: recorded at the next round
                continue
            try:
                outcome, approved = apply_deferred_review(run_dir, entry, payload, run)
            except Exception as exc:  # noqa: BLE001 - the verdict is cached: recorded again at a later round
                error = "cannot record the verdict: %s: %s" % (type(exc).__name__, str(exc)[:200])
                left = ledger.failed_attempt(key, error)
                self._note_review(events, name, "gave_up" if left.get("gave_up") else "failed",
                                  attempts=left.get("attempts"), error=error)
                continue
            ledger.finish(key)
            self._note_review(events, name, outcome, decision=run.verdict.decision, attempts=entry.get("attempts"))
            if approved and opts.satori_sync:
                report = Path(str(payload.get("report") or ""))
                stored = read_repo_result(report.parent)
                synced = sync_approved(opts, run_dir, name, str(entry.get("revision") or ""),
                                       Path(str(payload.get("checkout") or "")),
                                       read_json(report.parent / "contacts.json", None),
                                       read_json(report, None) or {}, approved, cancelled=cancelled,
                                       refusal=self._satori_refusal, reported=self._reported,
                                       source_kind=stored.source_kind if stored is not None else "git",
                                       source_url=stored.source_url if stored is not None else None)
                if synced is not None:
                    self._note_sync(events, name, synced, "review-retry")

    def _count_sync(self, sync: Optional[Mapping[str, Any]], origin: str) -> None:
        if not sync:
            return
        with self._lock:
            if sync.get("success"):
                if not sync.get("duplicate"):
                    self._delivery["synced"] += 1
                    if origin == "resume":
                        self._delivery["resumed"] += 1
            elif sync.get("skipped"):
                self._delivery["skipped"] += 1
            else:
                self._delivery["failed"] += 1
                if sync.get("gave_up"):
                    self._delivery["gave_up"] += 1

    def _note_sync(self, events: EventLog, name: str, result: Any, origin: str) -> None:
        fields = result.to_dict()
        self._count_sync(fields, origin)
        events.emit("satori.sync", repo=name, origin=origin,
                    **{k: v for k, v in fields.items() if k not in ("key", "exploitability")})

    def _note_review(self, events: EventLog, name: str, outcome: str, **fields: Any) -> None:
        with self._lock:
            self._delivery["review_" + outcome] += 1
        events.emit("peer_review.retry", repo=name, outcome=outcome,
                    **{k: v for k, v in fields.items() if v is not None})

    def _account_refused(self, events: EventLog, reason: str, status: Optional[int], repository: str) -> None:
        events.emit("satori.account_refused", reason=str(reason)[:300], status=status, repo=repository)
        self.progress("Satori refused the account (%s): no further sync is attempted in this pass; the approved "
                      "findings wait in %s for the next one" % (reason, SYNC_STATE))

    def _delivery_summary(self, run_dir: RunDir) -> Dict[str, Any]:
        """The summary's ``delivery``: the syncs and review retries of the pass, what is still pending, and why
        Satori refused the account when it did."""
        from pyspector.online.peer_review import DeferredReviews
        from pyspector.online.satori import SyncState

        c = self._delivery
        out: Dict[str, Any] = {}
        syncs = SyncState(run_dir.root / SYNC_STATE).counts()
        if self.options.satori_sync or syncs["pending"] or syncs["failed"]:
            satori: Dict[str, Any] = {k: int(c[k]) for k in ("synced", "resumed", "failed", "skipped", "gave_up")}
            satori["pending"] = syncs["pending"]
            if self._satori_refusal.is_set():
                satori["account_refused"] = self._satori_refusal.reason
            out["satori"] = satori
        reviews = DeferredReviews(run_dir.root / REVIEW_RETRIES).counts()
        retried = {k: int(c["review_" + k]) for k in ("deferred", "approved", "reviewed", "failed", "gave_up",
                                                       "obsolete")}
        if reviews["pending"] or any(retried.values()):
            out["peer_review_retries"] = dict(retried, pending=reviews["pending"])
        return out

    # -- summary ----------------------------------------------------------------------------
    def _install_callbacks(self, events: EventLog) -> None:
        """Satori's security callbacks name the oracle of every sandbox of a run that synchronizes with Satori, as
        the sync's own account (``pyspector.verify.callbacks``): payloads reference a real external host, the verifier
        mirrors each out-of-band hit to it and the published proofs say Satori recorded it."""
        from pyspector.online.satori import SatoriError
        from pyspector.verify import callbacks

        try:
            token = self.options.satori().token()
        except SatoriError as exc:
            events.emit("satori.callbacks", enabled=False, error=str(exc)[:200])
            return
        if not token:
            events.emit("satori.callbacks", enabled=False, error="the Satori CLI has no token")
            return
        organization = os.environ.get("SATORI_ORGANIZATION") or None
        callbacks.install(callbacks.CallbackLeases(lambda: callbacks.register(token, organization)))
        events.emit("satori.callbacks", enabled=True)

    def _finish(self, run_dir: RunDir, events: EventLog, queue: Optional[RepoQueue], plan: ResourcePlan,
                evolution: EvolutionPlan, evolver: Optional[Evolver], status: str, error: str, wall_start: float,
                started_at: str, resumed: bool, counts: Dict[str, int], notes: List[str],
                publish: Optional[Dict[str, Any]] = None) -> OnlineSummary:
        from pyspector.verify import callbacks

        callbacks.install(None)
        wall_s = max(0.0, self.clock() - wall_start)
        latest = list(self._latest.values())
        metrics = compute_metrics(latest, wall_s)
        metrics.docker_minutes = sum(r.docker_s for r in self._attempts) / 60.0
        metrics.job_seconds = sum(r.duration_s for r in self._attempts if r.outcome != "skipped")
        qstats: Dict[str, int] = {}
        if queue is not None:
            try:
                qstats = queue.stats()
            except Exception:  # noqa: BLE001
                qstats = {}
            queue.close()
        if evolver is not None:
            evo = evolver.summary()
            if publish is not None:
                evo["publish"] = publish
        else:
            evo = evolution.to_dict()
            evo.update({"staged": 0, "promoted": 0})
        rows = [{"repo": r.repo, "outcome": r.outcome, "verified": r.verified, "fixed": r.fixes_proven,
                 "findings": r.findings, "duration_s": r.duration_s, "reason": r.reason, "result": r.result_path}
                for r in sorted(latest, key=lambda r: r.repo)]
        try:
            delivery = self._delivery_summary(run_dir)
        except Exception as exc:  # noqa: BLE001 - the summary is written whatever its delivery section says
            delivery = {"error": "%s: %s" % (type(exc).__name__, str(exc)[:200])}
        summary = OnlineSummary(
            run_id=run_dir.run_id, status=status, stop_reason=self._stop_reason if status == "stopped" else error,
            started_at=started_at, finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), wall_s=wall_s,
            resumed=resumed, state_dir=str(run_dir.root), counts=dict(counts), queue=qstats, metrics=metrics,
            repos=rows, evolution=evo, notes=list(notes), config=snapshot_config(self.options.to_config()),
            resources=dict(self._resources), delivery=delivery)
        self.summary = summary
        try:
            atomic_write_json(run_dir.root / SUMMARY_FILE, summary.to_dict())
            compact = summary.to_dict()
            compact["repos"] = compact["repos"][:MAX_STATE_REPOS]
            run_dir.finish_run(status if status != "finished" else "finished", summary=compact)
        except OSError:
            pass
        events.emit("run.end", status=status, stop_reason=summary.stop_reason, wall_s=round(wall_s, 3),
                    counts=dict(counts), repos_processed=metrics.repos_processed, repos_failed=metrics.repos_failed,
                    verified=metrics.verified, fixed=metrics.fixes_proven, docker_minutes=round(metrics.docker_minutes, 3),
                    delivery=summary.delivery)
        return summary
