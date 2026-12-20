"""The online controller with a fake per-repository job: resume, locking, budgets and drain, graceful and hard stop,
signals, failure isolation, the concurrency cap, the events the estimator reads, metrics, evolution gating, discovery
through a fake GitHub transport and the Docker janitor.  No network, no Docker, no sandbox."""
import json
import os
import signal
import threading
import time
from pathlib import Path

import pytest

from pyspector.online import controller as ctl
from pyspector.online.controller import OnlineController, PreflightFailed
from pyspector.online.estimate import estimate, load_history
from pyspector.online.pipeline import OnlineOptions, OnlineOptionsError, RepoContext
from pyspector.online.preflight import Probes
from pyspector.online.queue import RepoQueue
from pyspector.online.report import RepoResult, iter_repo_results
from pyspector.online.resources import HostInfo
from pyspector.online.state import LockHeldError, RunDir
from test_online_discover import FakeHttp, client, item, resp

HOST = HostInfo(cpus=16, memory_gib=64)


@pytest.fixture()
def plain(tmp_path_factory):
    """A scratch directory the scanner's default exclusions do not match."""
    return tmp_path_factory.mktemp("ctl")


def make_repos(root, n, prefix="r"):
    repos = root / "repos"
    repos.mkdir(exist_ok=True)
    lines = []
    for i in range(n):
        d = repos / ("%s%d" % (prefix, i))
        d.mkdir(exist_ok=True)
        (d / "app.py").write_text("x = 1\n")
        lines.append(str(d))
    path = root / ("repos-%s.txt" % prefix)
    path.write_text("\n".join(lines) + "\n")
    return path


def options(root, repos, **kw):
    base = dict(state_dir=str(root / "state"), repos_file=str(repos), local_only=True, runtime="local",
                no_evolve=True, skip_preflight=True, concurrency=2, lease_ttl_s=5.0, retry_backoff_s=0.01,
                repo_attempts=2, drain_minutes=0.005)
    base.update(kw)
    return OnlineOptions(**base)


def done(row, **kw):
    kw.setdefault("duration_s", 1.0)
    return RepoResult(repo=row.full_name, outcome="done", **kw)


class Job:
    """A scriptable fake ``process_repo`` that records what it was asked to do."""

    def __init__(self, fn=None, delay=0.0):
        self.fn = fn
        self.delay = delay
        self.calls = []
        self.contexts = []
        self.running = 0
        self.max_running = 0
        self.lock = threading.Lock()

    def __call__(self, row, ctx):
        with self.lock:
            self.calls.append(row.full_name)
            self.contexts.append(ctx)
            self.running += 1
            self.max_running = max(self.max_running, self.running)
        try:
            if self.delay:
                time.sleep(self.delay)
            return self.fn(row, ctx) if self.fn else done(row)
        finally:
            with self.lock:
                self.running -= 1


def controller(opts, job, **kw):
    kw.setdefault("install_signals", False)
    kw.setdefault("host", HOST)
    return OnlineController(opts, process=job, **kw)


def events_of(root):
    path = Path(root) / "state" / "events.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()]


def queue_rows(root):
    q = RepoQueue(Path(root) / "state" / "queue.sqlite")
    try:
        return {r.full_name: r for r in q.rows()}
    finally:
        q.close()


# --------------------------------------------------------------------------------------------
# a normal pass
# --------------------------------------------------------------------------------------------

def test_a_pass_processes_every_repository_and_records_state(plain):
    repos = make_repos(plain, 5)
    job = Job(lambda row, ctx: done(row, verified=1, fixes_proven=1, fixes_attempted=1, findings=2, causal=1))
    summary = controller(options(plain, repos), job).run()
    assert summary.status == "finished" and summary.stop_reason == "" and len(job.calls) == 5
    assert len(set(job.calls)) == 5
    assert summary.metrics.repos_processed == 5 and summary.metrics.verified == 5 and summary.metrics.fixes_proven == 5
    assert summary.queue["done"] == 5 and summary.queue["remaining"] == 0
    assert summary.counts["discovered"] == 5 and summary.counts["enqueued"] == 5
    names = [e["event"] for e in events_of(plain)]
    assert names[0] == "run.start" and names[-1] == "run.end" and names.count("repo.start") == 5
    assert names.count("repo.end") == 5 and "discover.end" in names and "evolve.mode" in names
    end = [e for e in events_of(plain) if e["event"] == "repo.end"][0]
    for key in ("repo", "outcome", "duration_s", "docker_s", "verified", "fixed", "queue_status", "run"):
        assert key in end, key
    assert end["queue_status"] == "done" and end["verified"] == 1 and end["fixed"] == 1
    state = RunDir(plain / "state").read_state()
    assert state["status"] == "finished" and state["run_id"] == summary.run_id and state["config"]["local_only"] is True
    on_disk = json.loads((plain / "state" / "summary.json").read_text())
    assert on_disk["metrics"]["verified"] == 5 and on_disk["status"] == "finished"
    assert not (plain / "state" / "stop.flag").exists()
    again = RunDir(plain / "state")
    again.lock.acquire()
    again.lock.release()


def test_repo_end_events_feed_the_estimator(plain):
    repos = make_repos(plain, 5)
    job = Job(lambda row, ctx: done(row, duration_s=120.0, docker_s=60.0, verified=1))
    controller(options(plain, repos), job).run()
    history = load_history(plain / "state" / "events.jsonl")
    assert len(history) == 5 and all(h["duration_s"] == 120.0 and h["docker_s"] == 60.0 for h in history)
    est = estimate(options(plain, repos, limit=10), {"remaining": 10}, history)
    assert est.source == "history" and est.samples == 5 and est.per_repo_minutes_mean == pytest.approx(2.0)
    assert est.docker_minutes == pytest.approx(10.0)


def test_the_concurrency_limit_is_respected(plain):
    repos = make_repos(plain, 9)
    job = Job(delay=0.15)
    c = controller(options(plain, repos, concurrency=3), job)
    summary = c.run()
    assert summary.metrics.repos_processed == 9
    assert 2 <= job.max_running <= 3 and c.max_concurrent_jobs <= 3
    serial = Job(delay=0.02)
    controller(options(plain, make_repos(plain, 4, "s"), state_dir=str(plain / "state2"), concurrency=1), serial).run()
    assert serial.max_running == 1


def test_job_context_carries_plan_budget_and_modes(plain):
    repos = make_repos(plain, 1)
    job = Job()
    controller(options(plain, repos, concurrency=1, run_minutes=30), job).run()
    ctx = job.contexts[0]
    assert isinstance(ctx, RepoContext) and ctx.plan.concurrency == 1 and ctx.budget.total_s == 1800.0
    assert ctx.options.local_only and ctx.evolver is None and ctx.evolution.enabled is False
    assert ctx.run_id and ctx.run_dir.root == (plain / "state").resolve()


# --------------------------------------------------------------------------------------------
# resume, lock, no-resume
# --------------------------------------------------------------------------------------------

def test_resume_after_a_simulated_crash_requeues_orphans_and_finishes(plain):
    repos = make_repos(plain, 4)
    first = controller(options(plain, repos, dry_run=True), Job()).run()
    assert first.status == "dry-run" and first.queue["pending"] == 4
    # a crashed pass: two rows leased (one running) by an owner that no longer exists
    q = RepoQueue(plain / "state" / "queue.sqlite", max_attempts=2)
    leased = q.lease(2, "dead-worker", 3600)
    q.mark_running(leased[0].id, "dead-worker")
    q.close()
    job = Job()
    summary = controller(options(plain, repos), job).run()
    assert summary.counts["recovered"] == 2 and summary.status == "finished" and summary.resumed
    assert sorted(job.calls) == sorted(r for r in queue_rows(plain)) and len(job.calls) == 4
    assert summary.queue["done"] == 4 and summary.metrics.repos_processed == 4
    assert any(e["event"] == "queue.recovered" and e["rows"] == 2 for e in events_of(plain))
    # a later pass skips everything that is complete
    third_job = Job()
    third = controller(options(plain, repos), third_job).run()
    assert third_job.calls == [] and third.counts["already_known"] == 4 and third.counts["enqueued"] == 0
    assert third.metrics.repos_processed == 0 and third.status == "finished"


def test_no_resume_archives_the_queue_and_starts_over(plain):
    repos = make_repos(plain, 3)
    controller(options(plain, repos), Job()).run()
    job = Job()
    summary = controller(options(plain, repos, resume=False), job).run()
    assert len(job.calls) == 3 and summary.queue["done"] == 3
    archived = sorted(p.name for p in (plain / "state" / "archive").iterdir())
    assert any(n.startswith("queue-") and n.endswith(".sqlite") for n in archived)
    assert any(e["event"] == "queue.archived" for e in events_of(plain))


def test_a_second_controller_on_the_same_state_directory_fails_fast(plain):
    repos = make_repos(plain, 2)
    holder = RunDir(plain / "state")
    holder.lock.acquire()
    try:
        job = Job()
        with pytest.raises(LockHeldError):
            controller(options(plain, repos), job).run()
        assert job.calls == [] and not (plain / "state" / "events.jsonl").exists()
    finally:
        holder.lock.release()
    assert controller(options(plain, repos), Job()).run().status == "finished"


def test_overlapping_controllers_in_threads_cannot_both_run(plain):
    repos = make_repos(plain, 3)
    started = threading.Event()
    release = threading.Event()

    def slow(row, ctx):
        started.set()
        release.wait(5)
        return done(row)
    first = {}
    t = threading.Thread(target=lambda: first.setdefault("summary", controller(options(plain, repos, concurrency=1),
                                                                               Job(slow)).run()))
    t.start()
    try:
        assert started.wait(5)
        with pytest.raises(LockHeldError):
            controller(options(plain, repos), Job()).run()
    finally:
        release.set()
        t.join(10)
    assert first["summary"].status == "finished"


# --------------------------------------------------------------------------------------------
# failure isolation
# --------------------------------------------------------------------------------------------

def test_a_crashing_repository_never_kills_the_pass(plain):
    repos = make_repos(plain, 4)
    bad = {}

    def fn(row, ctx):
        if row.full_name.startswith("local/r2-"):
            bad["name"] = row.full_name
            raise RuntimeError("scanner exploded")
        return done(row, verified=1)
    summary = controller(options(plain, repos), Job(fn)).run()
    assert summary.status == "finished"
    rows = queue_rows(plain)
    assert rows[bad["name"]].status == "failed" and rows[bad["name"]].attempts == 2         # retried once, then given up
    assert sum(1 for r in rows.values() if r.status == "done") == 3
    assert summary.metrics.repos_failed == 1 and summary.metrics.repos_processed == 3 and summary.metrics.verified == 3
    ends = [e for e in events_of(plain) if e["event"] == "repo.end" and e["repo"] == bad["name"]]
    assert len(ends) == 2 and all(e["outcome"] == "failed" and "crash: RuntimeError" in e["reason"] for e in ends)
    assert ends[0]["queue_status"] == "pending" and ends[1]["queue_status"] == "failed"


def test_non_retryable_failures_and_skips_are_final(plain):
    repos = make_repos(plain, 3)

    def fn(row, ctx):
        if row.full_name.startswith("local/r0-"):
            return RepoResult(repo=row.full_name, outcome="failed", retryable=False, reason="clone invalid_url: x")
        if row.full_name.startswith("local/r1-"):
            return RepoResult(repo=row.full_name, outcome="skipped", reason="clone too_large: big")
        return done(row)
    job = Job(fn)
    summary = controller(options(plain, repos), job).run()
    rows = queue_rows(plain)
    assert sorted(r.status for r in rows.values()) == ["done", "failed", "skipped"] and len(job.calls) == 3
    assert (summary.metrics.repos_failed, summary.metrics.repos_skipped, summary.metrics.repos_processed) == (1, 1, 1)


def test_a_repository_github_could_not_answer_for_is_deferred_without_spending_an_attempt(plain):
    repos = make_repos(plain, 2)
    seen = []

    def fn(row, ctx):
        if row.full_name.startswith("local/r0-") and not seen:
            seen.append(row.attempts)
            return RepoResult(repo=row.full_name, outcome="failed", retryable=True, retry_after_s=0.2,
                              reason="contactability unknown (GitHub's API budget is spent: retried after its reset)")
        if row.full_name.startswith("local/r0-"):
            seen.append(row.attempts)
        return done(row)
    controller(options(plain, repos, repo_attempts=1), Job(fn)).run()
    deferred = [r for name, r in queue_rows(plain).items() if name.startswith("local/r0-")][0]
    # one attempt allowed, two leases: the deferral gave its attempt back
    assert seen == [1, 1] and (deferred.status, deferred.attempts) == ("done", 1)
    ends = [e["queue_status"] for e in events_of(plain) if e["event"] == "repo.end" and e["repo"].startswith("local/r0-")]
    assert ends == ["deferred", "done"]


def test_a_job_returning_garbage_is_a_failure_not_a_crash(plain):
    repos = make_repos(plain, 2)
    summary = controller(options(plain, repos, repo_attempts=1), Job(lambda row, ctx: None)).run()
    assert summary.status == "finished" and summary.metrics.repos_failed == 2
    assert all("no result" in r["reason"] for r in summary.repos)


def test_a_repository_timeout_is_recorded_and_the_others_continue(plain):
    repos = make_repos(plain, 3)
    stuck = {}

    def fn(row, ctx):
        if row.full_name.startswith("local/r1-"):
            stuck["name"] = row.full_name
            ctx.cancel.wait(10)                               # cooperative: returns once the controller cancels
            return RepoResult(repo=row.full_name, outcome="stopped")
        return done(row)
    t0 = time.monotonic()
    summary = controller(options(plain, repos, repo_timeout_s=0.4, repo_attempts=1), Job(fn)).run()
    assert time.monotonic() - t0 < 8
    rows = queue_rows(plain)
    assert rows[stuck["name"]].status == "failed" and "timeout" in rows[stuck["name"]].last_error
    assert summary.metrics.repos_failed == 1 and summary.metrics.repos_processed == 2
    end = [e for e in events_of(plain) if e["event"] == "repo.end" and e["repo"] == stuck["name"]][0]
    assert end["outcome"] == "timeout" and "repository timeout" in end["reason"]
    recorded = {r.repo: r for r in iter_repo_results(plain / "state")}
    assert recorded[stuck["name"]].outcome == "timeout" and recorded[stuck["name"]].retryable   # persisted by the controller


def test_a_lost_lease_cancels_the_job_and_never_completes_the_row(plain):
    repos = make_repos(plain, 1)
    cancelled = threading.Event()

    def fn(row, ctx):
        # another process steals the lease (expired + re-leased)
        other = RepoQueue(plain / "state" / "queue.sqlite")
        other.fail(queue_rows(plain)[row.full_name].id, None, "stolen", retryable=True)
        other.close()
        c.request_stop("test: nothing else to do")                       # the stolen row is in backoff
        if ctx.cancel.wait(5):
            cancelled.set()
        return done(row)
    c = controller(options(plain, repos, lease_ttl_s=0.3, repo_attempts=3, retry_backoff_s=60.0, concurrency=1,
                           drain_minutes=0.001), Job(fn))
    c.poll_s = 0.05
    summary = c.run()
    assert cancelled.is_set() and summary.status == "stopped"
    assert summary.metrics.repos_stopped == 1 and summary.metrics.repos_processed == 0
    row = list(queue_rows(plain).values())[0]
    assert row.status == "pending" and row.last_error == "stolen" and row.attempts == 1


# --------------------------------------------------------------------------------------------
# budgets, drain, stop
# --------------------------------------------------------------------------------------------

def test_run_budget_stops_leasing_when_only_the_drain_window_is_left(plain):
    repos = make_repos(plain, 40)
    job = Job(delay=0.25)
    c = controller(options(plain, repos, concurrency=1, run_minutes=0.03, drain_minutes=0.01), job)
    c.poll_s = 0.05
    t0 = time.monotonic()
    summary = c.run()
    wall = time.monotonic() - t0
    assert summary.status == "stopped" and "budget" in summary.stop_reason
    assert 2 <= len(job.calls) <= 9 and wall < 4.0
    starts = [e["ts"] for e in events_of(plain) if e["event"] == "repo.start"]
    run_start = [e["ts"] for e in events_of(plain) if e["event"] == "run.start"][0]
    assert max(starts) - run_start <= 1.8 - 0.6 + 0.35               # nothing starts inside the drain window
    assert summary.queue["pending"] == 40 - len(job.calls) and summary.queue["leased"] == 0
    assert summary.metrics.repos_processed == len(job.calls)
    stops = [e for e in events_of(plain) if e["event"] == "run.stop_requested"]
    assert len(stops) == 1 and stops[0]["reason"] == "run budget (--run-minutes)"


def test_the_budget_is_a_hard_stop_for_work_that_does_not_drain(plain):
    repos = make_repos(plain, 2)

    def hang(row, ctx):
        ctx.cancel.wait(30)
        return RepoResult(repo=row.full_name, outcome="stopped", retryable=True, reason="cancelled")
    c = controller(options(plain, repos, concurrency=2, run_minutes=0.03, drain_minutes=0.01), Job(hang))
    c.poll_s = 0.05
    t0 = time.monotonic()
    summary = c.run()
    assert time.monotonic() - t0 < 8 and summary.status == "stopped"
    assert summary.metrics.repos_stopped == 2 and summary.metrics.repos_failed == 0
    rows = queue_rows(plain)
    assert all(r.status == "pending" and r.attempts == 1 for r in rows.values())             # requeued, nothing lost
    assert RepoQueue(plain / "state" / "queue.sqlite").stats()["leased"] == 0
    resumed = Job()
    after = controller(options(plain, repos, concurrency=2), resumed).run()
    assert after.metrics.repos_processed == 2 and len(resumed.calls) == 2


def test_graceful_stop_by_flag_file_drains_in_flight_work_and_requeues_the_rest(plain):
    repos = make_repos(plain, 5)
    state = plain / "state"

    def fn(row, ctx):
        ctx.run_dir.request_stop("operator")
        return done(row, verified=1)
    job = Job(fn)
    c = controller(options(plain, repos, concurrency=1), job)
    c.poll_s = 0.05
    summary = c.run()
    assert summary.status == "stopped" and summary.stop_reason == "stop flag" and len(job.calls) == 1
    assert summary.queue["done"] == 1 and summary.queue["pending"] == 4
    assert any(e["event"] == "run.end" and e["status"] == "stopped" for e in events_of(plain))
    assert state.joinpath("stop.flag").exists()                         # left for the operator; cleared next start
    follow = Job()
    final = controller(options(plain, repos, concurrency=1), follow).run()
    assert final.status == "finished" and len(follow.calls) == 4 and final.queue["done"] == 5
    assert not state.joinpath("stop.flag").exists()


def test_a_stale_stop_flag_from_a_dead_run_does_not_block_the_next_one(plain):
    repos = make_repos(plain, 3)
    RunDir(plain / "state").request_stop("left over")
    job = Job()
    summary = controller(options(plain, repos), job).run()
    assert summary.status == "finished" and len(job.calls) == 3


def test_request_stop_from_another_thread_is_graceful(plain):
    repos = make_repos(plain, 8)
    first = threading.Event()

    def fn(row, ctx):
        first.set()
        time.sleep(0.2)
        return done(row)
    job = Job(fn)
    c = controller(options(plain, repos, concurrency=1), job)
    c.poll_s = 0.05
    threading.Thread(target=lambda: (first.wait(5), c.request_stop("operator says stop"))).start()
    summary = c.run()
    assert summary.status == "stopped" and summary.stop_reason == "operator says stop"
    assert 1 <= len(job.calls) <= 3 and summary.queue["leased"] == 0


def test_drain_after_a_graceful_stop_is_bounded_by_the_drain_window(plain):
    repos = make_repos(plain, 1)

    def hang(row, ctx):
        c.request_stop("operator")
        ctx.cancel.wait(30)
        return RepoResult(repo=row.full_name, outcome="stopped", retryable=True)
    job = Job(hang)
    c = controller(options(plain, repos, concurrency=1, drain_minutes=0.01), job)       # 0.6 s drain
    t0 = time.monotonic()
    summary = c.run()
    assert 0.4 < time.monotonic() - t0 < 6 and summary.status == "stopped"
    assert summary.metrics.repos_stopped == 1 and list(queue_rows(plain).values())[0].status == "pending"


def test_sigint_requests_a_graceful_stop_and_the_handler_is_restored(plain):
    repos = make_repos(plain, 6)
    before = signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)
    seen = {}

    def fn(row, ctx):
        seen.setdefault("during", signal.getsignal(signal.SIGINT))
        if not seen.get("sent"):
            seen["sent"] = True
            os.kill(os.getpid(), signal.SIGINT)
        time.sleep(0.2)
        return done(row)
    job = Job(fn)
    c = controller(options(plain, repos, concurrency=1), job, install_signals=True)
    c.poll_s = 0.05
    summary = c.run()
    assert summary.status == "stopped" and summary.stop_reason == "signal SIGINT" and len(job.calls) < 6
    assert seen["during"] not in before                                 # our handler was active during the pass
    assert (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)) == before


def test_a_second_signal_is_a_hard_stop(plain):
    repos = make_repos(plain, 1)

    def fn(row, ctx):
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(0.15)
        os.kill(os.getpid(), signal.SIGTERM)
        ctx.cancel.wait(30)
        return RepoResult(repo=row.full_name, outcome="stopped", retryable=True)
    c = controller(options(plain, repos, concurrency=1, drain_minutes=5), Job(fn), install_signals=True)
    c.poll_s = 0.05
    t0 = time.monotonic()
    summary = c.run()
    assert time.monotonic() - t0 < 8 and summary.status == "stopped"
    assert summary.stop_reason.startswith("signal")            # the first signal's reason is the one recorded
    assert summary.metrics.repos_stopped == 1                   # ... and the second one cancelled the job


def test_signal_handlers_are_never_installed_outside_the_main_thread(plain):
    repos = make_repos(plain, 2)
    before = signal.getsignal(signal.SIGINT)
    out = {}

    def run():
        try:
            out["summary"] = controller(options(plain, repos), Job(), install_signals=True).run()
        except BaseException as exc:                          # signal.signal would raise ValueError here
            out["error"] = exc
    t = threading.Thread(target=run)
    t.start()
    t.join(30)
    assert "error" not in out and out["summary"].status == "finished"
    assert signal.getsignal(signal.SIGINT) == before


# --------------------------------------------------------------------------------------------
# metrics
# --------------------------------------------------------------------------------------------

def test_summary_metrics_math(plain):
    repos = make_repos(plain, 4)
    plan = {"r0": dict(verified=2, fixes_proven=1, fixes_attempted=1, duration_s=10.0, docker_s=60.0, findings=3,
                       causal=2, time_to_proof_s=[5.0, 7.0], time_to_fix_s=[9.0], startup_failures=0,
                       verification_outcomes={"verified": 2}),
            "r1": dict(verified=1, fixes_proven=1, fixes_attempted=2, duration_s=20.0, docker_s=60.0, findings=1,
                       causal=1, time_to_proof_s=[11.0], time_to_fix_s=[19.0], startup_failures=1,
                       verification_outcomes={"verified": 1, "inconclusive": 1},
                       inconclusive_reasons={"start-failed": 1}),
            "r2": dict(verified=0, duration_s=30.0, docker_s=0.0, findings=2, causal=2, startup_failures=2,
                       verification_outcomes={"inconclusive": 2}, inconclusive_reasons={"health-timeout": 2}),
            "r3": dict(verified=3, fixes_proven=2, fixes_attempted=3, duration_s=40.0, docker_s=120.0, findings=3,
                       causal=3, time_to_proof_s=[2.0, 3.0, 4.0], time_to_fix_s=[6.0, 8.0],
                       verification_outcomes={"verified": 3})}

    def fn(row, ctx):
        key = row.full_name.split("/")[1].split("-")[0]
        return done(row, **plan[key])
    summary = controller(options(plain, repos, concurrency=2), Job(fn)).run()
    m = summary.metrics
    assert (m.repos_processed, m.repos_failed, m.repos_skipped) == (4, 0, 0)
    assert (m.verified, m.fixes_proven, m.fixes_attempted, m.findings, m.causal) == (6, 4, 6, 9, 8)
    assert m.inconclusive == 3 and m.startup_failures == 3
    assert m.inconclusive_reasons == {"start-failed": 1, "health-timeout": 2}
    assert m.docker_minutes == pytest.approx(4.0)
    assert m.verified_per_hour == pytest.approx(6 * 3600.0 / summary.wall_s, rel=1e-3)
    assert m.proven_fixes_per_hour == pytest.approx(4 * 3600.0 / summary.wall_s, rel=1e-3)
    assert m.time_to_proof_p50_s == pytest.approx(4.5)               # 2,3,4,5,7,11 -> median of 4 and 5
    assert m.time_to_fix_p50_s == pytest.approx(8.5)                 # 6,8,9,19 -> median of 8 and 9
    assert m.repo_duration_p50_s == pytest.approx(25.0)
    text = summary.render()
    assert "verified 6" in text and "health-timeout x2" in text
    json.loads(summary.to_json())


def test_metrics_count_each_repository_once_but_every_attempts_docker_time(plain):
    repos = make_repos(plain, 2)
    attempts = {}

    def fn(row, ctx):
        n = attempts[row.full_name] = attempts.get(row.full_name, 0) + 1
        if row.full_name.startswith("local/r0-") and n == 1:
            return RepoResult(repo=row.full_name, outcome="failed", retryable=True, reason="flaky", duration_s=5.0,
                              docker_s=120.0)
        return done(row, duration_s=2.0, docker_s=60.0, verified=1)
    summary = controller(options(plain, repos, concurrency=1, retry_backoff_s=0.01), Job(fn)).run()
    m = summary.metrics
    assert (m.repos_processed, m.repos_failed, m.repos_total) == (2, 0, 2)
    assert m.docker_minutes == pytest.approx((120.0 + 60.0 + 60.0) / 60.0)
    assert m.job_seconds == pytest.approx(9.0)


# --------------------------------------------------------------------------------------------
# evolution gating
# --------------------------------------------------------------------------------------------

def corpus_dir(root):
    from pyspector.evolve import corpus as corpus_mod

    path = root / "corpus"
    corpus_mod.write_manifest(path)
    return path


def tree(root):
    return sorted(p.relative_to(root).as_posix() for p in Path(root).rglob("*"))


def test_no_evolve_disables_every_form_of_learning_but_recipes_stay_readable(plain):
    repos = make_repos(plain, 2)
    corpus = corpus_dir(plain)
    before = tree(corpus)
    job = Job()
    summary = controller(options(plain, repos, no_evolve=True, corpus_dir=str(corpus)), job).run()
    assert all(ctx.evolver is None and not ctx.evolution.enabled for ctx in job.contexts)
    assert job.contexts[0].evolution.read_dir == corpus.resolve() and job.contexts[0].evolution.write_dir is None
    assert summary.evolution["enabled"] is False and summary.evolution["reason"] == "--no-evolve"
    assert tree(corpus) == before and not (plain / "state" / "staging").exists()
    assert not (plain / "state" / "evolve").exists()


def test_local_only_still_evolves_into_an_explicit_local_corpus(plain):
    repos = make_repos(plain, 1)
    corpus = corpus_dir(plain)
    job = Job()
    summary = controller(options(plain, repos, no_evolve=False, corpus_dir=str(corpus)), job).run()
    ctx = job.contexts[0]
    assert ctx.evolver is not None and ctx.evolution.enabled and ctx.evolution.write_dir == corpus.resolve()
    assert summary.evolution["enabled"] is True and summary.evolution["corpus"] == str(corpus.resolve())
    assert (plain / "state" / "evolve" / "regressions.json").exists()


def test_publish_is_refused_before_anything_runs_when_it_cannot_work(plain):
    repos = make_repos(plain, 1)
    job = Job()
    with pytest.raises(OnlineOptionsError):                                   # local-only: no remote effects
        controller(options(plain, repos, publish=True, no_evolve=False, corpus_dir=str(corpus_dir(plain))), job).run()
    with pytest.raises(OnlineOptionsError):
        controller(options(plain, repos, publish=True, local_only=False, no_evolve=True), job).run()
    assert job.calls == [] and not (plain / "state" / "events.jsonl").exists()


def test_publish_runs_once_at_the_end_with_the_plan_first(plain, monkeypatch):
    repos = make_repos(plain, 2)
    corpus = corpus_dir(plain)
    lines = []
    seen = {}

    def promote_something(row, ctx):
        ctx.evolver.promoted["a" * 16] = {"kind": "exploit", "maturity": "guidance"}
        return done(row)
    job = Job(promote_something)
    opts = options(plain, repos, publish=True, local_only=False, no_evolve=False, corpus_dir=str(corpus))
    # discovery of a --repos FILE with local paths needs local_only; use remote specs instead
    remote = plain / "remote-repos.txt"
    remote.write_text("o/one\no/two\n")
    opts.repos_file = str(remote)

    def fake_publish(self, **kw):
        seen["kw"] = kw
        seen["finished"] = len(job.calls)
        kw["on_plan"]({"recipe_ids": ["x"], "remote": "origin", "branch": "satori", "diff_stat": "1 file"})
        return {"attempted": True, "pushed": False, "code": "fake"}
    monkeypatch.setattr(ctl.Evolver, "publish", fake_publish)
    c = controller(opts, job, progress=lines.append)
    summary = c.run()
    assert seen["finished"] == 2                                              # after every repository
    assert seen["kw"]["remote"] == "origin" and seen["kw"]["allow_local_remote"] is False
    assert summary.evolution["publish"]["code"] == "fake"
    assert any("publish plan (dry run" in line for line in lines)
    assert any(e["event"] == "publish.end" for e in events_of(plain))


def test_publish_is_skipped_after_a_hard_stop(plain, monkeypatch):
    repos = make_repos(plain, 1)
    corpus = corpus_dir(plain)
    called = []
    monkeypatch.setattr(ctl.Evolver, "publish", lambda self, **kw: called.append(1) or {})
    remote = plain / "remote-repos.txt"
    remote.write_text("o/one\n")

    def fn(row, ctx):
        c.hard_stop("operator")
        ctx.cancel.wait(10)
        return RepoResult(repo=row.full_name, outcome="stopped", retryable=True)
    opts = options(plain, remote, publish=True, local_only=False, no_evolve=False, corpus_dir=str(corpus))
    c = controller(opts, Job(fn))
    summary = c.run()
    assert called == [] and summary.status == "stopped"


# --------------------------------------------------------------------------------------------
# dry run, janitor, discovery
# --------------------------------------------------------------------------------------------

def test_dry_run_only_discovers_and_enqueues(plain):
    repos = make_repos(plain, 3)
    janitor = []
    job = Job()
    summary = controller(options(plain, repos, dry_run=True, runtime="docker"), job,
                         janitor=lambda: janitor.append(1) or {}).run()
    assert summary.status == "dry-run" and job.calls == [] and janitor == []
    assert summary.queue["pending"] == 3 and summary.counts["enqueued"] == 3
    assert not any((plain / "state" / "runs").iterdir())
    assert RunDir(plain / "state").read_state()["status"] == "dry-run"


@pytest.mark.parametrize("runtime,docker,expected", [("auto", True, 1), ("docker", False, 1), ("auto", False, 0),
                                                     ("local", True, 0)])
def test_the_docker_janitor_runs_at_start_only_when_docker_is_used(plain, runtime, docker, expected):
    repos = make_repos(plain, 1)
    calls = []
    c = controller(options(plain, repos, runtime=runtime), Job(), docker_probe=lambda: docker,
                   janitor=lambda: calls.append(1) or {"containers": ["pyspector-x-1"], "networks": [], "images": []})
    c.run()
    assert len(calls) == expected
    events = events_of(plain)
    janitor_events = [e for e in events if e["event"] == "docker.janitor"]
    assert len(janitor_events) == expected
    if expected:
        assert janitor_events[0]["removed"]["containers"] == 1
        assert [e["event"] for e in events].index("docker.janitor") < [e["event"] for e in events].index("repo.start")


def test_a_failing_janitor_never_stops_the_pass(plain):
    repos = make_repos(plain, 2)

    def broken():
        raise RuntimeError("docker daemon went away")
    summary = controller(options(plain, repos, runtime="docker"), Job(), janitor=broken).run()
    assert summary.status == "finished" and summary.metrics.repos_processed == 2
    assert any(e["event"] == "docker.janitor" and "RuntimeError" in e.get("error", "") for e in events_of(plain))


def test_github_discovery_goes_through_the_injected_client_only(plain):
    items = [item("o/low", stars=1), item("o/top", stars=50), item("o/mid", stars=10)]
    http = FakeHttp(lambda path, params: resp(sorted(items, key=lambda i: -i["stargazers_count"]), total=3))
    job = Job()
    opts = options(plain, None, local_only=False, repos_file=None, limit=2, since="2d", min_stars=0)
    summary = controller(opts, job, github_client=client(http)).run()
    assert summary.status == "finished" and sorted(job.calls) == ["o/mid", "o/top"]
    assert [c[0] for c in http.calls] == ["/search/repositories"]
    q = http.calls[0][1]["q"]
    assert "language:Python" in q and "pushed:" in q and ".." in q and http.calls[0][1]["sort"] == "stars"
    assert summary.counts["discovered"] == 2
    rows = queue_rows(plain)
    assert rows["o/top"].url == "https://github.com/o/top.git" and rows["o/top"].stars == 50


def test_a_pass_discovers_only_the_windows_the_last_pass_did_not_walk(plain):
    from test_online_discover import busy_github, leaf

    def run(**kw):
        http, queried = busy_github()
        opts = options(plain, None, local_only=False, repos_file=None, since="3h", min_stars=0, **kw)
        summary = controller(opts, Job(), github_client=client(http)).run()
        return summary, [w for w in queried if leaf(w)]

    first, walked_first = run()
    assert first.status == "finished" and len(walked_first) == 2
    kept = json.loads((plain / "state" / "discovery.json").read_text())
    older = walked_first[1]                       # the newest window reaches the present: walked again next time
    assert kept["spans"] == [[older[0], older[1]]] and "pushed:" not in kept["query"]
    second, walked_second = run()
    assert older not in walked_second and walked_second
    assert [e for e in events_of(plain) if e["event"] == "discover.end"][-1]["walked_hours"] > 0
    run(resume=False)                             # every repository is new again: so is every window
    assert list((plain / "state" / "archive").glob("discovery-*.json"))


def test_local_only_never_touches_github_and_ignores_remote_entries(plain):
    repos = make_repos(plain, 2)
    mixed = plain / "mixed.txt"
    mixed.write_text(repos.read_text() + "owner/remote-repo\nhttps://github.com/a/b\n")
    http = FakeHttp(lambda path, params: AssertionError("network must not be used"))
    job = Job()
    summary = controller(options(plain, mixed), job, github_client=client(http)).run()
    assert http.calls == [] and len(job.calls) == 2 and summary.counts["discovered"] == 2
    assert any("2 remote repositories ignored under --local-only" in n for n in summary.notes)
    assert all(name.startswith("local/") for name in queue_rows(plain))


def test_local_paths_are_rejected_without_local_only_and_bad_lines_are_reported(plain):
    repos = make_repos(plain, 1)
    mixed = plain / "mixed2.txt"
    mixed.write_text(repos.read_text() + "owner/ok\nnot a repo spec at all\n")
    job = Job()
    summary = controller(options(plain, mixed, local_only=False), job).run()
    assert job.calls == ["owner/ok"]
    assert any("line 1" in n and "--local-only" in n for n in summary.notes) and any("line 3" in n for n in summary.notes)


def test_limit_applies_to_repos_files_too(plain):
    repos = make_repos(plain, 6)
    job = Job()
    summary = controller(options(plain, repos, limit=2), job).run()
    assert len(job.calls) == 2 and summary.counts["discovered"] == 2


# --------------------------------------------------------------------------------------------
# preflight / estimate seams
# --------------------------------------------------------------------------------------------

class GoodProbes(Probes):
    def __init__(self, docker="27.0", env=None):
        self._docker = docker
        self._env = env if env is not None else {}

    def git_version(self):
        return "git version 2.50"

    def docker_version(self):
        return self._docker

    def docker_image_present(self, image):
        return True

    def disk_free_gib(self, path):
        return 500.0

    def cpu_mem(self):
        return {"cpus": 16.0, "memory_gib": 64.0}

    def can_import(self, module):
        return None

    def network_reachable(self, host):
        return True

    def lock_held(self, path):
        return False

    def env(self):
        return self._env


def test_preflight_runs_before_a_real_pass_and_blocks_it_on_failure(plain, monkeypatch):
    repos = make_repos(plain, 1)
    monkeypatch.setattr(ctl, "DOCKERENV_PATH", str(plain / "no-such-dockerenv"))
    job = Job()
    opts = options(plain, repos, skip_preflight=False, runtime="docker")
    with pytest.raises(PreflightFailed) as err:
        controller(opts, job, probes=GoodProbes(docker=None)).run()
    assert any(c.name == "docker" for c in err.value.report.failures) and job.calls == []
    assert not (plain / "state" / "state.json").exists()                     # nothing was recorded
    ok = controller(opts, job, probes=GoodProbes()).run()
    assert ok.status == "finished" and len(job.calls) == 1                   # the lock was released by the failure


def test_the_local_runtime_needs_a_disposable_environment(plain, monkeypatch):
    monkeypatch.setattr(ctl, "DOCKERENV_PATH", str(plain / "no-such-dockerenv"))
    opts = options(plain, make_repos(plain, 1), runtime="local")
    bad = ctl.online_preflight(opts, GoodProbes(env={}), host=HOST)
    iso = [c for c in bad.checks if c.name == "isolation"][0]
    assert iso.status == "fail" and "PYSPECTOR_DISPOSABLE" in iso.fix_hint and not bad.ok
    good = ctl.online_preflight(opts, GoodProbes(env={"PYSPECTOR_DISPOSABLE": "1"}), host=HOST)
    assert [c for c in good.checks if c.name == "isolation"][0].status == "ok"
    auto = ctl.online_preflight(options(plain, make_repos(plain, 1), runtime="auto"), GoodProbes(env={}), host=HOST)
    assert [c for c in auto.checks if c.name == "isolation"][0].detail.startswith("verification runs in Docker")


def test_preflight_local_only_never_probes_the_network(plain):
    class NoNetwork(GoodProbes):
        def network_reachable(self, host):
            raise AssertionError("local-only preflight must not touch the network")
    opts = options(plain, make_repos(plain, 1), runtime="local")
    report = ctl.online_preflight(opts, NoNetwork(env={"PYSPECTOR_DISPOSABLE": "1"}), host=HOST)
    assert not any(c.name == "network" for c in report.checks)


def test_preflight_needs_a_github_token_to_check_the_contacts_of_each_repository(plain):
    def contacts(opts, env):
        found = [c for c in ctl.online_preflight(opts, GoodProbes(env={"PYSPECTOR_DISPOSABLE": "1", **env}),
                                                 host=HOST).checks if c.name == "contacts"]
        return found[0] if found else None

    online = options(plain, make_repos(plain, 1), runtime="local", local_only=False)
    missing = contacts(online, {})
    assert missing.status == "fail" and "--analyze-uncontactable" in missing.fix_hint
    assert contacts(online, {"GITHUB_TOKEN": "t"}).status == "ok"
    online.analyze_uncontactable = True
    assert contacts(online, {}) is None
    assert contacts(options(plain, make_repos(plain, 1), runtime="local"), {}) is None      # --local-only


def test_preflight_checks_the_corpus_and_publish_prerequisites(plain, tmp_path):
    from pyspector.online.pipeline import EvolutionPlan

    good = GoodProbes(env={"PYSPECTOR_DISPOSABLE": "1"})
    base = options(plain, make_repos(plain, 1), runtime="local", local_only=False, no_evolve=False)
    off = ctl.online_preflight(base, good, evolution=EvolutionPlan(False, "not writable"), host=HOST)
    assert [c for c in off.checks if c.name == "corpus"][0].status == "warn"
    base.publish = True
    refused = ctl.online_preflight(base, good, evolution=EvolutionPlan(False, "not writable"), host=HOST)
    assert [c for c in refused.checks if c.name == "corpus"][0].status == "fail"
    on = ctl.online_preflight(base, good, evolution=EvolutionPlan(True, "", corpus_dir(tmp_path), None), host=HOST)
    assert [c for c in on.checks if c.name == "publish"][0].status == "fail"        # not in a git work tree


def test_estimate_reads_the_queue_and_history_without_creating_state(plain):
    repos = make_repos(plain, 4)
    opts = options(plain, repos)
    nothing = ctl.online_estimate(opts, host=HOST)[0]
    assert nothing.repos == 4 and not (plain / "state").exists()                 # counted from --repos, nothing created
    controller(opts, Job(lambda row, ctx: done(row, duration_s=60.0, docker_s=30.0))).run()
    est, plan = ctl.online_estimate(opts, host=HOST)
    assert est.repos == 0 and est.est_minutes_p50 == 0.0 and "nothing left" in est.notes[0]
    more = make_repos(plain, 3, "m")
    both = plain / "both.txt"
    both.write_text(repos.read_text() + more.read_text())
    est2, _ = ctl.online_estimate(options(plain, both, concurrency=2), host=HOST)
    assert est2.repos == 3 and est2.source == "history" and est2.samples == 4
    assert est2.per_repo_minutes_mean == pytest.approx(1.0) and plan.concurrency == 2


def test_summary_excludes_secret_looking_config_values(plain, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "a" * 36)
    repos = make_repos(plain, 1)
    summary = controller(options(plain, repos), Job()).run()
    blob = summary.to_json() + (plain / "state" / "state.json").read_text() + (plain / "state" / "events.jsonl").read_text()
    assert "ghp_" not in blob


def test_candidate_objects_enqueue_local_paths_as_urls(plain):
    repos = make_repos(plain, 1)
    controller(options(plain, repos, dry_run=True), Job()).run()
    row = list(queue_rows(plain).values())[0]
    assert os.path.isabs(row.url) and row.full_name.startswith("local/") and Path(row.url).is_dir()


def test_github_discovery_streams_into_the_queue_while_the_workers_run(plain):
    from test_online_discover import FakeHttp, client, item, resp

    started = threading.Event()
    calls = {"n": 0}

    def handler(path, params):
        calls["n"] += 1
        if calls["n"] == 1:
            return resp([], total=5000)                    # the whole window is too big: bisect
        if calls["n"] == 3:
            assert started.wait(10), "no repository started before discovery ended"
        return resp([item("o/r%d" % calls["n"])], total=1)

    job = Job(fn=lambda row, ctx: (started.set(), done(row))[1])
    opts = options(plain, None, local_only=False, repos_file=None, since="2d", min_stars=0)
    summary = controller(opts, job, github_client=client(FakeHttp(handler))).run()
    assert summary.status == "finished" and started.is_set() and len(job.calls) >= 2
    kinds = [e["event"] for e in events_of(plain)]
    assert "discover.batch" in kinds and kinds.index("repo.start") < kinds.index("discover.end")


def test_the_satori_preflight_pages_the_issue_listing_it_asks_for(plain, monkeypatch):
    """With --page/--quantity before the subcommand, satori-v2 ignores them and lists every issue: 98 s on the PGX
    for 367 issues, past the query's 90 s, so every pass failed its preflight."""
    from pyspector.online import satori as sat

    seen = []
    monkeypatch.setattr(sat.SatoriClient, "whoami", lambda self: "account")
    monkeypatch.setattr(sat.SatoriClient, "query", lambda self, args: seen.append(list(args)) or {"items": []})
    opts = options(plain, make_repos(plain, 1), runtime="docker", satori_sync=True, peer_review=True)
    report = ctl.online_preflight(opts, GoodProbes(), host=HOST)
    assert seen == [["issues", "--page", "1", "--quantity", "1"]]
    assert [c for c in report.checks if c.name == "satori"][0].status == "ok"


# --------------------------------------------------------------------------------------------
# the free-disk floor and the verification slots
# --------------------------------------------------------------------------------------------

def test_the_disk_floor_holds_every_new_repository_until_disk_is_freed_and_loses_none(plain, monkeypatch):
    monkeypatch.setattr(ctl, "DISK_LEASE_POLL_S", 0.02)
    monkeypatch.setattr("pyspector.online.governor.DISK_CHECK_INTERVAL_S", 0.0)
    repos = make_repos(plain, 4)
    freed = {}
    asked = []

    def disk_free(path):                       # 4 GiB free for the first readings, then the disk is freed
        asked.append(path)
        if len(asked) <= 10:
            return 4.0
        freed.setdefault("at", time.monotonic())
        return 40.0

    started = []
    job = Job(lambda row, ctx: (started.append(time.monotonic()), done(row))[1])
    summary = controller(options(plain, repos, min_free_gb=10.0), job, disk_free=disk_free).run()
    assert summary.status == "finished" and summary.metrics.repos_processed == 4 and len(job.calls) == 4
    assert started and min(started) >= freed["at"]                    # nothing was leased under the floor
    assert set(asked) == {str((plain / "state").resolve())}               # the state directory's volume
    floor = [e for e in events_of(plain) if e["event"] == "online.disk_floor"]
    assert [(e["below"], e["free_gib"], e["floor_gib"]) for e in floor] == [(True, 4.0, 10.0), (False, 40.0, 10.0)]
    held = summary.resources["disk_floor"]
    assert held["engaged"] == 1 and held["below_s"] > 0 and held["lowest_free_gib"] == 4.0 and not held["below"]


def test_time_held_by_the_disk_floor_does_not_count_against_the_repository_timeout(plain):
    from pyspector.online.governor import DISK_WAIT_PHASE

    repos = make_repos(plain, 1)

    def fn(row, ctx):
        ctx.phase = DISK_WAIT_PHASE                    # what process_repo shows while the floor holds it
        time.sleep(1.0)
        ctx.phase = "scan"
        return done(row)

    summary = controller(options(plain, repos, repo_timeout_s=0.4, repo_attempts=1), Job(fn)).run()
    assert [r["outcome"] for r in summary.repos] == ["done"]


def test_control_json_holds_the_verification_slots_and_leaves_the_job_limit_alone(plain):
    from pyspector.online.tui import KEEP, write_control

    repos = make_repos(plain, 3)
    (plain / "state").mkdir(parents=True, exist_ok=True)
    write_control(plain / "state", KEEP, 7, verify_slots=1)          # held from the start
    seen = []
    summary = controller(options(plain, repos, concurrency=2),
                         Job(lambda row, ctx: (seen.append(ctx.verification_slots.limit), done(row))[1])).run()
    assert seen == [1, 1, 1]
    events = events_of(plain)
    verify = [e for e in events if e["event"] == "online.verification_slots"]
    assert (verify[0]["limit"], verify[0]["size"]) == (2, 2)                       # the ceiling, announced first
    assert {k: verify[-1][k] for k in ("limit", "size", "requested", "id", "manual", "governed")} == {
        "limit": 1, "size": 2, "requested": 1, "id": 7, "manual": True, "governed": False}
    assert not [e for e in events if e["event"] == "online.slots"]                 # the job limit was not touched
    slots = summary.resources["verification_slots"]
    assert (slots["ceiling"], slots["final"], slots["min"], slots["max"], slots["manual"]) == (2, 1, 1, 2, True)
    assert slots["changes"] == {"manual": 1} and slots["governed"] is False
    assert "disk_floor" not in summary.resources                    # test seams: no floor unless disk_free is given


# --------------------------------------------------------------------------------------------
# deliveries: one account state for the pass, resumed syncs, retried reviews
# --------------------------------------------------------------------------------------------

@pytest.fixture()
def no_image_removal(monkeypatch):
    """A pass that is not --local-only removes its work images at the end: these passes never reach Docker."""
    import pyspector.verify.sandbox.image as image

    monkeypatch.setattr(image, "remove_work_images", lambda *a, **kw: [])


def satori_options(root, names, **kw):
    """A pass that synchronizes with a (fake) Satori: remote repository specs, since --satori-sync refuses
    --local-only (and a --repos file of local paths needs it)."""
    remote = root / "remote-repos.txt"
    remote.write_text("".join("%s\n" % name for name in names))
    base = dict(local_only=False, satori_sync=True, analyze_reported=True)
    base.update(kw)
    return options(root, remote, **base)


def test_the_account_refusal_is_shared_by_every_job_and_lane_of_the_pass(plain, no_image_removal):
    from pyspector.online.pipeline import _satori_sync
    from pyspector.online.satori import SatoriClient
    from pyspector.online.tui import DashboardState
    from test_online_satori import FakeSatori, document, finding

    fake = FakeSatori(refuse_local=403)
    both_running = threading.Barrier(2, timeout=10)

    def job_fn(row, ctx):
        both_running.wait()
        if row.full_name == "o/two":
            assert ctx.satori_refused.wait(10)            # set by the other job's sync, through its own context
        result = done(row, verified=1, revision="a" * 40)
        approved = finding(fp="fp-" + row.full_name.split("/")[1])
        _satori_sync(ctx, plain, plain / "checkout", row.full_name, result, document(approved), [approved])
        return result

    job = Job(job_fn)
    opts = satori_options(plain, ["o/one", "o/two"], satori_client=SatoriClient(runner=fake, env={"PATH": "/bin"}))
    summary = controller(opts, job).run()
    assert {ctx.lane for ctx in job.contexts} == {"ai", "deterministic"}
    assert job.contexts[0].satori_refused is job.contexts[1].satori_refused
    assert len([c for c in fake.calls if c[1:3] == ["--json", "local"]]) == 1          # only the first job asked
    events = events_of(plain)
    [refused] = [e for e in events if e["event"] == "satori.account_refused"]
    assert "HTTP 403" in refused["reason"] and refused["repo"] == "o/one" and refused["status"] == 403
    ends = {e["repo"]: e for e in events if e["event"] == "repo.end"}
    assert ends["o/one"]["satori"] is False and ends["o/two"]["satori"] is False
    satori = summary.delivery["satori"]
    assert "HTTP 403" in satori["account_refused"]
    assert (satori["failed"], satori["skipped"], satori["synced"], satori["pending"]) == (1, 1, 0, 2)
    assert "the account was refused" in summary.render()
    assert json.loads((plain / "state" / "summary.json").read_text())["delivery"] == summary.delivery
    view = DashboardState()
    for event in events:
        view.apply(event)
    assert "Satori account refused" in view.summary_line()
    assert any(line.startswith("satori: account refused (") for line in view.improvement_lines())


def test_a_pass_resumes_the_syncs_an_earlier_pass_left_pending(plain, no_image_removal):
    from pyspector.online.satori import SatoriClient, SyncState, synchronize
    from test_online_satori import FakeSatori, document, finding

    fake = FakeSatori(materialize_after=10_000)
    client = SatoriClient(runner=fake, env={"PATH": "/bin"})
    # an earlier pass stopped while Satori was still materializing the issue: the sync stayed pending
    stopping = []
    approved = finding()
    early = synchronize(document(approved), [approved], repository="o/app", revision="a" * 40, client=client,
                        state=SyncState(plain / "state" / "satori-sync.json"), checkout=Path("/work/checkout"),
                        sleep=lambda s: stopping.append(1), cancelled=lambda: bool(stopping))
    assert early.pending and fake.made("local") == 1
    fake.materialize_after = 0
    summary = controller(satori_options(plain, ["o/other"], satori_client=client), Job()).run()
    events = events_of(plain)
    [start] = [e for e in events if e["event"] == "online.deliveries"]
    assert start["syncs_pending"] == 1
    [resumed] = [e for e in events if e["event"] == "satori.sync"]
    assert resumed["origin"] == "resume" and resumed["success"] and resumed["repo"] == "o/app" and resumed["resumed"]
    assert fake.made("local") == 1                                  # the execution of the first attempt
    satori = summary.delivery["satori"]
    assert (satori["synced"], satori["resumed"], satori["pending"]) == (1, 1, 0)
    assert early.key in json.loads((plain / "state" / "satori-sync.json").read_text())["synced"]


def test_a_review_a_job_deferred_is_retried_later_in_the_pass_and_its_finding_filed(plain, no_image_removal):
    from pyspector.online.peer_review import (PeerReviewConfig, PeerReviewRun, normalize_controller_fields,
                                              validate_verdict)
    from pyspector.online.satori import SatoriClient
    from test_online_peer_review import verdict
    from test_online_pipeline import make_clone, verified_pipeline
    from test_online_satori import FakeSatori

    asked = []

    def reviewer(bundle):
        asked.append(bundle.artifact_sha256)
        if len(asked) == 1:
            return PeerReviewRun(bundle=bundle, error="peer-review: the model call timed out after 600s",
                                 transient=True)
        raw = normalize_controller_fields(verdict(bundle), bundle, PeerReviewConfig(), 1.0)
        return PeerReviewRun(bundle=bundle, verdict=validate_verdict(raw, bundle, PeerReviewConfig()))

    fake = FakeSatori()
    opts = satori_options(plain, ["o/app"], peer_reviewer=reviewer, ai_exploit=False, ai_fix=False,
                          satori_client=SatoriClient(runner=fake, env={"PATH": "/bin"}))
    c = OnlineController(opts, context_hooks={"clone": make_clone(), "pipeline": verified_pipeline()},
                         install_signals=False, host=HOST)
    c.delivery_poll_s = 0.05
    summary = c.run()
    events = events_of(plain)
    [end] = [e for e in events if e["event"] == "repo.end"]
    assert end["verified"] == 1 and end["peer_review"] == {"deferred": 1} and end["satori"] is None
    [retry] = [e for e in events if e["event"] == "peer_review.retry"]
    assert retry["outcome"] == "approved" and retry["decision"] == "publish_fixed" and retry["repo"] == "o/app"
    [synced] = [e for e in events if e["event"] == "satori.sync"]
    assert synced["origin"] == "review-retry" and synced["success"] and len(fake.reports) == 1
    assert len(asked) == 2 and asked[0] == asked[1]                 # the same staged evidence, asked again
    assert summary.delivery["peer_review_retries"] == {"deferred": 1, "approved": 1, "reviewed": 0, "failed": 0,
                                                       "gave_up": 0, "obsolete": 0, "pending": 0}
    assert summary.delivery["satori"]["synced"] == 1 and summary.delivery["satori"]["pending"] == 0


def test_a_housekeeping_call_that_hangs_never_lets_the_leases_expire(plain, monkeypatch):
    """The image sweep hung on a busy Docker daemon in an online run (from the 600 s mark until past 1046 s, while
    two Odoo sandboxes built and ran): the leases expired and both repositories started again over the attempts in
    progress, whose work directories the new attempts replaced.  The leases have a heartbeat of their own."""
    from pyspector.online import controller as module

    release = threading.Event()
    monkeypatch.setattr(module, "IMAGE_SWEEP_S", 0.0)
    monkeypatch.setattr(module, "sweep_old_images", lambda *a, **k: release.wait(10.0) and [])
    monkeypatch.setattr(module, "buildkit_cache_usage", lambda *a, **k: None)
    repos = make_repos(plain, 1)
    job = Job(delay=1.5)
    c = controller(options(plain, repos, lease_ttl_s=0.3, concurrency=2, repo_attempts=3), job, governor=True,
                   docker_probe=lambda: False)
    c.poll_s = 0.05
    try:
        summary = c.run()
    finally:
        release.set()
    assert len(job.calls) == 1 and job.max_running == 1
    assert summary.metrics.repos_processed == 1
    assert [r.status for r in queue_rows(plain).values()] == ["done"]



def test_without_deterministic_workers_every_repository_goes_through_the_ai_lane(plain):
    """``--parallel-no-ai 0``: the user asked to analyze every repository with the AI engine; with a deterministic
    worker, most repositories of an online run never reached the AI exploit lanes."""
    repos = make_repos(plain, 4)
    job = Job()
    c = controller(options(plain, repos, concurrency=None, parallel_ai=2, parallel_no_ai=0,
                           exploit_advisor=object()), job)
    c.poll_s = 0.05
    summary = c.run()
    assert summary.metrics.repos_processed == 4
    assert {ctx.lane for ctx in job.contexts} == {"ai"}
