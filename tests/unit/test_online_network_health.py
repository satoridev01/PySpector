"""The clones' verdict on the network of an online run: a clone that times out while a good share of the pass's clones
time out too is retried later without spending the repository's attempt; the queue reopens the repositories such
clones failed; the summary and the dashboard say what happened.  Fakes only: no network, no git."""
import time

import pytest

from pyspector.online import network_health as NH
from pyspector.online.github import CloneError
from pyspector.online.network_health import CloneHealth
from pyspector.online.pipeline import process_repo
from pyspector.online.queue import RepoQueue
from pyspector.online.report import OnlineSummary, resource_lines
from pyspector.online.tui import DashboardState
from test_online_controller import Job, controller, done, events_of, make_repos, options
from test_online_pipeline import make_clone, make_ctx, row


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture()
def plain(tmp_path_factory):
    return tmp_path_factory.mktemp("net")


def health(clock=None, **kw):
    changes = []
    h = CloneHealth(clock=clock or Clock(), on_change=changes.append, **kw)
    return h, changes


# ---- the verdict ------------------------------------------------------------------------------------------------------

def test_the_fifth_timeout_among_few_clones_says_the_network_is_degraded():
    h, changes = health()
    for _ in range(3):
        assert h.record(timed_out=False) is False
    assert [h.record(timed_out=True) for _ in range(4)] == [False] * 4         # four: a repository can be slow
    assert h.record(timed_out=True) is True                                    # five of eight clones timed out
    assert changes == [{"degraded": True, "timeouts": 5, "clones": 8, "window_s": NH.CLONE_WINDOW_S,
                        "retry_s": NH.NETWORK_RETRY_S}]
    assert h.record(timed_out=True) is True and len(changes) == 1              # reported once per crossing


def test_timeouts_that_are_a_small_share_of_the_clones_say_nothing_about_the_network():
    h, changes = health()
    for _ in range(60):
        h.record(timed_out=False)
    assert [h.record(timed_out=True) for _ in range(6)] == [False] * 6        # 6 of 66: about 9%
    assert not h.degraded() and changes == []
    assert h.to_dict()["window"] == {"clones": 66, "timeouts": 6, "seconds": NH.CLONE_WINDOW_S}


def test_the_verdict_follows_the_window_and_heals_when_old_timeouts_leave_it():
    clock = Clock()
    h, changes = health(clock)
    for _ in range(5):
        h.record(timed_out=True)
    assert h.degraded() and h.episodes == 1
    clock.now += NH.CLONE_WINDOW_S / 2
    assert h.record(timed_out=False) is True                                   # still in the window
    clock.now += NH.CLONE_WINDOW_S / 2 + 1                                     # the timeouts left the window
    assert h.degraded() is False
    assert changes[-1] == {"degraded": False, "timeouts": 0, "clones": 1, "window_s": NH.CLONE_WINDOW_S,
                           "retry_s": NH.NETWORK_RETRY_S}
    summary = h.to_dict()
    assert (summary["degraded"], summary["episodes"], summary["clones"], summary["timeouts"]) == (False, 1, 6, 5)
    assert summary["degraded_s"] == pytest.approx(NH.CLONE_WINDOW_S + 1)


def test_once_degraded_the_verdict_heals_only_when_the_window_is_clearly_healthy():
    clock = Clock()
    h, changes = health(clock)
    for _ in range(5):
        h.record(timed_out=True)
    assert h.degraded()
    for _ in range(25):                                      # small repositories finish even on a lossy link,
        for _ in range(12):                                  # with a timeout now and then
            h.record(timed_out=False)
        h.record(timed_out=True)
    for _ in range(7):
        h.record(timed_out=False)
    assert h.to_dict()["window"] == {"clones": 337, "timeouts": 30, "seconds": NH.CLONE_WINDOW_S}
    assert h.degraded()                                      # 8.9%: under the 10% that entered, above the 2% that heals
    clock.now += NH.CLONE_WINDOW_S + 1                       # a later window: 1 timeout in 101 clones
    for _ in range(100):
        h.record(timed_out=False)
    assert h.record(timed_out=True) is False
    assert [c["degraded"] for c in changes] == [True, False]
    # healthy again, it takes the 10% to enter once more: 10 of 110 clones (9.1%) do not, 12 of 112 (10.7%) do
    for _ in range(9):
        h.record(timed_out=True)
    assert not h.degraded()
    for _ in range(2):
        h.record(timed_out=True)
    assert h.degraded() and [c["degraded"] for c in changes] == [True, False, True]


# ---- process_repo -----------------------------------------------------------------------------------------------------

def timing_out(url, dest, **kw):
    raise CloneError("timeout", "git clone exceeded 120s")


def test_a_clone_timeout_while_the_network_is_degraded_is_retried_later_without_spending_an_attempt(plain):
    ctx = make_ctx(plain, clone=timing_out)
    ctx.clone_health, _ = health()
    for _ in range(4):
        ctx.clone_health.record(timed_out=True)
    result = process_repo(row(), ctx)
    assert (result.outcome, result.retryable, result.retry_after_s) == ("failed", True, NH.NETWORK_RETRY_S)
    assert result.reason.startswith("clone timeout: git clone exceeded 120s") and "network is degraded" in result.reason
    assert ctx.clone_health.deferred == 1 and ctx.clone_health.timeouts == 5


def test_a_clone_the_network_broke_off_is_deferred_like_a_timeout_while_degraded(plain):
    def broken(url, dest, **kw):
        raise CloneError("network", "git clone failed: error: RPC failed; curl 92 HTTP/2 stream 5 was not closed")
    ctx = make_ctx(plain, clone=broken)
    ctx.clone_health, _ = health()
    for _ in range(4):
        ctx.clone_health.record(timed_out=True)
    result = process_repo(row(), ctx)
    assert (result.outcome, result.retryable, result.retry_after_s) == ("failed", True, NH.NETWORK_RETRY_S)
    assert ctx.clone_health.timeouts == 5 and ctx.clone_health.deferred == 1


def test_a_clone_timeout_while_the_other_clones_succeed_spends_the_attempt(plain):
    ctx = make_ctx(plain, clone=timing_out)
    ctx.clone_health, _ = health()
    for _ in range(50):
        ctx.clone_health.record(timed_out=False)
    for _ in range(4):
        ctx.clone_health.record(timed_out=True)
    result = process_repo(row(), ctx)
    assert (result.outcome, result.retryable, result.retry_after_s) == ("failed", True, 0.0)
    assert result.reason == "clone timeout: git clone exceeded 120s" and ctx.clone_health.deferred == 0


def test_other_clone_failures_leave_the_verdict_alone_and_a_successful_clone_counts(plain):
    def missing(url, dest, **kw):
        raise CloneError("git_failed", "remote: Repository not found")
    ctx = make_ctx(plain, clone=missing)
    ctx.clone_health, _ = health()
    assert process_repo(row(), ctx).retry_after_s == 0.0 and ctx.clone_health.clones == 0
    ctx = make_ctx(plain, clone=make_clone(), scan=stop_after_the_clone)
    ctx.clone_health, _ = health()
    assert process_repo(row(), ctx).outcome == "failed"
    assert (ctx.clone_health.clones, ctx.clone_health.timeouts) == (1, 0)


def recording_clone(seen, ctx_box, delay=0.0):
    """A clone that succeeds after ``delay`` seconds and records its timeout and the job's phase."""
    def clone(url, dest, **kw):
        seen.append({"timeout": kw.get("timeout"), "phase": ctx_box[0].phase})
        time.sleep(delay)
        return make_clone()(url, dest, **kw)
    return clone


def stop_after_the_clone(root, **kw):
    raise RuntimeError("the scan is not what this test is about")


def test_a_degraded_network_gives_the_clone_more_time_and_a_slow_success_keeps_the_verdict(plain):
    seen, box = [], [None]
    ctx = make_ctx(plain, clone=recording_clone(seen, box, delay=0.05), scan=stop_after_the_clone)
    box[0] = ctx
    ctx.plan.phase_timeouts["clone"] = 0.01                   # the clone phase's own time: less than the clone takes
    ctx.clone_health, _ = health()
    for _ in range(5):
        ctx.clone_health.record(timed_out=True)
    process_repo(row(), ctx)
    assert seen == [{"timeout": NH.DEGRADED_CLONE_TIMEOUT_S, "phase": NH.SLOW_CLONE_PHASE}]
    # it succeeded only with the longer time: under its own it would have run out, so it says "slow" again
    assert (ctx.clone_health.clones, ctx.clone_health.timeouts) == (6, 6) and ctx.clone_health.degraded()


def test_a_healthy_network_keeps_the_clone_phase_timeout(plain):
    seen, box = [], [None]
    ctx = make_ctx(plain, clone=recording_clone(seen, box), scan=stop_after_the_clone)
    box[0] = ctx
    ctx.clone_health, _ = health()
    process_repo(row(), ctx)
    assert seen == [{"timeout": float(ctx.plan.phase_timeouts["clone"]), "phase": "clone"}]
    assert (ctx.clone_health.clones, ctx.clone_health.timeouts) == (1, 0)


def test_a_slow_clone_does_not_count_against_the_repository_time(plain):
    repos = make_repos(plain, 1)

    def fn(r, ctx):
        ctx.phase = NH.SLOW_CLONE_PHASE
        time.sleep(0.8)                                   # past the job's own 0.4 seconds
        ctx.phase = "scan"
        return done(r)
    summary = controller(options(plain, repos, concurrency=1, repo_timeout_s=0.4), Job(fn)).run()
    assert summary.metrics.repos_processed == 1
    ends = [e for e in events_of(plain) if e["event"] == "repo.end"]
    assert [e["outcome"] for e in ends] == ["done"]


def test_a_pass_that_ends_while_a_clone_still_runs_kills_it(plain):
    import os

    from pyspector.online import github as gh

    repos = make_repos(plain, 1)
    pidfile = plain / "clone.pid"

    def fn(r, ctx):
        # a clone that outlives its job: the job times out, the pass ends, and nothing else would stop it
        gh.run_command(["sh", "-c", "echo $$ > %s; exec sleep 30" % pidfile], str(plain), dict(os.environ), 60)
        return done(r)
    controller(options(plain, repos, concurrency=1, repo_timeout_s=0.3, repo_attempts=1), Job(fn)).run()
    pid = int(pidfile.read_text().strip())
    deadline = time.monotonic() + 5
    alive = True
    while alive and time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
            time.sleep(0.05)
        except ProcessLookupError:
            alive = False
    assert not alive
    assert [e["count"] for e in events_of(plain) if e["event"] == "online.commands_killed"] == [1]


# ---- the queue --------------------------------------------------------------------------------------------------------

def test_the_queue_reopens_only_the_repositories_whose_last_error_starts_with_the_prefix(plain):
    clock = Clock()
    q = RepoQueue(plain / "queue.sqlite", max_attempts=1, clock=clock)
    q.enqueue_many([{"full_name": "o/%s" % n, "url": "https://example.invalid/o/%s" % n} for n in ("a", "b", "c")])
    for _ in range(3):
        leased = q.lease(1, "w", ttl=60)[0]
        error = {"o/a": "clone timeout: git clone exceeded 120s", "o/b": "clone git_failed: not found",
                 "o/c": "clone timeout: git fetch exceeded 120s"}[leased.full_name]
        assert q.fail(leased.id, "w", error) == "failed"
    assert q.reopen_failed(error_prefix="clone timeout:") == 2
    rows = {r.full_name: r for r in q.rows()}
    assert {n: (r.status, r.attempts) for n, r in rows.items()} == {
        "o/a": ("pending", 0), "o/b": ("failed", 1), "o/c": ("pending", 0)}
    assert q.reopen_failed() == 1 and q.stats()["failed"] == 0


def test_a_degraded_network_leases_small_repositories_first_and_the_others_when_none_is_ready(plain):
    q = RepoQueue(plain / "sized.sqlite", clock=Clock())
    sizes = {"o/unknown": 0, "o/large": 25000, "o/small": 300, "o/medium": 4000, "o/tiny": 80}
    q.enqueue_many([{"full_name": n, "url": "https://example.invalid/" + n, "size_kb": k} for n, k in sizes.items()])
    taken = [q.lease(1, "w", 60, prefer_max_size_kb=NH.DEGRADED_LEASE_MAX_KB)[0].full_name for _ in range(5)]
    assert taken == ["o/small", "o/tiny", "o/unknown", "o/large", "o/medium"]   # then the oldest, as before
    q2 = RepoQueue(plain / "plain.sqlite", clock=Clock())
    q2.enqueue_many([{"full_name": n, "url": "https://example.invalid/" + n, "size_kb": k} for n, k in sizes.items()])
    assert [q2.lease(1, "w", 60)[0].full_name for _ in range(2)] == ["o/unknown", "o/large"]   # no preference


def test_workers_prefer_small_repositories_once_the_network_is_degraded(plain, monkeypatch):
    from pyspector.online import controller as ctl

    asked = []
    original = ctl.RepoQueue.lease

    def recording(self, n, owner, ttl, **kw):
        asked.append(kw.get("prefer_max_size_kb"))
        return original(self, n, owner, ttl, **kw)
    monkeypatch.setattr(ctl.RepoQueue, "lease", recording)
    repos = make_repos(plain, 7)

    def fn(r, ctx):
        ctx.clone_health.record(timed_out=True)
        return done(r)
    controller(options(plain, repos, concurrency=1), Job(fn)).run()
    leases = [a for a in asked]
    assert leases[:5] == [None] * 5                           # healthy until the fifth clone timed out
    assert leases[5:] and set(leases[5:]) == {NH.DEGRADED_LEASE_MAX_KB}


# ---- what the summary and the dashboard say -----------------------------------------------------------------------------

def test_the_summary_says_whether_the_network_was_degraded():
    degraded = {"degraded": False, "episodes": 2, "degraded_s": 1500.0, "deferred": 37, "clones": 400, "timeouts": 61}
    assert resource_lines({"network": degraded}) == [
        "network: degraded 2 time(s), 25.0min in all; 37 clone timeout(s) retried later without spending an attempt "
        "(61 of 400 clones timed out)"]
    assert resource_lines({"network": {"episodes": 0, "clones": 900, "timeouts": 3}}) == [
        "network: never degraded (3 of 900 clones timed out)"]


def test_the_dashboard_names_a_degraded_network_as_the_bottleneck_until_it_heals():
    s = DashboardState()
    s.apply({"event": "run.start", "ts": 1.0, "run": "r"})
    s.apply({"event": "online.lanes", "ts": 2.0, "ai": 0, "deterministic": 16})
    s.apply({"event": "online.network", "ts": 10.0, "degraded": True, "timeouts": 12, "clones": 30,
             "window_s": 600.0, "retry_s": 900.0})
    assert s.bottleneck() == ("network: 12 of the 30 clones of the last 10 minutes ran out of time; timed-out "
                              "repositories are retried in 15 minutes without spending an attempt")
    assert any("network degraded: 12 of 30" in line for line in s.activity)
    s.apply({"event": "online.network", "ts": 20.0, "degraded": False, "timeouts": 0, "clones": 8,
             "window_s": 600.0, "retry_s": 900.0})
    assert not s.bottleneck().startswith("network") and any("network healthy again" in l for l in s.activity)


# ---- the controller ---------------------------------------------------------------------------------------------------

def test_every_job_of_a_pass_shares_one_verdict_and_the_pass_reports_it(plain):
    repos = make_repos(plain, 6)

    def fn(r, ctx):
        ctx.clone_health.record(timed_out=True)
        return done(r)
    job = Job(fn)
    summary = controller(options(plain, repos, concurrency=1), job).run()
    assert len({id(ctx.clone_health) for ctx in job.contexts}) == 1
    changes = [e for e in events_of(plain) if e["event"] == "online.network"]
    assert [(e["degraded"], e["timeouts"]) for e in changes] == [(True, 5)]
    assert summary.resources["network"]["episodes"] == 1 and summary.resources["network"]["clones"] == 6
    assert any(line.startswith("network: degraded 1 time(s)") for line in resource_lines(summary.resources))
    assert OnlineSummary.from_dict(summary.to_dict()).resources["network"]["timeouts"] == 6
