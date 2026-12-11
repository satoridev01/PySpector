from __future__ import annotations

import subprocess
import sys
import textwrap
import threading
from pathlib import Path

import pytest

from pyspector.online.queue import RepoQueue, backoff_seconds


class Clock:
    def __init__(self, t: float = 1000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def cand(name: str, rev: str = "", **kw):
    d = {"full_name": name, "url": "https://github.com/%s.git" % name, "revision": rev, "language": "Python",
         "stars": 5, "size_kb": 10, "pushed_at": "2026-01-01T00:00:00Z"}
    d.update(kw)
    return d


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def q(tmp_path, clock):
    queue = RepoQueue(tmp_path / "q.sqlite", clock=clock, max_attempts=3, backoff_base=10, backoff_cap=100)
    yield queue
    queue.close()


def test_enqueue_idempotent_and_revisions(q):
    assert q.enqueue(cand("a/b")) is True
    assert q.enqueue(cand("a/b")) is False
    assert q.enqueue(cand("a/b", "abc1234")) is True  # different pin = different row
    assert q.enqueue_many([cand("a/b"), cand("c/d"), cand("c/d")]) == 1
    assert q.stats()["total"] == 3
    with pytest.raises(ValueError):
        q.enqueue({"url": "x"})


def test_enqueue_accepts_objects(q):
    class C:
        full_name, url, revision, language, stars, size_kb, pushed_at, shape_hint = "o/r", "u", None, "Python", None, None, None, "flask"

    assert q.enqueue(C())
    row = q.find("o/r")
    assert row.stars is None and row.shape_hint == "flask" and row.revision == ""


def test_lease_complete_flow_and_fields(q, clock):
    q.enqueue_many([cand("a/1"), cand("a/2"), cand("a/3")])
    got = q.lease(2, "w1", ttl=60)
    assert [r.full_name for r in got] == ["a/1", "a/2"]
    assert all(r.status == "leased" and r.lease_owner == "w1" and r.attempts == 1 and r.lease_until == 1060 for r in got)
    assert q.lease(5, "w2", 60)[0].full_name == "a/3"
    assert q.lease(5, "w2", 60) == []
    assert q.lease(0, "w2", 60) == []
    assert q.mark_running(got[0].id, "w1")
    assert q.complete(got[0].id, "w1", result_path="/r/1", resolved_revision="deadbeef", shape_hint="flask")
    row = q.get(got[0].id)
    assert row.status == "done" and row.result_path == "/r/1" and row.resolved_revision == "deadbeef"
    assert row.lease_owner is None and row.last_error is None
    assert q.skip(got[1].id, "w1", "oversized")
    assert q.get(got[1].id).status == "skipped" and q.get(got[1].id).last_error == "oversized"
    s = q.stats()
    assert (s["done"], s["skipped"], s["leased"], s["remaining"]) == (1, 1, 1, 1)


def test_owner_checks(q):
    q.enqueue(cand("a/1"))
    r = q.lease(1, "w1", 60)[0]
    assert not q.complete(r.id, "other")
    assert not q.heartbeat(r.id, "other", 10)
    assert q.fail(r.id, "other", "x") is None
    assert not q.mark_running(r.id, "other")
    assert q.complete(r.id, "w1")
    assert not q.complete(r.id, "w1")  # already done
    assert not q.heartbeat(r.id, "w1", 10)
    assert not q.complete(9999, "w1")


def test_lease_expiry_requeues_with_backoff(q, clock):
    q.enqueue(cand("a/1"))
    r = q.lease(1, "w1", ttl=30)[0]
    clock.t += 29
    assert q.requeue_expired() == 0
    assert q.heartbeat(r.id, "w1", 30)
    clock.t += 31  # expired
    assert q.requeue_expired() == 1
    row = q.get(r.id)
    assert row.status == "pending" and row.last_error == "lease expired" and row.lease_owner is None
    assert q.lease(1, "w2", 30) == []  # backoff not elapsed (10s)
    assert q.next_ready_in() == 10
    clock.t += 10
    again = q.lease(1, "w2", 30)
    assert again and again[0].attempts == 2 and again[0].lease_owner == "w2"
    # the old owner lost its lease
    assert not q.complete(r.id, "w1")
    assert q.complete(r.id, "w2")


def test_lease_requeues_expired_inline(q, clock):
    q.enqueue(cand("a/1"))
    q.lease(1, "w1", ttl=5)
    clock.t += 100
    assert q.lease(1, "w2", ttl=5) == []  # expired lease requeued inline, but still in backoff
    assert q.find("a/1").status == "pending"
    clock.t += 10
    got = q.lease(1, "w2", ttl=5)
    assert len(got) == 1 and got[0].attempts == 2


def test_retry_limit_and_backoff_schedule(q, clock):
    q.enqueue(cand("a/1"))
    statuses = []
    for attempt in range(1, 4):
        clock.t += 1000
        r = q.lease(1, "w", 60)[0]
        assert r.attempts == attempt
        statuses.append(q.fail(r.id, "w", "boom %d" % attempt))
    assert statuses == ["pending", "pending", "failed"]
    row = q.find("a/1")
    assert row.status == "failed" and row.last_error == "boom 3"
    assert q.lease(1, "w", 60) == []
    assert q.reopen_failed() == 1
    r = q.lease(1, "w", 60)[0]
    assert r.attempts == 1


def test_a_deferred_repository_waits_for_the_reset_without_spending_its_attempt(q, clock):
    q.enqueue(cand("a/1"))
    r = q.lease(1, "w", 60)[0]
    assert r.attempts == 1
    assert q.defer(r.id, "w", "GitHub's API budget is spent", until=clock.t + 1500) is True
    row = q.get(r.id)
    assert (row.status, row.attempts, row.next_attempt_at) == ("pending", 0, clock.t + 1500)
    assert row.last_error == "GitHub's API budget is spent"
    assert q.lease(1, "w", 60) == []                                  # not before the reset
    assert q.defer(r.id, "w", "x", until=clock.t) is False            # no longer leased


def test_fail_nonretryable_and_backoff_values(q, clock):
    q.enqueue(cand("a/1"))
    r = q.lease(1, "w", 60)[0]
    assert q.fail(r.id, "w", "fatal", retryable=False) == "failed"
    assert [backoff_seconds(n, 10, 100) for n in (0, 1, 2, 3, 4, 5, 9)] == [0, 10, 20, 40, 80, 100, 100]
    q.enqueue(cand("a/2"))
    r = q.lease(1, "w", 60)[0]
    assert q.fail(r.id, "w", "x") == "pending"
    assert q.get(r.id).next_attempt_at == clock.t + 10


def test_expiry_out_of_attempts_fails(tmp_path, clock):
    q = RepoQueue(tmp_path / "q.sqlite", clock=clock, max_attempts=1)
    q.enqueue(cand("a/1"))
    q.lease(1, "w", 5)
    clock.t += 10
    assert q.requeue_expired() == 1
    row = q.find("a/1")
    assert row.status == "failed" and "attempt limit" in row.last_error
    q.close()


def test_resume_recovers_crashed_and_skips_done(tmp_path, clock):
    path = tmp_path / "q.sqlite"
    q1 = RepoQueue(path, clock=clock)
    q1.enqueue_many([cand("a/done"), cand("a/crash"), cand("a/running"), cand("a/pending")])
    a, b, c = q1.lease(3, "old", ttl=3600)
    q1.complete(a.id, "old")
    q1.mark_running(c.id, "old")
    q1.close()  # process "crashes": leases still outstanding and unexpired
    q2 = RepoQueue(path, clock=clock)
    assert q2.recover_inflight() == 2
    # discovery runs again on resume: nothing is duplicated, finished repos stay finished
    assert q2.enqueue_many([cand("a/done"), cand("a/crash"), cand("a/running"), cand("a/pending"), cand("a/new")]) == 1
    got = q2.lease(10, "new", 60)
    assert sorted(r.full_name for r in got) == ["a/crash", "a/new", "a/pending", "a/running"]
    assert q2.find("a/done").status == "done"
    crashed = [r for r in got if r.full_name == "a/crash"][0]
    assert crashed.attempts == 2
    q2.close()


def test_recover_inflight_respects_attempt_limit(tmp_path, clock):
    q = RepoQueue(tmp_path / "q.sqlite", clock=clock, max_attempts=1)
    q.enqueue(cand("a/1"))
    q.lease(1, "w", 3600)
    assert q.recover_inflight() == 1
    assert q.find("a/1").status == "failed"
    q.close()


def test_heartbeat_many_reports_lost(q, clock):
    q.enqueue_many([cand("a/1"), cand("a/2")])
    r1, r2 = q.lease(2, "w", 5)
    q.complete(r2.id, "w")
    assert q.heartbeat_many([r1.id, r2.id], "w", 50) == [r2.id]
    assert q.get(r1.id).lease_until == clock.t + 50


def test_stats_retrying_and_finished(q):
    assert q.is_finished() and q.next_ready_in() is None
    q.enqueue_many([cand("a/1"), cand("a/2")])
    r = q.lease(1, "w", 60)[0]
    q.fail(r.id, "w", "x")
    s = q.stats()
    assert s["retrying"] == 1 and s["pending"] == 2 and s["total"] == 2 and not q.is_finished()
    assert [x.full_name for x in q.rows("pending")] == ["a/1", "a/2"]


def test_thread_safe_exclusive_leasing(tmp_path):
    q = RepoQueue(tmp_path / "q.sqlite")
    n = 120
    q.enqueue_many([cand("o/r%03d" % i) for i in range(n)])
    taken, errors = [], []
    lock = threading.Lock()

    def worker(i):
        try:
            while True:
                rows = q.lease(3, "t%d" % i, 60)
                if not rows:
                    return
                for r in rows:
                    assert q.complete(r.id, "t%d" % i)
                with lock:
                    taken.extend(r.id for r in rows)
        except Exception as err:  # pragma: no cover - failure path
            errors.append(err)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    [t.start() for t in threads]
    [t.join(60) for t in threads]
    assert not errors
    assert len(taken) == n and len(set(taken)) == n
    assert q.stats()["done"] == n
    q.close()


WORKER = textwrap.dedent("""
    import sys
    from pyspector.online.queue import RepoQueue
    q = RepoQueue(sys.argv[1])
    me = sys.argv[2]
    while True:
        rows = q.lease(2, me, 60)
        if not rows:
            break
        for r in rows:
            assert q.complete(r.id, me, result_path=me)
    print("finished")
""")


def test_multiprocess_exclusive_leasing(tmp_path):
    path = tmp_path / "q.sqlite"
    q = RepoQueue(path)
    n = 80
    q.enqueue_many([cand("o/r%03d" % i) for i in range(n)])
    procs = [subprocess.Popen([sys.executable, "-c", WORKER, str(path), "p%d" % i], stdout=subprocess.PIPE, text=True)
             for i in range(4)]
    outs = [p.communicate(timeout=120)[0] for p in procs]
    assert all("finished" in o for o in outs) and all(p.returncode == 0 for p in procs)
    rows = q.rows()
    assert len(rows) == n and all(r.status == "done" and r.attempts == 1 for r in rows)
    owners = {r.result_path for r in rows}
    assert owners <= {"p0", "p1", "p2", "p3"} and len(owners) >= 1
    q.close()


def test_concurrent_enqueue_idempotent(tmp_path):
    q = RepoQueue(tmp_path / "q.sqlite")
    names = [cand("o/r%02d" % i) for i in range(30)]
    inserted = []

    def go():
        inserted.append(q.enqueue_many(names))

    ts = [threading.Thread(target=go) for _ in range(6)]
    [t.start() for t in ts]
    [t.join(30) for t in ts]
    assert sum(inserted) == 30 and q.stats()["total"] == 30
    q.close()


def test_reopen_persists_across_instances(tmp_path):
    path = tmp_path / "q.sqlite"
    with RepoQueue(path) as q:
        q.enqueue(cand("a/1"))
    with RepoQueue(path) as q2:
        assert q2.find("a/1") is not None
    with pytest.raises(ValueError):
        RepoQueue(path, max_attempts=0)
