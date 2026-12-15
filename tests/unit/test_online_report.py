"""Result types, metrics math, summary rendering and per-repository result files of ``pyspector online``."""
import json
import math

import pytest

from pyspector.online import report
from pyspector.online.estimate import estimate
from pyspector.online.report import (Metrics, OnlineSummary, RepoResult, compute_metrics, metrics_from_events,
                                     per_hour, percentile, reason_code)


def result(repo="o/r", **kw):
    kw.setdefault("outcome", "done")
    return RepoResult(repo=repo, **kw)


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text,code", [
    ("start-failed: container exited with 1", "start-failed"),
    ("health-timeout", "health-timeout"),
    ("the verification phase budget (900s) was exhausted before this finding", "the verification phase budget"),
    ("needs-external-database", "needs-external-database"),
    ("", "unknown"), (None, "unknown"), ("  ", "unknown"),
    ("timeout after 120 seconds on port 8123", "timeout after N seconds on port N"),
])
def test_reason_code(text, code):
    assert reason_code(text) == code


def test_startup_reason_classification():
    assert report.is_startup_reason("build-failed: pip exploded")
    assert report.is_startup_reason("health-timeout: no answer")
    assert report.is_startup_reason("docker-unavailable: nope")
    assert not report.is_startup_reason("needs-external-database")      # a documented limitation, not a failure
    assert not report.is_startup_reason("no-route")


def test_percentile_and_per_hour():
    assert percentile([], 0.5) is None
    assert percentile([4.0], 0.95) == 4.0
    assert percentile([1, 2, 3, 4, 5], 0.5) == 3.0
    assert percentile([1, 2, 3, 4], 0.5) == 2.5
    assert percentile([0, 10], 0.95) == pytest.approx(9.5)
    assert percentile([1, float("nan"), 3, True], 0.5) == 2.0          # non-finite / bool samples are ignored
    assert per_hour(5, 1800) == 10.0
    assert per_hour(5, 0) == 0.0 and per_hour(5, -3) == 0.0 and per_hour(5, float("inf")) == 0.0


# --------------------------------------------------------------------------------------------
# RepoResult
# --------------------------------------------------------------------------------------------

def test_repo_result_roundtrip_is_tolerant():
    r = result(verified=2, fixes_proven=1, time_to_proof_s=[1.5, 2.5], inconclusive_reasons={"start-failed": 1},
               verification_outcomes={"verified": 2, "inconclusive": 1}, docker_s=30.0, shape="shape-abc")
    again = RepoResult.from_dict(r.to_dict())
    assert again == r
    # unknown keys are ignored, missing keys defaulted, a bogus outcome degrades to failed, junk numbers to 0
    loose = RepoResult.from_dict({"repo": "x/y", "outcome": "weird", "duration_s": "n/a", "mystery": 1,
                                  "verified": "3", "timings": "bad", "time_to_fix_s": "bad"})
    assert loose.outcome == "failed" and loose.duration_s == 0.0 and loose.verified == 3
    assert loose.timings == {} and loose.time_to_fix_s == [] and loose.repo == "x/y"
    with pytest.raises(ValueError):
        RepoResult(repo="x/y", outcome="weird")
    assert json.dumps(r.to_dict(), sort_keys=True)                       # JSON-safe


def test_repo_result_derived_properties():
    assert result().processed and not result().failed
    assert result(outcome="failed").failed and result(outcome="timeout").failed
    assert not result(outcome="skipped").processed and not result(outcome="skipped").failed
    assert not result(outcome="stopped").failed
    assert result(verification_outcomes={"inconclusive": 3}).inconclusive == 3


def test_repo_end_event_fields_feed_the_estimator():
    rs = [result("o/%d" % i, duration_s=60.0 * (i + 1), docker_s=30.0 * (i + 1)) for i in range(4)]
    history = [dict(event="repo.end", **r.to_event_fields()) for r in rs]
    est = estimate({"limit": 8, "concurrency": 2}, {"remaining": 8}, history)
    assert est.source == "history" and est.samples == 4
    assert est.per_repo_minutes_mean == pytest.approx(2.5)               # (1+2+3+4)/4 minutes
    for key in ("repo", "outcome", "duration_s", "docker_s", "verified", "fixed"):
        assert key in history[0]


def test_result_files_roundtrip_and_iteration(tmp_path):
    for name, verified in (("b/two", 2), ("a/one", 1)):
        d = tmp_path / "runs" / report.RepoResult(repo=name).repo.replace("/", "__")
        d.mkdir(parents=True)
        report.write_repo_result(d, result(name, verified=verified))
    (tmp_path / "runs" / "broken").mkdir()
    (tmp_path / "runs" / "broken" / "result.json").write_text("{not json")
    (tmp_path / "runs" / "stray.txt").write_text("x")
    got = list(report.iter_repo_results(tmp_path))
    assert [r.repo for r in got] == ["a/one", "b/two"] and [r.verified for r in got] == [1, 2]
    assert report.read_repo_result(tmp_path / "runs" / "a__one").verified == 1
    assert report.read_repo_result(tmp_path / "runs" / "nothing") is None
    assert list(report.iter_repo_results(tmp_path / "missing")) == []


# --------------------------------------------------------------------------------------------
# metrics
# --------------------------------------------------------------------------------------------

def test_compute_metrics_counts_rates_and_percentiles():
    rs = [
        result("o/a", verified=3, fixes_proven=2, fixes_attempted=3, findings=10, causal=6, duration_s=100.0,
               docker_s=60.0, time_to_proof_s=[10.0, 20.0, 30.0], time_to_fix_s=[40.0, 50.0],
               verification_outcomes={"verified": 3, "inconclusive": 2},
               inconclusive_reasons={"start-failed": 1, "health-timeout": 1}, startup_failures=2),
        result("o/b", verified=1, fixes_proven=0, fixes_attempted=1, findings=4, causal=2, duration_s=300.0,
               docker_s=120.0, time_to_proof_s=[100.0], verification_outcomes={"verified": 1},
               inconclusive_reasons={"start-failed": 2}, startup_failures=2),
        result("o/c", outcome="failed", duration_s=50.0),
        result("o/d", outcome="timeout", duration_s=900.0),
        result("o/e", outcome="skipped", duration_s=0.0),
        result("o/f", outcome="stopped", duration_s=5.0),
    ]
    m = compute_metrics(rs, 7200.0)
    assert (m.repos_total, m.repos_processed, m.repos_failed, m.repos_skipped, m.repos_stopped) == (6, 2, 2, 1, 1)
    assert (m.findings, m.causal, m.verified, m.fixes_proven, m.fixes_attempted) == (14, 8, 4, 2, 4)
    assert m.inconclusive == 2 and m.startup_failures == 4
    assert m.inconclusive_reasons == {"start-failed": 3, "health-timeout": 1}
    assert m.docker_minutes == pytest.approx(3.0)
    assert m.verified_per_hour == pytest.approx(2.0) and m.proven_fixes_per_hour == pytest.approx(1.0)
    assert m.time_to_proof_p50_s == pytest.approx(25.0)                  # median of 10,20,30,100
    assert m.time_to_proof_p95_s == pytest.approx(89.5)                  # 30 + 0.85 * (100 - 30)
    assert m.time_to_fix_p50_s == pytest.approx(45.0)
    # durations: skipped excluded; sorted 5, 50, 100, 300, 900
    assert m.repo_duration_p50_s == pytest.approx(100.0)
    assert m.job_seconds == pytest.approx(1355.0)
    assert Metrics.from_dict(m.to_dict()).repos_total == 6


def test_compute_metrics_empty_and_zero_wall_clock_never_divides():
    m = compute_metrics([], 0.0)
    assert m.verified_per_hour == 0.0 and m.time_to_proof_p50_s is None and m.repo_duration_p95_s is None
    m = compute_metrics([result(verified=5)], 0.0)
    assert m.verified_per_hour == 0.0 and m.verified == 5
    assert m.to_dict()["time_to_proof_p50_s"] is None


def test_p95_interpolates_between_the_two_largest():
    m = compute_metrics([result(time_to_proof_s=[float(i) for i in range(1, 21)])], 3600.0)
    # 20 samples: position 0.95 * 19 = 18.05 -> between 19 and 20
    assert m.time_to_proof_p95_s == pytest.approx(19.05)


def test_metrics_from_events_matches_metrics_from_results():
    rs = [result("o/a", verified=2, fixes_proven=1, fixes_attempted=1, findings=5, causal=3, duration_s=60.0,
                 docker_s=30.0, time_to_proof_s=[5.0], time_to_fix_s=[9.0], startup_failures=1,
                 verification_outcomes={"inconclusive": 1}, inconclusive_reasons={"start-failed": 1}),
          result("o/b", outcome="failed", duration_s=10.0)]
    events = [{"event": "run.start", "ts": 1000.0}]
    events += [dict(event="repo.end", ts=1100.0 + i, **r.to_event_fields()) for i, r in enumerate(rs)]
    events += [{"event": "run.end", "ts": 4600.0}, "garbage", {"event": "repo.end", "outcome": "done"}]
    m = metrics_from_events(events)
    ref = compute_metrics(rs + [result("", duration_s=0.0)], 3600.0)
    assert m.wall_s == pytest.approx(3600.0)
    assert (m.verified, m.fixes_proven, m.startup_failures, m.repos_failed) == (2, 1, 1, 1)
    assert m.inconclusive_reasons == {"start-failed": 1} and m.docker_minutes == pytest.approx(0.5)
    assert m.verified_per_hour == pytest.approx(ref.verified_per_hour) and m.time_to_proof_p50_s == 5.0
    assert metrics_from_events(events, wall_s=1800.0).verified_per_hour == pytest.approx(4.0)
    assert metrics_from_events([]).repos_total == 0


# --------------------------------------------------------------------------------------------
# summary
# --------------------------------------------------------------------------------------------

def test_summary_roundtrip_and_text():
    m = compute_metrics([result(verified=2, fixes_proven=1, fixes_attempted=2, findings=4, causal=3, duration_s=90.0,
                                docker_s=120.0, time_to_proof_s=[12.0], time_to_fix_s=[30.0],
                                verification_outcomes={"inconclusive": 1},
                                inconclusive_reasons={"health-timeout": 1}, startup_failures=1)], 3600.0)
    s = OnlineSummary(run_id="r1", status="stopped", stop_reason="stop flag", wall_s=3600.0, resumed=True,
                      counts={"discovered": 3, "enqueued": 2}, queue={"pending": 1, "done": 1}, metrics=m,
                      repos=[{"repo": "o/r", "outcome": "done"}],
                      evolution={"enabled": True, "staged": 2, "promoted": 2, "corpus": "/c"},
                      notes=["a note"], config={"limit": 3})
    data = json.loads(s.to_json())
    assert data["summary_version"] == 1 and data["status"] == "stopped" and data["metrics"]["verified"] == 2
    again = OnlineSummary.from_dict(data)
    assert again.to_dict() == s.to_dict()
    text = s.render()
    for needle in ("stopped (stop flag)", "(resumed)", "verified 2", "fixes proven 1 of 2", "startup failures: 1",
                   "health-timeout x1", "verified findings/hour: 2.00", "Docker time: 2.0 min", "note: a note",
                   "2 candidate(s) staged"):
        assert needle in text, needle
    off = OnlineSummary(evolution={"enabled": False, "reason": "--no-evolve"}).render()
    assert "evolution: disabled (--no-evolve)" in off
    pushed = OnlineSummary(evolution={"enabled": True, "publish": {"pushed": True, "commit_sha": "a" * 40}}).render()
    assert "pushed aaaaaaaaaaaa" in pushed


def test_the_summary_tells_what_the_verification_governor_and_the_disk_floor_did():
    s = OnlineSummary(run_id="r1", resources={
        "verification_slots": {"ceiling": 10, "final": 4, "min": 3, "max": 10, "governed": True, "manual": False,
                               "changes": {"io": 7, "headroom": 1}, "last_reason": "io pressure 27%"},
        "disk_floor": {"floor_gib": 60.0, "engaged": 2, "below_s": 420.0, "jobs_waited": 5, "lowest_free_gib": 57.3},
        "build_cache": {"total_gib": 61.8, "reclaimable_gib": 59.86}})
    assert OnlineSummary.from_dict(json.loads(s.to_json())).to_dict() == s.to_dict()
    text = s.render()
    assert ("verification slots: 3-10 of 10, 4 at the end (governed by pressure stall information; 8 change(s): "
            "headroom 1, io 7; last: io pressure 27%)") in text
    assert "disk floor 60 GiB: held new work 2 time(s), 7.0min in all, 5 job(s) waited; lowest 57.3 GiB free" in text
    assert "BuildKit cache: 61.8 GiB (59.9 GiB reclaimable); measured only, never pruned" in text
    fixed = OnlineSummary(resources={
        "verification_slots": {"ceiling": 4, "final": 4, "min": 4, "max": 4, "governed": False, "changes": {}},
        "disk_floor": {"floor_gib": 10.0, "engaged": 0, "lowest_free_gib": 151.2}}).render()
    assert "verification slots: 4 of 4, 4 at the end (fixed: no pressure stall information)" in fixed
    assert "disk floor 10 GiB: never reached (lowest 151.2 GiB free)" in fixed
    assert "verification slots" not in OnlineSummary().render()          # older summaries hold no resources


def test_the_summary_shows_the_deliveries_and_why_satori_refused_the_account():
    s = OnlineSummary(delivery={
        "satori": {"synced": 2, "resumed": 1, "failed": 1, "skipped": 3, "gave_up": 0, "pending": 4,
                   "account_refused": "satori local --sync failed: HTTP 403: PRO plan or better is required"},
        "peer_review_retries": {"deferred": 1, "approved": 1, "reviewed": 0, "failed": 0, "gave_up": 0,
                                "obsolete": 0, "pending": 0}})
    assert OnlineSummary.from_dict(json.loads(s.to_json())).to_dict() == s.to_dict()
    text = s.render()
    for needle in ("satori: 2 synced (1 resumed), 1 failed, 3 skipped, 0 given up; 4 pending",
                   "the account was refused (satori local --sync failed: HTTP 403", "no further sync was attempted",
                   "peer-review retries: 1 deferred, 1 approved"):
        assert needle in text, needle
    assert "satori:" not in OnlineSummary().render()


def test_format_duration():
    assert report.format_duration(None) == "n/a"
    assert report.format_duration(12.34) == "12.3s"
    assert report.format_duration(600) == "10.0min"
    assert report.format_duration(7200) == "2.00h"
    assert math.isfinite(report.compute_metrics([], 5.0).wall_s)
