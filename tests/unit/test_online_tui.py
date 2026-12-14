"""The ``pyspector online`` dashboard: the event-derived model, the incremental event reader, the live controls the
controller honours (``control.json`` job limit, stop flag, ``online.status``), and the Textual app driven headless."""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

import pytest

from pyspector.online import tui
from pyspector.online.tui import DashboardState, EventTail, LaneStats, request_stop, write_control
from test_online_controller import Job, controller, done, events_of, make_repos, options


def ev(kind, ts, **fields):
    return {"event": kind, "ts": ts, **fields}


RUN = [
    ev("run.start", 1000.0, run="r1", runtime="docker", concurrency=11, run_minutes=60),
    ev("discover.end", 1010.0, discovered=40, enqueued=40),
    ev("online.lanes", 1010.0, ai=2, deterministic=9),
    ev("repo.start", 1011.0, repo="o/a", lane="ai"),
    ev("repo.end", 1100.0, repo="o/a", lane="ai", outcome="done", findings=5, causal=2, verified=1, fixed=1,
       docker_s=120.0, inconclusive_reasons={}, peer_review={"publish_fixed": 1}, satori=True),
    ev("repo.end", 1200.0, repo="o/b", lane="deterministic", outcome="done", findings=9, causal=4, verified=0,
       fixed=0, docker_s=300.0, inconclusive_reasons={"dependency-install-failed": 3, "start-failed": 1},
       peer_review={}, satori=None),
    ev("repo.end", 1250.0, repo="o/c", lane="deterministic", outcome="failed", reason="clone timeout",
       docker_s=0.0),
    ev("online.status", 1300.0, slots={"limit": 11, "size": 11, "in_use": 11},
       verification_slots={"limit": 5, "size": 5, "in_use": 5},
       queue={"remaining": 20, "pending": 9, "done": 3, "failed": 1, "total": 40},
       active=[{"repo": "o/d", "lane": "ai", "phase": "verify + fix", "elapsed_s": 75.0},
               {"repo": "o/e", "lane": "deterministic", "phase": "clone", "elapsed_s": 5.0}] +
              [{"repo": "o/x%d" % i, "lane": "deterministic", "phase": "scan", "elapsed_s": 1.0} for i in range(9)]),
]


def test_the_model_derives_lanes_totals_reasons_and_the_bottleneck():
    s = DashboardState()
    for e in RUN:
        s.apply(e)
    assert s.run_id == "r1" and s.phase == "running" and s.lanes_size == {"ai": 2, "deterministic": 9}
    assert s.lane_rows() == [["ai", "2", "1", "0", "2", "1", "1", "2"],
                             ["deterministic", "9", "2", "1", "4", "0", "0", "5"]]
    t = s.totals()
    assert (t.repos, t.causal, t.verified, t.fixed) == (3, 6, 1, 1)
    assert s.reviews == {"publish_fixed": 1} and s.synced == 1
    lines = s.improvement_lines()
    assert lines[0] == "inconclusive findings: 4 (dependency-install-failed 3, start-failed 1)"
    assert lines[1] == "Docker: 7 min, 7.0 min per verified issue"
    assert "every slot is busy and 9 repositories wait" in s.bottleneck()
    assert s.active_rows()[0] == ["o/d", "ai", "verify + fix", "1:15"]
    assert "jobs 11/11 (max 11) · verify 5/5" in s.header(now=1300.0)
    assert "budget 55:00 left" in s.header(now=1300.0)
    assert s.rate(now=1100.0) == "warming up" and s.rate(now=4600.0) == "1.0 verified/h, 1.0 fixed/h"
    assert "fixes: 1 peer-approved of 1 verified (100%; goal 80%)" in lines
    assert any(line.startswith("✓ o/a: 1 verified") for line in s.activity)
    assert any(line.startswith("✗ o/c failed: clone timeout") for line in s.activity)
    s.apply(ev("online.slots", 1301.0, limit=7, size=11, requested="governor"))
    assert s.lane_rows()[1][1] == "5"
    s.apply(ev("run.end", 4600.0, status="stopped", stop_reason="run budget (--run-minutes)"))
    assert s.phase == "ended" and "ended: stopped (run budget" in s.header() and s.elapsed() == 3600.0
    assert s.active == [] and s.active_rows() == []
    assert s.slots["in_use"] == 0 and s.verification_slots["in_use"] == 0


def test_fix_goal_uses_peer_approved_fixes_not_engine_proofs():
    s = DashboardState()
    s.apply(ev("run.start", 1.0, run="r"))
    s.apply(ev("repo.end", 10.0, repo="o/r", lane="deterministic", outcome="done", verified=3, fixed=3,
               peer_review={"publish_fixed": 1, "retry_fix": 2}))
    line = next(line for line in s.improvement_lines() if line.startswith("fixes:"))
    assert line == ("fixes: 1 peer-approved of 3 verified (33%; goal 80%); "
                    "2 engine-proven rejected by review")


def test_the_bottleneck_reads_discovery_draining_and_backoff():
    s = DashboardState()
    s.apply(ev("run.start", 1.0, run="r"))
    assert s.bottleneck().startswith("discovery")
    s.apply(ev("online.lanes", 2.0, ai=1, deterministic=1))
    s.apply(ev("online.status", 3.0, slots={"limit": 2, "size": 2, "in_use": 1}, queue={"remaining": 1},
               active=[{"repo": "x", "lane": "ai", "phase": "scan", "elapsed_s": 1}]))
    assert s.bottleneck().startswith("draining")
    s.apply(ev("online.status", 4.0, slots={"limit": 2, "size": 2, "in_use": 0}, queue={"remaining": 3}, active=[]))
    assert s.bottleneck().startswith("leasing")


def test_the_model_shows_a_budget_stop_as_a_drain():
    s = DashboardState()
    s.apply(ev("run.start", 1.0, run="r"))
    s.apply(ev("online.lanes", 2.0, ai=1, deterministic=1))
    s.apply(ev("online.status", 3.0, slots={"limit": 2, "size": 2, "in_use": 1},
               queue={"remaining": 100}, active=[{"repo": "x", "lane": "ai", "phase": "fix",
                                                    "elapsed_s": 1}]))
    s.apply(ev("run.stop_requested", 4.0, reason="run budget (--run-minutes)"))
    assert s.stop_requested and s.stop_reason == "run budget (--run-minutes)"
    assert "stopping (draining)" in s.header(now=4.0)
    assert s.bottleneck() == "draining: 1 job(s) finishing; no new repositories start"
    assert s.activity[-1] == "stopping safely: run budget (--run-minutes)"


def test_a_resumed_pass_does_not_mix_the_previous_pass_into_the_dashboard():
    s = DashboardState()
    s.apply(ev("run.start", 1.0, run="old", runtime="docker", concurrency=2))
    s.apply(ev("repo.end", 2.0, repo="o/old", lane="deterministic", outcome="stopped", reason="hard stop",
               findings=8, causal=3, verified=1, fixed=1, docker_s=60,
               peer_review={"publish_fixed": 1}, satori=True))
    s.apply(ev("run.stop_requested", 3.0, reason="signal SIGINT"))
    s.apply(ev("run.end", 4.0, status="stopped", stop_reason="signal SIGINT"))

    s.apply(ev("run.start", 10.0, run="resumed", runtime="docker", concurrency=4))

    assert s.run_id == "resumed" and s.phase == "discovering"
    assert not s.stop_requested and s.stop_reason == "" and s.end_status == ""
    assert s.totals() == LaneStats()
    assert not s.outcomes and not s.reviews and not s.inconclusive and s.synced == 0
    assert list(s.activity) == ["run resumed started (docker, concurrency 4)"]
    assert "stopping" not in s.header(now=11.0)


def test_the_tail_reads_only_complete_new_lines_and_survives_a_replaced_file(tmp_path: Path):
    path = tmp_path / "events.jsonl"
    tail = EventTail(path)
    assert tail.read() == []                                    # not created yet
    path.write_text('{"event": "a"}\n{"event": "b"')
    assert [e["event"] for e in tail.read()] == ["a"]
    with path.open("a") as fh:
        fh.write('}\nnot json\n{"event": "c"}\n')
    assert [e["event"] for e in tail.read()] == ["b", "c"]
    path.write_text('{"event": "d"}\n')                         # replaced by a new run
    assert [e["event"] for e in tail.read()] == ["d"]


def test_the_controller_honours_the_job_limit_and_reports_live_status(tmp_path_factory, monkeypatch):
    root = tmp_path_factory.mktemp("tuictl")
    repos = make_repos(root, 6)
    monkeypatch.setattr("pyspector.online.controller.STATUS_INTERVAL_S", 0.2)
    opts = options(root, repos, concurrency=3)
    (root / "state").mkdir(parents=True, exist_ok=True)
    write_control(root / "state", 1, 7)                         # one job at a time, from the start
    job = Job(delay=0.6)
    controller(opts, job).run()
    assert job.max_running == 1 and len(job.calls) == 6
    kinds = [e["event"] for e in events_of(root)]
    slots = [e for e in events_of(root) if e["event"] == "online.slots"]
    assert slots and slots[0]["limit"] == 1 and slots[0]["size"] == 3 and slots[0]["id"] == 7
    status = [e for e in events_of(root) if e["event"] == "online.status"]
    assert status and status[-1]["slots"]["size"] == 3 and "remaining" in status[-1]["queue"]
    assert any(a["lane"] and a["phase"] for e in status for a in e["active"])
    ends = [e for e in events_of(root) if e["event"] == "repo.end"]
    assert all("lane" in e and "peer_review" in e for e in ends)
    assert kinds.index("online.lanes") < kinds.index("online.slots")


def test_the_stop_flag_written_by_the_dashboard_drains_the_run(tmp_path_factory):
    root = tmp_path_factory.mktemp("tuistop")
    repos = make_repos(root, 6)
    opts = options(root, repos, concurrency=1)

    def first_then_stop(row, ctx):
        request_stop(root / "state")
        return done(row)

    summary = controller(opts, Job(fn=first_then_stop)).run()
    assert summary.status == "stopped" and summary.stop_reason == "stop flag"
    assert len(summary.repos) < 6


def test_the_dashboard_app_renders_a_watched_run_and_writes_controls(tmp_path: Path):
    pytest.importorskip("textual")
    state = tmp_path / "state"
    state.mkdir()
    (state / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in RUN))
    app = tui._build_app(state, None, watch=True)

    async def drive() -> None:
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause(1.2)
            header = str(app.query_one("#header").render())
            assert "run r1" in header and "jobs 11/11" in header
            lanes = app.query_one("#lanes")
            assert lanes.row_count == 2
            await pilot.press("minus")
            await pilot.pause(0.2)
            assert json.loads((state / "control.json").read_text())["slots"] == 10
            await pilot.press("a")
            await pilot.pause(0.2)
            assert json.loads((state / "control.json").read_text())["slots"] is None
            await pilot.press("h")
            assert app.query_one("#help").display
            await pilot.press("s")
            assert (state / "stop.flag").exists()
            await pilot.press("q")

    asyncio.run(drive())


def test_the_dashboard_starts_the_controller_reads_its_output_and_sees_it_end(tmp_path: Path):
    pytest.importorskip("textual")
    import sys

    state = tmp_path / "state"
    state.mkdir()
    script = (
        "import json, sys, time\n"
        "p = sys.argv[1] + '/events.jsonl'\n"
        "print('discovering repositories', flush=True)\n"
        "with open(p, 'a') as fh:\n"
        "    fh.write(json.dumps({'event': 'run.start', 'ts': time.time(), 'run': 'child'}) + '\\n')\n"
        "    fh.write(json.dumps({'event': 'run.end', 'ts': time.time(), 'status': 'finished'}) + '\\n')\n"
        "print('pass finished', flush=True)\n"
    )
    app = tui._build_app(state, [sys.executable, "-c", script, str(state)], watch=False)

    async def drive() -> None:
        async with app.run_test(size=(140, 45)) as pilot:
            for _ in range(40):
                await pilot.pause(0.25)
                if app.child_exit is not None and app.state.phase == "ended":
                    break
            assert app.child_exit == 0 and app.state.run_id == "child"
            assert "discovering repositories" in app.state.activity and "pass finished" in app.state.activity
            assert "ended: finished" in app.state.header()
            await pilot.press("q")                                   # the run has ended: q closes the view

    asyncio.run(drive())


def _corpus(root: Path, recipes) -> Path:
    for kind, cls, rid, maturity in recipes:
        path = root / ("%s-recipes" % kind) / "recipes" / cls / ("%s.json" % rid)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"id": rid, "kind": kind, "maturity": maturity}))
    return root


def test_the_recipes_panel_counts_the_corpus_what_this_pass_added_used_won_and_learned(tmp_path: Path):
    corpus = _corpus(tmp_path / "corpus", [("exploit", "ssrf", "a1", "guidance"), ("exploit", "ssrf", "a2", "stable"),
                                           ("fix", "sql-injection", "f1", "guidance")])
    (corpus / "exploit-recipes" / "recipes" / "ssrf" / "broken.json").write_text("{not json")
    counts = tui.corpus_counts(str(corpus))
    assert counts == {"exploit": {"guidance": 1, "stable": 1}, "fix": {"guidance": 1}}
    s = DashboardState()
    s.apply(ev("run.start", 1000.0, run="r1", config={"corpus": str(corpus)}))
    assert s.corpus_dir == str(corpus)
    s.set_corpus(counts)                                             # the pass's baseline
    s.apply(ev("repo.end", 1100.0, repo="o/a", lane="ai", outcome="done", verified=1,
               recipes_consulted={"exploit": 3, "fix": 1}, recipe_wins={"exploit": 1},
               evolution={"candidates": 2, "staged": 2, "promoted": 1}))
    s.apply(ev("evolve.promoted", 1101.0, recipes=1, tier="candidate"))
    _corpus(corpus, [("exploit", "ssrf", "a3", "guidance"), ("exploit", "path-traversal", "a4", "candidate")])
    s.set_corpus(tui.corpus_counts(str(corpus)))
    lines = s.recipe_lines()
    assert lines[0] == "exploit   guidance 2 (+1)  candidate 1 (+1)  stable 1  quarantined 0"
    assert lines[1] == "fix       guidance 1  candidate 0  stable 0  quarantined 0"
    assert lines[2] == "this pass: 4 recipe use(s) (exploit 3, fix 1); won 1 exploit(s), 0 fix(es)"
    assert lines[3] == "learned: 2 candidate(s), 2 staged, 1 promoted, 0 refused"
    assert any(line.startswith("★ recipes promoted: 1") for line in s.activity)
    # a new pass starts its own baseline and counters
    s.apply(ev("run.start", 2000.0, run="r2", config={}))
    assert s.corpus_dir is None and s.recipe_wins == {} and s.learned == {}


def test_the_dashboard_app_shows_the_recipes_panel(tmp_path: Path):
    pytest.importorskip("textual")
    corpus = _corpus(tmp_path / "corpus", [("exploit", "ssrf", "a1", "stable")])
    state = tmp_path / "state"
    state.mkdir()
    events = [ev("run.start", 1000.0, run="r1", runtime="docker", concurrency=2, config={"corpus": str(corpus)})]
    (state / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
    app = tui._build_app(state, None, watch=True)

    async def drive() -> None:
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause(1.5)
            app.refresh_corpus()
            await pilot.pause(1.0)
            recipes = str(app.query_one("#recipes").render())
            assert "exploit" in recipes and "stable 1" in recipes and "learned:" in recipes
            await pilot.press("q")

    asyncio.run(drive())
