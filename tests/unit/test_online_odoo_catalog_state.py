"""The catalog view joins one pinned batch with one private online attempt per app."""
from __future__ import annotations

import json
import os

from pyspector.online import odoo_catalog_state as catalog


def _url(module, series="20.0"):
    return f"https://apps.odoo.com/loempia/download/{module}/{series}/{module}.zip"


def _json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def _events(path, *events):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(event) for event in events) + "\n", encoding="utf-8")


def _batch(tmp_path, *urls):
    batch = tmp_path / "batch"
    batch.mkdir()
    (batch / "urls.txt").write_text("\n".join(urls) + "\n", encoding="utf-8")
    return batch


def _app(batch, module, *, series="20.0", status=None):
    path = batch / "apps" / series / module
    path.mkdir(parents=True)
    (path / "url").write_text(_url(module, series) + "\n", encoding="utf-8")
    if status is not None:
        (path / "status").write_text(status, encoding="utf-8")
    return path


def _attempt(state_root, module, *, series="20.0", build="abc1234", token="20261222T120000Z-1234abcd",
             url=None, summary=None, root_events=(), verify_events=()):
    base = state_root / series / module / build
    attempt = base / "attempts" / token
    attempt.mkdir(parents=True)
    _json(base / "current.json", {"token": token, "sha256": "a" * 64})
    _json(attempt / "state.json", {"status": "finished", "config": {"odoo_app_url": url or _url(module, series)}})
    if summary is not None:
        _json(attempt / "summary.json", summary)
    if root_events:
        _events(attempt / "events.jsonl", *root_events)
    if verify_events:
        _events(attempt / "runs" / "odoo-apps-20__example" / "pipeline-events.jsonl", *verify_events)
    return attempt


def _summary(*, outcome="done", findings=0, causal=0, verified=0, fixed=0, reason="",
             inconclusive=0, startup_failures=0):
    return {"status": "finished", "repos": [{"outcome": outcome, "reason": reason}],
            "metrics": {"findings": findings, "causal": causal, "verified": verified,
                        "fixes_proven": fixed, "inconclusive": inconclusive,
                        "startup_failures": startup_failures}}


def test_counts_completed_apps_once_and_separates_ai_lane_from_observed_calls(tmp_path):
    batch = _batch(tmp_path, _url("alpha"), _url("beta"), _url("gamma"))
    state = tmp_path / "online-state"
    _app(batch, "alpha")
    _attempt(state, "alpha", summary=_summary(findings=4, causal=2, verified=1, fixed=1),
             root_events=[{"event": "repo.start", "lane": "ai"},
                          {"event": "online.status", "active": [{"lane": "ai", "phase": "verify"}]},
                          {"event": "repo.end", "lane": "ai", "outcome": "done"}],
             verify_events=[{"event": "verify.ai.start"}, {"event": "verify.ai.end"},
                            {"event": "pipeline.fix.ai.end", "attempts": 2},
                            {"event": "verify.start.ai_addon"}])
    (batch / "apps" / "20.0" / "alpha" / "status").write_text("satori_exit=0\ncommand_exit=0\n")
    _app(batch, "beta")
    _attempt(state, "beta", summary=_summary(outcome="skipped", reason="unreachable"),
             root_events=[{"event": "repo.start", "lane": "ai"}])
    (batch / "apps" / "20.0" / "beta" / "status").write_text("0\n")  # legacy

    snapshot = catalog.CatalogReader(batch, online_state_root=state).read()
    assert (snapshot.total, snapshot.attempted, snapshot.completed) == (3, 2, 2)
    assert (snapshot.scanned, snapshot.skipped, snapshot.failed, snapshot.interrupted) == (1, 1, 0, 0)
    assert (snapshot.findings, snapshot.causal, snapshot.verified, snapshot.fixed) == (4, 2, 1, 1)
    assert snapshot.ai_assigned == 2 and snapshot.ai_calls == 4
    assert (snapshot.ai_exploit_calls, snapshot.ai_dependency_calls, snapshot.ai_fix_calls) == (1, 1, 2)
    assert snapshot.active is None and not snapshot.running
    assert {app.module for app in snapshot.recent} == {"alpha", "beta"}
    assert next(app for app in snapshot.recent if app.module == "beta").command_exit is None


def test_summary_without_batch_status_is_interrupted_or_running_not_completed(tmp_path, monkeypatch):
    batch = _batch(tmp_path, _url("alpha"))
    state = tmp_path / "online-state"
    _app(batch, "alpha")
    _attempt(state, "alpha", summary=_summary(findings=3, verified=1),
             root_events=[{"event": "repo.start", "lane": "ai"}])
    reader = catalog.CatalogReader(batch, online_state_root=state)
    stopped = reader.read()
    assert (stopped.attempted, stopped.completed, stopped.interrupted, stopped.findings) == (1, 0, 1, 0)
    assert stopped.recent[0].status == "interrupted"

    monkeypatch.setattr(catalog, "_batch_running", lambda _path: True)
    running = reader.read()
    assert running.running and running.active is not None
    assert running.active.status == "running" and running.active.phase == "Satori finalizing"
    assert running.active.lane == "ai" and running.completed == 0
    assert running.interrupted == 0 and running.findings == 0


def test_multiple_builds_choose_batch_attempt_not_old_pilot_and_cache_completed(tmp_path):
    batch = _batch(tmp_path, _url("alpha"))
    state = tmp_path / "online-state"
    pilot = _attempt(state, "alpha", build="pilot", summary=_summary(findings=99),
                     root_events=[{"event": "repo.start", "lane": "deterministic"}])
    old = 1_600_000_000
    os.utime(pilot / "state.json", (old, old))
    os.utime(pilot / "summary.json", (old, old))
    _app(batch, "alpha")
    current = _attempt(state, "alpha", build="newbuild", summary=_summary(findings=2),
                       root_events=[{"event": "repo.start", "lane": "ai"}])
    (batch / "apps" / "20.0" / "alpha" / "status").write_text("0\n")
    reader = catalog.CatalogReader(batch, online_state_root=state)
    first = reader.read()
    assert first.findings == 2 and first.ai_assigned == 1

    _json(current / "summary.json", _summary(findings=50))
    assert reader.read().findings == 2  # completed summaries stay cached across polls
    assert catalog.CatalogReader(batch, online_state_root=state).read().findings == 50


def test_failed_satori_command_and_missing_summary_are_visible(tmp_path):
    batch = _batch(tmp_path, _url("alpha"), _url("beta"))
    state = tmp_path / "online-state"
    _app(batch, "alpha", status="satori_exit=1\ncommand_exit=7\n")
    (batch / "apps" / "20.0" / "alpha" / "run.log").write_text(
        "Error: Odoo Apps archive acquisition failed: ZIP addon is missing __init__.py\n")
    _attempt(state, "alpha", summary=_summary(findings=2))
    _app(batch, "beta", status="satori_exit=0\ncommand_exit=missing\n")
    snapshot = catalog.CatalogReader(batch, online_state_root=state).read()
    assert snapshot.completed == 2 and snapshot.failed == 1 and snapshot.scanned == 0
    assert snapshot.findings == 2
    by_name = {app.module: app for app in snapshot.recent}
    assert by_name["alpha"].outcome == "failed" and by_name["alpha"].command_exit == 7
    assert "missing __init__.py" in by_name["alpha"].reason
    assert by_name["beta"].outcome == "unknown" and by_name["beta"].command_exit is None


def test_active_phase_comes_from_latest_structured_status_and_interrupted_is_not_active(tmp_path, monkeypatch):
    batch = _batch(tmp_path, _url("alpha"), _url("beta"))
    state = tmp_path / "online-state"
    _app(batch, "alpha")
    _attempt(state, "alpha", root_events=[{"event": "repo.start", "lane": "ai"}])
    _app(batch, "beta")
    _attempt(state, "beta", root_events=[{"event": "repo.start", "lane": "ai"},
                                         {"event": "online.status", "active": [{"lane": "ai", "phase": "fix"}]}])
    monkeypatch.setattr(catalog, "_batch_running", lambda _path: True)
    snapshot = catalog.CatalogReader(batch, online_state_root=state).read()
    assert snapshot.active is not None and snapshot.active.module == "beta"
    assert snapshot.active.phase == "fix" and snapshot.active.lane == "ai"
    assert snapshot.interrupted == 1 and snapshot.recent[0].module == "alpha"


def test_poll_only_stats_started_apps_when_catalog_is_large(tmp_path, monkeypatch):
    urls = [_url(f"module_{i}") for i in range(1000)]
    batch = _batch(tmp_path, *urls)
    _app(batch, "module_0", status="0\n")
    original = catalog._stat
    checked = []

    def counting(path):
        checked.append(path)
        return original(path)

    monkeypatch.setattr(catalog, "_stat", counting)
    reader = catalog.CatalogReader(batch, online_state_root=tmp_path / "absent")
    assert reader.read().total == 1000
    checked.clear()
    assert reader.read().attempted == 1
    assert len(checked) < 10


def test_done_app_can_have_inconclusive_verification_and_startup_failure(tmp_path):
    batch = _batch(tmp_path, _url("enterprise_dependency"))
    state = tmp_path / "online-state"
    _app(batch, "enterprise_dependency", status="satori_exit=0\ncommand_exit=0\n")
    _attempt(state, "enterprise_dependency",
             summary=_summary(outcome="done", findings=1, causal=1, inconclusive=1, startup_failures=1))

    snapshot = catalog.CatalogReader(batch, online_state_root=state).read()
    assert snapshot.scanned == 1 and snapshot.failed == 0 and snapshot.skipped == 0
    assert (snapshot.findings, snapshot.causal, snapshot.verified) == (1, 1, 0)
    assert (snapshot.inconclusive, snapshot.startup_failures) == (1, 1)
    assert snapshot.recent[0].outcome == "done"
    assert (snapshot.recent[0].inconclusive, snapshot.recent[0].startup_failures) == (1, 1)


def test_dependency_addon_calls_are_not_exploit_plan_calls(tmp_path):
    batch = _batch(tmp_path, _url("enterprise_dependency"))
    state = tmp_path / "online-state"
    _app(batch, "enterprise_dependency", status="0\n")
    _attempt(state, "enterprise_dependency", summary=_summary(inconclusive=1, startup_failures=1),
             root_events=[{"event": "repo.start", "lane": "ai"}],
             verify_events=[{"event": "verify.start.ai_addon", "lane": "alternative"},
                            {"event": "verify.start.ai_addon.refused"},
                            {"event": "verify.start.ai_addon", "lane": "rescue"},
                            {"event": "verify.start.ai_addon.accepted"}])

    snapshot = catalog.CatalogReader(batch, online_state_root=state).read()
    assert snapshot.ai_assigned == 1 and snapshot.ai_calls == 2
    assert (snapshot.ai_exploit_calls, snapshot.ai_dependency_calls, snapshot.ai_fix_calls) == (0, 2, 0)
    assert snapshot.recent[0].ai_exploit_calls == 0
    assert snapshot.recent[0].ai_dependency_calls == 2
