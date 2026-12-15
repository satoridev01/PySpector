"""Repositories Satori already holds an issue or advisory for are not analyzed again by an online run that
synchronizes with Satori (``online.satori.ReportedRepositories``), against a fake ``satori-v2``."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

from pyspector.online.satori import ReportedRepositories, SatoriClient, repository_key

BANNER = "Satori CLI 0.1.0 - Started on 2026-12-14 13:47:48\n"


def listing_runner(pages, calls, fail=None):
    """``satori-v2 --json <listing> --page N --quantity Q``: the items of ``pages[listing][N - 1]``."""

    def runner(argv, env, timeout):
        calls.append(list(argv))
        if fail is not None and fail():
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="Error: service unavailable")
        listing = argv[2]
        page = int(argv[argv.index("--page") + 1])
        items = pages.get(listing, [])
        total = sum(len(p) for p in items)
        chunk = items[page - 1] if page <= len(items) else []
        return subprocess.CompletedProcess(argv, 0, stdout=BANNER + json.dumps({"total": total, "items": chunk}),
                                           stderr="")

    return runner


def test_every_page_of_issues_and_advisories_names_a_reported_repository():
    calls = []
    pages = {"issues": [[{"repository": "Owner/App"}] * 2 + [{"repository": "owner/other"}], [{"repository": " x/y "}]],
             "advisories": [[{"repository": "https://github.com/Adv/Repo.git"}, {"repository": None}]]}
    client = SatoriClient(runner=listing_runner(pages, calls), env={"PATH": "/bin"})
    assert client.listed_repositories("issues", quantity=3) == {"owner/app", "owner/other", "x/y"}
    # the paging options follow the subcommand; the listing stops at its total
    assert calls == [["satori-v2", "--json", "issues", "--page", "1", "--quantity", "3"],
                     ["satori-v2", "--json", "issues", "--page", "2", "--quantity", "3"]]
    assert client.listed_repositories("advisories") == {"adv/repo"}


def test_names_compare_as_github_compares_them():
    assert repository_key("Owner/App") == repository_key("https://github.com/owner/app.git/") == "owner/app"


def test_the_set_is_listed_again_after_its_refresh_and_a_failed_listing_keeps_the_last_one():
    now = [0.0]
    down = [False]
    calls = []
    pages = {"issues": [[{"repository": "owner/app"}]], "advisories": [[]]}
    client = SatoriClient(runner=listing_runner(pages, calls, fail=lambda: down[0]), env={"PATH": "/bin"})
    reported = ReportedRepositories(client, refresh_s=100.0, retry_s=10.0, clock=lambda: now[0])
    assert reported.load() == 1
    assert reported.contains("Owner/App") and not reported.contains("owner/new")
    listed = len(calls)
    now[0] = 50.0
    assert reported.contains("owner/app") and len(calls) == listed          # still fresh
    pages["issues"][0].append({"repository": "owner/new"})
    down[0] = True
    now[0] = 150.0
    assert reported.contains("owner/app") and not reported.contains("owner/new")   # Satori down: the last set
    assert reported.error and "service unavailable" in reported.error
    down[0] = False
    now[0] = 155.0
    assert not reported.contains("owner/new")                              # the retry waits retry_s
    now[0] = 161.0
    assert reported.contains("owner/new") and reported.error is None


def test_before_any_listing_succeeded_nothing_counts_as_reported_and_a_synced_repository_does():
    client = SatoriClient(runner=listing_runner({}, [], fail=lambda: True), env={"PATH": "/bin"})
    reported = ReportedRepositories(client, clock=lambda: 0.0)
    assert reported.load() is None and not reported.contains("owner/app")
    reported.add("Owner/App")
    assert reported.contains("owner/app") and reported.count() == 1


def test_a_reported_repository_is_skipped_before_it_is_cloned(tmp_path: Path):
    from test_online_pipeline import make_ctx, row
    from pyspector.online.pipeline import process_repo

    cloned = []

    def clone(url, dest, **kw):
        cloned.append(url)
        raise AssertionError("a reported repository is never cloned")

    ctx = make_ctx(tmp_path, clone=clone)
    ctx.reported = SimpleNamespace(contains=lambda name: name == "local/app-1")
    result = process_repo(row(), ctx)
    assert result.outcome == "skipped" and not result.retryable and "already in Satori" in result.reason
    assert cloned == []


def test_the_controller_lists_them_only_for_a_run_that_synchronizes_with_satori(tmp_path: Path):
    from pyspector.online.controller import OnlineController
    from pyspector.online.pipeline import OnlineOptions
    from pyspector.telemetry import EventLog

    pages = {"issues": [[{"repository": "owner/app"}]], "advisories": [[{"repository": "owner/adv"}]]}
    client = SatoriClient(runner=listing_runner(pages, []), env={"PATH": "/bin"})
    events = EventLog()
    base = dict(state_dir=str(tmp_path / "state"), runtime="docker", repos_file="x", satori_client=client)
    on = OnlineController(OnlineOptions(satori_sync=True, **base))
    reported = on._reported_repositories(events)
    assert reported is not None and reported.contains("owner/adv") and reported.count() == 2
    for options in (OnlineOptions(satori_sync=False, **base), OnlineOptions(satori_sync=True, analyze_reported=True, **base)):
        assert OnlineController(options)._reported_repositories(events) is None


def failing_calls(n):
    """``fail`` for :func:`listing_runner`: the first ``n`` calls fail."""
    count = [0]

    def fail():
        count[0] += 1
        return count[0] <= n

    return fail


def test_a_page_that_fails_is_asked_again_with_the_listing_timeout():
    from pyspector.online.satori import LISTING_PAGE_TIMEOUT_S, LISTING_PAGE_TRIES

    calls, timeouts = [], []
    runner = listing_runner({"issues": [[{"repository": "owner/app"}]]}, calls, fail=failing_calls(LISTING_PAGE_TRIES - 1))

    def timed(argv, env, timeout):
        timeouts.append(timeout)
        return runner(argv, env, timeout)

    client = SatoriClient(runner=timed, env={"PATH": "/bin"})
    assert client.listed_repositories("issues") == {"owner/app"}
    assert len(calls) == LISTING_PAGE_TRIES and set(timeouts) == {LISTING_PAGE_TIMEOUT_S}


def test_a_page_that_times_out_every_try_fails_the_listing_and_a_refused_account_is_not_asked_again():
    import pytest

    from pyspector.online.satori import LISTING_PAGE_TRIES, SatoriError

    calls = []

    def slow(argv, env, timeout):
        calls.append(argv)
        raise subprocess.TimeoutExpired(argv, timeout)

    with pytest.raises(SatoriError, match="timed out"):
        SatoriClient(runner=slow, env={"PATH": "/bin"}).listed_repositories("issues")
    assert len(calls) == LISTING_PAGE_TRIES
    refused = []

    def unauthorized(argv, env, timeout):
        refused.append(argv)
        return subprocess.CompletedProcess(argv, 1, stdout='{"status_code": 401, "detail": "Invalid token"}', stderr="")

    with pytest.raises(SatoriError) as raised:
        SatoriClient(runner=unauthorized, env={"PATH": "/bin"}).listed_repositories("issues")
    assert raised.value.account_refused and len(refused) == 1


def controller_with(tmp_path: Path, runner):
    from pyspector.online.controller import OnlineController
    from pyspector.online.pipeline import OnlineOptions

    client = SatoriClient(runner=runner, env={"PATH": "/bin"})
    return OnlineController(OnlineOptions(state_dir=str(tmp_path / "state"), runtime="docker", repos_file="x",
                                          satori_client=client, satori_sync=True))


def test_a_pass_whose_first_listing_fails_starts_nothing_and_lists_again_until_it_succeeds(tmp_path: Path, monkeypatch):
    from pyspector.online import controller as ctl
    from pyspector.online.satori import LISTING_PAGE_TRIES
    from pyspector.telemetry import EventLog

    monkeypatch.setattr(ctl, "REPORTED_RETRY_S", 0.01)
    pages = {"issues": [[{"repository": "owner/app"}]], "advisories": [[]]}
    controller = controller_with(tmp_path, listing_runner(pages, [], fail=failing_calls(2 * LISTING_PAGE_TRIES)))
    log = tmp_path / "events.jsonl"
    events = EventLog(log)
    reported = controller._reported_repositories(events)
    events.close()
    assert reported is not None and reported.contains("owner/app")
    seen = [json.loads(line) for line in log.read_text().splitlines()]
    listed = [(e.get("ok"), e.get("retry_s")) for e in seen if e.get("event") == "satori.reported"]
    assert listed == [(False, 0.01), (False, 0.02), (True, None)]


def test_a_stop_request_ends_the_wait_for_the_first_listing(tmp_path: Path, monkeypatch):
    from pyspector.online import controller as ctl
    from pyspector.online.state import RunDir
    from pyspector.telemetry import EventLog

    monkeypatch.setattr(ctl, "REPORTED_RETRY_S", 30.0)
    controller = controller_with(tmp_path, listing_runner({}, [], fail=lambda: True))
    run_dir = RunDir(tmp_path / "state", run_id="run-1")
    run_dir.request_stop("swap")
    assert controller._reported_repositories(EventLog(), run_dir) is None
    assert controller._stop.is_set() and controller._stop_reason == "stop flag"
