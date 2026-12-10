from __future__ import annotations

import json
import urllib.parse
from datetime import datetime, timedelta, timezone

import pytest

from pyspector.online import discover as dc
from pyspector.online.github import GitHubClient, GitHubError, HttpResponse, RateLimitExceeded

NOW = datetime(2026, 3, 1, 12, 0, 0, tzinfo=timezone.utc)


def item(name, stars=1, size=100, lang="Python", fork=False, archived=False):
    return {"full_name": name, "stargazers_count": stars, "size": size, "language": lang, "fork": fork,
            "archived": archived, "pushed_at": "2026-02-28T00:00:00Z", "forks_count": 0, "default_branch": "main"}


def resp(items, total=None, status=200, headers=None):
    body = json.dumps({"total_count": len(items) if total is None else total, "items": items}).encode()
    return HttpResponse(status, headers or {}, body)


class FakeHttp:
    """Scripted transport: ``handler(url_params) -> HttpResponse`` or an exception."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []
        self.headers_seen = []

    def get(self, url, headers, timeout):
        parsed = urllib.parse.urlsplit(url)
        params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
        self.calls.append((parsed.path, params))
        self.headers_seen.append(dict(headers))
        out = self.handler(parsed.path, params)
        if isinstance(out, Exception):
            raise out
        return out


def client(http, **kw):
    sleeps = []
    c = GitHubClient(http, token="tok-123", sleep=sleeps.append, clock=lambda: 1000.0 + sum(sleeps),
                     search_interval=0, core_interval=0, **kw)
    c.sleeps = sleeps
    return c


# --------------------------------------------------------------------------- query building

def test_build_query_full():
    q = dc.build_query(language="Python", since=NOW - timedelta(hours=24), until=NOW, min_stars=10,
                       max_size_kb=102400, forks="exclude")
    assert q == ("language:Python stars:>=10 size:<=102400 archived:false fork:false "
                 "pushed:2026-02-28T12:00:00Z..2026-03-01T12:00:00Z")


def test_build_query_variants():
    assert "pushed:>=2026-02-28T12:00:00Z" in dc.build_query(since=NOW - timedelta(hours=24))
    assert "pushed:<=" in dc.build_query(until=NOW)
    assert "fork:true" in dc.build_query(forks="include") and "fork:only" in dc.build_query(forks="only")
    assert "archived:false" not in dc.build_query(archived=True)
    assert "size:" not in dc.build_query(max_size_kb=None) and "stars:" not in dc.build_query(min_stars=0)
    assert 'language:"Jupyter Notebook"' in dc.build_query(language="Jupyter Notebook")


@pytest.mark.parametrize("kw", [{"language": "Python stars:>5"}, {"language": ""}, {"language": "a\nb"},
                                {"forks": "weird"}, {"min_stars": -1}, {"max_size_kb": 0}, {"language": "x" * 80}])
def test_build_query_rejects_injection_and_bad_values(kw):
    with pytest.raises(ValueError):
        dc.build_query(**kw)


# --------------------------------------------------------------------------- parsing / filter / order

def test_candidate_from_api_item():
    c = dc.RepoCandidate.from_api_item(item("o/r", stars=7, size=33))
    assert (c.full_name, c.stars, c.size_kb, c.url, c.language) == ("o/r", 7, 33, "https://github.com/o/r.git", "Python")
    assert dc.RepoCandidate.from_api_item({"full_name": "o/r", "stargazers_count": True}).stars is None
    for bad in ({}, {"full_name": "../x"}, {"full_name": "a b/c"}, {"full_name": 5}):
        with pytest.raises(ValueError):
            dc.RepoCandidate.from_api_item(bad)


def test_filter_reasons():
    f = dc.CandidateFilter(min_stars=5, max_size_kb=100, language="python")
    R = dc.RepoCandidate
    assert f.reject_reason(R("o/a", stars=5, size_kb=100, language="Python")) is None
    assert f.reject_reason(R("o/a", stars=4)) == "stars"
    assert f.reject_reason(R("o/a", stars=9, size_kb=101)) == "oversized"
    assert f.reject_reason(R("o/a", stars=9, language="Go")) == "language"
    assert f.reject_reason(R("o/a", stars=9, fork=True)) == "fork"
    assert f.reject_reason(R("o/a", stars=9, archived=True)) == "archived"
    assert f.reject_reason(R("o/a")) is None  # unknown metadata never rejects (e.g. --repos entries)
    assert dc.CandidateFilter(forks="include").reject_reason(R("o/a", fork=True)) is None
    assert dc.CandidateFilter(forks="only").reject_reason(R("o/a")) == "not-a-fork"
    assert dc.CandidateFilter(exclude=frozenset({"o/a"})).reject_reason(R("O/A")) == "excluded"
    assert dc.CandidateFilter(max_size_kb=None).reject_reason(R("o/a", size_kb=10**9)) is None


def test_order_and_dedupe_deterministic():
    R = dc.RepoCandidate
    items = [R("b/x", stars=5), R("A/y", stars=5), R("c/z", stars=50), R("B/X", stars=5), R("u/n"), R("b/x", stars=5)]
    out = dc.order_candidates(items)
    assert [c.full_name for c in out] == ["c/z", "A/y", "b/x", "u/n"]
    assert [c.full_name for c in dc.order_candidates(reversed(items))][0] == "c/z"
    # same repo at two pinned revisions are distinct
    assert len(dc.order_candidates([R("a/b", revision="1"), R("a/b", revision="2")])) == 2


# --------------------------------------------------------------------------- discovery via fake client

def test_discover_single_page_filters_and_order():
    items = [item("o/low", stars=1), item("o/big", stars=100, size=500000), item("o/fork", fork=True),
             item("o/ok", stars=50), item("o/ok2", stars=60), item("o/go", stars=20, lang="Go"), item("o/ok", stars=50)]
    http = FakeHttp(lambda path, p: resp(items))
    res = dc.discover_github(client(http), dc.DiscoveryOptions(min_stars=10, since=NOW - timedelta(hours=24)), now=NOW)
    assert [c.full_name for c in res.candidates] == ["o/ok2", "o/ok"]
    assert res.rejected == {"oversized": 1, "fork": 1, "stars": 1, "language": 1}
    assert res.duplicates == 1 and res.queries == 1 and not res.truncated
    path, params = http.calls[0]
    assert path == "/search/repositories" and "language:Python" in params["q"] and "stars:>=10" in params["q"]
    assert http.headers_seen[0]["Authorization"] == "Bearer tok-123"


def test_discover_pagination_with_limit_uses_stars_sort_and_stops_early():
    pages = {1: [item("o/r%03d" % i, stars=1000 - i) for i in range(100)],
             2: [item("o/r%03d" % i, stars=1000 - i) for i in range(100, 200)],
             3: [item("o/r%03d" % i, stars=1000 - i) for i in range(200, 250)]}
    http = FakeHttp(lambda path, p: resp(pages[int(p["page"])], total=250))
    res = dc.discover_github(client(http), dc.DiscoveryOptions(limit=150), now=NOW)
    assert len(res.candidates) == 150 and res.candidates[0].full_name == "o/r000"
    assert [c[1]["page"] for c in http.calls] == ["1", "2"]
    assert all(c[1]["sort"] == "stars" and c[1]["order"] == "desc" for c in http.calls)


def test_discover_paginates_until_short_page():
    pages = {1: [item("o/a%03d" % i) for i in range(100)], 2: [item("o/b%03d" % i) for i in range(20)]}
    http = FakeHttp(lambda path, p: resp(pages[int(p["page"])], total=120))
    res = dc.discover_github(client(http), dc.DiscoveryOptions(), now=NOW)
    assert len(res.candidates) == 120 and res.queries == 2


def test_discover_bisects_windows_over_1000():
    seen = []

    def handler(path, p):
        q = p["q"]
        window = q.split("pushed:")[1]
        a, b = window.split("..")
        seen.append((a, b))
        span = datetime.strptime(b, "%Y-%m-%dT%H:%M:%SZ") - datetime.strptime(a, "%Y-%m-%dT%H:%M:%SZ")
        if span > timedelta(hours=7):
            return resp([item("o/unused")], total=1500)
        return resp([item("o/%s" % a.replace(":", ""), stars=3)], total=5)

    http = FakeHttp(handler)
    res = dc.discover_github(client(http), dc.DiscoveryOptions(since=NOW - timedelta(hours=24)), now=NOW)
    # 24h -> 2x12h -> 4x6h leaves
    assert len(res.candidates) == 4 and not res.truncated
    windows = sorted({w for w in seen})
    assert windows[0][0] == "2026-02-28T12:00:00Z"
    # leaf windows are contiguous and non-overlapping to the second
    leaves = sorted(w for w in seen if datetime.strptime(w[1], "%Y-%m-%dT%H:%M:%SZ") - datetime.strptime(w[0], "%Y-%m-%dT%H:%M:%SZ") < timedelta(hours=7))
    for (a1, b1), (a2, b2) in zip(leaves, leaves[1:]):
        assert datetime.strptime(a2, "%Y-%m-%dT%H:%M:%SZ") - datetime.strptime(b1, "%Y-%m-%dT%H:%M:%SZ") == timedelta(seconds=1)
    assert leaves[-1][1] == "2026-03-01T12:00:00Z"


def test_discover_truncation_at_minimum_window():
    http = FakeHttp(lambda path, p: resp([item("o/x")], total=5000))
    opts = dc.DiscoveryOptions(since=NOW - timedelta(minutes=1))
    res = dc.discover_github(client(http), opts, now=NOW)
    assert res.truncated and res.notes and len(res.candidates) == 1


def test_discover_skips_garbage_items_and_since_after_until():
    http = FakeHttp(lambda path, p: resp([item("o/ok"), {"full_name": "../bad"}, "str", None]))
    res = dc.discover_github(client(http), dc.DiscoveryOptions(), now=NOW)
    assert [c.full_name for c in res.candidates] == ["o/ok"] and res.parse_errors == 3
    with pytest.raises(ValueError):
        dc.discover_github(client(http), dc.DiscoveryOptions(since=NOW, until=NOW - timedelta(days=1)), now=NOW)


def test_discover_stop_signal():
    http = FakeHttp(lambda path, p: resp([item("o/a")] * 1, total=1))
    res = dc.discover_github(client(http), dc.DiscoveryOptions(), now=NOW, should_stop=lambda: True)
    assert res.candidates == [] and http.calls == [] and res.truncated


# --------------------------------------------------------------------------- rate limits (client)

def test_rate_limit_retry_after_then_success():
    state = {"n": 0}

    def handler(path, p):
        state["n"] += 1
        if state["n"] == 1:
            return HttpResponse(403, {"Retry-After": "7"}, b"{}")
        return resp([item("o/a")])

    c = client(FakeHttp(handler))
    res = dc.discover_github(c, dc.DiscoveryOptions(), now=NOW)
    assert len(res.candidates) == 1 and c.sleeps == [8.0] and c.requests == 2


def test_rate_limit_reset_header_and_secondary_body():
    state = {"n": 0}

    def handler(path, p):
        state["n"] += 1
        if state["n"] == 1:
            return HttpResponse(403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1030"}, b"")
        if state["n"] == 2:
            return HttpResponse(429, {}, b'{"message":"You have exceeded a secondary rate limit"}')
        return resp([item("o/a")])

    c = client(FakeHttp(handler))
    c.search_repositories("q")
    assert c.sleeps == [31.0, 60.0]


def test_rate_limit_wait_cap():
    http = FakeHttp(lambda path, p: HttpResponse(429, {"Retry-After": "5000"}, b""))
    with pytest.raises(RateLimitExceeded):
        client(http, max_wait=600).search_repositories("q")


def test_non_rate_limit_403_and_404_not_retried():
    http = FakeHttp(lambda path, p: HttpResponse(403, {}, b'{"message":"forbidden"}'))
    c = client(http)
    with pytest.raises(GitHubError) as e:
        c.get_json("/x")
    assert e.value.status == 403 and c.requests == 1
    c2 = client(FakeHttp(lambda path, p: HttpResponse(404, {}, b"{}")))
    assert c2.repo_info("o/missing") is None


def test_server_errors_and_network_errors_retry_then_give_up():
    c = client(FakeHttp(lambda path, p: HttpResponse(502, {}, b"")), retries=3)
    with pytest.raises(GitHubError):
        c.get_json("/x")
    assert c.requests == 3 and c.sleeps == [1.0, 2.0, 4.0]
    state = {"n": 0}

    def flaky(path, p):
        state["n"] += 1
        return OSError("connection reset tok-123") if state["n"] < 3 else resp([])

    c2 = client(FakeHttp(flaky))
    assert c2.search_repositories("q")["items"] == []


def test_error_messages_never_contain_token():
    c = client(FakeHttp(lambda path, p: OSError("boom tok-123")), retries=2)
    with pytest.raises(GitHubError) as e:
        c.get_json("/x")
    assert "tok-123" not in str(e.value) and "tok-123" not in repr(c)


def test_pacing_between_search_calls():
    sleeps = []
    t = {"now": 0.0}

    def sleep(s):
        sleeps.append(s)
        t["now"] += s

    c = GitHubClient(FakeHttp(lambda path, p: resp([])), sleep=sleep, clock=lambda: t["now"], search_interval=2.1)
    c.search_repositories("q")
    c.search_repositories("q")
    assert sleeps == [pytest.approx(2.1)]


def test_invalid_json_response():
    c = client(FakeHttp(lambda path, p: HttpResponse(200, {}, b"not json")))
    with pytest.raises(GitHubError):
        c.get_json("/x")


# --------------------------------------------------------------------------- --repos FILE

def test_repos_file_formats(tmp_path):
    local = tmp_path / "proj"
    local.mkdir()
    f = tmp_path / "repos.txt"
    f.write_text("\n".join([
        "# comment", "", "psf/requests", "psf/requests", "pallets/flask@1a2b3c4d", "pallets/flask@main",
        "https://github.com/django/django.git", "https://gitlab.com/g/p@v1.0", "  org/name  # trailing",
        "./proj", str(local), "https://u:p@github.com/o/r", "file:///etc/passwd", "ext::sh -c id", "../../etc",
        "a/b@--upload-pack=x", "http://github.com/o/r", "just-a-word"]))
    res = dc.import_repos_file(f, allow_local=True)
    names = [(c.full_name, c.revision) for c in res.candidates]
    assert names[:7] == [("psf/requests", ""), ("pallets/flask", "1a2b3c4d"), ("pallets/flask", "main"),
                         ("django/django", ""), ("g/p", "v1.0"), ("org/name", ""), names[6]]
    assert names[6][0].startswith("local/proj-")
    assert len(res.candidates) == 7  # ./proj and abs path de-duplicate to one local candidate
    assert res.duplicates == 2
    bad = {line_text for _, line_text, _ in res.errors}
    assert {"https://u:p@github.com/o/r", "file:///etc/passwd", "ext::sh -c id", "a/b@--upload-pack=x",
            "http://github.com/o/r", "just-a-word", "../../etc"} <= bad
    assert all(isinstance(n, int) for n, _, _ in res.errors)
    local_c = [c for c in res.candidates if c.is_local][0]
    assert local_c.local_path == str(local.resolve())


def test_repos_file_local_paths_rejected_without_allow_local(tmp_path):
    (tmp_path / "proj").mkdir()
    f = tmp_path / "r.txt"
    f.write_text("./proj\n/abs/path\no/r\n")
    res = dc.import_repos_file(f)
    assert [c.full_name for c in res.candidates] == ["o/r"] and len(res.errors) == 2
    assert "local-only" in res.errors[0][2]


def test_repos_file_missing_local_dir(tmp_path):
    f = tmp_path / "r.txt"
    f.write_text("./nope\n")
    res = dc.import_repos_file(f, allow_local=True)
    assert res.candidates == [] and "not a directory" in res.errors[0][2]


def test_repos_file_preserves_input_order(tmp_path):
    f = tmp_path / "r.txt"
    f.write_text("z/z\na/a\nm/m\n")
    assert [c.full_name for c in dc.import_repos_file(f).candidates] == ["z/z", "a/a", "m/m"]


def test_discovery_streams_each_window_filtered_and_deduplicated():
    windows = {}

    def handler(path, params):
        q = params["q"]
        if "2026-02-28T12:00:00Z..2026-03-01T12:00:00Z" in q:          # the whole day: too big, bisect
            return resp([], total=5000)
        windows.setdefault(q, len(windows))
        n = windows[q]
        return resp([item("o/w%d-a" % n, stars=n), item("o/shared", stars=1), item("o/big%d" % n, size=999999)])

    batches = []
    found = dc.discover_github(client(FakeHttp(handler)), dc.DiscoveryOptions(since=NOW - timedelta(hours=24)),
                               now=NOW, on_batch=lambda b: batches.append([c.full_name for c in b]))
    assert len(batches) == 2 and set(batches[0]) == {"o/w0-a", "o/shared"}
    assert batches[1] == ["o/w1-a"]                                    # o/shared was already streamed
    assert not any("big" in n for b in batches for n in b)            # filtered like the final result
    assert sorted(n for b in batches for n in b) == sorted(c.full_name for c in found.candidates)


def test_likely_web_applications_are_queued_first_then_by_stars():
    from pyspector.online.discover import RepoCandidate, order_candidates, web_hint

    assert web_hint("acme/shop-api", "A FastAPI backend for the store", ["fastapi"]) == 3
    assert web_hint("acme/tool", "Command-line library for parsing", ["cli"]) == 0
    assert web_hint("acme/admin", "Flask dashboard", []) == 3
    lib = RepoCandidate(full_name="a/lib", stars=900, web_hint=0)
    app = RepoCandidate(full_name="b/app", stars=8, web_hint=3)
    api = RepoCandidate(full_name="c/api", stars=50, web_hint=1)
    assert [c.full_name for c in order_candidates([lib, app, api])] == ["b/app", "c/api", "a/lib"]
    item = {"full_name": "x/web", "stargazers_count": 7, "description": "Django portal", "topics": ["django"]}
    assert RepoCandidate.from_api_item(item).web_hint == 3


# --------------------------------------------------------------------------- coverage across passes

def _t(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def leaf(window, per_hour=600):
    """Whether :func:`busy_github` answered ``window`` with at most 1000 pushes (walked, not split)."""
    return int(per_hour * ((_t(window[1]) - _t(window[0])).total_seconds() + 1) / 3600) <= 1000


def busy_github(per_hour=600):
    """GitHub with ``per_hour`` pushes in every hour of the past: a window answers its pushes' count, so a window
    longer than about 1.5 hours has more than 1000 and is split; ``queried`` keeps every window asked."""
    queried = []

    def handler(path, params):
        a, b = params["q"].split("pushed:")[1].split("..")
        if (a, b) not in queried:                    # a window's later pages ask the same window again
            queried.append((a, b))
        span = (_t(b) - _t(a)).total_seconds() + 1
        total = int(per_hour * span / 3600)
        items = [item("o/%s-%d" % (a.replace(":", ""), i)) for i in range(min(total, 100))]
        if int(params.get("page", 1)) > 1:
            items = []
        return resp(items, total=total)

    return FakeHttp(handler), queried


def test_windows_are_walked_newest_first_and_recorded_but_the_live_one():
    http, queried = busy_github()
    walked = dc.Coverage(query="q")
    saves = []
    dc.discover_github(client(http), dc.DiscoveryOptions(since=NOW - timedelta(hours=6)), now=NOW,
                       on_batch=lambda batch: None, coverage=walked, on_covered=lambda c: saves.append(list(c.spans)))
    leaves = [w for w in queried if leaf(w)]
    assert leaves[0][1] == "2026-03-01T12:00:00Z"                              # the newest window first
    assert [_t(a) for a, _ in leaves] == sorted((_t(a) for a, _ in leaves), reverse=True)
    # every window was walked but the one reaching the present, whose last pushes may not be searchable yet
    assert walked.spans == [(NOW - timedelta(hours=6), _t(leaves[0][0]) - timedelta(seconds=1))]
    assert len(saves) == len(leaves) - 1


def test_a_pass_goes_on_where_the_last_one_stopped_newest_pushes_first():
    walked = dc.Coverage(query="q")
    first, queried = busy_github()
    opts = dc.DiscoveryOptions(since=NOW - timedelta(days=2), max_raw=300)
    dc.discover_github(client(first), opts, now=NOW, on_batch=lambda batch: None, coverage=walked)
    assert walked.spans and walked.spans[0][0] > NOW - timedelta(hours=12)      # max_raw stopped it early
    reached = walked.spans[0][0]
    later = NOW + timedelta(hours=2)
    second, asked = busy_github()
    dc.discover_github(client(second), dc.DiscoveryOptions(since=later - timedelta(days=2), max_raw=600), now=later,
                       on_batch=lambda batch: None, coverage=walked)
    starts = [_t(a) for a, b in asked if leaf((a, b))]
    assert starts[0] >= NOW - timedelta(hours=2)                               # the pushes since the last pass
    assert min(starts) < reached                                               # then older than it reached
    assert not any(reached <= start < NOW - timedelta(hours=2) for start in starts)   # never walked again
    assert walked.spans[0][0] < reached                                        # the walked part grew older


def test_a_window_a_stop_cut_short_is_not_recorded():
    http, _ = busy_github()
    walked = dc.Coverage(query="q")
    stops = iter([False, False, True])
    dc.discover_github(client(http), dc.DiscoveryOptions(since=NOW - timedelta(hours=1)), now=NOW,
                       on_batch=lambda batch: None, coverage=walked, should_stop=lambda: next(stops, True))
    assert walked.spans == []


def test_coverage_needs_streamed_batches_and_no_limit():
    http, _ = busy_github()
    with pytest.raises(ValueError):
        dc.discover_github(client(http), dc.DiscoveryOptions(), now=NOW, coverage=dc.Coverage(query="q"))
    with pytest.raises(ValueError):
        dc.discover_github(client(http), dc.DiscoveryOptions(limit=5000), now=NOW, on_batch=lambda b: None,
                           coverage=dc.Coverage(query="q"))


def test_a_kept_coverage_belongs_to_its_query_and_window(tmp_path):
    path = tmp_path / "discovery.json"
    query = dc.discovery_query(dc.DiscoveryOptions(max_size_kb=30000))
    kept = dc.Coverage(query=query)
    kept.add(NOW - timedelta(days=40), NOW - timedelta(days=31))
    kept.add(NOW - timedelta(hours=5), NOW - timedelta(hours=3))
    kept.add(NOW - timedelta(hours=3) + timedelta(seconds=1), NOW - timedelta(hours=1))   # adjacent: merged
    kept.save(path)
    since = NOW - timedelta(days=30)
    loaded = dc.Coverage.load(path, query, since)
    assert loaded.spans == [(NOW - timedelta(hours=5), NOW - timedelta(hours=1))]
    assert loaded.gaps(since, NOW) == [(NOW - timedelta(hours=1) + timedelta(seconds=1), NOW),
                                       (since, NOW - timedelta(hours=5) - timedelta(seconds=1))]
    assert loaded.walked_within(since, NOW) == timedelta(hours=4, seconds=1)
    assert dc.Coverage.load(path, dc.discovery_query(dc.DiscoveryOptions(min_stars=5)), since).spans == []
    path.write_text("{not json")
    assert dc.Coverage.load(path, query, since).spans == []
