from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from pyspector.online import github as gh


# --------------------------------------------------------------------------- token

def test_token_sources_and_precedence():
    assert gh.get_token({}) is None
    assert gh.get_token({"GITHUB_TOKEN": "  ", "GH_TOKEN": ""}) is None
    assert gh.get_token({"GH_TOKEN": "b"}) == "b"
    assert gh.get_token({"GITHUB_TOKEN": " a ", "GH_TOKEN": "b"}) == "a"
    assert gh.get_token({"OTHER_TOKEN": "x"}) is None


def test_redact():
    tok = "ghp_" + "A" * 36
    assert tok not in gh.redact("failed with %s here" % tok, tok)
    assert tok not in gh.redact("Authorization: Bearer %s" % tok, None)
    assert "supersecret" not in gh.redact("x supersecret y", "supersecret")
    assert gh.redact("plain text", "t0k") == "plain text"
    assert gh.redact("", None) == ""


def test_client_repr_hides_token_and_header_only_on_requests():
    c = gh.GitHubClient(object(), token="s3cret")
    assert "s3cret" not in repr(c) and c.authenticated
    assert c._headers()["Authorization"] == "Bearer s3cret"
    assert "Authorization" not in gh.GitHubClient(object())._headers()


def test_git_env_has_no_token_and_is_hardened():
    env = gh.git_env({"GITHUB_TOKEN": "x", "GH_TOKEN": "y", "PATH": "/bin", "HTTPS_PROXY": "p", "AWS_SECRET": "z"})
    assert "GITHUB_TOKEN" not in env and "GH_TOKEN" not in env and "AWS_SECRET" not in env
    assert env["PATH"] == "/bin" and env["HTTPS_PROXY"] == "p"
    assert env["GIT_TERMINAL_PROMPT"] == "0" and env["GIT_ALLOW_PROTOCOL"] == "https"
    assert env["GIT_CONFIG_NOSYSTEM"] == "1" and env["GIT_LFS_SKIP_SMUDGE"] == "1"


# --------------------------------------------------------------------------- URL validation

@pytest.mark.parametrize("url,full", [
    ("https://github.com/psf/requests", "psf/requests"),
    ("https://github.com/psf/requests.git", "psf/requests"),
    ("https://GitHub.com/psf/requests/", "psf/requests"),
    ("https://gitlab.com/group/proj", "group/proj"),
    ("https://gitlab.com/group/sub/proj.git", "group/sub/proj"),
])
def test_valid_urls(url, full):
    u = gh.validate_repo_url(url)
    assert u.full_name == full and u.https_url.startswith("https://") and u.https_url.endswith(".git")


@pytest.mark.parametrize("url", [
    "", " https://github.com/a/b", "https://github.com/a/b ", "http://github.com/a/b", "git://github.com/a/b",
    "ssh://git@github.com/a/b", "git@github.com:a/b.git", "file:///etc/passwd", "file://localhost/x/y",
    "ext::sh -c touch /tmp/pwn", "fd::17/foo", "/local/path", "../x", "https://user:pw@github.com/a/b",
    "https://user@github.com/a/b", "https://github.com@evil.com/a/b", "https://github.com.evil.com/a/b",
    "https://evil.com/a/b", "https://github.com:8443/a/b", "https://github.com/a/b?x=1", "https://github.com/a/b#f",
    "https://github.com/a", "https://github.com/a/b/c", "https://github.com/../b", "https://github.com/a/..",
    "https://github.com/a/-b", "https://github.com/a/b\n", "https://github.com/a/b c", "https://github.com/a\\b",
    "https://github.com/a/b.lock", "https://gitlab.com/a", "https://localhost/a/b", "https://127.0.0.1/a/b",
    "-oProxyCommand=x", "https://github.com/%2e%2e/b", "https://gitlab.com/a/b/c/d/e/f/g", None, 5,
])
def test_hostile_urls_rejected(url):
    with pytest.raises(gh.InvalidRepoURL):
        gh.validate_repo_url(url)  # type: ignore[arg-type]


def test_parse_repo_spec():
    assert gh.parse_repo_spec("psf/requests").https_url == "https://github.com/psf/requests.git"
    assert gh.parse_repo_spec("https://gitlab.com/g/p").host == "gitlab.com"
    for bad in ("../x", "./a/b", "a/b/c", "a", ".../x", "-a/b"):
        with pytest.raises(gh.InvalidRepoURL):
            gh.parse_repo_spec(bad)


@pytest.mark.parametrize("rev,ok", [("main", True), ("v1.2.3", True), ("a" * 40, True), ("feature/x-y", True),
                                    ("--upload-pack=x", False), ("-x", False), ("a..b", False), ("", False),
                                    ("a b", False), ("a\nb", False), ("x/", False), ("a.lock", False),
                                    ("$(id)", False), ("a;b", False)])
def test_validate_revision(rev, ok):
    if ok:
        assert gh.validate_revision(rev) == rev
    else:
        with pytest.raises(gh.InvalidRepoURL):
            gh.validate_revision(rev)


# --------------------------------------------------------------------------- clone against local bare repos

GITENV = {**{k: v for k, v in os.environ.items() if k in ("PATH", "TMPDIR", "HOME")},
          "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
          "GIT_COMMITTER_EMAIL": "t@example.com", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def git(*args, cwd=None):
    out = subprocess.run(["git", "-c", "init.defaultBranch=main", *args], cwd=cwd, env=GITENV, capture_output=True,
                         text=True, check=True)
    return out.stdout.strip()


@pytest.fixture(scope="module")
def bare(tmp_path_factory):
    base = tmp_path_factory.mktemp("gitsrc")
    work = base / "work"
    work.mkdir()
    git("init", "-q", cwd=work)
    (work / "app.py").write_text("print('v1')\n")
    (work / "hook.sh").write_text("#!/bin/sh\ntouch /nonexistent-should-not-run\n")
    git("add", ".", cwd=work)
    git("commit", "-qm", "one", cwd=work)
    first = git("rev-parse", "HEAD", cwd=work)
    (work / "app.py").write_text("print('v2')\n")
    (work / "big.bin").write_bytes(os.urandom(300 * 1024))
    os.symlink("/etc/passwd", work / "link")
    git("add", ".", cwd=work)
    git("commit", "-qm", "two", cwd=work)
    second = git("rev-parse", "HEAD", cwd=work)
    git("tag", "v1", first, cwd=work)
    bare_dir = base / "origin.git"
    git("clone", "-q", "--bare", str(work), str(bare_dir))
    git("config", "uploadpack.allowAnySHA1InWant", "true", cwd=bare_dir)
    return {"path": str(bare_dir), "first": first, "second": second}


def test_clone_unpinned_local(tmp_path, bare):
    dest = tmp_path / "c"
    res = gh.clone_repo(bare["path"], dest, allow_local=True, max_size_kb=None)
    assert res.sha == bare["second"] and not res.pinned and res.size_kb >= 300
    assert (dest / "app.py").read_text() == "print('v2')\n"
    # shallow
    assert git("rev-list", "--count", "HEAD", cwd=dest) == "1"
    # hardening persisted in the checkout; symlink checked out as a plain file, not a link
    assert git("config", "--local", "core.hooksPath", cwd=dest) == os.devnull
    assert not os.path.islink(dest / "link")
    assert git("config", "--local", "protocol.file.allow", cwd=dest) == "never"


def test_clone_pinned_sha_and_tag_and_branch(tmp_path, bare):
    r1 = gh.clone_repo(bare["path"], tmp_path / "a", revision=bare["first"], allow_local=True)
    assert r1.sha == bare["first"] and r1.pinned
    assert (tmp_path / "a" / "app.py").read_text() == "print('v1')\n"
    assert not (tmp_path / "a" / "big.bin").exists()
    r2 = gh.clone_repo(bare["path"], tmp_path / "b", revision="v1", allow_local=True)
    assert r2.sha == bare["first"]
    r3 = gh.clone_repo(bare["path"], tmp_path / "c", revision="main", allow_local=True)
    assert r3.sha == bare["second"]


def test_clone_pinned_missing_revision_cleans_up(tmp_path, bare):
    dest = tmp_path / "x"
    with pytest.raises(gh.CloneError) as e:
        gh.clone_repo(bare["path"], dest, revision="f" * 40, allow_local=True)
    assert e.value.kind in ("revision_mismatch", "git_failed")
    assert not dest.exists()
    with pytest.raises(gh.CloneError) as e2:
        gh.clone_repo(bare["path"], dest, revision="no-such-branch", allow_local=True)
    assert e2.value.kind == "revision_mismatch" and not dest.exists()


def test_clone_size_cap_before_and_after(tmp_path, bare):
    calls = []

    def no_run(*a, **k):
        calls.append(a)
        raise AssertionError("must not run git")

    with pytest.raises(gh.CloneError) as e:
        gh.clone_repo("https://github.com/o/r", tmp_path / "p", size_kb=5000, max_size_kb=1000, runner=no_run)
    assert e.value.kind == "too_large" and not calls
    with pytest.raises(gh.CloneError) as e:
        gh.clone_repo("https://github.com/o/r", tmp_path / "p", size_lookup=lambda: 5000, max_size_kb=1000, runner=no_run)
    assert e.value.kind == "too_large" and not calls
    # lookup failure falls through to the post-clone check
    dest = tmp_path / "post"
    with pytest.raises(gh.CloneError) as e:
        gh.clone_repo(bare["path"], dest, allow_local=True, max_size_kb=100, size_lookup=lambda: 1 / 0)
    assert e.value.kind == "too_large" and "checked-out" in e.value.detail and not dest.exists()
    ok = gh.clone_repo(bare["path"], tmp_path / "ok", allow_local=True, max_size_kb=1000, size_kb=10)
    assert ok.size_kb <= 1000


def _gone(pid, seconds=5.0):
    import time as _time
    deadline = _time.monotonic() + seconds
    while _time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        _time.sleep(0.05)
    return False


def _wait_for(predicate, seconds=5.0):
    import time as _time
    deadline = _time.monotonic() + seconds
    while _time.monotonic() < deadline:
        if predicate():
            return True
        _time.sleep(0.02)
    return False


def test_a_running_command_is_registered_and_terminating_kills_its_whole_group(tmp_path):
    import threading

    child = tmp_path / "child.pid"
    results = []
    script = "sleep 30 & echo $! > %s; wait" % child
    thread = threading.Thread(target=lambda: results.append(
        gh.run_command(["sh", "-c", script], str(tmp_path), dict(os.environ), timeout=60)))
    thread.start()
    assert _wait_for(lambda: child.exists() and child.read_text().strip() and gh._LIVE_COMMANDS)
    assert gh.terminate_live_commands() == 1
    thread.join(10)
    assert not thread.is_alive() and results[0].returncode != 0
    assert _gone(int(child.read_text().strip()))                 # the command's own child died with its group
    assert gh._LIVE_COMMANDS == {} and gh.terminate_live_commands() == 0


@pytest.mark.parametrize("stderr,kind", [
    ("remote: Repository not found.\nfatal: repository 'https://github.com/o/r.git/' not found", "not_found"),
    ("remote: Repository 'o/r' is disabled.\nremote: Please ask the owner to check their account.\n"
     "fatal: unable to access 'https://github.com/o/r/': The requested URL returned error: 403", "not_found"),
    ("error: cannot stat '# A title that someone committed as a file name ...': File name too long\n"
     "fatal: unable to checkout working tree\nwarning: Clone succeeded, but checkout failed.", "name_too_long"),
    ("error: RPC failed; curl 92 HTTP/2 stream 5 was not closed cleanly: CANCEL (err 8)\n"
     "error: 19 bytes of body are still expected\nfetch-pack: unexpected disconnect while reading sideband packet",
     "network"),
    ("fatal: unable to access 'https://github.com/o/r/': Could not resolve host: github.com", "network"),
    ("fatal: unable to access 'https://github.com/o/r/': Failure when receiving data from the peer", "network"),
    ("fatal: something else went wrong", "git_failed"),
])
def test_a_failed_clone_is_classified_by_what_git_printed(stderr, kind):
    assert gh._clone_failure_kind(stderr) == kind


def test_a_pinned_fetch_that_broke_off_is_the_networks_failure(tmp_path):
    """As observed for a large repository on a saturated link: the fetch of the pinned commit broke off three times
    in the same way, and each time spent one of the repository's attempts as a git failure."""
    stderr = ("error: RPC failed; curl 92 HTTP/2 stream 3 was not closed cleanly: CANCEL (err 8)\n"
              "fatal: early EOF\nfatal: fetch-pack: invalid index-pack output\n")

    def runner(cmd, cwd, env, timeout):
        if "fetch" in cmd:
            return gh.CommandResult(128, "", stderr)
        return gh.CommandResult(0, "", "")

    dest = tmp_path / "checkout"
    with pytest.raises(gh.CloneError) as err:
        gh.clone_repo("https://github.com/o/r", dest, revision="a" * 40, runner=runner, max_size_kb=None)
    assert err.value.kind == "network" and "RPC failed" in err.value.detail and not dest.exists()


def test_a_repository_without_any_commit_is_empty(tmp_path):
    bare = tmp_path / "empty.git"
    subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)
    with pytest.raises(gh.CloneError) as e:
        gh.clone_repo(str(bare), tmp_path / "x", allow_local=True)
    assert e.value.kind == "empty" and not (tmp_path / "x").exists()


def test_a_size_of_zero_is_unknown_and_the_lookup_decides(tmp_path):
    """GitHub's search reports 0 for a repository whose size it has not computed yet: it is not a small one."""
    ran = []

    class Stop(Exception):
        pass

    def recording(*a, **k):
        ran.append(a)
        raise Stop()

    with pytest.raises(gh.CloneError) as e:
        gh.clone_repo("https://github.com/o/r", tmp_path / "big", size_kb=0, size_lookup=lambda: 203944,
                      max_size_kb=30000, runner=recording)
    assert e.value.kind == "too_large" and "203944" in e.value.detail and not ran
    with pytest.raises(Stop):                              # still 0 for GitHub: an empty repository clones
        gh.clone_repo("https://github.com/o/r", tmp_path / "empty", size_kb=0, size_lookup=lambda: 0,
                      max_size_kb=30000, runner=recording)
    assert ran


@pytest.mark.parametrize("url", ["file:///etc", "ext::sh -c id", "https://user:pw@github.com/a/b", "http://github.com/a/b",
                                 "git@github.com:a/b", "https://evil.example/a/b", "/abs/local", "./rel"])
def test_clone_rejects_hostile_urls_without_running_git(tmp_path, url):
    def no_run(*a, **k):
        raise AssertionError("git must not run for a rejected URL")

    with pytest.raises(gh.CloneError) as e:
        gh.clone_repo(url, tmp_path / "d", runner=no_run)  # allow_local False
    assert e.value.kind == "invalid_url" and not (tmp_path / "d").exists()


def test_clone_local_requires_existing_path_and_valid_revision(tmp_path, bare):
    with pytest.raises(gh.CloneError) as e:
        gh.clone_repo(str(tmp_path / "missing"), tmp_path / "d", allow_local=True)
    assert e.value.kind == "invalid_url"
    # allow_local never admits URL-ish schemes
    with pytest.raises(gh.CloneError):
        gh.clone_repo("file://" + bare["path"], tmp_path / "d2", allow_local=True)
    with pytest.raises(gh.CloneError) as e:
        gh.clone_repo(bare["path"], tmp_path / "d3", revision="--upload-pack=x", allow_local=True)
    assert e.value.kind == "invalid_revision"


def test_clone_nonempty_destination_refused_and_untouched(tmp_path, bare):
    dest = tmp_path / "d"
    dest.mkdir()
    (dest / "keep.txt").write_text("x")
    with pytest.raises(gh.CloneError):
        gh.clone_repo(bare["path"], dest, allow_local=True)
    assert (dest / "keep.txt").exists()


def test_clone_command_construction_with_fake_runner(tmp_path):
    seen = []

    def runner(argv, cwd, env, timeout):
        seen.append((list(argv), dict(env), timeout))
        if "rev-parse" in argv:
            return gh.CommandResult(0, "a" * 40 + "\n")
        if "clone" in argv:
            Path(argv[-1]).mkdir(parents=True, exist_ok=True)
        return gh.CommandResult(0)

    res = gh.clone_repo("https://github.com/o/r", tmp_path / "d", runner=runner, timeout=50,
                        env={"GITHUB_TOKEN": "tok", "PATH": "/bin"})
    assert res.sha == "a" * 40
    clone_argv, env, timeout = seen[0]
    flat = " ".join(clone_argv)
    assert "clone -q --depth 1 --single-branch --no-tags --no-recurse-submodules https://github.com/o/r.git" in flat
    assert "core.hooksPath=%s" % os.devnull in flat and "protocol.file.allow=never" in flat
    assert "protocol.ext.allow=never" in flat and "filter.lfs.smudge=" in flat
    assert all("tok" not in a for argv, _, _ in seen for a in argv)
    assert all("GITHUB_TOKEN" not in e for _, e, _ in seen)
    assert 0 < timeout <= 50


def test_clone_timeout_and_missing_git(tmp_path):
    def slow(argv, cwd, env, timeout):
        return gh.CommandResult(-9, "", "", timed_out=True)

    with pytest.raises(gh.CloneError) as e:
        gh.clone_repo("https://github.com/o/r", tmp_path / "d", runner=slow)
    assert e.value.kind == "timeout"
    with pytest.raises(gh.CloneError) as e:
        gh.clone_repo("https://github.com/o/r", tmp_path / "d", runner=lambda *a: gh.CommandResult(127, "", "nf"))
    assert e.value.kind == "git_missing"


def test_run_command_timeout_kills_process_group(tmp_path):
    import sys
    script = "import time,subprocess,sys;subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']);time.sleep(30)"
    res = gh.run_command([sys.executable, "-c", script], None, dict(os.environ), 1.0)
    assert res.timed_out and res.returncode != 0
    ok = gh.run_command([sys.executable, "-c", "print('hi')"], None, dict(os.environ), 20)
    assert ok.returncode == 0 and ok.stdout.strip() == "hi"
    assert gh.run_command(["definitely-not-a-binary-xyz"], None, {}, 5).returncode == 127


def test_dir_size_excludes_git(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "pack").write_bytes(b"x" * 10240)
    (tmp_path / "a").write_bytes(b"x" * 2048)
    assert gh.dir_size_kb(tmp_path) == 2
    assert gh.dir_size_kb(tmp_path, skip_git=False) == 12


def test_a_body_cut_mid_read_is_a_retryable_network_error(monkeypatch):
    import http.client

    from pyspector.online import github as G

    class Cut:
        status = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            raise http.client.IncompleteRead(b"x" * 10, 90)

    monkeypatch.setattr(G._OPENER, "open", lambda request, timeout=None: Cut())
    with pytest.raises(OSError, match="IncompleteRead"):
        G.UrllibClient().get("https://api.github.com/search/repositories", {}, 5.0)


# --------------------------------------------------------------------------------------------
# GraphQL
# --------------------------------------------------------------------------------------------

class Posts:
    """Scripted POST transport: each answer in turn (an ``HttpResponse`` or an exception)."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.sent = []

    def post(self, url, headers, body, timeout):
        import json

        self.sent.append((url, dict(headers), json.loads(body)))
        out = self.answers.pop(0)
        if isinstance(out, Exception):
            raise out
        return out


def graphql_client(http):
    sleeps = []
    client = gh.GitHubClient(http, token="tok-123", sleep=sleeps.append, clock=lambda: 1000.0 + sum(sleeps),
                             core_interval=0)
    return client, sleeps


def answer(body, headers=None):
    import json

    return gh.HttpResponse(200, headers or {}, json.dumps(body).encode("utf-8"))


def test_a_graphql_query_is_posted_and_answers_its_data_with_the_errors_of_its_failed_parts():
    # GitHub's answer when the owner has no profile repository: the other parts' data and one error for that part
    body = {"data": {"repository": {"isSecurityPolicyEnabled": False}, "profile": None},
            "errors": [{"type": "NOT_FOUND", "path": ["profile"],
                        "message": "Could not resolve to a Repository with the name 'pallets/pallets'."}]}
    http = Posts(answer(body))
    client, _ = graphql_client(http)
    assert client.graphql("query($owner: String!) { x }", {"owner": "pallets"}) == (body["data"], body["errors"])
    url, headers, sent = http.sent[0]
    assert url == "https://api.github.com/graphql" and headers["Authorization"] == "Bearer tok-123"
    assert sent == {"query": "query($owner: String!) { x }", "variables": {"owner": "pallets"}}


def test_a_spent_graphql_budget_waits_for_its_reset_and_retries():
    limited = {"errors": [{"type": "RATE_LIMITED", "message": "API rate limit exceeded for user ID 1."}]}
    http = Posts(answer(limited, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1300"}),
                 answer({"data": {"repository": None}}))
    client, sleeps = graphql_client(http)
    assert client.graphql("{ x }", {}) == ({"repository": None}, [])
    assert sleeps == [301.0] and len(http.sent) == 2


def test_the_graphql_rate_limit_answer_github_gives_waits_for_its_reset():
    # how GitHub answered a spent GraphQL budget on 2026-12-11: HTTP 200, type RATE_LIMIT, code graphql_rate_limit
    limited = {"errors": [{"type": "RATE_LIMIT", "code": "graphql_rate_limit",
                           "message": "API rate limit already exceeded for user ID 1."}]}
    http = Posts(answer(limited, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1300"}),
                 answer({"data": {"repository": None}}))
    client, sleeps = graphql_client(http)
    assert client.graphql("{ x }", {}) == ({"repository": None}, [])
    assert sleeps == [301.0] and len(http.sent) == 2
    # a reset further away than the client waits: the caller learns how long the budget stays spent
    late = Posts(answer(limited, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "3000"}))
    client, _ = graphql_client(late)
    with pytest.raises(gh.RateLimitExceeded) as raised:
        client.graphql("{ x }", {})
    assert raised.value.wait == 2001.0


def test_a_graphql_answer_without_data_is_an_error():
    refused = {"errors": [{"type": "INTROSPECTION_LIMIT_EXCEEDED",
                           "message": "Introspection fields may only be used 2 times"}]}
    client, _ = graphql_client(Posts(answer(refused)))
    with pytest.raises(gh.GitHubError, match="no data .*Introspection"):
        client.graphql("{ x }", {})


def test_the_transport_posts_the_body_over_https_only(monkeypatch):
    from pyspector.online import github as G

    seen = []

    class Answer:
        status = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b'{"data": {}}'

    monkeypatch.setattr(G._OPENER, "open", lambda request, timeout=None: seen.append(request) or Answer())
    resp = G.UrllibClient().post("https://api.github.com/graphql", {"X-Test": "1"}, b'{"query": "{ x }"}', 5.0)
    assert resp.status == 200 and resp.json() == {"data": {}}
    assert seen[0].get_method() == "POST" and seen[0].data == b'{"query": "{ x }"}'
    with pytest.raises(OSError, match="non-https"):
        G.UrllibClient().post("http://api.github.com/graphql", {}, b"{}", 5.0)
    assert len(seen) == 1
