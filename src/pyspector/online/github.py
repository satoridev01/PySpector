"""GitHub access: token handling, REST client with rate limiting, URL validation and safe cloning.

Invariants:
* The token comes only from ``GITHUB_TOKEN`` / ``GH_TOKEN``.  It is used solely as an HTTP
  ``Authorization`` header on API calls made by ``GitHubClient``; it is never put on a command line,
  in the environment given to git, in a URL, in an event, or in an exception message (``redact``).
* ``validate_repo_url`` accepts only ``https://github.com/o/r`` and ``https://gitlab.com/...``
  (no credentials, port, query, fragment, ``file://``, ``ssh``, ``ext::``).  Local paths are accepted
  only by callers that pass ``allow_local=True`` (``--local-only`` mode).
* ``clone_repo`` never runs hooks, never recurses into submodules, never smudges LFS, disables
  symlink checkout, scrubs the environment given to git, enforces timeouts, checks the size before
  (API-reported / injected lookup) and after cloning, removes the destination on failure, and
  returns the pinned commit sha.  The command runner is injectable.
* The HTTP client is a ``Protocol``; tests inject fakes and never touch the network.
"""
from __future__ import annotations

import atexit
import http.client
import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

try:  # Protocol is 3.8+, kept guarded for clarity only.
    from typing import Protocol
except ImportError:  # pragma: no cover
    Protocol = object  # type: ignore

API_URL = "https://api.github.com"
USER_AGENT = "pyspector-online"
ALLOWED_HOSTS = ("github.com", "gitlab.com")
TOKEN_ENV_VARS = ("GITHUB_TOKEN", "GH_TOKEN")
SEARCH_INTERVAL = 2.1
CORE_INTERVAL = 0.05
MAX_RETRIES = 5
DEFAULT_CLONE_TIMEOUT = 120.0
DEFAULT_MAX_SIZE_KB = 100 * 1024


# ---------------------------------------------------------------------------- token

def get_token(env: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """The GitHub token from ``GITHUB_TOKEN`` then ``GH_TOKEN`` (stripped), or ``None``."""
    source = os.environ if env is None else env
    for name in TOKEN_ENV_VARS:
        value = (source.get(name) or "").strip()
        if value:
            return value
    return None


def redact(text: str, token: Optional[str]) -> str:
    """``text`` with the token (and any ``Bearer``/``token`` header shape) removed."""
    out = text or ""
    if token:
        out = out.replace(token, "***")
    out = re.sub(r"(?i)(bearer|token)\s+[A-Za-z0-9_\-\.]{20,}", r"\1 ***", out)
    out = re.sub(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b", "***", out)
    return out


# ---------------------------------------------------------------------------- HTTP

@dataclass
class HttpResponse:
    status: int
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    def header(self, name: str, default: Optional[str] = None) -> Optional[str]:
        low = name.lower()
        for k, v in self.headers.items():
            if k.lower() == low:
                return v
        return default

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8")) if self.body else None


class HttpClient(Protocol):
    """Minimal transport: ``get``/``post`` return a response for any HTTP status and raise ``OSError`` for
    transport failures."""

    def get(self, url: str, headers: Mapping[str, str], timeout: float) -> HttpResponse: ...

    def post(self, url: str, headers: Mapping[str, str], body: bytes, timeout: float) -> HttpResponse: ...


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to https URLs, and never forward ``Authorization``/``Cookie`` to another host (the
    default handler copies every header, so a redirect off api.github.com would leak the token)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if not newurl.lower().startswith("https://"):
            return None
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).netloc.lower() != urllib.parse.urlsplit(
                req.full_url).netloc.lower():
            for name in list(new.headers):
                if name.lower() in ("authorization", "cookie", "proxy-authorization"):
                    del new.headers[name]
            for name in list(new.unredirected_hdrs):
                if name.lower() in ("authorization", "cookie", "proxy-authorization"):
                    del new.unredirected_hdrs[name]
        return new


_OPENER = urllib.request.build_opener(_SafeRedirect)


class UrllibClient:
    """Default transport (only used for real runs)."""

    def get(self, url: str, headers: Mapping[str, str], timeout: float) -> HttpResponse:
        return self._send(urllib.request.Request(url, headers=dict(headers)), timeout)

    def post(self, url: str, headers: Mapping[str, str], body: bytes, timeout: float) -> HttpResponse:
        return self._send(urllib.request.Request(url, data=body, headers=dict(headers), method="POST"), timeout)

    @staticmethod
    def _send(request: urllib.request.Request, timeout: float) -> HttpResponse:
        if not request.full_url.startswith("https://"):
            raise OSError("refusing non-https URL")
        try:
            with _OPENER.open(request, timeout=timeout) as resp:  # noqa: S310 - https enforced above
                return HttpResponse(resp.status, dict(resp.headers.items()), resp.read())
        except urllib.error.HTTPError as err:
            try:
                body = err.read() or b""
            except (http.client.HTTPException, OSError):
                body = b""
            return HttpResponse(err.code, dict(err.headers.items()) if err.headers else {}, body)
        except (urllib.error.URLError, TimeoutError) as err:
            raise OSError(str(err)) from None
        except http.client.HTTPException as err:
            # a connection cut mid-body (IncompleteRead, BadStatusLine, ...) is a transient network error: the
            # caller retries it like any other (it is not an OSError, so it would otherwise abort the whole run)
            raise OSError("%s: %s" % (type(err).__name__, err)) from None


class GitHubError(RuntimeError):
    def __init__(self, message: str, status: int = 0) -> None:
        super().__init__(message)
        self.status = status


class RateLimitExceeded(GitHubError):
    """A rate-limit wait longer than the configured cap was required."""

    def __init__(self, wait: float) -> None:
        super().__init__("GitHub rate limit: would need to wait %.0fs" % wait, 429)
        self.wait = wait


#: The error types GitHub's GraphQL answers a spent budget with (HTTP 200): "RATE_LIMITED", and "RATE_LIMIT" with
#: code "graphql_rate_limit" ("API rate limit already exceeded for user ID ...").
_GRAPHQL_RATE_LIMITS = ("RATE_LIMITED", "RATE_LIMIT")


def _graphql_rate_limited(answer: Any) -> bool:
    return isinstance(answer, dict) and any(isinstance(e, dict) and e.get("type") in _GRAPHQL_RATE_LIMITS
                                            for e in answer.get("errors") or [])


class GitHubClient:
    """Read-only client (REST GETs and GraphQL queries) with pacing, rate-limit waits and retries.  ``sleep``/``clock``
    are injectable."""

    def __init__(self, http: Optional[HttpClient] = None, *, token: Optional[str] = None,
                 api_url: str = API_URL, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.time, search_interval: float = SEARCH_INTERVAL,
                 core_interval: float = CORE_INTERVAL, max_wait: float = 900.0, retries: int = MAX_RETRIES,
                 timeout: float = 20.0, should_stop: Callable[[], bool] = lambda: False) -> None:
        self.http = http or UrllibClient()
        self._token = token
        self.api_url = api_url.rstrip("/")
        self.sleep = sleep
        self.clock = clock
        self.intervals = {"search": search_interval, "core": core_interval, "graphql": core_interval}
        self._next_ok = {"search": 0.0, "core": 0.0, "graphql": 0.0}
        self.max_wait = max_wait
        self.retries = retries
        self.timeout = timeout
        self.should_stop = should_stop
        self.requests = 0
        self.waited = 0.0

    def __repr__(self) -> str:
        return "GitHubClient(api_url=%r, authenticated=%s)" % (self.api_url, bool(self._token))

    @property
    def authenticated(self) -> bool:
        return bool(self._token)

    def _headers(self) -> Dict[str, str]:
        h = {"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT, "X-GitHub-Api-Version": "2022-11-28"}
        if self._token:
            h["Authorization"] = "Bearer " + self._token
        return h

    def _wait(self, seconds: float) -> None:
        if seconds <= 0:
            return
        if seconds > self.max_wait:
            raise RateLimitExceeded(seconds)
        self.waited += seconds
        self.sleep(seconds)

    def get_json(self, path: str, params: Optional[Mapping[str, Any]] = None, *, bucket: str = "core") -> Any:
        """GET ``path`` (``/search/repositories``) -> parsed JSON.  Raises ``GitHubError`` for non-retryable
        statuses (404 included) and when retries are exhausted."""
        url = self.api_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        return self._request(path, lambda: self.http.get(url, self._headers(), self.timeout), bucket)

    def graphql(self, query: str, variables: Mapping[str, Any]) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """POST a GraphQL ``query`` -> ``(data, errors)``: GitHub answers a query whose parts failed (a repository
        that does not exist) with the data of the others and one error per failed part.  Raises ``GitHubError``
        when GitHub answers no data (an invalid query, a missing token) and when retries are exhausted."""
        body = json.dumps({"query": query, "variables": dict(variables)}).encode("utf-8")
        answer = self._request("/graphql", lambda: self.http.post(self.api_url + "/graphql", self._headers(), body,
                                                                  self.timeout), "graphql")
        data = answer.get("data") if isinstance(answer, dict) else None
        errors = [e for e in (answer.get("errors") or []) if isinstance(e, dict)] if isinstance(answer, dict) else []
        if not isinstance(data, dict):
            raise GitHubError("GitHub GraphQL answered no data (%s)" % "; ".join(
                redact(str(e.get("message") or e.get("type") or ""), self._token)[:200] for e in errors[:3]))
        return data, errors

    def _request(self, path: str, send: Callable[[], HttpResponse], bucket: str) -> Any:
        last = "no attempt"
        for attempt in range(self.retries):
            if self.should_stop():
                raise GitHubError("stopped")
            gap = self._next_ok[bucket] - self.clock()
            self._wait(gap)
            self._next_ok[bucket] = self.clock() + self.intervals[bucket]
            self.requests += 1
            try:
                resp = send()
            except OSError as err:
                last = "network error: %s" % redact(str(err), self._token)
                self._wait(min(2.0 ** attempt, 30.0))
                continue
            if 200 <= resp.status < 300:
                try:
                    answer = resp.json()
                except ValueError:
                    raise GitHubError("invalid JSON from GitHub", resp.status) from None
                if not _graphql_rate_limited(answer):
                    return answer
                # GraphQL reports its spent budget with a 200 and a RATE_LIMITED error: wait for the reset
                last = "rate limited (GraphQL)"
                self._wait(self._rate_limit_pause(resp, limited=True) or 60.0)
                continue
            pause = self._rate_limit_pause(resp)
            if pause is not None:
                last = "rate limited (status %d)" % resp.status
                self._wait(pause)
                continue
            if resp.status >= 500:
                last = "server error %d" % resp.status
                self._wait(min(2.0 ** attempt, 30.0))
                continue
            raise GitHubError("GitHub API %d for %s" % (resp.status, path), resp.status)
        raise GitHubError("GitHub API failed after %d attempts (%s)" % (self.retries, last))

    def _rate_limit_pause(self, resp: HttpResponse, *, limited: bool = False) -> Optional[float]:
        """Seconds to wait if ``resp`` is a rate-limit response (or, ``limited``, one GitHub said was), else
        ``None``."""
        if resp.status not in (403, 429) and not limited:
            return None
        retry_after = resp.header("Retry-After")
        if retry_after and retry_after.strip().isdigit():
            return float(int(retry_after.strip())) + 1.0
        if resp.header("X-RateLimit-Remaining") == "0":
            try:
                reset = float(resp.header("X-RateLimit-Reset") or 0)
            except ValueError:
                reset = 0.0
            return max(1.0, reset - self.clock() + 1.0)
        if b"rate limit" in (resp.body or b"").lower():
            return 60.0
        return None

    def search_repositories(self, query: str, *, page: int = 1, per_page: int = 100, sort: Optional[str] = None,
                            order: str = "desc") -> Dict[str, Any]:
        params: Dict[str, Any] = {"q": query, "per_page": per_page, "page": page}
        if sort:
            params["sort"] = sort
            params["order"] = order
        data = self.get_json("/search/repositories", params, bucket="search")
        if not isinstance(data, dict):
            raise GitHubError("unexpected search response")
        return data

    def repo_info(self, full_name: str) -> Optional[Dict[str, Any]]:
        """Repository metadata, or ``None`` for 404."""
        try:
            data = self.get_json("/repos/" + full_name)
        except GitHubError as err:
            if err.status == 404:
                return None
            raise
        return data if isinstance(data, dict) else None

    def repo_size_kb(self, full_name: str) -> Optional[int]:
        info = self.repo_info(full_name)
        if info is None:
            return None
        size = info.get("size")
        return size if isinstance(size, int) else None


# ---------------------------------------------------------------------------- URL validation

class InvalidRepoURL(ValueError):
    pass


@dataclass(frozen=True)
class RepoURL:
    host: str
    owner: str
    repo: str
    https_url: str

    @property
    def full_name(self) -> str:
        return "%s/%s" % (self.owner, self.repo)


_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")
_SHORT_RE = re.compile(r"^([A-Za-z0-9_][A-Za-z0-9_.-]{0,99})/([A-Za-z0-9_][A-Za-z0-9_.-]{0,99})$")
_REV_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./+-]{0,199}$")


def validate_revision(rev: str) -> str:
    """A git ref/sha safe to pass to ``git fetch`` (no leading dash, no ``..``, no control chars)."""
    if not isinstance(rev, str) or not _REV_RE.match(rev) or ".." in rev or rev.endswith(".lock") \
            or rev.endswith("/") or "//" in rev:
        raise InvalidRepoURL("invalid revision %r" % (rev,))
    return rev


def validate_repo_url(url: str) -> RepoURL:
    """Parse and validate a remote repository URL; raises ``InvalidRepoURL``."""
    if not isinstance(url, str) or not url or url != url.strip() or len(url) > 300:
        raise InvalidRepoURL("empty or malformed URL")
    if any(ord(c) < 33 or ord(c) == 127 for c in url) or "\\" in url:
        raise InvalidRepoURL("URL contains whitespace, control or backslash characters")
    low = url.lower()
    if "::" in url or not low.startswith("https://"):
        raise InvalidRepoURL("only https://github.com and https://gitlab.com URLs are allowed")
    parts = urllib.parse.urlsplit(url)
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise InvalidRepoURL("URLs with embedded credentials are rejected")
    host = (parts.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise InvalidRepoURL("host %r is not allowed (github.com / gitlab.com only)" % host)
    try:
        port = parts.port
    except ValueError:
        raise InvalidRepoURL("invalid port") from None
    if port is not None or parts.query or parts.fragment or ":" in parts.netloc:
        raise InvalidRepoURL("port, query and fragment are not allowed")
    segments = [s for s in parts.path.split("/") if s != ""]
    if parts.path.endswith("/") and len(segments) >= 2:
        pass
    if segments and segments[-1].endswith(".git"):
        segments[-1] = segments[-1][:-4]
    limit_ok = len(segments) == 2 or (host == "gitlab.com" and 2 <= len(segments) <= 6)
    if not limit_ok:
        raise InvalidRepoURL("URL must be https://%s/<owner>/<repo>" % host)
    for seg in segments:
        if not _NAME_RE.match(seg) or seg in (".", "..") or seg.endswith(".lock"):
            raise InvalidRepoURL("invalid path segment %r" % seg)
    owner = "/".join(segments[:-1])
    repo = segments[-1]
    return RepoURL(host, owner, repo, "https://%s/%s/%s.git" % (host, owner, repo))


def parse_repo_spec(spec: str) -> RepoURL:
    """``owner/repo`` (GitHub shorthand) or a full URL -> ``RepoURL``."""
    m = _SHORT_RE.match(spec or "")
    if m and not (spec.startswith(".") or spec.startswith("/")):
        owner, repo = m.group(1), m.group(2)
        if repo.endswith(".git"):
            repo = repo[:-4]
        if owner in (".", "..") or repo in (".", ".."):
            raise InvalidRepoURL("invalid repository name")
        return validate_repo_url("https://github.com/%s/%s" % (owner, repo))
    return validate_repo_url(spec)


# ---------------------------------------------------------------------------- command runner

@dataclass
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False


CommandRunner = Callable[[Sequence[str], Optional[str], Mapping[str, str], float], CommandResult]


#: The commands :func:`run_command` is running now (clones, fetches), by process group.  The timeout that kills a
#: command lives in the Python process that started it: when that process ends first (a hot swap stops the pass, a
#: job is abandoned) the command goes on alone, and orphaned clones of a finished pass kept downloading 70 to 80 MB
#: each for over twenty minutes.  :func:`terminate_live_commands` kills them, at the end of a pass and at exit.
_LIVE_COMMANDS: Dict[int, "subprocess.Popen[bytes]"] = {}
_LIVE_LOCK = threading.Lock()


def _kill_group(proc: "subprocess.Popen[bytes]") -> None:
    try:
        if os.name == "nt":
            proc.kill()
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        pass


def terminate_live_commands() -> int:
    """Kill the process group of every command :func:`run_command` is running now; returns how many there were."""
    with _LIVE_LOCK:
        live = list(_LIVE_COMMANDS.values())
    for proc in live:
        _kill_group(proc)
    return len(live)


atexit.register(terminate_live_commands)


def run_command(argv: Sequence[str], cwd: Optional[str], env: Mapping[str, str], timeout: float) -> CommandResult:
    """Default runner: no shell, new process group, whole group killed on timeout (and by
    :func:`terminate_live_commands`)."""
    kwargs: Dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(list(argv), cwd=cwd, env=dict(env), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
    except FileNotFoundError as err:
        return CommandResult(127, "", str(err))
    with _LIVE_LOCK:
        _LIVE_COMMANDS[proc.pid] = proc
    try:
        out, err = proc.communicate(timeout=timeout)
        return CommandResult(proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"))
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        try:
            out, err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            out, err = b"", b""
        return CommandResult(-9, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), timed_out=True)
    finally:
        with _LIVE_LOCK:
            _LIVE_COMMANDS.pop(proc.pid, None)


# ---------------------------------------------------------------------------- clone

class CloneError(RuntimeError):
    """``kind`` is one of: invalid_url, invalid_revision, too_large, timeout, git_missing, git_failed,
    revision_mismatch, not_found (GitHub will not serve it: deleted, private or disabled since discovery),
    name_too_long (a file name the file system cannot hold), empty (no commit to check out), network (the network
    failed under the clone, as a timeout does)."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__("%s: %s" % (kind, message))
        self.kind = kind
        self.detail = message


#: What git prints when GitHub will not serve the repository (deleted or made private since the search found it, or
#: disabled): retrying cannot help, yet on the online run 3,913 repositories were tried three times each this way.
_NOT_FOUND = re.compile(r"remote: Repository not found|fatal: repository '[^']*' not found|"
                        r"remote: Repository '[^']*' is disabled", re.I)
#: A file whose name is longer than the file system allows ("cannot stat '...': File name too long") cannot be
#: checked out: the clone fails the same way every time.
_NAME_TOO_LONG = re.compile(r"File name too long", re.I)
#: What git prints when the network failed under the clone (the transfer broke off, or the host did not resolve):
#: on a degraded link "RPC failed; curl 92 HTTP/2 stream ... was not closed cleanly ... unexpected disconnect while
#: reading sideband packet" was the most common clone failure after timeouts.
_NETWORK = re.compile(r"RPC failed|unexpected disconnect|Could not resolve host|"
                      r"Failure when receiving data from the peer", re.I)
#: A clone of a repository without any commit has no HEAD to check out.
_NO_COMMIT = re.compile(r"ambiguous argument 'HEAD': unknown revision", re.I)


def _clone_failure_kind(stderr: Optional[str]) -> str:
    """The :class:`CloneError` kind of a failed clone, from everything git printed."""
    text = stderr or ""
    if _NOT_FOUND.search(text):
        return "not_found"
    if _NAME_TOO_LONG.search(text):
        return "name_too_long"
    if _NETWORK.search(text):
        return "network"
    return "git_failed"


@dataclass
class CloneResult:
    path: Path
    sha: str
    size_kb: int
    duration_s: float
    pinned: bool


_ENV_KEEP = ("PATH", "SYSTEMROOT", "COMSPEC", "PATHEXT", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "HTTPS_PROXY",
             "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR",
             "GIT_SSL_CAINFO")


def git_env(base: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """Allow-listed environment for git: no tokens, no user/system config, no prompts, https only."""
    source = os.environ if base is None else base
    env = {k: source[k] for k in _ENV_KEEP if k in source}
    env.update({
        "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_LFS_SKIP_SMUDGE": "1", "GIT_ALLOW_PROTOCOL": "https", "GCM_INTERACTIVE": "never",
        "HOME": os.devnull if os.name != "nt" else env.get("TEMP", ""), "GIT_ASKPASS": "echo",
    })
    return env


#: Concurrent network clones.  GitHub throttles anonymous clones per IP: on a 20-CPU host with 45 slots, repositories
#: with nothing to verify finish in seconds and the run cloned over 10 per second until every clone got HTTP 401.
CLONE_CONCURRENCY = int(os.environ.get("PYSPECTOR_CLONE_CONCURRENCY", "8") or 8)
_CLONE_SLOTS = threading.BoundedSemaphore(max(1, CLONE_CONCURRENCY))


def _authenticate(genv: Dict[str, str], source: str, env: Optional[Mapping[str, str]]) -> None:
    """Clone github.com with the run's token (authenticated clones are not throttled like anonymous ones).  The
    header travels in git's environment (``GIT_CONFIG_*``), never on the command line (``ps``) nor in any file, and only
    to github.com; repository code never runs during a clone (hooks are disabled)."""
    token = get_token(env)
    if not token or not source.startswith("https://github.com/"):
        return
    import base64

    basic = base64.b64encode(("x-access-token:%s" % token).encode("utf-8")).decode("ascii")
    index = int(genv.get("GIT_CONFIG_COUNT", "0") or 0)
    genv["GIT_CONFIG_KEY_%d" % index] = "http.https://github.com/.extraheader"
    genv["GIT_CONFIG_VALUE_%d" % index] = "AUTHORIZATION: basic %s" % basic
    genv["GIT_CONFIG_COUNT"] = str(index + 1)


def _safe_config(*, allow_file: bool) -> List[str]:
    cfg = [
        "core.hooksPath=%s" % os.devnull,
        "protocol.file.allow=%s" % ("always" if allow_file else "never"),
        "protocol.ext.allow=never",
        "core.symlinks=false",
        "core.fsmonitor=false",
        "submodule.recurse=false",
        "filter.lfs.required=false", "filter.lfs.smudge=", "filter.lfs.process=", "filter.lfs.clean=",
        "credential.helper=",
        "advice.detachedHead=false",
    ]
    args: List[str] = []
    for item in cfg:
        args += ["-c", item]
    return args


def dir_size_kb(path: Path, *, skip_git: bool = True) -> int:
    total = 0
    for root, dirs, files in os.walk(str(path)):
        if skip_git and ".git" in dirs:
            dirs.remove(".git")
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return (total + 1023) // 1024


def _tail(text: str, limit: int = 600) -> str:
    text = (text or "").strip()
    return text[-limit:]


def _local_source(path: str) -> str:
    p = Path(path).expanduser()
    if not p.exists():
        raise CloneError("invalid_url", "local path does not exist: %s" % path)
    return p.resolve().as_uri()


def clone_repo(url: str, dest: Any, *, revision: Optional[str] = None, timeout: float = DEFAULT_CLONE_TIMEOUT,
               max_size_kb: Optional[int] = DEFAULT_MAX_SIZE_KB, size_kb: Optional[int] = None,
               size_lookup: Optional[Callable[[], Optional[int]]] = None, allow_local: bool = False,
               runner: Optional[CommandRunner] = None, env: Optional[Mapping[str, str]] = None,
               git: str = "git") -> CloneResult:
    """Shallow, hardened clone of ``url`` into the (non-existing or empty) ``dest``.

    ``revision`` pins a commit/branch/tag (fetched with ``--depth 1``).  ``size_kb`` (GitHub-reported; 0 is
    unknown) or else ``size_lookup()`` is checked against ``max_size_kb`` before any network clone; the checked-out
    tree is measured afterwards as well.  ``allow_local=True`` additionally accepts an existing local
    directory/bare repository (never remote ``file://`` URLs given as text).
    """
    run = runner or run_command
    dest_path = Path(dest)
    started = time.monotonic()
    local = False
    if isinstance(url, str) and "://" not in url and "::" not in url and allow_local and \
            (os.path.isabs(url) or url.startswith(("./", "../", "~"))):
        source = _local_source(url)
        local = True
    else:
        try:
            source = validate_repo_url(url).https_url
        except InvalidRepoURL as err:
            raise CloneError("invalid_url", str(err)) from None
    if revision:
        try:
            validate_revision(revision)
        except InvalidRepoURL as err:
            raise CloneError("invalid_revision", str(err)) from None

    if max_size_kb is not None:
        # GitHub's search reports 0 for a repository whose size it has not computed yet: an unknown size, not a small
        # one (repositories of hundreds of MB to over a GB came with it, and their clones ran out of time)
        known = size_kb if size_kb else None
        if known is None and size_lookup is not None:
            try:
                known = size_lookup()
            except Exception:
                known = None
        if known is not None and known > max_size_kb:
            raise CloneError("too_large", "repository is %d KiB, limit is %d KiB" % (known, max_size_kb))

    if dest_path.exists():
        if any(dest_path.iterdir()):
            raise CloneError("git_failed", "destination exists and is not empty: %s" % dest_path)
    dest_path.parent.mkdir(parents=True, exist_ok=True)

    genv = git_env(env)
    if local:
        genv["GIT_ALLOW_PROTOCOL"] = "file"
    else:
        _authenticate(genv, source, env)
    cfg = _safe_config(allow_file=local)

    def git_run(args: Sequence[str], cwd: Optional[str], budget: float) -> CommandResult:
        network = not local and args and args[0] in ("clone", "fetch")
        if network:
            _CLONE_SLOTS.acquire()
        try:
            res = run([git] + cfg + list(args), cwd, genv, max(1.0, budget))
        finally:
            if network:
                _CLONE_SLOTS.release()
        if res.timed_out:
            raise CloneError("timeout", "git %s exceeded %.0fs" % (args[0], timeout))
        if res.returncode == 127:
            raise CloneError("git_missing", "git executable not found")
        return res

    def remaining() -> float:
        return timeout - (time.monotonic() - started)

    try:
        if revision:
            dest_path.mkdir(parents=True, exist_ok=True)
            steps = [(["init", "-q", str(dest_path)], None),
                     (["remote", "add", "origin", source], str(dest_path)),
                     (["fetch", "-q", "--depth", "1", "--no-tags", "--no-recurse-submodules", "origin", revision],
                      str(dest_path)),
                     (["checkout", "-q", "--detach", "FETCH_HEAD"], str(dest_path))]
            for args, cwd in steps:
                res = git_run(args, cwd, remaining())
                if res.returncode != 0:
                    kind = "git_failed"
                    err = _tail(res.stderr)
                    if args[0] == "fetch" and re.search(r"couldn't find remote ref|not our ref|unadvertised|"
                                                        r"invalid refspec|bad object", err, re.I):
                        kind = "revision_mismatch"
                    elif args[0] == "fetch":
                        # a pinned fetch fails as a clone does: one that broke off is the network's failure
                        kind = _clone_failure_kind(res.stderr)
                    raise CloneError(kind, "git %s failed: %s" % (args[0], err))
        else:
            args = ["clone", "-q", "--depth", "1", "--single-branch", "--no-tags", "--no-recurse-submodules",
                    source, str(dest_path)]
            res = git_run(args, None, remaining())
            if res.returncode != 0:
                raise CloneError(_clone_failure_kind(res.stderr), "git clone failed: %s" % _tail(res.stderr))
        # Persist the hardening in the checkout so later git calls on it stay safe.
        for key, value in (("core.hooksPath", os.devnull), ("core.symlinks", "false"),
                           ("protocol.file.allow", "never"), ("submodule.recurse", "false")):
            git_run(["-C", str(dest_path), "config", "--local", key, value], None, remaining())
        head = git_run(["-C", str(dest_path), "rev-parse", "HEAD"], None, remaining())
        sha = head.stdout.strip()
        if head.returncode != 0 or not re.match(r"^[0-9a-f]{40,64}$", sha):
            kind = "empty" if _NO_COMMIT.search(head.stderr or "") else "git_failed"
            raise CloneError(kind, "could not resolve HEAD: %s" % _tail(head.stderr))
        if revision and re.match(r"^[0-9a-f]{40}$", revision) and sha != revision:
            raise CloneError("revision_mismatch", "fetched %s but pinned %s" % (sha, revision))
        measured = dir_size_kb(dest_path)
        if max_size_kb is not None and measured > max_size_kb:
            raise CloneError("too_large", "checked-out tree is %d KiB, limit is %d KiB" % (measured, max_size_kb))
    except BaseException:
        shutil.rmtree(str(dest_path), ignore_errors=True)
        raise
    return CloneResult(dest_path, sha, measured, time.monotonic() - started, bool(revision))
